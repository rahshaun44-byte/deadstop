"""Shared filesystem and strict JSON helpers for Deadstop."""

from __future__ import annotations

import errno
import json
import os
import pathlib
import secrets
import stat
from typing import Any, NoReturn

O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)


def reject_json_constant(token: str) -> NoReturn:
    raise ValueError(f"non-standard JSON constant {token!r}")


def no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate key {key!r}")
        obj[key] = value
    return obj


def _check_depth(obj: Any, max_depth: int) -> None:
    if max_depth < 1:
        raise ValueError("max_depth must be positive")
    stack: list[tuple[Any, int]] = [(obj, 1)]
    while stack:
        current, depth = stack.pop()
        if isinstance(current, dict):
            if depth > max_depth:
                raise ValueError("JSON nesting exceeds maximum depth")
            for v in current.values():
                if isinstance(v, (dict, list)):
                    stack.append((v, depth + 1))
        elif isinstance(current, list):
            if depth > max_depth:
                raise ValueError("JSON nesting exceeds maximum depth")
            for item in current:
                if isinstance(item, (dict, list)):
                    stack.append((item, depth + 1))


def loads_strict(raw: str | bytes, *, max_depth: int | None = None) -> Any:
    try:
        obj = json.loads(
            raw,
            object_pairs_hook=no_duplicate_keys,
            parse_constant=reject_json_constant,
        )
    except RecursionError as exc:
        raise ValueError("JSON nesting exceeds parser recursion limit") from exc
    if max_depth is not None:
        _check_depth(obj, max_depth)
    return obj


def _verify_dir_stat(path: pathlib.Path, st: os.stat_result, error_cls: type[Exception]) -> None:
    if stat.S_ISLNK(st.st_mode):
        raise error_cls(f"refusing symlinked directory {path}")
    if not stat.S_ISDIR(st.st_mode):
        raise error_cls(f"expected directory at {path}")
    if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
        raise error_cls(f"directory {path} is not owned by current user")
    if st.st_mode & 0o002:
        raise error_cls(f"directory {path} is world-writable; refusing")


def ensure_private_dir(path: pathlib.Path, *, error_cls: type[Exception] = OSError) -> None:
    fd: int | None = None
    try:
        try:
            fd = os.open(path, os.O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
        except FileNotFoundError:
            path.mkdir(parents=True, exist_ok=True, mode=0o700)
            fd = os.open(path, os.O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise error_cls(f"refusing symlinked directory {path}") from exc
            if exc.errno == errno.ENOTDIR:
                raise error_cls(f"expected directory at {path}") from exc
            raise
        st = os.fstat(fd)
        _verify_dir_stat(path, st, error_cls)
        if st.st_mode & 0o077:
            if hasattr(os, "fchmod"):
                os.fchmod(fd, 0o700)
            else:
                os.chmod(path, 0o700)
            st = os.fstat(fd)
            _verify_dir_stat(path, st, error_cls)
    except error_cls:
        raise
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise error_cls(f"refusing symlinked directory {path}") from exc
        if exc.errno == errno.ENOTDIR:
            raise error_cls(f"expected directory at {path}") from exc
        raise error_cls(f"cannot secure directory {path}: {exc}") from exc
    finally:
        if fd is not None:
            os.close(fd)


def open_private_file(
    path: pathlib.Path,
    flags: int,
    mode: int = 0o600,
    *,
    strict_0600: bool = False,
    check_writable: bool = True,
    reject_hardlinks: bool = True,
    error_cls: type[Exception] = OSError,
) -> int:
    try:
        fd = os.open(path, flags | O_NOFOLLOW, mode)
    except FileNotFoundError:
        if not (flags & os.O_CREAT):
            raise
        raise error_cls(f"cannot open {path}: parent missing")
    except OSError as exc:
        raise error_cls(f"cannot open {path}: {exc}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise error_cls(f"refusing non-regular file {path}")
        if reject_hardlinks and st.st_nlink > 1:
            raise error_cls(f"refusing hardlinked file {path} (st_nlink={st.st_nlink})")
        if (strict_0600 or check_writable) and hasattr(os, "geteuid") and st.st_uid != os.geteuid():
            raise error_cls(f"file {path} is not owned by current user")
        if strict_0600 and (st.st_mode & 0o077):
            raise error_cls(f"file {path} permissions are too permissive (require 0600)")
        if check_writable and (st.st_mode & 0o022):
            raise error_cls(f"file {path} is group/world-writable; refusing")
        return fd
    except Exception:
        os.close(fd)
        raise


def read_private_bytes(
    path: pathlib.Path,
    *,
    strict_0600: bool = False,
    check_writable: bool = True,
    max_bytes: int | None = None,
    error_cls: type[Exception] = OSError,
) -> bytes:
    fd = open_private_file(
        path,
        os.O_RDONLY,
        strict_0600=strict_0600,
        check_writable=check_writable,
        error_cls=error_cls,
    )
    try:
        with os.fdopen(fd, "rb") as fh:
            if max_bytes is None:
                return fh.read()
            data = fh.read(max_bytes + 1)
            if len(data) > max_bytes:
                raise error_cls(f"file {path} exceeds maximum size of {max_bytes} bytes")
            return data
    except error_cls:
        raise
    except OSError as exc:
        raise error_cls(f"cannot read {path}: {exc}") from exc


def write_private_atomic(
    path: pathlib.Path,
    data: bytes,
    *,
    error_cls: type[Exception] = OSError,
) -> None:
    try:
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            st = None
        if st is not None:
            if stat.S_ISLNK(st.st_mode):
                raise error_cls(f"refusing symlinked target {path}")
            if not stat.S_ISREG(st.st_mode):
                raise error_cls(f"refusing non-regular target {path}")
            if st.st_nlink > 1:
                raise error_cls(f"refusing hardlinked target {path} (st_nlink={st.st_nlink})")
            if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
                raise error_cls(f"target {path} is not owned by current user")

        tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | O_NOFOLLOW, 0o600)
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, path)
            try:
                dir_fd = os.open(path.parent, os.O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            except OSError:
                pass
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
    except error_cls:
        raise
    except OSError as exc:
        raise error_cls(f"cannot write {path}: {exc}") from exc
