"""Single-use, expiring human approvals bound to one exact tool call.

A held call is identified by its *request digest*: SHA-256 over canonical JSON of the tool name and
arguments. An operator grants it with :meth:`Approvals.grant`, which stores an HMAC-signed grant
bound to that digest with an expiry. When the agent repeats exactly that call, :meth:`redeem`
consumes the grant: it works once, only for that tool and those arguments, and only before it
expires.

The HMAC key lives in the state directory (0600) and is created on first use. Anyone who can read
that key as the same OS user can mint grants; the boundary this enforces is between the agent's
requests and the operator's decision, not between processes of the same user.
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import hmac
import json
import os
import pathlib
import secrets
import time
from dataclasses import dataclass
from typing import Any, Iterator

from deadstop._fs import (
    O_NOFOLLOW,
    ensure_private_dir,
    loads_strict,
    open_private_file,
    read_private_bytes,
    write_private_atomic,
)
from deadstop.journal import canonical

DEFAULT_TTL_S = 600


class ApprovalError(Exception):
    pass


def request_digest(tool: str, arguments: dict[str, Any] | None) -> str:
    return hashlib.sha256(canonical({"tool": tool, "arguments": arguments or {}})).hexdigest()


@dataclass(frozen=True)
class Pending:
    request_id: str
    tool: str
    arguments: dict
    digest: str
    created: float


class Approvals:
    def __init__(self, state_dir: os.PathLike | str):
        self.dir = pathlib.Path(state_dir)
        self.key_path = self.dir / "approval.key"
        self.pending_dir = self.dir / "pending"
        self.grants_path = self.dir / "grants.json"
        self.lock_path = self.dir / "approvals.lock"

    # -- storage helpers
    def _ensure(self) -> None:
        ensure_private_dir(self.dir, error_cls=ApprovalError)
        ensure_private_dir(self.pending_dir, error_cls=ApprovalError)

    @contextlib.contextmanager
    def _lock(self) -> Iterator[None]:
        self._ensure()
        fd = open_private_file(
            self.lock_path,
            os.O_RDWR | os.O_CREAT,
            0o600,
            error_cls=ApprovalError,
        )
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def _write_private(self, path: pathlib.Path, data: bytes) -> None:
        write_private_atomic(path, data, error_cls=ApprovalError)

    def _key(self) -> bytes:
        try:
            key = read_private_bytes(self.key_path, strict_0600=True, error_cls=ApprovalError)
        except FileNotFoundError:
            ensure_private_dir(self.dir, error_cls=ApprovalError)
            key = secrets.token_bytes(32)
            try:
                fd = os.open(
                    self.key_path,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | O_NOFOLLOW,
                    0o600,
                )
            except FileExistsError:
                key = read_private_bytes(self.key_path, strict_0600=True, error_cls=ApprovalError)
            except OSError as exc:
                raise ApprovalError(f"cannot create approval key: {exc}") from exc
            else:
                try:
                    if hasattr(os, "fchmod"):
                        os.fchmod(fd, 0o600)
                    with os.fdopen(fd, "wb") as fh:
                        fh.write(key)
                        fh.flush()
                        os.fsync(fh.fileno())
                except Exception:
                    try:
                        os.unlink(self.key_path)
                    except OSError:
                        pass
                    raise
        if len(key) != 32:
            raise ApprovalError("approval key is not 32 bytes; refusing to use it")
        return key

    def _grants(self) -> dict:
        try:
            raw = read_private_bytes(self.grants_path, error_cls=ApprovalError)
            data = loads_strict(raw.decode("utf-8"))
        except FileNotFoundError:
            return {}
        except (UnicodeDecodeError, ValueError) as exc:
            raise ApprovalError("grants file is corrupt; refusing") from exc
        if not isinstance(data, dict):
            raise ApprovalError("grants file is corrupt; refusing")
        return data

    def _mac(self, digest: str, nonce: str, expires: float) -> str:
        msg = f"{digest}|{nonce}|{expires:.3f}".encode()
        return hmac.new(self._key(), msg, hashlib.sha256).hexdigest()

    @staticmethod
    def _is_grant_expired(entry: object, now: float) -> bool:
        if not isinstance(entry, dict):
            return True
        try:
            return now > float(entry["expires"])
        except (KeyError, TypeError, ValueError):
            return True

    def prune_expired_grants(self, now: float | None = None) -> int:
        """Delete expired entries from grants.json under lock; return count removed."""
        now = time.time() if now is None else now
        with self._lock():
            grants = self._grants()
            kept = {k: v for k, v in grants.items() if not self._is_grant_expired(v, now)}
            removed = len(grants) - len(kept)
            if removed:
                self._write_private(self.grants_path, json.dumps(kept).encode())
            return removed

    def find_grant(self, request_id: str, now: float | None = None) -> dict | None:
        """Return an active unexpired grant dict for *request_id*, if present."""
        now = time.time() if now is None else now
        with self._lock():
            for entry in self._grants().values():
                if (
                    isinstance(entry, dict)
                    and entry.get("request_id") == request_id
                    and not self._is_grant_expired(entry, now)
                ):
                    return entry
        return None

    # -- pending holds
    def hold(self, tool: str, arguments: dict | None) -> Pending:
        digest = request_digest(tool, arguments)
        with self._lock():
            for p in self.pending():
                if p.digest == digest:
                    return p
            pending = Pending(secrets.token_hex(4), tool, arguments or {}, digest, time.time())
            self._write_private(self.pending_dir / f"{pending.request_id}.json",
                                json.dumps(pending.__dict__).encode())
            return pending

    def pending(self, now: float | None = None) -> list[Pending]:
        """Held calls younger than DEFAULT_TTL_S. Older ones are deleted, arguments and all: a held
        call's argument values stay on disk only until it is approved, dropped or expires."""
        if self.pending_dir.is_symlink():
            raise ApprovalError(f"refusing symlinked pending directory {self.pending_dir}")
        if not self.pending_dir.exists():
            return []
        now = time.time() if now is None else now
        out = []
        for f in sorted(self.pending_dir.glob("*.json")):
            try:
                raw = read_private_bytes(f, error_cls=ApprovalError)
                payload = loads_strict(raw.decode("utf-8"))
                if not isinstance(payload, dict):
                    continue
                p = Pending(**payload)
            except FileNotFoundError:
                continue
            except (UnicodeDecodeError, ValueError, TypeError):
                continue
            if now - p.created > DEFAULT_TTL_S:
                f.unlink(missing_ok=True)
                continue
            out.append(p)
        return sorted(out, key=lambda p: p.created)

    @staticmethod
    def _validate_request_id(request_id: str) -> None:
        if not isinstance(request_id, str) or not request_id or not all(c in "0123456789abcdef" for c in request_id):
            raise ApprovalError(f"invalid request id {request_id!r}")

    def get(self, request_id: str) -> Pending:
        self._validate_request_id(request_id)
        for p in self.pending():
            if p.request_id == request_id:
                return p
        raise ApprovalError(f"no pending request {request_id!r}")

    def deny(self, request_id: str) -> Pending:
        self._validate_request_id(request_id)
        with self._lock():
            p = self.get(request_id)
            (self.pending_dir / f"{request_id}.json").unlink(missing_ok=True)
            return p

    # -- grants
    def grant(self, request_id: str, ttl_s: float = DEFAULT_TTL_S, now: float | None = None) -> dict:
        self._validate_request_id(request_id)
        now = time.time() if now is None else now
        with self._lock():
            p = self.get(request_id)
            nonce = secrets.token_hex(8)
            expires = round(now + ttl_s, 3)
            grants = {
                k: v for k, v in self._grants().items()
                if not self._is_grant_expired(v, now)
            }
            grants[p.digest] = {"nonce": nonce, "expires": expires, "tool": p.tool,
                                "mac": self._mac(p.digest, nonce, expires), "request_id": request_id}
            self._write_private(self.grants_path, json.dumps(grants).encode())
            (self.pending_dir / f"{request_id}.json").unlink(missing_ok=True)
            return grants[p.digest]

    def redeem(self, tool: str, arguments: dict | None, now: float | None = None) -> dict:
        """Consume the grant for exactly this call. Raises ApprovalError if there is none, it was
        forged or altered, or it expired."""
        now = time.time() if now is None else now
        digest = request_digest(tool, arguments)
        with self._lock():
            grants = self._grants()
            g = grants.pop(digest, None)
            if g is None:
                raise ApprovalError("no approval for this exact call")
            kept = {
                k: v for k, v in grants.items()
                if not self._is_grant_expired(v, now)
            }
            self._write_private(self.grants_path, json.dumps(kept).encode())  # single use, even if invalid
            if not hmac.compare_digest(g.get("mac", ""), self._mac(digest, g["nonce"], g["expires"])):
                raise ApprovalError("approval signature invalid")
            if now > g["expires"]:
                raise ApprovalError("approval expired")
            return g
