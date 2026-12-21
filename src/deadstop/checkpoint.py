"""Signed checkpoints: detect a rewritten journal relative to a checkpoint you trust.

A checkpoint is an Ed25519 signature over the journal's record count and head hash:

    {"format": "deadstop-checkpoint/1", "records": 120, "head": "<64 hex>", "ts": ...,
     "journal": "journal.jsonl", "key_id": "<16 hex>", "public_key": "<64 hex>", "signature": "<128 hex>"}

It doubles as a receipt: export it, keep it somewhere the agent can't write, and anyone holding
the public key can later check a journal against it with ``deadstop verify``.

Threat model (what a passing verification means, and what it does not):

* Attacker: can read and write the journal and the checkpoint store, and can recompute hashes.
  Cannot use the signing key.
* Detected: any change to records 1..N covered by a trusted checkpoint, including a full rewrite
  with recomputed hashes, deletion, insertion, reordering, or truncation below N. A checkpoint
  signed by any other key, or edited after signing, is rejected.
* Not detected:
  - changes to records written after the newest checkpoint you check against;
  - rollback to an older, genuinely signed checkpoint, unless you also check against the newest
    receipt you retained (keep receipts outside the agent's reach: another user, machine, or a
    git remote);
  - events that were false when recorded: the journal shows what Deadstop saw, not that it
    was true;
  - anything done by someone who holds the signing key. The key must live outside the agent's
    reach to mean anything; on a single-user machine an agent running as you can read it.
"""

from __future__ import annotations

import hashlib
import os
import pathlib
import time
from typing import Iterable, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from deadstop._fs import (
    O_NOFOLLOW,
    ensure_private_dir,
    loads_strict,
    open_private_file,
    read_private_bytes,
)
from deadstop.journal import (
    ZERO,
    Journal,
    JournalError,
    Verification,
    canonical,
    verify_lines,
)

FORMAT = "deadstop-checkpoint/1"
SIGNED_FIELDS = ("format", "records", "head", "ts", "journal", "key_id")


class CheckpointError(Exception):
    pass


def default_key_path() -> pathlib.Path:
    return pathlib.Path(os.environ.get("DEADSTOP_SIGNING_KEY",
                                       pathlib.Path.home() / ".config/deadstop/signing.key"))


def key_id(public_hex: str) -> str:
    return hashlib.sha256(bytes.fromhex(public_hex)).hexdigest()[:16]


def _public_hex(priv: Ed25519PrivateKey) -> str:
    return priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


def generate_key(path: os.PathLike | str | None = None) -> str:
    """Create a new signing key (refuses to overwrite one). Returns the public key, hex."""
    path = pathlib.Path(path) if path else default_key_path()
    ensure_private_dir(path.parent, error_cls=CheckpointError)
    priv = Ed25519PrivateKey.generate()
    raw = priv.private_bytes_raw()
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | O_NOFOLLOW, 0o600)
    except FileExistsError as exc:
        raise CheckpointError(f"a signing key already exists at {path}; refusing to overwrite") from exc
    except OSError as exc:
        raise CheckpointError(f"cannot create signing key at {path}: {exc}") from exc
    if hasattr(os, "fchmod"):
        os.fchmod(fd, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(raw)
        fh.flush()
        os.fsync(fh.fileno())
    return _public_hex(priv)


def load_key(path: os.PathLike | str | None = None) -> Ed25519PrivateKey:
    path = pathlib.Path(path) if path else default_key_path()
    try:
        raw = read_private_bytes(path, strict_0600=True, error_cls=CheckpointError)
    except FileNotFoundError as exc:
        raise CheckpointError(f"no signing key at {path}; run `deadstop keygen`") from exc
    if len(raw) != 32:
        raise CheckpointError("signing key is not a raw 32-byte Ed25519 key")
    return Ed25519PrivateKey.from_private_bytes(raw)


def make_checkpoint(journal: Journal, priv: Ed25519PrivateKey, now: Optional[float] = None) -> dict:
    state = journal.verify()
    if not state.ok:
        raise JournalError(f"refusing to sign a broken journal: {state.reason}")
    pub = _public_hex(priv)
    body = {"format": FORMAT, "records": state.records, "head": state.head,
            "ts": time.time() if now is None else now, "journal": journal.path.name, "key_id": key_id(pub)}
    return {**body, "public_key": pub, "signature": priv.sign(canonical(body)).hex()}


def check_signature(cp: dict, trusted_public_hex: str) -> None:
    """Raise CheckpointError unless ``cp`` was signed by the pinned key and is unaltered."""
    if not isinstance(cp, dict) or cp.get("format") != FORMAT:
        raise CheckpointError("not an deadstop checkpoint")
    trusted = trusted_public_hex.strip().lower()
    if cp.get("public_key") != trusted:
        raise CheckpointError("checkpoint was signed by a different key than the one you trust")
    try:
        body = {k: cp[k] for k in SIGNED_FIELDS}
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(trusted)).verify(
            bytes.fromhex(cp["signature"]), canonical(body))
    except (KeyError, ValueError, InvalidSignature) as exc:
        raise CheckpointError("checkpoint signature is invalid (forged or edited)") from exc


def verify_against(lines: list[str], checkpoints: Iterable[dict], trusted_public_hex: str) -> Verification:
    """Verify the journal chain, then that its first N records still match each checkpoint."""
    chain = verify_lines(lines)
    if not chain.ok:
        return chain
    checked = 0
    for cp in checkpoints:
        try:
            check_signature(cp, trusted_public_hex)
        except CheckpointError as exc:
            return Verification(False, chain.records, str(exc), chain.head)
        n = cp["records"]
        if not isinstance(n, int) or n < 0 or n > chain.records:
            return Verification(False, chain.records,
                                f"journal has {chain.records} records but a signed checkpoint covers {n} "
                                f"(truncated or rolled back)", chain.head)
        prefix_head = verify_lines(lines[:n]).head if n else ZERO
        if prefix_head != cp["head"]:
            return Verification(False, chain.records,
                                f"records 1..{n} do not match the signed checkpoint (rewritten)", chain.head)
        checked += 1
    tail = ""
    if checked:
        tail = f"; matches {checked} signed checkpoint(s)"
    return Verification(True, chain.records, f"{chain.records} records intact{tail}", chain.head)


class CheckpointStore:
    """Append-only list of checkpoints next to the journal (convenience, not a trust anchor:
    an attacker who can write the journal can write this too. Retained receipts are the anchor)."""

    def __init__(self, path: os.PathLike | str):
        self.path = pathlib.Path(path)

    def append(self, cp: dict) -> None:
        ensure_private_dir(self.path.parent, error_cls=CheckpointError)
        fd = open_private_file(
            self.path,
            os.O_WRONLY | os.O_APPEND | os.O_CREAT,
            0o600,
            error_cls=CheckpointError,
        )
        try:
            data = canonical(cp) + b"\n"
            start_size = os.fstat(fd).st_size
            written = os.write(fd, data)
            if written != len(data):
                try:
                    os.ftruncate(fd, start_size)
                    os.fsync(fd)
                except OSError:
                    pass
                raise CheckpointError("short write to checkpoint store")
            os.fsync(fd)
        finally:
            os.close(fd)

    def all(self) -> list[dict]:
        try:
            raw = read_private_bytes(
                self.path,
                strict_0600=False,
                check_writable=False,
                error_cls=CheckpointError,
            )
            return [
                loads_strict(line)
                for line in raw.decode("utf-8").splitlines()
                if line.strip()
            ]
        except FileNotFoundError:
            return []
        except (UnicodeDecodeError, ValueError) as exc:
            raise CheckpointError("checkpoint store is corrupt") from exc
