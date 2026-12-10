"""Hash-chained, append-only action journal.

Each line is one JSON record:

    {"seq": 0, "ts": 1796612345.1, "actor": "agent", "event": "TOOL_INTENT",
     "details": {...}, "prev": "<64 hex>", "hash": "<64 hex>"}

* ``hash`` is SHA-256 over the record without ``hash``, as canonical JSON (sorted keys, no spaces).
* ``prev`` is the previous record's ``hash``; the first record's ``prev`` is 64 zeros.
* ``seq`` counts from 0 with no gaps.

Every append takes an exclusive lock on ``<journal>.lock``, checks the tail it links to, writes,
flushes and fsyncs before returning. :func:`guarded` records intent first and refuses to run the
action when that record cannot be written ("no record, no execution").

Limits, stated plainly: this chain detects broken, reordered, inserted or partially edited records.
It does not, by itself, detect a full rewrite by someone who can write the file and recompute every
hash. Signed checkpoints (``deadstop.checkpoint``) close that gap for records they cover.
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import pathlib
import time
from dataclasses import dataclass
from typing import Any, Callable, Iterator, Optional, TypeVar

ZERO = "0" * 64
FIELDS = frozenset({"seq", "ts", "actor", "event", "details", "prev", "hash"})
T = TypeVar("T")


class JournalError(Exception):
    """The journal is unreadable, unwritable or fails verification."""


@dataclass(frozen=True)
class Verification:
    ok: bool
    records: int
    reason: str
    head: str  # hash of the last valid record (ZERO if none)


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def record_hash(record: dict) -> str:
    return hashlib.sha256(canonical({k: v for k, v in record.items() if k != "hash"})).hexdigest()


def _is_hex64(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def verify_lines(lines: list[str]) -> Verification:
    prev, seq = ZERO, 0
    for i, line in enumerate(lines):
        n = i + 1
        if not line.endswith("\n"):
            return Verification(False, i, f"record {n} is not newline-terminated (torn write?)", prev)
        try:
            rec = json.loads(line)
        except ValueError:
            return Verification(False, i, f"record {n} is not valid JSON", prev)
        if not isinstance(rec, dict) or set(rec) != FIELDS:
            return Verification(False, i, f"record {n} has unexpected fields", prev)
        if rec["seq"] != seq:
            return Verification(False, i, f"record {n}: sequence gap or reorder (seq {rec['seq']}, expected {seq})", prev)
        if not (_is_hex64(rec["prev"]) and _is_hex64(rec["hash"])):
            return Verification(False, i, f"record {n}: malformed hash fields", prev)
        if rec["prev"] != prev:
            return Verification(False, i, f"record {n}: broken link to the previous record", prev)
        if record_hash(rec) != rec["hash"]:
            return Verification(False, i, f"record {n}: content does not match its hash (edited)", prev)
        prev, seq = rec["hash"], seq + 1
    return Verification(True, len(lines), f"{len(lines)} records intact", prev)


class Journal:
    def __init__(self, path: os.PathLike | str):
        self.path = pathlib.Path(path)
        self.lock_path = self.path.with_name(self.path.name + ".lock")

    @contextlib.contextmanager
    def _lock(self, exclusive: bool = True) -> Iterator[None]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def _read_lines(self) -> list[str]:
        try:
            with self.path.open("r", encoding="utf-8", newline="") as fh:
                return fh.readlines()
        except FileNotFoundError:
            return []
        except OSError as exc:
            raise JournalError(f"cannot read journal: {exc}") from exc

    def verify(self) -> Verification:
        with self._lock(exclusive=False):
            return verify_lines(self._read_lines())

    def append(self, actor: str, event: str, details: Optional[dict] = None) -> dict:
        """Append one record and return it. Raises JournalError (and writes nothing) if the chain
        is already broken or the write cannot be made durable."""
        with self._lock(exclusive=True):
            lines = self._read_lines()
            state = verify_lines(lines)
            if not state.ok:
                raise JournalError(f"refusing to append to a broken journal: {state.reason}")
            rec = {"seq": state.records, "ts": time.time(), "actor": actor, "event": event,
                   "details": details or {}, "prev": state.head}
            rec["hash"] = record_hash(rec)
            data = canonical(rec) + b"\n"
            try:
                fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
                try:
                    if os.write(fd, data) != len(data):
                        raise JournalError("short write to journal")
                    os.fsync(fd)
                finally:
                    os.close(fd)
            except OSError as exc:
                raise JournalError(f"cannot write journal: {exc}") from exc
            return rec


def guarded(journal: Journal, actor: str, action: str, details: dict, fn: Callable[[], T]) -> T:
    """Record intent, run ``fn``, record the outcome. If the intent cannot be recorded, ``fn`` never
    runs and JournalError propagates. The outcome record is best effort: its failure is raised after
    ``fn`` has run, so callers learn the journal needs attention."""
    intent = journal.append(actor, "INTENT", {"action": action, **details})
    try:
        result = fn()
    except Exception as exc:
        journal.append(actor, "RESULT", {"action": action, "intent": intent["hash"], "ok": False,
                                         "error": type(exc).__name__})
        raise
    journal.append(actor, "RESULT", {"action": action, "intent": intent["hash"], "ok": True})
    return result
