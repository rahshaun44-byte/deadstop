"""Claude Code hook adapter: ``deadstop hook`` (register it for PreToolUse, PostToolUse and
PostToolUseFailure).

Claude Code runs the hook with one JSON event on stdin. For PreToolUse the call goes through the
same gate as ``deadstop wrap``: policy, single-use approvals, and the journal written first.

* Allowed: exit 0 with no output. The hook never answers "allow", because that would skip Claude
  Code's own permission prompts; Deadstop can only take permission away, never add it.
* Denied, held, or anything going wrong (bad input, bad policy, unwritable journal, a bug):
  exit 2 with the reason on stderr. Claude Code blocks the call and shows Claude the reason.
  Claude Code lets a call through if a hook exits with any other code, crashes before reaching
  this code or times out, so register it with ``"onFailure": "block"`` (Claude Code 2.1.295+).
* PostToolUse / PostToolUseFailure: the result is journaled against the intent recorded for the
  same ``tool_use_id``. These never block: the call has already run.

Only calls that Claude Code passes to hooks are covered. A Claude session that can edit the
settings that register this hook, the policy, or Deadstop's state can switch it off: keep those
out of its reach (the example policy denies writes to ``.claude/``; Bash should be held).
"""

from __future__ import annotations

import hashlib
import json
import sys
from typing import Callable

from deadstop._fs import (
    ensure_private_dir,
    loads_strict,
    read_private_bytes,
    write_private_atomic,
)
from deadstop.gate import Gate
from deadstop.journal import JournalError

PRE = "PreToolUse"
POSTS = {"PostToolUse": True, "PostToolUseFailure": False}
MAX_HOOK_BYTES = 1024 * 1024
MAX_JSON_DEPTH = 64


def _block(msg: str) -> int:
    print(msg, file=sys.stderr)
    return 2


def _inflight_path(gate: Gate, tool_use_id: str):
    d = gate.home / "hook_inflight"
    return d, d / hashlib.sha256(tool_use_id.encode()).hexdigest()


def _pre(gate: Gate, event: dict) -> int:
    tool, args = event.get("tool_name"), event.get("tool_input")
    if not isinstance(tool, str) or not tool or not isinstance(args, dict):
        return _block("Deadstop blocked this call: the hook event has no tool_name/tool_input")
    result = gate.check(tool, args)
    if not result.allowed:
        return _block(result.message)
    tid = event.get("tool_use_id")
    if isinstance(tid, str) and tid:
        d, path = _inflight_path(gate, tid)
        ensure_private_dir(d)
        write_private_atomic(
            path,
            json.dumps({"tool": tool, "intent": result.intent_hash}).encode("utf-8"),
        )
    return 0


def _post(gate: Gate, event: dict, ok: bool) -> int:
    tid = event.get("tool_use_id")
    if not isinstance(tid, str) or not tid:
        return 0
    _, path = _inflight_path(gate, tid)
    try:
        raw = read_private_bytes(path)
        pending = loads_strict(raw.decode("utf-8"))
        if not isinstance(pending, dict):
            return 0
    except (OSError, UnicodeDecodeError, ValueError):
        return 0  # no intent recorded for this call (it was not gated, or already recorded)
    if ok and isinstance(event.get("tool_response"), dict) and event["tool_response"].get("is_error"):
        ok = False
    try:
        gate.record_result(pending["tool"], pending["intent"], ok)
        path.unlink(missing_ok=True)
    except (JournalError, OSError, KeyError) as exc:
        print(f"deadstop: could not journal the result of {pending.get('tool')}: {exc}", file=sys.stderr)
    return 0


def run(make_gate: Callable[[], Gate], stdin=None) -> int:
    """Handle one hook event. Every failure on PreToolUse blocks (exit 2)."""
    event_name = None
    try:
        raw = (stdin or sys.stdin).read(MAX_HOOK_BYTES + 1)
        if len(raw) > MAX_HOOK_BYTES:
            raise ValueError(f"hook event exceeds maximum size of {MAX_HOOK_BYTES} bytes")
        event = loads_strict(raw, max_depth=MAX_JSON_DEPTH)
        if not isinstance(event, dict):
            raise ValueError("event is not a JSON object")
        event_name = event.get("hook_event_name")
        if event_name in POSTS:
            return _post(make_gate(), event, POSTS[event_name])
        if event_name != PRE:
            return _block(f"Deadstop blocked this call: unexpected hook event {event_name!r}")
        return _pre(make_gate(), event)
    except Exception as exc:  # fail closed: any problem on the way in means no execution
        if event_name in POSTS:
            print(f"deadstop: {type(exc).__name__}: {exc}", file=sys.stderr)
            return 0
        return _block(f"Deadstop blocked this call: hook error ({type(exc).__name__}: {exc})")
