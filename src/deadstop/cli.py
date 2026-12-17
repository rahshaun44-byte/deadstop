"""deadstop command line.

    deadstop [--policy FILE] wrap -- <mcp server command...>   run an MCP server behind the gate
    deadstop [--policy FILE] check TOOL [--args JSON]          dry-run: what would the policy decide?
    deadstop verify [--receipt F ...] [--public-key HEX] [--journal F]
                                                                 verify the chain; with a pinned key, also
                                                                 every stored checkpoint and each receipt
    deadstop keygen [--key F]                                  create the checkpoint signing key
    deadstop checkpoint [--key F] [--out F]                    sign the journal head; --out writes a receipt
    deadstop pending [--full]                                  each held call: exact arguments + fingerprint
    deadstop approve ID [--ttl SECONDS]                        grant one held call (interactive terminal)
    deadstop deny ID                                           drop a held call
    deadstop hook                                              Claude Code hook: one event on stdin
    deadstop [--policy FILE] doctor [--claude-settings FILE]   check policy, journal, and hook wiring
    deadstop log [--journal F] [--limit N] [--event KIND]      read-only summary of recorded decisions

State (journal, approvals) lives in $DEADSTOP_HOME, default ~/.local/state/deadstop.
The policy defaults to $DEADSTOP_HOME/policy.toml. With no policy file, everything is denied.
--policy is a global option: it goes before the subcommand (deadstop --policy FILE doctor).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections import Counter
from datetime import datetime, timezone

from deadstop._fs import loads_strict
from deadstop.approvals import ApprovalError, DEFAULT_TTL_S
from deadstop.checkpoint import (CheckpointError, CheckpointStore, generate_key, load_key,
                                   make_checkpoint, verify_against)
from deadstop.journal import Journal, JournalError
from deadstop.gate import Gate, default_home
from deadstop.policy import Policy, PolicyError


def _policy(path) -> Policy:
    path = path or default_home() / "policy.toml"
    try:
        return Policy.load(path)
    except FileNotFoundError:
        print(f"deadstop: no policy at {path}; denying everything", file=sys.stderr)
        return Policy()


def _format_log_record(rec: dict) -> str:
    seq = rec.get("seq", "?")
    ts_raw = rec.get("ts")
    ts = datetime.fromtimestamp(ts_raw, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S") if isinstance(ts_raw, (int, float)) else "-"
    event = str(rec.get("event", "?"))
    d = rec.get("details") if isinstance(rec.get("details"), dict) else {}
    tool = str(d.get("tool") or rec.get("actor") or "-")
    parts = []
    if d.get("arg_names"):
        parts.append(f"args={','.join(d['arg_names'])}")
    if d.get("request_id"):
        parts.append(f"request_id={d['request_id']}")
    if d.get("approved_request"):
        parts.append(f"approved_request={d['approved_request']} (single-use)")
    if d.get("reason"):
        parts.append(f"reason={d['reason']}")
    if "ok" in d:
        parts.append(f"ok={d['ok']}")
    if d.get("intent"):
        parts.append(f"intent={str(d['intent'])[:8]}")
    if rec.get("hash"):
        parts.append(f"hash={str(rec['hash'])[:8]}")
    extra = "  ".join(parts)
    return f"#{seq}  {ts}Z  {event:<18s}  {tool:<16s}  {extra}".rstrip()


def _human_s(seconds) -> str:
    s = int(seconds)
    if s < 120:
        return f"{s} s"
    if s < 7200:
        return f"{s // 60} min" + (f" {s % 60} s" if s % 60 else "")
    return f"{s / 3600:.1f} h"


def _value_lines(tool: str, arguments: dict, limit: int) -> list:
    """Every argument with its value. Values are cut only in the list view, never when approving."""
    lines = []
    for k in sorted(arguments):
        v = arguments[k]
        text = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
        if limit and len(text) > limit:
            text = text[:limit] + f" ... [{len(text) - limit} more chars: deadstop pending --full]"
        note = ""
        if tool == "Bash" and k == "timeout" and isinstance(v, (int, float)) and not isinstance(v, bool):
            note = f"   (ms = {_human_s(v / 1000)}: how long the command may run, set by the agent)"
        body = text.splitlines() or [""]
        lines.append(f"  {k}: {body[0]}{note}")
        lines.extend("  " + " " * (len(k) + 2) + b for b in body[1:])
    return lines


def format_pending(p, *, full: bool = False, now=None) -> list:
    import time as _time
    age = (now if now is not None else _time.time()) - p.created
    return [f"{p.request_id}  {p.tool}  fingerprint {p.digest[:12]}  held {_human_s(max(age, 0))} ago",
            *_value_lines(p.tool, p.arguments, 0 if full else 300)]


def format_approval(p, ttl) -> list:
    return ["Held call. This exact call, and nothing else, is what you are approving:",
            *format_pending(p, full=True),
            f"Approval: once, valid {_human_s(ttl)} (--ttl {int(ttl)}). "
            "A call that differs by one character is not covered.",
            f"Or run it yourself and close this hold: deadstop deny {p.request_id}"]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="deadstop", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--policy")
    sub = ap.add_subparsers(dest="cmd", required=True)
    w = sub.add_parser("wrap")
    w.add_argument("server", nargs=argparse.REMAINDER)
    c = sub.add_parser("check")
    c.add_argument("tool")
    c.add_argument("--args", default="{}")
    v = sub.add_parser("verify")
    v.add_argument("--receipt", action="append", default=[])
    v.add_argument("--public-key", default=os.environ.get("DEADSTOP_PUBLIC_KEY"))
    v.add_argument("--journal")
    k = sub.add_parser("keygen")
    k.add_argument("--key")
    cp = sub.add_parser("checkpoint")
    cp.add_argument("--key")
    cp.add_argument("--out")
    pp = sub.add_parser("pending")
    pp.add_argument("--full", action="store_true")
    a = sub.add_parser("approve")
    a.add_argument("request_id")
    a.add_argument("--ttl", type=float, default=DEFAULT_TTL_S)
    sub.add_parser("hook")
    doc = sub.add_parser("doctor")
    doc.add_argument("--claude-settings")
    lg = sub.add_parser("log")
    lg.add_argument("--journal")
    lg.add_argument("--limit", type=int, default=0)
    lg.add_argument("--event")
    d = sub.add_parser("deny")
    d.add_argument("request_id")
    args = ap.parse_args(argv)
    if args.cmd == "hook":
        from deadstop import hook

        def make_gate() -> Gate:
            path = args.policy or default_home() / "policy.toml"
            return Gate(Policy.load(path))  # a missing or invalid policy raises: the hook blocks
        return hook.run(make_gate)

    if args.cmd == "doctor":
        from deadstop.doctor import run_doctor

        checks = run_doctor(policy_path=args.policy, claude_settings=args.claude_settings)
        fails = 0
        for chk in checks:
            print(f"{chk.status:4s}  {chk.name}: {chk.detail}")
            if chk.status == "FAIL":
                fails += 1
        return 0 if fails == 0 else 1

    try:
        if args.cmd == "wrap":
            server = args.server[1:] if args.server[:1] == ["--"] else args.server
            if not server:
                ap.error("wrap needs a server command after --")
            from deadstop.proxy import Proxy
            return Proxy(Gate(_policy(args.policy)), server).run()

        gate = Gate(_policy(args.policy) if args.cmd == "check" else Policy())
        if args.cmd == "check":
            parsed_args = loads_strict(args.args, max_depth=64)
            if not isinstance(parsed_args, dict):
                raise PolicyError("--args must be a JSON object")
            v = gate.policy.decide(args.tool, parsed_args)
            print(f"{v.decision.value}: {v.reason}")
            return 0 if v.decision.value == "allow" else 1
        store = CheckpointStore(gate.home / "checkpoints.jsonl")
        if args.cmd == "keygen":
            pub = generate_key(args.key)
            print(f"public key: {pub}\nKeep the private key outside the agent's reach. Give the public "
                  f"key to whoever verifies (DEADSTOP_PUBLIC_KEY or --public-key).")
            return 0
        if args.cmd == "checkpoint":
            c = make_checkpoint(gate.journal, load_key(args.key))
            store.append(c)
            if args.out:
                with open(args.out, "x", encoding="utf-8") as fh:
                    json.dump(c, fh, indent=2)
            print(f"signed checkpoint: {c['records']} records, head {c['head'][:16]}..., key {c['key_id']}"
                  + (f"; receipt written to {args.out}" if args.out else ""))
            return 0
        if args.cmd == "verify":
            journal = Journal(args.journal) if args.journal else gate.journal
            if args.receipt and not args.public_key:
                print("deadstop: --receipt needs --public-key (or DEADSTOP_PUBLIC_KEY): a receipt "
                      "is only as good as the key you pinned", file=sys.stderr)
                return 2
            if args.public_key:
                cps = []
                for r in args.receipt:
                    with open(r, "r", encoding="utf-8") as fh:
                        cps.append(loads_strict(fh.read(), max_depth=32))
                if not args.journal:
                    cps = store.all() + cps
                with journal._lock(exclusive=False):
                    lines = journal._read_lines(check_writable=False)
                v = verify_against(lines, cps, args.public_key)
            else:
                v = journal.verify()
                if v.ok and store.all():
                    v = type(v)(v.ok, v.records, v.reason + " (checkpoints not checked: no --public-key)", v.head)
            print(("ok: " if v.ok else "FAILED: ") + v.reason)
            return 0 if v.ok else 1
        if args.cmd == "pending":
            items = gate.approvals.pending()
            for p in items:
                print("\n".join(format_pending(p, full=args.full)))
            if not items:
                print("nothing held")
            return 0
        if args.cmd == "approve":
            try:
                p = gate.approvals.get(args.request_id)
            except ApprovalError:
                existing = gate.approvals.find_grant(args.request_id)
                if existing is not None:
                    rem = max(0.0, float(existing["expires"]) - time.time())
                    print(f"deadstop: request {args.request_id!r} is already approved "
                          f"(valid {_human_s(rem)}); retry the agent call")
                    return 0
                raise
            if not (sys.stdin.isatty() and sys.stdout.isatty()):
                print("deadstop: approve needs an interactive terminal", file=sys.stderr)
                return 1
            print("\n".join(format_approval(p, args.ttl)))
            if input(f"Type '{p.tool}' to approve it once: ").strip() != p.tool:
                print("not approved")
                return 1
            g = gate.approvals.grant(args.request_id, ttl_s=args.ttl)
            gate.journal.append("operator", "APPROVED", {"request_id": args.request_id, "tool": p.tool,
                                                         "expires": g["expires"]})
            print(f"approved once (fingerprint {p.digest[:12]}); valid {_human_s(args.ttl)}. "
                  "The agent must retry the identical call.")
            return 0
        if args.cmd == "deny":
            p = gate.approvals.deny(args.request_id)
            gate.journal.append("operator", "DENIED_BY_OPERATOR", {"request_id": args.request_id, "tool": p.tool})
            print(f"dropped {args.request_id}")
            return 0
        if args.cmd == "log":
            journal = Journal(args.journal) if args.journal else gate.journal
            with journal._lock(exclusive=False):
                lines = journal._read_lines(check_writable=False)
            if not lines:
                print("no journal entries")
                return 0
            records = []
            for line_no, raw in enumerate(lines, start=1):
                if not raw.strip():
                    continue
                try:
                    rec = loads_strict(raw)
                except ValueError as exc:
                    raise JournalError(f"record {line_no} is not valid JSON") from exc
                if not isinstance(rec, dict):
                    raise JournalError(f"record {line_no} is not a JSON object")
                records.append(rec)
            if args.event:
                want = args.event.strip().upper()
                records = [r for r in records if str(r.get("event", "")).upper() == want]
            if args.limit and args.limit > 0:
                records = records[-args.limit:]
            if not records:
                print("no matching journal entries")
                return 0
            counts = Counter(str(r.get("event", "?")) for r in records)
            for rec in records:
                print(_format_log_record(rec))
            summary = ", ".join(f"{n} {k}" for k, n in sorted(counts.items()))
            print(f"summary: {len(records)} shown ({summary})")
            return 0
    except (PolicyError, ApprovalError, CheckpointError, JournalError, OSError, ValueError) as exc:
        print(f"deadstop: {exc}", file=sys.stderr)
        return 2
    return 1


if __name__ == "__main__":
    sys.exit(main())
