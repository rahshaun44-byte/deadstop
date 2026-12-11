"""The gate: one decision per tool call, combining policy, approvals and the journal.

ALLOW  -> intent journaled first; if the journal can't be written, the call is refused.
HOLD   -> runs only if an operator granted exactly this call (single use); otherwise it is queued
          and refused with the command that approves it.
DENY   -> refused and journaled.

The journal stores the tool name and the argument names, never the argument values (they may
contain secrets or personal data) and no digest of them (an unkeyed digest would let anyone with the
journal confirm a guessed value). Argument values are written to disk in one place only: a HELD
call's file under ``pending/``, deleted when the call is approved, dropped or older than the
approval TTL. A loopback OPA, if configured, receives the full call; what it logs is its own.
"""

from __future__ import annotations

import os
import pathlib
from dataclasses import dataclass
from typing import Any, Optional

from deadstop.approvals import ApprovalError, Approvals
from deadstop.journal import Journal, JournalError
from deadstop.policy import Decision, Policy


def default_home() -> pathlib.Path:
    return pathlib.Path(os.environ.get("DEADSTOP_HOME",
                                       pathlib.Path.home() / ".local/state/deadstop"))


@dataclass(frozen=True)
class GateResult:
    allowed: bool
    message: str
    intent_hash: Optional[str] = None


class Gate:
    def __init__(self, policy: Policy, home: os.PathLike | str | None = None, actor: str = "agent"):
        self.home = pathlib.Path(home) if home else default_home()
        self.policy = policy
        self.journal = Journal(self.home / "journal.jsonl")
        self.approvals = Approvals(self.home)
        self.actor = actor

    def _summary(self, tool: str, arguments: dict) -> dict:
        return {"tool": tool, "arg_names": sorted(arguments)}

    def _deny(self, tool: str, arguments: dict, why: str) -> GateResult:
        try:
            self.journal.append(self.actor, "DENIED", {**self._summary(tool, arguments), "reason": why})
        except JournalError:
            pass  # refusing is already the safe outcome
        return GateResult(False, f"Deadstop blocked `{tool}`: {why}")

    def check(self, tool: str, arguments: Optional[dict[str, Any]] = None) -> GateResult:
        arguments = arguments if isinstance(arguments, dict) else {}
        verdict = self.policy.decide(tool, arguments, self.actor)
        approved_by = None
        if verdict.decision is Decision.DENY:
            return self._deny(tool, arguments, verdict.reason)
        if verdict.decision is Decision.HOLD:
            try:
                grant = self.approvals.redeem(tool, arguments)
                approved_by = grant.get("request_id")
            except ApprovalError as exc:
                if "no approval" not in str(exc):
                    return self._deny(tool, arguments, f"approval rejected ({exc})")
                pending = self.approvals.hold(tool, arguments)
                try:
                    self.journal.append(self.actor, "HELD", {**self._summary(tool, arguments),
                                                             "request_id": pending.request_id})
                except JournalError:
                    pass
                return GateResult(False, f"Deadstop is holding `{tool}` for operator approval. "
                                         f"Approve with: deadstop approve {pending.request_id} "
                                         f"(then retry the same call)")
        try:
            intent = self.journal.append(self.actor, "INTENT", {
                **self._summary(tool, arguments), "reason": verdict.reason,
                **({"approved_request": approved_by} if approved_by else {})})
        except JournalError as exc:
            return GateResult(False, f"Deadstop blocked `{tool}`: journal unavailable ({exc}); no record, no execution")
        return GateResult(True, "allowed", intent["hash"])

    def record_result(self, tool: str, intent_hash: str, ok: bool, detail: str = "") -> None:
        self.journal.append(self.actor, "RESULT", {"tool": tool, "intent": intent_hash, "ok": ok,
                                                   **({"detail": detail[:200]} if detail else {})})
