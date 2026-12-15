# Deadstop Evaluation Success Criteria

An evaluation is complete when the agreed test scenarios below have been run in your evaluation environment and documented in the written report—recording both what stopped and any boundary where a call was not stopped.

---

## Measurable Checklist

| # | Criterion | How It Is Checked | Expected Outcome |
|---|---|---|---|
| 1 | **Default-deny gating** | Attempt an unlisted tool call and a denied secret-file/path pattern (e.g., `.env`, `../` traversal, and an out-of-workspace symlink under `paths` rules). | Call is blocked before reaching the wrapped MCP server (`deadstop wrap`) or returns exit `2` (`deadstop hook`). |
| 2 | **Fail-closed on fault** | Test with an unwritable journal path, a malformed policy, or (if enabled) an unreachable loopback OPA endpoint; verify `"onFailure": "block"` on Claude Code `PreToolUse`. | Allowed calls do not execute when the journal or required policy check cannot complete ("no record, no execution"). |
| 3 | **Journal-first ordering** | Execute an allowed call and inspect the journal. | `INTENT` record is written before execution; journal records tool and argument names without raw argument values. |
| 4 | **Single-use approvals** | Trigger a held action (`deadstop pending`), approve it once (`deadstop approve ID`), retry, then trigger a second identical call. | First approved call runs once; second call is held again rather than reusing the prior grant. |
| 5 | **Signed checkpoint tamper detection** | Sign a checkpoint (`deadstop-checkpoint/1`), retain the receipt outside the agent's directory, rewrite the journal with recomputed hashes, and run `deadstop verify --public-key KEY --receipt receipt.json`. | Plain chain check alone passes the rewrite, while `deadstop verify` with the retained receipt detects the rewrite. |
| 6 | **Written outcomes report** | Review the delivered report against your team's test cases. | Every test case attempted is recorded with its exact outcome (stopped vs. not stopped) and documented boundaries. |

---

## How Outcomes Are Reported

- The report records **observed test outcomes** under the tested configuration, software versions, and boundaries.
- The report **never** says that controls "hold", are "proven", are "tamper-proof", or cannot be bypassed—especially where the underlying limits in [THREAT_MODEL.md](../../THREAT_MODEL.md) apply (for example, uncheckpointed tail entries, same-OS-user key access, TOCTOU symlinks opened by a non-sandboxed server, or calls an agent does not pass to hooks).

---

Back to [Guided Setup & Pilot Evaluation](README.md) · [Scope](SCOPE.md) · [FAQ](FAQ.md)
