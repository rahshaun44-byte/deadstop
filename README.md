# Deadstop

**Deadstop is a local tool that sits between an AI agent and the tools it calls.**

*Give AI agents permission to act. Not permission to do anything.*

[![Assay: stops denied calls · deadstop v0.1.4](https://assay.chalkbadger.com/badges/ASSAY-2026-0001.svg)](https://assay.chalkbadger.com/assays/ASSAY-2026-0001/) [![M8ven Score](https://m8ven.ai/badge/mcp/rahshaun44-byte-deadstop-8n2uuv?v=81bc1325e19628cb85ba3b66fa494c37)](https://m8ven.ai/mcp/rahshaun44-byte-deadstop-8n2uuv?s=readme)

*Assay scope: `deadstop wrap` in front of an MCP server on `v0.1.4` (calls the policy denies or holds do not reach the wrapped server). The Claude Code hook (`deadstop hook`), hash-chained journal/checkpoints, and glob rules are outside this assay.*

Deadstop (`v0.1.5` | Apache-2.0) is a local tool that sits between an AI agent and the tools it calls. It runs locally and sends nothing to a cloud service. It combines native **Claude Code hook enforcement** with a **stdio MCP proxy** (`deadstop wrap`) so tool calls are evaluated against a default-deny policy and written to a hash-chained journal *before* execution.

> **Choose your path:**
> - **Developers:** Jump to [Installation and Claude Code setup](#6-installation-and-claude-code-setup) and [Demonstrations](#4-demonstrations).
> - **Security evaluators:** Read [How it works](#3-how-it-works), [Security properties](#5-security-properties), [Threat model and limitations](#7-threat-model-and-limitations), [THREAT_MODEL.md](THREAT_MODEL.md), and [SECURITY.md](SECURITY.md).
> - **Engineering teams:** Explore [Guided Setup & Pilot Evaluation](docs/pilot/README.md), [Scope](docs/pilot/SCOPE.md), [Success Criteria](docs/pilot/SUCCESS_CRITERIA.md), and [Commercial FAQ](docs/pilot/FAQ.md).

---

## 1. Project Identity

| Item | Detail |
|---|---|
| Version | `0.1.5` (pre-release) |
| Test suite | offline `pytest` suite (`tests/`) |
| License | Apache-2.0 ([LICENSE](LICENSE)) |
| Primary integrations | Claude Code hooks (`deadstop hook`, live-checked on Claude Code 2.1.337) and standard MCP stdio servers (`deadstop wrap`) |
| Threat model | [THREAT_MODEL.md](THREAT_MODEL.md) |
| Vulnerability reporting | [SECURITY.md](SECURITY.md) |
| Third-party verification | [ASSAY-2026-0001](https://assay.chalkbadger.com/assays/ASSAY-2026-0001/) (ChalkBadger, evaluated on `v0.1.4`, [assay history](https://assay.chalkbadger.com/assays/ASSAY-2026-0001/); local `tests/` covers `v0.1.3` Glob hardening, `v0.1.4` security hardening, and `v0.1.5` Unicode NFC/NFD normalization and overlong-path capping) |

---

## 2. Why Deadstop Exists

AI agents act through tool calls: read a file, run a command, edit a record.

An agent can be steered by text it reads or misread its task, and when nobody approves each step, its own judgement is the only check.

Deadstop adds a host-side enforcement boundary in front of those tool calls:

- **Default-deny policy:** Blocks tool calls your policy does not allow, before they run.
- **Fail-closed:** If the policy engine (OPA) is unreachable or answers nonsense, or if the policy/journal fails, Deadstop refuses.
- **No record, no execution:** Every allowed action is written to a hash-chained journal before it executes; if the journal cannot be written, the action does not run.
- **Single-use approvals:** Sensitive actions wait for a human approval that works once, for one action, and expires.
- **Signed checkpoints:** Detects a journal rewritten in full, hashes recomputed, against a signed checkpoint (`deadstop-checkpoint/1`) you kept. Anyone holding your public key can check an exported journal against a receipt.

---

## 3. How It Works

Deadstop enforces controls at **two distinct integration boundaries** (it is not a universal OS or kernel interception layer):

```text
Path 1: Claude Code Built-in & MCP Tools (for calls Claude Code passes to hooks)
  Claude Code ──► Native Hooks (PreToolUse / PostToolUse / PostToolUseFailure)
                       │  ("onFailure": "block" required on PreToolUse)
                       ▼
                  deadstop hook ──► Exit 0 (silent; Claude Code permissions still apply)
                                └── Exit 2 (blocked; denied, held, or error)

Path 2: Standard MCP Clients over stdio
  MCP Client ───► deadstop wrap ──► Wrapped MCP Server (only allowed/approved calls forwarded)
                       │
                       ▼ (shared core for both paths)
  ┌────────────────────────────────────────────────────────────────────────────┐
  │ Policy Engine (TOML default-deny + optional loopback OPA, fail-closed)     │
  │   + Single-Use Bound Approvals (pending/ hold -> deadstop approve ID)      │
  │   + Pre-Execution Hash-Chained Journal (INTENT written before execution)   │
  │   + Operator-Signed Ed25519 Checkpoints (deadstop-checkpoint/1)            │
  │   + Offline Third-Party Verification (deadstop verify --public-key)        │
  └────────────────────────────────────────────────────────────────────────────┘
```

### What Data Is Recorded Locally

- Deadstop's journal records **tool and argument names, not argument values or a hash of the call**.
- Signed checkpoints (`deadstop-checkpoint/1`) hold only the **record count, head hash, timestamp, journal file name, and key id**.
- **Held-call arguments** are stored locally under `pending/` until approved or dropped; a hold older than the 10-minute approval window is deleted the next time Deadstop lists holds (a new hold, `deadstop pending`, or `deadstop approve`), not by a background timer.
- **Limits on data flow:** If an optional loopback OPA policy server is configured, Deadstop sends it the full call (arguments included), and what OPA logs depends on your OPA configuration; the wrapped MCP server and the agent itself see the full call; if Deadstop never runs again after a hold, the held file stays until it does.

---

## 4. Demonstrations

### Core Proxy & Checkpoint Tamper-Detection Demo

`demo/run_demo.sh` drives the real `deadstop wrap` proxy with a scripted agent and a small MCP server, and checks three things:

1. A call the policy does not allow is refused, and the server never receives it.
2. An allowed call is journaled (`INTENT`) before the server receives it; with an unwritable journal, the same call is refused ("no record, no execution").
3. An attacker who rewrites the journal and recomputes every hash passes the plain chain check, but fails `deadstop verify --public-key KEY --receipt receipt.json` against a receipt the operator signed earlier and kept out of the agent's reach.

Act 1 also tries the same secret through `notes/../..` and through a symlink in `notes/` that points outside the workspace; both are refused because the demo policy uses a `paths` rule (`workspace = ...`, `paths = { path = "notes/*" }`), which resolves the path before matching. What the demo does not show is listed at the end of its output and in [THREAT_MODEL.md](THREAT_MODEL.md).

Run it on the host (after the development install):

```bash
PATH="$PWD/.venv/bin:$PATH" demo/run_demo.sh
```

Run it clean in a fresh `python:3.12-slim` container with `--network=none` from a `git archive` of `HEAD` (wheels downloaded once on the host):

```bash
demo/run_in_container.sh
```

### Read-Only Issue-Tracker Demo

`demo/run_readonly_tracker_demo.py` puts an issue-tracker MCP server behind Deadstop with a policy that allows only searching (`edit_issue` is held for a single-use approval; `send_file` and `.env` reads—direct, `../`, and symlink—are denied):

```bash
.venv/bin/python demo/run_readonly_tracker_demo.py
```

It also demonstrates the boundary: a search tool that mutates an issue inside the server is not stopped by Deadstop; only a read-only tracker credential stops that write.

---

## 5. Security Properties

Every property below maps directly to a passing test in `tests/`. Qualifiers are part of each property.

| Property | Evidence (`tests/`) | Mandatory Qualifier / Limit |
|---|---|---|
| Blocks tool calls your policy does not allow, before they run | `tests/test_policy.py::test_unlisted_call_is_blocked`, `tests/test_proxy.py::test_allowed_forwarded_denied_and_held_never_reach_server` | Gates calls at the Deadstop boundary; does not sandbox the MCP server (`tests/test_wrap_claim.py`). |
| Refuses if the policy engine (OPA) is unreachable or returns malformed output (fail-closed) | `tests/test_policy.py::test_opa_down_blocks`, `::test_opa_decisions_and_garbage_denied` | Requires Deadstop to be in the call path (`deadstop wrap` or hook with `"onFailure": "block"`). |
| Writes every allowed action to a hash-chained journal before it executes; stops execution if the journal cannot be written | `tests/test_journal.py::test_no_record_no_execution`, `tests/test_gate_approvals.py::test_journal_unwritable_means_no_execution`, `tests/test_proxy.py::test_broken_journal_stops_allowed_calls` | Records what Deadstop saw and decided, not truthfulness of tool execution. |
| Holds sensitive actions for a single-use, argument-bound approval with TTL | `tests/test_gate_approvals.py::test_approval_single_use_bound_ttl`, `::test_expired_and_forged_grants_are_rejected`, `tests/test_proxy.py::test_held_call_runs_once_after_approval` | Same-OS-user access to the approval key can forge approvals. |
| Detects edited, deleted, reordered, or torn journal entries; prevents concurrent writer forks | `tests/test_journal.py::test_partial_edit_detected`, `::test_concurrent_writers` | Plain hash chaining alone does not detect a full rewrite by someone who can rewrite all hashes. |
| Detects a journal rewritten in full (hashes recomputed) against a signed checkpoint you kept; verifiable offline with your public key | `tests/test_checkpoint.py::test_full_rewrite_detected_against_checkpoint`, `::test_cli_third_party_verification`, `::test_checkpoint_from_another_key_is_rejected` | Records after the newest checkpoint are unprotected; rollback requires a newer retained receipt; same-user signing key access can forge. |
| Path rules keep file arguments inside your workspace (`..` traversal, outside absolute paths, and out-of-workspace symlinks refused), **checked by name when the call is decided** | `tests/test_policy_paths.py` (32 cases), `demo/run_demo.sh` Act 1 | Server opens the file afterward; a symlink swapped in between is not caught (`O_NOFOLLOW` / `RESOLVE_BENEATH` or sandboxing required). `args` rules match text only; `[opa]` path checks depend on Rego. |
| Works with standard MCP clients and servers over stdio (`deadstop wrap`); denied/held calls never reach the server | `tests/test_sdk_integration.py`, `tests/test_wrap_claim.py` | Does not sandbox the server; server-side writes inside an allowed tool call are still recorded but not stopped. |
| Works with Claude Code: its built-in tools go through the same policy, approvals, and journal-first rule, **for calls Claude Code passes to hooks, with `"onFailure": "block"` registered** | `tests/test_hook.py` (live check on Claude Code 2.1.337: [examples/claude-code/LIVE_CHECK.md](examples/claude-code/LIVE_CHECK.md)) | Tested with Claude Code only. Deadstop never grants permission; Claude Code permissions still apply. Protect `.claude/`, policy, and state. |
| Runs locally; sends nothing to a cloud service | `tests/test_no_egress.py` | Covers Deadstop itself, not the wrapped MCP server or agent. |

---

## 6. Installation and Claude Code Setup

Requires **Python 3.11+**.

### Development & Verification Install (Recommended for Evaluators)

```bash
git clone https://github.com/rahshaun44-byte/deadstop.git
cd deadstop
python3 -m venv .venv && .venv/bin/pip install -e '.[test]'
.venv/bin/pytest -q
```

### CLI-Only Install

```bash
pip install "git+https://github.com/rahshaun44-byte/deadstop.git"
```

### Claude Code Hook Integration

`deadstop hook` gates Claude Code's built-in tools (`Bash`, `Read`, `Edit`, `Write`, `Glob`, `Grep`, ...) through the same policy, single-use approvals, and pre-execution journal as `deadstop wrap`.

1. Register `deadstop hook` on `PreToolUse`, `PostToolUse`, and `PostToolUseFailure` using [examples/claude-code/settings.json](examples/claude-code/settings.json) (requires `"onFailure": "block"` on `PreToolUse`, Claude Code 2.1.295+).
2. Start from [examples/claude-code/policy.toml](examples/claude-code/policy.toml) (and review the live check record in [examples/claude-code/LIVE_CHECK.md](examples/claude-code/LIVE_CHECK.md)).
3. Runtime behavior:
   - **Allowed calls:** The hook exits silently (`0`) so Claude Code's own permission settings still apply. Deadstop never answers "allow"; it can only take permission away.
   - **Denied, held, or error** (bad input, bad or missing policy, unwritable journal): The hook exits `2`, blocking the call and explaining why.
   - **Approving held calls:** Inspect pending calls and exact arguments with `deadstop pending`, approve once with `deadstop approve ID`, then let Claude retry.

---

## 7. Threat Model and Limitations

Deadstop provides **tamper detection** and **pre-execution gating within its instrumented boundaries**—it is **not** tamper-proof and does not sandbox underlying tools. Keep these documented limits in mind (full details in [THREAT_MODEL.md](THREAT_MODEL.md)):

- **Uncheckpointed tail:** Journal entries appended after the newest signed checkpoint are unprotected against a full rewrite until the next checkpoint is signed.
- **Rollback detection:** Rolling the journal and local checkpoint store back to an earlier genuine checkpoint is caught only against a newer checkpoint receipt retained outside the agent's reach.
- **Truthfulness:** The journal records what Deadstop observed and decided, not that an external event occurred or that a tool behaved honestly.
- **Same-user key access:** If an agent runs as the same OS user that can read the checkpoint signing key or approval key, it can forge checkpoints or approvals. Keep signing keys under another OS user, on another machine, or offline.
- **No server sandboxing:** Deadstop gates the tool calls an agent sends; it does not sandbox the MCP server process.
- **Time-of-check vs. time-of-use (TOCTOU) on paths:** `paths` rules resolve filesystem targets when the call is decided; a wrapped server opens files afterward in a separate process. Servers should open files with `O_NOFOLLOW` / `openat2(RESOLVE_BENEATH)` or run sandboxed.
- **Claude Code hook boundaries:** Only calls Claude Code passes to hooks are covered. Without `"onFailure": "block"`, a missing, crashed, or timed-out hook lets the call through. A session that can edit `.claude/settings*.json`, the policy file, or Deadstop's state can disable the gate—keep policy and state outside the workspace, deny writes to `.claude/`, and hold `Bash`.
- **Untested agents:** Hook enforcement has been tested with Claude Code only; other agents are covered only where their MCP tools route through `deadstop wrap`.

---

## 8. Testing and Verification

Run the full offline test suite:

```bash
.venv/bin/pytest -q
```

Targeted verification suites:

```bash
# Claims that denied/held calls never reach a wrapped stdio MCP server (plus tested server-side write limit)
.venv/bin/pytest -q tests/test_wrap_claim.py

# Signed checkpoint verification, full-rewrite detection, and rollback bounds
.venv/bin/pytest -q tests/test_checkpoint.py

# End-to-end scripted demo (same suite executed by demo/run_demo.sh)
.venv/bin/pytest -q tests/test_demo.py

# Claude Code hook behavior and example secret-file policy
.venv/bin/pytest -q tests/test_hook.py

# Journal & checkpoint argument-redaction and 10-minute pending-hold expiry
.venv/bin/pytest -q tests/test_privacy.py
```

Note that `tests/test_wrap_claim.py::test_limit_server_side_write_during_allowed_call_is_not_stopped` explicitly tests Deadstop's non-sandboxing boundary: if an allowed tool performs a write inside the MCP server itself, Deadstop records the call in the journal and does not stop the internal server action.

---

## 9. Deployment and Commercial Evaluation

If your engineering team is evaluating Deadstop for Claude Code or stdio MCP workflows, structured evaluation materials are separated under [`docs/pilot/`](docs/pilot/README.md):

- [Guided Setup & Pilot Evaluation Overview](docs/pilot/README.md)
- [Scope & Boundaries](docs/pilot/SCOPE.md)
- [Measurable Success Criteria](docs/pilot/SUCCESS_CRITERIA.md)
- [Commercial & Technical FAQ](docs/pilot/FAQ.md)

**Current self-serve and guided options:**

- **Self-serve policy pack — Claude Code rollout baseline v1.0.2 (`$49`):** Configuration and README for Claude Code, live-checked on Claude Code `2.1.347` only (27/27 cases matched; approve-once last live-checked 2026-12-11 on `2.1.346`, not re-run for v1.0.2; Claude Code can rename tools between versions; refund on request within 14 days). [Buy the pack ($49)](https://buy.stripe.com/14AcN5dr9g7P22hcfPgIo08)
- **Guided Deadstop setup (`$500` first month, optional `$200/mo` ongoing):** We install Deadstop on your machines, write the policy for your agents, set approvals for risky actions, try to get around it (secret reads, symlinks, broken hooks), and give you a written report of what was tested, what it stopped, and what it didn't.
- **Team evaluation / pilot inquiries:** Write to **quantumhat232@gmail.com** with subject `"Deadstop pilot"` (include your role, which agent or MCP client you use, what tools it calls, and whether you are evaluating in a controlled test environment).

---

## License

Apache License 2.0 — see [LICENSE](LICENSE).
