# Deadstop — Guided Setup & Pilot Evaluation

This directory covers commercial evaluation and guided setup for **Deadstop** (`v0.1.4`, Apache-2.0). Technical architecture and threat-model boundaries live in [README.md](../../README.md) and [THREAT_MODEL.md](../../THREAT_MODEL.md).

---

## Who This Is For

- **Developers and engineering teams** running Claude Code (`deadstop hook`) or standard stdio MCP servers (`deadstop wrap`) who want default-deny policy enforcement, single-use approvals, and signed checkpoint receipts verified in their own environment.
- **Security and platform evaluators** who want a controlled, reproducible test of what Deadstop stops—and what it does not—before rolling it out across machines.

## What Problem It Addresses

AI agents act through tool calls: read a file, run a command, edit a record.

An agent can be steered by text it reads or misread its task, and when nobody approves each step, its own judgement is the only check.

Deadstop puts a local-first, fail-closed gate in front of those tool calls and writes an `INTENT` record to a hash-chained journal before an allowed call executes.

## What Is Evaluated

Depending on your environment, the evaluation covers:

1. **Claude Code hook gating (`deadstop hook`):** `PreToolUse`, `PostToolUse`, and `PostToolUseFailure` registration with `"onFailure": "block"`, blocking unlisted calls, secret-file patterns, and unapproved writes while leaving allowed calls silent so Claude Code's own permissions still apply.
2. **Stdio MCP proxy (`deadstop wrap`):** Default-deny policy enforcement over standard MCP stdio tools (`tests/test_wrap_claim.py` patterns).
3. **Fail-closed & approval workflows:** Unwritable-journal block ("no record, no execution"), OPA-unreachable block (when OPA is configured), and single-use, argument-bound approvals (`deadstop pending` / `deadstop approve ID`).
4. **Tamper-evident checkpoints (`deadstop-checkpoint/1`):** Signing the journal head with an operator Ed25519 key kept outside the agent's reach and checking exported journals offline with `deadstop verify --public-key KEY --receipt receipt.json`.

See [SCOPE.md](SCOPE.md) and [SUCCESS_CRITERIA.md](SUCCESS_CRITERIA.md) for the exact scope and test checklist.

## What You Receive

> We install Deadstop on your machines, write the policy for your agents, set approvals for risky actions, try to get around it (secret reads, symlinks, broken hooks), and give you a written report of what was tested, what it stopped and what it didn't.

Every evaluation ends with a concrete, factual written record showing each test case attempted and its observed result.

> **Important boundary:** This evaluation is **not** a penetration test or compliance assessment. The report records observed test outcomes and never says your controls "hold" or are unbypassable. We never ask for your passwords, API keys, or tokens.

## Options & Pricing

| Option | Price | What Is Included | Terms |
|---|---|---|---|
| **Self-serve Policy Pack** (`Claude Code rollout baseline v1.0.2`) | **$49** | Ready-made Deadstop policy and README for Claude Code, delivered by email within one business day. Configuration only. | Live-checked on Claude Code `2.1.347` only (27/27 cases matched; approve-once last live-checked `2026-12-11` on `2.1.346`, not re-run for v1.0.2; Claude Code can rename tools between versions). Limits listed in pack README. Refund on request within 14 days. [Buy the pack ($49)](https://buy.stripe.com/14AcN5dr9g7P22hcfPgIo08) |
| **Guided Deadstop Setup** | **$500** first month (optional **$200/mo** ongoing) | Host installation, custom policy authoring, single-use approval rules, safe bypass checks (secret reads, symlinks, broken hooks), and a written outcomes report. Optional ongoing tier covers policy updates on request and monthly re-runs of the same checks. | Paid by invoice before setup starts; refunded in full if you cancel before setup starts. Optional ongoing tier can be canceled any time. |
| **Team Pilot / Multi-Machine Evaluation** | Scoped after discovery | Fixed-scope multi-developer rollout evaluation for teams deploying Claude Code and/or internal stdio MCP servers in a controlled test environment. | Scoped by email before invoicing; zero production secrets required. |

## How to Start

Write to **quantumhat232@gmail.com** with the subject **`Deadstop pilot`**.

Helpful details to include:

- Your role and team size.
- Which agent or MCP client you use (for example, Claude Code version or stdio MCP setup).
- What tools or repositories it calls.
- Whether you want to evaluate in a dedicated test environment first, and which option above fits best.

Further reading: [SCOPE.md](SCOPE.md) · [SUCCESS_CRITERIA.md](SUCCESS_CRITERIA.md) · [FAQ.md](FAQ.md)
