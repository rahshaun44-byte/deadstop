# Deadstop Evaluation Scope

This document defines what is **in scope** and **out of scope** for a guided Deadstop setup or team evaluation.

---

## In Scope

1. **Installation & Environment Check**
   - Install `deadstop` (`v0.1.4`, Python 3.11+) in a clean virtual environment on agreed evaluation machines.
   - Run `deadstop doctor` and offline self-checks to verify policy parsing, journal write permissions, and fail-closed behavior.
2. **Policy Authoring & Approval Configuration**
   - Configure a default-deny TOML policy tailored to your workspace paths (`paths` rules), argument rules (`args`), and sensitive-action approvals (`hold` rules with single-use TTL).
   - Optionally connect an existing loopback OPA policy server (configured fail-closed).
3. **Integration Boundary Setup**
   - **Claude Code (`deadstop hook`):** Register `PreToolUse`, `PostToolUse`, and `PostToolUseFailure` hooks with `"onFailure": "block"` on `PreToolUse`, and configure protections around `.claude/settings*.json`, policy files, and Deadstop state.
   - **Stdio MCP Servers (`deadstop wrap`):** Wrap agreed stdio MCP server commands so denied or held tool calls never reach the server process.
4. **Signed Checkpoint Workflow (`deadstop-checkpoint/1`)**
   - Configure operator-side Ed25519 checkpoint signing and walk through offline verification (`deadstop verify --public-key KEY --receipt receipt.json`) with the checkpoint signing key stored outside the agent's write path.
5. **Safe Bypass & Boundary Testing**
   - Exercise safe, reproducible test scenarios modeled on `demo/run_demo.sh`, `tests/test_policy_paths.py`, and `tests/test_hook.py`:
     - Direct and case-variant secret-file reads (`.env`, `.ENV`, keys, cloud/package credentials).
     - Path traversal (`../`) and out-of-workspace symlinks (`paths` resolution check).
     - Unwritable journal / invalid policy / missing-or-failing hook scenarios.
     - Full journal rewrite with recomputed hashes checked against a retained signed checkpoint.
6. **Written Outcomes Report**
   - Deliver a written report listing every test attempted, what Deadstop stopped, and what it did not stop.

---

## Out of Scope

- **Penetration testing or compliance assessments:** Deadstop engagements do not provide penetration testing, red-team certification, or compliance sign-off.
- **OS, container, or MCP-server sandboxing:** Deadstop gates tool calls at the hook or MCP proxy boundary; it does not sandbox the wrapped MCP server or OS processes (`O_NOFOLLOW` / `RESOLVE_BENEATH` / container isolation remain the server and host operator's responsibility).
- **Truthfulness or server-side side effects:** Deadstop records what it saw and decided; if an allowed tool mutates state internally on the server, Deadstop records the call and does not stop internal server actions.
- **Untested agent hook adapters:** Native hooks are tested with Claude Code only. Other agents are covered only where their tools route over standard MCP stdio (`deadstop wrap`).
- **Production credentials:** We never ask for your passwords, API keys, tokens, or production secret access. Evaluations should run in a controlled test workspace with synthetic fixtures.

---

Back to [Guided Setup & Pilot Evaluation](README.md) · [Success Criteria](SUCCESS_CRITERIA.md) · [FAQ](FAQ.md)
