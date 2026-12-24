# Deadstop Commercial & Technical FAQ

### Is Deadstop open source?
Yes. Deadstop (`v0.1.5`) is licensed under Apache License 2.0 ([LICENSE](../../LICENSE)). You can inspect the entire implementation, run the offline test suite, and run the container demo before any commercial engagement.

### Does Deadstop require a cloud service or send data off-host?
No. Deadstop runs locally and sends nothing to a cloud service (`tests/test_no_egress.py`). Note that this covers Deadstop itself—not the wrapped MCP server or the AI agent. If you configure an optional loopback OPA policy server, Deadstop sends full calls (arguments included) to that local OPA endpoint.

### How does Deadstop support Claude Code?
Deadstop provides both `deadstop hook` (native `PreToolUse`, `PostToolUse`, and `PostToolUseFailure` hooks for Claude Code's built-in tools) and `deadstop wrap` (stdio MCP proxy). For Claude Code hooks, only calls Claude Code passes to hooks are covered, `"onFailure": "block"` must be set on `PreToolUse`, and Deadstop never overrides Claude Code's own permission settings to allow a call—it can only block (`exit 2`). Live-checked on Claude Code `2.1.337` (and policy pack `v1.0.2` live-checked on `2.1.347`).

### Does Deadstop support other AI agents?
Only standard MCP clients/servers routed over stdio through `deadstop wrap` (`tests/test_sdk_integration.py`). Native hook adapters have been tested with Claude Code only; no other agent hook integration is claimed or supported until tested.

### Does Deadstop give complete protection against prompt injection or malicious tools?
No. Deadstop enforces policy and pre-execution journaling **at its instrumented boundaries** (`deadstop hook` and `deadstop wrap`). It does not sandbox the wrapped MCP server (`test_limit_server_side_write_during_allowed_call_is_not_stopped`), does not prevent TOCTOU symlink swaps between decision time and server file open, and cannot protect against an agent that runs as the same OS user and edits `.claude/settings*.json`, policy files, or signing keys. See [THREAT_MODEL.md](../../THREAT_MODEL.md).

### Are signed checkpoints verifiable by a third party?
Yes, with explicit limits. Anyone holding your public key can run `deadstop verify --public-key KEY --receipt receipt.json` against an exported journal to detect a full rewrite (with recomputed hashes) relative to that signed checkpoint (`deadstop-checkpoint/1`). However:
1. Entries appended after the newest checkpoint are unprotected until the next checkpoint is signed.
2. Rollback to an older genuine checkpoint is caught only against a newer receipt retained outside the agent's reach.
3. The journal records what Deadstop saw and decided, not that an external event was true.
4. If the agent runs as the same OS user that can read the signing key, it can forge checkpoints.

### Does an evaluation require production access or secrets?
No. Evaluations are designed for a controlled test environment using synthetic test fixtures and safe scenarios (secret-name patterns, `../` traversals, test symlinks, and simulated hook failures). We never ask for your passwords, API keys, or tokens.

### What do the self-serve pack and guided setup cost?
- **Self-serve Claude Code rollout baseline v1.0.2 pack:** **$49** (configuration + README, delivered by email within one business day, refund on request within 14 days; live-checked on Claude Code `2.1.347` only, 27/27 cases matched; approve-once not re-run for v1.0.2; Claude Code can rename tools between versions).
- **Guided Deadstop setup:** **$500** for the first month (paid by invoice before setup starts; full refund if canceled before setup starts), plus optional **$200/month** for policy changes on request and monthly re-runs of the same checks (cancel any time).
- **Team pilots:** Fixed scope agreed by email (**quantumhat232@gmail.com**, subject `"Deadstop pilot"`) before invoicing.

---

Back to [Guided Setup & Pilot Evaluation](README.md) · [Scope](SCOPE.md) · [Success Criteria](SUCCESS_CRITERIA.md)
