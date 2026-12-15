# Security Policy

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities in Deadstop.

Instead, report security issues privately by emailing **quantumhat232@gmail.com** with the subject **`Deadstop security report`**.

Include:

- A description of the vulnerability and the affected component (`deadstop wrap`, `deadstop hook`, policy matcher, journal, approvals, or checkpoint verification).
- Minimal reproduction steps or a failing test case.
- The Deadstop version or commit hash (`git rev-parse HEAD`) and Python / Claude Code version if applicable.

## Scope & Threat Model

Deadstop's security properties and explicit non-goals are documented in [THREAT_MODEL.md](THREAT_MODEL.md).

### In Scope

- Bypasses of default-deny TOML `paths` or `args` rules in `deadstop wrap` or `deadstop hook` (such as path traversal, symlink resolution escapes at decision time, or case/encoding mismatches).
- Cases where a denied, held, or errored call reaches a wrapped stdio MCP server or exits `0` from `deadstop hook` without writing an `INTENT` record first.
- Single-use approval replay, missing argument-binding, or TTL bypasses.
- Ed25519 checkpoint signature verification flaws or hash-chain verification gaps within the documented threat model.
- Unintended network egress from Deadstop itself or unintended leakage of argument values into the journal/checkpoints.

### Outside the Threat Model (Documented Limits)

The following are already documented as known limits in [THREAT_MODEL.md](THREAT_MODEL.md):

- An agent running as the same OS user with read access to the checkpoint signing key or approval key forging checkpoints or approvals, or editing `.claude/settings*.json`, policy files, or Deadstop state.
- Journal entries appended after the newest signed checkpoint before the next checkpoint is signed, or rollback when no newer retained receipt is checked.
- Time-of-check vs. time-of-use (TOCTOU) symlink swaps inside the workspace after Deadstop decides and before a non-sandboxed MCP server opens a file.
- Server-side actions performed internally by an allowed tool inside a non-sandboxed MCP server.
- Calls Claude Code does not send to hooks, or Claude Code configurations missing `"onFailure": "block"` on `PreToolUse`.
