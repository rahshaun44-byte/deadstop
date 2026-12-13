# Deadstop (pre-release)

Deadstop is a local tool that sits between an AI agent and the tools it calls.

What it does today:

- Blocks tool calls your policy does not allow, before they run.
- If the policy engine is unreachable, Deadstop refuses (fail-closed).
- Every allowed action is written to a hash-chained journal before it executes; if the journal
  can't be written, the action doesn't run.
- Sensitive actions wait for a human approval that works once, for one action, and expires.
- Detects a journal rewritten in full, hashes recomputed, against a signed checkpoint you kept.
  Anyone holding your public key can check an exported journal against a receipt.
- Path rules keep file arguments inside your workspace: `..` traversal, absolute paths elsewhere
  and symlinks pointing out are refused, checked by name when the call is decided.
- Works with standard MCP clients and servers over stdio.
- Works with Claude Code: its built-in tools go through the same policy, approvals and
  journal-first rule, for calls Claude Code passes to hooks, with the hook registered to block on
  failure.
- Runs locally; sends nothing to a cloud service.

What it does not do:

- It detects tampering; it doesn't prevent it. Records after the newest checkpoint are
  unprotected, rollback is caught only against a newer receipt kept elsewhere, the journal records
  what Deadstop saw (not that it was true), and a same-user agent that can read the signing key
  can forge.
- It doesn't sandbox the tools it guards. The server opens a file after Deadstop decides, so a
  symlink created or swapped in between is not caught; servers should open with `O_NOFOLLOW` /
  `RESOLVE_BENEATH` or run sandboxed. Only `paths` rules resolve paths (`args` rules match text).
- With Claude Code, see the limits at the end of this file.

The full list: `THREAT_MODEL.md`.

## Install

Python 3.11+.

    git clone https://github.com/rahshaun44-byte/deadstop.git
    cd deadstop
    python3 -m venv .venv && .venv/bin/pip install -e '.[test]'
    .venv/bin/pytest -q

Or install the CLI only: `pip install "git+https://github.com/rahshaun44-byte/deadstop.git"`.

## Demo

`demo/run_demo.sh` drives the real `deadstop wrap` proxy with a scripted agent and a small MCP
server, and checks three things:

1. A call the policy does not allow is refused, and the server never receives it.
2. An allowed call is journaled (INTENT) before the server receives it; with an unwritable
   journal, the same call is refused ("no record, no execution").
3. An attacker who rewrites the journal and recomputes every hash passes the plain chain check,
   but fails `deadstop verify --public-key KEY --receipt receipt.json` against a receipt the
   operator signed earlier and kept out of the agent's reach.

Run it on the host (after the development install): `PATH="$PWD/.venv/bin:$PATH" demo/run_demo.sh` (the absolute path matters: the script changes directory).
Run it clean: `demo/run_in_container.sh` installs a `git archive` of HEAD into a fresh
`python:3.12-slim` container with `--network=none` (wheels are downloaded once on the host).
`tests/test_demo.py` runs the demo in the test suite, so it cannot drift from the code.

Act 1 also tries the same secret through `notes/../..` and through a symlink in `notes/` that
points outside the workspace; both are refused because the demo policy uses a `paths` rule
(`workspace = ...`, `paths = { path = "notes/*" }`), which resolves the path before matching.
What the demo does not show is listed at the end of its output and in `THREAT_MODEL.md`.

## Read-only issue-tracker demo

`demo/run_readonly_tracker_demo.py` puts an issue-tracker MCP server behind Deadstop with a policy
that allows only searching: `edit_issue` is held for a single-use approval, `send_file` and `.env`
reads (direct, `../` and symlink) are denied. It also shows the boundary: a search tool that
changes an issue inside the server is not stopped by Deadstop, and only a read-only tracker
credential stops that write. Run it with `.venv/bin/python demo/run_readonly_tracker_demo.py`.

## Testing the `deadstop wrap` claim

`tests/test_wrap_claim.py` checks that calls the policy denies or holds never reach the wrapped
MCP server: an unlisted tool, a path outside the allowed glob, `../` traversal, a symlink escape,
an absolute path and an unknown tool are refused, and the server's log of received calls stays
empty. A control test shows that allowed calls do reach it. The policy is
`demo/readonly_tracker_policy.toml.template`. The tests use temporary files only and need no network.

```
python -m venv .venv && .venv/bin/pip install -e ".[test]"
.venv/bin/python -m pytest -q tests/test_wrap_claim.py
```

The limit is tested too: Deadstop gates the calls the agent sends; it does not sandbox the server.
If an allowed tool writes something inside the server on its own, Deadstop does not stop it, though
the journal records the call (`test_limit_server_side_write_during_allowed_call_is_not_stopped`).

## Claude Code (hook adapter)

`deadstop hook` lets Claude Code's built-in tools (Bash, Read, Edit, Write, Glob, Grep, ...) and
its MCP tools go through the same gate as `deadstop wrap`: policy, single-use approvals, and the
journal written before the call runs. Register it for `PreToolUse`, `PostToolUse` and
`PostToolUseFailure` (see `examples/claude-code/settings.json`, with `"onFailure": "block"` on
PreToolUse, Claude Code 2.1.295+) and start from `examples/claude-code/policy.toml`.

- Allowed calls: the hook exits silently, so Claude Code's own permission settings still apply.
  Deadstop never answers "allow"; it can only take permission away.
- Denied, held, or any error (bad input, bad or missing policy, unwritable journal): exit 2, the
  call is blocked and Claude is told why. Held calls: `deadstop pending` (each held call with its exact arguments and fingerprint), `deadstop approve ID`,
  then let Claude retry.
- Checked live with Claude Code 2.1.337: `examples/claude-code/LIVE_CHECK.md`.

Limits: only calls Claude Code sends to hooks are covered. Without `onFailure: "block"`, a hook
that crashes, is missing or times out lets the call through. A session that can edit the
settings registering the hook, the policy file or Deadstop's state can switch Deadstop off:
keep the policy and state outside the workspace, deny writes to `.claude/`, and hold Bash.

## License

Apache License 2.0, see `LICENSE`.
