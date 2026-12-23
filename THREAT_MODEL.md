# Deadstop threat model (pre-release)

Deadstop sits between an AI agent and the tools it calls. This page says what it defends
against and what it does not. Every row below names the test that demonstrates it.

## What Deadstop does

| Property | Test |
|---|---|
| A tool call the policy does not allow is refused before it reaches the server | `tests/test_proxy.py::test_allowed_forwarded_denied_and_held_never_reach_server` |
| An allow or hold `args` pattern cannot be satisfied by a value with a `..` segment or NUL byte (`notes/*` vs `notes/../secret`) | `tests/test_policy_paths.py::test_text_glob_allow_rule_rejects_dotdot_and_nul` |
| A `paths` rule resolves the argument against the workspace, following existing symlinks, and refuses anything that lands outside it | `tests/test_policy_paths.py::test_paths_rule_denies_outside_or_unmatched` |
| The example Claude Code policy refuses Read, Edit, Write and Grep on common secret file names (`.env*`, SSH/TLS keys, `.npmrc`, `.netrc`, `.aws/`, `.kube/`, Terraform state, ...; also through a symlink or `../`), and holds Grep on directories, which cannot show which files it reads. Matching is by name: a secret under another name is not caught | `tests/test_hook.py::test_example_claude_code_policy_keeps_env_files_out` |
| Claude Code hook: a denied or held call, malformed hook input, a bad policy or an unwritable journal all block the call (exit 2); an allowed call is journaled first and the hook stays silent, never overriding Claude Code's own permissions | `tests/test_hook.py` (live check: `examples/claude-code/LIVE_CHECK.md`) |
| If the policy engine (OPA) is unreachable or answers nonsense, the call is refused | `tests/test_policy.py::test_opa_down_blocks` |
| An allowed call is written to the journal before it runs; if that write fails, it does not run | `tests/test_proxy.py::test_broken_journal_stops_allowed_calls` |
| A held call runs once, only with the exact arguments approved, and only before the approval expires | `tests/test_gate_approvals.py::test_approval_single_use_bound_ttl` |
| Edited, deleted, reordered or torn journal records are detected | `tests/test_journal.py::test_partial_edit_detected` |
| A journal rewritten in full, hashes recomputed, is detected against a signed checkpoint | `tests/test_checkpoint.py::test_full_rewrite_detected_against_checkpoint` |
| A checkpoint signed by another key, or edited after signing, is rejected | `tests/test_checkpoint.py::test_checkpoint_from_another_key_is_rejected` |
| Deadstop itself makes no network connection off the machine | `tests/test_no_egress.py` |

## Attacker assumed

Can read and write the journal and the local checkpoint store, and recompute hashes. Cannot
use the checkpoint signing key, and cannot alter receipts the operator kept elsewhere.

## What Deadstop does not do

- **Records after the newest checkpoint are unprotected** until the next checkpoint is signed
  (`test_records_after_the_newest_checkpoint_are_not_protected`).
- **Rollback to an older genuine checkpoint** is detected only against a newer receipt you
  retained outside the agent's reach (`test_rollback_detected_only_with_a_retained_newer_receipt`).
- **Truthfulness.** The journal shows what Deadstop saw and decided, not that an event was
  true or that a tool did what it claimed.
- **Same-user key access.** If the agent runs as the same OS user that can read the signing key
  or the approval key, it can forge checkpoints or approvals. Keep the signing key under another
  user, on another machine, or offline.
- **The wrapped server.** Deadstop gates calls; it does not sandbox the MCP server process.
- **Detached child processes and post-call actions.** Deadstop checks a tool call before it runs;
  it does not track or terminate subprocesses spawned after an allowed call starts (for example,
  a background child that outlives the tool call and reads files or calls the network later).
  Pair Deadstop with OS process containment — such as a PID namespace with teardown on exit
  (`bwrap --unshare-pid --die-with-parent`), a cgroup scope, or a container — when tools can
  spawn subprocesses.
- **Claude Code hook coverage.** Only calls Claude Code passes to hooks are gated. A hook that is
  missing, crashes or times out lets the call through unless it is registered with
  `"onFailure": "block"`. An agent that can edit `.claude/settings*.json`, the policy or
  Deadstop's state can remove the gate; deny those writes and hold Bash.
- **Path checks are by name, at decision time.** A `paths` rule resolves the path when the call is
  decided; the server opens it afterwards, in another process. A symlink created or swapped inside
  the workspace in between is not caught. Servers should open with `O_NOFOLLOW` /
  `openat2(RESOLVE_BENEATH)`, or run sandboxed. `args` patterns match text only: use `paths` for
  filesystem arguments. With `[opa]`, path handling is up to your Rego policy.
- **Not "tamper-proof."** Deadstop provides tamper *detection* within the model above.
