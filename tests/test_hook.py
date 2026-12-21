"""Claude Code hook adapter: `deadstop hook` reads one hook event on stdin.

PreToolUse: allowed -> exit 0 with no output (Claude Code's own permission checks still apply);
denied, held, malformed or any error -> exit 2 with the reason on stderr (blocks the call).
PostToolUse / PostToolUseFailure: record the result against the journaled intent; never block.
"""
import json
import os
import subprocess
import sys

import pytest

from deadstop.gate import Gate
from deadstop.policy import Policy


def _policy(tmp_path):
    ws = tmp_path / "ws"
    (ws / "notes").mkdir(parents=True)
    (ws / ".claude").mkdir()
    (ws / "notes" / "a.txt").write_text("hello")
    p = tmp_path / "policy.toml"
    p.write_text(f'''workspace = "{ws}"
[[rule]]
tool = "Edit"
paths = {{ file_path = ".claude/*" }}
decision = "deny"
[[rule]]
tool = "Write"
paths = {{ file_path = ".claude/*" }}
decision = "deny"
[[rule]]
tool = "Read"
paths = {{ file_path = "notes/*" }}
decision = "allow"
[[rule]]
tool = "Write"
paths = {{ file_path = "notes/*" }}
decision = "allow"
[[rule]]
tool = "Bash"
decision = "hold"
''')
    return p, ws


def _hook(tmp_path, policy, event, raw=None):
    env = {**os.environ, "DEADSTOP_HOME": str(tmp_path / "state")}
    data = raw if raw is not None else json.dumps(event)
    return subprocess.run([sys.executable, "-m", "deadstop.cli", "--policy", str(policy), "hook"],
                          input=data, capture_output=True, text=True, env=env, timeout=30)


def _pre(tool, tool_input, tid="toolu_1"):
    return {"session_id": "s", "hook_event_name": "PreToolUse", "tool_name": tool,
            "tool_input": tool_input, "tool_use_id": tid, "cwd": "/"}


def _events(tmp_path):
    j = tmp_path / "state" / "journal.jsonl"
    return [json.loads(l) for l in j.read_text().splitlines()] if j.exists() else []


def test_allowed_is_silent_and_journaled_first(tmp_path):
    pol, ws = _policy(tmp_path)
    r = _hook(tmp_path, pol, _pre("Read", {"file_path": str(ws / "notes/a.txt")}))
    assert r.returncode == 0 and r.stdout == ""   # never "allow": that would skip Claude Code's prompts
    assert [e["event"] for e in _events(tmp_path)] == ["INTENT"]


def test_post_records_result_against_intent(tmp_path):
    pol, ws = _policy(tmp_path)
    _hook(tmp_path, pol, _pre("Read", {"file_path": str(ws / "notes/a.txt")}, "toolu_9"))
    r = _hook(tmp_path, pol, {"hook_event_name": "PostToolUse", "tool_name": "Read",
                              "tool_input": {"file_path": str(ws / "notes/a.txt")}, "tool_use_id": "toolu_9",
                              "tool_response": {"content": "hello"}})
    assert r.returncode == 0
    ev = _events(tmp_path)
    assert [e["event"] for e in ev] == ["INTENT", "RESULT"]
    assert ev[1]["details"]["intent"] == ev[0]["hash"] and ev[1]["details"]["ok"] is True
    assert "hello" not in json.dumps(ev)          # values are never journaled


def test_post_failure_records_not_ok(tmp_path):
    pol, ws = _policy(tmp_path)
    _hook(tmp_path, pol, _pre("Write", {"file_path": str(ws / "notes/b.txt"), "content": "x"}, "toolu_f"))
    _hook(tmp_path, pol, {"hook_event_name": "PostToolUseFailure", "tool_name": "Write",
                          "tool_input": {}, "tool_use_id": "toolu_f", "error": "disk full"})
    assert _events(tmp_path)[-1]["details"]["ok"] is False


def test_post_without_matching_intent_records_nothing_and_never_blocks(tmp_path):
    pol, _ = _policy(tmp_path)
    r = _hook(tmp_path, pol, {"hook_event_name": "PostToolUse", "tool_name": "Read", "tool_use_id": "nope",
                              "tool_input": {}, "tool_response": {}})
    assert r.returncode == 0 and _events(tmp_path) == []


@pytest.mark.parametrize("tool,inp", [
    ("Read", {"file_path": "/home/someone/.ssh/id_ed25519"}),
    ("Read", {"file_path": "notes/../../secret"}),
    ("Write", {"file_path": ".claude/settings.json", "content": "{}"}),
    ("WebFetch", {"url": "https://example.com"}),
    ("Read", {}),
])
def test_denied_calls_exit_2_with_reason(tmp_path, tool, inp):
    pol, ws = _policy(tmp_path)
    if tool == "Write":
        inp = {**inp, "file_path": str(ws / inp["file_path"])}
    r = _hook(tmp_path, pol, _pre(tool, inp))
    assert r.returncode == 2 and "Deadstop blocked" in r.stderr
    assert [e["event"] for e in _events(tmp_path)] == ["DENIED"]


def test_held_call_blocks_until_approved_once(tmp_path):
    pol, _ = _policy(tmp_path)
    r = _hook(tmp_path, pol, _pre("Bash", {"command": "make test"}))
    assert r.returncode == 2 and "deadstop approve" in r.stderr
    gate = Gate(Policy.load(pol), tmp_path / "state")
    gate.approvals.grant(gate.approvals.pending()[0].request_id)
    assert _hook(tmp_path, pol, _pre("Bash", {"command": "make test"}, "t2")).returncode == 0
    assert _hook(tmp_path, pol, _pre("Bash", {"command": "make test"}, "t3")).returncode == 2


@pytest.mark.parametrize("raw", ["", "not json", "[]", '{"hook_event_name": "PreToolUse"}',
                                 '{"hook_event_name": "PreToolUse", "tool_name": "Read", "tool_input": "x"}',
                                 '{"tool_name": "Read", "tool_input": {}}'])
def test_malformed_input_fails_closed(tmp_path, raw):
    pol, _ = _policy(tmp_path)
    r = _hook(tmp_path, pol, None, raw=raw)
    assert r.returncode == 2 and "Deadstop" in r.stderr


def test_broken_journal_blocks(tmp_path):
    pol, ws = _policy(tmp_path)
    (tmp_path / "state").mkdir()
    (tmp_path / "state" / "journal.jsonl").write_text("garbage\n")
    r = _hook(tmp_path, pol, _pre("Read", {"file_path": str(ws / "notes/a.txt")}))
    assert r.returncode == 2 and "no record, no execution" in r.stderr


def test_bad_policy_blocks(tmp_path):
    bad = tmp_path / "bad.toml"
    bad.write_text('default = "allow"\n')
    r = _hook(tmp_path, bad, _pre("Read", {"file_path": "/x"}))
    assert r.returncode == 2


def test_example_claude_code_policy(tmp_path):
    from pathlib import Path

    from deadstop.policy import Decision
    src = Path(__file__).resolve().parents[1] / "examples" / "claude-code" / "policy.toml"
    ws = tmp_path / "proj"
    (ws / ".claude").mkdir(parents=True)
    p = Policy.from_toml(src.read_text().replace("/home/me/project", str(ws)))
    d = lambda tool, **a: p.decide(tool, a).decision
    assert d("Write", file_path=str(ws / ".claude/settings.json"), content="{}") is Decision.DENY
    assert d("Edit", file_path=str(ws / ".claude/settings.local.json")) is Decision.DENY
    assert d("Edit", file_path=str(ws / "src/app.py")) is Decision.ALLOW
    assert d("Read", file_path=str(tmp_path / "elsewhere.txt")) is Decision.DENY
    assert d("Bash", command="ls") is Decision.HOLD
    assert d("Glob", pattern="*.py") is Decision.ALLOW     # no path (CC 2.1.347): relative pattern only
    assert d("Glob", pattern="/etc/*") is Decision.DENY
    assert d("WebFetch", url="https://example.com") is Decision.DENY


def test_example_claude_code_policy_keeps_env_files_out(tmp_path):
    """The example policy must not let Claude read, edit or grep secret files, even via a symlink."""
    from pathlib import Path

    from deadstop.policy import Decision
    src = Path(__file__).resolve().parents[1] / "examples" / "claude-code" / "policy.toml"
    ws = tmp_path / "proj"
    (ws / "notes").mkdir(parents=True)
    (ws / "svc").mkdir()
    secrets = (".env", ".env.local", ".envrc", "svc/.env", "id_rsa", "id_ed25519", ".ssh/id_ed25519",
               "deploy/server.pem", "certs/tls.key", "certs/client.p12", "certs/client.pfx",
               "keystore.jks", "app.keystore", ".npmrc", ".pypirc", ".netrc", ".git-credentials",
               ".pgpass", ".my.cnf", ".htpasswd", ".aws/credentials", ".docker/config.json",
               ".kube/config", "credentials.json", "gcp/service-account-prod.json",
               "infra/prod.tfvars", "terraform.tfstate", "terraform.tfstate.backup",
               "config/master.key", ".gnupg/pubring.kbx", "config/secrets.yml", "secrets.json")
    for f in secrets:
        (ws / f).parent.mkdir(parents=True, exist_ok=True)
        (ws / f).write_text("SECRET=canary\n")
    (ws / "notes" / "link").symlink_to(ws / ".env")
    for f in ("environment.py", "src/credentials.py", "src/keys.py", "id_utils.py", "docs/pem.md", "src/secrets.py"):
        (ws / f).parent.mkdir(parents=True, exist_ok=True)
        (ws / f).write_text("x = 1\n")
    p = Policy.from_toml(src.read_text().replace("/home/me/project", str(ws)))
    d = lambda tool, **a: p.decide(tool, a).decision
    for secret in (*secrets, "notes/link", "svc/../.env"):
        for tool in ("Read", "Edit", "Write"):
            assert d(tool, file_path=str(ws / secret)) is Decision.DENY, (tool, secret)
    assert d("Read", file_path=".env") is Decision.DENY                  # relative path too
    # Grep returns contents and its `path` cannot show which files it will search: held.
    assert d("Grep", pattern="SECRET", path=str(ws)) is Decision.HOLD
    assert d("Grep", pattern="SECRET", path=str(ws / ".env")) is Decision.DENY
    # Ordinary files are still usable.
    for ok in ("environment.py", "src/credentials.py", "src/keys.py", "id_utils.py", "docs/pem.md", "src/secrets.py"):
        assert d("Read", file_path=str(ws / ok)) is Decision.ALLOW, ok
    assert d("Grep", pattern="x", path=str(ws / ".ssh")) is Decision.DENY
    assert d("Edit", file_path=str(ws / "notes/plan.txt")) is Decision.ALLOW
