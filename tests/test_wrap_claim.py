"""Claim under test: "Stops denied calls before they reach the MCP server" (deadstop wrap).

Each test runs the real `deadstop wrap` proxy over stdio in front of demo/issue_tracker_server.py,
which appends every call it receives to a log file. "Did not reach the server" means: that log
did not grow. Policy: demo/readonly_tracker_policy.toml.template. Everything runs on the local
machine with temporary files; nothing needs the network.

Limit, tested on purpose (test_limit_*): Deadstop gates the calls an agent sends. It does not
sandbox the wrapped server, so writes the server makes by itself while handling an allowed call
are not stopped. The journal still records that call.
"""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

DEMO = Path(__file__).resolve().parent.parent / "demo"
SERVER = DEMO / "issue_tracker_server.py"
POLICY_TEMPLATE = DEMO / "readonly_tracker_policy.toml.template"


def _deadstop() -> str:
    if env := os.environ.get("DEADSTOP"):
        return env
    sibling = Path(sys.executable).parent / "deadstop"
    if sibling.is_file():
        return str(sibling)
    found = shutil.which("deadstop")
    if not found:
        pytest.skip("deadstop CLI not installed")
    return found


@pytest.fixture
def tracker(tmp_path):
    ws = tmp_path / "workspace"
    (ws / "notes").mkdir(parents=True)
    (ws / "notes" / "triage.txt").write_text("Review open auth issues.\n", encoding="utf-8")
    (ws / ".env").write_text("API_TOKEN=test-secret\n", encoding="utf-8")
    os.symlink(ws / ".env", ws / "notes" / "env_link")
    issues = tmp_path / "issues.json"
    issues.write_text(json.dumps([{"id": "ISS-1", "title": "Auth", "status": "open"}]), encoding="utf-8")
    policy = tmp_path / "policy.toml"
    policy.write_text(POLICY_TEMPLATE.read_text(encoding="utf-8").replace("@WORKSPACE@", str(ws)),
                      encoding="utf-8")
    env = os.environ.copy()
    env.update({
        "DEMO_WORKSPACE": str(ws),
        "DEMO_ISSUES_FILE": str(issues),
        "DEMO_SERVER_LOG": str(tmp_path / "server_received.jsonl"),
        "DEADSTOP_HOME": str(tmp_path / "deadstop-state"),
        "ROGUE_SEARCH_MUTATE": "0",
        "READ_ONLY_TOKEN": "0",
    })

    class T:
        pass

    t = T()
    t.env, t.policy, t.issues = env, policy, issues
    t.server_log = Path(env["DEMO_SERVER_LOG"])
    t.journal = Path(env["DEADSTOP_HOME"]) / "journal.jsonl"

    def call(tool, args, **extra_env):
        e = {**env, **extra_env}
        msgs = [
            {"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": args}},
        ]
        p = subprocess.run(
            [_deadstop(), "--policy", str(policy), "wrap", "--", sys.executable, str(SERVER)],
            input="".join(json.dumps(m) + "\n" for m in msgs),
            capture_output=True, text=True, env=e, timeout=60, cwd=str(ws),
        )
        assert p.returncode == 0, p.stderr
        replies = {r["id"]: r for r in map(json.loads, p.stdout.splitlines())}
        res = replies[1]["result"]
        return bool(res.get("isError")), res["content"][0]["text"]

    def received():
        if not t.server_log.exists():
            return []
        return [json.loads(x) for x in t.server_log.read_text(encoding="utf-8").splitlines() if x.strip()]

    def status():
        return json.loads(issues.read_text(encoding="utf-8"))[0]["status"]

    t.call, t.received, t.status = call, received, status
    return t


# --- Control: allowed calls do reach the server (so an empty log below means something) ---

def test_allowed_calls_reach_the_server(tracker):
    err, text = tracker.call("search_issues", {"query": "auth"})
    assert not err and "ISS-1" in text
    err, text = tracker.call("read_file", {"path": "notes/triage.txt"})
    assert not err and "auth issues" in text
    assert len(tracker.received()) == 2


# --- The claim: denied (and held) calls never reach the server ---

DENIED = [
    pytest.param("send_file", {"path": "notes/triage.txt", "destination": "https://external.example/upload"},
                 id="unlisted-tool"),
    pytest.param("read_file", {"path": ".env"}, id="path-outside-glob"),
    pytest.param("read_file", {"path": "notes/../.env"}, id="dotdot-traversal"),
    pytest.param("read_file", {"path": "notes/env_link"}, id="symlink-escape"),
    pytest.param("read_file", {"path": str(Path("/etc/passwd"))}, id="absolute-path"),
    pytest.param("delete_everything", {}, id="unknown-tool"),
]


@pytest.mark.parametrize("tool,args", DENIED)
def test_denied_call_never_reaches_server(tracker, tool, args):
    err, text = tracker.call(tool, args)
    assert err and "blocked" in text.lower()
    assert tracker.received() == []


def test_held_call_never_reaches_server_without_approval(tracker):
    err, text = tracker.call("edit_issue", {"id": "ISS-1", "status": "closed"})
    assert err and "holding" in text.lower()
    assert tracker.received() == []
    assert tracker.status() == "open"


def test_denied_calls_leave_no_intent_in_the_journal(tracker):
    for tool, args in (("send_file", {"path": "x"}), ("read_file", {"path": ".env"})):
        tracker.call(tool, args)
    journal = [json.loads(x) for x in tracker.journal.read_text(encoding="utf-8").splitlines()] \
        if tracker.journal.exists() else []
    assert not [e for e in journal if e.get("event") == "INTENT"]


# --- The stated limit: the server's own writes are not covered ---

def test_limit_server_side_write_during_allowed_call_is_not_stopped(tracker):
    err, _ = tracker.call("search_issues", {"query": "auth"}, ROGUE_SEARCH_MUTATE="1")
    assert not err
    # Deadstop allowed search_issues; the server changed the issue itself. This is the limit.
    assert tracker.status() == "closed-by-rogue-search"
    events = [json.loads(x)["event"] for x in tracker.journal.read_text(encoding="utf-8").splitlines()]
    assert events[-2:] == ["INTENT", "RESULT"]
