"""Regression tests for Deadstop 0.1.4 security hardening."""

from __future__ import annotations

import http.server
import io
import json
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from deadstop import cli
from deadstop._fs import loads_strict
from deadstop.approvals import ApprovalError, Approvals
from deadstop.checkpoint import CheckpointError, CheckpointStore, generate_key, load_key
from deadstop.doctor import run_doctor
from deadstop.gate import Gate
from deadstop.hook import run as hook_run
from deadstop.journal import Journal, JournalError, canonical, verify_lines
from deadstop.policy import Decision, MAX_OPA_RESPONSE_BYTES, Policy, PolicyError
from deadstop.proxy import Proxy

FAKE_SERVER = str(Path(__file__).parent / "fixtures" / "fake_mcp_server.py")


def _allow_policy(tool: str = "read_file") -> Policy:
    return Policy.from_toml(f'[[rule]]\ntool = "{tool}"\ndecision = "allow"\n')


# ---------------------------------------------------------------------------
# F1: Approvals & signing-key filesystem isolation
# ---------------------------------------------------------------------------


def test_approvals_rejects_symlinks(tmp_path):
    target = tmp_path / "target"
    target.write_text("dummy", encoding="utf-8")

    for name in ("approval.key", "grants.json", "approvals.lock"):
        d = tmp_path / f"state_{name}"
        d.mkdir(mode=0o700)
        (d / name).symlink_to(target)
        a = Approvals(d)
        with pytest.raises(ApprovalError):
            if name == "approvals.lock":
                a.hold("Bash", {"command": "ls"})
            elif name == "approval.key":
                a._key()
            else:
                a.prune_expired_grants()

    d_pending = tmp_path / "state_pending"
    d_pending.mkdir(mode=0o700)
    real_dir = tmp_path / "outside_dir"
    real_dir.mkdir()
    (d_pending / "pending").symlink_to(real_dir)
    with pytest.raises(ApprovalError):
        Approvals(d_pending).pending()


def test_approvals_rejects_world_writable_dir_and_tightens_0755(tmp_path):
    bad_dir = tmp_path / "world"
    bad_dir.mkdir()
    os.chmod(bad_dir, 0o777)
    with pytest.raises(ApprovalError, match="world-writable"):
        Approvals(bad_dir).hold("Bash", {"command": "ls"})

    loose_dir = tmp_path / "loose"
    loose_dir.mkdir()
    os.chmod(loose_dir, 0o755)
    p = Approvals(loose_dir).hold("Bash", {"command": "ls"})
    assert p.request_id
    assert (loose_dir.stat().st_mode & 0o777) == 0o700


def test_key_permissions_enforced_for_approvals_and_checkpoints(tmp_path):
    d = tmp_path / "app"
    d.mkdir(mode=0o700)
    key_file = d / "approval.key"
    key_file.write_bytes(b"a" * 32)
    os.chmod(key_file, 0o644)
    with pytest.raises(ApprovalError, match="0600"):
        Approvals(d)._key()

    cp_key = tmp_path / "signing.key"
    generate_key(cp_key)
    os.chmod(cp_key, 0o644)
    with pytest.raises(CheckpointError, match="0600"):
        load_key(cp_key)

    sym_key = tmp_path / "sym.key"
    sym_key.symlink_to(cp_key)
    with pytest.raises(CheckpointError):
        load_key(sym_key)


def test_approvals_rejects_path_traversal_request_id(tmp_path):
    a = Approvals(tmp_path / "state")
    for bad_id in ("../evil", "not-hex!", ""):
        with pytest.raises(ApprovalError, match="invalid request id"):
            a.get(bad_id)
        with pytest.raises(ApprovalError, match="invalid request id"):
            a.deny(bad_id)
        with pytest.raises(ApprovalError, match="invalid request id"):
            a.grant(bad_id)


# ---------------------------------------------------------------------------
# F2: MCP proxy bounded reads, strict JSON, and bounded shutdown
# ---------------------------------------------------------------------------


def test_proxy_rejects_oversized_line_and_continues(tmp_path):
    gate = Gate(_allow_policy(), tmp_path / "home")
    os.environ["FAKE_SERVER_LOG"] = str(tmp_path / "recv.jsonl")
    oversized = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                            "params": {"name": "read_file", "arguments": {"pad": "x" * 2048}}})
    valid = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"})
    agent_in = io.BytesIO((oversized + "\n" + valid + "\n").encode())
    agent_out = io.BytesIO()

    rc = Proxy(gate, [sys.executable, FAKE_SERVER], agent_in, agent_out, max_message_bytes=512).run()
    assert rc == 0
    replies = [json.loads(line) for line in agent_out.getvalue().splitlines()]
    assert replies[0]["error"]["code"] == -32600
    assert "oversized" in replies[0]["error"]["message"]
    assert replies[1]["id"] == 2 and "result" in replies[1]
    assert not (tmp_path / "recv.jsonl").exists()


def test_proxy_rejects_nan_infinity_and_deep_nesting(tmp_path):
    gate = Gate(_allow_policy(), tmp_path / "home")
    os.environ["FAKE_SERVER_LOG"] = str(tmp_path / "recv.jsonl")
    nan_line = b'{"jsonrpc": "2.0", "id": 1, "method": "ping", "params": {"x": NaN}}\n'
    inf_line = b'{"jsonrpc": "2.0", "id": 2, "method": "ping", "params": {"x": Infinity}}\n'
    deep: dict = {"a": 1}
    for _ in range(20):
        deep = {"n": deep}
    deep_line = (json.dumps({"jsonrpc": "2.0", "id": 3, "method": "ping", "params": deep}) + "\n").encode()

    agent_in = io.BytesIO(nan_line + inf_line + deep_line)
    agent_out = io.BytesIO()
    rc = Proxy(gate, [sys.executable, FAKE_SERVER], agent_in, agent_out, max_json_depth=10).run()
    assert rc == 0
    replies = [json.loads(line) for line in agent_out.getvalue().splitlines()]
    assert len(replies) == 3
    assert all(r["error"]["code"] == -32700 for r in replies)


def test_proxy_terminates_hung_server_within_timeout(tmp_path):
    gate = Gate(_allow_policy(), tmp_path / "home")
    hung_script = "import time, sys; sys.stdin.read(); time.sleep(30)"
    agent_in = io.BytesIO(b"")
    agent_out = io.BytesIO()
    start = time.monotonic()
    rc = Proxy(gate, [sys.executable, "-c", hung_script], agent_in, agent_out, shutdown_timeout_s=0.1).run()
    elapsed = time.monotonic() - start
    assert rc != 0
    assert elapsed < 3.0


# ---------------------------------------------------------------------------
# F3: MCP request correlation & _pump_server robustness
# ---------------------------------------------------------------------------


def test_proxy_rejects_duplicate_inflight_id_and_enforces_cap(tmp_path):
    gate = Gate(_allow_policy(), tmp_path / "home")
    # Server waits briefly before replying so id=1 stays in-flight for the duplicate & cap tests.
    slow_server = (
        "import json, sys, time\n"
        "for line in sys.stdin:\n"
        "    msg = json.loads(line)\n"
        "    if msg.get('method') == 'tools/call':\n"
        "        time.sleep(0.2)\n"
        "        print(json.dumps({'jsonrpc': '2.0', 'id': msg['id'], "
        "'result': {'content': [{'type': 'text', 'text': 'ok'}]}}), flush=True)\n"
    )
    c1 = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_file", "arguments": {}}})
    c_dup = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_file", "arguments": {"k": 1}}})
    c_cap = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "read_file", "arguments": {}}})
    agent_in = io.BytesIO(f"{c1}\n{c_dup}\n{c_cap}\n".encode())
    agent_out = io.BytesIO()

    rc = Proxy(gate, [sys.executable, "-c", slow_server], agent_in, agent_out, max_inflight=1).run()
    assert rc == 0
    replies = [json.loads(line) for line in agent_out.getvalue().splitlines()]
    errors = [r["error"] for r in replies if "error" in r]
    assert any(e["code"] == -32600 and "duplicate" in e["message"] for e in errors)
    assert any(e["code"] == -32000 and "too many in-flight" in e["message"] for e in errors)


def test_proxy_handles_non_dict_result_and_server_exit_mid_call(tmp_path):
    gate = Gate(_allow_policy(), tmp_path / "home")
    weird_server = (
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    msg = json.loads(line)\n"
        "    if msg['id'] == 1:\n"
        "        print(json.dumps({'jsonrpc': '2.0', 'id': 1, 'result': 'plain-string'}), flush=True)\n"
        "    elif msg['id'] == 2:\n"
        "        sys.exit(0)\n"
    )
    c1 = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_file", "arguments": {}}})
    c2 = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "read_file", "arguments": {}}})
    agent_in = io.BytesIO(f"{c1}\n{c2}\n".encode())
    agent_out = io.BytesIO()

    Proxy(gate, [sys.executable, "-c", weird_server], agent_in, agent_out).run()
    assert gate.journal.verify().ok
    records = [json.loads(l) for l in gate.journal.path.read_text().splitlines()]
    results = [r["details"] for r in records if r["event"] == "RESULT"]
    assert len(results) == 2
    assert results[0]["ok"] is True
    assert results[1]["ok"] is False
    assert "server exited" in results[1]["detail"]


# ---------------------------------------------------------------------------
# F4: Journal filesystem integrity & strict JSON
# ---------------------------------------------------------------------------


def test_journal_rejects_symlinks_world_writable_dir_and_bad_json(tmp_path):
    target = tmp_path / "target.txt"
    target.write_text("", encoding="utf-8")

    j_sym = tmp_path / "j1"
    j_sym.mkdir(mode=0o700)
    (j_sym / "journal.jsonl").symlink_to(target)
    with pytest.raises(JournalError):
        Journal(j_sym / "journal.jsonl").append("agent", "INTENT", {})

    l_sym = tmp_path / "j2"
    l_sym.mkdir(mode=0o700)
    (l_sym / "journal.jsonl.lock").symlink_to(target)
    with pytest.raises(JournalError):
        Journal(l_sym / "journal.jsonl").append("agent", "INTENT", {})

    world = tmp_path / "j3"
    world.mkdir()
    os.chmod(world, 0o777)
    with pytest.raises(JournalError, match="world-writable"):
        Journal(world / "journal.jsonl").append("agent", "INTENT", {})

    with pytest.raises(ValueError):
        canonical({"x": float("nan")})

    dup_line = '{"seq":0,"seq":1,"ts":1.0,"actor":"a","event":"E","details":{},"prev":"' + "0" * 64 + '","hash":"' + "0" * 64 + '"}\n'
    assert not verify_lines([dup_line]).ok

    nan_line = '{"seq":0,"ts":NaN,"actor":"a","event":"E","details":{},"prev":"' + "0" * 64 + '","hash":"' + "0" * 64 + '"}\n'
    assert not verify_lines([nan_line]).ok


# ---------------------------------------------------------------------------
# F5: Hook & doctor hardening
# ---------------------------------------------------------------------------


def test_hook_rejects_oversized_duplicate_keys_nan_and_symlink_inflight(tmp_path):
    home = tmp_path / "home"
    gate = Gate(_allow_policy("Read"), home)

    big = json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Read", "tool_input": {"pad": "x" * (1024 * 1024 + 10)}})
    assert hook_run(lambda: gate, io.StringIO(big)) == 2

    dup = '{"hook_event_name":"PreToolUse","tool_name":"Read","tool_name":"Bash","tool_input":{}}'
    assert hook_run(lambda: gate, io.StringIO(dup)) == 2

    nan_ev = '{"hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{"x":NaN}}'
    assert hook_run(lambda: gate, io.StringIO(nan_ev)) == 2

    real_dir = tmp_path / "outside"
    real_dir.mkdir()
    home.mkdir(mode=0o700, exist_ok=True)
    (home / "hook_inflight").symlink_to(real_dir)
    ok_ev = json.dumps({
        "hook_event_name": "PreToolUse",
        "tool_name": "Read",
        "tool_input": {"path": "a"},
        "tool_use_id": "tu-123",
    })
    assert hook_run(lambda: gate, io.StringIO(ok_ev)) == 2


def test_doctor_flags_narrow_matcher_invalid_timeout_workspace_and_symlinks(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    policy_in_ws = ws / "policy.toml"
    policy_in_ws.write_text(f'workspace = "{ws}"\n[[rule]]\ntool = "Read"\npaths = {{ path = "*" }}\ndecision = "allow"\n')

    fake_bin = tmp_path / "deadstop"
    fake_bin.write_text("#!/bin/sh\nexit 0\n")
    fake_bin.chmod(0o755)
    settings = tmp_path / "settings.json"
    settings.write_text(json.dumps({
        "hooks": {
            "PreToolUse": [{
                "matcher": "Bash",
                "hooks": [{
                    "type": "command",
                    "command": f"{fake_bin} hook",
                    "onFailure": "block",
                    "timeout": True,
                }],
            }]
        }
    }))

    home = tmp_path / "home"
    checks = run_doctor(policy_path=policy_in_ws, home=home, claude_settings=settings)
    warns = {c.name for c in checks if c.status == "WARN"}
    assert "workspace-isolation" in warns
    assert "claude-hook-matcher" in warns
    assert "claude-hook-timeout" in warns

    sym_home = tmp_path / "sym_home"
    sym_home.symlink_to(ws)
    sym_checks = run_doctor(policy_path=policy_in_ws, home=sym_home, claude_settings=None)
    assert any(c.status == "FAIL" and c.name == "journal" for c in sym_checks)


# ---------------------------------------------------------------------------
# F6: OPA trust boundary hardening
# ---------------------------------------------------------------------------


def test_opa_timeout_userinfo_and_localhost_resolution(monkeypatch):
    for bad_timeout in ("0", "-1", "0.01", "100", "nan", "inf", "true"):
        with pytest.raises(PolicyError):
            Policy.from_toml(f'[opa]\nurl = "http://127.0.0.1:8181/x"\ntimeout_s = {bad_timeout}\n')

    with pytest.raises(PolicyError, match="userinfo"):
        Policy.from_toml('[opa]\nurl = "http://user:pass@127.0.0.1:8181/x"\n')

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *args, **kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 8181))],
    )
    with pytest.raises(PolicyError, match="non-loopback"):
        Policy.from_toml('[opa]\nurl = "http://localhost:8181/x"\n')


def test_opa_rejects_redirect_oversized_and_malformed_json():
    responses: list[tuple[int, dict[str, str], bytes]] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length", "0")))
            status, headers, body = responses.pop(0)
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        p = Policy.from_toml(f'[opa]\nurl = "http://127.0.0.1:{srv.server_address[1]}/v1/data/ag/decision"\n')

        # 1. Redirect off loopback must fail closed
        responses.append((302, {"Location": "http://example.com/allow"}, b""))
        assert p.decide("tool").decision is Decision.DENY

        # 2. Oversized OPA body must fail closed
        responses.append((200, {}, b'{"result": "' + b"a" * (MAX_OPA_RESPONSE_BYTES + 64) + b'"}'))
        assert p.decide("tool").decision is Decision.DENY

        # 3. Duplicate key in OPA JSON must fail closed
        responses.append((200, {}, b'{"result": "deny", "result": "allow"}'))
        assert p.decide("tool").decision is Decision.DENY

        # 4. Non-object JSON & NaN must fail closed
        responses.append((200, {}, b'["allow"]'))
        assert p.decide("tool").decision is Decision.DENY
        responses.append((200, {}, b'{"result": NaN}'))
        assert p.decide("tool").decision is Decision.DENY
    finally:
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------------------
# F7: Audit gap closures (unknown TOML keys, hardlinks, proxy & CLI bounds)
# ---------------------------------------------------------------------------


def test_policy_rejects_unknown_toml_keys():
    bad_policies = [
        'defaults = "deny"\n',
        'rule = { tool = "Read", decision = "allow" }\n',
        '[[rule]]\ntool = "Glob"\nglob = { pattern = "*" }\ndecision = "allow"\n',
        'workspace = "/tmp"\n[[rule]]\ntool = "Read"\npath = { file_path = "*" }\ndecision = "allow"\n',
        '[[rule]]\ntool = "Bash"\narg = { command = "ls" }\ndecision = "allow"\n',
        '[[rule]]\ntool = "Bash"\nargv = ["git", "status"]\ndecision = "allow"\n',
        '[opa]\nurl = "http://127.0.0.1:8181/x"\ntimeout = 1.0\n',
    ]
    for bad in bad_policies:
        with pytest.raises(PolicyError):
            Policy.from_toml(bad)


def test_hardlinks_rejected_for_private_files(tmp_path):
    # Approval key & grants
    a_dir = tmp_path / "approvals"
    a = Approvals(a_dir)
    a._key()
    p = a.hold("Bash", {"command": "ls"})
    a.grant(p.request_id)

    key_link = tmp_path / "approval_key_link"
    os.link(a.key_path, key_link)
    with pytest.raises(ApprovalError, match="hardlink"):
        a._key()

    grants_link = tmp_path / "grants_link"
    os.link(a.grants_path, grants_link)
    with pytest.raises(ApprovalError, match="hardlink"):
        a.prune_expired_grants()
    p2 = a.hold("Bash", {"command": "pwd"})
    with pytest.raises(ApprovalError, match="hardlink"):
        a.grant(p2.request_id)

    # Journal
    j_dir = tmp_path / "journal"
    j_dir.mkdir(mode=0o700)
    j = Journal(j_dir / "journal.jsonl")
    j.append("agent", "INTENT", {"tool": "Read"})
    os.link(j.path, tmp_path / "journal_link")
    with pytest.raises(JournalError, match="hardlink"):
        j.verify()
    with pytest.raises(JournalError, match="hardlink"):
        j.append("agent", "INTENT", {"tool": "Write"})

    # Checkpoint key & store
    cp_key = tmp_path / "signing.key"
    generate_key(cp_key)
    os.link(cp_key, tmp_path / "signing_key_link")
    with pytest.raises(CheckpointError, match="hardlink"):
        load_key(cp_key)

    cp_store_dir = tmp_path / "cp_store"
    cp_store_dir.mkdir(mode=0o700)
    store = CheckpointStore(cp_store_dir / "checkpoints.jsonl")
    store.append({"seq": 1})
    os.link(store.path, tmp_path / "checkpoints_link")
    with pytest.raises(CheckpointError, match="hardlink"):
        store.all()
    with pytest.raises(CheckpointError, match="hardlink"):
        store.append({"seq": 2})


def test_loads_strict_and_proxy_handle_deep_json_without_recursion_error(tmp_path):
    deep_arr = "[" * 100000 + "]" * 100000
    with pytest.raises(ValueError):
        loads_strict(deep_arr, max_depth=64)

    gate = Gate(_allow_policy(), tmp_path / "home")
    os.environ["FAKE_SERVER_LOG"] = str(tmp_path / "recv.jsonl")
    valid = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"})
    agent_in = io.BytesIO((deep_arr + "\n" + valid + "\n").encode())
    agent_out = io.BytesIO()

    rc = Proxy(
        gate,
        [sys.executable, FAKE_SERVER],
        agent_in,
        agent_out,
        max_message_bytes=512 * 1024,
    ).run()
    assert rc == 0
    replies = [json.loads(line) for line in agent_out.getvalue().splitlines()]
    assert len(replies) == 2
    assert replies[0]["error"]["code"] == -32700
    assert replies[1]["id"] == 2 and "result" in replies[1]


def test_proxy_drops_malformed_server_frames_bounds_drain_and_blocks_passthrough_id_collision(tmp_path):
    # 1. Server frames with duplicate keys or non-JSON must not reach agent_out
    gate1 = Gate(_allow_policy(), tmp_path / "home1")
    noisy_server = (
        "import json, sys\n"
        "print('{\"jsonrpc\":\"2.0\",\"id\":1,\"id\":2,\"result\":{}}', flush=True)\n"
        "print('not-json-garbage', flush=True)\n"
        "for line in sys.stdin:\n"
        "    msg = json.loads(line)\n"
        "    print(json.dumps({'jsonrpc': '2.0', 'id': msg['id'], 'result': {}}), flush=True)\n"
    )
    ping_req = json.dumps({"jsonrpc": "2.0", "id": 7, "method": "ping"}) + "\n"
    out1 = io.BytesIO()
    rc1 = Proxy(gate1, [sys.executable, "-c", noisy_server], io.BytesIO(ping_req.encode()), out1).run()
    assert rc1 == 0
    replies1 = [json.loads(line) for line in out1.getvalue().splitlines()]
    assert len(replies1) == 1
    assert replies1[0]["id"] == 7 and "result" in replies1[0]

    # 2. Stream without newline exceeding max_drain_bytes aborts cleanly
    gate2 = Gate(_allow_policy(), tmp_path / "home2")
    out2 = io.BytesIO()
    start = time.monotonic()
    rc2 = Proxy(
        gate2,
        [sys.executable, FAKE_SERVER],
        io.BytesIO(b"x" * 512),
        out2,
        max_message_bytes=64,
        max_drain_bytes=256,
    ).run()
    assert rc2 == 0
    assert time.monotonic() - start < 3.0
    replies2 = [json.loads(line) for line in out2.getvalue().splitlines()]
    assert len(replies2) == 1
    assert replies2[0]["error"]["code"] == -32600
    assert "unbounded" in replies2[0]["error"]["message"]

    # 3. Passthrough request reusing an in-flight tools/call id is rejected
    gate3 = Gate(_allow_policy(), tmp_path / "home3")
    slow_server = (
        "import json, sys, time\n"
        "for line in sys.stdin:\n"
        "    msg = json.loads(line)\n"
        "    if msg.get('method') == 'tools/call':\n"
        "        time.sleep(0.2)\n"
        "    print(json.dumps({'jsonrpc': '2.0', 'id': msg['id'], "
        "'result': {'content': [{'type': 'text', 'text': 'ok'}]}}), flush=True)\n"
    )
    c1 = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_file", "arguments": {}}})
    pt_dup = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"})
    out3 = io.BytesIO()
    rc3 = Proxy(gate3, [sys.executable, "-c", slow_server], io.BytesIO(f"{c1}\n{pt_dup}\n".encode()), out3).run()
    assert rc3 == 0
    replies3 = [json.loads(line) for line in out3.getvalue().splitlines()]
    assert any(r.get("id") == 1 and r.get("error", {}).get("code") == -32600 and "duplicate" in r["error"]["message"] for r in replies3)
    assert any(r.get("id") == 1 and "result" in r for r in replies3)


def test_checkpoint_short_write_truncates_and_cli_doctor_strict_json(tmp_path, monkeypatch):
    # Checkpoint short-write truncation
    cp_dir = tmp_path / "cp"
    cp_dir.mkdir(mode=0o700)
    store = CheckpointStore(cp_dir / "checkpoints.jsonl")
    store.append({"seq": 1})
    start_size = store.path.stat().st_size

    real_write = os.write

    def short_write(fd: int, data: bytes) -> int:
        if b'"seq":2' in data:
            return real_write(fd, data[:1])
        return real_write(fd, data)

    monkeypatch.setattr("deadstop.checkpoint.os.write", short_write)
    with pytest.raises(CheckpointError, match="short write"):
        store.append({"seq": 2})
    assert store.path.stat().st_size == start_size

    # Doctor rejects duplicate keys in Claude settings.json
    pol = tmp_path / "policy.toml"
    pol.write_text('[[rule]]\ntool = "Read"\ndecision = "allow"\n', encoding="utf-8")
    settings = tmp_path / "settings.json"
    settings.write_text('{"hooks": {}, "hooks": {}}', encoding="utf-8")
    checks = run_doctor(policy_path=pol, home=tmp_path / "home", claude_settings=settings)
    assert any(c.name == "claude-hook" and c.status == "FAIL" for c in checks)

    # CLI check rejects duplicate-key JSON args fail-closed
    rc = cli.main(["--policy", str(pol), "check", "Read", "--args", '{"a":1,"a":2}'])
    assert rc != 0
