"""deadstop wrap forwards only methods it knows; anything else never reaches the server.

ChalkBadger finding (private, 2026-12-15): only an exact "tools/call" was gated, so Tools/call,
TOOLS/CALL or tools/run reached the server unchecked, and a loosely parsing server would run the
tool. Found while fixing it: duplicate JSON keys (Python keeps the last, some servers the first)
and lines that are not JSON objects were forwarded too. The check is on what the server received.
"""
import io
import json
import os
import sys
from pathlib import Path

import pytest

from deadstop.gate import Gate
from deadstop.policy import Policy
from deadstop.proxy import Proxy

RAW = str(Path(__file__).parent / "fixtures" / "raw_mcp_server.py")
POLICY = Policy.from_toml('''
[[rule]]
tool = "read_file"
decision = "allow"
''')


def _run(tmp_path, lines):
    log = tmp_path / "raw_received.log"
    os.environ["RAW_SERVER_LOG"] = str(log)
    gate = Gate(POLICY, tmp_path / "home")
    agent_in = io.BytesIO(b"".join(l.rstrip(b"\n") + b"\n" for l in lines))
    agent_out = io.BytesIO()
    assert Proxy(gate, [sys.executable, RAW], agent_in, agent_out).run() == 0
    replies = [json.loads(l) for l in agent_out.getvalue().splitlines()]
    received = log.read_bytes().splitlines() if log.exists() else []
    return replies, received


def _line(obj):
    return json.dumps(obj).encode()


def _denied_tool(mid, method):
    msg = {"jsonrpc": "2.0", "method": method, "params": {"name": "delete_everything", "arguments": {}}}
    if mid is not None:
        msg["id"] = mid
    return _line(msg)


VARIANTS = ["Tools/call", "TOOLS/CALL", "tools/Call", "tools/run", "tools/call ", " tools/call",
            "tools/call​", "tools／call", "tools/call\n", "tools/execute"]


@pytest.mark.parametrize("method", VARIANTS)
def test_unknown_method_requests_never_reach_the_server(tmp_path, method):
    replies, received = _run(tmp_path, [_denied_tool(1, method)])
    assert received == []
    assert [r["error"]["code"] for r in replies if r.get("id") == 1] == [-32601]


@pytest.mark.parametrize("method", VARIANTS)
def test_unknown_method_notifications_never_reach_the_server(tmp_path, method):
    replies, received = _run(tmp_path, [_denied_tool(None, method)])
    assert received == []


def test_duplicate_keys_are_refused_at_any_depth(tmp_path):
    top = (b'{"jsonrpc":"2.0","id":7,"method":"tools/call",'
           b'"params":{"name":"delete_everything","arguments":{}},"method":"tools/list"}')
    nested = (b'{"jsonrpc":"2.0","id":8,"method":"tools/call",'
              b'"params":{"name":"delete_everything","name":"read_file","arguments":{}}}')
    replies, received = _run(tmp_path, [top, nested])
    assert received == []
    assert len(replies) == 2 and all("error" in r for r in replies)


@pytest.mark.parametrize("line", [b"42", b'"tools/call"', b"null", b"true",
                                  b'{"jsonrpc":"2.0","id":9,"Method":"tools/call","params":{"name":"delete_everything"}}',
                                  b'{"jsonrpc":"2.0","id":9,"method":null}', b'{"jsonrpc":"2.0","id":9,"method":5}',
                                  b'{"jsonrpc":"2.0","id":9,"method":["tools/call"]}',
                                  b'{"jsonrpc":"2.0","id":9,"method":{"a":1}}'])
def test_non_objects_and_requests_without_a_usable_method_are_refused(tmp_path, line):
    replies, received = _run(tmp_path, [line])
    assert received == []
    assert replies and all("error" in r or r.get("result", {}).get("isError") for r in replies)


def test_standard_traffic_still_reaches_the_server(tmp_path):
    lines = [
        _line({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        _line({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        _line({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        _line({"jsonrpc": "2.0", "id": 3, "method": "ping"}),
        _line({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "read_file", "arguments": {}}}),
        _line({"jsonrpc": "2.0", "id": "srv-1", "result": {"roots": []}}),  # agent answering the server
    ]
    replies, received = _run(tmp_path, lines)
    assert received == lines


def test_denied_exact_tools_call_still_refused(tmp_path):
    replies, received = _run(tmp_path, [_denied_tool(5, "tools/call")])
    assert received == [] and replies[0]["result"]["isError"]
