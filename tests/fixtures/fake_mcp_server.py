"""Minimal stdio MCP server for tests: answers initialize, tools/list and tools/call, and appends
every tools/call it actually receives to $FAKE_SERVER_LOG, so tests can prove what reached it."""
import json
import os
import sys

log = os.environ["FAKE_SERVER_LOG"]
for line in sys.stdin:
    msg = json.loads(line)
    if "id" not in msg:
        continue
    if msg["method"] == "tools/call":
        with open(log, "a") as fh:
            fh.write(json.dumps(msg["params"]) + "\n")
        result = {"content": [{"type": "text", "text": f"ran {msg['params']['name']}"}],
                  "isError": msg["params"]["name"] == "fails"}
    elif msg["method"] == "tools/list":
        result = {"tools": [{"name": n} for n in ("read_file", "run_shell", "fails")]}
    else:
        result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": result}) + "\n")
    sys.stdout.flush()
