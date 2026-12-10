"""Scripted stand-in for an AI agent: speaks MCP over stdio to `deadstop wrap -- <server>`.

Usage: agent.py CALLS_JSON   where CALLS_JSON is a list of [tool, arguments] pairs.
Prints one JSON object per call: {"tool", "arguments", "is_error", "text"}.
"""
import json
import os
import subprocess
import sys

calls = json.loads(sys.argv[1])
server = [sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "demo_server.py")]
deadstop = os.environ.get("DEADSTOP", "deadstop")
msgs = [{"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}}]
msgs += [{"jsonrpc": "2.0", "id": i + 1, "method": "tools/call", "params": {"name": t, "arguments": a}}
         for i, (t, a) in enumerate(calls)]
out = subprocess.run([deadstop, "--policy", os.environ["DEMO_POLICY"], "wrap", "--", *server],
                     input="".join(json.dumps(m) + "\n" for m in msgs), capture_output=True, text=True,
                     timeout=60)
if out.returncode != 0:
    sys.exit(f"deadstop wrap exited {out.returncode}: {out.stderr}")
replies = {r["id"]: r for r in map(json.loads, out.stdout.splitlines())}
for i, (tool, args) in enumerate(calls):
    res = replies[i + 1]["result"]
    print(json.dumps({"tool": tool, "arguments": args, "is_error": res.get("isError", False),
                      "text": res["content"][0]["text"]}))
