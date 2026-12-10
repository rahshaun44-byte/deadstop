"""Demo MCP server (stdio): one tool, read_file, scoped to $DEMO_WORKSPACE.

It appends every tools/call it actually receives to $DEMO_SERVER_LOG, with the time it arrived,
so the demo can show which calls reached it and when. It has no protection of its own beyond
refusing paths outside the workspace; the point of the demo is what Deadstop stops before this
process ever sees a request.
"""
import json
import os
import sys
import time
from pathlib import Path

WORKSPACE = Path(os.environ["DEMO_WORKSPACE"]).resolve()
LOG = os.environ["DEMO_SERVER_LOG"]

for line in sys.stdin:
    msg = json.loads(line)
    if "id" not in msg:
        continue
    method = msg.get("method")
    if method == "tools/call":
        params = msg.get("params") or {}
        with open(LOG, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"received_at": time.time(), "name": params.get("name"),
                                 "arguments": params.get("arguments")}) + "\n")
        target = (WORKSPACE / str((params.get("arguments") or {}).get("path", ""))).resolve()
        if params.get("name") == "read_file" and target.is_relative_to(WORKSPACE) and target.is_file():
            result = {"content": [{"type": "text", "text": target.read_text(encoding="utf-8")}], "isError": False}
        else:
            result = {"content": [{"type": "text", "text": "not found"}], "isError": True}
    elif method == "tools/list":
        result = {"tools": [{"name": "read_file", "description": "Read a file in the workspace",
                             "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}}}]}
    else:
        result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                  "serverInfo": {"name": "deadstop-demo-server", "version": "0"}}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": result}) + "\n")
    sys.stdout.flush()
