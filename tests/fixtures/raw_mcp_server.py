"""Stdio test server that records every raw line it receives in $RAW_SERVER_LOG, parsed or not.

It stands in for a server that reads JSON loosely (any method spelling, first duplicate key wins),
so a test can prove what reached the server, not what Deadstop thought it forwarded."""
import json
import os
import sys

log = os.environ["RAW_SERVER_LOG"]
for line in sys.stdin.buffer:
    with open(log, "ab") as fh:
        fh.write(line if line.endswith(b"\n") else line + b"\n")
    try:
        msg = json.loads(line)
    except ValueError:
        continue
    if isinstance(msg, dict) and "id" in msg and "method" in msg:
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {}}) + "\n")
        sys.stdout.flush()
