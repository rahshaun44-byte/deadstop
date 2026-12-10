"""Stdio MCP proxy: ``deadstop wrap -- <mcp server command>``.

The agent talks to Deadstop exactly as it would talk to the MCP server (newline-delimited
JSON-RPC on stdin/stdout). Every ``tools/call`` request passes through the gate; everything else
is relayed unchanged. Refused calls never reach the server: the agent gets a tool result with
``isError: true`` explaining why. JSON-RPC batches containing requests are refused outright
(fail-closed; MCP does not use batching).
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
from typing import IO, Optional

from deadstop.gate import Gate


def _refusal(msg_id, text: str) -> dict:
    return {"jsonrpc": "2.0", "id": msg_id,
            "result": {"content": [{"type": "text", "text": text}], "isError": True}}


class Proxy:
    def __init__(self, gate: Gate, server_cmd: list[str], agent_in: IO[bytes] | None = None,
                 agent_out: IO[bytes] | None = None):
        self.gate = gate
        self.server_cmd = server_cmd
        self.agent_in = agent_in or sys.stdin.buffer
        self.agent_out = agent_out or sys.stdout.buffer
        self._out_lock = threading.Lock()
        self._inflight: dict[str, tuple[str, str]] = {}  # json(id) -> (tool, intent_hash)
        self._inflight_lock = threading.Lock()

    def _to_agent(self, obj_or_line) -> None:
        data = obj_or_line if isinstance(obj_or_line, bytes) else (json.dumps(obj_or_line) + "\n").encode()
        with self._out_lock:
            self.agent_out.write(data)
            self.agent_out.flush()

    def _handle_agent_line(self, line: bytes, server_in: IO[bytes]) -> None:
        try:
            msg = json.loads(line)
        except ValueError:
            # Fail-closed: never forward unparseable bytes to the wrapped MCP server.
            self._to_agent({
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "Deadstop refused malformed JSON-RPC line"},
            })
            return
        if isinstance(msg, list):
            for m in msg:
                if isinstance(m, dict) and "id" in m and "method" in m:
                    self._to_agent(_refusal(m["id"], "Deadstop refuses JSON-RPC batches"))
            return
        if isinstance(msg, dict) and msg.get("method") == "tools/call":
            if "id" not in msg:
                # Never forward an un-gated tools/call notification to the server.
                return
            params = msg.get("params")
            if not isinstance(params, dict):
                self._to_agent(_refusal(msg["id"], "Deadstop refused malformed tools/call params"))
                return
            raw_args = params.get("arguments")
            if raw_args is not None and not isinstance(raw_args, dict):
                self._to_agent(_refusal(msg["id"], "Deadstop refused non-object tools/call arguments"))
                return
            tool = params.get("name")
            if not isinstance(tool, str) or not tool:
                self._to_agent(_refusal(msg["id"], "Deadstop refused tools/call with invalid tool name"))
                return
            result = self.gate.check(tool, raw_args or {})
            if not result.allowed:
                self._to_agent(_refusal(msg["id"], result.message))
                return
            with self._inflight_lock:
                self._inflight[json.dumps(msg["id"])] = (tool, result.intent_hash)
        server_in.write(line if line.endswith(b"\n") else line + b"\n")
        server_in.flush()

    def _pump_server(self, server_out: IO[bytes]) -> None:
        for line in iter(server_out.readline, b""):
            try:
                msg = json.loads(line)
            except ValueError:
                msg = None
            if isinstance(msg, dict) and "id" in msg and ("result" in msg or "error" in msg):
                with self._inflight_lock:
                    pending = self._inflight.pop(json.dumps(msg["id"]), None)
                if pending:
                    tool, intent = pending
                    ok = "error" not in msg and not (msg.get("result") or {}).get("isError", False)
                    try:
                        self.gate.record_result(tool, intent, ok)
                    except Exception as exc:  # the call already ran; report, don't hide it
                        print(f"deadstop: could not journal result of {tool}: {exc}", file=sys.stderr)
            self._to_agent(line)

    def run(self) -> int:
        server = subprocess.Popen(self.server_cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        pump = threading.Thread(target=self._pump_server, args=(server.stdout,), daemon=True)
        pump.start()
        try:
            for line in iter(self.agent_in.readline, b""):
                if line.strip():
                    self._handle_agent_line(line, server.stdin)
        except BrokenPipeError:
            pass
        finally:
            try:
                server.stdin.close()
            except OSError:
                pass
            code = server.wait()
            pump.join(timeout=5)
        return code
