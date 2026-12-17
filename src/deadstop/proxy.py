"""Stdio MCP proxy: ``deadstop wrap -- <mcp server command>``.

The agent talks to Deadstop exactly as it would talk to the MCP server (newline-delimited
JSON-RPC on stdin/stdout). Every ``tools/call`` request passes through the gate. Only standard MCP
methods spelled exactly (PASSTHROUGH_REQUESTS, PASSTHROUGH_NOTIFICATIONS) and the agent's own
responses to server requests are relayed unchanged; any other method is refused with -32601 (a
notification is dropped), so a server that reads method names loosely never sees Tools/call or
tools/run. A server's own custom methods are refused too: that is the fail-closed choice.
Refused calls never reach the server: the agent gets a tool result with ``isError: true``
explaining why. Lines that are not JSON objects, objects with a duplicate key at any depth (parsers
disagree on which one wins), and JSON-RPC batches are refused outright (MCP does not use batching).
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
from typing import IO, Optional

from deadstop._fs import loads_strict
from deadstop.gate import Gate

MAX_MESSAGE_BYTES = 1024 * 1024
MAX_JSON_DEPTH = 64
MAX_INFLIGHT = 256
SHUTDOWN_TIMEOUT_S = 5.0


class _LineTooLongError(Exception):
    pass


class _StreamAbuseError(_LineTooLongError):
    pass


def _read_bounded_line(
    stream: IO[bytes],
    max_bytes: int,
    max_drain_bytes: int | None = None,
) -> bytes | None:
    chunk = stream.readline(max_bytes + 1)
    if chunk == b"":
        return None
    if len(chunk) > max_bytes:
        if not chunk.endswith(b"\n"):
            drain_limit = max(max_bytes * 4, 4 * 1024 * 1024) if max_drain_bytes is None else max_drain_bytes
            drained = len(chunk)
            while True:
                extra = stream.readline(65536)
                if not extra:
                    break
                drained += len(extra)
                if extra.endswith(b"\n"):
                    break
                if drained >= drain_limit:
                    raise _StreamAbuseError(
                        f"JSON-RPC stream exceeded {drain_limit} bytes without newline"
                    )
        raise _LineTooLongError(f"JSON-RPC message exceeds {max_bytes} bytes")
    return chunk


PASSTHROUGH_REQUESTS = frozenset({
    "initialize", "ping", "tools/list", "resources/list", "resources/templates/list",
    "resources/read", "resources/subscribe", "resources/unsubscribe", "prompts/list",
    "prompts/get", "completion/complete", "logging/setLevel",
})
PASSTHROUGH_NOTIFICATIONS = frozenset({
    "notifications/initialized", "notifications/cancelled", "notifications/progress",
    "notifications/roots/list_changed",
})


def _error(msg_id, code: int, text: str) -> dict:
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": text}}


def _refusal(msg_id, text: str) -> dict:
    return {"jsonrpc": "2.0", "id": msg_id,
            "result": {"content": [{"type": "text", "text": text}], "isError": True}}


class Proxy:
    def __init__(
        self,
        gate: Gate,
        server_cmd: list[str],
        agent_in: IO[bytes] | None = None,
        agent_out: IO[bytes] | None = None,
        *,
        max_message_bytes: int = MAX_MESSAGE_BYTES,
        max_json_depth: int = MAX_JSON_DEPTH,
        max_inflight: int = MAX_INFLIGHT,
        max_drain_bytes: int | None = None,
        shutdown_timeout_s: float = SHUTDOWN_TIMEOUT_S,
    ):
        self.gate = gate
        self.server_cmd = server_cmd
        self.agent_in = agent_in or sys.stdin.buffer
        self.agent_out = agent_out or sys.stdout.buffer
        self.max_message_bytes = max_message_bytes
        self.max_json_depth = max_json_depth
        self.max_inflight = max_inflight
        self.max_drain_bytes = max_drain_bytes
        self.shutdown_timeout_s = shutdown_timeout_s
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
            msg = loads_strict(line, max_depth=self.max_json_depth)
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
        if not isinstance(msg, dict):
            self._to_agent(_error(None, -32600, "Deadstop refused a JSON-RPC message that is not an object"))
            return
        if "method" not in msg:
            # The agent answering a server request (sampling, roots, elicitation): pass it on.
            if "id" not in msg or ("result" not in msg and "error" not in msg):
                self._to_agent(_error(msg.get("id"), -32600, "Deadstop refused a message with no method"))
                return
        elif msg["method"] != "tools/call":
            method = msg["method"]
            known = PASSTHROUGH_REQUESTS if "id" in msg else PASSTHROUGH_NOTIFICATIONS
            if not isinstance(method, str) or method not in known:
                if "id" in msg:
                    self._to_agent(_error(msg["id"], -32601, "Deadstop refused an unknown method (not forwarded)"))
                return
            if "id" in msg:
                pt_id = msg["id"]
                if isinstance(pt_id, (str, int)) and not isinstance(pt_id, bool):
                    pt_key = json.dumps(pt_id)
                    with self._inflight_lock:
                        if pt_key in self._inflight:
                            self._to_agent(_error(pt_id, -32600, "Deadstop refused duplicate outstanding request id"))
                            return
        inflight_key: Optional[str] = None
        inflight_tool: Optional[str] = None
        inflight_intent: Optional[str] = None
        if msg.get("method") == "tools/call":
            if "id" not in msg:
                # Never forward an un-gated tools/call notification to the server.
                return
            msg_id = msg["id"]
            if not isinstance(msg_id, (str, int)) or isinstance(msg_id, bool):
                self._to_agent(_refusal(None, "Deadstop refused tools/call with invalid request id"))
                return
            id_key = json.dumps(msg_id)
            with self._inflight_lock:
                if id_key in self._inflight:
                    self._to_agent(_error(msg_id, -32600, "Deadstop refused duplicate outstanding request id"))
                    return
                if len(self._inflight) >= self.max_inflight:
                    self._to_agent(_error(msg_id, -32000, "Deadstop refused request: too many in-flight calls"))
                    return
            params = msg.get("params")
            if not isinstance(params, dict):
                self._to_agent(_refusal(msg_id, "Deadstop refused malformed tools/call params"))
                return
            raw_args = params.get("arguments")
            if raw_args is not None and not isinstance(raw_args, dict):
                self._to_agent(_refusal(msg_id, "Deadstop refused non-object tools/call arguments"))
                return
            tool = params.get("name")
            if not isinstance(tool, str) or not tool:
                self._to_agent(_refusal(msg_id, "Deadstop refused tools/call with invalid tool name"))
                return
            result = self.gate.check(tool, raw_args or {})
            if not result.allowed:
                self._to_agent(_refusal(msg_id, result.message))
                return
            with self._inflight_lock:
                if id_key in self._inflight or len(self._inflight) >= self.max_inflight:
                    try:
                        self.gate.record_result(tool, result.intent_hash, False, detail="inflight conflict")
                    except Exception as exc:
                        print(f"deadstop: could not journal result of {tool}: {exc}", file=sys.stderr)
                    self._to_agent(_error(msg_id, -32000, "Deadstop refused request due to in-flight conflict"))
                    return
                self._inflight[id_key] = (tool, result.intent_hash)
                inflight_key = id_key
                inflight_tool = tool
                inflight_intent = result.intent_hash
        try:
            server_in.write(line if line.endswith(b"\n") else line + b"\n")
            server_in.flush()
        except OSError:
            if inflight_key is not None:
                with self._inflight_lock:
                    self._inflight.pop(inflight_key, None)
                try:
                    self.gate.record_result(inflight_tool, inflight_intent, False, detail="server pipe write failed")
                except Exception as exc:
                    print(f"deadstop: could not journal result of {inflight_tool}: {exc}", file=sys.stderr)
            raise

    def _pump_server(self, server_out: IO[bytes]) -> None:
        try:
            while True:
                try:
                    line = _read_bounded_line(server_out, self.max_message_bytes, self.max_drain_bytes)
                except _StreamAbuseError as exc:
                    print(f"deadstop: closed server stream after unbounded frame: {exc}", file=sys.stderr)
                    break
                except _LineTooLongError as exc:
                    print(f"deadstop: dropped oversized server frame: {exc}", file=sys.stderr)
                    continue
                if line is None:
                    break
                if not line.strip():
                    continue
                try:
                    msg = loads_strict(line, max_depth=self.max_json_depth)
                except ValueError as exc:
                    print(f"deadstop: dropped invalid server frame ({exc})", file=sys.stderr)
                    continue
                if not isinstance(msg, dict):
                    print("deadstop: dropped invalid server frame (expected JSON object)", file=sys.stderr)
                    continue
                if "id" in msg and ("result" in msg or "error" in msg):
                    msg_id = msg["id"]
                    if isinstance(msg_id, (str, int)) and not isinstance(msg_id, bool):
                        with self._inflight_lock:
                            pending = self._inflight.pop(json.dumps(msg_id), None)
                    else:
                        pending = None
                    if pending:
                        tool, intent = pending
                        res = msg.get("result")
                        is_err = isinstance(res, dict) and bool(res.get("isError", False))
                        ok = ("error" not in msg) and (not is_err)
                        try:
                            self.gate.record_result(tool, intent, ok)
                        except Exception as exc:  # the call already ran; report, don't hide it
                            print(f"deadstop: could not journal result of {tool}: {exc}", file=sys.stderr)
                try:
                    self._to_agent(line)
                except OSError:
                    break
        finally:
            with self._inflight_lock:
                remaining = list(self._inflight.values())
                self._inflight.clear()
            for tool, intent in remaining:
                try:
                    self.gate.record_result(tool, intent, False, detail="server exited before responding")
                except Exception as exc:
                    print(f"deadstop: could not journal result of {tool}: {exc}", file=sys.stderr)

    def run(self) -> int:
        server = subprocess.Popen(self.server_cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        pump = threading.Thread(target=self._pump_server, args=(server.stdout,), daemon=True)
        pump.start()
        code = 1
        try:
            while True:
                try:
                    line = _read_bounded_line(self.agent_in, self.max_message_bytes, self.max_drain_bytes)
                except _StreamAbuseError:
                    self._to_agent(_error(None, -32600, "Deadstop closed connection after unbounded JSON-RPC frame"))
                    break
                except _LineTooLongError:
                    self._to_agent(_error(None, -32600, "Deadstop refused oversized JSON-RPC message"))
                    continue
                if line is None:
                    break
                if line.strip():
                    self._handle_agent_line(line, server.stdin)
        except BrokenPipeError:
            pass
        finally:
            try:
                server.stdin.close()
            except OSError:
                pass
            try:
                code = server.wait(timeout=self.shutdown_timeout_s)
            except subprocess.TimeoutExpired:
                server.terminate()
                try:
                    code = server.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    server.kill()
                    code = server.wait()
            pump.join(timeout=5)
        return code
