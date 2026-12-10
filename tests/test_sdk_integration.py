"""Real MCP client and server (official `mcp` SDK) talking through `deadstop wrap`."""
import asyncio
import json
import os
import shutil
import sys
from pathlib import Path

import pytest

mcp = pytest.importorskip("mcp")
from mcp import ClientSession  # noqa: E402
from mcp.client.stdio import StdioServerParameters, stdio_client  # noqa: E402

SERVER = str(Path(__file__).parent / "fixtures" / "sdk_mcp_server.py")


def test_sdk_client_and_server_through_the_gate(tmp_path):
    home = tmp_path / "home"; home.mkdir()
    (home / "policy.toml").write_text('[[rule]]\ntool = "read_file"\ndecision = "allow"\n')
    marker = tmp_path / "deleted"
    env = {**os.environ, "DEADSTOP_HOME": str(home), "SDK_MARKER": str(marker)}
    deadstop = shutil.which("deadstop", path=str(Path(sys.executable).parent)) or "deadstop"

    async def run():
        params = StdioServerParameters(command=deadstop, args=["wrap", "--", sys.executable, SERVER], env=env)
        async with stdio_client(params) as (r, w):
            async with ClientSession(r, w) as s:
                await s.initialize()
                names = [t.name for t in (await s.list_tools()).tools]
                ok = await s.call_tool("read_file", {"path": "notes.txt"})
                blocked = await s.call_tool("delete_file", {"path": "/important"})
                return names, ok, blocked

    names, ok, blocked = asyncio.run(asyncio.wait_for(run(), 60))
    assert set(names) == {"read_file", "delete_file"}
    assert not ok.is_error and "contents of notes.txt" in ok.content[0].text
    assert blocked.is_error and "blocked" in blocked.content[0].text
    assert not marker.exists()
    events = [json.loads(l)["event"] for l in (home / "journal.jsonl").read_text().splitlines()]
    assert events == ["INTENT", "RESULT", "DENIED"]
