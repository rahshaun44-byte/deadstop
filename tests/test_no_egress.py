"""Claims row 7: Deadstop opens no connection off the machine.

Dynamic: during a full proxy run (allow, deny, hold) plus an OPA-backed decision, any socket
connect to a non-loopback address fails the test. Static: only policy.py may import networking."""
import ipaddress
import json
import socket
from pathlib import Path

import pytest

import deadstop
from deadstop.gate import Gate
from deadstop.policy import Policy


@pytest.fixture
def no_egress(monkeypatch):
    attempts = []
    real = socket.socket.connect

    def guarded(self, address):
        host = address[0] if isinstance(address, tuple) else None
        if host is not None:
            try:
                loop = host == "localhost" or ipaddress.ip_address(host).is_loopback
            except ValueError:
                loop = False
            if not loop:
                attempts.append(address)
                raise AssertionError(f"egress attempted to {address}")
        return real(self, address)
    monkeypatch.setattr(socket.socket, "connect", guarded)
    return attempts


def test_proxy_run_makes_no_external_connections(tmp_path, no_egress):
    from tests.test_proxy import POLICY, _call, _run
    gate = Gate(POLICY, tmp_path / "home")
    _run(tmp_path, gate, [_call(1, "read_file", path="a"), _call(2, "nope"), _call(3, "run_shell", cmd="x")])
    p = Policy.from_toml('[opa]\nurl = "http://127.0.0.1:9/x"\ntimeout_s = 0.3')  # loopback, nothing listening
    assert p.decide("read_file").decision.value == "deny"
    assert no_egress == []


def test_only_policy_module_imports_networking():
    src = Path(deadstop.__file__).parent
    for f in src.glob("*.py"):
        text = f.read_text()
        uses_net = any(s in text for s in ("import socket", "urllib.request", "http.client", "import requests"))
        assert not uses_net or f.name == "policy.py", f"{f.name} imports networking"
