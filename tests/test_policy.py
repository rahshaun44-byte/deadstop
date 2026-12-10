"""Policy: default deny, globs, argument constraints, OPA fail-closed, loopback only. Claims rows 1-2."""
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from deadstop.policy import Decision, Policy, PolicyError

RULES = """
default = "deny"
[[rule]]
tool = "read_*"
decision = "allow"
[[rule]]
tool = "write_file"
args = { path = "/work/*" }
decision = "allow"
[[rule]]
tool = "run_shell"
decision = "hold"
"""


def test_unlisted_call_is_blocked():
    p = Policy.from_toml(RULES)
    assert p.decide("delete_everything", {}).decision is Decision.DENY
    assert Policy().decide("read_file", {}).decision is Decision.DENY  # no policy: deny all


def test_globs_args_and_first_match():
    p = Policy.from_toml(RULES)
    assert p.decide("read_file", {"path": "/etc/shadow"}).decision is Decision.ALLOW
    assert p.decide("write_file", {"path": "/work/a.txt"}).decision is Decision.ALLOW
    assert p.decide("write_file", {"path": "/etc/passwd"}).decision is Decision.DENY
    assert p.decide("write_file", {"path": ["/work/a"]}).decision is Decision.DENY  # non-string never matches
    assert p.decide("write_file", {}).decision is Decision.DENY
    assert p.decide("run_shell", {"cmd": "ls"}).decision is Decision.HOLD


@pytest.mark.parametrize("bad", ['default = "allow"', '[[rule]]\ntool = "x"\ndecision = "maybe"',
                                 '[[rule]]\ndecision = "allow"', "not toml [", 
                                 '[opa]\nurl = "http://10.0.0.5:8181/x"', '[opa]\nurl = "http://opa.example.com/x"',
                                 '[opa]\nurl = "file:///etc/passwd"'])
def test_invalid_policy_is_rejected(bad):
    with pytest.raises(PolicyError):
        Policy.from_toml(bad)


def _free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close(); return port


@pytest.fixture
def opa():
    answers = {}

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            out = answers.get(body["input"]["tool"], b"")
            self.send_response(200); self.end_headers(); self.wfile.write(out)

        def log_message(self, *a):
            pass
    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1], answers
    srv.shutdown()


def test_opa_decisions_and_garbage_denied(opa):
    port, answers = opa
    answers.update({"a": b'{"result": "allow"}', "h": b'{"result": {"decision": "hold"}}',
                    "w": b'{"result": "sure"}', "j": b"not json", "t": b'{"result": true}'})
    p = Policy.from_toml(f'[opa]\nurl = "http://127.0.0.1:{port}/v1/data/ag/decision"')
    assert p.decide("a").decision is Decision.ALLOW
    assert p.decide("h").decision is Decision.HOLD
    for tool in ("w", "j", "t", "unknown"):
        assert p.decide(tool).decision is Decision.DENY


def test_opa_down_blocks():
    p = Policy.from_toml(f'[opa]\nurl = "http://127.0.0.1:{_free_port()}/x"\ntimeout_s = 0.5')
    v = p.decide("read_file")
    assert v.decision is Decision.DENY and "fail-closed" in v.reason


def test_opa_ignores_http_proxy_for_loopback(opa, monkeypatch):
    port, answers = opa
    answers["a"] = b'{"result": "allow"}'
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:9")
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    p = Policy.from_toml(f'[opa]\nurl = "http://127.0.0.1:{port}/v1/data/ag/decision"')
    assert p.decide("a").decision is Decision.ALLOW
