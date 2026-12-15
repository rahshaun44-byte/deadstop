"""Letter case: deny and hold rules ignore it, allow rules do not.

ChalkBadger finding (private, 2026-12-15): on a case-insensitive disk (macOS, Windows default),
Read .ENV opens the real .env, but `.env*` was matched letter by letter, so the call was allowed.
Restrictive rules now match whatever the letter case; allow rules stay exact, because widening an
allow could let through a different file on a case-sensitive disk.
"""
from pathlib import Path

import pytest

from deadstop.policy import Decision, Policy

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = ROOT / "examples" / "claude-code" / "policy.toml"


def _load(path, ws):
    return Policy.from_toml(path.read_text().replace("/home/me/project", str(ws)))


@pytest.mark.parametrize("src", [EXAMPLE], ids=["example"])
@pytest.mark.parametrize("name", [
    ".env", ".ENV", ".Env.local", "ID_RSA", "Id_Ed25519.pub", "sub/.ENV", "sub/ID_RSA",
    "SERVER.PEM", "tls.Key", ".SSH/config", "Credentials.JSON", ".AWS/credentials",
])
@pytest.mark.parametrize("tool,arg", [("Read", "file_path"), ("Edit", "file_path"), ("Grep", "path")])
def test_secret_names_in_any_letter_case_are_denied(src, name, tool, arg, tmp_path):
    p = _load(src, tmp_path)
    assert p.decide(tool, {arg: str(tmp_path / name)}).decision is Decision.DENY


RESTRICT_THEN_ALLOW = """
default = "deny"
[[rule]]
tool = "*"
args = { path = "*.secret" }
decision = "deny"
[[rule]]
tool = "delete_*"
decision = "deny"
[[rule]]
tool = "run"
args = { cmd = "rm *" }
decision = "hold"
[[rule]]
tool = "*"
decision = "allow"
"""


def test_deny_rules_ignore_letter_case_in_arguments_and_tool_names():
    p = Policy.from_toml(RESTRICT_THEN_ALLOW)
    assert p.decide("read", {"path": "a.SECRET"}).decision is Decision.DENY
    assert p.decide("read", {"path": "a.Secret"}).decision is Decision.DENY
    assert p.decide("DELETE_all", {}).decision is Decision.DENY
    assert p.decide("read", {"path": "a.txt"}).decision is Decision.ALLOW  # control


def test_hold_rules_ignore_letter_case():
    p = Policy.from_toml(RESTRICT_THEN_ALLOW)
    assert p.decide("RUN", {"cmd": "RM -rf x"}).decision is Decision.HOLD
    assert p.decide("run", {"cmd": "ls"}).decision is Decision.ALLOW  # control


ALLOW_ONLY = """
default = "deny"
[[rule]]
tool = "write"
args = { path = "notes/*" }
decision = "allow"
"""


def test_allow_rules_stay_exact_about_letter_case():
    p = Policy.from_toml(ALLOW_ONLY)
    assert p.decide("write", {"path": "notes/a"}).decision is Decision.ALLOW
    assert p.decide("write", {"path": "NOTES/a"}).decision is Decision.DENY
    assert p.decide("Write", {"path": "notes/a"}).decision is Decision.DENY
