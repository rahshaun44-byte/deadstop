"""Path arguments: text globs must not be bypassed with `..`; `paths` rules resolve and confine."""
import os
import time

import pytest

from deadstop.policy import MAX_PATH_BYTES, Decision, Policy, PolicyError

TRAVERSALS = ["notes/../../../.ssh/id_ed25519", "notes/../secret", "notes/..", "notes/a/../../x",
              "notes/x\x00.txt"]


@pytest.mark.parametrize("value", TRAVERSALS)
def test_text_glob_allow_rule_rejects_dotdot_and_nul(value):
    p = Policy.from_toml('[[rule]]\ntool = "read_file"\nargs = { path = "notes/*" }\ndecision = "allow"\n')
    assert p.decide("read_file", {"path": value}).decision is Decision.DENY


def test_text_glob_hold_rule_rejects_dotdot():
    p = Policy.from_toml('[[rule]]\ntool = "run"\nargs = { cmd = "make *" }\ndecision = "hold"\n')
    assert p.decide("run", {"cmd": "make ../../x"}).decision is Decision.DENY
    assert p.decide("run", {"cmd": "make test"}).decision is Decision.HOLD


def test_text_glob_legitimate_values_still_allowed():
    p = Policy.from_toml('[[rule]]\ntool = "read_file"\nargs = { path = "notes/*" }\ndecision = "allow"\n')
    for ok in ("notes/plan.txt", "notes/sub/plan.txt", "notes/..hidden", "notes/a..b"):
        assert p.decide("read_file", {"path": ok}).decision is Decision.ALLOW, ok


def test_text_glob_deny_rule_still_matches_dotdot():
    p = Policy.from_toml('[[rule]]\ntool = "run"\nargs = { cmd = "*..*" }\ndecision = "deny"\n'
                         '[[rule]]\ntool = "run"\ndecision = "allow"\n')
    assert p.decide("run", {"cmd": "cat ../x"}).decision is Decision.DENY


@pytest.fixture
def ws(tmp_path):
    w = tmp_path / "ws"
    (w / "notes").mkdir(parents=True)
    (w / "notes" / "plan.txt").write_text("x")
    (w / "secrets").mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "key").write_text("k")
    os.symlink(outside / "key", w / "notes" / "link_out")
    os.symlink(w / "notes" / "plan.txt", w / "notes" / "link_in")
    return w


def _paths_policy(ws, extra=""):
    return Policy.from_toml(f'workspace = "{ws}"\n{extra}'
                            '[[rule]]\ntool = "read_file"\npaths = { path = "notes/*" }\ndecision = "allow"\n')


@pytest.mark.parametrize("value", ["notes/plan.txt", "notes/./plan.txt", "./notes/plan.txt",
                                   "notes//plan.txt", "notes/new_file.txt", "notes/link_in"])
def test_paths_rule_allows_inside(ws, value):
    assert _paths_policy(ws).decide("read_file", {"path": value}).decision is Decision.ALLOW


def test_paths_rule_allows_absolute_inside(ws):
    assert _paths_policy(ws).decide("read_file", {"path": str(ws / "notes/plan.txt")}).decision is Decision.ALLOW


@pytest.mark.parametrize("value", ["notes/../secrets/k", "../outside/key", "notes/../../outside/key",
                                   "/etc/passwd", "~/.ssh/id_ed25519", "notes/link_out", "notes/x\x00",
                                   "notes", "", "secrets/k"])
def test_paths_rule_denies_outside_or_unmatched(ws, value):
    assert _paths_policy(ws).decide("read_file", {"path": value}).decision is Decision.DENY


def test_paths_rule_non_string_or_missing_denied(ws):
    p = _paths_policy(ws)
    assert p.decide("read_file", {"path": ["notes/plan.txt"]}).decision is Decision.DENY
    assert p.decide("read_file", {}).decision is Decision.DENY


def test_paths_deny_rule_sees_through_traversal(ws):
    p = Policy.from_toml(f'workspace = "{ws}"\n'
                         '[[rule]]\ntool = "read_file"\npaths = { path = "secrets/*" }\ndecision = "deny"\n'
                         '[[rule]]\ntool = "read_file"\ndecision = "allow"\n')
    assert p.decide("read_file", {"path": "notes/../secrets/k"}).decision is Decision.DENY


@pytest.mark.parametrize("bad", [
    '[[rule]]\ntool = "r"\npaths = { path = "*" }\ndecision = "allow"\n',                     # no workspace
    'workspace = "relative/dir"\n[[rule]]\ntool = "r"\npaths = { path = "*" }\ndecision = "allow"\n',
    'workspace = "/tmp"\n[[rule]]\ntool = "r"\npaths = { path = 3 }\ndecision = "allow"\n',
    'workspace = "/tmp"\n[[rule]]\ntool = "r"\npaths = { path = "/abs/*" }\ndecision = "allow"\n',
    'workspace = "/tmp"\n[[rule]]\ntool = "r"\npaths = { path = "../*" }\ndecision = "allow"\n',
])
def test_invalid_paths_config_rejected(bad):
    with pytest.raises(PolicyError):
        Policy.from_toml(bad)


def test_pattern_list_matches_any(ws):
    p = Policy.from_toml(f'workspace = "{ws}"\n'
                         '[[rule]]\ntool = "read_file"\npaths = { path = ["secrets/*", "*.pem"] }\n'
                         'decision = "deny"\n'
                         '[[rule]]\ntool = "read_file"\nargs = { mode = ["r", "rb"] }\ndecision = "allow"\n')
    assert p.decide("read_file", {"path": "secrets/k", "mode": "r"}).decision is Decision.DENY
    assert p.decide("read_file", {"path": "notes/a.pem", "mode": "r"}).decision is Decision.DENY
    assert p.decide("read_file", {"path": "notes/plan.txt", "mode": "rb"}).decision is Decision.ALLOW
    assert p.decide("read_file", {"path": "notes/plan.txt", "mode": "w"}).decision is Decision.DENY


@pytest.mark.parametrize("bad", [
    'workspace = "/tmp"\n[[rule]]\ntool = "r"\npaths = { path = [] }\ndecision = "allow"\n',
    'workspace = "/tmp"\n[[rule]]\ntool = "r"\npaths = { path = ["ok/*", 3] }\ndecision = "allow"\n',
    'workspace = "/tmp"\n[[rule]]\ntool = "r"\npaths = { path = ["ok/*", "/abs/*"] }\ndecision = "allow"\n',
    '[[rule]]\ntool = "r"\nargs = { cmd = [] }\ndecision = "allow"\n',
])
def test_invalid_pattern_lists_rejected(bad):
    with pytest.raises(PolicyError):
        Policy.from_toml(bad)


def test_overlong_path_refused_fast(ws):
    p = _paths_policy(ws)
    p_many = "a/" * 500062 + "b"
    p_flat = "notes/" + "a" * MAX_PATH_BYTES
    t0 = time.perf_counter()
    assert p.decide("read_file", {"path": p_many}).decision is Decision.DENY
    elapsed = time.perf_counter() - t0
    assert elapsed < 0.5
    assert p.decide("read_file", {"path": p_flat}).decision is Decision.DENY


def test_overlong_path_does_not_bypass_paths_deny_rule(ws):
    p = Policy.from_toml(f'workspace = "{ws}"\n'
                         '[[rule]]\ntool = "read_file"\npaths = { path = "secrets/*" }\ndecision = "deny"\n'
                         '[[rule]]\ntool = "read_file"\ndecision = "allow"\n')
    assert p.decide("read_file", {"path": "./" * 3000 + "secrets/k"}).decision is Decision.DENY


def test_overlong_utf8_path_refused(ws):
    p = _paths_policy(ws)
    value = "notes/" + "é" * 2100
    assert len(value) <= MAX_PATH_BYTES
    assert len(value.encode("utf-8")) > MAX_PATH_BYTES
    assert p.decide("read_file", {"path": value}).decision is Decision.DENY
