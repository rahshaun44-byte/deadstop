"""Unicode canonical normalization: deny and hold rules fold NFC/NFD, allow rules do not.

ChalkBadger finding (private, 2026-12-23): on macOS APFS, composed (NFC) and decomposed (NFD)
spellings refer to the same file. Claude Code sends hook paths in NFC, so a deny rule pasted in
NFD (e.g. from Finder or ls) failed to match and fell through to the workspace allow.
Restrictive rules now compare canonical caseless NFC keys; allow rules stay exact, because
widening an allow could admit a different file on a byte-exact disk (Linux).
"""
import io
import json
import unicodedata

import pytest

from deadstop.gate import Gate
from deadstop.hook import run as hook_run
from deadstop.policy import Decision, Policy

SECRET_NFC = "notes/caf\u00e9-secret.txt"
SECRET_NFD = "notes/cafe\u0301-secret.txt"
PUBLIC_NFC = "notes/caf\u00e9-public.txt"

assert SECRET_NFC != SECRET_NFD
assert unicodedata.normalize("NFC", SECRET_NFD) == SECRET_NFC


def _paths_deny_then_allow(ws, deny_pattern):
    return Policy.from_toml(
        f'default = "deny"\n'
        f'workspace = "{ws}"\n'
        f'[[rule]]\n'
        f'tool = "*"\n'
        f'paths = {{ file_path = "{deny_pattern}" }}\n'
        f'decision = "deny"\n'
        f'[[rule]]\n'
        f'tool = "Read"\n'
        f'paths = {{ file_path = "*" }}\n'
        f'decision = "allow"\n'
    )


@pytest.mark.parametrize(
    "rule_pat,call_rel",
    [
        (SECRET_NFC, SECRET_NFD),
        (SECRET_NFD, SECRET_NFC),
        (SECRET_NFC, SECRET_NFC),
        (SECRET_NFD, SECRET_NFD),
    ],
    ids=["nfc-rule_nfd-call", "nfd-rule_nfc-call", "nfc-rule_nfc-call", "nfd-rule_nfd-call"],
)
def test_paths_deny_blocks_both_nfc_and_nfd(tmp_path, rule_pat, call_rel):
    p = _paths_deny_then_allow(tmp_path, rule_pat)
    assert p.decide("Read", {"file_path": call_rel}).decision is Decision.DENY
    assert p.decide("Read", {"file_path": f"{tmp_path}/{call_rel}"}).decision is Decision.DENY
    assert p.decide("Read", {"file_path": PUBLIC_NFC}).decision is Decision.ALLOW


def test_args_globs_and_tool_fold_nfc_nfd_for_deny_and_hold():
    policy = Policy.from_toml(
        'default = "deny"\n'
        '[[rule]]\n'
        'tool = "caf\u00e9_delete"\n'
        'decision = "deny"\n'
        '[[rule]]\n'
        'tool = "read_args"\n'
        f'args = {{ path = "{SECRET_NFD}" }}\n'
        'decision = "deny"\n'
        '[[rule]]\n'
        'tool = "Glob"\n'
        'globs = { pattern = "*caf\u00e9-secret*" }\n'
        'decision = "deny"\n'
        '[[rule]]\n'
        'tool = "run"\n'
        'args = { cmd = "cat *cafe\u0301*" }\n'
        'decision = "hold"\n'
        '[[rule]]\n'
        'tool = "*"\n'
        'decision = "allow"\n'
    )
    assert policy.decide("cafe\u0301_delete", {}).decision is Decision.DENY
    assert policy.decide("read_args", {"path": SECRET_NFC}).decision is Decision.DENY
    assert policy.decide("Glob", {"pattern": "notes/cafe\u0301-secret.txt"}).decision is Decision.DENY
    assert policy.decide("run", {"cmd": "cat notes/caf\u00e9-secret.txt"}).decision is Decision.HOLD
    assert policy.decide("read_args", {"path": PUBLIC_NFC}).decision is Decision.ALLOW
    assert policy.decide("Glob", {"pattern": "notes/caf\u00e9-public.txt"}).decision is Decision.ALLOW
    assert policy.decide("run", {"cmd": "cat notes/public.txt"}).decision is Decision.ALLOW


def test_combined_case_and_unicode_normalization(tmp_path):
    p_nfc = _paths_deny_then_allow(tmp_path, "notes/CAF\u00c9-SECRET.TXT")
    assert p_nfc.decide("Read", {"file_path": "notes/cafe\u0301-secret.txt"}).decision is Decision.DENY

    p_nfd = _paths_deny_then_allow(tmp_path, "notes/CAFE\u0301-SECRET.TXT")
    assert p_nfd.decide("Read", {"file_path": "notes/caf\u00e9-secret.txt"}).decision is Decision.DENY


@pytest.mark.parametrize(
    "rule_name,call_name",
    [
        ("notes/e\u0323\u0301.txt", "notes/e\u0301\u0323.txt"),
        ("notes/\u1ebf.txt", "notes/e\u0302\u0301.txt"),
        ("notes/\u0390.txt", "notes/\u03b9\u0308\u0301.txt"),
    ],
    ids=["combining-order", "vietnamese-e-circumflex-acute", "greek-iota-dialytika-tonos"],
)
def test_canonical_reordering_and_casefold_decomposing_codepoints(tmp_path, rule_name, call_name):
    p = _paths_deny_then_allow(tmp_path, rule_name)
    assert p.decide("Read", {"file_path": call_name}).decision is Decision.DENY
    p_rev = _paths_deny_then_allow(tmp_path, call_name)
    assert p_rev.decide("Read", {"file_path": rule_name}).decision is Decision.DENY


def test_non_ascii_workspace_prefix_mismatch_still_denied(tmp_path):
    ws_nfd = tmp_path / "cafe\u0301_ws"
    ws_nfd.mkdir()
    ws_nfc_str = f"{tmp_path}/caf\u00e9_ws"
    p = Policy.from_toml(
        f'default = "deny"\n'
        f'workspace = "{ws_nfd}"\n'
        f'[[rule]]\n'
        f'tool = "Read"\n'
        f'paths = {{ file_path = "notes/secret.txt" }}\n'
        f'decision = "deny"\n'
        f'[[rule]]\n'
        f'tool = "Read"\n'
        f'decision = "allow"\n'
    )
    assert p.decide("Read", {"file_path": f"{ws_nfc_str}/notes/secret.txt"}).decision is Decision.DENY


def test_allow_rules_stay_exact_on_unicode_form(tmp_path):
    p_nfc = Policy.from_toml(
        f'default = "deny"\n'
        f'workspace = "{tmp_path}"\n'
        f'[[rule]]\n'
        f'tool = "Read"\n'
        f'paths = {{ file_path = "{SECRET_NFC}" }}\n'
        f'decision = "allow"\n'
    )
    assert p_nfc.decide("Read", {"file_path": SECRET_NFC}).decision is Decision.ALLOW
    assert p_nfc.decide("Read", {"file_path": SECRET_NFD}).decision is Decision.DENY

    p_nfd = Policy.from_toml(
        f'default = "deny"\n'
        f'workspace = "{tmp_path}"\n'
        f'[[rule]]\n'
        f'tool = "Read"\n'
        f'paths = {{ file_path = "{SECRET_NFD}" }}\n'
        f'decision = "allow"\n'
    )
    assert p_nfd.decide("Read", {"file_path": SECRET_NFD}).decision is Decision.ALLOW
    assert p_nfd.decide("Read", {"file_path": SECRET_NFC}).decision is Decision.DENY

    ws_nfd = tmp_path / "cafe\u0301_ws"
    ws_nfd.mkdir()
    ws_nfc_str = f"{tmp_path}/caf\u00e9_ws"
    p_ws = Policy.from_toml(
        f'default = "deny"\n'
        f'workspace = "{ws_nfd}"\n'
        f'[[rule]]\n'
        f'tool = "Read"\n'
        f'paths = {{ file_path = "notes/*" }}\n'
        f'decision = "allow"\n'
    )
    assert p_ws.decide("Read", {"file_path": f"{ws_nfc_str}/notes/a.txt"}).decision is Decision.DENY


def _run_pre_hook(policy: Policy, home, file_path: str, tid: str) -> int:
    event = {
        "session_id": "s",
        "hook_event_name": "PreToolUse",
        "tool_name": "Read",
        "tool_input": {"file_path": file_path},
        "tool_use_id": tid,
        "cwd": "/",
    }
    return hook_run(lambda: Gate(policy, home=home), stdin=io.StringIO(json.dumps(event)))


def test_hook_pretooluse_blocks_unicode_mismatched_deny_rules(tmp_path):
    ws = tmp_path / "ws"
    (ws / "notes").mkdir(parents=True)
    home = tmp_path / "state"

    p_nfd_rule = _paths_deny_then_allow(ws, SECRET_NFD)
    assert _run_pre_hook(p_nfd_rule, home, f"{ws}/{SECRET_NFC}", "toolu_1") == 2
    assert _run_pre_hook(p_nfd_rule, home, f"{ws}/{PUBLIC_NFC}", "toolu_2") == 0

    p_nfc_rule = _paths_deny_then_allow(ws, SECRET_NFC)
    assert _run_pre_hook(p_nfc_rule, home, f"{ws}/{SECRET_NFD}", "toolu_3") == 2
