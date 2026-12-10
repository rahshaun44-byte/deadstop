"""Tests for `deadstop doctor` misconfiguration and fail-closed readiness checks."""
import json
import os
import stat
from pathlib import Path

from deadstop.cli import main
from deadstop.doctor import run_doctor


def _write_policy(path: Path, body: str = 'default = "deny"\n') -> Path:
    path.write_text(body, encoding="utf-8")
    return path


def _make_fake_deadstop(path: Path) -> Path:
    path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def test_doctor_passes_with_valid_policy_journal_and_claude_hook(tmp_path):
    policy = _write_policy(tmp_path / "policy.toml", '''
default = "deny"
[[rule]]
tool = "search_issues"
decision = "allow"
''')
    fake_bin = _make_fake_deadstop(tmp_path / "deadstop")
    settings = tmp_path / "settings.json"
    settings.write_text(json.dumps({
        "hooks": {
            "PreToolUse": [{
                "matcher": "*",
                "hooks": [{
                    "type": "command",
                    "command": f"{fake_bin} --policy {policy} hook",
                    "onFailure": "block",
                }],
            }]
        }
    }), encoding="utf-8")

    checks = run_doctor(policy_path=policy, home=tmp_path, claude_settings=settings)
    assert all(c.status == "PASS" for c in checks), checks


def test_doctor_flags_missing_and_invalid_policy(tmp_path):
    missing = run_doctor(policy_path=tmp_path / "nope.toml", home=tmp_path, claude_settings=None)
    assert any(c.status == "FAIL" and c.name == "policy" for c in missing)

    bad = _write_policy(tmp_path / "bad.toml", 'default = "allow"\n')
    invalid = run_doctor(policy_path=bad, home=tmp_path, claude_settings=None)
    assert any(c.status == "FAIL" and c.name == "policy" for c in invalid)


def test_doctor_warns_on_blanket_bash_allow(tmp_path):
    policy = _write_policy(tmp_path / "policy.toml", '''
default = "deny"
[[rule]]
tool = "Bash"
decision = "allow"
''')
    checks = run_doctor(policy_path=policy, home=tmp_path, claude_settings=None)
    assert any(c.status == "WARN" and c.name == "policy-shell" for c in checks)


def test_doctor_flags_missing_onFailure_block_and_broken_hook_path(tmp_path):
    policy = _write_policy(tmp_path / "policy.toml")
    settings = tmp_path / "settings.json"
    settings.write_text(json.dumps({
        "hooks": {
            "PreToolUse": [{
                "matcher": "*",
                "hooks": [{
                    "type": "command",
                    "command": "/no/such/path/deadstop hook",
                }],
            }]
        }
    }), encoding="utf-8")

    checks = run_doctor(policy_path=policy, home=tmp_path, claude_settings=settings)
    names_failed = {c.name for c in checks if c.status == "FAIL"}
    assert "claude-hook-bin" in names_failed
    assert "claude-hook-onFailure" in names_failed


def test_doctor_flags_corrupt_journal(tmp_path):
    policy = _write_policy(tmp_path / "policy.toml")
    (tmp_path / "journal.jsonl").write_text("corrupt line\n", encoding="utf-8")
    checks = run_doctor(policy_path=policy, home=tmp_path, claude_settings=None)
    assert any(c.status == "FAIL" and c.name == "journal" for c in checks)


def test_doctor_cli_exit_codes(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("DEADSTOP_HOME", str(tmp_path))
    policy = _write_policy(tmp_path / "policy.toml")
    fake_bin = _make_fake_deadstop(tmp_path / "deadstop")
    settings = tmp_path / "settings.json"
    settings.write_text(json.dumps({
        "hooks": {
            "PreToolUse": [{
                "hooks": [{
                    "command": f"{fake_bin} hook",
                    "onFailure": "block",
                }]
            }]
        }
    }), encoding="utf-8")

    rc_ok = main(["--policy", str(policy), "doctor", "--claude-settings", str(settings)])
    assert rc_ok == 0
    assert "PASS  policy" in capsys.readouterr().out

    rc_fail = main(["--policy", str(tmp_path / "missing.toml"), "doctor", "--claude-settings", str(settings)])
    assert rc_fail == 1
    assert "FAIL  policy" in capsys.readouterr().out


def test_usage_text_documents_policy_as_a_global_option(tmp_path):
    """Every usage line that mentions --policy must use a form the parser accepts."""
    import os
    import re
    import subprocess
    import sys
    from deadstop import cli

    policy = tmp_path / "policy.toml"
    policy.write_text('default = "deny"\n')
    env = {**os.environ, "DEADSTOP_HOME": str(tmp_path / "home")}
    lines = [l.strip() for l in cli.__doc__.splitlines() if l.strip().startswith("deadstop") and "--policy" in l]
    assert lines, "usage text no longer documents --policy"
    for line in lines:
        usage = re.split(r"\s{2,}", line)[0]  # drop the right-hand description column
        assert usage.startswith("deadstop [--policy FILE] "), f"--policy is global: {usage}"
        sub = usage.split()[3]
        if sub not in ("check", "doctor"):  # wrap would start a server
            continue
        argv = [sys.executable, "-m", "deadstop.cli", "--policy", str(policy), sub]
        if sub == "check":
            argv.append("Read")
        r = subprocess.run(argv, capture_output=True, text=True, env=env)
        assert "unrecognized arguments" not in r.stderr, (usage, r.stderr)


def test_help_shows_the_full_usage_list():
    import subprocess
    import sys
    from deadstop import cli

    r = subprocess.run([sys.executable, "-m", "deadstop.cli", "--help"], capture_output=True, text=True)
    assert r.returncode == 0
    for line in cli.__doc__.splitlines():
        if line.strip().startswith("deadstop "):
            assert line.strip() in r.stdout, f"missing from --help: {line.strip()}"
    assert "--policy is a global option" in r.stdout
