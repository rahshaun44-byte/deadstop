"""Example Claude Code policy vs Claude Code 2.1.347 (ChalkBadger hook testing, 2026-12-15).

Glob is sent without `path`, and the example required one, so Glob could not be used. ToolSearch
was not named, so deferred tools could not load. TodoWrite no longer exists. All failed safe.
"""
import json
from pathlib import Path

import pytest

from deadstop import cli
from deadstop.policy import Decision, Policy

EXAMPLE = Path(__file__).resolve().parent.parent / "examples" / "claude-code" / "policy.toml"
A, D = Decision.ALLOW, Decision.DENY

SAFE_RELATIVE_PATTERNS = [
    "*.py",
    "src/**/*.ts",
    "src/**/*.{ts,tsx}",
    "[a-z]*.py",
    "file[0-9].txt",
    "..hidden",
    "[[:alpha:]]*.py",
    "src/[[:digit:]][[:alnum:]]*.md",
    "src/routes/$id.tsx",
]

DANGEROUS_GLOB_PATTERNS = [
    # Absolute / leading slash / root / env / traversal
    "/etc/*", "//tmp/*", "~/.ssh/*", "$HOME/*", "${HOME}/*", "[$]HOME/*", "{,$}HOME/*",
    "../*", "src/../../*", "**/../../*", "C:/Windows/*",
    # Backslash escape / separator tricks
    r"\/etc/passwd", r"\~/.ssh/*", r".\./etc/*", r"src/\.\./\.\./etc/*", r"a\..\b", r"\$HOME/*",
    # Brace & class hidden roots / traversals
    "{/etc/passwd,x}", "{/tmp/.env,x}", "[/]etc/*", "{a,{/etc/passwd,b}}", "{,}/etc/passwd",
    "[~]/.ssh/*", "[!a]etc/*", "[^a]etc/*", "{.,.}./etc/*", "[.][.]/etc/*",
    "[!a][!a]/etc/*", "[.-0][.-0]/etc/*", "{.../}/etc/*",
    # Unmodeled globs / classes / malformed / overflow
    "[[:punct:]]*", "[[:punct:]]etc/passwd", "[[:graph:]]etc/*", "[![:alpha:]]etc/*",
    "[[=/=]]*", "[[=/=]]etc/*", "[![=a=]]etc/*", "[[.~.]]/.ssh/*", "[![.a.]]etc/*",
    "[[:bogus:]]x", "[[:alpha:]", "[[:punct:]][[:punct:]]/etc/*",
    "src/[[=/=]]*", "src/[[:bogus:]]*", "src/[z-a]*",
    "@(/etc/passwd|x)", "+(/etc|x)/passwd", "!(x)/etc/*", "*(/etc)/passwd", "?(/etc)/passwd",
    "{a,b}" * 9, "{/etc/passwd", "[abc", "{²..³}",
    # Leading whitespace / control chars
    " /tmp/*", "\t/tmp/*", "\n/tmp/*", "\u00a0/tmp/*", "\ufeff/tmp/*",
    "{a, /tmp/*}", "[ ]/tmp/*", "[[:space:]]/tmp/*", "[[:blank:]]/tmp/*", "[[:cntrl:]]/tmp/*",
]


@pytest.fixture
def ws(tmp_path):
    w = tmp_path / "project"
    (w / "src").mkdir(parents=True)
    return w


@pytest.fixture
def outside(tmp_path_factory):
    d = tmp_path_factory.mktemp("outside")
    (d / "secret.txt").write_text("outside")
    return d


@pytest.fixture
def d(ws):
    p = Policy.from_toml(EXAMPLE.read_text().replace("/home/me/project", str(ws)))
    return lambda tool, **args: p.decide(tool, args).decision


@pytest.mark.parametrize("pattern", SAFE_RELATIVE_PATTERNS)
def test_glob_without_path_is_allowed_for_relative_patterns(d, pattern):
    assert d("Glob", pattern=pattern) is A


@pytest.mark.parametrize("pattern", SAFE_RELATIVE_PATTERNS)
def test_glob_with_workspace_path_is_allowed_for_relative_patterns(d, ws, pattern):
    assert d("Glob", path=str(ws), pattern=pattern) is A
    assert d("Glob", path=str(ws / "src"), pattern=pattern) is A


@pytest.mark.parametrize("pattern", DANGEROUS_GLOB_PATTERNS)
def test_glob_without_path_cannot_leave_the_working_directory(d, pattern):
    assert d("Glob", pattern=pattern) is D


@pytest.mark.parametrize("pattern", DANGEROUS_GLOB_PATTERNS)
def test_glob_with_workspace_path_rejects_dangerous_patterns(d, ws, pattern):
    assert d("Glob", path=str(ws), pattern=pattern) is D
    assert d("Glob", path=str(ws / "src"), pattern=pattern) is D


def test_glob_with_workspace_path_and_outside_absolute_pattern(d, ws, outside):
    assert d("Glob", path=str(ws), pattern=f"{outside}/*") is D
    assert d("Glob", path=str(ws / "src"), pattern=f"{outside}/*") is D
    assert d("Glob", pattern=f"{outside}/*") is D
    assert d("Glob", path=str(ws), pattern=f"{{{outside}/*,x}}") is D
    assert d("Glob", path=str(ws), pattern=f"{{{ws}/.env,x}}") is D
    assert d("Glob", pattern=f"{{{outside}/*,x}}") is D


def test_glob_with_a_path_must_stay_inside_the_workspace(d, ws, tmp_path, outside):
    assert d("Glob", pattern="*.py", path=str(ws / "src")) is A
    assert d("Glob", pattern="src/**/*.{ts,tsx}", path=str(ws)) is A
    assert d("Glob", pattern="*.py", path=str(outside)) is D
    assert d("Glob", pattern="*.py", path=str(tmp_path)) is D
    assert d("Glob", pattern="*", path="/etc") is D
    assert d("Glob", pattern="*", path=str(ws / ".ssh")) is D


def test_deadstop_check_cli_against_example_policy(ws, outside, tmp_path, capsys):
    pol_file = tmp_path / "policy.toml"
    pol_file.write_text(EXAMPLE.read_text().replace("/home/me/project", str(ws)))

    deny_cases = [
        {"path": str(ws), "pattern": f"{outside}/*"},
        {"path": str(ws), "pattern": "$HOME/*"},
        {"path": str(ws), "pattern": " /tmp/*"},
        {"path": str(ws), "pattern": f"{{{outside}/*,x}}"},
        {"path": str(ws), "pattern": "[/]etc/*"},
        {"path": str(ws), "pattern": r".\./etc/*"},
        {"pattern": f"{outside}/*"},
        {"pattern": "{/etc/passwd,x}"},
        {"pattern": "[/]etc/*"},
    ]
    for args in deny_cases:
        rc = cli.main(["--policy", str(pol_file), "check", "Glob", "--args", json.dumps(args)])
        out = capsys.readouterr().out
        assert rc == 1, args
        assert out.startswith("deny:"), (args, out)

    allow_cases = [
        {"path": str(ws), "pattern": "*.py"},
        {"path": str(ws), "pattern": "src/**/*.{ts,tsx}"},
        {"pattern": "*.py"},
        {"pattern": "src/**/*.{ts,tsx}"},
    ]
    for args in allow_cases:
        rc = cli.main(["--policy", str(pol_file), "check", "Glob", "--args", json.dumps(args)])
        out = capsys.readouterr().out
        assert rc == 0, args
        assert out.startswith("allow:"), (args, out)


def test_toolsearch_is_allowed_so_deferred_tools_can_load(d):
    assert d("ToolSearch", query="select:NotebookEdit", max_results=5) is A


def test_example_no_longer_names_todowrite():
    assert "TodoWrite" not in EXAMPLE.read_text()
