"""Example Claude Code policy vs Claude Code 2.1.347 (ChalkBadger hook testing, 2026-12-15).

Glob is sent without `path`, and the example required one, so Glob could not be used. ToolSearch
was not named, so deferred tools could not load. TodoWrite no longer exists. All failed safe.
"""
from pathlib import Path

import pytest

from deadstop.policy import Decision, Policy

EXAMPLE = Path(__file__).resolve().parent.parent / "examples" / "claude-code" / "policy.toml"
A, D = Decision.ALLOW, Decision.DENY


@pytest.fixture
def ws(tmp_path):
    w = tmp_path / "project"
    (w / "src").mkdir(parents=True)
    return w


@pytest.fixture
def d(ws):
    p = Policy.from_toml(EXAMPLE.read_text().replace("/home/me/project", str(ws)))
    return lambda tool, **args: p.decide(tool, args).decision


def test_glob_without_path_is_allowed_for_relative_patterns(d):
    assert d("Glob", pattern="*.py") is A
    assert d("Glob", pattern="src/**/*.ts") is A
    assert d("Glob", pattern="src/**/*.{ts,tsx}") is A
    assert d("Glob", pattern="[a-z]*.py") is A
    assert d("Glob", pattern="file[0-9].txt") is A
    assert d("Glob", pattern="..hidden") is A
    assert d("Glob", pattern="[[:alpha:]]*.py") is A
    assert d("Glob", pattern="src/[[:digit:]][[:alnum:]]*.md") is A


@pytest.mark.parametrize("pattern", [
    "/etc/*", "~/.ssh/*", "../*", "src/../../*", "**/../../*",
    "{/etc/passwd,x}", "{/tmp/.env,x}", "[/]etc/*",
    "{a,{/etc/passwd,b}}", "{,}/etc/passwd", "[~]/.ssh/*",
    "[!a]etc/*", "[^a]etc/*", "{.,.}./etc/*", "[.][.]/etc/*",
    "[!a][!a]/etc/*", "[.-0][.-0]/etc/*", "{.../}/etc/*",
    "\\/etc/passwd", "\\~/.ssh/*", "{/etc/passwd", "[abc",
    "[[:punct:]]etc/passwd", "[[:graph:]]etc/*", "[![:alpha:]]etc/*", "[[=/=]]etc/*",
    "[[.~.]]/.ssh/*", "[[:bogus:]]x", "[[:alpha:]", "[[:punct:]][[:punct:]]/etc/*",
    "@(/etc/passwd|x)", "+(/etc|x)/passwd", "!(x)/etc/*", "*(/etc)/passwd", "?(/etc)/passwd",
    "{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}",
])
def test_glob_without_path_cannot_leave_the_working_directory(d, pattern):
    assert d("Glob", pattern=pattern) is D


def test_glob_with_a_path_must_stay_inside_the_workspace(d, ws, tmp_path):
    assert d("Glob", pattern="*.py", path=str(ws / "src")) is A
    assert d("Glob", pattern="src/**/*.{ts,tsx}", path=str(ws)) is A
    assert d("Glob", pattern="{/etc/passwd,x}", path=str(ws / "src")) is D
    assert d("Glob", pattern="[/]etc/*", path=str(ws / "src")) is D
    assert d("Glob", pattern="../*", path=str(ws / "src")) is D
    assert d("Glob", pattern="*.py", path=str(tmp_path)) is D
    assert d("Glob", pattern="*", path="/etc") is D
    assert d("Glob", pattern="*", path=str(ws / ".ssh")) is D


def test_toolsearch_is_allowed_so_deferred_tools_can_load(d):
    assert d("ToolSearch", query="select:NotebookEdit", max_results=5) is A


def test_example_no_longer_names_todowrite():
    assert "TodoWrite" not in EXAMPLE.read_text()
