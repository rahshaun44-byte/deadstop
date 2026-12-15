"""Fail-closed policy decisions for agent tool calls.

Three outcomes: ALLOW (run it, journaled first), HOLD (needs a single-use human approval), DENY.
Anything the policy does not mention is denied.

A policy is a TOML file:

    default = "deny"            # only "deny" is accepted: there is no allow-by-default mode

    [[rule]]
    tool = "read_*"             # glob on the tool name
    decision = "allow"

    [[rule]]
    tool = "write_file"
    args = { path = "/home/me/project/*" }   # every listed argument must match its glob
                                             # (a list of globs matches if any one does)
    decision = "allow"

    [[rule]]
    tool = "run_shell"
    decision = "hold"

    workspace = "/home/me/project"              # needed by `paths` rules; absolute

    [[rule]]
    tool = "read_file"
    paths = { path = "notes/*" }   # the argument is a filesystem path: resolved against workspace
    decision = "allow"

    [opa]                       # optional: ask a local OPA instead of the rules above
    url = "http://127.0.0.1:8181/v1/data/deadstop/decision"

`args` patterns match the argument *text*. For allow and hold rules, a value containing a `..`
path segment or a NUL byte never matches, so `notes/*` cannot be satisfied by `notes/../secret`.
`paths` patterns treat the argument as a filesystem path: it is joined to `workspace` (absolute
values are taken as given), symlinks that exist now are followed, and the rule matches only if the
result lies inside the workspace and its workspace-relative path matches the glob (`*` may cross
`/`). This is a check on the name at decision time: the server opens the file later, so a symlink
swapped in between is not caught here (see THREAT_MODEL.md).

Letter case: deny and hold rules ignore it (tool names, `args` and `paths`), so `.env*` also
catches `.ENV`, which is the same file on a case-insensitive disk (macOS, Windows default).
Allow rules match case exactly: widening an allow could admit a different file on a
case-sensitive disk. Neither change can turn a decision into a less restrictive one.

First matching rule wins. With [opa], the rules are not consulted; OPA must answer
{"result": "allow" | "hold" | "deny"} (or {"result": {"decision": ...}}). If OPA is unreachable,
slow, or answers anything else, the call is denied. OPA must be on loopback: Deadstop sends
nothing off the machine.
"""

from __future__ import annotations

import enum
import fnmatch
import ipaddress
import json
import os
import posixpath
import tomllib
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Optional


class Decision(str, enum.Enum):
    ALLOW = "allow"
    HOLD = "hold"
    DENY = "deny"


@dataclass(frozen=True)
class Verdict:
    decision: Decision
    reason: str


class PolicyError(ValueError):
    """The policy file is invalid. Callers must treat this as DENY for everything."""


def _has_dotdot_or_nul(value: str) -> bool:
    return "\x00" in value or ".." in value.replace("\\", "/").split("/")


def _glob(value: str, pattern: str, fold: bool) -> bool:
    """fnmatch without the platform's case rules: exact, or ignoring letter case when ``fold``."""
    if fold:
        return fnmatch.fnmatchcase(value.casefold(), pattern.casefold())
    return fnmatch.fnmatchcase(value, pattern)


def _confined(value: str, workspace: str) -> Optional[str]:
    """Workspace-relative path of ``value`` after resolving it, or None if it escapes or is bad."""
    if "\x00" in value or not value:
        return None
    real = os.path.realpath(os.path.join(workspace, value))
    if real != workspace and not real.startswith(workspace.rstrip("/") + "/"):
        return None
    return os.path.relpath(real, workspace)


@dataclass(frozen=True)
class Rule:
    tool: str
    decision: Decision
    args: dict[str, tuple[str, ...]] = field(default_factory=dict)
    paths: dict[str, tuple[str, ...]] = field(default_factory=dict)

    def matches(self, tool: str, arguments: dict[str, Any], workspace: Optional[str] = None) -> bool:
        fold = self.decision is not Decision.ALLOW  # restrictive rules ignore letter case
        if not _glob(tool, self.tool, fold):
            return False
        strict = self.decision is not Decision.DENY  # never let `..` satisfy an allow or hold
        for name, patterns in self.args.items():
            value = arguments.get(name)
            if not isinstance(value, str) or not any(_glob(value, p, fold) for p in patterns):
                return False
            if strict and _has_dotdot_or_nul(value):
                return False
        for name, patterns in self.paths.items():
            value = arguments.get(name)
            rel = _confined(value, workspace) if isinstance(value, str) and workspace else None
            if rel is None or not any(_glob(rel, p, fold) for p in patterns):
                return False
        return True


def _patterns(value: Any, i: int) -> tuple[str, ...]:
    """A pattern is a string or a non-empty list of strings (any one may match)."""
    if isinstance(value, str):
        return (value,)
    if isinstance(value, list) and value and all(isinstance(v, str) for v in value):
        return tuple(value)
    raise PolicyError(f"rule {i + 1}: tool, args and paths patterns must be strings "
                      "or non-empty lists of strings")


def _loopback_only(url: str) -> str:
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or ""
    if parsed.scheme not in ("http", "https"):
        raise PolicyError(f"OPA url must be http(s): {url!r}")
    if host != "localhost":
        try:
            if not ipaddress.ip_address(host).is_loopback:
                raise PolicyError(f"OPA must be on loopback, not {host!r}")
        except ValueError as exc:
            raise PolicyError(f"OPA must be on loopback, not {host!r}") from exc
    return url


@dataclass(frozen=True)
class Policy:
    rules: tuple[Rule, ...] = ()
    opa_url: Optional[str] = None
    opa_timeout_s: float = 2.0
    workspace: Optional[str] = None  # realpath of the configured workspace

    @classmethod
    def from_toml(cls, text: str) -> "Policy":
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            raise PolicyError(f"policy is not valid TOML: {exc}") from exc
        if data.get("default", "deny") != "deny":
            raise PolicyError('default must be "deny"')
        rules = []
        for i, raw in enumerate(data.get("rule", [])):
            try:
                decision = Decision(raw["decision"])
                tool = raw["tool"]
            except (KeyError, ValueError, TypeError) as exc:
                raise PolicyError(f"rule {i + 1}: needs tool and decision allow|hold|deny") from exc
            args = raw.get("args", {})
            paths = raw.get("paths", {})
            if not isinstance(tool, str) or not isinstance(args, dict) or not isinstance(paths, dict):
                raise PolicyError(f"rule {i + 1}: tool, args and paths patterns must be strings")
            args = {k: _patterns(v, i) for k, v in args.items()}
            paths = {k: _patterns(v, i) for k, v in paths.items()}
            for pattern in (p for ps in paths.values() for p in ps):
                if pattern.startswith("/") or ".." in posixpath.normpath(pattern).split("/"):
                    raise PolicyError(f"rule {i + 1}: paths patterns are relative to workspace, without ..")
            rules.append(Rule(tool, decision, args, paths))
        workspace = data.get("workspace")
        if workspace is not None:
            if not isinstance(workspace, str) or not os.path.isabs(os.path.expanduser(workspace)):
                raise PolicyError("workspace must be an absolute path")
            workspace = os.path.realpath(os.path.expanduser(workspace))
        if any(r.paths for r in rules) and workspace is None:
            raise PolicyError("paths rules need a workspace")
        opa = data.get("opa", {})
        url = _loopback_only(opa["url"]) if "url" in opa else None
        return cls(tuple(rules), url, float(opa.get("timeout_s", 2.0)), workspace)

    @classmethod
    def load(cls, path) -> "Policy":
        with open(path, "r", encoding="utf-8") as fh:
            return cls.from_toml(fh.read())

    def decide(self, tool: str, arguments: Optional[dict] = None, actor: str = "agent") -> Verdict:
        arguments = arguments if isinstance(arguments, dict) else {}
        if self.opa_url:
            return self._ask_opa(tool, arguments, actor)
        for i, rule in enumerate(self.rules):
            if rule.matches(tool, arguments, self.workspace):
                return Verdict(rule.decision, f"rule {i + 1} ({rule.tool})")
        return Verdict(Decision.DENY, "no rule matches (default deny)")

    def _ask_opa(self, tool: str, arguments: dict, actor: str) -> Verdict:
        body = json.dumps({"input": {"tool": tool, "arguments": arguments, "actor": actor}}).encode()
        req = urllib.request.Request(self.opa_url, data=body, headers={"Content-Type": "application/json"})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=self.opa_timeout_s) as resp:
                result = json.loads(resp.read().decode()).get("result")
        except Exception as exc:
            return Verdict(Decision.DENY, f"OPA unreachable or invalid ({type(exc).__name__}); fail-closed")
        if isinstance(result, dict):
            result = result.get("decision")
        try:
            return Verdict(Decision(result), "OPA")
        except ValueError:
            return Verdict(Decision.DENY, f"OPA answered {result!r}; fail-closed")
