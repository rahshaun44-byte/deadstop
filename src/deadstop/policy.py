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

    [[rule]]
    tool = "Glob"
    globs = { pattern = "*" }      # the argument is a glob pattern: confined to relative paths
    decision = "allow"             # (rejects /, ~, $, .., backslashes, leading whitespace, even in braces/classes)

    [opa]                       # optional: ask a local OPA instead of the rules above
    url = "http://127.0.0.1:8181/v1/data/deadstop/decision"

`args` patterns match the argument *text*. For allow and hold rules, a value containing a `..`
path segment or a NUL byte never matches, so `notes/*` cannot be satisfied by `notes/../secret`.
`paths` patterns treat the argument as a filesystem path: it is joined to `workspace` (absolute
values are taken as given), symlinks that exist now are followed, and the rule matches only if the
result lies inside the workspace and its workspace-relative path matches the glob (`*` may cross
`/`). This is a check on the name at decision time: the server opens the file later, so a symlink
swapped in between is not caught here (see THREAT_MODEL.md).

Letter case and Unicode normalization: deny and hold rules ignore letter case and Unicode
canonical form (NFC/NFD) on tool names, `args`, `paths` and `globs`, so `.env*` catches `.ENV`
and `notes/café-secret.txt` catches both composed (NFC) and decomposed (NFD) spellings on
macOS APFS/HFS+ and Windows. Allow rules stay exact (both case and Unicode bytes): widening an
allow could admit a different file on a case-sensitive or byte-exact disk (Linux). Neither
change can turn a decision into a less restrictive one.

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
import math
import os
import posixpath
import re
import socket
import string
import tomllib
import unicodedata
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Optional

from deadstop._fs import loads_strict

MAX_OPA_RESPONSE_BYTES = 64 * 1024
MIN_OPA_TIMEOUT_S = 0.05
MAX_OPA_TIMEOUT_S = 30.0
MAX_POLICY_BYTES = 1024 * 1024
MAX_PATH_BYTES = 4096

_TOP_LEVEL_KEYS = frozenset({"default", "workspace", "rule", "opa"})
_RULE_KEYS = frozenset({"tool", "decision", "args", "paths", "globs"})
_OPA_KEYS = frozenset({"url", "timeout_s"})


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("OPA redirects are forbidden")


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


def _fold_key(value: str) -> str:
    """Canonical caseless key (NFC after casefolding NFC) for restrictive matching."""
    return unicodedata.normalize("NFC", unicodedata.normalize("NFC", value).casefold())


def _glob(value: str, pattern: str, fold: bool) -> bool:
    """fnmatch without the platform's case rules: exact, or folded (case + Unicode NFC) when ``fold``."""
    if fold:
        return fnmatch.fnmatchcase(_fold_key(value), _fold_key(pattern))
    return fnmatch.fnmatchcase(value, pattern)


def _path_too_long(value: str) -> bool:
    return len(value) > MAX_PATH_BYTES or len(value.encode("utf-8")) > MAX_PATH_BYTES


def _confined(value: str, workspace: str, fold: bool = False) -> Optional[str]:
    """Workspace-relative path of ``value`` after resolving it, or None if it escapes or is bad."""
    if not value or "\x00" in value or _path_too_long(value):
        return None
    real = os.path.realpath(os.path.join(workspace, value))
    if real == workspace or real.startswith(workspace.rstrip("/") + "/"):
        return os.path.relpath(real, workspace)
    if fold:
        real_f = _fold_key(real)
        ws_f = _fold_key(workspace)
        if real_f == ws_f or real_f.startswith(ws_f.rstrip("/") + "/"):
            return os.path.relpath(real_f, ws_f)
    return None


_MAX_BRACE_EXPANSIONS = 256
_EXTGLOB = re.compile(r"[?*+@!]\(")
_UNSAFE_LEADING = "/~$ \t\n\r\x0b\x0c"

_POSIX_CLASSES: dict[str, str] = {
    "alpha": string.ascii_letters,
    "digit": string.digits,
    "alnum": string.ascii_letters + string.digits,
    "upper": string.ascii_uppercase,
    "lower": string.ascii_lowercase,
    "xdigit": string.hexdigits,
    "blank": " \t",
    "space": " \t\n\r\x0b\x0c",
    "cntrl": "".join(chr(c) for c in range(32)) + chr(127),
    "punct": string.punctuation,
    "graph": "".join(chr(c) for c in range(33, 127)),
    "print": "".join(chr(c) for c in range(32, 127)),
}


def _char_class_matches(spec: str, targets: str) -> Optional[bool]:
    """Return whether character class ``spec`` (inside [...]) can match any char in ``targets``, or None if invalid.

    Standard ASCII POSIX classes (``[:alpha:]``, ``[:punct:]``, etc.) are checked against ``targets``.
    Equivalence classes (``[=x=]``), collating elements (``[.x.]``), and unknown class names fail
    closed (return None, even when negated).
    """
    if not spec:
        return None
    negated = spec[0] in ("!", "^")
    body = spec[1:] if negated else spec
    if not body:
        return None
    matched: set[str] = set()
    i = 0
    while i < len(body):
        if body[i] == "[" and i + 1 < len(body) and body[i + 1] in ":=.":
            close = body.find(body[i + 1] + "]", i + 2)
            if close < 0 or body[i + 1] != ":":
                return None
            chars = _POSIX_CLASSES.get(body[i + 2:close])
            if chars is None:
                return None
            for t in targets:
                if t in chars:
                    matched.add(t)
            i = close + 2
        elif i + 2 < len(body) and body[i + 1] == "-":
            lo, hi = ord(body[i]), ord(body[i + 2])
            if lo > hi:
                return None
            for t in targets:
                if lo <= ord(t) <= hi:
                    matched.add(t)
            i += 3
        else:
            if body[i] in targets:
                matched.add(body[i])
            i += 1
    if negated:
        return any(t not in matched for t in targets)
    return bool(matched)


def _expand_brace_range(expr: str, limit: int) -> Optional[list[str]]:
    """Expand a simple ASCII alphanumeric ``a..b`` brace range, or return None if unsafe/invalid."""
    parts = expr.split("..")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        return None
    start, end = parts
    if start.isascii() and end.isascii() and start.isdigit() and end.isdigit():
        a, b = int(start), int(end)
        step = 1 if a <= b else -1
        if abs(b - a) + 1 > limit:
            return None
        return [str(n) for n in range(a, b + step, step)]
    if (len(start) == 1 and len(end) == 1 and start.isascii() and end.isascii()
            and start.isalpha() and end.isalpha() and start.islower() == end.islower()):
        a, b = ord(start), ord(end)
        step = 1 if a <= b else -1
        if abs(b - a) + 1 > limit:
            return None
        return [chr(c) for c in range(a, b + step, step)]
    return None


def _expand_braces(pattern: str, limit: int = _MAX_BRACE_EXPANSIONS) -> Optional[list[str]]:
    """Expand ``{a,b}`` brace expressions up to ``limit`` variants; return None if unbalanced or too large."""
    depth = 0
    open_idx = -1
    alts: list[str] = []
    seg_start = -1
    for i, ch in enumerate(pattern):
        if ch == "{":
            if depth == 0:
                open_idx = i
                seg_start = i + 1
                alts = []
            depth += 1
        elif ch == ",":
            if depth == 1:
                alts.append(pattern[seg_start:i])
                seg_start = i + 1
        elif ch == "}":
            if depth == 0:
                return None
            depth -= 1
            if depth == 0:
                alts.append(pattern[seg_start:i])
                prefix = pattern[:open_idx]
                suffix_list = _expand_braces(pattern[i + 1:], limit)
                if suffix_list is None:
                    return None
                if len(alts) == 1 and ".." in alts[0] and "{" not in alts[0]:
                    expanded_alts = _expand_brace_range(alts[0], limit)
                else:
                    expanded_alts = []
                    for alt in alts:
                        sub = _expand_braces(alt, limit)
                        if sub is None or len(expanded_alts) + len(sub) > limit:
                            return None
                        expanded_alts.extend(sub)
                if expanded_alts is None:
                    return None
                out: list[str] = []
                for ea in expanded_alts:
                    for suf in suffix_list:
                        out.append(prefix + ea + suf)
                        if len(out) > limit:
                            return None
                return out
    if depth != 0:
        return None
    return [pattern]


def _split_glob_segments(pattern: str) -> Optional[list[list[tuple[str, str]]]]:
    """Split a brace-free glob into ``/``-separated segments of (``lit``|``cls``, value) atoms."""
    segments: list[list[tuple[str, str]]] = [[]]
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "/":
            segments.append([])
            i += 1
        elif ch == "[":
            j = i + 1
            if j < n and pattern[j] in ("!", "^"):
                j += 1
            if j < n and pattern[j] == "]":
                j += 1
            while j < n and pattern[j] != "]":
                if pattern[j] == "[" and j + 1 < n and pattern[j + 1] in ":=.":
                    close = pattern.find(pattern[j + 1] + "]", j + 2)
                    if close < 0:
                        return None
                    j = close + 2
                else:
                    j += 1
            if j >= n:
                return None
            segments[-1].append(("cls", pattern[i + 1:j]))
            i = j + 1
        else:
            segments[-1].append(("lit", ch))
            i += 1
    return segments


def _atom_can_be(atom: tuple[str, str], targets: str) -> bool:
    kind, val = atom
    if kind == "lit":
        return val in targets
    return _char_class_matches(val, targets) is not False


def _is_safe_relative_glob(expanded: str) -> bool:
    """True only if a brace-free glob cannot match an absolute, home/env-relative, or ``..``-traversing path."""
    if not expanded or any(ord(c) < 32 or ord(c) == 127 for c in expanded):
        return False
    if expanded[0].isspace() or expanded[0] == "\ufeff":
        return False
    segments = _split_glob_segments(expanded)
    if segments is None or not segments[0]:
        return False
    for seg in segments:
        for kind, val in seg:
            if kind == "cls" and _char_class_matches(val, "") is None:
                return False
    first = segments[0][0]
    if _atom_can_be(first, _UNSAFE_LEADING):
        return False
    if len(segments) >= 2 and len(segments[0]) == 2 and _atom_can_be(segments[0][1], ":"):
        return False
    for seg in segments:
        if len(seg) == 2 and _atom_can_be(seg[0], ".") and _atom_can_be(seg[1], "."):
            return False
    return True


def _confined_glob_variants(value: str) -> Optional[list[str]]:
    """Expand braces in ``value`` and return variants if all are safe relative globs; else None."""
    if not value or "\\" in value or any(ord(c) < 32 or ord(c) == 127 for c in value):
        return None
    if _EXTGLOB.search(value):  # @(a|b) and friends are not modelled here: refuse them
        return None
    variants = _expand_braces(value)
    if variants is None:
        return None
    if not all(_is_safe_relative_glob(v) for v in variants):
        return None
    return variants


@dataclass(frozen=True)
class Rule:
    tool: str
    decision: Decision
    args: dict[str, tuple[str, ...]] = field(default_factory=dict)
    paths: dict[str, tuple[str, ...]] = field(default_factory=dict)
    globs: dict[str, tuple[str, ...]] = field(default_factory=dict)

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
            if not isinstance(value, str) or not workspace:
                return False
            if _path_too_long(value):
                if self.decision is Decision.DENY:
                    continue
                return False
            rel = _confined(value, workspace, fold=fold)
            if rel is None or not any(_glob(rel, p, fold) for p in patterns):
                return False
        for name, patterns in self.globs.items():
            value = arguments.get(name)
            variants = _confined_glob_variants(value) if isinstance(value, str) else None
            if variants is None or not all(any(_glob(v, p, fold) for p in patterns) for v in variants):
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
    if parsed.username is not None or parsed.password is not None:
        raise PolicyError(f"OPA url must not contain userinfo: {url!r}")
    if not host:
        raise PolicyError(f"OPA url must specify a loopback host: {url!r}")
    if host.lower() == "localhost":
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise PolicyError(f"OPA localhost resolution failed: {exc}") from exc
        if not infos:
            raise PolicyError("OPA localhost resolved to no addresses")
        for info in infos:
            addr = info[4][0].split("%", 1)[0]
            try:
                ip_obj = ipaddress.ip_address(addr)
            except ValueError as exc:
                raise PolicyError(f"OPA localhost resolved to invalid address {addr!r}") from exc
            if not ip_obj.is_loopback:
                raise PolicyError(f"OPA localhost resolved to non-loopback address {addr!r}")
    else:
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
        unknown_top = sorted(set(data) - _TOP_LEVEL_KEYS)
        if unknown_top:
            raise PolicyError(f"unknown top-level policy key(s): {', '.join(unknown_top)}")
        if data.get("default", "deny") != "deny":
            raise PolicyError('default must be "deny"')
        raw_rules = data.get("rule", [])
        if not isinstance(raw_rules, list):
            raise PolicyError("rule must be a list of [[rule]] tables")
        rules = []
        for i, raw in enumerate(raw_rules):
            if not isinstance(raw, dict):
                raise PolicyError(f"rule {i + 1}: must be a table")
            unknown_rule = sorted(set(raw) - _RULE_KEYS)
            if unknown_rule:
                raise PolicyError(f"rule {i + 1}: unknown key(s): {', '.join(unknown_rule)}")
            try:
                decision = Decision(raw["decision"])
                tool = raw["tool"]
            except (KeyError, ValueError, TypeError) as exc:
                raise PolicyError(f"rule {i + 1}: needs tool and decision allow|hold|deny") from exc
            args = raw.get("args", {})
            paths = raw.get("paths", {})
            globs = raw.get("globs", {})
            if (not isinstance(tool, str) or not isinstance(args, dict)
                    or not isinstance(paths, dict) or not isinstance(globs, dict)):
                raise PolicyError(f"rule {i + 1}: tool, args, paths and globs patterns must be dicts of strings")
            args = {k: _patterns(v, i) for k, v in args.items()}
            paths = {k: _patterns(v, i) for k, v in paths.items()}
            globs = {k: _patterns(v, i) for k, v in globs.items()}
            for pattern in (p for ps in paths.values() for p in ps):
                if pattern.startswith("/") or ".." in posixpath.normpath(pattern).split("/"):
                    raise PolicyError(f"rule {i + 1}: paths patterns are relative to workspace, without ..")
            rules.append(Rule(tool, decision, args, paths, globs))
        workspace = data.get("workspace")
        if workspace is not None:
            if not isinstance(workspace, str) or not os.path.isabs(os.path.expanduser(workspace)):
                raise PolicyError("workspace must be an absolute path")
            workspace = os.path.realpath(os.path.expanduser(workspace))
        if any(r.paths for r in rules) and workspace is None:
            raise PolicyError("paths rules need a workspace")
        opa = data.get("opa", {})
        if not isinstance(opa, dict):
            raise PolicyError("[opa] must be a table")
        unknown_opa = sorted(set(opa) - _OPA_KEYS)
        if unknown_opa:
            raise PolicyError(f"[opa]: unknown key(s): {', '.join(unknown_opa)}")
        url = _loopback_only(opa["url"]) if "url" in opa else None
        raw_timeout = opa.get("timeout_s", 2.0)
        if isinstance(raw_timeout, bool) or not isinstance(raw_timeout, (int, float)):
            raise PolicyError("opa.timeout_s must be a number")
        timeout_s = float(raw_timeout)
        if not math.isfinite(timeout_s) or not (MIN_OPA_TIMEOUT_S <= timeout_s <= MAX_OPA_TIMEOUT_S):
            raise PolicyError(
                f"opa.timeout_s must be between {MIN_OPA_TIMEOUT_S} and {MAX_OPA_TIMEOUT_S} seconds"
            )
        return cls(tuple(rules), url, timeout_s, workspace)

    @classmethod
    def load(cls, path) -> "Policy":
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read(MAX_POLICY_BYTES + 1)
        if len(text.encode("utf-8")) > MAX_POLICY_BYTES:
            raise PolicyError(f"policy exceeds maximum size of {MAX_POLICY_BYTES} bytes")
        return cls.from_toml(text)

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
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler())
        try:
            with opener.open(req, timeout=self.opa_timeout_s) as resp:
                raw = resp.read(MAX_OPA_RESPONSE_BYTES + 1)
                if len(raw) > MAX_OPA_RESPONSE_BYTES:
                    return Verdict(Decision.DENY, "OPA response exceeds size limit; fail-closed")
                payload = loads_strict(raw.decode("utf-8"), max_depth=16)
        except Exception as exc:
            return Verdict(Decision.DENY, f"OPA unreachable or invalid ({type(exc).__name__}); fail-closed")
        if not isinstance(payload, dict):
            return Verdict(Decision.DENY, "OPA response is not a JSON object; fail-closed")
        result = payload.get("result")
        if isinstance(result, dict):
            result = result.get("decision")
        if not isinstance(result, str):
            return Verdict(Decision.DENY, f"OPA answered {result!r}; fail-closed")
        try:
            return Verdict(Decision(result), "OPA")
        except ValueError:
            return Verdict(Decision.DENY, f"OPA answered {result!r}; fail-closed")
