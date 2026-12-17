"""Configuration and fail-closed readiness checks (`deadstop doctor`).

Catches the silent misconfigurations that leave enforcement inactive:
  1. Missing or invalid policy.toml (and warns on blanket shell/exec allow rules).
  2. Unwritable DEADSTOP_HOME / journal.jsonl or broken hash chain.
  3. Claude Code settings.json: missing PreToolUse deadstop hook, broken binary path,
     or missing `"onFailure": "block"` (which lets Claude Code fail open on crash/timeout).
"""

from __future__ import annotations

import json
import math
import os
import pathlib
import shlex
import shutil
from dataclasses import dataclass
from typing import Optional

from deadstop._fs import loads_strict
from deadstop.gate import default_home
from deadstop.journal import Journal
from deadstop.policy import Decision, Policy, PolicyError

SHELL_TOOLS = {"bash", "sh", "zsh", "run_shell", "shell", "execute_command", "python", "python3"}


@dataclass(frozen=True)
class Check:
    status: str  # "PASS" | "WARN" | "FAIL" | "SKIP"
    name: str
    detail: str


def _inside_workspace(path: pathlib.Path, workspace: str) -> bool:
    try:
        return os.path.commonpath([workspace, os.path.realpath(path)]) == workspace
    except ValueError:
        return False


def _check_policy(policy_path: pathlib.Path, home: Optional[pathlib.Path] = None) -> list[Check]:
    if not policy_path.exists():
        return [Check("FAIL", "policy", f"not found at {policy_path} (hook will fail closed; wrap denies all)")]
    try:
        policy = Policy.load(policy_path)
    except (PolicyError, OSError) as exc:
        return [Check("FAIL", "policy", f"invalid policy at {policy_path}: {exc}")]

    out = [Check("PASS", "policy", f"loaded {policy_path} ({len(policy.rules)} rule(s), default=deny)")]
    if policy.workspace:
        if _inside_workspace(policy_path, policy.workspace) or (
            home is not None and _inside_workspace(home, policy.workspace)
        ):
            out.append(Check(
                "WARN",
                "workspace-isolation",
                f"policy or state directory sits inside configured workspace {policy.workspace}; "
                "move enforcement files outside the agent-writable workspace",
            ))
    for i, rule in enumerate(policy.rules, start=1):
        if rule.decision is Decision.ALLOW and rule.tool.lower() in SHELL_TOOLS and not rule.args:
            out.append(Check(
                "WARN",
                "policy-shell",
                f"rule {i} allows `{rule.tool}` without arg constraints; Deadstop does not parse shell commands "
                f"(use `hold` or `deny`)",
            ))
    return out


def _check_journal(home: pathlib.Path) -> list[Check]:
    journal_path = home / "journal.jsonl"
    if home.is_symlink():
        return [Check("FAIL", "journal", f"state dir {home} is a symlink; refusing")]
    if journal_path.is_symlink():
        return [Check("FAIL", "journal", f"{journal_path} is a symlink; refusing")]
    if journal_path.is_dir():
        return [Check("FAIL", "journal", f"{journal_path} is a directory (no record, no execution will block all calls)")]
    if home.exists():
        try:
            st = os.lstat(home)
        except OSError as exc:
            return [Check("FAIL", "journal", f"cannot stat state dir {home}: {exc}")]
        if st.st_mode & 0o002:
            return [Check("FAIL", "journal", f"state dir {home} is world-writable; refusing")]
        if not os.access(home, os.W_OK | os.X_OK):
            return [Check("FAIL", "journal", f"state dir {home} is not writable")]
    else:
        parent = home.parent
        while not parent.exists() and parent != parent.parent:
            parent = parent.parent
        if not os.access(parent, os.W_OK | os.X_OK):
            return [Check("FAIL", "journal", f"cannot create state dir {home} (parent {parent} not writable)")]

    if journal_path.exists():
        if not os.access(journal_path, os.W_OK):
            return [Check("FAIL", "journal", f"{journal_path} is not writable")]
        v = Journal(journal_path).verify()
        if not v.ok:
            return [Check("FAIL", "journal", f"hash chain broken: {v.reason}")]
        return [Check("PASS", "journal", f"{journal_path} writable and intact ({v.records} record(s))")]
    return [Check("PASS", "journal", f"{home} writable (journal will be created on first call)")]


def _iter_pretooluse_hooks(data: dict) -> list[dict]:
    hooks = data.get("hooks")
    if not isinstance(hooks, dict):
        return []
    entries = hooks.get("PreToolUse")
    if not isinstance(entries, list):
        return []
    out: list[dict] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        inner = entry.get("hooks")
        if isinstance(inner, list):
            for h in inner:
                if isinstance(h, dict):
                    merged = {**entry, **h}
                    out.append(merged)
        elif "command" in entry:
            out.append(entry)
    return out


def _resolve_binary(cmd_token: str) -> Optional[str]:
    expanded = os.path.expanduser(cmd_token)
    if os.path.sep in expanded:
        return expanded if os.path.isfile(expanded) and os.access(expanded, os.X_OK) else None
    return shutil.which(expanded)


def _check_claude_settings(settings_path: pathlib.Path, explicit: bool) -> list[Check]:
    if not settings_path.exists():
        if explicit:
            return [Check("FAIL", "claude-hook", f"settings file not found: {settings_path}")]
        return [Check("SKIP", "claude-hook", f"{settings_path} not present (MCP-only or not configured)")]
    try:
        data = loads_strict(settings_path.read_text(encoding="utf-8"), max_depth=32)
        if not isinstance(data, dict):
            raise ValueError("top-level JSON is not an object")
    except (OSError, ValueError) as exc:
        return [Check("FAIL", "claude-hook", f"cannot parse {settings_path}: {exc}")]

    deadstop_hooks = []
    for h in _iter_pretooluse_hooks(data):
        cmd = h.get("command")
        if not isinstance(cmd, str):
            continue
        try:
            tokens = shlex.split(cmd)
        except ValueError:
            continue
        if tokens and "deadstop" in os.path.basename(tokens[0]) and "hook" in tokens[1:]:
            deadstop_hooks.append((h, tokens))

    if not deadstop_hooks:
        return [Check("FAIL", "claude-hook", f"no PreToolUse hook invokes `deadstop hook` in {settings_path}")]

    out: list[Check] = []
    for h, tokens in deadstop_hooks:
        resolved = _resolve_binary(tokens[0])
        if not resolved:
            out.append(Check("FAIL", "claude-hook-bin", f"hook binary not found or not executable: {tokens[0]}"))
        else:
            out.append(Check("PASS", "claude-hook-bin", f"hook binary resolved: {resolved}"))

        if h.get("onFailure") != "block":
            out.append(Check(
                "FAIL",
                "claude-hook-onFailure",
                'PreToolUse hook is missing `"onFailure": "block"` (Claude Code will fail open on crash/timeout)',
            ))
        else:
            out.append(Check("PASS", "claude-hook-onFailure", 'PreToolUse hook sets `"onFailure": "block"`'))

        matcher = h.get("matcher")
        if matcher is not None and matcher not in ("", "*", ".*"):
            out.append(Check(
                "WARN",
                "claude-hook-matcher",
                f"PreToolUse matcher {matcher!r} does not cover all tools; unmatched tools bypass Deadstop",
            ))

        if "timeout" in h:
            timeout_val = h["timeout"]
            if (
                isinstance(timeout_val, bool)
                or not isinstance(timeout_val, (int, float))
                or not math.isfinite(timeout_val)
                or timeout_val <= 0
            ):
                out.append(Check(
                    "WARN",
                    "claude-hook-timeout",
                    f"PreToolUse hook has invalid timeout {timeout_val!r}",
                ))

        if "--policy" in tokens:
            idx = tokens.index("--policy")
            if idx + 1 < len(tokens):
                p = pathlib.Path(os.path.expanduser(tokens[idx + 1]))
                if not p.exists():
                    out.append(Check("FAIL", "claude-hook-policy", f"hook --policy path does not exist: {p}"))
    return out


def run_doctor(
    policy_path: Optional[str | os.PathLike] = None,
    home: Optional[str | os.PathLike] = None,
    claude_settings: Optional[str | os.PathLike] = None,
) -> list[Check]:
    resolved_home = pathlib.Path(home) if home else default_home()
    resolved_policy = pathlib.Path(policy_path) if policy_path else resolved_home / "policy.toml"
    explicit_claude = claude_settings is not None
    resolved_claude = (
        pathlib.Path(os.path.expanduser(str(claude_settings)))
        if explicit_claude
        else pathlib.Path.home() / ".claude" / "settings.json"
    )
    checks: list[Check] = []
    checks.extend(_check_policy(resolved_policy, home=resolved_home))
    checks.extend(_check_journal(resolved_home))
    checks.extend(_check_claude_settings(resolved_claude, explicit=explicit_claude))
    return checks
