"""What the operator sees must be what runs: pending and approve show every argument value."""
from deadstop import cli
from deadstop.approvals import Pending, request_digest


def P(tool, args, created=1000.0):
    return Pending("ab12cd34", tool, args, request_digest(tool, args), created)


def test_pending_shows_the_exact_command_and_fingerprint():
    p = P("Bash", {"command": "rm -rf build && echo done", "description": "clean", "timeout": 60000})
    out = "\n".join(cli.format_pending(p, now=1030.0))
    assert out.startswith("ab12cd34  Bash  fingerprint " + p.digest[:12])
    assert "rm -rf build && echo done" in out
    assert "60 s: how long the command may run" in out
    assert "held 30 s ago" in out


def test_long_values_are_cut_in_the_list_but_never_when_approving():
    cmd = "echo " + "x" * 1000
    p = P("Bash", {"command": cmd})
    assert cmd not in "\n".join(cli.format_pending(p, now=1000.0))
    assert "deadstop pending --full" in "\n".join(cli.format_pending(p, now=1000.0))
    assert cmd in "\n".join(cli.format_pending(p, full=True, now=1000.0))
    assert cmd in "\n".join(cli.format_approval(p, 600))


def test_approval_states_ttl_in_words_and_offers_running_it_yourself():
    out = "\n".join(cli.format_approval(P("Bash", {"command": "ls"}), 600))
    assert "valid 10 min" in out and "--ttl 600" in out
    assert "differs by one character" in out
    assert "deadstop deny ab12cd34" in out


def test_multiline_values_are_shown_whole():
    out = "\n".join(cli.format_approval(P("Write", {"file_path": "a.txt", "content": "line1\nline2"}), 60))
    assert "line1" in out and "line2" in out and "a.txt" in out
