"""Tests for read-only `deadstop log` post-session audit summary."""
from deadstop.cli import main
from deadstop.gate import Gate
from deadstop.policy import Policy

POLICY = Policy.from_toml('''
default = "deny"
[[rule]]
tool = "search_issues"
decision = "allow"
[[rule]]
tool = "edit_issue"
decision = "hold"
''')


def test_log_empty_journal(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("DEADSTOP_HOME", str(tmp_path))
    assert main(["log"]) == 0
    assert "no journal entries" in capsys.readouterr().out


def test_log_prints_decisions_single_use_and_is_readonly(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("DEADSTOP_HOME", str(tmp_path))
    gate = Gate(POLICY, tmp_path)

    r1 = gate.check("search_issues", {"query": "auth"})
    assert r1.allowed
    gate.record_result("search_issues", r1.intent_hash, True)

    r2 = gate.check("edit_issue", {"id": "ISS-1", "status": "closed"})
    assert not r2.allowed
    (pending,) = gate.approvals.pending()
    g = gate.approvals.grant(pending.request_id)
    gate.journal.append("operator", "APPROVED", {"request_id": pending.request_id, "tool": "edit_issue",
                                                 "expires": g["expires"]})
    r3 = gate.check("edit_issue", {"id": "ISS-1", "status": "closed"})
    assert r3.allowed

    r4 = gate.check("send_file", {"path": ".env"})
    assert not r4.allowed

    before_bytes = gate.journal.path.read_bytes()
    assert main(["log"]) == 0
    out = capsys.readouterr().out

    assert "INTENT" in out and "search_issues" in out
    assert "HELD" in out and pending.request_id in out
    assert "APPROVED" in out
    assert f"approved_request={pending.request_id} (single-use)" in out
    assert "DENIED" in out and "send_file" in out
    assert "summary: 6 shown" in out
    assert gate.journal.path.read_bytes() == before_bytes


def test_log_event_filter_and_limit(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("DEADSTOP_HOME", str(tmp_path))
    gate = Gate(POLICY, tmp_path)
    gate.check("search_issues", {"query": "a"})
    gate.check("search_issues", {"query": "b"})
    gate.check("send_file", {"path": ".env"})

    assert main(["log", "--event", "intent", "--limit", "1"]) == 0
    out = capsys.readouterr().out
    assert "summary: 1 shown (1 INTENT)" in out
    assert "send_file" not in out


def test_log_corrupt_journal_returns_2(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("DEADSTOP_HOME", str(tmp_path))
    (tmp_path / "journal.jsonl").write_text("{not valid json\n", encoding="utf-8")
    assert main(["log"]) == 2
    assert "not valid JSON" in capsys.readouterr().err
