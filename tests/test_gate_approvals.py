"""Gate + approvals: no record no execution, single-use / bound / expiring approvals. Claims rows 3-4."""
import json

import pytest

from deadstop.approvals import ApprovalError, Approvals
from deadstop.gate import Gate
from deadstop.policy import Policy

POLICY = Policy.from_toml('''
[[rule]]
tool = "read_file"
decision = "allow"
[[rule]]
tool = "run_shell"
decision = "hold"
''')


@pytest.fixture
def gate(tmp_path):
    return Gate(POLICY, tmp_path)


def _events(g):
    return [json.loads(l) for l in g.journal.path.read_text().splitlines()]


def test_allowed_call_is_journaled_without_argument_values(gate):
    r = gate.check("read_file", {"path": "/home/me/secret-token.txt"})
    assert r.allowed and r.intent_hash
    (e,) = _events(gate)
    assert e["event"] == "INTENT" and e["details"]["arg_names"] == ["path"]
    assert "secret-token" not in gate.journal.path.read_text()


def test_denied_call_is_journaled_and_refused(gate):
    r = gate.check("rm_rf", {"path": "/"})
    assert not r.allowed and "blocked" in r.message
    assert _events(gate)[-1]["event"] == "DENIED"


def test_journal_unwritable_means_no_execution(tmp_path):
    g = Gate(POLICY, tmp_path)
    g.journal.path.write_text("not a valid journal line\n")  # broken chain: appends refused
    r = g.check("read_file", {"path": "a"})
    assert not r.allowed and "no record, no execution" in r.message


def test_approval_single_use_bound_ttl(gate):
    held = gate.check("run_shell", {"cmd": "make test"})
    assert not held.allowed and "deadstop approve" in held.message
    (p,) = gate.approvals.pending()
    gate.approvals.grant(p.request_id, ttl_s=60)
    assert not gate.check("run_shell", {"cmd": "make deploy"}).allowed      # different args: not covered
    assert gate.check("run_shell", {"cmd": "make test"}).allowed            # exact call: runs once
    again = gate.check("run_shell", {"cmd": "make test"})                   # replay: held again
    assert not again.allowed and "holding" in again.message
    kinds = [e["event"] for e in _events(gate)]
    assert kinds.count("INTENT") == 1


def test_expired_and_forged_grants_are_rejected(tmp_path):
    a = Approvals(tmp_path)
    p = a.hold("run_shell", {"cmd": "x"})
    a.grant(p.request_id, ttl_s=10, now=1000.0)
    with pytest.raises(ApprovalError, match="expired"):
        a.redeem("run_shell", {"cmd": "x"}, now=2000.0)
    p = a.hold("run_shell", {"cmd": "y"})
    a.grant(p.request_id)
    grants = json.loads(a.grants_path.read_text())
    for g in grants.values():
        g["expires"] += 10_000  # tamper with the expiry
    a.grants_path.write_text(json.dumps(grants))
    with pytest.raises(ApprovalError, match="signature"):
        a.redeem("run_shell", {"cmd": "y"})


def test_key_and_state_files_are_private(gate):
    gate.check("run_shell", {"cmd": "x"})
    gate.approvals.grant(gate.approvals.pending()[0].request_id)
    for f in (gate.approvals.key_path, gate.approvals.grants_path, gate.journal.path):
        assert oct(f.stat().st_mode & 0o777) == "0o600", f


def test_concurrent_approval_redeem_allows_exactly_one(tmp_path):
    """Parallel callers racing to redeem one single-use grant: exactly 1 succeeds."""
    import threading

    a = Approvals(tmp_path)
    p = a.hold("run_shell", {"cmd": "make release"})
    a.grant(p.request_id, ttl_s=60)

    n_workers = 8
    barrier = threading.Barrier(n_workers)
    outcomes: list[bool] = []
    lock = threading.Lock()

    def worker():
        local = Approvals(tmp_path)
        barrier.wait()
        try:
            local.redeem("run_shell", {"cmd": "make release"})
            ok = True
        except ApprovalError:
            ok = False
        with lock:
            outcomes.append(ok)

    threads = [threading.Thread(target=worker) for _ in range(n_workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15)
        assert not t.is_alive()

    assert outcomes.count(True) == 1
    assert outcomes.count(False) == n_workers - 1



# -- privacy: held arguments and journal digests (audit 2026-12-11, F1/F2)

def test_expired_hold_is_deleted_from_disk(tmp_path):
    a = Approvals(tmp_path)
    p = a.hold("send_email", {"to": "jane@example.test"})
    held = tmp_path / "pending" / f"{p.request_id}.json"
    assert held.exists()
    assert a.pending(now=p.created + 601) == []
    assert not held.exists()


def test_hold_within_ttl_is_kept(tmp_path):
    a = Approvals(tmp_path)
    p = a.hold("send_email", {"to": "jane@example.test"})
    assert [q.request_id for q in a.pending(now=p.created + 599)] == [p.request_id]


def test_journal_cannot_confirm_a_guessed_argument(gate):
    from deadstop.approvals import request_digest
    args = {"to": "jane@example.test"}
    gate.check("read_file", args)
    gate.check("run_shell", args)
    gate.check("rm_rf", args)
    assert request_digest("read_file", args) not in gate.journal.path.read_text()
    assert request_digest("run_shell", args) not in gate.journal.path.read_text()
    assert request_digest("rm_rf", args) not in gate.journal.path.read_text()


def test_expired_grants_pruned_on_new_grant_and_redeem(tmp_path):
    a = Approvals(tmp_path)
    p1 = a.hold("run_shell", {"cmd": "old"})
    a.grant(p1.request_id, ttl_s=10, now=1000.0)
    assert len(json.loads(a.grants_path.read_text())) == 1

    # Direct redeem of expired grant still raises "expired" and removes it
    with pytest.raises(ApprovalError, match="expired"):
        a.redeem("run_shell", {"cmd": "old"}, now=2000.0)
    assert json.loads(a.grants_path.read_text()) == {}

    # An unredeemed expired grant is also pruned when another grant/redeem runs
    p2 = a.hold("run_shell", {"cmd": "stale"})
    a.grant(p2.request_id, ttl_s=10, now=1000.0)
    p3 = a.hold("run_shell", {"cmd": "fresh"})
    a.grant(p3.request_id, ttl_s=60, now=2000.0)
    stored = json.loads(a.grants_path.read_text())
    assert len(stored) == 1
    assert next(iter(stored.values()))["request_id"] == p3.request_id


def test_approve_cli_reports_already_approved_cleanly(tmp_path, monkeypatch, capsys):
    from deadstop import cli

    home = tmp_path / "home"
    home.mkdir()
    (home / "policy.toml").write_text('[[rule]]\ntool = "run_shell"\ndecision = "hold"\n')
    monkeypatch.setenv("DEADSTOP_HOME", str(home))

    a = Approvals(home)
    p = a.hold("run_shell", {"cmd": "ls"})
    a.grant(p.request_id, ttl_s=120)

    rc = cli.main(["approve", p.request_id])
    out = capsys.readouterr().out
    assert rc == 0
    assert "already approved" in out and p.request_id in out

    # Truly missing request still fails non-zero
    assert cli.main(["approve", "deadbeef"]) == 2
