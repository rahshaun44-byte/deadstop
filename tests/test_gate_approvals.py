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

