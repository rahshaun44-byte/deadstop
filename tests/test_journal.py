"""Journal: chain integrity, no record no execution, concurrency. Claims sheet rows 3, 5, 6."""
import json
import multiprocessing as mp

import pytest

from deadstop.journal import Journal, JournalError, guarded, verify_lines


@pytest.fixture
def j(tmp_path):
    return Journal(tmp_path / "journal.jsonl")


def _fill(j, n=5):
    for i in range(n):
        j.append("agent", "TEST", {"i": i})


def test_empty_and_appended_journal_verify(j):
    assert j.verify().ok and j.verify().records == 0
    _fill(j)
    v = j.verify()
    assert v.ok and v.records == 5


def test_file_is_private(j):
    _fill(j, 1)
    assert oct(j.path.stat().st_mode & 0o777) == "0o600"


@pytest.mark.parametrize("tamper", ["edit_details", "delete_middle", "swap", "insert_forged", "truncate_tail_newline"])
def test_partial_edit_detected(j, tamper):
    _fill(j)
    lines = j.path.read_text().splitlines(keepends=True)
    if tamper == "edit_details":
        rec = json.loads(lines[2]); rec["details"]["i"] = 99; lines[2] = json.dumps(rec) + "\n"
    elif tamper == "delete_middle":
        del lines[2]
    elif tamper == "swap":
        lines[1], lines[2] = lines[2], lines[1]
    elif tamper == "insert_forged":
        lines.insert(3, lines[3])
    elif tamper == "truncate_tail_newline":
        lines[-1] = lines[-1].rstrip("\n")
    j.path.write_text("".join(lines))
    assert not j.verify().ok


def test_refuses_to_append_after_tampering(j):
    _fill(j, 3)
    j.path.write_text(j.path.read_text().replace('"i":1', '"i":7'))
    with pytest.raises(JournalError, match="broken journal"):
        j.append("agent", "TEST", {})


def test_no_record_no_execution(tmp_path):
    blocker = tmp_path / "not-a-dir"
    blocker.write_text("")
    bad = Journal(blocker / "journal.jsonl")  # parent is a file: unwritable
    ran = []
    with pytest.raises((JournalError, OSError)):
        guarded(bad, "agent", "rm", {"path": "/x"}, lambda: ran.append(1))
    assert ran == []


def test_guarded_records_intent_before_and_result_after(j):
    order = []
    out = guarded(j, "agent", "read_file", {"path": "a"}, lambda: order.append(j.verify().records) or "data")
    assert out == "data" and order == [1]  # exactly the intent existed while the action ran
    recs = [json.loads(l) for l in j.path.read_text().splitlines()]
    assert [r["event"] for r in recs] == ["INTENT", "RESULT"]
    assert recs[1]["details"]["intent"] == recs[0]["hash"] and recs[1]["details"]["ok"] is True


def test_guarded_records_failure(j):
    with pytest.raises(ValueError):
        guarded(j, "agent", "x", {}, lambda: (_ for _ in ()).throw(ValueError("boom")))
    last = json.loads(j.path.read_text().splitlines()[-1])
    assert last["details"]["ok"] is False and last["details"]["error"] == "ValueError"


def _writer(path, n):
    jj = Journal(path)
    for i in range(n):
        jj.append("w", "TEST", {"i": i})


def test_concurrent_writers(tmp_path):
    path = tmp_path / "journal.jsonl"
    ctx = mp.get_context("fork")
    procs = [ctx.Process(target=_writer, args=(str(path), 30)) for _ in range(6)]
    for p in procs: p.start()
    for p in procs:
        p.join(60)
        assert p.exitcode == 0
    v = Journal(path).verify()
    assert v.ok, v.reason
    assert v.records == 180


def test_chain_alone_does_not_detect_full_rewrite(j):
    """The hash chain by itself cannot catch an attacker who recomputes every hash. Signed
    checkpoints catch it: see test_checkpoint.py::test_full_rewrite_detected_against_checkpoint."""
    _fill(j, 3)
    from deadstop.journal import ZERO, canonical, record_hash
    forged, prev = [], ZERO
    for i in range(3):
        rec = {"seq": i, "ts": 0.0, "actor": "attacker", "event": "TEST", "details": {"i": i}, "prev": prev}
        rec["hash"] = record_hash(rec); prev = rec["hash"]
        forged.append(canonical(rec).decode() + "\n")
    j.path.write_text("".join(forged))
    assert verify_lines(forged).ok  # undetected by the chain alone: the gap signed checkpoints close
