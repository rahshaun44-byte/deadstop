"""Signed checkpoints, one test per line of the threat model in deadstop/checkpoint.py."""
import json
import os
import subprocess
import sys

import pytest

from deadstop.checkpoint import (CheckpointError, CheckpointStore, check_signature, generate_key,
                                   load_key, make_checkpoint, verify_against)
from deadstop.journal import ZERO, Journal, canonical, record_hash


@pytest.fixture
def env(tmp_path):
    j = Journal(tmp_path / "home" / "journal.jsonl")
    pub = generate_key(tmp_path / "keys" / "signing.key")
    return j, load_key(tmp_path / "keys" / "signing.key"), pub


def _fill(j, n, start=0):
    for i in range(start, start + n):
        j.append("agent", "TEST", {"i": i})


def _lines(j):
    return j.path.read_text().splitlines(keepends=True)


def _forge(n, actor="attacker"):
    out, prev = [], ZERO
    for i in range(n):
        rec = {"seq": i, "ts": 0.0, "actor": actor, "event": "TEST", "details": {"i": i}, "prev": prev}
        rec["hash"] = record_hash(rec); prev = rec["hash"]
        out.append(canonical(rec).decode() + "\n")
    return out


def test_checkpoint_verifies_and_later_records_are_fine(env):
    j, key, pub = env
    _fill(j, 5)
    cp = make_checkpoint(j, key)
    _fill(j, 3, start=5)
    v = verify_against(_lines(j), [cp], pub)
    assert v.ok and v.records == 8 and "1 signed checkpoint" in v.reason


def test_full_rewrite_detected_against_checkpoint(env):
    j, key, pub = env
    _fill(j, 5)
    cp = make_checkpoint(j, key)
    forged = _forge(5)
    assert verify_against(forged, [], pub).ok          # chain alone is fooled
    v = verify_against(forged, [cp], pub)              # the checkpoint is not
    assert not v.ok and "rewritten" in v.reason


@pytest.mark.parametrize("tamper", ["delete", "insert", "swap", "truncate"])
def test_structural_tampering_detected(env, tamper):
    j, key, pub = env
    _fill(j, 6)
    cp = make_checkpoint(j, key)
    lines = _lines(j)
    if tamper == "delete":
        lines = _forge(5)  # one fewer, re-chained so the chain itself passes
    elif tamper == "insert":
        lines = _forge(7)
    elif tamper == "swap":
        lines[1], lines[2] = lines[2], lines[1]
    elif tamper == "truncate":
        lines = lines[:4]
    assert not verify_against(lines, [cp], pub).ok


def test_checkpoint_from_another_key_is_rejected(env, tmp_path):
    j, _, pub = env
    _fill(j, 3)
    generate_key(tmp_path / "attacker.key")
    forged_cp = make_checkpoint(j, load_key(tmp_path / "attacker.key"))
    with pytest.raises(CheckpointError, match="different key"):
        check_signature(forged_cp, pub)
    assert not verify_against(_lines(j), [forged_cp], pub).ok


@pytest.mark.parametrize("field,value", [("records", 2), ("head", "f" * 64), ("ts", 0.0)])
def test_edited_checkpoint_is_rejected(env, field, value):
    j, key, pub = env
    _fill(j, 3)
    cp = make_checkpoint(j, key); cp[field] = value
    with pytest.raises(CheckpointError, match="invalid"):
        check_signature(cp, pub)


def test_rollback_detected_only_with_a_retained_newer_receipt(env):
    """Limit: an attacker can rewrite everything after an older genuine checkpoint and delete the
    newer ones from the local store. Only a newer receipt kept elsewhere catches that."""
    j, key, pub = env
    _fill(j, 3)
    old = make_checkpoint(j, key)
    _fill(j, 4, start=3)
    retained = make_checkpoint(j, key)            # receipt the operator kept off-box
    rolled = _lines(j)[:3] + _forge(7)[3:]        # keep 1..3, rewrite 4..7 (chain re-linked below)
    prev = json.loads(rolled[2])["hash"]
    fixed = rolled[:3]
    for line in rolled[3:]:
        rec = json.loads(line); rec["prev"] = prev; rec["hash"] = record_hash(rec); prev = rec["hash"]
        fixed.append(canonical(rec).decode() + "\n")
    assert verify_against(fixed, [old], pub).ok              # local store pruned to the old one: fooled
    assert not verify_against(fixed, [old, retained], pub).ok  # the retained receipt is not


def test_records_after_the_newest_checkpoint_are_not_protected(env):
    """Limit, stated in the threat model: only covered records are protected."""
    j, key, pub = env
    _fill(j, 3)
    cp = make_checkpoint(j, key)
    _fill(j, 2, start=3)
    lines = _lines(j)
    rec = json.loads(lines[4]); rec["details"]["i"] = 999; rec["hash"] = record_hash(rec)
    lines[4] = canonical(rec).decode() + "\n"
    assert verify_against(lines, [cp], pub).ok


def test_key_is_private_and_never_overwritten(tmp_path):
    generate_key(tmp_path / "k")
    assert oct((tmp_path / "k").stat().st_mode & 0o777) == "0o600"
    with pytest.raises(CheckpointError, match="refusing to overwrite"):
        generate_key(tmp_path / "k")


def test_refuses_to_sign_a_broken_journal(env):
    j, key, _ = env
    _fill(j, 2)
    j.path.write_text(j.path.read_text().replace('"i":1', '"i":5'))
    with pytest.raises(Exception, match="broken journal"):
        make_checkpoint(j, key)


def test_store_round_trip(env, tmp_path):
    j, key, pub = env
    _fill(j, 2)
    store = CheckpointStore(tmp_path / "home" / "checkpoints.jsonl")
    store.append(make_checkpoint(j, key))
    assert verify_against(_lines(j), store.all(), pub).ok


def _cli(env_vars, *args):
    return subprocess.run([sys.executable, "-m", "deadstop.cli", *args], capture_output=True,
                          text=True, env=env_vars, timeout=30)


def test_cli_third_party_verification(tmp_path):
    home, key = tmp_path / "home", tmp_path / "keys" / "signing.key"
    env_vars = {**os.environ, "DEADSTOP_HOME": str(home), "DEADSTOP_SIGNING_KEY": str(key)}
    env_vars.pop("DEADSTOP_PUBLIC_KEY", None)
    out = _cli(env_vars, "keygen")
    pub = out.stdout.split("public key: ")[1].split()[0]
    _fill(Journal(home / "journal.jsonl"), 4)
    receipt = tmp_path / "receipt.json"
    assert _cli(env_vars, "checkpoint", "--out", str(receipt)).returncode == 0
    ok = _cli(env_vars, "verify", "--public-key", pub, "--receipt", str(receipt))
    assert ok.returncode == 0 and "signed checkpoint" in ok.stdout
    assert _cli(env_vars, "verify", "--receipt", str(receipt)).returncode == 2   # no pinned key: refuse
    (home / "journal.jsonl").write_text("".join(_forge(4)))                     # attacker rewrites
    assert _cli(env_vars, "verify").returncode == 0                              # chain alone: fooled
    bad = _cli(env_vars, "verify", "--public-key", pub, "--receipt", str(receipt))
    assert bad.returncode == 1 and "rewritten" in bad.stdout
    exported = tmp_path / "exported.jsonl"                                        # third party, own copy
    exported.write_text((home / "journal.jsonl").read_text())
    third = _cli(env_vars, "verify", "--journal", str(exported), "--public-key", pub, "--receipt", str(receipt))
    assert third.returncode == 1
