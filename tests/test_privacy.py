"""Claims-sheet test for the privacy boundary (data-flow audit 2026-12-11).

Claim: the journal records tool and argument names, never argument values or a hash of the call;
signed checkpoints hold only the record count, head, timestamp, journal name and key id. A held
call's arguments stay under pending/ only until approved, dropped or expired; expiry is applied the
next time Deadstop lists holds, not by a timer.
"""
import json

from deadstop.approvals import DEFAULT_TTL_S, request_digest
from deadstop.checkpoint import SIGNED_FIELDS, generate_key, load_key, make_checkpoint
from deadstop.gate import Gate
from deadstop.policy import Policy

POLICY = Policy.from_toml('''
[[rule]]
tool = "lookup"
decision = "allow"
[[rule]]
tool = "send_email"
decision = "hold"
''')
ARGS = {"to": "jane.synthetic@example.test", "body": "call 555-0100"}
VALUES = ("jane.synthetic@example.test", "555-0100")


def test_journal_and_checkpoint_hold_no_argument_values_and_holds_expire(tmp_path):
    g = Gate(POLICY, tmp_path / "home")
    g.check("lookup", ARGS)
    g.check("send_email", ARGS)
    g.check("delete_all", ARGS)

    journal = g.journal.path.read_text()
    for tool in ("lookup", "send_email", "delete_all"):
        assert request_digest(tool, ARGS) not in journal
    assert not any(v in journal for v in VALUES)
    assert all(json.loads(l)["details"].get("arg_names") == ["body", "to"] for l in journal.splitlines())

    generate_key(tmp_path / "keys" / "signing.key")
    cp = make_checkpoint(g.journal, load_key(tmp_path / "keys" / "signing.key"))
    assert set(cp) == set(SIGNED_FIELDS) | {"public_key", "signature"}
    assert not any(v in json.dumps(cp) for v in VALUES)

    (held,) = g.approvals.pending()
    held_file = tmp_path / "home" / "pending" / f"{held.request_id}.json"
    assert VALUES[0] in held_file.read_text()          # values live here, and only while held
    assert g.approvals.pending(now=held.created + DEFAULT_TTL_S + 1) == []
    assert not held_file.exists()
    assert not any(v in p.read_text(errors="ignore")
                   for p in (tmp_path / "home").rglob("*") if p.is_file() for v in VALUES)
