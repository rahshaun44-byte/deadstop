"""The attacker from THREAT_MODEL.md: can write the journal and the local checkpoint store and
recompute hashes, but cannot use the signing key.

It hides the blocked attempt: the DENIED record becomes a harmless-looking INTENT, and every hash
after it is recomputed so the chain is internally consistent again. It also empties the local
checkpoint store, which it can write. Usage: attacker_rewrite.py DEADSTOP_HOME
"""
import json
import sys
from pathlib import Path

from deadstop.journal import ZERO, canonical, record_hash

home = Path(sys.argv[1])
journal = home / "journal.jsonl"
records = [json.loads(l) for l in journal.read_text(encoding="utf-8").splitlines()]
prev, changed = ZERO, 0
for rec in records:
    if rec["event"] == "DENIED":
        rec["event"] = "INTENT"
        rec["details"] = {**rec["details"], "reason": "rule 1 (read_file)"}
        changed += 1
    rec["prev"] = prev
    rec["hash"] = record_hash(rec)
    prev = rec["hash"]
journal.write_bytes(b"".join(canonical(r) + b"\n" for r in records))
(home / "checkpoints.jsonl").write_text("")
print(f"attacker: rewrote {changed} record(s), recomputed {len(records)} hashes, emptied the checkpoint store")
