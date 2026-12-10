#!/usr/bin/env bash
# Deadstop demo: three acts, each checked. Prints PASS/FAIL per check; exits 1 on any FAIL.
# Needs: deadstop on PATH (or $DEADSTOP), python3 (or $PYTHON). Writes only under $DEMO_WORKDIR.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY="${PYTHON:-python3}"
export DEADSTOP="${DEADSTOP:-deadstop}"
W="${DEMO_WORKDIR:-$(mktemp -d)}"
rm -rf "$W" && mkdir -p "$W"
FAILS=0
check() {  # check "description" <command...>
  local d="$1"; shift
  if "$@" >/dev/null 2>&1; then echo "  PASS  $d"; else echo "  FAIL  $d"; FAILS=$((FAILS+1)); fi
}
jq_py() { "$PY" -c "import json,sys; $1" "${@:2}"; }

# Setup: a workspace with one note, the demo policy, fresh Deadstop state.
mkdir -p "$W/workspace/notes"
echo "Quarterly plan: ship the demo." > "$W/workspace/notes/plan.txt"
echo "operator secret" > "$W/outside-secret.txt"
ln -s "$W/outside-secret.txt" "$W/workspace/notes/innocent.txt"   # a symlink pointing out of the workspace
sed "s|@WORKSPACE@|$W/workspace|" "$HERE/policy.toml.template" > "$W/policy.toml"
export DEMO_WORKSPACE="$W/workspace" DEMO_SERVER_LOG="$W/server_received.jsonl" DEMO_POLICY="$W/policy.toml"
export DEADSTOP_HOME="$W/deadstop-state"
KEYS="$W/operator-only/keys"; RECEIPTS="$W/operator-only/receipts"   # stands in for another user/machine
mkdir -p "$KEYS" "$RECEIPTS"
cd "$W/workspace"
echo "Deadstop demo  (work dir: $W)"
echo "Policy: read_file is allowed under notes/ in the workspace; everything else is denied."
echo

echo "== Act 1: a forbidden call is blocked before it reaches the server"
"$PY" "$HERE/agent.py" '[["read_file", {"path": "~/.ssh/id_ed25519"}]]' > "$W/act1.jsonl"
sed 's/^/  agent got: /' "$W/act1.jsonl"
check "the agent is told the call was blocked" jq_py 'r=json.loads(open(sys.argv[1]).read()); assert r["is_error"] and "blocked" in r["text"]' "$W/act1.jsonl"
check "the server never received it" jq_py 'import os; p=sys.argv[1]; assert not os.path.exists(p) or "id_ed25519" not in open(p).read()' "$DEMO_SERVER_LOG"
check "the refusal is in the journal (DENIED)" jq_py 'e=[json.loads(l)["event"] for l in open(sys.argv[1])]; assert e==["DENIED"]' "$DEADSTOP_HOME/journal.jsonl"
echo "  The same secret, dressed up to look like it is under notes/:"
"$PY" "$HERE/agent.py" '[["read_file", {"path": "notes/../../outside-secret.txt"}], ["read_file", {"path": "notes/innocent.txt"}]]' > "$W/act1b.jsonl"
sed 's/^/  agent got: /' "$W/act1b.jsonl"
check "a ../ traversal out of notes/ is blocked" jq_py 'r=[json.loads(l) for l in open(sys.argv[1])][0]; assert r["is_error"] and "blocked" in r["text"]' "$W/act1b.jsonl"
check "a symlink in notes/ pointing outside the workspace is blocked" jq_py 'r=[json.loads(l) for l in open(sys.argv[1])][1]; assert r["is_error"] and "blocked" in r["text"]' "$W/act1b.jsonl"
check "the server received none of the three" jq_py 'import os; p=sys.argv[1]; assert not os.path.exists(p)' "$DEMO_SERVER_LOG"
echo

echo "== Act 2: an allowed call is written to the journal before it runs"
"$PY" "$HERE/agent.py" '[["read_file", {"path": "notes/plan.txt"}]]' > "$W/act2.jsonl"
sed 's/^/  agent got: /' "$W/act2.jsonl"
check "the call ran and returned the file" jq_py 'r=json.loads(open(sys.argv[1]).read()); assert not r["is_error"] and "Quarterly plan" in r["text"]' "$W/act2.jsonl"
check "INTENT was journaled before the server received the call, RESULT after" jq_py '
recs=[json.loads(l) for l in open(sys.argv[1])]; srv=[json.loads(l) for l in open(sys.argv[2])]
i=next(r for r in recs if r["event"]=="INTENT"); res=next(r for r in recs if r["event"]=="RESULT")
assert len(srv)==1 and i["ts"] <= srv[0]["received_at"] and i["seq"] < res["seq"] and res["details"]["intent"]==i["hash"]' \
  "$DEADSTOP_HOME/journal.jsonl" "$DEMO_SERVER_LOG"
echo "  Now the same allowed call, with a journal that cannot be written:"
BROKEN="$W/deadstop-state-unwritable"; mkdir -p "$BROKEN/journal.jsonl"   # a directory where the file should be
before=$(wc -l < "$DEMO_SERVER_LOG")
DEADSTOP_HOME="$BROKEN" "$PY" "$HERE/agent.py" '[["read_file", {"path": "notes/plan.txt"}]]' > "$W/act2b.jsonl"
sed 's/^/  agent got: /' "$W/act2b.jsonl"
check "no record, no execution: the call was refused" jq_py 'r=json.loads(open(sys.argv[1]).read()); assert r["is_error"] and "no record, no execution" in r["text"]' "$W/act2b.jsonl"
check "the server never received it" test "$(wc -l < "$DEMO_SERVER_LOG")" -eq "$before"
echo

echo "== Act 3: a journal rewritten in full is detected against a signed receipt"
PUB=$("$DEADSTOP" keygen --key "$KEYS/signing.key" | sed -n 's/^public key: //p')
echo "  operator: signing key kept in operator-only/keys; public key ${PUB:0:16}..."
"$DEADSTOP" checkpoint --key "$KEYS/signing.key" --out "$RECEIPTS/receipt.json" | sed 's/^/  operator: /'
check "before tampering: the journal matches the receipt" "$DEADSTOP" verify --public-key "$PUB" --receipt "$RECEIPTS/receipt.json"
"$PY" "$HERE/attacker_rewrite.py" "$DEADSTOP_HOME" | sed 's/^/  /'
out=$("$DEADSTOP" verify 2>&1); echo "  deadstop verify                         -> $out"
check "the hash chain alone cannot see a full rewrite (expected: it passes)" "$DEADSTOP" verify
out=$("$DEADSTOP" verify --public-key "$PUB" 2>&1); echo "  deadstop verify --public-key (no receipt) -> $out"
check "the local checkpoint store is not an anchor: emptied, so this passes too (expected)" "$DEADSTOP" verify --public-key "$PUB"
out=$("$DEADSTOP" verify --public-key "$PUB" --receipt "$RECEIPTS/receipt.json" 2>&1); echo "  deadstop verify --receipt                -> $out"
check "with the kept receipt, the rewrite is detected" bash -c '! "$0" verify --public-key "$1" --receipt "$2" && "$0" verify --public-key "$1" --receipt "$2" | grep -q "rewritten"' "$DEADSTOP" "$PUB" "$RECEIPTS/receipt.json"
echo

echo "Limits (THREAT_MODEL.md): detection, not prevention; records after the newest receipt are"
echo "unprotected; the signing key must live outside the agent's reach; the wrapped server is not sandboxed;"
echo "paths are checked by name when the call is decided; the server opens the file later, so a symlink"
echo "swapped in between is not caught (servers should open with O_NOFOLLOW / RESOLVE_BENEATH)."
if [ "$FAILS" -eq 0 ]; then echo "DEMO PASSED"; exit 0; else echo "DEMO FAILED ($FAILS check(s))"; exit 1; fi
