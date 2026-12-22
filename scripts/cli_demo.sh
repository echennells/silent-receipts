#!/usr/bin/env bash
# The CLI demo: the raw tool, no GUI. Run from the repo root after a fresh demo.
#   scripts/cli_demo.sh "Peter"        <- whom the live receipt is issued to
set -euo pipefail
R="${RECEIPT_BIN:-./receipt}"
VER="${1:-a judge}"
DIR=data/receipts
TXID=$(python3 -c "import json;print(json.load(open('$DIR/auditor-receipt.json'))['txid'])")
STAMP=data/ots/artifacts/address.txt.ots

step() { echo; echo "──────────────────────────────────────────────"; echo "── $1"; echo "\$ $2"; echo; }
# verify exits 3 for a verdict other than proven: show it, don't stop.
check() { "$R" verify --format text "$@" || echo "(exit $?)"; }

step "The published identity (the silent payment code)" "receipt address"
$R address

step "Verify the auditor receipt: public chain data only, no keys" \
     "receipt verify --receipt $DIR/auditor-receipt.json --expect-verifier accountant"
check --receipt "$DIR/auditor-receipt.json" --expect-verifier accountant

step "Issue a receipt to '$VER', with ownership shown" \
     "receipt prove --txid ${TXID:0:8}… --verifier '$VER' --own --timestamp address.txt.ots"
extra=()
[ -f "$STAMP" ] && extra=(--timestamp "$STAMP")
$R prove --txid "$TXID" --verifier "$VER" --own "${extra[@]}" --out "$DIR/live-receipt-cli.json" >/dev/null
echo "issued: $DIR/live-receipt-cli.json (the name '$VER' is bound by the proof)"

step "Verify it as '$VER'" "receipt verify --receipt $DIR/live-receipt-cli.json --expect-verifier '$VER'"
check --receipt "$DIR/live-receipt-cli.json" --expect-verifier "$VER"

step "Someone else presents it" "receipt verify … --expect-verifier 'Mallory'"
check --receipt "$DIR/live-receipt-cli.json" --expect-verifier Mallory

step "Flip ONE hex digit of the secret" "tamper + verify"
python3 - "$DIR" <<'PY'
import json, sys
d = sys.argv[1]
b = json.load(open(f"{d}/live-receipt-cli.json"))
s = list(b["shared_secret"])
s[10] = "0" if s[10] != "0" else "1"
b["shared_secret"] = "".join(s)
json.dump(b, open(f"{d}/live-receipt-cli-tampered.json", "w"), indent=2)
print("changed one digit of shared_secret")
PY
check --receipt "$DIR/live-receipt-cli-tampered.json"

echo
echo "── done. Clean up with: rm $DIR/live-receipt-cli.json $DIR/live-receipt-cli-tampered.json"
