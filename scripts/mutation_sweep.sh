#!/usr/bin/env bash
# Mutation testing: are the tests actually load-bearing?
#
# A green test suite proves the code passes the tests. It does not prove the
# tests would notice if the code broke. This script answers the second
# question the only way it can be answered: sabotage one security check in
# src/main.rs at a time, re-run every suite, and see which tests go red.
#
# A mutant that SURVIVES is a hole — that check could be deleted tomorrow and
# nothing would tell you. Every mutant below is a check that, if removed, lets
# a false receipt verify.
#
#   scripts/mutation_sweep.sh
#
# src/main.rs is restored on exit, including on interrupt.
set -uo pipefail
cd "$(dirname "$0")/.."

PRISTINE="$(mktemp)"
cp src/main.rs "$PRISTINE"
restore() { cp "$PRISTINE" src/main.rs; rm -f "$PRISTINE"; }
trap restore EXIT INT TERM

SURVIVORS=0
TOTAL=0

run_mutant() {
  local name="$1" old="$2" new="$3"
  TOTAL=$((TOTAL + 1))
  cp "$PRISTINE" src/main.rs
  if ! python3 - "$old" "$new" <<'PY'
import sys
src = open("src/main.rs").read()
old, new = sys.argv[1], sys.argv[2]
if old not in src:
    sys.exit(3)
open("src/main.rs", "w").write(src.replace(old, new, 1))
PY
  then
    echo "$name: PATCH FAILED — src/main.rs changed shape, update this mutant"
    SURVIVORS=$((SURVIVORS + 1))
    return
  fi

  local out count names
  # --no-fail-fast matters: without it cargo stops at the first failing test
  # binary and later suites never run, silently under-reporting coverage.
  out=$(cargo test --no-fail-fast --test integration --test adversarial --test signet 2>&1)
  # cargo prints "error: test failed" for ordinary failures, so compile errors
  # must be matched specifically rather than by any line starting with "error".
  if echo "$out" | grep -qE "could not compile|^error\[E"; then
    echo "$name: DID NOT COMPILE (mutant invalid, not a coverage result)"
    return
  fi
  count=$(echo "$out" | grep -oE "[0-9]+ failed" | awk '{s+=$1} END {print s+0}')
  names=$(echo "$out" | grep -E "^test .+ \.\.\. FAILED" | sed 's/^test //; s/ \.\.\. FAILED//' | sort | tr '\n' ' ')
  if [ "$count" = "0" ]; then
    echo "$name: *** SURVIVED — no test caught this ***"
    SURVIVORS=$((SURVIVORS + 1))
  else
    echo "$name: caught by $count"
    echo "    ${names}"
  fi
}

echo "### Mutation sweep — sabotaging one verifier check at a time"
echo

run_mutant "M1  DLEQ result ignored" \
'match dleq_verify_proof(
        code.scan,
        tweak_point,
        shared_secret,
        &proof,
        generator(),
        Some(&m),
    ) {
        Ok(true) =>' \
'match Ok::<bool, String>(true) {
        Ok(true) =>'

run_mutant "M2  spend signature always accepted" \
'.unwrap_or(false);
                        if !sig_ok {' \
'.unwrap_or(false);
                        let sig_ok = true;
                        if !sig_ok {'

run_mutant "M3  txid never recomputed from cached bytes" \
'    let real_txid = tx.compute_txid().to_string();
    if real_txid != bundle.txid {' \
'    let real_txid = bundle.txid.clone();
    if real_txid != bundle.txid {'

run_mutant "M4  'paid' claim not checked against derived outputs" \
'            for b_out in &bundle.outputs {
                if !found_vouts.contains(&b_out.vout) {' \
'            for b_out in &bundle.outputs {
                if false && !found_vouts.contains(&b_out.vout) {'

run_mutant "M5  'not_paid' claim not contradicted by found payments" \
'        "not_paid" => {
            if !founds.is_empty() {' \
'        "not_paid" => {
            if false && !founds.is_empty() {'

run_mutant "M6  challenge stops binding the verifier" \
'let data = format!("{BUNDLE_VERSION}|challenge|{verifier}|{txid}|{address}");' \
'let _ = verifier;
    let data = format!("{BUNDLE_VERSION}|challenge|{txid}|{address}");'

run_mutant "M7  challenge stops binding the transaction" \
'let data = format!("{BUNDLE_VERSION}|challenge|{verifier}|{txid}|{address}");' \
'let _ = txid;
    let data = format!("{BUNDLE_VERSION}|challenge|{verifier}|{address}");'

run_mutant "M8  prevout/input count mismatch tolerated" \
'    if pvs.len() != tx.input.len() {' \
'    if false && pvs.len() != tx.input.len() {'

run_mutant "M9  unknown claim strings treated as paid" \
'        other => fail_verdict(&bundle, steps, "check_claim", format!("unknown claim '"'"'{other}'"'"'")),' \
'        _ => "PAID_PROVEN",'

run_mutant "M10 'paid' accepted with no matching output at all" \
'            if founds.is_empty() {
                fail_verdict(
                    &bundle,
                    steps,
                    "check_claim",
                    "claim is '"'"'paid'"'"' but no output matches the genuine secret".into(),
                );
            }' \
'            if false {
                fail_verdict(&bundle, steps, "check_claim", "unreachable".into());
            }'

run_mutant "M11 challenge stops binding the address" \
'let data = format!("{BUNDLE_VERSION}|challenge|{verifier}|{txid}|{address}");' \
'let _ = address;
    let data = format!("{BUNDLE_VERSION}|challenge|{verifier}|{txid}");'

run_mutant "M12 ownership sig checked against a derived key, not the on-chain one" \
'                            let spk = spout.script_pubkey.as_bytes();
                            let xonly = XOnlyPublicKey::from_slice(spk.get(2..34)?).ok()?;' \
'                            let xonly = code.spend.x_only_public_key().0;'

run_mutant "M13 scanning uses the scan key where the spend key belongs" \
'    let founds: Vec<SpOut> = scan_all_k(code.spend, &tx, shared_secret)' \
'    let founds: Vec<SpOut> = scan_all_k(code.scan, &tx, shared_secret)'

run_mutant "M14 DLEQ verified against the wrong base point" \
'    match dleq_verify_proof(
        code.scan,
        tweak_point,
        shared_secret,
        &proof,
        generator(),
        Some(&m),
    ) {' \
'    match dleq_verify_proof(
        code.scan,
        generator(),
        shared_secret,
        &proof,
        generator(),
        Some(&m),
    ) {'

run_mutant "M15 scan stops at the first empty slot (pre-audit behaviour)" \
'    for k in 0..=K_MAX {' \
'    for k in 0..=0 {'

run_mutant "M16 input pubkeys not bound to the coins they spend" \
'        } else if prevout.script_pubkey.is_p2wpkh() {
            if witness_pubkey()? != spk[2..22] {' \
'        } else if prevout.script_pubkey.is_p2wpkh() {
            if false && witness_pubkey()? != spk[2..22] {'

run_mutant "M17 key file not checked against the address it names" \
'    if derived != keys.address {' \
'    if false && derived != keys.address {'

echo
if [ "$SURVIVORS" -eq 0 ]; then
  echo "### $TOTAL mutants, 0 survivors — every sabotaged check was caught."
else
  echo "### $TOTAL mutants, $SURVIVORS SURVIVED — those checks are untested."
  exit 1
fi
