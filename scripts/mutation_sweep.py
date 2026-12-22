#!/usr/bin/env python3
"""Mutation testing: would the tests notice if a security check broke?

A green suite shows that the code passes the tests, not that the tests would
catch a broken check. This script removes or weakens one check at a time and
runs the whole workspace's tests. At least one test must fail for every mutant.
A mutant that survives is a check nobody would miss: a hole.

    scripts/mutation_sweep.py [--jobs N] [--list] [NAME ...]

Each worker runs in its own copy of the tree (with its own target directory),
so the checkout is never modified. Set BITCOIND to include the regtest test.
Exit status: 0 when every mutant is killed, 1 otherwise.
"""
import argparse
import os
import queue
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
C = "crates/core/src/"

# (name, file, text to replace, replacement). Each text must occur exactly once.
MUTANTS = [
    ("codes of any version or length accepted", C + "network.rs",
     "if data.len() != 113 || !data.starts_with(['q', 'Q']) {", "if false {"),
    ("outputs above 21 million bitcoin accepted", C + "evidence.rs",
     ".filter(|total| *total <= max)", ".filter(|_| true)"),
    ("any number of Bitcoin attestations accepted", C + "ots.rs",
     "if proof.bitcoin.len() > MAX_BITCOIN {", "if false {"),
    ("attestation limit off by one", C + "ots.rs",
     "if proof.bitcoin.len() > MAX_BITCOIN {", "if proof.bitcoin.len() >= MAX_BITCOIN {"),
    ("repeated attestations counted", C + "ots.rs",
     "        proof.bitcoin.dedup();\n", ""),
    ("null accepted for optional fields", C + "receipt.rs",
     "T::deserialize(d).map(Some)", "Option::<T>::deserialize(d)"),
    # Evidence: the transaction, its parents, and the block.
    ("64-byte transactions accepted", C + "evidence.rs",
     "if tx.base_size() == 64 {", "if tx.base_size() == 0 {"),
    ("parents not matched by txid", C + "evidence.rs",
     "let parent = by_id.get(&coin.txid).ok_or(", "let parent = by_id.values().next().ok_or("),
    ("unknown SegWit inputs counted", C + "evidence.rs",
     "if contributions.contains(&Contribution::UnknownSegwit) {", "if false {"),
    ("input hash over the first input only", C + "evidence.rs",
     "for txin in &tx.input {\n        smallest.update", "for txin in tx.input.iter().take(1) {\n        smallest.update"),
    ("anchor network ignored", C + "evidence.rs",
     "if anchor.network != network {", "if false {"),
    ("merkle proof ignored", C + "evidence.rs",
     "    if merkle::root(", "    if false && merkle::root("),
    ("block not compared with the chain view", C + "evidence.rs",
     "if block.height != anchor.height || block_hash != anchor.block_hash {", "if false {"),
    ("confirmations off by one", C + "evidence.rs",
     ".and_then(|depth| depth.checked_add(1))", ".and_then(|depth| depth.checked_add(2))"),
    ("hash-only inputs proven when unconfirmed", C + "evidence.rs",
     "KeyKnowledge::HashOnly => self.inclusion.is_none(),", "KeyKnowledge::HashOnly => false,"),
    ("script-path inputs counted as proven", C + "evidence.rs",
     "KeyKnowledge::None => true,", "KeyKnowledge::None => false,"),
    # Merkle proofs.
    ("CVE-2012-2459 duplicate node accepted", C + "merkle.rs",
     "if is_right && node == *sibling {", "if false {"),
    ("CVE-2017-12842 64-byte node accepted", C + "merkle.rs",
     "if reads_as_transaction(&pair) {", "if false {"),
    ("merkle index not bounded", C + "merkle.rs",
     "|| u64::from(index) >> branch.len() != 0", ""),
    ("64-byte node value not bounded", C + "merkle.rs",
     "&& value <= MAX_MONEY", ""),
    # Input classification and signatures.
    ("taproot scriptSig allowed", C + "inputs.rs",
     "if !txin.script_sig.is_empty() {\n            return fail(\"a taproot spend", "if false {\n            return fail(\"a taproot spend"),
    ("NUMS script path counted", C + "inputs.rs",
     "Some(internal) if internal == NUMS_H =>", "Some(internal) if internal == [0u8; 32] =>"),
    ("P2SH redeem script not checked", C + "inputs.rs",
     "if hash160::Hash::hash(&script_sig[1..]).to_byte_array() != program[2..22] {", "if false {"),
    ("P2WPKH key not checked against the coin", C + "inputs.rs",
     "if hash160::Hash::hash(pubkey).to_byte_array() != keyhash {", "if false {"),
    ("uncompressed key counted", C + "inputs.rs",
     "if pubkey.len() != COMPRESSED {", "if false {"),
    ("P2PKH witness allowed", C + "inputs.rs",
     "if !txin.witness.is_empty() {\n            return fail(\"a P2PKH", "if false {\n            return fail(\"a P2PKH"),
    # Not a mutant: which 33-byte window matches does not matter, because only
    # identical bytes hash to the coin's key hash. BIP352's "last" is kept anyway.
    ("SegWit v2+ treated as skipped", C + "inputs.rs",
     "v.to_num() > 1", "v.to_num() > 16"),
    ("annex not removed", C + "inputs.rs",
     "        stack.pop();\n", ""),
    ("taproot signature not verified", C + "inputs.rs",
     "secp.verify_schnorr(&signature.signature, &Message::from(sighash), &output_key)\n                .map_err(|_| bad_signature)?;",
     "let _ = secp.verify_schnorr(&signature.signature, &Message::from(sighash), &output_key);"),
    ("explicit SIGHASH_DEFAULT byte accepted", C + "inputs.rs",
     "if raw.len() == 65 && raw[64] == TapSighashType::Default as u8 {", "if false {"),
    ("ECDSA signature not verified", C + "inputs.rs",
     "secp.verify_ecdsa(&message, &signature.signature, &key.key)\n                    .map_err(|_| bad_signature)?;",
     "let _ = secp.verify_ecdsa(&message, &signature.signature, &key.key);"),
    ("SegWit signature need not be DER", C + "inputs.rs",
     "secp256k1::ecdsa::Signature::from_der(der).map_err(|_| bad_signature.clone())?;",
     "match secp256k1::ecdsa::Signature::from_der(der) { Ok(s) => s, Err(_) => return Ok(Contribution::Key(InputKey { knowledge: KeyKnowledge::HashOnly, ..key })) };"),
    ("NUMS script path not committed", C + "inputs.rs",
     "check_script_path(&secp, index, txin, &prevouts[index].script_pubkey)?;", ""),
    ("script path not committed", C + "inputs.rs",
     "check_script_path(secp, index, txin, &coin.script_pubkey)?;", ""),
    # The receipt and its statement.
    ("statement omits the verifier", C + "receipt.rs",
     "            self.address,\n            self.verifier,\n", "            self.address,\n"),
    ("statement fields not length-prefixed", C + "receipt.rs",
     "bytes.extend((field.len() as u32).to_be_bytes());", ""),
    ("control characters in the verifier name", C + "receipt.rs",
     "if name.chars().any(char::is_control) {", "if false {"),
    ("verifier name not bounded", C + "receipt.rs",
     "if name.len() > MAX_VERIFIER_LEN {", "if false {"),
    ("version not checked first", C + "receipt.rs",
     "if header.version != VERSION {", "if false {"),
    # The proof.
    ("DLEQ challenge ignores the message", C + "dleq.rs",
     "        parts.push(m);\n    }\n    reduce(tagged_hash(\"BIP0374/challenge\"",
     "    }\n    reduce(tagged_hash(\"BIP0374/challenge\""),
    # Verification.
    ("code not in canonical form", C + "verify.rs",
     "if code.to_string() != receipt.address {", "if false {"),
    ("network not checked", C + "verify.rs",
     "if receipt.network != network_name(tx.network()) || !code_fits(code.network, tx.network()) {", "if false {"),
    ("txid not checked", C + "verify.rs",
     "if receipt.txid != tx.txid().to_string() {", "if false {"),
    ("expectations not enforced", C + "verify.rs",
     "Some(expected) if expected == actual => checked.push(what),", "Some(_) => checked.push(what),"),
    ("not-payable reason not compared", C + "verify.rs",
     "(Err(actual), Some(stated)) if actual == stated =>", "(Err(actual), Some(_)) =>"),
    ("secret given where none can exist", C + "verify.rs",
     "if receipt.shared_secret.is_some() || receipt.dleq_proof.is_some() {", "if false {"),
    ("false not-payable claim accepted", C + "verify.rs",
     "(Ok(_), Some(stated)) => {",
     "(Ok(shared), Some(_)) => shared,\n        #[allow(unreachable_patterns)]\n        (Ok(_), Some(stated)) => {"),
    ("DLEQ proof not checked", C + "verify.rs",
     "if !dleq::verify(public, base, &secret, &proof, Some(digest)) {", "if false {"),
    ("prover role not bound", C + "verify.rs",
     "Prover::Sender => (&shared.tweak_point, &code.scan),", "Prover::Sender => (&code.scan, &shared.tweak_point),"),
    ("upper-case hex accepted", C + "verify.rs",
     "if text.bytes().any(|b| b.is_ascii_uppercase()) {", "if false {"),
    ("paid with no payment", C + "verify.rs",
     "(Claim::Paid, true) => {\n            return Err((", "(Claim::Paid, true) if false => {\n            return Err(("),
    ("not paid despite a payment", C + "verify.rs",
     "(Claim::NotPaid, false) => {", "(Claim::NotPaid, false) if false => {"),
    ("outputs listed not compared", C + "verify.rs",
     "if !listed.eq(payments.iter().map(|p| (p.vout, p.k, p.amount_sats))) {", "if false {"),
    ("ownership by a sender accepted", C + "verify.rs",
     "let valid = receipt.prover == Prover::Receiver && {", "let valid = {"),
    ("ownership signature not verified", C + "verify.rs",
     ".verify_schnorr(&signature, &message, &key)\n                .is_ok()", ".verify_schnorr(&signature, &message, &key)\n                .is_ok() || true"),
    ("timestamp of something else accepted", C + "verify.rs",
     "if !proof.commits_to(&receipt.address) {", "if false {"),
    ("timestamp block not compared", C + "verify.rs",
     "if header.merkle_root.to_byte_array() != attestation.merkle_root {", "if false {"),
    ("timestamp gap ignored", C + "verify.rs",
     "Some(age) if age < gap =>", "Some(age) if age < 1 =>"),
    ("timestamp at the payment's own time accepted", C + "verify.rs",
     "None | Some(0) => TimestampStatus::AfterPayment", "None => TimestampStatus::AfterPayment"),
    ("vouching without naming the code", C + "verify.rs",
     "|| (address_known && policy.code_known_before_payment)", "|| policy.code_known_before_payment"),
    ("sender receipt genuine without naming the code", C + "verify.rs",
     "(Claim::Paid, Prover::Sender) => address_known,", "(Claim::Paid, Prover::Sender) => true,"),
    ("minimum confirmations ignored", C + "verify.rs",
     "let needed = policy.min_confirmations.max(1);", "let needed = 1;"),
    ("unconfirmed counted as proven", C + "verify.rs",
     "report.verdict = if confirmations < needed {", "report.verdict = if confirmations < needed && false {"),
    ("script-path caveat dropped", C + "verify.rs",
     ".any(|i| i.knowledge == KeyKnowledge::None)", ".any(|i| i.knowledge == KeyKnowledge::None && false)"),
    ("shared-inputs caveat dropped", C + "verify.rs",
     "&& tx.transaction().input.len() > 1", "&& tx.transaction().input.len() > 1000"),
    # OpenTimestamps.
    ("OTS trailing data accepted", C + "ots.rs",
     "if !reader.0.is_empty() {\n            return Err(OtsError(\"trailing data\"));", "if false {\n            return Err(OtsError(\"trailing data\"));"),
    ("OTS attestation on a short message", C + "ots.rs",
     ".map_err(|_| OtsError(\"a Bitcoin attestation must commit to 32 bytes\"))?;",
     ".unwrap_or([0u8; 32]);"),
    ("OTS nesting not bounded", C + "ots.rs",
     "if depth > MAX_DEPTH {", "if false {"),
    # Scanning.
    ("fewer than 256 slots scanned", C + "payments.rs",
     ".clamp(K_MIN, K_MAX)", ".clamp(1, K_MAX)"),
    # Proving.
    ("prover signs unconfirmed transactions", C + "prove.rs",
     "if self.tx.inclusion().is_none() && !self.options.allow_unconfirmed {", "if false {"),
    ("prover reveals with unproven inputs", C + "prove.rs",
     "inputs if inputs.is_empty() || self.options.allow_unproven_inputs => Ok(()),", "_ => Ok(()),"),
    ("sender denial allowed", C + "prove.rs",
     "if claim == Claim::NotPaid && !options.allow_sender_denial {", "if false {"),
]


def apply(tree, file, old, new):
    path = os.path.join(tree, file)
    with open(path) as f:
        text = f.read()
    if text.count(old) != 1:
        return None
    with open(path, "w") as f:
        f.write(text.replace(old, new))
    return text


def copy_tree(dest):
    ignore = shutil.ignore_patterns("target", ".git", "data", "__pycache__", "crosscheck")
    shutil.copytree(ROOT, dest, ignore=ignore, dirs_exist_ok=True)


def cargo_test(tree, timeout):
    cmd = ["cargo", "test", "--workspace", "--no-fail-fast", "-q"]
    env = {**os.environ, "CARGO_TARGET_DIR": os.path.join(tree, "target")}
    p = subprocess.run(cmd, cwd=tree, env=env, capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout + p.stderr


def run_mutant(tree, mutant, timeout):
    name, file, old, new = mutant
    pristine = apply(tree, file, old, new)
    if pristine is None:
        return name, "PATCH FAILED", f"{file}: the text to replace is not there exactly once"
    try:
        code, out = cargo_test(tree, timeout)
    except subprocess.TimeoutExpired:
        return name, "killed", "the tests timed out"
    finally:
        with open(os.path.join(tree, file), "w") as f:
            f.write(pristine)
    if "could not compile" in out or "\nerror[E" in out:
        return name, "DID NOT COMPILE", out[-600:]
    # `cargo test -q` prints a "---- name stdout ----" header for each failure.
    failed = sorted(set(re.findall(r"^---- (\S+) stdout ----$", out, re.M)))
    if code != 0 and failed:
        return name, "killed", ", ".join(failed[:4]) + (" …" if len(failed) > 4 else "")
    if code != 0:
        return name, "killed", "a test binary failed"
    return name, "SURVIVED", "no test failed"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--jobs", type=int, default=1, help="workers, each with its own tree")
    ap.add_argument("--timeout", type=int, default=600, help="seconds per test run")
    ap.add_argument("--list", action="store_true", help="check every mutant applies, then stop")
    ap.add_argument("names", nargs="*", help="run only mutants whose name contains one of these")
    args = ap.parse_args()

    mutants = [m for m in MUTANTS if not args.names or any(n in m[0] for n in args.names)]
    bad = 0
    for name, file, old, _ in mutants:
        with open(os.path.join(ROOT, file)) as f:
            if f.read().count(old) != 1:
                print(f"{name}: PATCH FAILED ({file} changed shape; update this mutant)")
                bad += 1
    if args.list or bad:
        print(f"{len(mutants) - bad} of {len(mutants)} mutants apply")
        return 1 if bad else 0

    base = tempfile.mkdtemp(prefix="mutation-sweep-")
    work = queue.Queue()
    for m in mutants:
        work.put(m)
    results, lock = [], threading.Lock()

    def worker(i):
        tree = os.path.join(base, f"w{i}")
        copy_tree(tree)
        code, out = cargo_test(tree, args.timeout)  # also builds everything once
        if code != 0:
            with lock:
                results.append(("(baseline)", "BASELINE FAILED", out[-600:]))
            return
        while True:
            try:
                m = work.get_nowait()
            except queue.Empty:
                return
            r = run_mutant(tree, m, args.timeout)
            with lock:
                results.append(r)
                print(f"[{len(results)}/{len(mutants)}] {r[0]}: {r[1]}  ({r[2][:120]})", flush=True)

    start = time.time()
    try:
        threads = [threading.Thread(target=worker, args=(i,)) for i in range(max(1, args.jobs))]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    finally:
        shutil.rmtree(base, ignore_errors=True)

    failures = [r for r in results if r[1] != "killed"]
    for name, status, detail in failures:
        print(f"\n{status}: {name}\n{detail}")
    killed = len(results) - len(failures)
    print(f"\n{killed} of {len(mutants)} mutants killed in {time.time() - start:.0f}s")
    return 0 if killed == len(mutants) else 1


if __name__ == "__main__":
    sys.exit(main())
