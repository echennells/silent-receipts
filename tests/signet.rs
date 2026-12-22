//! Real-chain tests: the adversarial matrix, run against transactions that
//! were actually mined on signet.
//!
//! `integration.rs` and `adversarial.rs` build transactions in-process. That
//! makes them fast and total — every input is under the test's control — but
//! it also makes them self-referential: the code that builds the payment and
//! the code that detects it come from the same crate, so a shared
//! misunderstanding of BIP352 would be invisible to both.
//!
//! The vectors here close that gap. Every transaction below was broadcast,
//! relayed, and mined by signet nodes that know nothing about this repo:
//!
//!   * `faucet-payment` was sent by **silentpayments.dev's faucet** — a sender
//!     implementation we did not write. A receipt that verifies against it
//!     means two independent codebases computed the same shared secret.
//!
//!   * `spend-of-faucet-payment` is our spend of that payment using the
//!     derived key `p_0 = b_spend + t_0`. It is in a block, which means
//!     **signet consensus validated the derivation** the receipt asserts.
//!     Script validation is a harsher reviewer than any assertion here.
//!
//!   * `non-payment` is a real transaction that pays this code nothing.
//!
//! The vectors are public data only — transaction bytes, prevouts, and the
//! receipts themselves. No key material ships with them, so these tests run
//! from a fresh clone with no network and no secrets. Rebuild them with
//! `python3 scripts/build_signet_vectors.py`.
//!
//! Run:  cargo test --test signet

use std::collections::BTreeMap;
use std::fs;
use std::process::Command;

use bdk_sp::bitcoin::consensus::encode::deserialize as consensus_deserialize;
use bdk_sp::bitcoin::hashes::{sha256, Hash};
use bdk_sp::bitcoin::key::Parity;
use bdk_sp::bitcoin::secp256k1::{
    schnorr, Keypair, Message, PublicKey, Secp256k1, SecretKey, XOnlyPublicKey,
};
use bdk_sp::bitcoin::{Amount, Network, ScriptBuf, Transaction, TxOut};
use bdk_sp::compute_shared_secret;
use bdk_sp::encoding::SilentPaymentCode;
use bdk_sp::hashes::get_shared_secret;
use bdk_sp::receive::{compute_tweak_data, scan_txouts};
use dleq::dleq_generate_proof;
use serde::Deserialize;
use serde_json::{json, Value};

const BUNDLE_VERSION: &str = "silent-receipts/v0";

// ---------- vectors ----------

#[derive(Deserialize)]
struct TxVector {
    txid: String,
    role: String,
    #[allow(dead_code)]
    note: String,
    block_height: u64,
    #[allow(dead_code)]
    block_hash: String,
    expected_claim: Option<String>,
}

#[derive(Deserialize)]
struct Manifest {
    network: String,
    transactions: Vec<TxVector>,
}

#[derive(Deserialize)]
struct PrevoutJson {
    scriptpubkey: String,
    value: u64,
}

#[derive(Deserialize, Debug)]
struct Step {
    step: String,
    ok: bool,
    detail: String,
}

#[derive(Deserialize, Debug)]
struct VerdictOutput {
    vout: u32,
    amount_sats: u64,
    spend_sig: String,
}

#[derive(Deserialize, Debug)]
struct Verdict {
    verdict: String,
    address: String,
    txid: String,
    #[allow(dead_code)]
    verifier: String,
    #[allow(dead_code)]
    claim: String,
    outputs: Vec<VerdictOutput>,
    steps: Vec<Step>,
}

impl Verdict {
    fn failed_step(&self) -> &Step {
        self.steps
            .iter()
            .find(|s| !s.ok)
            .unwrap_or_else(|| panic!("expected a failed step, got {:#?}", self.steps))
    }
}

fn vectors_dir() -> String {
    format!("{}/tests/vectors/signet", env!("CARGO_MANIFEST_DIR"))
}

fn manifest() -> Manifest {
    let raw = fs::read_to_string(format!("{}/manifest.json", vectors_dir()))
        .expect("vectors missing — run scripts/build_signet_vectors.py");
    serde_json::from_str(&raw).expect("manifest parse")
}

fn tx_for(role: &str) -> TxVector {
    manifest()
        .transactions
        .into_iter()
        .find(|t| t.role == role)
        .unwrap_or_else(|| panic!("no vector with role {role}"))
}

fn load_tx(txid: &str) -> (Transaction, Vec<TxOut>) {
    let d = vectors_dir();
    let hexs = fs::read_to_string(format!("{d}/{txid}.hex")).expect("tx hex vector");
    let tx: Transaction =
        consensus_deserialize(&hex::decode(hexs.trim()).unwrap()).expect("tx deserialize");
    let pvs: Vec<PrevoutJson> =
        serde_json::from_str(&fs::read_to_string(format!("{d}/{txid}.prevouts.json")).unwrap())
            .expect("prevouts parse");
    let prevouts = pvs
        .iter()
        .map(|p| TxOut {
            value: Amount::from_sat(p.value),
            script_pubkey: ScriptBuf::from_hex(&p.scriptpubkey).unwrap(),
        })
        .collect();
    (tx, prevouts)
}

fn bundle(name: &str) -> Value {
    let path = format!("{}/bundles/{name}.json", vectors_dir());
    serde_json::from_str(&fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}")))
        .expect("bundle parse")
}

fn scratch(label: &str) -> String {
    let dir = format!("/tmp/sr-signet-{label}");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Verify a bundle with the real CLI against the real cached chain data.
fn verify(dir: &str, name: &str, b: &Value) -> Verdict {
    let path = format!("{dir}/{name}.json");
    fs::write(&path, serde_json::to_string_pretty(b).unwrap()).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_receipt"))
        .args(["verify", "--bundle", &path, "--cache", &vectors_dir()])
        .output()
        .expect("verify spawn");
    let stdout = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!(
            "verdict parse: {e}\nstdout: {stdout}\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn secp() -> Secp256k1<bdk_sp::bitcoin::secp256k1::All> {
    Secp256k1::new()
}

fn generator() -> PublicKey {
    let mut one = [0u8; 32];
    one[31] = 1;
    PublicKey::from_secret_key(&secp(), &SecretKey::from_slice(&one).unwrap())
}

fn challenge(verifier: &str, txid: &str, address: &str) -> [u8; 32] {
    let data = format!("{BUNDLE_VERSION}|challenge|{verifier}|{txid}|{address}");
    sha256::Hash::hash(data.as_bytes()).to_byte_array()
}

// =========================================================================
// The vectors are what they claim to be
// =========================================================================

/// Before trusting any verdict below: the vectors must be real, mined, signet
/// transactions whose bytes hash to the txids they are filed under. A vector
/// set that silently drifted would make every other test in this file a
/// statement about nothing.
#[test]
fn vectors_are_mined_signet_transactions_with_matching_txids() {
    let m = manifest();
    assert_eq!(m.network, "signet");
    assert!(
        m.transactions.len() >= 4,
        "expected the full vector set, found {}",
        m.transactions.len()
    );

    for t in &m.transactions {
        let (tx, prevouts) = load_tx(&t.txid);
        assert_eq!(
            tx.compute_txid().to_string(),
            t.txid,
            "vector {} does not hash to its filename — the bytes were altered",
            t.role
        );
        assert_eq!(
            prevouts.len(),
            tx.input.len(),
            "vector {}: prevout count disagrees with input count",
            t.role
        );
        assert!(
            t.block_height > 0,
            "vector {} is not recorded as mined",
            t.role
        );
    }
}

// =========================================================================
// Positive: honest receipts about real payments
// =========================================================================

/// INTEROPERABILITY — the test this whole file exists for.
///
/// The faucet payment was constructed by silentpayments.dev, not by us. If our
/// notion of the BIP352 shared secret differed from theirs by so much as a
/// hash input, no slot would match and the receipt would be unmintable. It
/// verifies, so both implementations agree.
#[test]
fn receipt_for_an_externally_sent_payment_verifies() {
    let dir = scratch("faucet");
    let t = tx_for("faucet-payment");
    let v = verify(&dir, "faucet", &bundle("faucet-payment"));

    assert_eq!(
        v.verdict, "PAID_PROVEN",
        "a payment from an INDEPENDENT sender implementation failed to verify"
    );
    assert_eq!(v.txid, t.txid);
    assert!(!v.outputs.is_empty());
    assert!(v.steps.iter().all(|s| s.ok), "steps: {:#?}", v.steps);
}

/// The ownership tier against real coins: the BIP340 signature must verify
/// under the x-only key that the *on-chain* output actually pays to. Checking
/// it here — outside the CLI, against bytes read from the transaction —
/// ensures the CLI is not merely agreeing with itself.
#[test]
fn ownership_signature_verifies_under_the_on_chain_output_key() {
    let dir = scratch("faucet-own");
    let b = bundle("faucet-payment-own");
    let v = verify(&dir, "faucet-own", &b);
    assert_eq!(v.verdict, "PAID_PROVEN");
    assert!(
        v.outputs.iter().all(|o| o.spend_sig == "valid"),
        "ownership tier did not verify: {:#?}",
        v.outputs
    );

    // Independent re-check, straight from the transaction bytes.
    let t = tx_for("faucet-payment");
    let (tx, _) = load_tx(&t.txid);
    let m = challenge(
        b["verifier"].as_str().unwrap(),
        b["txid"].as_str().unwrap(),
        b["address"].as_str().unwrap(),
    );
    let secp = secp();
    let mut checked = 0;
    for out in b["outputs"].as_array().unwrap() {
        let vout = out["vout"].as_u64().unwrap() as usize;
        let sig_hex = out["spend_sig"].as_str().expect("--own bundle needs a sig");
        let spk = tx.output[vout].script_pubkey.as_bytes();
        let xonly = XOnlyPublicKey::from_slice(&spk[2..34]).unwrap();
        let sig = schnorr::Signature::from_slice(&hex::decode(sig_hex).unwrap()).unwrap();
        secp.verify_schnorr(&sig, &Message::from_digest(m), &xonly)
            .unwrap_or_else(|e| panic!("vout {vout}: signature invalid under on-chain key: {e}"));
        checked += 1;
    }
    assert!(checked > 0, "no ownership signatures were checked");
}

/// CONSENSUS AS THE ORACLE.
///
/// The faucet receipt claims a specific output of a specific transaction was a
/// payment to this code, detectable at `p_0 = b_spend + t_0`. A later
/// transaction spends exactly that outpoint — and it is in a block, which
/// means every signet node ran the taproot key-path check and accepted a
/// signature under that derived key.
///
/// So the derivation is not merely self-consistent: the Bitcoin network
/// validated it. This test ties the receipt to that fact.
#[test]
fn the_claimed_output_was_later_spent_and_bitcoin_accepted_it() {
    let dir = scratch("spend-link");
    let payment = tx_for("faucet-payment");
    let spend = tx_for("spend-of-faucet-payment");

    let v = verify(&dir, "faucet", &bundle("faucet-payment"));
    assert_eq!(v.verdict, "PAID_PROVEN");
    let claimed: Vec<u32> = v.outputs.iter().map(|o| o.vout).collect();

    let (spend_tx, _) = load_tx(&spend.txid);
    let spent: Vec<(String, u32)> = spend_tx
        .input
        .iter()
        .map(|i| {
            (
                i.previous_output.txid.to_string(),
                i.previous_output.vout,
            )
        })
        .collect();

    let hit = claimed.iter().find(|vout| {
        spent
            .iter()
            .any(|(txid, v)| txid == &payment.txid && v == *vout)
    });
    let vout = hit.unwrap_or_else(|| {
        panic!(
            "the spend tx does not consume any output the receipt claims.\n\
             receipt claims vouts {claimed:?} of {}\n spend consumes {spent:?}",
            payment.txid
        )
    });

    // The spend is a taproot key-path spend: a lone 64/65-byte signature.
    let input = spend_tx
        .input
        .iter()
        .find(|i| i.previous_output.vout == *vout)
        .unwrap();
    assert_eq!(
        input.witness.len(),
        1,
        "expected a key-path spend (single witness element)"
    );
    let sig_len = input.witness.iter().next().unwrap().len();
    assert!(
        sig_len == 64 || sig_len == 65,
        "witness element is {sig_len} bytes, not a BIP340 signature"
    );
    assert!(
        spend.block_height >= payment.block_height,
        "the spend cannot precede the payment"
    );
}

/// A proven non-payment about a real transaction: Attack 1's defence, on
/// chain data. The claimant points at a real signet tx and says "that was me
/// paying you"; the receipt proves the tx paid this code nothing.
#[test]
fn non_payment_receipt_about_a_real_transaction_verifies() {
    let dir = scratch("nonpay");
    let v = verify(&dir, "nonpay", &bundle("non-payment"));
    assert_eq!(v.verdict, "NOT_PAID_PROVEN");
    assert!(v.outputs.is_empty());
    assert!(v.steps.iter().all(|s| s.ok));
}

/// Every bundle in the vector set verifies to the verdict its manifest entry
/// predicts. Catches a vector regenerated against a different identity, or a
/// bundle that quietly stopped matching its transaction.
#[test]
fn every_vector_bundle_matches_its_declared_claim() {
    let dir = scratch("all-vectors");
    let mut checked = 0;
    for t in manifest().transactions {
        let Some(claim) = t.expected_claim else {
            continue;
        };
        for suffix in ["", "-own"] {
            let name = format!("{}{suffix}", t.role);
            let path = format!("{}/bundles/{name}.json", vectors_dir());
            if !std::path::Path::new(&path).exists() {
                continue;
            }
            let b = bundle(&name);
            assert_eq!(b["claim"], claim, "{name}: claim disagrees with manifest");
            assert_eq!(b["txid"], t.txid, "{name}: txid disagrees with manifest");
            let v = verify(&dir, &name, &b);
            let want = if claim == "paid" {
                "PAID_PROVEN"
            } else {
                "NOT_PAID_PROVEN"
            };
            assert_eq!(v.verdict, want, "{name} verified as {}", v.verdict);
            checked += 1;
        }
    }
    assert!(checked >= 4, "only {checked} bundles checked");
}

// =========================================================================
// Negative: the same forgeries, against real chain data
// =========================================================================

/// THE DOCUMENTED FORGERY, ON REAL COINS.
///
/// `adversarial.rs` builds this attack against a synthetic transaction. Here
/// it is against a real mined signet output that belongs to someone else: an
/// attacker who has only watched the chain crafts a silent payment code
/// *backwards* around it and mints a receipt claiming those coins were paid to
/// them. The verifier says PAID_PROVEN.
///
/// The receipt is true about the mathematics and false about the world, and
/// only a timestamp proving the code pre-dates the transaction can tell the
/// difference. This asserts the attack still works — it is the executable form
/// of the README's security model, on real chain data.
#[test]
fn backwards_crafted_code_forges_a_receipt_for_real_signet_coins() {
    let dir = scratch("backwards-real");
    // The faucet payment's *change* output (vout 1) — coins that were never
    // ours and were not spent by us.
    let t = tx_for("faucet-payment");
    let (tx, prevouts) = load_tx(&t.txid);

    let secp = secp();
    let b_point = compute_tweak_data(&tx, &prevouts).expect("real tx must have eligible inputs");

    // Pick any taproot output of the real transaction as the target.
    let (target_vout, target_spk) = tx
        .output
        .iter()
        .enumerate()
        .find(|(_, o)| o.script_pubkey.is_p2tr())
        .map(|(i, o)| (i as u32, o.script_pubkey.clone()))
        .expect("real tx has a taproot output");

    // Attacker's scan key, chosen after seeing the chain.
    let a = SecretKey::from_slice(&[0x3C; 32]).unwrap();
    let s = compute_shared_secret(&a, &b_point);
    let t_0_pub = get_shared_secret(s, 0).public_key(&secp);
    let p_point = XOnlyPublicKey::from_slice(&target_spk.as_bytes()[2..34])
        .unwrap()
        .public_key(Parity::Even);
    let b_spend = p_point.combine(&t_0_pub.negate(&secp)).unwrap();

    let forged_code =
        SilentPaymentCode::new_v0(PublicKey::from_secret_key(&secp, &a), b_spend, Network::Signet);
    let forged_address = forged_code.to_string();

    let found = scan_txouts(b_spend, &BTreeMap::new(), &tx, s).unwrap();
    assert!(
        found.iter().any(|f| f.outpoint.vout == target_vout),
        "forgery construction failed against the real transaction"
    );

    let m = challenge("arbitrator", &t.txid, &forged_address);
    let proof = dleq_generate_proof(a, b_point, &[0x3Du8; 32], generator(), Some(&m)).unwrap();

    let forged = json!({
        "version": BUNDLE_VERSION,
        "network": "signet",
        "address": forged_address,
        "txid": t.txid,
        "verifier": "arbitrator",
        "claim": "paid",
        "shared_secret": hex::encode(s.serialize()),
        "dleq_proof": hex::encode(proof),
        "outputs": [{
            "vout": target_vout, "k": 0,
            "amount_sats": tx.output[target_vout as usize].value.to_sat(),
        }],
    });

    let v = verify(&dir, "backwards-real", &forged);
    assert_eq!(
        v.verdict, "PAID_PROVEN",
        "KNOWN LIMITATION CHANGED: the backwards-crafted-code forgery no longer \
         verifies against real chain data. If deliberate, update the README's \
         security model — the timestamp may no longer be load-bearing."
    );
    // It is a claim about provenance, not identity: the real receiver's code
    // appears nowhere, and the attacker cannot spend the coins.
    assert_ne!(
        v.address,
        bundle("faucet-payment")["address"].as_str().unwrap()
    );
}

/// Attack 2 on real chain data: the receiver of a real signet payment denies
/// it, using the genuine secret and a genuine proof, changing only the claim.
#[test]
fn payment_denial_about_a_real_transaction_is_rejected() {
    let dir = scratch("denial-real");
    let mut denial = bundle("demo-payment");
    assert_eq!(denial["claim"], "paid");
    denial["claim"] = json!("not_paid");
    denial["outputs"] = json!([]);

    let v = verify(&dir, "denial-real", &denial);
    assert_eq!(
        v.verdict, "INVALID",
        "a denial of a real, mined payment was believed"
    );
    assert_eq!(v.failed_step().step, "check_claim");
}

/// The mirror image on real data: a real non-payment relabelled as a payment.
#[test]
fn false_payment_claim_about_a_real_transaction_is_rejected() {
    let dir = scratch("falseclaim-real");
    let mut forged = bundle("non-payment");
    assert_eq!(forged["claim"], "not_paid");
    forged["claim"] = json!("paid");

    let v = verify(&dir, "falseclaim-real", &forged);
    assert_eq!(v.verdict, "INVALID");
    assert_eq!(v.failed_step().step, "check_claim");
}

/// A receipt for one real transaction, repointed at another real transaction.
/// Both are mined, both pay this code — and the receipt still must not move.
#[test]
fn receipt_cannot_be_repointed_between_real_transactions() {
    let dir = scratch("repoint-real");
    let other = tx_for("demo-payment");
    let mut b = bundle("faucet-payment");
    b["txid"] = json!(other.txid);

    let v = verify(&dir, "repoint-real", &b);
    assert_eq!(v.verdict, "INVALID");
    assert_eq!(v.failed_step().step, "verify_dleq");
}

/// CROSS-TRANSACTION CONTAINMENT, on real chain data.
///
/// `demo-payment`, `second-payment` and `live-payment` are three separate
/// mined transactions that all pay the *same* published code. That is the
/// setup that makes the containment claim testable at all: an auditor holding
/// the receipt for one of them must not be able to discover the others, even
/// though the money went to the same place.
///
/// Each secret is checked against every other transaction in the set. All of
/// them must come up empty, while the transaction's own secret finds its
/// payment — otherwise the receipt would be a window onto the receiver's
/// wider history rather than a statement about one transaction.
#[test]
fn a_real_secret_does_not_unlock_the_receivers_other_real_transactions() {
    let roles = ["demo-payment", "second-payment", "live-payment"];
    let address = bundle(roles[0])["address"].as_str().unwrap().to_string();
    let code = SilentPaymentCode::try_from(address.as_str()).unwrap();

    // All three must be the same identity, or the test proves nothing.
    for r in roles {
        assert_eq!(
            bundle(r)["address"].as_str().unwrap(),
            address,
            "vector {r} pays a different code — cross-tx containment needs one identity"
        );
    }

    let mut secrets = Vec::new();
    for r in roles {
        let b = bundle(r);
        let s =
            PublicKey::from_slice(&hex::decode(b["shared_secret"].as_str().unwrap()).unwrap())
                .unwrap();
        secrets.push((r, tx_for(r).txid, s));
    }

    for (owner, _, s) in &secrets {
        for (other, other_txid, _) in &secrets {
            let (tx, _) = load_tx(other_txid);
            let found = scan_txouts(code.spend, &BTreeMap::new(), &tx, *s).unwrap();
            if owner == other {
                assert_eq!(
                    found.len(),
                    1,
                    "{owner}: its own secret should find its own payment"
                );
            } else {
                assert!(
                    found.is_empty(),
                    "LEAK: the {owner} receipt's secret located {} payment(s) in {other}",
                    found.len()
                );
            }
        }
    }

    // Every secret distinct, because every transaction's tweak point is.
    for i in 0..secrets.len() {
        for j in (i + 1)..secrets.len() {
            assert_ne!(secrets[i].2, secrets[j].2, "two transactions shared a secret");
            let (tx_i, pv_i) = load_tx(&secrets[i].1);
            let (tx_j, pv_j) = load_tx(&secrets[j].1);
            assert_ne!(
                compute_tweak_data(&tx_i, &pv_i).unwrap(),
                compute_tweak_data(&tx_j, &pv_j).unwrap(),
                "distinct txs must give distinct tweak points"
            );
        }
    }
}

/// The end-to-end path, on chain: this repo's `receipt send` constructed and
/// signed a silent payment, signet miners accepted it, and `receipt prove`
/// then produced a receipt for it that verifies from public data alone. Send
/// and receive are separate code paths, and this is where they have to meet.
#[test]
fn a_payment_this_repo_broadcast_is_provable_after_mining() {
    let dir = scratch("live");
    let t = tx_for("live-payment");
    assert!(t.block_height > 0, "the live payment must be mined");

    let v = verify(&dir, "live", &bundle("live-payment-own"));
    assert_eq!(v.verdict, "PAID_PROVEN");
    assert_eq!(v.txid, t.txid);
    assert!(
        v.outputs.iter().all(|o| o.spend_sig == "valid"),
        "ownership tier failed on the payment we sent ourselves"
    );

    // The amount the receipt reports must be the amount actually on chain.
    let (tx, _) = load_tx(&t.txid);
    for o in &v.outputs {
        assert_eq!(
            o.amount_sats,
            tx.output[o.vout as usize].value.to_sat(),
            "reported amount disagrees with the mined transaction"
        );
    }
}

/// A tamper sweep over every security-relevant field of a real receipt. Each
/// mutation must be rejected, and rejected at the step that is supposed to
/// catch it — a field caught by the wrong check is a field whose real guard
/// may be missing.
#[test]
fn tamper_sweep_on_a_real_receipt() {
    let dir = scratch("tamper-real");
    let base = bundle("demo-payment-own");
    assert_eq!(verify(&dir, "base", &base).verdict, "PAID_PROVEN");

    let good_secret = base["shared_secret"].as_str().unwrap().to_string();

    let cases: Vec<(&str, Value, &str)> = vec![
        (
            "secret-valid-but-wrong",
            json!({"shared_secret": "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"}),
            "verify_dleq",
        ),
        (
            // An x-coordinate with no corresponding curve point, so the
            // failure has to come from parsing rather than the DLEQ. (A
            // flipped bit is not usable here: roughly half of all x values are
            // on the curve, so it would land in either step depending on the
            // vector.)
            "secret-off-curve",
            json!({"shared_secret": "02ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"}),
            "parse_shared_secret",
        ),
        (
            "proof-zeroed",
            json!({ "shared_secret": good_secret, "dleq_proof": "00".repeat(64) }),
            "verify_dleq",
        ),
        (
            "verifier-relabelled",
            json!({"verifier": "somebody-else"}),
            "verify_dleq",
        ),
        (
            "claim-denied",
            json!({"claim": "not_paid", "outputs": []}),
            "check_claim",
        ),
        (
            "claim-unknown",
            json!({"claim": "definitely-paid"}),
            "check_claim",
        ),
    ];

    for (name, patch, want_step) in cases {
        let mut b = base.clone();
        for (k, v) in patch.as_object().unwrap() {
            b[k] = v.clone();
        }
        let v = verify(&dir, name, &b);
        assert_eq!(v.verdict, "INVALID", "case {name} was accepted");
        assert_eq!(
            v.failed_step().step,
            want_step,
            "case {name} failed at {} (detail: {})",
            v.failed_step().step,
            v.failed_step().detail
        );
    }

    // Ownership signatures, swapped between real outputs where possible, and
    // otherwise replaced with a real signature under the wrong key.
    let mut b = base.clone();
    let secp = secp();
    let wrong_kp = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[0x4D; 32]).unwrap());
    let m = challenge(
        base["verifier"].as_str().unwrap(),
        base["txid"].as_str().unwrap(),
        base["address"].as_str().unwrap(),
    );
    let wrong_sig = secp.sign_schnorr_with_aux_rand(&Message::from_digest(m), &wrong_kp, &[0x02; 32]);
    b["outputs"][0]["spend_sig"] = json!(wrong_sig.to_string());
    let v = verify(&dir, "spendsig-wrong-key", &b);
    assert_eq!(v.verdict, "INVALID");
    assert_eq!(v.failed_step().step, "verify_spend_sig");
}

/// The receipts shipped as vectors must not carry key material. They are
/// committed to a public repository, so this is checked rather than assumed.
#[test]
fn vector_bundles_contain_only_public_material() {
    for t in manifest().transactions {
        for suffix in ["", "-own"] {
            let name = format!("{}{suffix}", t.role);
            let path = format!("{}/bundles/{name}.json", vectors_dir());
            if !std::path::Path::new(&path).exists() {
                continue;
            }
            let b = bundle(&name);
            let obj = b.as_object().expect("bundle is an object");
            let allowed = [
                "version", "network", "address", "txid", "verifier", "claim",
                "shared_secret", "dleq_proof", "outputs",
            ];
            for key in obj.keys() {
                assert!(
                    allowed.contains(&key.as_str()),
                    "{name}: unexpected field {key:?} — vectors must ship public data only"
                );
            }
            for out in b["outputs"].as_array().unwrap() {
                for key in out.as_object().unwrap().keys() {
                    assert!(
                        ["vout", "k", "amount_sats", "spend_sig"].contains(&key.as_str()),
                        "{name}: unexpected output field {key:?}"
                    );
                }
            }
            // The address is a public code; the secret is a curve point, not a
            // scalar. Neither is a private key, but assert the shapes anyway.
            let s = hex::decode(b["shared_secret"].as_str().unwrap()).unwrap();
            assert_eq!(s.len(), 33, "{name}: shared secret is not a compressed point");
            assert!(
                s[0] == 0x02 || s[0] == 0x03,
                "{name}: shared secret has no valid parity prefix"
            );
        }
    }
}
