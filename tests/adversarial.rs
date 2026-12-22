//! Adversarial tests for Silent Receipts.
//!
//! `integration.rs` asks "does the happy path work, and are the obvious
//! tampers caught?". This file asks the harder questions:
//!
//!   1. LEAKAGE — what does revealing S actually expose? The README claims a
//!      receipt discloses payments to this code *in this transaction* and
//!      nothing else. That is a containment claim, and containment claims are
//!      only believable when someone has tried to escape. Each test here takes
//!      the attacker's side: given a receipt, try to learn something you were
//!      not supposed to learn.
//!
//!   2. SOUNDNESS — can a verifier be made to accept a false statement? That
//!      includes the forgery the README admits to (a code crafted backwards
//!      around a stranger's output), which is built here as executable code so
//!      the limitation cannot quietly stop being true.
//!
//!   3. AUTHENTICATION SURFACE — which bundle fields are actually bound by the
//!      cryptography, and which merely look like they are? A field a human
//!      reads but no proof covers is a place to lie.
//!
//! Every forgery is constructed at the crypto level and fed to the real
//! `receipt verify` binary as a subprocess. Nothing is mocked: when a test says
//! the verifier accepts something, the shipped verifier accepted it.
//!
//! Run:  cargo test --test adversarial

use std::collections::BTreeMap;
use std::fs;
use std::process::Command;

use bdk_sp::bitcoin::absolute::LockTime;
use bdk_sp::bitcoin::consensus::encode::serialize_hex;
use bdk_sp::bitcoin::hashes::{sha256, Hash};
use bdk_sp::bitcoin::key::Parity;
use bdk_sp::bitcoin::secp256k1::{
    Keypair, Message, PublicKey, Scalar, Secp256k1, SecretKey, XOnlyPublicKey,
};
use bdk_sp::bitcoin::transaction::Version;
use bdk_sp::bitcoin::{
    Amount, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
};
use bdk_sp::encoding::SilentPaymentCode;
use bdk_sp::hashes::{get_input_hash, get_shared_secret};
use bdk_sp::receive::{compute_tweak_data, get_silentpayment_script_pubkey, scan_txouts};
use bdk_sp::{compute_shared_secret, LexMin};
use dleq::dleq_generate_proof;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

const BUNDLE_VERSION: &str = "silent-receipts/v0";

// ---------- verdict types (mirror of the CLI's output) ----------

#[derive(Serialize, Deserialize, Debug)]
struct Step {
    step: String,
    ok: bool,
    detail: String,
}

#[derive(Serialize, Deserialize, Debug)]
struct VerdictOutput {
    vout: u32,
    amount_sats: u64,
    spend_sig: String,
}

#[derive(Serialize, Deserialize, Debug)]
struct Verdict {
    verdict: String,
    address: String,
    txid: String,
    verifier: String,
    claim: String,
    outputs: Vec<VerdictOutput>,
    steps: Vec<Step>,
    #[serde(default)]
    scope_note: String,
}

impl Verdict {
    fn failed_step(&self) -> &Step {
        self.steps
            .iter()
            .find(|s| !s.ok)
            .unwrap_or_else(|| panic!("expected a failed step, got: {:#?}", self.steps))
    }
}

#[derive(Serialize, Deserialize)]
struct PrevoutJson {
    scriptpubkey: String,
    value: u64,
}

// ---------- crypto helpers mirroring src/main.rs ----------

fn secp() -> Secp256k1<bdk_sp::bitcoin::secp256k1::All> {
    Secp256k1::new()
}

/// The generator 1·G — bdk-sp's DLEQ takes G as an explicit parameter.
fn generator() -> PublicKey {
    let mut one = [0u8; 32];
    one[31] = 1;
    PublicKey::from_secret_key(&secp(), &SecretKey::from_slice(&one).unwrap())
}

/// Byte-for-byte reimplementation of `challenge()` in src/main.rs. Duplicated
/// on purpose: if the binary's challenge derivation ever changes, these tests
/// must fail rather than silently follow it.
fn challenge(verifier: &str, txid: &str, address: &str) -> [u8; 32] {
    let data = format!("{BUNDLE_VERSION}|challenge|{verifier}|{txid}|{address}");
    sha256::Hash::hash(data.as_bytes()).to_byte_array()
}

fn p2tr_spk(xonly: &XOnlyPublicKey) -> ScriptBuf {
    let mut v = vec![0x51u8, 0x20];
    v.extend_from_slice(&xonly.serialize());
    ScriptBuf::from_bytes(v)
}

// ---------- the lab ----------

/// A silent payment identity: keys plus the published `tsp1…` code.
struct Party {
    scan_sk: SecretKey,
    spend_sk: SecretKey,
    code: SilentPaymentCode,
    address: String,
}

impl Party {
    fn new(scan_seed: u8, spend_seed: u8) -> Self {
        let scan_sk = SecretKey::from_slice(&[scan_seed; 32]).unwrap();
        let spend_sk = SecretKey::from_slice(&[spend_seed; 32]).unwrap();
        let code = SilentPaymentCode::new_v0(
            PublicKey::from_secret_key(&secp(), &scan_sk),
            PublicKey::from_secret_key(&secp(), &spend_sk),
            Network::Signet,
        );
        Party {
            scan_sk,
            spend_sk,
            address: code.to_string(),
            code,
        }
    }
}

/// One payment instruction when building a synthetic transaction.
struct Pay<'a> {
    to: &'a Party,
    /// BIP352 output index for this recipient code within this tx (0, 1, 2…).
    k: u32,
    sats: u64,
}

struct TxInfo {
    txid: String,
    /// Which vout each `Pay` landed on, in the order given.
    vouts: Vec<u32>,
}

struct Lab {
    dir: String,
}

impl Lab {
    fn new(label: &str) -> Self {
        let dir = format!("/tmp/sr-adv-{label}");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(format!("{dir}/cache")).unwrap();
        fs::create_dir_all(format!("{dir}/bundles")).unwrap();
        Lab { dir }
    }

    fn cache(&self) -> String {
        format!("{}/cache", self.dir)
    }

    /// Write a keys.json for `party` and return its path.
    fn keys_for(&self, party: &Party, name: &str) -> String {
        let path = format!("{}/{name}-keys.json", self.dir);
        let keys = json!({
            "network": "signet",
            "scan_sk": hex::encode(party.scan_sk.secret_bytes()),
            "spend_sk": hex::encode(party.spend_sk.secret_bytes()),
            "address": party.address,
        });
        fs::write(&path, serde_json::to_string_pretty(&keys).unwrap()).unwrap();
        path
    }

    /// Build a synthetic BIP352 transaction, sender-side, and cache it.
    ///
    /// `seed` varies the sender key and outpoint so that different calls
    /// produce genuinely different transactions (different input_hash, hence a
    /// different shared secret for the same recipient — which is exactly the
    /// property the cross-transaction leakage tests probe).
    /// `junk` appends taproot outputs paying nobody in particular.
    fn build_tx(&self, seed: u8, pays: &[Pay], junk: usize) -> TxInfo {
        self.build_tx_from(seed, seed, pays, junk)
    }

    /// As `build_tx`, but with the sender's key and the coin it spends varied
    /// independently. Passing one `sender_seed` with two `coin_seed`s models a
    /// payer who reuses an address — which gives both transactions the same
    /// `A_sum`, and therefore the same shared-secret equivalence class.
    fn build_tx_from(&self, sender_seed: u8, coin_seed: u8, pays: &[Pay], junk: usize) -> TxInfo {
        let secp = secp();

        // Sender's single P2TR key-path input.
        let mut sender_sk = SecretKey::from_slice(&[sender_seed.wrapping_add(0x40); 32]).unwrap();
        let (sender_xonly, parity) = Keypair::from_secret_key(&secp, &sender_sk).x_only_public_key();
        if parity == Parity::Odd {
            sender_sk = sender_sk.negate();
        }
        let sender_pk = PublicKey::from_secret_key(&secp, &sender_sk);
        let sender_spk = p2tr_spk(&sender_xonly);

        let outpoint = OutPoint::new(
            Txid::from_byte_array(sha256::Hash::hash(&[coin_seed, 0xAA]).to_byte_array()),
            0,
        );

        let mut lex_min = LexMin::default();
        lex_min.update(&outpoint);
        let input_hash = get_input_hash(&lex_min.bytes().unwrap(), &sender_pk);
        let combined = sender_sk.mul_tweak(&input_hash).unwrap();

        let mut outputs = Vec::new();
        let mut vouts = Vec::new();
        for pay in pays {
            // Sender-side ECDH: S = (input_hash · a) · B_scan.
            let shared = pay
                .to
                .code
                .scan
                .mul_tweak(&secp, &Scalar::from(combined))
                .unwrap();
            let spk = get_silentpayment_script_pubkey(&pay.to.code.spend, &shared, pay.k, None);
            vouts.push(outputs.len() as u32);
            outputs.push(TxOut {
                value: Amount::from_sat(pay.sats),
                script_pubkey: spk,
            });
        }
        for i in 0..junk {
            let junk_sk =
                SecretKey::from_slice(&[coin_seed.wrapping_add(0x90 + i as u8); 32]).unwrap();
            let junk_xonly = Keypair::from_secret_key(&secp, &junk_sk).x_only_public_key().0;
            outputs.push(TxOut {
                value: Amount::from_sat(12_345),
                script_pubkey: p2tr_spk(&junk_xonly),
            });
        }

        // A P2TR input is BIP352-eligible only with a witness present.
        let mut witness = Witness::new();
        witness.push([0x00u8; 64]);

        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: outpoint,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness,
            }],
            output: outputs,
        };

        let txid = tx.compute_txid().to_string();
        fs::write(format!("{}/{txid}.hex", self.cache()), serialize_hex(&tx)).unwrap();
        let prevouts = vec![PrevoutJson {
            scriptpubkey: sender_spk.to_hex_string(),
            value: 1_000_000,
        }];
        fs::write(
            format!("{}/{txid}.prevouts.json", self.cache()),
            serde_json::to_string_pretty(&prevouts).unwrap(),
        )
        .unwrap();

        TxInfo { txid, vouts }
    }

    fn load_tx(&self, txid: &str) -> (Transaction, Vec<TxOut>) {
        let hexs = fs::read_to_string(format!("{}/{txid}.hex", self.cache())).unwrap();
        let tx: Transaction =
            bdk_sp::bitcoin::consensus::encode::deserialize(&hex::decode(hexs.trim()).unwrap())
                .unwrap();
        let pvs: Vec<PrevoutJson> = serde_json::from_str(
            &fs::read_to_string(format!("{}/{txid}.prevouts.json", self.cache())).unwrap(),
        )
        .unwrap();
        let prevouts = pvs
            .iter()
            .map(|p| TxOut {
                value: Amount::from_sat(p.value),
                script_pubkey: ScriptBuf::from_hex(&p.scriptpubkey).unwrap(),
            })
            .collect();
        (tx, prevouts)
    }

    fn bin() -> String {
        env!("CARGO_BIN_EXE_receipt").to_string()
    }

    /// Mint a receipt with the real CLI. Returns the bundle as raw JSON.
    fn prove(&self, keys: &str, txid: &str, verifier: &str, own: bool) -> Value {
        let out = format!("{}/bundles/{verifier}-{}.json", self.dir, &txid[..8]);
        let mut cmd = Command::new(Self::bin());
        cmd.args(["prove", "--keys", keys, "--txid", txid, "--cache"])
            .arg(self.cache())
            .args(["--verifier", verifier, "--out", &out]);
        if own {
            cmd.arg("--own");
        }
        let o = cmd.output().expect("prove failed to spawn");
        assert!(
            o.status.success(),
            "prove failed: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        serde_json::from_str(&fs::read_to_string(&out).unwrap()).unwrap()
    }

    /// Write an arbitrary (possibly forged) bundle and verify it with the real CLI.
    fn verify_bundle(&self, name: &str, bundle: &Value) -> Verdict {
        let path = format!("{}/bundles/{name}.json", self.dir);
        fs::write(&path, serde_json::to_string_pretty(bundle).unwrap()).unwrap();
        let o = Command::new(Self::bin())
            .args(["verify", "--bundle", &path, "--cache"])
            .arg(self.cache())
            .output()
            .expect("verify failed to spawn");
        let stdout = String::from_utf8_lossy(&o.stdout);
        serde_json::from_str(&stdout).unwrap_or_else(|e| {
            panic!(
                "verdict parse: {e}\nstdout: {stdout}\nstderr: {}",
                String::from_utf8_lossy(&o.stderr)
            )
        })
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

// =========================================================================
// GROUP A — LEAKAGE: what does revealing S actually expose?
// =========================================================================

/// THE CORE CONTAINMENT CLAIM: a receipt for transaction T tells the verifier
/// nothing about the receiver's payments in any *other* transaction.
///
/// Attack: the verifier holds a valid receipt for tx1 and now wants to know
/// whether the same code was paid in tx2 (it was — 77_000 sats). They have S1,
/// the full chain, and unlimited compute. They try the only thing S1 supports:
/// scanning tx2 with it.
///
/// This works because these two transactions are funded by *different sender
/// keys*, so their `A_sum` values are unrelated and no one can compute the
/// multiplier between their secrets. Do not generalise it to "a different tx has
/// different inputs, hence a different secret" — that is false whenever the payer
/// reuses a key, which `secret_converts_between_txs_sharing_an_input_key_sum`
/// below demonstrates. Containment is a property of the payer's key hygiene, not
/// of the transaction boundary.
#[test]
fn secret_from_one_tx_reveals_nothing_about_another_tx() {
    let lab = Lab::new("cross-tx-leak");
    let alice = Party::new(0x11, 0x12);
    let keys = lab.keys_for(&alice, "alice");

    let tx1 = lab.build_tx(1, &[Pay { to: &alice, k: 0, sats: 50_000 }], 1);
    let tx2 = lab.build_tx(2, &[Pay { to: &alice, k: 0, sats: 77_000 }], 1);

    let bundle = lab.prove(&keys, &tx1.txid, "auditor", false);
    let s1 = PublicKey::from_slice(
        &hex::decode(bundle["shared_secret"].as_str().unwrap()).unwrap(),
    )
    .unwrap();

    // The attacker points the leaked secret at the other transaction.
    let (tx2_raw, _) = lab.load_tx(&tx2.txid);
    let found = scan_txouts(alice.code.spend, &BTreeMap::new(), &tx2_raw, s1).unwrap();
    assert!(
        found.is_empty(),
        "LEAK: the secret from tx1 located {} payment(s) in tx2",
        found.len()
    );

    // Sanity: tx2 really does contain a payment — it is simply not reachable
    // from this receipt. Without this check the test could pass on a typo.
    let (_, tx2_prevouts) = lab.load_tx(&tx2.txid);
    let b2 = compute_tweak_data(&tx2_raw, &tx2_prevouts).unwrap();
    let s2 = compute_shared_secret(&alice.scan_sk, &b2);
    let real = scan_txouts(alice.code.spend, &BTreeMap::new(), &tx2_raw, s2).unwrap();
    assert_eq!(real.len(), 1, "fixture broken: tx2 should pay alice once");
    assert_ne!(s1, s2, "distinct transactions must yield distinct secrets");

    // And the CLI refuses to be repointed: same secret, other tx → rejected.
    let mut repointed = bundle.clone();
    repointed["txid"] = json!(tx2.txid);
    let v = lab.verify_bundle("repointed", &repointed);
    assert_eq!(v.verdict, "INVALID");
    assert_eq!(v.failed_step().step, "verify_dleq");
}

/// THE HONEST CONVERSE — the disclosure is per-transaction, not per-output.
/// When one tx pays the code twice, a receipt for it reveals BOTH payments,
/// including the one the receiver might have preferred to keep quiet.
///
/// This is a documented property ("Revealing S discloses every output paying
/// this code in that transaction"), and it is a cost, not a feature. It is
/// pinned here so that nobody can later describe the tool as per-output
/// selective disclosure without a test going red.
#[test]
fn receipt_discloses_every_payment_to_the_code_in_the_same_tx() {
    let lab = Lab::new("same-tx-disclosure");
    let alice = Party::new(0x21, 0x22);
    let keys = lab.keys_for(&alice, "alice");

    // One transaction, two payments to the same code (k = 0 and k = 1).
    let tx = lab.build_tx(
        3,
        &[
            Pay { to: &alice, k: 0, sats: 50_000 },
            Pay { to: &alice, k: 1, sats: 9_000 },
        ],
        1,
    );

    let bundle = lab.prove(&keys, &tx.txid, "auditor", false);
    assert_eq!(bundle["claim"], "paid");
    assert_eq!(
        bundle["outputs"].as_array().unwrap().len(),
        2,
        "both payments must appear — per-tx granularity is the documented cost"
    );

    let v = lab.verify_bundle("both", &bundle);
    assert_eq!(v.verdict, "PAID_PROVEN");
    assert_eq!(v.outputs.len(), 2);
    let total: u64 = v.outputs.iter().map(|o| o.amount_sats).sum();
    assert_eq!(total, 59_000);
}

/// A receipt must not out a co-recipient. tx pays Alice AND Bob; Alice hands
/// her receipt to an auditor. The auditor holds Alice's S, Bob's published
/// code, and the whole transaction — and still cannot show Bob was paid.
///
/// Bob's outputs are unreachable because S is scan-key-specific: Alice's
/// secret is a·B, Bob's is b·B, and Alice cannot compute Bob's.
#[test]
fn receipt_does_not_expose_a_co_recipient_in_the_same_tx() {
    let lab = Lab::new("co-recipient");
    let alice = Party::new(0x31, 0x32);
    let bob = Party::new(0x41, 0x42);
    let keys = lab.keys_for(&alice, "alice");

    let tx = lab.build_tx(
        4,
        &[
            Pay { to: &alice, k: 0, sats: 50_000 },
            Pay { to: &bob, k: 0, sats: 31_000 },
        ],
        1,
    );
    let alice_vout = tx.vouts[0];
    let bob_vout = tx.vouts[1];

    let bundle = lab.prove(&keys, &tx.txid, "auditor", false);
    let v = lab.verify_bundle("alice-only", &bundle);
    assert_eq!(v.verdict, "PAID_PROVEN");
    assert_eq!(v.outputs.len(), 1, "only Alice's payment may appear");
    assert_eq!(v.outputs[0].vout, alice_vout);
    assert_eq!(v.outputs[0].amount_sats, 50_000);

    // The auditor now tries Alice's secret against Bob's published code.
    let s_alice = PublicKey::from_slice(
        &hex::decode(bundle["shared_secret"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    let (tx_raw, _) = lab.load_tx(&tx.txid);
    let probe = scan_txouts(bob.code.spend, &BTreeMap::new(), &tx_raw, s_alice).unwrap();
    assert!(
        probe.is_empty(),
        "LEAK: Alice's receipt located Bob's payment at vout {bob_vout}"
    );
}

/// A receipt is handed to an adversary. It must carry no key material: not the
/// scan key (which would expose every payment ever), not the spend key (which
/// would expose the money itself).
#[test]
fn bundle_carries_no_private_key_material() {
    let lab = Lab::new("no-keys");
    let alice = Party::new(0x51, 0x52);
    let keys = lab.keys_for(&alice, "alice");
    let tx = lab.build_tx(5, &[Pay { to: &alice, k: 0, sats: 50_000 }], 1);

    let bundle = lab.prove(&keys, &tx.txid, "auditor", true);
    let blob = serde_json::to_string(&bundle).unwrap().to_lowercase();

    let scan_hex = hex::encode(alice.scan_sk.secret_bytes());
    let spend_hex = hex::encode(alice.spend_sk.secret_bytes());
    assert!(!blob.contains(&scan_hex), "scan key leaked into the bundle");
    assert!(!blob.contains(&spend_hex), "spend key leaked into the bundle");

    // The derived output key p_0 = b_spend + t_0 spends the coin outright.
    let (tx_raw, prevouts) = lab.load_tx(&tx.txid);
    let b = compute_tweak_data(&tx_raw, &prevouts).unwrap();
    let s = compute_shared_secret(&alice.scan_sk, &b);
    let spout = &scan_txouts(alice.code.spend, &BTreeMap::new(), &tx_raw, s).unwrap()[0];
    let p_0 = alice.spend_sk.add_tweak(&Scalar::from(spout.tweak)).unwrap();
    assert!(
        !blob.contains(&hex::encode(p_0.secret_bytes())),
        "derived output key leaked into the bundle"
    );
}

/// Two receipts from the same identity must not compose into anything
/// stronger than the sum of their parts. The secrets differ, neither is the
/// published scan key, and — the property that matters — knowing S for a tx
/// does not let you produce S for the next one.
#[test]
fn two_receipts_do_not_compose_into_scan_key_recovery() {
    let lab = Lab::new("compose");
    let alice = Party::new(0x61, 0x62);
    let keys = lab.keys_for(&alice, "alice");

    let tx1 = lab.build_tx(6, &[Pay { to: &alice, k: 0, sats: 50_000 }], 0);
    let tx2 = lab.build_tx(7, &[Pay { to: &alice, k: 0, sats: 60_000 }], 0);
    let b1 = lab.prove(&keys, &tx1.txid, "v1", false);
    let b2 = lab.prove(&keys, &tx2.txid, "v2", false);

    let s1 = b1["shared_secret"].as_str().unwrap();
    let s2 = b2["shared_secret"].as_str().unwrap();
    assert_ne!(s1, s2);

    let scan_pub = hex::encode(alice.code.scan.serialize());
    assert_ne!(s1, scan_pub, "S must not equal the published scan key");
    assert_ne!(s2, scan_pub);

    // The forward direction is what an attacker actually needs: given S1 and
    // full public data for tx3, produce S3. Only b_scan makes that possible,
    // so the check is that S1 is useless against a third transaction.
    let tx3 = lab.build_tx(8, &[Pay { to: &alice, k: 0, sats: 70_000 }], 0);
    let (tx3_raw, _) = lab.load_tx(&tx3.txid);
    let s1_pt = PublicKey::from_slice(&hex::decode(s1).unwrap()).unwrap();
    let s2_pt = PublicKey::from_slice(&hex::decode(s2).unwrap()).unwrap();
    for (label, guess) in [
        ("S1", s1_pt),
        ("S2", s2_pt),
        ("S1+S2", s1_pt.combine(&s2_pt).unwrap()),
        ("scan_pub", alice.code.scan),
    ] {
        let found = scan_txouts(alice.code.spend, &BTreeMap::new(), &tx3_raw, guess).unwrap();
        assert!(found.is_empty(), "LEAK: guess {label} unlocked tx3");
    }
}

// =========================================================================
// GROUP B — SOUNDNESS: can the verifier be made to accept a false statement?
// =========================================================================

/// THE DOCUMENTED FORGERY, MADE EXECUTABLE.
///
/// The README is explicit that soundness rests on pre-commitment, not on the
/// DLEQ: the proof binds the scan key, and never constrains `B_spend`. So an
/// attacker who has seen the chain can build a code *backwards* around a
/// stranger's existing taproot output:
///
///   pick a at random   →   S = a·B_tx   →   t_0 = hash(S‖0)
///   set B_spend = P − t_0·G   for the victim output P
///
/// The resulting code is well-formed, the DLEQ verifies (the attacker really
/// does know `a`), and the scan reports P as a payment. The verifier says
/// PAID_PROVEN about coins the attacker never received.
///
/// This test asserts the attack SUCCEEDS. That is the point: it is the
/// executable form of "timestamp your code", and if a future change made this
/// fail, the security model section would need rewriting — deliberately, not
/// by accident.
#[test]
fn backwards_crafted_code_forges_a_payment_that_never_happened() {
    let lab = Lab::new("backwards");
    let victim = Party::new(0x71, 0x72);

    // A transaction paying the victim. The attacker has no keys for it — only
    // what any observer of the chain can see.
    let tx = lab.build_tx(9, &[Pay { to: &victim, k: 0, sats: 250_000 }], 0);
    let (tx_raw, prevouts) = lab.load_tx(&tx.txid);
    let target_vout = tx.vouts[0];
    let target_spk = tx_raw.output[target_vout as usize].script_pubkey.clone();

    let secp = secp();
    let b_point = compute_tweak_data(&tx_raw, &prevouts).unwrap();

    // Attacker's freshly chosen scan key — chosen AFTER seeing the chain.
    let a = SecretKey::from_slice(&[0x7A; 32]).unwrap();
    let s = compute_shared_secret(&a, &b_point);
    let t_0 = get_shared_secret(s, 0);
    let t_0_pub = t_0.public_key(&secp);

    // B_spend := P − t_0·G, so that B_spend + t_0·G lands exactly on P.
    let p_point = XOnlyPublicKey::from_slice(&target_spk.as_bytes()[2..34])
        .unwrap()
        .public_key(Parity::Even);
    let b_spend = p_point.combine(&t_0_pub.negate(&secp)).unwrap();

    let forged_code = SilentPaymentCode::new_v0(
        PublicKey::from_secret_key(&secp, &a),
        b_spend,
        Network::Signet,
    );
    let forged_address = forged_code.to_string();

    // The forged code genuinely "receives" the victim's output.
    let found = scan_txouts(b_spend, &BTreeMap::new(), &tx_raw, s).unwrap();
    assert_eq!(found.len(), 1, "forgery construction failed");
    assert_eq!(found[0].outpoint.vout, target_vout);

    let m = challenge("arbitrator", &tx.txid, &forged_address);
    let proof = dleq_generate_proof(a, b_point, &[0x5Au8; 32], generator(), Some(&m)).unwrap();

    let forged = json!({
        "version": BUNDLE_VERSION,
        "network": "signet",
        "address": forged_address,
        "txid": tx.txid,
        "verifier": "arbitrator",
        "claim": "paid",
        "shared_secret": hex::encode(s.serialize()),
        "dleq_proof": hex::encode(proof),
        "outputs": [{ "vout": target_vout, "k": 0, "amount_sats": 250_000u64 }],
    });

    let v = lab.verify_bundle("backwards-forgery", &forged);
    assert_eq!(
        v.verdict, "PAID_PROVEN",
        "KNOWN LIMITATION CHANGED: the backwards-crafted-code forgery no \
         longer verifies. If this was intentional, update the README's \
         security model — the timestamp may no longer be load-bearing."
    );
    assert!(v.steps.iter().all(|s| s.ok));
    // The victim's real code is nowhere in the forged receipt: the attacker
    // impersonates the *recipient*, inventing provenance, not identity.
    assert_ne!(v.address, victim.address);
}

/// …and the ownership tier is what narrows that forgery.
///
/// The attacker set `B_spend = P − t_0·G` without knowing the discrete log of
/// P, so they cannot sign under the output key. Any `spend_sig` they attach is
/// a guess, and the verifier rejects it. `--own` therefore downgrades the
/// attack from "these coins were paid to me" to "these coins exist" — the
/// attacker can still forge provenance for coins they DO control, but not
/// claim a stranger's.
#[test]
fn backwards_crafted_code_cannot_fake_the_ownership_signature() {
    let lab = Lab::new("backwards-own");
    let victim = Party::new(0x81, 0x82);
    let tx = lab.build_tx(10, &[Pay { to: &victim, k: 0, sats: 250_000 }], 0);
    let (tx_raw, prevouts) = lab.load_tx(&tx.txid);
    let target_vout = tx.vouts[0];
    let target_spk = tx_raw.output[target_vout as usize].script_pubkey.clone();

    let secp = secp();
    let b_point = compute_tweak_data(&tx_raw, &prevouts).unwrap();
    let a = SecretKey::from_slice(&[0x8A; 32]).unwrap();
    let s = compute_shared_secret(&a, &b_point);
    let t_0_pub = get_shared_secret(s, 0).public_key(&secp);
    let p_point = XOnlyPublicKey::from_slice(&target_spk.as_bytes()[2..34])
        .unwrap()
        .public_key(Parity::Even);
    let b_spend = p_point.combine(&t_0_pub.negate(&secp)).unwrap();
    let forged_code =
        SilentPaymentCode::new_v0(PublicKey::from_secret_key(&secp, &a), b_spend, Network::Signet);
    let forged_address = forged_code.to_string();

    let m = challenge("arbitrator", &tx.txid, &forged_address);
    let proof = dleq_generate_proof(a, b_point, &[0x5Bu8; 32], generator(), Some(&m)).unwrap();

    // Best available fake: a real BIP340 signature under a key the attacker
    // actually holds. It is simply not the key the coins sit on.
    let attacker_kp = Keypair::from_secret_key(&secp, &a);
    let bogus_sig = secp.sign_schnorr_with_aux_rand(&Message::from_digest(m), &attacker_kp, &[0x01; 32]);

    let forged = json!({
        "version": BUNDLE_VERSION,
        "network": "signet",
        "address": forged_address,
        "txid": tx.txid,
        "verifier": "arbitrator",
        "claim": "paid",
        "shared_secret": hex::encode(s.serialize()),
        "dleq_proof": hex::encode(proof),
        "outputs": [{
            "vout": target_vout, "k": 0, "amount_sats": 250_000u64,
            "spend_sig": bogus_sig.to_string(),
        }],
    });

    let v = lab.verify_bundle("backwards-own", &forged);
    assert_eq!(v.verdict, "INVALID");
    assert_eq!(v.failed_step().step, "verify_spend_sig");
}

/// ATTACK 1, the real one: a receiver who WAS paid tries to prove they were
/// not, by revealing a valid-but-wrong secret so the tour of slots comes up
/// empty. This is the case the README calls load-bearing for the DLEQ.
///
/// The liar picks a secret they can honestly prove knowledge of — S' = a'·B
/// for their own fresh a' — and claims not_paid. Every derived slot misses, so
/// without the DLEQ the lie would verify. With it, S' is checked against the
/// *published* scan key and the fraud dies.
#[test]
fn not_paid_lie_with_a_valid_but_wrong_secret_is_rejected() {
    let lab = Lab::new("nonpay-lie");
    let liar = Party::new(0x91, 0x92);
    let tx = lab.build_tx(11, &[Pay { to: &liar, k: 0, sats: 88_000 }], 1);
    let (tx_raw, prevouts) = lab.load_tx(&tx.txid);

    let b_point = compute_tweak_data(&tx_raw, &prevouts).unwrap();

    // A different scan scalar the liar knows — the proof will be internally
    // consistent, just not about the code they published.
    let a_prime = SecretKey::from_slice(&[0x9A; 32]).unwrap();
    let s_prime = compute_shared_secret(&a_prime, &b_point);

    // The lie only works if the wrong secret really does find nothing.
    let found = scan_txouts(liar.code.spend, &BTreeMap::new(), &tx_raw, s_prime).unwrap();
    assert!(found.is_empty(), "wrong secret unexpectedly matched");

    let m = challenge("arbitrator", &tx.txid, &liar.address);
    let proof =
        dleq_generate_proof(a_prime, b_point, &[0x9Cu8; 32], generator(), Some(&m)).unwrap();

    let lie = json!({
        "version": BUNDLE_VERSION,
        "network": "signet",
        "address": liar.address,
        "txid": tx.txid,
        "verifier": "arbitrator",
        "claim": "not_paid",
        "shared_secret": hex::encode(s_prime.serialize()),
        "dleq_proof": hex::encode(proof),
        "outputs": [],
    });

    let v = lab.verify_bundle("nonpay-lie", &lie);
    assert_eq!(
        v.verdict, "INVALID",
        "a false 'never paid me' verified — the DLEQ is not doing its job"
    );
    assert_eq!(v.failed_step().step, "verify_dleq");

    // The honest receipt for the same tx says the opposite, as it must.
    let keys = lab.keys_for(&liar, "liar");
    let honest = lab.prove(&keys, &tx.txid, "arbitrator", false);
    assert_eq!(honest["claim"], "paid");
}

/// ATTACK 2 — the payment denial, and the gap mutation testing found.
///
/// A merchant who WAS paid to his published code claims he was not. He does
/// not need to fake anything cryptographic: he reveals the genuine secret,
/// proves it honestly with the DLEQ, and simply writes `not_paid` on the
/// receipt with an empty output list. Every signature in the bundle is real.
///
/// The only thing standing between that receipt and a verdict of
/// NOT_PAID_PROVEN is the verifier re-deriving the slots itself and refusing a
/// negative claim it can contradict. Deleting that one check let this forgery
/// through with the whole existing suite still green — the claim direction
/// paid→not_paid had no coverage, only not_paid→paid.
#[test]
fn payment_denial_with_an_honest_secret_is_rejected() {
    let lab = Lab::new("denial");
    let merchant = Party::new(0xA5, 0xA6);
    let keys = lab.keys_for(&merchant, "merchant");
    let tx = lab.build_tx(26, &[Pay { to: &merchant, k: 0, sats: 140_000 }], 1);

    // An honest receipt: genuine secret, genuine proof, correct claim.
    let honest = lab.prove(&keys, &tx.txid, "arbitrator", false);
    assert_eq!(honest["claim"], "paid");
    assert_eq!(lab.verify_bundle("honest", &honest).verdict, "PAID_PROVEN");

    // The denial: same secret, same proof — only the story changes.
    let mut denial = honest.clone();
    denial["claim"] = json!("not_paid");
    denial["outputs"] = json!([]);
    assert_eq!(
        denial["shared_secret"], honest["shared_secret"],
        "the denial must reuse the genuine secret — that is what makes it dangerous"
    );
    assert_eq!(denial["dleq_proof"], honest["dleq_proof"]);

    let v = lab.verify_bundle("denial", &denial);
    assert_eq!(
        v.verdict, "INVALID",
        "a merchant denied a payment he received and the verifier believed him"
    );
    let failed = v.failed_step();
    assert_eq!(failed.step, "check_claim");
    assert!(
        failed.detail.contains("DO pay this address"),
        "the verdict should name the contradicting outputs, got: {}",
        failed.detail
    );
}

/// The same denial, attempted with the ownership tier attached. Keeping the
/// spend signatures does not help the liar — but it must not confuse the
/// verifier into reporting a partial success either.
#[test]
fn payment_denial_carrying_spend_sigs_is_still_rejected() {
    let lab = Lab::new("denial-own");
    let merchant = Party::new(0xA7, 0xA8);
    let keys = lab.keys_for(&merchant, "merchant");
    let tx = lab.build_tx(27, &[Pay { to: &merchant, k: 0, sats: 140_000 }], 0);

    let mut denial = lab.prove(&keys, &tx.txid, "arbitrator", true);
    denial["claim"] = json!("not_paid");
    // Outputs left in place, signatures and all — an inconsistent bundle that
    // asserts nothing arrived while carrying proof that it did.

    let v = lab.verify_bundle("denial-own", &denial);
    assert_eq!(v.verdict, "INVALID");
    assert_eq!(v.failed_step().step, "check_claim");
    assert!(
        v.outputs.is_empty(),
        "a rejected receipt must not report outputs as proven"
    );
}

/// A receipt for Alice's code, relabelled with Bob's code. The DLEQ is
/// verified against the scan key parsed out of the bundle's own address, so
/// swapping the address invalidates the proof.
#[test]
fn address_swap_is_rejected() {
    let lab = Lab::new("addr-swap");
    let alice = Party::new(0xA1, 0xA2);
    let bob = Party::new(0xB1, 0xB2);
    let keys = lab.keys_for(&alice, "alice");
    let tx = lab.build_tx(12, &[Pay { to: &alice, k: 0, sats: 50_000 }], 0);

    let mut bundle = lab.prove(&keys, &tx.txid, "auditor", false);
    bundle["address"] = json!(bob.address);

    let v = lab.verify_bundle("addr-swap", &bundle);
    assert_eq!(v.verdict, "INVALID");
    assert_eq!(v.failed_step().step, "verify_dleq");
}

/// An ownership signature lifted from one output and pasted onto another.
/// Both are real payments to the same code in the same tx, so the scan
/// succeeds — only the per-output BIP340 check can catch this.
#[test]
fn spend_sig_replayed_across_outputs_is_rejected() {
    let lab = Lab::new("sig-swap");
    let alice = Party::new(0xC1, 0xC2);
    let keys = lab.keys_for(&alice, "alice");
    let tx = lab.build_tx(
        13,
        &[
            Pay { to: &alice, k: 0, sats: 50_000 },
            Pay { to: &alice, k: 1, sats: 9_000 },
        ],
        0,
    );

    let mut bundle = lab.prove(&keys, &tx.txid, "auditor", true);
    let outs = bundle["outputs"].as_array().unwrap().clone();
    assert_eq!(outs.len(), 2);
    let sig0 = outs[0]["spend_sig"].clone();
    let sig1 = outs[1]["spend_sig"].clone();
    assert_ne!(sig0, sig1, "distinct output keys must give distinct sigs");

    // Give output 1 output 0's signature.
    bundle["outputs"][1]["spend_sig"] = sig0;

    let v = lab.verify_bundle("sig-swap", &bundle);
    assert_eq!(v.verdict, "INVALID");
    assert_eq!(v.failed_step().step, "verify_spend_sig");
}

/// Dropping the ownership signature must degrade *visibly*. The receipt still
/// proves detection (scan-key control), so PAID_PROVEN is correct — but the
/// verdict has to say the ownership evidence is absent rather than carrying
/// over a claim it no longer supports.
#[test]
fn stripping_the_spend_sig_downgrades_visibly() {
    let lab = Lab::new("strip-sig");
    let alice = Party::new(0xD1, 0xD2);
    let keys = lab.keys_for(&alice, "alice");
    let tx = lab.build_tx(14, &[Pay { to: &alice, k: 0, sats: 50_000 }], 0);

    let mut bundle = lab.prove(&keys, &tx.txid, "auditor", true);
    assert_eq!(
        lab.verify_bundle("with-sig", &bundle).outputs[0].spend_sig,
        "valid"
    );

    bundle["outputs"][0]
        .as_object_mut()
        .unwrap()
        .remove("spend_sig");

    let v = lab.verify_bundle("stripped", &bundle);
    assert_eq!(v.verdict, "PAID_PROVEN");
    assert_eq!(
        v.outputs[0].spend_sig, "none",
        "a stripped signature must not read as a verified one"
    );
    assert!(
        !v.steps.iter().any(|s| s.step == "verify_spend_sig"),
        "no ownership step may be reported when no signature was supplied"
    );
}

/// Cache poisoning: swap the cached transaction bytes for a different tx while
/// keeping the filename. The verifier recomputes the txid from the bytes, so
/// the substitution is caught before any cryptography runs.
#[test]
fn poisoned_cache_entry_is_caught_by_txid_recomputation() {
    let lab = Lab::new("cache-poison");
    let alice = Party::new(0xE1, 0xE2);
    let keys = lab.keys_for(&alice, "alice");
    let tx1 = lab.build_tx(15, &[Pay { to: &alice, k: 0, sats: 50_000 }], 0);
    let tx2 = lab.build_tx(16, &[Pay { to: &alice, k: 0, sats: 99_000 }], 0);

    let bundle = lab.prove(&keys, &tx1.txid, "auditor", false);
    assert_eq!(lab.verify_bundle("clean", &bundle).verdict, "PAID_PROVEN");

    // Overwrite tx1's cache entry with tx2's bytes.
    let poison = fs::read_to_string(format!("{}/{}.hex", lab.cache(), tx2.txid)).unwrap();
    fs::write(format!("{}/{}.hex", lab.cache(), tx1.txid), poison).unwrap();

    let v = lab.verify_bundle("poisoned", &bundle);
    assert_eq!(v.verdict, "INVALID");
    assert_eq!(v.failed_step().step, "load_transaction");
}

// =========================================================================
// GROUP C — AUTHENTICATION SURFACE: which fields are actually bound?
// =========================================================================

/// The verdict must report on-chain reality, not the bundle's assertions.
/// A prover who inflates `amount_sats` (to overstate a refund owed, say)
/// changes only a display field: the verifier reads amounts from the
/// transaction.
///
/// Note what this does NOT say: the inflated number survives in the bundle
/// itself. Anyone rendering bundle fields instead of verdict fields would show
/// the lie. See the `unauthenticated_bundle_fields` test below.
#[test]
fn inflated_amount_in_bundle_does_not_reach_the_verdict() {
    let lab = Lab::new("amount-lie");
    let alice = Party::new(0xF1, 0xF2);
    let keys = lab.keys_for(&alice, "alice");
    let tx = lab.build_tx(17, &[Pay { to: &alice, k: 0, sats: 50_000 }], 0);

    let mut bundle = lab.prove(&keys, &tx.txid, "auditor", false);
    bundle["outputs"][0]["amount_sats"] = json!(21_000_000_00000000u64);

    let v = lab.verify_bundle("amount-lie", &bundle);
    assert_eq!(v.verdict, "PAID_PROVEN");
    assert_eq!(
        v.outputs[0].amount_sats, 50_000,
        "the verdict must quote the chain, not the bundle"
    );
}

/// A prover cannot hide one of several payments by omitting it from the
/// bundle: the verifier re-derives the full slot tour and reports everything
/// it finds. Omission is therefore ineffective rather than merely discouraged.
#[test]
fn omitting_an_output_does_not_hide_it_from_the_verdict() {
    let lab = Lab::new("omit-output");
    let alice = Party::new(0x13, 0x14);
    let keys = lab.keys_for(&alice, "alice");
    let tx = lab.build_tx(
        18,
        &[
            Pay { to: &alice, k: 0, sats: 50_000 },
            Pay { to: &alice, k: 1, sats: 9_000 },
        ],
        0,
    );

    let mut bundle = lab.prove(&keys, &tx.txid, "auditor", false);
    let first = bundle["outputs"][0].clone();
    bundle["outputs"] = json!([first]);

    let v = lab.verify_bundle("omit", &bundle);
    assert_eq!(v.verdict, "PAID_PROVEN");
    assert_eq!(
        v.outputs.len(),
        2,
        "the verdict must list every payment it derived, not just the declared ones"
    );
}

/// A bundle listing an output that is NOT a payment to the code is rejected,
/// even when other listed outputs are genuine.
#[test]
fn bundle_listing_an_unpaid_vout_is_rejected() {
    let lab = Lab::new("bogus-vout");
    let alice = Party::new(0x15, 0x16);
    let keys = lab.keys_for(&alice, "alice");
    // One real payment plus two junk outputs to point at.
    let tx = lab.build_tx(19, &[Pay { to: &alice, k: 0, sats: 50_000 }], 2);

    let mut bundle = lab.prove(&keys, &tx.txid, "auditor", false);
    let real = bundle["outputs"][0].clone();
    bundle["outputs"] = json!([real, { "vout": 2, "k": 1, "amount_sats": 12_345u64 }]);

    let v = lab.verify_bundle("bogus-vout", &bundle);
    assert_eq!(v.verdict, "INVALID");
    assert_eq!(v.failed_step().step, "check_claim");
}

/// FINDING, pinned as a test: `version` and `network` are unauthenticated.
///
/// The challenge hashes the compile-time `BUNDLE_VERSION` constant, not the
/// bundle's `version` field, and nothing anywhere reads `network`. Both can be
/// rewritten to arbitrary values and the receipt still verifies — including
/// relabelling a signet receipt as mainnet, which is the version of this that
/// could actually mislead someone reading the JSON.
///
/// Not a break of the crypto: the address carries its own network (`tsp1…`)
/// and the verdict echoes it. But a bundle is a human-facing artifact, and
/// these two fields are places to lie that no proof covers.
#[test]
fn unauthenticated_bundle_fields_are_accepted_unchanged() {
    let lab = Lab::new("unauth-fields");
    let alice = Party::new(0x17, 0x18);
    let keys = lab.keys_for(&alice, "alice");
    let tx = lab.build_tx(20, &[Pay { to: &alice, k: 0, sats: 50_000 }], 0);

    let mut bundle = lab.prove(&keys, &tx.txid, "auditor", false);
    bundle["version"] = json!("silent-receipts/v99-not-a-real-version");
    bundle["network"] = json!("mainnet");

    let v = lab.verify_bundle("unauth", &bundle);
    assert_eq!(
        v.verdict, "PAID_PROVEN",
        "if this now fails, the fields became authenticated — good, update this test"
    );
    // The saving grace: the address still says signet, and the verdict echoes it.
    assert!(
        v.address.starts_with("tsp1"),
        "verdict address must carry the true network"
    );
}

// =========================================================================
// GROUP D — MALFORMED AND HOSTILE INPUT
// =========================================================================

/// Structurally invalid secrets must be rejected at parse time, before any
/// curve arithmetic is attempted on them.
#[test]
fn malformed_shared_secrets_are_rejected_at_parse() {
    let lab = Lab::new("malformed-s");
    let alice = Party::new(0x19, 0x1A);
    let keys = lab.keys_for(&alice, "alice");
    let tx = lab.build_tx(21, &[Pay { to: &alice, k: 0, sats: 50_000 }], 0);
    let bundle = lab.prove(&keys, &tx.txid, "auditor", false);

    let cases: [(&str, &str); 5] = [
        ("not-hex", "zzzz"),
        ("empty", ""),
        ("too-short", "02795be667ef9dcbbac55a06295ce870b"),
        // Valid length and prefix, but the x-coordinate is not on the curve.
        (
            "off-curve",
            "02ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        ),
        // All-zero: the point at infinity has no compressed encoding.
        (
            "infinity",
            "000000000000000000000000000000000000000000000000000000000000000000",
        ),
    ];

    for (name, bad) in cases {
        let mut b = bundle.clone();
        b["shared_secret"] = json!(bad);
        let v = lab.verify_bundle(&format!("malformed-{name}"), &b);
        assert_eq!(v.verdict, "INVALID", "case {name} was accepted");
        assert_eq!(
            v.failed_step().step,
            "parse_shared_secret",
            "case {name} failed at the wrong step"
        );
    }
}

/// DLEQ proofs of the wrong size must be rejected as malformed rather than
/// truncated, padded, or run through the verifier.
#[test]
fn wrong_sized_dleq_proofs_are_rejected_at_parse() {
    let lab = Lab::new("proof-size");
    let alice = Party::new(0x1B, 0x1C);
    let keys = lab.keys_for(&alice, "alice");
    let tx = lab.build_tx(22, &[Pay { to: &alice, k: 0, sats: 50_000 }], 0);
    let bundle = lab.prove(&keys, &tx.txid, "auditor", false);
    let good = bundle["dleq_proof"].as_str().unwrap().to_string();

    for (name, bad) in [
        ("empty", String::new()),
        ("short", good[..126].to_string()),
        ("long", format!("{good}00")),
        ("zeros", "00".repeat(64)),
        ("not-hex", "q".repeat(128)),
    ] {
        let mut b = bundle.clone();
        b["dleq_proof"] = json!(bad);
        let v = lab.verify_bundle(&format!("proof-{name}"), &b);
        assert_eq!(v.verdict, "INVALID", "case {name} was accepted");
        // "zeros" is well-formed but cryptographically wrong: it reaches the
        // DLEQ check. The rest die at parse.
        let step = &v.failed_step().step;
        assert!(
            step == "parse_dleq_proof" || step == "verify_dleq",
            "case {name} failed at unexpected step {step}"
        );
    }
}

/// An unrecognised claim string must be refused outright. Silently treating an
/// unknown claim as either "paid" or "not_paid" would let a mislabelled
/// receipt be read as whichever one suits the reader.
#[test]
fn unknown_claim_strings_are_rejected() {
    let lab = Lab::new("bad-claim");
    let alice = Party::new(0x1D, 0x1E);
    let keys = lab.keys_for(&alice, "alice");
    let tx = lab.build_tx(23, &[Pay { to: &alice, k: 0, sats: 50_000 }], 0);
    let bundle = lab.prove(&keys, &tx.txid, "auditor", false);

    for bad in ["PAID", "paid ", "", "maybe", "not_paid_probably", "true"] {
        let mut b = bundle.clone();
        b["claim"] = json!(bad);
        let v = lab.verify_bundle("bad-claim", &b);
        assert_eq!(v.verdict, "INVALID", "claim {bad:?} was accepted");
        assert_eq!(v.failed_step().step, "check_claim");
    }
}

/// The verifier name is attacker-influenced free text that goes straight into
/// the challenge string, which uses `|` as an unescaped delimiter. Names
/// containing the delimiter (or unicode, or nothing at all) must still bind:
/// a receipt minted for one name must not verify under another.
///
/// The reason no collision is reachable is structural — the challenge is
/// `…|{verifier}|{txid}|{address}`, and both trailing fields are constrained
/// (a 64-char hex txid that must resolve in the cache, a bech32m code), so the
/// string parses unambiguously from the right no matter what the name contains.
#[test]
fn hostile_verifier_names_still_bind_the_receipt() {
    let lab = Lab::new("verifier-names");
    let alice = Party::new(0x1F, 0x20);
    let keys = lab.keys_for(&alice, "alice");
    let tx = lab.build_tx(24, &[Pay { to: &alice, k: 0, sats: 50_000 }], 0);

    for (i, name) in [
        "alice|bob",
        "|",
        "",
        "судья",
        "a|b|c|d|e",
        &format!("alice|{}", tx.txid),
    ]
    .iter()
    .enumerate()
    {
        let bundle = lab.prove(&keys, &tx.txid, name, false);
        let v = lab.verify_bundle(&format!("name-ok-{i}"), &bundle);
        assert_eq!(v.verdict, "PAID_PROVEN", "honest mint for {name:?} failed");
        assert_eq!(v.verifier, *name);

        // Relabel to a different verifier — must not survive.
        let mut relabelled = bundle.clone();
        relabelled["verifier"] = json!(format!("{name}-someone-else"));
        let v2 = lab.verify_bundle(&format!("name-bad-{i}"), &relabelled);
        assert_eq!(v2.verdict, "INVALID", "relabelling {name:?} was accepted");
        assert_eq!(v2.failed_step().step, "verify_dleq");
    }
}

/// A transaction with no BIP352-eligible input has no shared secret to reveal,
/// so no receipt can exist for it. The failure must be clean and explicit
/// rather than a panic or an empty "nothing found" that reads like a proven
/// non-payment.
#[test]
fn transaction_with_no_eligible_inputs_cannot_be_proven() {
    let lab = Lab::new("no-eligible");
    let alice = Party::new(0x23, 0x24);
    let keys = lab.keys_for(&alice, "alice");

    // Same shape as build_tx, but the input carries no witness — so bdk-sp
    // extracts no pubkey and A_sum is empty.
    let sk = SecretKey::from_slice(&[0x33; 32]).unwrap();
    let xonly = Keypair::from_secret_key(&secp(), &sk).x_only_public_key().0;
    let spk = p2tr_spk(&xonly);
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(
                Txid::from_byte_array(sha256::Hash::hash(&[0xEE]).to_byte_array()),
                0,
            ),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(50_000),
            script_pubkey: spk.clone(),
        }],
    };
    let txid = tx.compute_txid().to_string();
    fs::write(format!("{}/{txid}.hex", lab.cache()), serialize_hex(&tx)).unwrap();
    fs::write(
        format!("{}/{txid}.prevouts.json", lab.cache()),
        serde_json::to_string(&vec![PrevoutJson {
            scriptpubkey: spk.to_hex_string(),
            value: 100_000,
        }])
        .unwrap(),
    )
    .unwrap();

    let o = Command::new(Lab::bin())
        .args(["prove", "--keys", &keys, "--txid", &txid, "--cache"])
        .arg(lab.cache())
        .args(["--verifier", "auditor"])
        .output()
        .unwrap();
    assert!(!o.status.success(), "prove must refuse an ineligible tx");
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains("compute_tweak_data"),
        "error should name the failing step, got: {err}"
    );
}

/// A bundle whose prevout file disagrees with the transaction's input count
/// must be refused: prevouts feed A_sum, so a mismatch means the verifier
/// would be computing the tweak point from the wrong set of keys.
#[test]
fn prevout_count_mismatch_is_refused() {
    let lab = Lab::new("prevout-mismatch");
    let alice = Party::new(0x25, 0x26);
    let keys = lab.keys_for(&alice, "alice");
    let tx = lab.build_tx(25, &[Pay { to: &alice, k: 0, sats: 50_000 }], 0);
    let bundle = lab.prove(&keys, &tx.txid, "auditor", false);

    // Duplicate the single prevout — now 2 prevouts for 1 input.
    let path = format!("{}/{}.prevouts.json", lab.cache(), tx.txid);
    let mut pvs: Vec<Value> = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    let dup = pvs[0].clone();
    pvs.push(dup);
    fs::write(&path, serde_json::to_string_pretty(&pvs).unwrap()).unwrap();

    let v = lab.verify_bundle("prevout-mismatch", &bundle);
    assert_eq!(v.verdict, "INVALID");
    assert_eq!(v.failed_step().step, "load_transaction");
    assert!(v.failed_step().detail.contains("prevout count"));
}

// =========================================================================
// GROUP D — REGRESSIONS FOR THE 2026-07-29 SCOPE AUDIT
//
// Each test below pins a defect the audit found. They are written so that
// reverting the fix turns one of them red rather than quietly restoring the
// old behaviour.
// =========================================================================

/// UNDER-DISCLOSURE. BIP352 scanning stops at the first k with no match,
/// because a wallet has no reason to look further. A receipt does: if the payer
/// placed this code's payment at k = 1 and left k = 0 to someone else — which is
/// exactly what happens when a labelled output of the same wallet takes the
/// first slot — the early stop makes a real payment invisible, and the tool
/// certifies "not paid" for a transaction that paid.
///
/// The verifier must reach the same conclusion without knowing the label set,
/// so both sides sweep a fixed range of k instead of stopping at the first gap.
#[test]
fn payment_at_a_higher_k_is_not_missed() {
    let lab = Lab::new("higher-k");
    let alice = Party::new(0x71, 0x72);
    let keys = lab.keys_for(&alice, "alice");
    // One payment to alice, derived at k = 1. Nothing occupies k = 0.
    let tx = lab.build_tx(71, &[Pay { to: &alice, k: 1, sats: 50_000 }], 1);

    let bundle = lab.prove(&keys, &tx.txid, "auditor", true);
    assert_eq!(
        bundle["claim"], "paid",
        "a 50,000 sat payment at k=1 was reported as a non-payment"
    );
    assert_eq!(bundle["outputs"][0]["k"], 1, "bundle must record the true k");
    assert_eq!(bundle["outputs"][0]["amount_sats"], 50_000);

    let v = lab.verify_bundle("higher-k", &bundle);
    assert_eq!(v.verdict, "PAID_PROVEN");
    assert_eq!(v.outputs.len(), 1);
    assert_eq!(v.outputs[0].vout, tx.vouts[0]);
}

/// The same defect in its more dangerous form: a receipt that says "paid" while
/// silently omitting another payment to the very code it is about. The README
/// promises per-transaction granularity — the prover cannot choose which of
/// their payments a verifier sees — and a k-gap would have broken that promise
/// without any test noticing.
#[test]
fn a_paid_receipt_omits_no_payment_across_a_k_gap() {
    let lab = Lab::new("k-gap");
    let alice = Party::new(0x73, 0x74);
    let keys = lab.keys_for(&alice, "alice");
    let tx = lab.build_tx(
        73,
        &[
            Pay { to: &alice, k: 0, sats: 11_000 },
            Pay { to: &alice, k: 2, sats: 77_777 },
        ],
        1,
    );

    let bundle = lab.prove(&keys, &tx.txid, "auditor", false);
    let v = lab.verify_bundle("k-gap", &bundle);
    assert_eq!(v.verdict, "PAID_PROVEN");
    let total: u64 = v.outputs.iter().map(|o| o.amount_sats).sum();
    assert_eq!(
        total, 88_777,
        "verdict must account for both payments, not just the contiguous one"
    );
}

/// THE DISCLOSURE CLASS. Revealing S discloses the payer's whole input-key set,
/// not one transaction. `input_hash` is public, so for two transactions with the
/// same `A_sum` the multiplier between their secrets is public too:
///
///     S_2 = (input_hash_2 / input_hash_1) · S_1
///
/// A payer who reuses an address — including one whose change returns to itself,
/// which is ordinary wallet behaviour — puts every payment they ever make to you
/// in one class. This test exists so that the README's scope sentence cannot
/// quietly stop being true.
#[test]
fn secret_converts_between_txs_sharing_an_input_key_sum() {
    let lab = Lab::new("input-set-class");
    let alice = Party::new(0x75, 0x76);
    let keys = lab.keys_for(&alice, "alice");

    // Same sender key (0x51), two different coins: the payer reused an address.
    let tx1 = lab.build_tx_from(0x51, 1, &[Pay { to: &alice, k: 0, sats: 40_000 }], 1);
    let tx2 = lab.build_tx_from(0x51, 2, &[Pay { to: &alice, k: 0, sats: 90_000 }], 1);

    // The attacker is given a receipt for tx1 only. Everything else is public.
    let bundle = lab.prove(&keys, &tx1.txid, "auditor", false);
    let s1 = PublicKey::from_slice(
        &hex::decode(bundle["shared_secret"].as_str().unwrap()).unwrap(),
    )
    .unwrap();

    let (t1, p1) = lab.load_tx(&tx1.txid);
    let (t2, p2) = lab.load_tx(&tx2.txid);
    let b2 = compute_tweak_data(&t2, &p2).unwrap();

    // input_hash for each tx, from public data alone. For a taproot input the
    // prevout scriptPubKey is the key, so A_sum needs nothing private either.
    let public_params = |tx: &Transaction, pv: &[TxOut]| {
        let mut lex = LexMin::default();
        for txin in &tx.input {
            lex.update(&txin.previous_output);
        }
        let a_sum = XOnlyPublicKey::from_slice(&pv[0].script_pubkey.as_bytes()[2..34])
            .unwrap()
            .public_key(Parity::Even);
        (get_input_hash(&lex.bytes().unwrap(), &a_sum), a_sum)
    };
    let (h1, a1) = public_params(&t1, &p1);
    let (h2, a2) = public_params(&t2, &p2);
    assert_eq!(a1, a2, "fixture must reuse the payer's key");
    assert_ne!(h1, h2, "different coins must give different input hashes");

    // S_1 = b_scan · h1 · A, so (h1^-1 · S_1) · h2 == S_2. Every factor here is
    // public; no private key of alice's is touched.
    let recovered = s1
        .mul_tweak(&secp(), &Scalar::from(invert_scalar(&h1)))
        .unwrap()
        .mul_tweak(
            &secp(),
            &Scalar::from(SecretKey::from_slice(&h2.to_be_bytes()).unwrap()),
        )
        .unwrap();

    let truth = compute_shared_secret(&alice.scan_sk, &b2);
    assert_eq!(
        recovered, truth,
        "one receipt must convert into the sibling transaction's secret — if this \
         assertion ever fails, the scope claim in README.md can be widened"
    );

    // And it is not merely equal — it reads the sibling's payment out.
    let founds = scan_txouts(alice.code.spend, &BTreeMap::new(), &t2, recovered).unwrap();
    assert_eq!(founds.len(), 1);
    assert_eq!(founds[0].amount.to_sat(), 90_000);
}

/// `A_sum` is built from input pubkeys read out of the prevouts we were handed,
/// and whoever controls `A_sum` controls which secret the scan key produces. For
/// p2wpkh the pubkey lives in the witness, which the txid does not commit to —
/// so a transaction can be genuine, confirmed, and hash correctly while carrying
/// a substituted input key. Fetching prevouts from a trusted source by outpoint
/// does not close this; only binding the key to the coin does.
#[test]
fn substituted_p2wpkh_witness_key_is_refused() {
    let lab = Lab::new("witness-swap");
    let alice = Party::new(0x77, 0x78);
    let keys = lab.keys_for(&alice, "alice");

    let real = SecretKey::from_slice(&[0x31; 32]).unwrap();
    let evil = SecretKey::from_slice(&[0x32; 32]).unwrap();
    let real_pk = bdk_sp::bitcoin::PublicKey::new(PublicKey::from_secret_key(&secp(), &real));
    let evil_pk = bdk_sp::bitcoin::PublicKey::new(PublicKey::from_secret_key(&secp(), &evil));

    // The coin belongs to `real`; the witness claims `evil`.
    let mut spk = vec![0x00u8, 0x14];
    spk.extend_from_slice(&real_pk.pubkey_hash().to_byte_array());
    let mut witness = Witness::new();
    witness.push([0x00u8; 64]);
    witness.push(evil_pk.to_bytes());

    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(
                Txid::from_byte_array(sha256::Hash::hash(b"witness-swap").to_byte_array()),
                0,
            ),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness,
        }],
        output: vec![TxOut {
            value: Amount::from_sat(50_000),
            script_pubkey: p2tr_spk(
                &Keypair::from_secret_key(&secp(), &SecretKey::from_slice(&[0x33; 32]).unwrap())
                    .x_only_public_key()
                    .0,
            ),
        }],
    };
    let txid = tx.compute_txid().to_string();
    fs::write(format!("{}/{txid}.hex", lab.cache()), serialize_hex(&tx)).unwrap();
    fs::write(
        format!("{}/{txid}.prevouts.json", lab.cache()),
        serde_json::to_string_pretty(&vec![PrevoutJson {
            scriptpubkey: hex::encode(&spk),
            value: 100_000,
        }])
        .unwrap(),
    )
    .unwrap();

    let o = Command::new(Lab::bin())
        .args(["prove", "--keys", &keys, "--txid", &txid, "--cache"])
        .arg(lab.cache())
        .args(["--verifier", "auditor", "--out", &format!("{}/x.json", lab.dir)])
        .output()
        .unwrap();
    assert!(
        !o.status.success(),
        "prove accepted a substituted witness pubkey"
    );
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("substituted"),
        "stderr should name the substitution, got: {}",
        String::from_utf8_lossy(&o.stderr)
    );
}

/// A key file that does not belong to the address it names is the one mistake
/// the verifier cannot catch for the prover: the wrong scan key derives nothing,
/// so the tool honestly reports "not paid" about an address whose payments it
/// cannot see. The party misled is the prover, in exactly the dispute this tool
/// exists for.
#[test]
fn keys_that_do_not_match_their_own_address_are_refused() {
    let lab = Lab::new("keys-mismatch");
    let alice = Party::new(0x79, 0x7a);
    let mallory = Party::new(0x7b, 0x7c);
    let tx = lab.build_tx(79, &[Pay { to: &alice, k: 0, sats: 50_000 }], 0);

    // alice's scan key, but the file claims mallory's address.
    let path = format!("{}/frankenkeys.json", lab.dir);
    fs::write(
        &path,
        serde_json::to_string_pretty(&json!({
            "network": "signet",
            "scan_sk": hex::encode(alice.scan_sk.secret_bytes()),
            "spend_sk": hex::encode(alice.spend_sk.secret_bytes()),
            "address": mallory.address,
        }))
        .unwrap(),
    )
    .unwrap();

    let o = Command::new(Lab::bin())
        .args(["prove", "--keys", &path, "--txid", &tx.txid, "--cache"])
        .arg(lab.cache())
        .args(["--verifier", "auditor", "--out", &format!("{}/y.json", lab.dir)])
        .output()
        .unwrap();
    assert!(!o.status.success(), "prove used keys from a foreign address");
    assert!(String::from_utf8_lossy(&o.stderr).contains("do not belong"));
}

/// Modular inverse of a scalar mod the secp256k1 group order, as x^(n-2) by
/// Fermat's little theorem. `SecretKey` multiplication is already mod n, so
/// square-and-multiply over it needs no bignum code.
///
/// Used only by the disclosure-class test, which has to perform the publicly
/// computable arithmetic that the CLI itself deliberately never exposes.
fn invert_scalar(x: &Scalar) -> SecretKey {
    // n - 2, big-endian.
    const N_MINUS_2: [u8; 32] = [
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFE, 0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36,
        0x41, 0x3F,
    ];
    let mut base = SecretKey::from_slice(&x.to_be_bytes()).unwrap();
    let mut acc: Option<SecretKey> = None;
    for byte in N_MINUS_2.iter().rev() {
        for bit in 0..8 {
            if (byte >> bit) & 1 == 1 {
                acc = Some(match acc {
                    None => base,
                    Some(a) => a.mul_tweak(&Scalar::from(base)).unwrap(),
                });
            }
            base = base.mul_tweak(&Scalar::from(base)).unwrap();
        }
    }
    acc.expect("n-2 is not zero")
}
