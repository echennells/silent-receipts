//! Requests that attack the *prover*. Each test first carries out the attack with
//! real numbers, with the protection waived, and then shows the default refusing.

mod common;

use common::*;
use silent_receipts::bitcoin::hashes::Hash;
use silent_receipts::bitcoin::key::Parity;
use silent_receipts::bitcoin::secp256k1::{PublicKey, Scalar, SecretKey};
use silent_receipts::bitcoin::taproot::TaprootBuilder;
use silent_receipts::bitcoin::{Network, ScriptBuf, Transaction};
use silent_receipts::*;
use silent_receipts_testkit::*;

/// `input_hash · (sum of input keys)`: the point the receiver multiplies by its scan key.
fn tweak_point(tx: &CheckedTransaction) -> (PublicKey, SecretKey) {
    let keys: Vec<&PublicKey> = tx.input_keys().iter().map(|k| &k.key).collect();
    let sum = PublicKey::combine_keys(&keys).unwrap();
    let mut smallest = bdk_sp_lexmin(tx.transaction());
    let hash = silent_receipts_testkit::input_hash(&mut smallest, &sum);
    (
        sum.mul_tweak(&secp(), &hash).unwrap(),
        SecretKey::from_slice(&hash.to_be_bytes()).unwrap(),
    )
}

fn bdk_sp_lexmin(tx: &Transaction) -> [u8; 36] {
    silent_receipts_testkit::smallest_outpoint(tx)
}

fn secret_in(receipt: &Receipt) -> PublicKey {
    receipt.shared_secret.as_ref().unwrap().parse().unwrap()
}

/// Which output of `tx` pays `code` under the shared secret `secret`, if any.
fn pays(tx: &Transaction, code: &SilentPaymentCode, secret: &PublicKey) -> Option<usize> {
    let tweak = silent_receipts_testkit::output_tweak(secret, 0);
    let key = code
        .spend
        .combine(&tweak.public_key(&secp()))
        .unwrap()
        .x_only_public_key()
        .0;
    tx.output.iter().position(|o| o.script_pubkey == p2tr(&key))
}

/// Finding 1. A taproot script-path spend never shows that anyone knows its key.
/// Mallory makes one whose internal key is the tweak point of somebody's payment to
/// Bob, gets it mined, and asks Bob for a receipt. The receipt reveals whether that
/// other payment went to Bob, and which output it was.
#[test]
fn script_path_input_turns_a_receipt_into_another_payments_secret() {
    let bob = Party::new("bob");
    let code = bob.code(Network::Signet);
    let private = Scenario::paying("private-payment", &bob, 70_000);
    let (target, _) = tweak_point(&private.checked());

    // Mallory's transaction: one script-path input with internal key P = ±target.
    let internal = target.x_only_public_key().0;
    let lure = Scenario::new(
        "lure",
        vec![Spend::TaprootScript(internal)],
        vec![(To::Stranger("mallory"), 1_000)],
    );
    let tx = lure.checked();
    assert!(
        tx.not_payable().is_none(),
        "BIP352 counts script-path inputs"
    );
    assert_eq!(tx.unproven_inputs(), [0]);

    let refused = prove_received(&bob.keys(), &tx, &options());
    assert_eq!(refused.unwrap_err(), ProveError::UnprovenInputs(vec![0]));

    let waived = ProveOptions {
        allow_unproven_inputs: true,
        ..options()
    };
    let receipt = prove_received(&bob.keys(), &tx, &waived).unwrap();
    assert_eq!(receipt.claim, Claim::NotPaid);
    // The receipt is honest and verifies, but it is a warning to the verifier.
    let report = verify(&receipt, &tx, &Policy::default());
    assert_eq!(report.verdict, Verdict::NotPaidProven);
    assert!(caveats(&report).contains(&"script_path_input"));

    // Mallory's arithmetic, from public data and the receipt only.
    // Bob's secret for the lure is S' = b·h·Q, where Q = ±(P + t·G) and P = ±target.
    let info = TaprootBuilder::new()
        .add_leaf(0, ScriptBuf::from_bytes(vec![0x51]))
        .unwrap()
        .finalize(&secp(), internal)
        .unwrap();
    let t = SecretKey::from_slice(&info.tap_tweak().to_byte_array()).unwrap();
    let (_, h) = tweak_point(&tx);
    let s_over_h = secret_in(&receipt)
        .mul_tweak(&secp(), &Scalar::from(invert(&h)))
        .unwrap();
    // s_over_h = ±b·(P + t·G) = ±(b·P + t·B_scan).
    let q_sign_odd = info.output_key_parity() == Parity::Odd;
    let b_p = point_sub(
        &if q_sign_odd {
            s_over_h.negate(&secp())
        } else {
            s_over_h
        },
        &code.scan.mul_tweak(&secp(), &Scalar::from(t)).unwrap(),
    );
    let target_odd = target.x_only_public_key().1 == Parity::Odd;
    let stolen = if target_odd { b_p.negate(&secp()) } else { b_p };

    // It is Bob's secret for the private payment, and it finds the payment.
    assert_eq!(stolen, multiply(&target, &bob.scan));
    assert_eq!(pays(&private.tx, &code, &stolen), Some(0));
}

/// Finding 2, the sender's mirror image. Mallory hands Alice a code whose scan key
/// is Carol's plus a known offset, and asks Alice to prove she did not pay it. The
/// answer reveals whether Alice's transaction paid Carol.
#[test]
fn related_code_turns_a_sender_receipt_into_another_codes_secret() {
    let carol = Party::new("carol").code(Network::Signet);
    let alice = secret("payer");
    let private = Scenario::paying("alice-pays-carol", &Party::new("carol"), 55_000);
    let tx = private.checked();
    let (alices_point, _) = tweak_point(&tx);

    let offset = secret("mallory/offset");
    let rogue_scan = carol
        .scan
        .add_exp_tweak(&secp(), &Scalar::from(offset))
        .unwrap();
    let rogue = SilentPaymentCode::new_v0(
        rogue_scan,
        secret("mallory/spend").public_key(&secp()),
        Network::Signet,
    );

    let refused = prove_sent(&[alice], &rogue, &tx, &options());
    assert_eq!(refused.unwrap_err(), ProveError::SenderDenial);

    let waived = ProveOptions {
        allow_sender_denial: true,
        ..options()
    };
    let receipt = prove_sent(&[alice], &rogue, &tx, &waived).unwrap();
    assert_eq!(receipt.claim, Claim::NotPaid);
    // S' = a'·(C_scan + o·G) = S_carol + o·A', and A' is public.
    let stolen = point_sub(
        &secret_in(&receipt),
        &alices_point
            .mul_tweak(&secp(), &Scalar::from(offset))
            .unwrap(),
    );
    assert_eq!(pays(&private.tx, &carol, &stolen), Some(0));
}

/// Finding 3. A sender receipt shows knowledge of the *sum* of the input keys. In a
/// shared transaction, one participant can choose a script-path input that makes
/// the sum a key they alone know, and then prove "they" paid.
#[test]
fn sender_receipt_does_not_show_who_owned_each_input() {
    let alice = secret("coinjoin/alice");
    let a = alice.public_key(&secp());
    let a = if a.x_only_public_key().1 == Parity::Odd {
        a.negate(&secp())
    } else {
        a
    };
    for attempt in 0..64 {
        // Mallory picks x and sets her internal key P = x·G − A.
        let x = secret(&format!("coinjoin/mallory/{attempt}"));
        let p = point_sub(&x.public_key(&secp()), &a);
        let (internal, p_parity) = p.x_only_public_key();
        let info = TaprootBuilder::new()
            .add_leaf(0, ScriptBuf::from_bytes(vec![0x51]))
            .unwrap()
            .finalize(&secp(), internal)
            .unwrap();
        if p_parity == Parity::Odd || info.output_key_parity() == Parity::Odd {
            continue; // Mallory just tries another x.
        }
        let scenario = Scenario::new(
            &format!("coinjoin/{attempt}"),
            vec![Spend::TaprootKey(alice), Spend::TaprootScript(internal)],
            vec![(To::Stranger("someone"), 1_000)],
        );
        let tx = scenario.checked();
        let (point, h) = tweak_point(&tx);
        // Sum = A + (P + t·G) = (x + t)·G: Mallory knows the log, without Alice's key.
        let t = Scalar::from_be_bytes(info.tap_tweak().to_byte_array()).unwrap();
        let mallory = x
            .add_tweak(&t)
            .unwrap()
            .mul_tweak(&Scalar::from(h))
            .unwrap();
        assert_eq!(mallory.public_key(&secp()), point);
        assert_eq!(
            tx.unproven_inputs(),
            [1],
            "and the input that does it is flagged"
        );
        return;
    }
    panic!("no suitable x in 64 tries");
}

/// Script-path inputs with the NUMS internal key are skipped by BIP352, so they
/// cannot be used for the attack above, and cannot be faked either.
#[test]
fn nums_script_path_is_skipped() {
    let bob = Party::new("bob");
    let scenario = Scenario::new(
        "nums",
        vec![Spend::nums(), Spend::TaprootKey(secret("k"))],
        vec![(To::Code(bob.code(Network::Signet), 0), 1_000)],
    );
    let tx = scenario.checked();
    assert_eq!(tx.input_keys().len(), 1);
    assert!(tx.unproven_inputs().is_empty());
    assert!(prove_received(&bob.keys(), &tx, &options()).is_ok());
}
