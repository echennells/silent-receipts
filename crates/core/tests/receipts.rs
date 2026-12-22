//! Issuing and checking receipts, both claims, both roles.

#![allow(clippy::type_complexity)]

mod common;

use common::*;
use silent_receipts::bitcoin::Network;
use silent_receipts::*;
use silent_receipts_testkit::*;

fn bob() -> Party {
    Party::new("bob")
}

#[test]
fn receiver_paid_needs_the_code_to_be_genuine() {
    let scenario = Scenario::paying("receiver-paid", &bob(), 40_000);
    let receipt = prove_received(&bob().keys(), &scenario.checked(), &options()).unwrap();
    assert_eq!(receipt.claim, Claim::Paid);
    assert_eq!(receipt.outputs.len(), 1);
    assert_eq!((receipt.outputs[0].vout, receipt.outputs[0].k), (0, 0));

    // Anyone can build a code that matches an existing output, so on its own a
    // "paid" receipt does not show that the code was the payee.
    let report = check(&scenario, &receipt, &expecting(&receipt));
    assert_eq!(report.verdict, Verdict::PaidCodeUnverified);
    assert!(caveats(&report).contains(&"code_not_verified"));
    assert_eq!(report.total_sats, 40_000);
    assert_eq!(report.chain.unwrap().confirmations, 6);

    let vouched = Policy {
        code_known_before_payment: true,
        ..expecting(&receipt)
    };
    let report = check(&scenario, &receipt, &vouched);
    assert_eq!(report.verdict, Verdict::PaidProven, "{report:#?}");
    assert!(!caveats(&report).contains(&"code_not_verified"));

    // Vouching for a code you did not name means nothing.
    let unnamed = Policy {
        code_known_before_payment: true,
        ..Policy::default()
    };
    assert_eq!(
        check(&scenario, &receipt, &unnamed).verdict,
        Verdict::PaidCodeUnverified
    );
}

#[test]
fn receiver_not_paid() {
    let scenario = Scenario::unrelated("receiver-not-paid");
    let receipt = prove_received(&bob().keys(), &scenario.checked(), &options()).unwrap();
    assert_eq!(receipt.claim, Claim::NotPaid);
    assert!(receipt.outputs.is_empty());
    let report = check(&scenario, &receipt, &Policy::default());
    assert_eq!(report.verdict, Verdict::NotPaidProven);
    assert_eq!(
        caveats(&report),
        [
            "address_not_checked",
            "txid_not_checked",
            "verifier_not_checked"
        ]
    );
}

#[test]
fn sender_paid_and_not_paid() {
    let payer = secret("payer");
    let scenario = Scenario::paying("sender", &bob(), 25_000);
    let code = bob().code(Network::Signet);
    let receipt = prove_sent(&[payer], &code, &scenario.checked(), &options()).unwrap();
    assert_eq!(receipt.prover, Prover::Sender);
    assert_eq!(receipt.claim, Claim::Paid);
    // The receiver would compute the same shared secret.
    let theirs = prove_received(&bob().keys(), &scenario.checked(), &options()).unwrap();
    assert_eq!(receipt.shared_secret, theirs.shared_secret);
    assert_ne!(receipt.dleq_proof, theirs.dleq_proof);

    assert_eq!(
        check(&scenario, &receipt, &expecting(&receipt)).verdict,
        Verdict::PaidProven
    );
    // A sender cannot pick the recipient's code, but the verifier must know whose it is.
    let report = check(&scenario, &receipt, &Policy::default());
    assert_eq!(report.verdict, Verdict::PaidCodeUnverified);

    // A receiver's proof does not pass as a sender's, nor the other way round.
    let swapped = Receipt {
        prover: Prover::Receiver,
        ..receipt.clone()
    };
    assert_eq!(
        check(&scenario, &swapped, &Policy::default()).verdict,
        Verdict::Invalid
    );

    let other = Party::new("carol").code(Network::Signet);
    let denied = prove_sent(&[payer], &other, &scenario.checked(), &options());
    assert_eq!(denied.unwrap_err(), ProveError::SenderDenial);
    let allowed = ProveOptions {
        allow_sender_denial: true,
        ..options()
    };
    let receipt = prove_sent(&[payer], &other, &scenario.checked(), &allowed).unwrap();
    assert_eq!(
        check(&scenario, &receipt, &expecting(&receipt)).verdict,
        Verdict::NotPaidProven
    );
}

#[test]
fn sender_needs_every_input_key_in_any_form() {
    let keys = [
        secret("in/0"),
        secret("in/1"),
        secret("in/2"),
        secret("in/3"),
    ];
    let spends = vec![
        Spend::TaprootKey(keys[0]),
        Spend::P2wpkh(keys[1]),
        Spend::P2shP2wpkh(keys[2]),
        Spend::P2pkh(keys[3]),
        Spend::P2wsh,
    ];
    let code = bob().code(Network::Signet);
    let scenario = Scenario::new("mixed", spends, vec![(To::Code(code.clone(), 0), 9_000)]);
    let tx = scenario.checked();
    assert_eq!(tx.input_keys().len(), 4, "P2WSH does not count");

    let reversed: Vec<_> = keys.iter().rev().copied().collect();
    let receipt = prove_sent(&reversed, &code, &tx, &options()).unwrap();
    assert_eq!(
        check(&scenario, &receipt, &expecting(&receipt)).verdict,
        Verdict::PaidProven
    );
    assert!(caveats(&check(&scenario, &receipt, &expecting(&receipt))).contains(&"shared_inputs"));

    let missing = prove_sent(&keys[..3], &code, &tx, &options());
    assert_eq!(missing.unwrap_err(), ProveError::MissingInputKey(3));
}

/// Wallets give the untweaked key for a BIP86 output, and it may have odd Y.
#[test]
fn sender_taproot_keys_raw_or_tweaked() {
    use silent_receipts::bitcoin::key::{Keypair, TapTweak};
    let code = bob().code(Network::Signet);
    let mut tried = [false; 2];
    for n in 0..16 {
        let internal = secret(&format!("bip86/{n}"));
        let pair = Keypair::from_secret_key(&secp(), &internal);
        let tweaked = pair.tap_tweak(&secp(), None).to_keypair().secret_key();
        let odd = pair
            .tap_tweak(&secp(), None)
            .to_keypair()
            .x_only_public_key()
            .1
            == silent_receipts::bitcoin::key::Parity::Odd;
        tried[usize::from(odd)] = true;
        let scenario = Scenario::new(
            &format!("bip86/{n}"),
            vec![Spend::TaprootKey(tweaked)],
            vec![(To::Code(code.clone(), 0), 5_000)],
        );
        for key in [internal, tweaked] {
            let receipt = prove_sent(&[key], &code, &scenario.checked(), &options()).unwrap();
            assert_eq!(receipt.claim, Claim::Paid);
            assert_eq!(
                check(&scenario, &receipt, &expecting(&receipt)).verdict,
                Verdict::PaidProven
            );
        }
    }
    assert_eq!(tried, [true, true], "both parities were exercised");
}

#[test]
fn transactions_that_cannot_pay_anyone() {
    let p2wpkh = || Spend::P2wpkh(secret("w"));
    let plain = |label: &'static str| {
        (
            To::Script(Spend::P2wpkh(secret(label)).script_pubkey()),
            1_000,
        )
    };
    let cases = [
        (
            Scenario::new("no-taproot", vec![p2wpkh()], vec![plain("a"), plain("b")]),
            NotPayable::NoTaprootOutputs,
        ),
        (
            Scenario::new(
                "script-only",
                vec![Spend::P2wsh, Spend::nums()],
                vec![(To::Stranger("x"), 1_000)],
            ),
            NotPayable::NoEligibleInputs,
        ),
        (
            Scenario::new(
                "future",
                vec![p2wpkh(), Spend::FutureSegwit],
                vec![(To::Stranger("x"), 1_000)],
            ),
            NotPayable::UnknownSegwitInput,
        ),
    ];
    for (scenario, reason) in cases {
        let tx = scenario.checked();
        assert_eq!(tx.not_payable(), Some(reason));
        let receipt = prove_received(&bob().keys(), &tx, &options()).unwrap();
        assert_eq!(receipt.not_payable, Some(reason));
        assert_eq!(receipt.claim, Claim::NotPaid);
        assert!(receipt.shared_secret.is_none() && receipt.dleq_proof.is_none());
        let report = check(&scenario, &receipt, &expecting(&receipt));
        assert_eq!(
            report.verdict,
            Verdict::NotPaidProven,
            "{reason:?}: {report:#?}"
        );

        // The reason is recomputed, not believed.
        let wrong = if reason == NotPayable::NoTaprootOutputs {
            NotPayable::NoEligibleInputs
        } else {
            NotPayable::NoTaprootOutputs
        };
        let lie = Receipt {
            not_payable: Some(wrong),
            ..receipt.clone()
        };
        assert_eq!(
            check(&scenario, &lie, &Policy::default()).verdict,
            Verdict::Invalid
        );
        let paid = Receipt {
            claim: Claim::Paid,
            ..receipt
        };
        assert_eq!(
            check(&scenario, &paid, &Policy::default()).verdict,
            Verdict::Invalid
        );
    }

    // A payable transaction cannot be passed off as unpayable.
    let scenario = Scenario::unrelated("payable");
    let receipt = prove_received(&bob().keys(), &scenario.checked(), &options()).unwrap();
    let lie = Receipt {
        not_payable: Some(NotPayable::NoEligibleInputs),
        shared_secret: None,
        dleq_proof: None,
        ..receipt
    };
    assert_eq!(
        check(&scenario, &lie, &Policy::default()).verdict,
        Verdict::Invalid
    );
}

#[test]
fn ownership_signatures() {
    let scenario = Scenario::paying("ownership", &bob(), 30_000);
    let with = ProveOptions {
        ownership: true,
        ..options()
    };
    let receipt = prove_received(&bob().keys(), &scenario.checked(), &with).unwrap();
    let report = check(&scenario, &receipt, &expecting(&receipt));
    assert_eq!(report.outputs[0].spend_sig, SpendSig::Valid);

    let plain = prove_received(&bob().keys(), &scenario.checked(), &options()).unwrap();
    assert_eq!(
        check(&scenario, &plain, &Policy::default()).outputs[0].spend_sig,
        SpendSig::None
    );

    // A signature is bound to the statement: it cannot move to another receipt.
    let resigned = prove_received(
        &bob().keys(),
        &scenario.checked(),
        &ProveOptions {
            verifier: "Someone Else",
            ..with
        },
    )
    .unwrap();
    let mut swapped = receipt.clone();
    swapped.outputs[0].spend_sig = resigned.outputs[0].spend_sig.clone();
    assert_eq!(
        check(&scenario, &swapped, &Policy::default()).verdict,
        Verdict::Invalid
    );

    let mut flipped = receipt.clone();
    let sig = flipped.outputs[0].spend_sig.as_mut().unwrap();
    sig.replace_range(0..2, if sig.starts_with("00") { "01" } else { "00" });
    assert_eq!(
        check(&scenario, &flipped, &Policy::default()).verdict,
        Verdict::Invalid
    );

    let watch_only = ReceiverKeys::watch_only(bob().scan, bob().code(Network::Signet).spend);
    let refused = prove_received(&watch_only, &scenario.checked(), &with);
    assert_eq!(refused.unwrap_err(), ProveError::SpendKeyNeeded);
    assert_eq!(
        prove_received(&watch_only, &scenario.checked(), &options()).unwrap(),
        plain
    );
}

/// A labelled code shares the numbering with the plain one, so a payment to a label
/// can take k = 0 and push the plain code's payment to k = 1.
#[test]
fn payments_after_a_label_are_found() {
    let code = bob().code(Network::Signet);
    let label = bob().labelled(Network::Signet, 1);
    let scenario = Scenario::new(
        "labels",
        vec![Spend::TaprootKey(secret("payer"))],
        vec![
            (To::Code(label.clone(), 0), 1_000),
            (To::Stranger("x"), 2_000),
            (To::Code(code.clone(), 1), 3_000),
        ],
    );
    let receipt = prove_received(&bob().keys(), &scenario.checked(), &options()).unwrap();
    assert_eq!(receipt.address, code.to_string());
    let found: Vec<_> = receipt
        .outputs
        .iter()
        .map(|o| (o.vout, o.k, o.amount_sats))
        .collect();
    assert_eq!(found, [(2, 1, 3_000)]);

    // Nor can a prover hide one of several payments.
    let scenario2 = Scenario::new(
        "two-payments",
        vec![Spend::TaprootKey(secret("payer"))],
        vec![
            (To::Code(code.clone(), 0), 1_000),
            (To::Code(code.clone(), 1), 3_000),
        ],
    );
    let both = prove_received(&bob().keys(), &scenario2.checked(), &options()).unwrap();
    assert_eq!(both.outputs.len(), 2);
    let partial = Receipt {
        outputs: both.outputs[..1].to_vec(),
        ..both.clone()
    };
    assert_eq!(
        check(&scenario2, &partial, &Policy::default()).verdict,
        Verdict::Invalid
    );
    let mut inflated = both.clone();
    inflated.outputs[1].amount_sats += 1;
    assert_eq!(
        check(&scenario2, &inflated, &Policy::default()).verdict,
        Verdict::Invalid
    );
}

#[test]
fn expectations_must_match() {
    let scenario = Scenario::paying("expect", &bob(), 1_000);
    let receipt = prove_received(&bob().keys(), &scenario.checked(), &options()).unwrap();
    let other_tx = Scenario::unrelated("expect-other").txid();
    let carol = Party::new("carol").code(Network::Signet).to_string();
    for policy in [
        Policy {
            expected_address: Some(carol),
            ..Policy::default()
        },
        Policy {
            expected_txid: Some(other_tx.parse().unwrap()),
            ..Policy::default()
        },
        Policy {
            expected_verifier: Some("Acme auditors".into()),
            ..Policy::default()
        },
    ] {
        let report = check(&scenario, &receipt, &policy);
        assert_eq!(report.verdict, Verdict::Invalid);
        assert_eq!(failed_step(&report), Some("check_expectations"));
    }
}

#[test]
fn confirmations() {
    let scenario = Scenario::paying("confirmations", &bob(), 1_000);
    let receipt = prove_received(&bob().keys(), &scenario.checked(), &options()).unwrap();
    let vouched = Policy {
        code_known_before_payment: true,
        ..expecting(&receipt)
    };

    let report = verify(&receipt, &scenario.unconfirmed(), &vouched);
    assert_eq!(report.verdict, Verdict::Unconfirmed);
    assert_eq!(report.chain, None);

    let deep = Policy {
        min_confirmations: 7,
        ..vouched.clone()
    };
    assert_eq!(
        check(&scenario, &receipt, &deep).verdict,
        Verdict::Unconfirmed
    );

    let mut tip = scenario.anchor();
    tip.tip_height = tip.height;
    let fresh = CheckedTransaction::check(&scenario.evidence(), Some(&tip)).unwrap();
    let report = verify(&receipt, &fresh, &vouched);
    assert_eq!(report.verdict, Verdict::PaidProven);
    assert!(caveats(&report).contains(&"few_confirmations"));

    let none = Policy {
        min_confirmations: 0,
        ..vouched
    };
    assert_eq!(
        verify(&receipt, &scenario.unconfirmed(), &none).verdict,
        Verdict::Unconfirmed
    );
}

#[test]
fn receipts_round_trip_and_reject_extras() {
    let scenario = Scenario::paying("json", &bob(), 1_000);
    let receipt = prove_received(&bob().keys(), &scenario.checked(), &options()).unwrap();
    let json = receipt.to_json();
    assert_eq!(Receipt::from_json(&json).unwrap(), receipt);

    let extra = json.replacen('{', "{\"note\": \"trust me\",", 1);
    assert!(Receipt::from_json(&extra).is_err(), "unknown fields");
    let twice = json.replacen('{', "{\"verifier\": \"Mallory\",", 1);
    assert!(Receipt::from_json(&twice).is_err(), "repeated fields");
    let output_extra = json.replacen("\"vout\"", "\"memo\": 1, \"vout\"", 1);
    assert!(Receipt::from_json(&output_extra).is_err());
    assert!(Receipt::from_json(&" ".repeat(MAX_RECEIPT_LEN + 1)).is_err());

    let v0 = json.replace(VERSION, "silent-receipts/v0");
    assert!(Receipt::from_json(&v0)
        .unwrap_err()
        .to_string()
        .contains("ask the prover for a new one"));
    let unknown_network = json.replace("\"signet\"", "\"liquid\"");
    assert!(Receipt::from_json(&unknown_network).is_err());
    let bad_txid = json.replace(&receipt.txid, "abcd");
    assert!(Receipt::from_json(&bad_txid).is_err());

    let unreadable = Report::unreadable(&Receipt::from_json("{}").unwrap_err());
    assert_eq!(unreadable.verdict, Verdict::Invalid);
    assert_eq!(failed_step(&unreadable), Some("read_receipt"));
}

/// Every field is either covered by the proof or recomputed.
#[test]
fn every_field_is_bound() {
    let scenario = Scenario::paying("bound", &bob(), 1_000);
    let receipt = prove_received(&bob().keys(), &scenario.checked(), &options()).unwrap();
    let carol = Party::new("carol").code(Network::Signet).to_string();
    let other = Scenario::unrelated("bound-other");
    let changes: Vec<(&str, Box<dyn Fn(&mut Receipt)>)> = vec![
        (
            "version",
            Box::new(|r| r.version = "silent-receipts/v0".into()),
        ),
        ("network", Box::new(|r| r.network = "testnet".into())),
        ("prover", Box::new(|r| r.prover = Prover::Sender)),
        ("claim", Box::new(|r| r.claim = Claim::NotPaid)),
        ("address", Box::new(move |r| r.address = carol.clone())),
        (
            "address case",
            Box::new(|r| r.address = r.address.to_uppercase()),
        ),
        ("txid", Box::new(move |r| r.txid = other.txid())),
        ("verifier", Box::new(|r| r.verifier.push('!'))),
        ("verifier control", Box::new(|r| r.verifier.push('\n'))),
        ("verifier empty", Box::new(|r| r.verifier = " ".into())),
        (
            "secret",
            Box::new(|r| r.shared_secret = Some(bob().code(Network::Signet).scan.to_string())),
        ),
        (
            "secret case",
            Box::new(|r| r.shared_secret = r.shared_secret.as_ref().map(|s| s.to_uppercase())),
        ),
        ("no proof", Box::new(|r| r.dleq_proof = None)),
        (
            "proof",
            Box::new(|r| {
                r.dleq_proof = r.dleq_proof.as_ref().map(|p| p.replacen(&p[..2], "00", 1))
            }),
        ),
        ("vout", Box::new(|r| r.outputs[0].vout = 1)),
        ("k", Box::new(|r| r.outputs[0].k = 1)),
        ("amount", Box::new(|r| r.outputs[0].amount_sats = 2_000)),
        ("no outputs", Box::new(|r| r.outputs.clear())),
        ("timestamp", Box::new(|r| r.timestamp = Some("00".into()))),
    ];
    for (what, change) in changes {
        let mut altered = receipt.clone();
        change(&mut altered);
        assert_ne!(altered, receipt, "{what} changed nothing");
        let report = check(&scenario, &altered, &Policy::default());
        assert_eq!(report.verdict, Verdict::Invalid, "{what}: {report:#?}");
        assert!(
            report.outputs.is_empty() && report.total_sats == 0,
            "{what}"
        );
    }
}

#[test]
fn verifier_names() {
    let scenario = Scenario::paying("names", &bob(), 1_000);
    for bad in ["", "  ", "tab\there", "line\nbreak", &"x".repeat(257)] {
        let refused = prove_received(
            &bob().keys(),
            &scenario.checked(),
            &ProveOptions::new(bad, AUX),
        );
        assert!(
            matches!(refused, Err(ProveError::VerifierName(_))),
            "{bad:?}"
        );
    }
    let unicode = "Zoë's Bücher — 監査";
    let receipt = prove_received(
        &bob().keys(),
        &scenario.checked(),
        &ProveOptions::new(unicode, AUX),
    )
    .unwrap();
    assert_eq!(
        check(&scenario, &receipt, &Policy::default()).verifier,
        unicode
    );
}

#[test]
fn codes_and_transactions_on_other_networks() {
    let scenario = Scenario::paying("networks", &bob(), 1_000);
    let receipt = prove_received(&bob().keys(), &scenario.checked(), &options()).unwrap();
    assert!(receipt.address.starts_with("tsp1"));
    let mainnet_code = bob().code(Network::Bitcoin);
    let refused = prove_sent(
        &[secret("payer")],
        &mainnet_code,
        &scenario.checked(),
        &options(),
    );
    assert_eq!(refused.unwrap_err(), ProveError::WrongNetwork);
    let relabelled = Receipt {
        address: mainnet_code.to_string(),
        ..receipt
    };
    assert_eq!(
        check(&scenario, &relabelled, &Policy::default()).verdict,
        Verdict::Invalid
    );
}

#[test]
fn reports_serialize_for_other_programs() {
    let scenario = Scenario::paying("report-json", &bob(), 1_000);
    let receipt = prove_received(&bob().keys(), &scenario.checked(), &options()).unwrap();
    let json = serde_json::to_value(check(&scenario, &receipt, &Policy::default())).unwrap();
    assert_eq!(json["verdict"], "PAID_CODE_UNVERIFIED");
    assert_eq!(json["prover"], "receiver");
    assert_eq!(json["timestamp"]["status"], "absent");
    assert_eq!(
        json["chain"]["block_hash"],
        scenario.header.block_hash().to_string()
    );
    assert_eq!(json["outputs"][0]["spend_sig"], "none");
}

#[test]
fn bip375_shares_convert() {
    // BIP375 stores a·B_scan, without the input hash.
    use silent_receipts::bitcoin::secp256k1::Scalar;
    let scenario = Scenario::paying("bip375", &bob(), 1_000);
    let code = bob().code(Network::Signet);
    let a = secret("payer");
    let (_, parity) = a.x_only_public_key(&secp());
    let a = if parity == silent_receipts::bitcoin::key::Parity::Odd {
        a.negate()
    } else {
        a
    };
    let share = code.scan.mul_tweak(&secp(), &Scalar::from(a)).unwrap();
    let tx = scenario.checked();
    let secret = secret_from_bip375_share(&share, &tx).unwrap();
    let receipt = prove_received(&bob().keys(), &tx, &options()).unwrap();
    assert_eq!(Some(hex::encode(secret.serialize())), receipt.shared_secret);
}

/// Codes that are not version 0 with exactly two keys fail `read_receipt`, and
/// none of them panics. The keys are G and G; the strings were encoded
/// independently, with crosscheck/bech32m.py.
#[test]
fn only_version_zero_codes() {
    let scenario = Scenario::paying("versions", &bob(), 1_000);
    let receipt = prove_received(&bob().keys(), &scenario.checked(), &options()).unwrap();
    let keys = "qfumuen7l8wthtz45p3ftn58pvrs9xlumvkuu2xet8egzkcklqtesqnehen8a7wuhwk9tgrzjh8gwzc8q2dlekedec5djk0js9d3d7qhnq";
    let refused = [
        ("no data", "tsp188494a".to_string()),
        ("version 1", format!("tsp1p{keys}ll0zh8")),
        ("version 1, 67 bytes", format!("tsp1p{keys}qqev2vhf")),
        ("version 31", format!("tsp1l{keys}fhsk8f")),
    ];
    for (what, address) in refused {
        let mut altered = receipt.clone();
        altered.address = address;
        let report = std::panic::catch_unwind(|| check(&scenario, &altered, &Policy::default()))
            .unwrap_or_else(|_| panic!("{what}: verify panicked"));
        assert_eq!(
            failed_step(&report),
            Some("read_receipt"),
            "{what}: {report:#?}"
        );
    }
    // The same keys as version 0 are a code; they fail later, at the proof.
    let mut control = receipt.clone();
    control.address = format!("tsp1q{keys}ec4meg");
    let report = check(&scenario, &control, &Policy::default());
    assert_eq!(failed_step(&report), Some("check_secret"), "{report:#?}");
}
