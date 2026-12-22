//! Chain data from an untrusted source. The plan's "Done when" for fixes 1 and 2:
//! altered inputs, invented transactions and invented blocks never get a "proven"
//! verdict.

#![allow(clippy::type_complexity)]

mod common;

use common::*;
use silent_receipts::bitcoin::consensus::encode::{deserialize, serialize_hex};
use silent_receipts::bitcoin::hashes::Hash;
use silent_receipts::bitcoin::{Amount, BlockHash, ScriptBuf, Transaction, Witness};
use silent_receipts::*;
use silent_receipts_testkit::*;

fn bob() -> Party {
    Party::new("bob")
}

/// What a verifier ends up with: a report, whatever the evidence.
fn outcome(receipt: &Receipt, evidence: &TxEvidence, anchor: Option<&ChainAnchor>) -> Report {
    match CheckedTransaction::check(evidence, anchor) {
        Ok(tx) => verify(
            receipt,
            &tx,
            &Policy {
                code_known_before_payment: true,
                ..expecting(receipt)
            },
        ),
        Err(e) => Report::bad_evidence(receipt, &e),
    }
}

fn honest_receipt(scenario: &Scenario) -> Receipt {
    prove_received(&bob().keys(), &scenario.checked(), &options()).unwrap()
}

fn with_tx(evidence: &TxEvidence, tx: &Transaction) -> TxEvidence {
    TxEvidence {
        tx: serialize_hex(tx),
        ..evidence.clone()
    }
}

fn parse(hex: &str) -> Transaction {
    deserialize(&hex::decode(hex).unwrap()).unwrap()
}

/// Fix 1. The archive took the spent coins from a side file that nothing
/// authenticated: changing one script there turned a payment into "not paid".
#[test]
fn altered_parent_is_invalid() {
    // Two inputs, so that losing one still leaves a shared secret: the old attack.
    let code = bob().code(silent_receipts::bitcoin::Network::Signet);
    let scenario = Scenario::new(
        "altered-parent",
        vec![Spend::TaprootKey(secret("a")), Spend::P2wpkh(secret("b"))],
        vec![(To::Code(code, 0), 10_000)],
    );
    let receipt = honest_receipt(&scenario);
    let anchor = scenario.anchor();
    assert_eq!(
        outcome(&receipt, &scenario.evidence(), Some(&anchor)).verdict,
        Verdict::PaidProven
    );

    for change in [
        |p: &mut Transaction| p.output[1].script_pubkey = Spend::P2wsh.script_pubkey(),
        |p: &mut Transaction| p.output[1].script_pubkey = ScriptBuf::from_bytes(vec![0x51]),
        |p: &mut Transaction| p.output[1].value = Amount::from_sat(1),
        |p: &mut Transaction| p.output.truncate(1),
    ] {
        let mut evidence = scenario.evidence();
        let mut parent = parse(&evidence.parents[1]);
        change(&mut parent);
        evidence.parents[1] = serialize_hex(&parent);
        let report = outcome(&receipt, &evidence, Some(&anchor));
        assert_eq!(report.verdict, Verdict::Invalid);
        assert_eq!(failed_step(&report), Some("authenticate_inputs"));
    }

    let mut evidence = scenario.evidence();
    evidence.parents.pop();
    assert!(matches!(
        CheckedTransaction::check(&evidence, Some(&anchor)),
        Err(EvidenceError::MissingParent { index: 1, .. })
    ));
    // Extra and repeated parents do no harm.
    let mut evidence = scenario.evidence();
    evidence.parents.push(evidence.parents[0].clone());
    evidence.parents.reverse();
    assert_eq!(
        outcome(&receipt, &evidence, Some(&anchor)).verdict,
        Verdict::PaidProven
    );
    // Parents with their witnesses are fine too.
    let full = TxEvidence {
        parents: scenario.parents.iter().map(serialize_hex).collect(),
        ..scenario.evidence()
    };
    assert_ne!(full, scenario.evidence());
    assert_eq!(
        outcome(&receipt, &full, Some(&anchor)).verdict,
        Verdict::PaidProven
    );
}

/// Fix 1, second half: the witness is not covered by the txid either.
#[test]
fn altered_witness_is_invalid() {
    let code = bob().code(silent_receipts::bitcoin::Network::Signet);
    let spends = vec![
        Spend::TaprootKey(secret("t")),
        Spend::P2wpkh(secret("w")),
        Spend::P2shP2wpkh(secret("s")),
        Spend::P2pkh(secret("p")),
        Spend::TaprootKeyAnnex(secret("x")),
    ];
    let scenario = Scenario::new("altered-witness", spends, vec![(To::Code(code, 0), 10_000)]);
    let receipt = honest_receipt(&scenario);
    let anchor = scenario.anchor();
    assert_eq!(
        outcome(&receipt, &scenario.evidence(), Some(&anchor)).verdict,
        Verdict::PaidProven
    );

    let nums_witness = {
        // A genuine script-path witness for the NUMS key, from another coin.
        let other = Scenario::new(
            "nums-donor",
            vec![Spend::nums()],
            vec![(To::Stranger("x"), 1)],
        );
        other.tx.input[0].witness.clone()
    };
    let mut cases: Vec<(&str, usize, Box<dyn Fn(&mut Transaction)>)> = vec![
        // The archive's attack: pass a key-path spend off as a NUMS script path.
        (
            "taproot as NUMS script path",
            0,
            Box::new(move |tx| tx.input[0].witness = nums_witness.clone()),
        ),
        (
            "taproot signature",
            0,
            Box::new(|tx| flip_first_byte(&mut tx.input[0].witness, 0)),
        ),
        (
            "taproot annex added",
            0,
            Box::new(|tx| tx.input[0].witness.push([0x50, 9])),
        ),
        (
            "taproot annex removed",
            4,
            Box::new(|tx| {
                let sig = tx.input[4].witness.nth(0).unwrap().to_vec();
                tx.input[4].witness = Witness::from_slice(&[sig]);
            }),
        ),
        (
            "taproot SIGHASH_DEFAULT spelled out",
            0,
            Box::new(|tx| {
                let mut sig = tx.input[0].witness.nth(0).unwrap().to_vec();
                sig.push(0);
                tx.input[0].witness = Witness::from_slice(&[sig]);
            }),
        ),
        (
            "taproot scriptSig",
            0,
            Box::new(|tx| tx.input[0].script_sig = ScriptBuf::from_bytes(vec![0x51])),
        ),
        (
            "p2wpkh key swapped",
            1,
            Box::new(|tx| {
                let sig = tx.input[1].witness.nth(0).unwrap().to_vec();
                tx.input[1].witness =
                    Witness::from_slice(&[sig, public(&secret("other")).to_bytes()]);
            }),
        ),
        (
            "p2wpkh signature not DER",
            1,
            Box::new(|tx| flip_first_byte(&mut tx.input[1].witness, 0)),
        ),
        (
            "p2wpkh signature",
            1,
            Box::new(|tx| flip_byte(&mut tx.input[1].witness, 0, 10)),
        ),
        (
            "p2wpkh signature empty",
            1,
            Box::new(|tx| {
                let key = tx.input[1].witness.nth(1).unwrap().to_vec();
                tx.input[1].witness = Witness::from_slice(&[vec![], key]);
            }),
        ),
        (
            "p2wpkh witness emptied",
            1,
            Box::new(|tx| tx.input[1].witness.clear()),
        ),
        (
            "p2wpkh extra item",
            1,
            Box::new(|tx| tx.input[1].witness.push([1])),
        ),
        (
            "p2sh-p2wpkh signature",
            2,
            Box::new(|tx| flip_byte(&mut tx.input[2].witness, 0, 10)),
        ),
        (
            "p2sh-p2wpkh redeem script",
            2,
            Box::new(|tx| {
                let mut script_sig = tx.input[2].script_sig.to_bytes();
                script_sig[5] ^= 1;
                tx.input[2].script_sig = ScriptBuf::from_bytes(script_sig);
            }),
        ),
        // bdk-sp skips a P2PKH input that has a witness, so this used to drop the input.
        (
            "p2pkh witness added",
            3,
            Box::new(|tx| tx.input[3].witness = Witness::from_slice(&[[1u8; 72]])),
        ),
        (
            "witnesses moved between inputs",
            1,
            Box::new(|tx| {
                let w = tx.input[1].witness.clone();
                tx.input[1].witness = tx.input[2].witness.clone();
                tx.input[2].witness = w;
            }),
        ),
    ];
    // P2PKH signatures are in the scriptSig, so changing them changes the txid.
    cases.push((
        "p2pkh signature",
        3,
        Box::new(|tx| {
            let mut script_sig = tx.input[3].script_sig.to_bytes();
            script_sig[10] ^= 1;
            tx.input[3].script_sig = ScriptBuf::from_bytes(script_sig);
        }),
    ));
    for (what, index, change) in cases {
        let mut tx = scenario.tx.clone();
        change(&mut tx);
        let evidence = with_tx(&scenario.evidence(), &tx);
        let error = CheckedTransaction::check(&evidence, Some(&anchor)).expect_err(what);
        let report = outcome(&receipt, &evidence, Some(&anchor));
        assert_eq!(report.verdict, Verdict::Invalid, "{what}");
        if tx.compute_txid() == scenario.tx.compute_txid() {
            assert!(
                matches!(&error, EvidenceError::Input(e) if e.index == index),
                "{what}: {error:?}"
            );
        }
    }
}

fn flip_first_byte(witness: &mut Witness, item: usize) {
    flip_byte(witness, item, 0)
}

fn flip_byte(witness: &mut Witness, item: usize, at: usize) {
    let mut items: Vec<Vec<u8>> = witness.iter().map(<[u8]>::to_vec).collect();
    items[item][at] ^= 1;
    *witness = Witness::from_slice(&items);
}

/// Fix 2. The archive called a transaction spending a coin that never existed
/// "PAID_PROVEN". Unmined, it gets UNCONFIRMED at best, and the prover refuses it.
#[test]
fn invented_transaction_is_not_proven() {
    // The testkit's parents are themselves invented: no block contains them.
    let scenario = Scenario::paying("invented", &bob(), 10_000);
    let unmined = TxEvidence {
        block: None,
        ..scenario.evidence()
    };
    let tx = CheckedTransaction::check(&unmined, Some(&scenario.anchor())).unwrap();
    assert_eq!(tx.inclusion(), None);
    assert_eq!(
        prove_received(&bob().keys(), &tx, &options()).unwrap_err(),
        ProveError::Unconfirmed
    );

    let allowed = ProveOptions {
        allow_unconfirmed: true,
        ..options()
    };
    let receipt = prove_received(&bob().keys(), &tx, &allowed).unwrap();
    for anchor in [None, Some(&scenario.anchor())] {
        let report = outcome(&receipt, &unmined, anchor);
        assert_eq!(report.verdict, Verdict::Unconfirmed);
        assert_eq!(report.steps.last().unwrap().step, "check_block");
        assert!(!report.steps.last().unwrap().ok);
    }
    // Block evidence without a trusted source to compare it with is not believed.
    assert_eq!(
        outcome(&receipt, &scenario.evidence(), None).verdict,
        Verdict::Unconfirmed
    );
    assert_eq!(
        Report::unknown_transaction(&receipt).verdict,
        Verdict::Unconfirmed
    );
}

/// Fix 2. Anyone can build a header with a valid merkle root over invented
/// transactions. Only the verifier's own source says which block is real.
#[test]
fn invented_block_is_invalid() {
    let scenario = Scenario::paying("invented-block", &bob(), 10_000);
    let receipt = honest_receipt(&scenario);
    let real = scenario.anchor();

    let mut forged = scenario.clone();
    forged.header.nonce = 1; // a different block with the same transactions
    let report = outcome(&receipt, &forged.evidence(), Some(&real));
    assert_eq!(report.verdict, Verdict::Invalid);
    assert_eq!(failed_step(&report), Some("check_block"));

    let elsewhere = ChainAnchor {
        height: real.height + 1,
        ..real
    };
    assert!(matches!(
        CheckedTransaction::check(&scenario.evidence(), Some(&elsewhere)),
        Err(EvidenceError::NotInBestChain { .. })
    ));
    let other_hash = ChainAnchor {
        block_hash: BlockHash::all_zeros(),
        ..real
    };
    assert!(CheckedTransaction::check(&scenario.evidence(), Some(&other_hash)).is_err());
    let below_tip = ChainAnchor {
        tip_height: real.height - 1,
        ..real
    };
    assert!(CheckedTransaction::check(&scenario.evidence(), Some(&below_tip)).is_err());
    let mainnet = ChainAnchor {
        network: silent_receipts::bitcoin::Network::Bitcoin,
        ..real
    };
    assert!(matches!(
        CheckedTransaction::check(&scenario.evidence(), Some(&mainnet)),
        Err(EvidenceError::WrongNetwork { .. })
    ));

    // A real block, but the transaction is not in it.
    let other = Scenario::unrelated("not-in-block");
    let mut moved = other.evidence();
    moved.block = Some(scenario.block());
    let error = CheckedTransaction::check(&moved, Some(&real)).unwrap_err();
    assert_eq!(error, EvidenceError::NotInBlock);
    for change in [
        |b: &mut BlockEvidence| b.index ^= 1,
        |b: &mut BlockEvidence| b.index += 8,
        |b: &mut BlockEvidence| b.branch.reverse(),
        |b: &mut BlockEvidence| {
            b.branch.pop();
        },
        |b: &mut BlockEvidence| b.branch[0] = "00".repeat(32),
    ] {
        let mut evidence = scenario.evidence();
        change(evidence.block.as_mut().unwrap());
        assert!(CheckedTransaction::check(&evidence, Some(&real)).is_err());
    }
}

#[test]
fn malformed_evidence() {
    let scenario = Scenario::paying("malformed", &bob(), 10_000);
    let anchor = scenario.anchor();
    let changes: Vec<Box<dyn Fn(&mut TxEvidence)>> = vec![
        Box::new(|e| e.network = "bitcoin".into()),
        Box::new(|e| e.tx.push('0')),
        Box::new(|e| e.tx.truncate(20)),
        Box::new(|e| e.parents[0] = "zz".into()),
        Box::new(|e| e.block.as_mut().unwrap().header.truncate(158)),
        Box::new(|e| e.block.as_mut().unwrap().branch[0] = "xyz".into()),
    ];
    for change in changes {
        let mut evidence = scenario.evidence();
        change(&mut evidence);
        let error = CheckedTransaction::check(&evidence, Some(&anchor)).unwrap_err();
        let block = evidence.block != scenario.evidence().block;
        match error {
            EvidenceError::Malformed(_) => assert!(!block, "{error:?}"),
            EvidenceError::MalformedBlock(_) => assert!(block, "{error:?}"),
            _ => panic!("{error:?}"),
        }
        assert_eq!(
            error.step(),
            if block {
                "check_block"
            } else {
                "read_transaction"
            }
        );
    }
    let json = serde_json::to_string(&scenario.evidence()).unwrap();
    let extra = json.replacen('{', "{\"confirmations\": 100,", 1);
    assert!(serde_json::from_str::<TxEvidence>(&extra).is_err());
}

/// Two hashes of a merkle tree can be read as a 64-byte transaction.
#[test]
fn sixty_four_byte_transactions_are_refused() {
    use silent_receipts::bitcoin::{
        absolute::LockTime, transaction::Version, OutPoint, TxIn, TxOut,
    };
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(scenario_txid(), 1),
            ..Default::default()
        }],
        output: vec![TxOut {
            value: Amount::from_sat(1),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51; 4]),
        }],
    };
    assert_eq!(tx.base_size(), 64);
    let evidence = TxEvidence::new(silent_receipts::bitcoin::Network::Signet, &tx, &[], None);
    let error = CheckedTransaction::check(&evidence, None).unwrap_err();
    assert!(matches!(error, EvidenceError::Malformed(_)), "{error:?}");
}

fn scenario_txid() -> silent_receipts::bitcoin::Txid {
    Scenario::unrelated("64").tx.compute_txid()
}

#[test]
fn coinbase_cannot_pay() {
    use silent_receipts::bitcoin::{
        absolute::LockTime, transaction::Version, OutPoint, TxIn, TxOut,
    };
    let code = bob().code(silent_receipts::bitcoin::Network::Signet);
    let coinbase = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::from_bytes(vec![3, 1, 2, 3]),
            ..Default::default()
        }],
        output: vec![TxOut {
            value: Amount::from_sat(1),
            script_pubkey: code.get_placeholder_p2tr_spk(),
        }],
    };
    let evidence = TxEvidence::new(
        silent_receipts::bitcoin::Network::Signet,
        &coinbase,
        &[],
        None,
    );
    let tx = CheckedTransaction::check(&evidence, None).unwrap();
    assert_eq!(tx.not_payable(), Some(NotPayable::NoEligibleInputs));
}

/// Without a taproot output nothing can be paid, whatever the inputs say. Their
/// data is not needed, and old transactions are not held to current rules.
#[test]
fn no_taproot_output_needs_no_inputs() {
    let plain = (
        To::Script(Spend::P2wpkh(secret("a")).script_pubkey()),
        1_000,
    );
    let scenario = Scenario::new(
        "no-taproot-inputs",
        vec![Spend::P2wpkh(secret("w"))],
        vec![plain],
    );
    let mut evidence = scenario.evidence();
    evidence.parents.clear();
    let mut tx = scenario.tx.clone();
    tx.input[0].witness.clear();
    let evidence = with_tx(&evidence, &tx);
    let checked = CheckedTransaction::check(&evidence, Some(&scenario.anchor())).unwrap();
    assert_eq!(checked.not_payable(), Some(NotPayable::NoTaprootOutputs));
}

/// A valid signature with an unusual sighash byte cannot be hashed here. The key
/// still counts, but only a block shows that someone could sign for it.
#[test]
fn unusual_sighash_byte_is_hash_only() {
    let code = bob().code(silent_receipts::bitcoin::Network::Signet);
    let scenario = Scenario::new(
        "sighash-byte",
        vec![Spend::TaprootKey(secret("t")), Spend::P2wpkh(secret("w"))],
        vec![(To::Code(code, 0), 1_000)],
    );
    let mut tx = scenario.tx.clone();
    let mut items: Vec<Vec<u8>> = tx.input[1].witness.iter().map(<[u8]>::to_vec).collect();
    *items[0].last_mut().unwrap() = 0x04;
    tx.input[1].witness = Witness::from_slice(&items);
    let evidence = with_tx(&scenario.evidence(), &tx);
    let checked = CheckedTransaction::check(&evidence, Some(&scenario.anchor())).unwrap();
    assert_eq!(
        checked.input_keys()[1].knowledge,
        silent_receipts::inputs::KeyKnowledge::HashOnly
    );
    assert!(
        checked.unproven_inputs().is_empty(),
        "the block vouches for it"
    );
    let unmined = CheckedTransaction::check(
        &TxEvidence {
            block: None,
            ..evidence
        },
        None,
    )
    .unwrap();
    assert_eq!(unmined.unproven_inputs(), [1]);
}
