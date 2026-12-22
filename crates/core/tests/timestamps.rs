//! Fix 3: a "paid" receipt from the receiver needs proof that the code is older
//! than the payment.

mod common;

use common::*;
use silent_receipts::bitcoin::block::Header;
use silent_receipts::bitcoin::consensus::encode::deserialize;
use silent_receipts::bitcoin::Network;
use silent_receipts::ots::OtsProof;
use silent_receipts::*;
use silent_receipts_testkit::*;

fn bob() -> Party {
    Party::new("bob")
}

/// A payment to Bob, mined at `BLOCK_TIME`, with a receipt carrying `stamp`.
fn stamped(stamp: Option<Vec<u8>>) -> (Scenario, Receipt) {
    let scenario = Scenario::paying("timestamped", &bob(), 20_000);
    let with = ProveOptions {
        timestamp: stamp.as_deref(),
        ..options()
    };
    let receipt = prove_received(&bob().keys(), &scenario.checked(), &with).unwrap();
    (scenario, receipt)
}

fn with_headers(receipt: &Receipt, headers: Vec<(u32, Header)>) -> Policy {
    Policy {
        bitcoin_headers: headers,
        ..expecting(receipt)
    }
}

#[test]
fn statuses_on_signet_compare_block_times() {
    let code = bob().code(Network::Signet).to_string();
    let day = 86_400;
    let cases = [
        (BLOCK_TIME - 2 * day, "before_payment", Verdict::PaidProven),
        (BLOCK_TIME - day, "before_payment", Verdict::PaidProven),
        (
            BLOCK_TIME - day + 1,
            "too_close",
            Verdict::PaidCodeUnverified,
        ),
        (BLOCK_TIME, "after_payment", Verdict::PaidCodeUnverified),
        (
            BLOCK_TIME + 600,
            "after_payment",
            Verdict::PaidCodeUnverified,
        ),
    ];
    for (time, status, verdict) in cases {
        let (proof, header) = timestamp(&code, 800_000, time);
        let (scenario, receipt) = stamped(Some(proof));
        let report = check(&scenario, &receipt, &with_headers(&receipt, vec![header]));
        let json = serde_json::to_value(report.timestamp).unwrap();
        assert_eq!(json["status"], status, "{time}");
        assert_eq!(json["height"], 800_000);
        assert_eq!(report.verdict, verdict, "{time}");
        assert_eq!(
            caveats(&report).contains(&"code_not_verified"),
            verdict != Verdict::PaidProven
        );
    }
}

#[test]
fn statuses_on_mainnet_compare_heights() {
    let code = bob().code(Network::Bitcoin);
    for (stamp_height, status) in [
        (HEIGHT - 144, "before_payment"),
        (HEIGHT - 143, "too_close"),
        (HEIGHT, "after_payment"),
    ] {
        // Times that disagree with heights, to show which one is used.
        let (proof, header) = timestamp(&code.to_string(), stamp_height, 1);
        let scenario = Scenario::on(
            Network::Bitcoin,
            "mainnet-stamp",
            vec![Spend::TaprootKey(secret("payer"))],
            vec![(To::Code(code.clone(), 0), 1_000)],
        );
        let with = ProveOptions {
            timestamp: Some(&proof),
            ..options()
        };
        let receipt = prove_received(&bob().keys(), &scenario.checked(), &with).unwrap();
        let report = check(&scenario, &receipt, &with_headers(&receipt, vec![header]));
        assert_eq!(
            serde_json::to_value(report.timestamp).unwrap()["status"],
            status
        );
    }
}

#[test]
fn incomplete_timestamps_leave_the_code_unverified() {
    let code = bob().code(Network::Signet).to_string();
    let (proof, header) = timestamp(&code, 800_000, BLOCK_TIME - 10 * 86_400);

    let (scenario, receipt) = stamped(Some(proof.clone()));
    let report = check(&scenario, &receipt, &with_headers(&receipt, vec![]));
    assert_eq!(
        report.timestamp,
        TimestampStatus::HeaderMissing { height: 800_000 }
    );
    assert_eq!(report.verdict, Verdict::PaidCodeUnverified);
    assert_eq!(receipt.timestamp_heights(), [800_000]);

    let report = verify(
        &receipt,
        &scenario.unconfirmed(),
        &with_headers(&receipt, vec![header]),
    );
    assert!(matches!(
        report.timestamp,
        TimestampStatus::PaymentUnconfirmed {
            height: 800_000,
            ..
        }
    ));
    assert_eq!(report.verdict, Verdict::Unconfirmed);

    // Only the pending branch: cut the proof before the Bitcoin attestation.
    let pending_only = pending_proof(&code);
    let (scenario, receipt) = stamped(Some(pending_only));
    let report = check(&scenario, &receipt, &with_headers(&receipt, vec![]));
    assert_eq!(report.timestamp, TimestampStatus::Pending);
    assert_eq!(report.verdict, Verdict::PaidCodeUnverified);

    let (scenario, receipt) = stamped(None);
    let report = check(&scenario, &receipt, &expecting(&receipt));
    assert_eq!(report.timestamp, TimestampStatus::Absent);
    assert_eq!(report.verdict, Verdict::PaidCodeUnverified);
}

fn pending_proof(text: &str) -> Vec<u8> {
    use silent_receipts::bitcoin::hashes::{sha256, Hash};
    let mut ots =
        b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94\x01\x08".to_vec();
    ots.extend(sha256::Hash::hash(text.as_bytes()).to_byte_array());
    ots.extend([0x00, 0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e, 5, 4]);
    ots.extend(b"http");
    ots
}

#[test]
fn false_timestamps_are_invalid() {
    let code = bob().code(Network::Signet).to_string();
    let (proof, (height, header)) = timestamp(&code, 800_000, BLOCK_TIME - 10 * 86_400);
    let (scenario, receipt) = stamped(Some(proof.clone()));

    // The header at that height does not commit to the stamp.
    let mut other = header;
    other.merkle_root = silent_receipts::bitcoin::TxMerkleNode::from_byte_array([1; 32]);
    let report = check(
        &scenario,
        &receipt,
        &with_headers(&receipt, vec![(height, other)]),
    );
    assert_eq!(report.verdict, Verdict::Invalid);
    assert_eq!(failed_step(&report), Some("check_timestamp"));

    // A stamp for some other text.
    let (carols, _) = timestamp(
        &Party::new("carol").code(Network::Signet).to_string(),
        800_000,
        1,
    );
    let swapped = Receipt {
        timestamp: Some(hex::encode(&carols)),
        ..receipt.clone()
    };
    assert_eq!(
        check(
            &scenario,
            &swapped,
            &with_headers(&receipt, vec![(height, header)])
        )
        .verdict,
        Verdict::Invalid
    );

    // The prover will not attach it either.
    let refused = prove_received(
        &bob().keys(),
        &scenario.checked(),
        &ProveOptions {
            timestamp: Some(&carols),
            ..options()
        },
    );
    assert!(matches!(refused, Err(ProveError::Timestamp(_))));

    // With a trailing newline, as `echo` would write it.
    let (newline, _) = timestamp(&format!("{code}\n"), 800_000, 1);
    let with_newline = Receipt {
        timestamp: Some(hex::encode(&newline)),
        ..receipt.clone()
    };
    assert_eq!(
        check(&scenario, &with_newline, &Policy::default()).verdict,
        Verdict::Invalid
    );

    let mut truncated = proof.clone();
    truncated.pop();
    for bytes in [
        truncated,
        [proof.as_slice(), &[0]].concat(),
        b"not a proof".to_vec(),
    ] {
        let bad = Receipt {
            timestamp: Some(hex::encode(&bytes)),
            ..receipt.clone()
        };
        assert_eq!(
            check(&scenario, &bad, &Policy::default()).verdict,
            Verdict::Invalid
        );
    }
}

#[test]
fn hostile_proofs_are_refused_quickly() {
    use silent_receipts::bitcoin::hashes::{sha256, Hash};
    let head = |text: &str| {
        let mut ots =
            b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94\x01\x08".to_vec();
        ots.extend(sha256::Hash::hash(text.as_bytes()).to_byte_array());
        ots
    };
    let deep = [
        head("x"),
        vec![0x08; 300],
        vec![0x00, 0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e, 0],
    ]
    .concat();
    assert!(OtsProof::parse(&deep).is_err(), "nesting");
    let long = [head("x"), [0xf0, 0x80, 0x40].to_vec(), vec![1; 8192]].concat();
    assert!(OtsProof::parse(&long).is_err(), "operand length");
    let unknown = [head("x"), vec![0x67]].concat();
    assert!(OtsProof::parse(&unknown).is_err(), "unknown operation");
    let big = [head("x"), vec![0; 70_000]].concat();
    assert!(OtsProof::parse(&big).is_err(), "size");
    // Many branches, each appending: growth is bounded by the message limit.
    let mut wide = head("x");
    for _ in 0..1000 {
        wide.extend([
            0xff, 0xf0, 0x01, 0x01, 0x00, 0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e, 0,
        ]);
    }
    wide.extend([0x00, 0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e, 0]);
    let proof = OtsProof::parse(&wide).unwrap();
    assert!(proof.pending && proof.bitcoin.is_empty());
}

/// A proof made by the real `ots` client, against real Bitcoin headers.
#[test]
fn real_opentimestamps_proof() {
    let text = include_str!("vectors/ots/address.txt");
    let proof = OtsProof::parse(include_bytes!("vectors/ots/address.txt.ots")).unwrap();
    assert!(proof.commits_to(text));
    assert!(!proof.commits_to(&format!("{text}\n")));
    let heights: Vec<u32> = proof.bitcoin.iter().map(|a| a.height).collect();
    assert_eq!(heights.first(), Some(&959_278));

    let headers: Vec<(u32, Header)> = include_str!("vectors/ots/mainnet-headers.txt")
        .lines()
        .map(|line| {
            let (height, hex_header) = line.split_once(' ').unwrap();
            (
                height.parse().unwrap(),
                deserialize(&hex::decode(hex_header).unwrap()).unwrap(),
            )
        })
        .collect();
    for attestation in &proof.bitcoin {
        let (_, header) = headers
            .iter()
            .find(|(h, _)| *h == attestation.height)
            .unwrap();
        assert_eq!(
            header.merkle_root.to_byte_array(),
            attestation.merkle_root,
            "{}",
            attestation.height
        );
    }
    // A different block's header does not match.
    let (_, wrong) = headers.iter().find(|(h, _)| *h == 959_269).unwrap();
    assert_ne!(
        wrong.merkle_root.to_byte_array(),
        proof.bitcoin[0].merkle_root
    );
}

use silent_receipts::bitcoin::hashes::Hash as _;

/// SPEC.md section 6: at most 256 operations on any path from the file digest.
#[test]
fn nesting_limit_is_256_operations() {
    use silent_receipts::bitcoin::hashes::{sha256, Hash};
    let proof = |operations: usize| {
        let mut bytes =
            b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94\x01\x08".to_vec();
        bytes.extend(sha256::Hash::hash(b"code").to_byte_array());
        bytes.extend(std::iter::repeat_n(0x08, operations));
        bytes.extend([
            0x00, 0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e, 1, 0x41,
        ]);
        silent_receipts::ots::OtsProof::parse(&bytes)
    };
    assert!(proof(256).is_ok());
    assert!(proof(257).is_err());
}
