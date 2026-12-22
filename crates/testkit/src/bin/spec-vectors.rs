//! Writes spec/vectors.json, or with --check, fails if it is out of date.
//!
//! Every expectation below is written by hand. The program refuses to write a
//! vector unless this crate's verifier agrees with it.

use std::collections::BTreeMap;

use bdk_sp::bitcoin::consensus::encode::serialize_hex;
use bdk_sp::bitcoin::{Network, Witness};
use silent_receipts::*;
use silent_receipts_testkit::vectors::*;
use silent_receipts_testkit::*;

const VERIFIER: &str = "Acme Auditors";
const AUX: [u8; 32] = [0x11; 32];

struct Builder {
    cases: Vec<Case>,
}

fn anchor(s: &Scenario) -> Anchor {
    Anchor {
        network: network_name(s.network).into(),
        height: HEIGHT,
        block_hash: s.header.block_hash().to_string(),
        tip_height: TIP,
    }
}

fn naming(receipt: &Receipt) -> PolicyJson {
    PolicyJson {
        expected_address: Some(receipt.address.clone()),
        expected_txid: Some(receipt.txid.clone()),
        expected_verifier: Some(receipt.verifier.clone()),
        ..PolicyJson::defaults()
    }
}

fn vouching(receipt: &Receipt) -> PolicyJson {
    PolicyJson {
        code_known_before_payment: true,
        ..naming(receipt)
    }
}

struct Want<'a> {
    verdict: &'a str,
    failed_step: Option<&'a str>,
    timestamp: &'a str,
    outputs: Vec<(u32, u32, u64)>,
    caveats: &'a [&'a str],
}

fn want<'a>(verdict: &'a str) -> Want<'a> {
    Want {
        verdict,
        failed_step: None,
        timestamp: "absent",
        outputs: vec![],
        caveats: &[],
    }
}

impl Builder {
    #[allow(clippy::too_many_arguments)]
    fn add(
        &mut self,
        name: &str,
        description: &str,
        receipt: String,
        evidence: Option<TxEvidence>,
        anchor: Option<Anchor>,
        policy: PolicyJson,
        headers: BTreeMap<u32, String>,
        want: Want,
    ) {
        let case = Case {
            name: name.into(),
            description: description.into(),
            receipt,
            evidence,
            anchor,
            policy,
            bitcoin_headers: headers,
            expected: Expected {
                verdict: want.verdict.into(),
                failed_step: want.failed_step.map(Into::into),
                timestamp: want.timestamp.into(),
                outputs: want.outputs,
                caveats: want.caveats.iter().map(|c| c.to_string()).collect(),
            },
        };
        let actual = Expected::of(&case.run());
        assert_eq!(
            actual, case.expected,
            "vector {name}: the library disagrees"
        );
        assert!(
            self.cases.iter().all(|c| c.name != name),
            "duplicate {name}"
        );
        self.cases.push(case);
    }

    /// A case on a mined scenario, with the scenario's own chain view.
    fn mined(
        &mut self,
        name: &str,
        description: &str,
        s: &Scenario,
        receipt: &Receipt,
        policy: PolicyJson,
        want: Want,
    ) {
        self.add(
            name,
            description,
            receipt.to_json(),
            Some(s.evidence()),
            Some(anchor(s)),
            policy,
            BTreeMap::new(),
            want,
        );
    }
}

fn opts() -> ProveOptions<'static> {
    ProveOptions::new(VERIFIER, AUX)
}

const UNNAMED: &[&str] = &[
    "address_not_checked",
    "txid_not_checked",
    "verifier_not_checked",
];

fn build() -> Vec<Case> {
    let mut b = Builder { cases: vec![] };
    let bob = Party::new("vectors/bob");
    let carol = Party::new("vectors/carol");
    let code = bob.code(Network::Signet);
    let payer = secret("vectors/payer");
    let paying = |label: &str, sats: u64| {
        Scenario::new(
            label,
            vec![Spend::TaprootKey(payer)],
            vec![
                (To::Stranger("vectors/change"), 12_345),
                (To::Code(code.clone(), 0), sats),
            ],
        )
    };

    // ---- Valid receipts ----
    let s = paying("vectors/paid", 40_000);
    let paid = prove_received(&bob.keys(), &s.checked(), &opts()).unwrap();
    b.mined(
        "receiver-paid-vouched",
        "The receiver shows a payment; the verifier recorded the code before paying.",
        &s,
        &paid,
        vouching(&paid),
        Want {
            outputs: vec![(1, 0, 40_000)],
            ..want("PAID_PROVEN")
        },
    );
    b.mined(
        "receiver-paid-unverified-code",
        "The same receipt, but nothing shows the code existed before the payment.",
        &s,
        &paid,
        naming(&paid),
        Want {
            outputs: vec![(1, 0, 40_000)],
            caveats: &["code_not_verified"],
            ..want("PAID_CODE_UNVERIFIED")
        },
    );
    b.mined(
        "receiver-paid-nothing-named",
        "The verifier names nothing, so the receipt's own address, txid and verifier are used.",
        &s,
        &paid,
        PolicyJson::defaults(),
        Want {
            outputs: vec![(1, 0, 40_000)],
            caveats: &[
                "address_not_checked",
                "txid_not_checked",
                "verifier_not_checked",
                "code_not_verified",
            ],
            ..want("PAID_CODE_UNVERIFIED")
        },
    );

    let own = prove_received(
        &bob.keys(),
        &s.checked(),
        &ProveOptions {
            ownership: true,
            ..opts()
        },
    )
    .unwrap();
    b.mined(
        "receiver-paid-ownership",
        "The receiver also signs with the output's own key.",
        &s,
        &own,
        vouching(&own),
        Want {
            outputs: vec![(1, 0, 40_000)],
            ..want("PAID_PROVEN")
        },
    );

    let stamped_text = code.to_string();
    for (name, description, time, status, verdict, caveats) in [
        (
            "timestamp-before-payment",
            "The code was stamped two days before the payment's block.",
            BLOCK_TIME - 2 * 86_400,
            "before_payment",
            "PAID_PROVEN",
            &[][..],
        ),
        (
            "timestamp-too-close",
            "Stamped an hour before the payment: less than the one-day gap.",
            BLOCK_TIME - 3_600,
            "too_close",
            "PAID_CODE_UNVERIFIED",
            &["code_not_verified"][..],
        ),
        (
            "timestamp-after-payment",
            "Stamped after the payment.",
            BLOCK_TIME + 600,
            "after_payment",
            "PAID_CODE_UNVERIFIED",
            &["code_not_verified"][..],
        ),
    ] {
        let (proof, (h, header)) = timestamp(&stamped_text, 800_000, time);
        let r = prove_received(
            &bob.keys(),
            &s.checked(),
            &ProveOptions {
                timestamp: Some(&proof),
                ..opts()
            },
        )
        .unwrap();
        let headers = BTreeMap::from([(h, header_hex(&header))]);
        b.add(
            name,
            description,
            r.to_json(),
            Some(s.evidence()),
            Some(anchor(&s)),
            naming(&r),
            headers,
            Want {
                timestamp: status,
                outputs: vec![(1, 0, 40_000)],
                caveats,
                ..want(verdict)
            },
        );
    }
    let (proof, (h, header)) = timestamp(&stamped_text, 800_000, BLOCK_TIME - 2 * 86_400);
    let stamped = prove_received(
        &bob.keys(),
        &s.checked(),
        &ProveOptions {
            timestamp: Some(&proof),
            ..opts()
        },
    )
    .unwrap();
    b.add(
        "timestamp-header-missing",
        "The verifier lacks the Bitcoin header the stamp names.",
        stamped.to_json(),
        Some(s.evidence()),
        Some(anchor(&s)),
        naming(&stamped),
        BTreeMap::new(),
        Want {
            timestamp: "header_missing",
            outputs: vec![(1, 0, 40_000)],
            caveats: &["code_not_verified"],
            ..want("PAID_CODE_UNVERIFIED")
        },
    );

    let s2 = Scenario::new(
        "vectors/unrelated",
        vec![Spend::TaprootKey(payer)],
        vec![(To::Stranger("vectors/x"), 50_000)],
    );
    let not_paid = prove_received(&bob.keys(), &s2.checked(), &opts()).unwrap();
    b.mined(
        "receiver-not-paid",
        "The transaction pays the code nothing.",
        &s2,
        &not_paid,
        naming(&not_paid),
        want("NOT_PAID_PROVEN"),
    );

    let sent = prove_sent(&[payer], &code, &s.checked(), &opts()).unwrap();
    b.mined(
        "sender-paid",
        "The sender shows the payment; the verifier names the code.",
        &s,
        &sent,
        naming(&sent),
        Want {
            outputs: vec![(1, 0, 40_000)],
            ..want("PAID_PROVEN")
        },
    );
    b.mined(
        "sender-paid-code-unnamed",
        "A sender receipt, but the verifier does not say whose code it is.",
        &s,
        &sent,
        PolicyJson::defaults(),
        Want {
            outputs: vec![(1, 0, 40_000)],
            caveats: &[
                "address_not_checked",
                "txid_not_checked",
                "verifier_not_checked",
                "code_not_verified",
            ],
            ..want("PAID_CODE_UNVERIFIED")
        },
    );
    let denial = prove_sent(
        &[payer],
        &carol.code(Network::Signet),
        &s.checked(),
        &ProveOptions {
            allow_sender_denial: true,
            ..opts()
        },
    )
    .unwrap();
    b.mined(
        "sender-not-paid",
        "The sender shows that the transaction did not pay another code.",
        &s,
        &denial,
        naming(&denial),
        want("NOT_PAID_PROVEN"),
    );

    let keys = [
        secret("vectors/in0"),
        secret("vectors/in1"),
        secret("vectors/in2"),
        secret("vectors/in3"),
    ];
    let label = bob.labelled(Network::Signet, 7);
    let mixed = Scenario::new(
        "vectors/mixed",
        vec![
            Spend::TaprootKeyAnnex(keys[0]),
            Spend::P2wpkh(keys[1]),
            Spend::P2shP2wpkh(keys[2]),
            Spend::P2pkh(keys[3]),
            Spend::P2wsh,
            Spend::nums(),
        ],
        vec![
            (To::Code(label, 0), 1_000),
            (To::Code(code.clone(), 1), 2_000),
            (To::Stranger("vectors/y"), 3_000),
            (To::Code(code.clone(), 2), 4_000),
        ],
    );
    let r = prove_received(&bob.keys(), &mixed.checked(), &opts()).unwrap();
    b.mined("mixed-inputs-and-labels", "Every input kind; P2WSH and a NUMS script path are skipped. A labelled payment takes k = 0.", &mixed, &r, vouching(&r),
        Want { outputs: vec![(1, 1, 2_000), (3, 2, 4_000)], ..want("PAID_PROVEN") });
    let r = prove_sent(&keys, &code, &mixed.checked(), &opts()).unwrap();
    b.mined("sender-mixed-inputs", "The sender holds every counted input key; several inputs, so the payer is not singled out.", &mixed, &r, naming(&r),
        Want { outputs: vec![(1, 1, 2_000), (3, 2, 4_000)], caveats: &["shared_inputs"], ..want("PAID_PROVEN") });

    let plain = Scenario::new(
        "vectors/no-taproot",
        vec![Spend::P2wpkh(keys[1])],
        vec![(To::Script(Spend::P2wpkh(keys[2]).script_pubkey()), 9_000)],
    );
    let r = prove_received(&bob.keys(), &plain.checked(), &opts()).unwrap();
    b.mined(
        "not-payable-no-taproot-output",
        "No silent payment is possible; the receipt discloses nothing.",
        &plain,
        &r,
        naming(&r),
        want("NOT_PAID_PROVEN"),
    );
    let future = Scenario::new(
        "vectors/future",
        vec![Spend::P2wpkh(keys[1]), Spend::FutureSegwit],
        vec![(To::Stranger("vectors/z"), 9_000)],
    );
    let r = prove_received(&bob.keys(), &future.checked(), &opts()).unwrap();
    b.mined(
        "not-payable-future-segwit",
        "A SegWit v2 input makes BIP352 skip the transaction.",
        &future,
        &r,
        naming(&r),
        want("NOT_PAID_PROVEN"),
    );

    let lure = Scenario::new(
        "vectors/script-path",
        vec![Spend::TaprootScript(
            secret("vectors/internal").x_only_public_key(&secp()).0,
        )],
        vec![(To::Stranger("vectors/w"), 9_000)],
    );
    let r = prove_received(
        &bob.keys(),
        &lure.checked(),
        &ProveOptions {
            allow_unproven_inputs: true,
            ..opts()
        },
    )
    .unwrap();
    b.mined("script-path-input", "A taproot script-path input counts, but nothing shows anyone knows its key. Provers refuse these by default.", &lure, &r, naming(&r),
        Want { caveats: &["script_path_input"], ..want("NOT_PAID_PROVEN") });

    // ---- Chain status ----
    let unmined = TxEvidence {
        block: None,
        ..s.evidence()
    };
    b.add(
        "unconfirmed",
        "No block evidence: the transaction is not confirmed.",
        paid.to_json(),
        Some(unmined),
        Some(anchor(&s)),
        vouching(&paid),
        BTreeMap::new(),
        Want {
            failed_step: Some("check_block"),
            outputs: vec![(1, 0, 40_000)],
            ..want("UNCONFIRMED")
        },
    );
    b.add(
        "block-not-trusted",
        "Block evidence, but no trusted chain view to compare it with.",
        paid.to_json(),
        Some(s.evidence()),
        None,
        vouching(&paid),
        BTreeMap::new(),
        Want {
            failed_step: Some("check_block"),
            outputs: vec![(1, 0, 40_000)],
            ..want("UNCONFIRMED")
        },
    );
    b.add(
        "unknown-transaction",
        "The verifier's source has never heard of the transaction.",
        paid.to_json(),
        None,
        None,
        vouching(&paid),
        BTreeMap::new(),
        Want {
            failed_step: Some("check_block"),
            ..want("UNCONFIRMED")
        },
    );
    b.mined(
        "too-few-confirmations",
        "Six confirmations, but the verifier asks for ten.",
        &s,
        &paid,
        PolicyJson {
            min_confirmations: 10,
            ..vouching(&paid)
        },
        Want {
            failed_step: Some("check_block"),
            outputs: vec![(1, 0, 40_000)],
            ..want("UNCONFIRMED")
        },
    );
    let fresh = Anchor {
        tip_height: HEIGHT,
        ..anchor(&s)
    };
    b.add(
        "one-confirmation",
        "In the tip: proven, with a caveat.",
        paid.to_json(),
        Some(s.evidence()),
        Some(fresh),
        vouching(&paid),
        BTreeMap::new(),
        Want {
            outputs: vec![(1, 0, 40_000)],
            caveats: &["few_confirmations"],
            ..want("PAID_PROVEN")
        },
    );

    // ---- Forged receipts ----
    let forge = |name: &str,
                 description: &str,
                 b: &mut Builder,
                 change: &dyn Fn(&mut Receipt),
                 step: &str| {
        let mut r = paid.clone();
        change(&mut r);
        // A receipt that fails to read never reaches the expectations.
        let caveats = if step == "read_receipt" {
            &[][..]
        } else {
            UNNAMED
        };
        b.mined(
            name,
            description,
            &s,
            &r,
            PolicyJson::defaults(),
            Want {
                failed_step: Some(step),
                caveats,
                ..want("INVALID")
            },
        );
    };
    forge(
        "forged-claim",
        "\"paid\" changed to \"not_paid\": the proof covers the claim.",
        &mut b,
        &|r| {
            r.claim = Claim::NotPaid;
            r.outputs.clear();
        },
        "check_secret",
    );
    forge(
        "forged-verifier",
        "The verifier's name changed.",
        &mut b,
        &|r| r.verifier = "Mallory".into(),
        "check_secret",
    );
    forge(
        "forged-prover",
        "A receiver's proof presented as a sender's.",
        &mut b,
        &|r| r.prover = Prover::Sender,
        "check_secret",
    );
    forge(
        "forged-secret",
        "The shared secret replaced by another point.",
        &mut b,
        &|r| r.shared_secret = Some(code.spend.to_string()),
        "check_secret",
    );
    forge(
        "forged-proof",
        "One byte of the proof changed.",
        &mut b,
        &|r| {
            let p = r.dleq_proof.as_mut().unwrap();
            let flipped = if p.ends_with('0') { '1' } else { '0' };
            p.pop();
            p.push(flipped);
        },
        "check_secret",
    );
    forge(
        "forged-amount",
        "An amount raised.",
        &mut b,
        &|r| r.outputs[0].amount_sats += 1,
        "check_claim",
    );
    forge(
        "forged-output-hidden",
        "A payment left out.",
        &mut b,
        &|r| r.outputs.clear(),
        "check_claim",
    );
    forge(
        "forged-not-payable",
        "A payable transaction claimed to be unpayable.",
        &mut b,
        &|r| {
            r.claim = Claim::NotPaid;
            r.outputs.clear();
            r.shared_secret = None;
            r.dleq_proof = None;
            r.not_payable = Some(NotPayable::NoEligibleInputs);
        },
        "check_secret",
    );
    let carol_code = carol.code(Network::Signet).to_string();
    forge(
        "forged-address",
        "The receipt moved to another code.",
        &mut b,
        &|r| r.address = carol_code.clone(),
        "check_secret",
    );
    forge(
        "forged-address-case",
        "The code in upper case: one code, one spelling.",
        &mut b,
        &|r| r.address = r.address.to_uppercase(),
        "read_receipt",
    );
    forge(
        "forged-hex-case",
        "The secret in upper-case hex.",
        &mut b,
        &|r| r.shared_secret = r.shared_secret.as_ref().map(|x| x.to_uppercase()),
        "check_secret",
    );
    let other_tx = s2.txid();
    forge(
        "forged-txid",
        "The receipt names another transaction.",
        &mut b,
        &|r| r.txid = other_tx.clone(),
        "read_receipt",
    );

    let mut moved = own.clone();
    let other_sig = prove_received(
        &bob.keys(),
        &s.checked(),
        &ProveOptions {
            ownership: true,
            verifier: "Someone Else",
            ..opts()
        },
    )
    .unwrap();
    moved.outputs[0].spend_sig = other_sig.outputs[0].spend_sig.clone();
    b.mined(
        "forged-ownership",
        "An ownership signature taken from a receipt issued to someone else.",
        &s,
        &moved,
        PolicyJson::defaults(),
        Want {
            failed_step: Some("check_ownership"),
            caveats: UNNAMED,
            ..want("INVALID")
        },
    );

    b.mined(
        "expectation-mismatch",
        "A genuine receipt, issued to someone other than the verifier.",
        &s,
        &paid,
        PolicyJson {
            expected_verifier: Some("Zed Bank".into()),
            ..PolicyJson::defaults()
        },
        Want {
            failed_step: Some("check_expectations"),
            caveats: &["address_not_checked", "txid_not_checked"],
            ..want("INVALID")
        },
    );

    let (wrong_stamp, _) = timestamp("something else", 800_000, 1);
    let mut r = paid.clone();
    r.timestamp = Some(hex::encode(&wrong_stamp));
    b.mined(
        "timestamp-other-text",
        "A timestamp of something other than the code.",
        &s,
        &r,
        PolicyJson::defaults(),
        Want {
            failed_step: Some("check_timestamp"),
            caveats: UNNAMED,
            ..want("INVALID")
        },
    );
    let mut bad_header = header;
    bad_header.merkle_root = s.header.merkle_root;
    b.add(
        "timestamp-wrong-block",
        "The Bitcoin block named does not commit to the stamp.",
        stamped.to_json(),
        Some(s.evidence()),
        Some(anchor(&s)),
        PolicyJson::defaults(),
        BTreeMap::from([(h, header_hex(&bad_header))]),
        Want {
            failed_step: Some("check_timestamp"),
            caveats: UNNAMED,
            ..want("INVALID")
        },
    );

    let json = paid.to_json();
    for (name, description, text) in [
        (
            "malformed-not-json",
            "Not JSON at all.",
            "silent receipt".to_string(),
        ),
        (
            "malformed-old-version",
            "A version 0 receipt.",
            json.replace(VERSION, "silent-receipts/v0"),
        ),
        (
            "malformed-unknown-field",
            "An extra field: nothing may ride along unchecked.",
            json.replacen('{', "{\n  \"memo\": \"paid in full\",", 1),
        ),
        (
            "malformed-repeated-field",
            "The verifier field twice.",
            json.replacen('{', "{\n  \"verifier\": \"Mallory\",", 1),
        ),
    ] {
        b.add(
            name,
            description,
            text,
            Some(s.evidence()),
            Some(anchor(&s)),
            PolicyJson::defaults(),
            BTreeMap::new(),
            Want {
                failed_step: Some("read_receipt"),
                ..want("INVALID")
            },
        );
    }

    // ---- Altered chain data ----
    let two = Scenario::new(
        "vectors/two-inputs",
        vec![Spend::TaprootKey(payer), Spend::P2wpkh(keys[1])],
        vec![(To::Code(code.clone(), 0), 7_000)],
    );
    let r = prove_received(&bob.keys(), &two.checked(), &opts()).unwrap();
    let mut parent = two.parents[1].clone();
    parent.output[1].script_pubkey = Spend::P2wsh.script_pubkey();
    let mut e = two.evidence();
    e.parents[1] = serialize_hex(&parent);
    b.add(
        "altered-parent",
        "The coin spent by input 1 rewritten as a P2WSH coin, which BIP352 skips.",
        r.to_json(),
        Some(e),
        Some(anchor(&two)),
        PolicyJson::defaults(),
        BTreeMap::new(),
        Want {
            failed_step: Some("authenticate_inputs"),
            caveats: &[],
            ..want("INVALID")
        },
    );

    let donor = Scenario::new(
        "vectors/nums-donor",
        vec![Spend::nums()],
        vec![(To::Stranger("vectors/v"), 1)],
    );
    let mut tx = two.tx.clone();
    tx.input[0].witness = donor.tx.input[0].witness.clone();
    let e = TxEvidence {
        tx: serialize_hex(&tx),
        ..two.evidence()
    };
    b.add(
        "altered-witness-nums",
        "A key-path witness swapped for a NUMS script-path one, to drop the input.",
        r.to_json(),
        Some(e),
        Some(anchor(&two)),
        PolicyJson::defaults(),
        BTreeMap::new(),
        Want {
            failed_step: Some("authenticate_inputs"),
            ..want("INVALID")
        },
    );
    let mut tx = two.tx.clone();
    tx.input[1].witness = Witness::from_slice(&[
        tx.input[1].witness.nth(0).unwrap().to_vec(),
        public(&keys[2]).to_bytes(),
    ]);
    let e = TxEvidence {
        tx: serialize_hex(&tx),
        ..two.evidence()
    };
    b.add(
        "altered-witness-key",
        "A P2WPKH witness with another public key.",
        r.to_json(),
        Some(e),
        Some(anchor(&two)),
        PolicyJson::defaults(),
        BTreeMap::new(),
        Want {
            failed_step: Some("authenticate_inputs"),
            ..want("INVALID")
        },
    );

    let mut tx = two.tx.clone();
    let mut signature = tx.input[0].witness.nth(0).unwrap().to_vec();
    signature[10] ^= 1;
    tx.input[0].witness = Witness::from_slice(&[signature]);
    let e = TxEvidence {
        tx: serialize_hex(&tx),
        ..two.evidence()
    };
    b.add(
        "altered-signature-taproot",
        "One bit of a key-path signature changed.",
        r.to_json(),
        Some(e),
        Some(anchor(&two)),
        PolicyJson::defaults(),
        BTreeMap::new(),
        Want {
            failed_step: Some("authenticate_inputs"),
            ..want("INVALID")
        },
    );
    let mut tx = two.tx.clone();
    let mut signature = tx.input[1].witness.nth(0).unwrap().to_vec();
    let last = signature.len() - 2;
    signature[last] ^= 1;
    tx.input[1].witness =
        Witness::from_slice(&[signature, tx.input[1].witness.nth(1).unwrap().to_vec()]);
    let e = TxEvidence {
        tx: serialize_hex(&tx),
        ..two.evidence()
    };
    b.add(
        "altered-signature-p2wpkh",
        "One bit of a P2WPKH signature changed, still valid DER.",
        r.to_json(),
        Some(e),
        Some(anchor(&two)),
        PolicyJson::defaults(),
        BTreeMap::new(),
        Want {
            failed_step: Some("authenticate_inputs"),
            ..want("INVALID")
        },
    );
    let mut e = s.evidence();
    e.block.as_mut().unwrap().height += 100;
    let above = Anchor {
        height: HEIGHT + 100,
        block_hash: s.header.block_hash().to_string(),
        ..anchor(&s)
    };
    b.add(
        "block-above-tip",
        "The chain view puts the block above its own tip.",
        paid.to_json(),
        Some(e),
        Some(above),
        PolicyJson::defaults(),
        BTreeMap::new(),
        Want {
            failed_step: Some("check_block"),
            ..want("INVALID")
        },
    );

    let legacy = Scenario::new(
        "vectors/p2pkh",
        vec![Spend::TaprootKey(payer), Spend::P2pkh(keys[3])],
        vec![(To::Code(code.clone(), 0), 7_000)],
    );
    let r3 = prove_received(&bob.keys(), &legacy.checked(), &opts()).unwrap();
    let mut tx = legacy.tx.clone();
    tx.input[1].witness = Witness::from_slice(&[[1u8; 72]]);
    let e = TxEvidence {
        tx: serialize_hex(&tx),
        ..legacy.evidence()
    };
    b.add(
        "altered-p2pkh-witness",
        "A witness added to a P2PKH input. Some implementations then skip the input.",
        r3.to_json(),
        Some(e),
        Some(anchor(&legacy)),
        PolicyJson::defaults(),
        BTreeMap::new(),
        Want {
            failed_step: Some("authenticate_inputs"),
            ..want("INVALID")
        },
    );

    let mut forged_block = s.clone();
    forged_block.header.nonce ^= 1;
    b.add(
        "invented-block",
        "A header with the right merkle root, but not the verifier's block at that height.",
        paid.to_json(),
        Some(forged_block.evidence()),
        Some(anchor(&s)),
        PolicyJson::defaults(),
        BTreeMap::new(),
        Want {
            failed_step: Some("check_block"),
            ..want("INVALID")
        },
    );
    let mut e = s.evidence();
    e.block.as_mut().unwrap().index ^= 1;
    b.add(
        "wrong-merkle-branch",
        "The merkle proof does not lead to the header.",
        paid.to_json(),
        Some(e),
        Some(anchor(&s)),
        PolicyJson::defaults(),
        BTreeMap::new(),
        Want {
            failed_step: Some("check_block"),
            ..want("INVALID")
        },
    );

    b.cases
}

fn main() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../spec/vectors.json");
    let file = serde_json::json!({
        "format": VERSION,
        "comment": "Generated by `cargo run -p silent-receipts-testkit --bin spec-vectors`. See spec/SPEC.md.",
        "cases": build(),
    });
    let text = format!(
        "{}\n",
        serde_json::to_string_pretty(&file).expect("serializes")
    );
    if std::env::args().any(|a| a == "--check") {
        let committed = std::fs::read_to_string(path).unwrap_or_default();
        if committed != text {
            eprintln!("spec/vectors.json is out of date: run cargo run -p silent-receipts-testkit --bin spec-vectors");
            std::process::exit(1);
        }
        println!(
            "spec/vectors.json is up to date ({} cases)",
            file["cases"].as_array().map_or(0, Vec::len)
        );
    } else {
        std::fs::write(path, text).expect("write spec/vectors.json");
        println!("wrote {path}");
    }
}
