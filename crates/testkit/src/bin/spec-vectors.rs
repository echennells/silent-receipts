//! Writes spec/vectors.json, or with --check, fails if it is out of date.
//!
//! Every expectation below is written by hand. The program refuses to write a
//! vector unless this crate's verifier agrees with it.

use std::collections::BTreeMap;

use bdk_sp::bitcoin::consensus::encode::serialize_hex;
use bdk_sp::bitcoin::hashes::{sha256d, Hash};
use bdk_sp::bitcoin::secp256k1::{Message, PublicKey, Scalar, SecretKey};
use bdk_sp::bitcoin::sighash::{EcdsaSighashType, SighashCache};
use bdk_sp::bitcoin::{absolute::LockTime, transaction::Version};
use bdk_sp::bitcoin::{
    Amount, Network, OutPoint, Script, ScriptBuf, Transaction, TxIn, TxMerkleNode, TxOut, Txid,
    Witness,
};

/// A BIP143 signature by `key` for input `index`, with the script code of `spk`.
fn bip143_sign(
    tx: &Transaction,
    index: usize,
    spk: &Script,
    value: Amount,
    key: &SecretKey,
) -> Vec<u8> {
    let sighash = SighashCache::new(tx)
        .p2wpkh_signature_hash(index, spk, value, EcdsaSighashType::All)
        .expect("a P2WPKH script code");
    let mut sig = secp()
        .sign_ecdsa(&Message::from(sighash), key)
        .serialize_der()
        .to_vec();
    sig.push(0x01);
    sig
}

/// The receipt's statement, as SPEC.md section 5.1 encodes it.
fn statement(r: &Receipt) -> [u8; 32] {
    let prover = match r.prover {
        Prover::Receiver => "receiver",
        Prover::Sender => "sender",
    };
    let claim = match r.claim {
        Claim::Paid => "paid",
        Claim::NotPaid => "not_paid",
    };
    statement_digest([&r.network, prover, claim, &r.txid, &r.address, &r.verifier])
}
use silent_receipts::*;
use silent_receipts_testkit::forge::{dleq_proof, ownership_sig, statement_digest};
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

    let unpayable_lure = Scenario::new(
        "vectors/script-path-future",
        vec![
            Spend::TaprootScript(secret("vectors/internal").x_only_public_key(&secp()).0),
            Spend::FutureSegwit,
        ],
        vec![(To::Stranger("vectors/s"), 4_000)],
    );
    let r = prove_received(
        &bob.keys(),
        &unpayable_lure.checked(),
        &ProveOptions {
            allow_unproven_inputs: true,
            ..opts()
        },
    )
    .unwrap();
    b.mined(
        "script-path-input-not-payable",
        "A script-path input in a transaction nobody can be paid by: no script_path_input caveat.",
        &unpayable_lure,
        &r,
        naming(&r),
        want("NOT_PAID_PROVEN"),
    );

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
    // Keys G and G, encoded with crosscheck/bech32m.py. A version 1 code with
    // exactly two keys re-encodes as itself.
    const G_AND_G: &str = "qfumuen7l8wthtz45p3ftn58pvrs9xlumvkuu2xet8egzkcklqtesqnehen8a7wuhwk9tgrzjh8gwzc8q2dlekedec5djk0js9d3d7qhnq";
    forge(
        "forged-address-version-1",
        "A version 1 code: only version 0 is defined.",
        &mut b,
        &|r| r.address = format!("tsp1p{G_AND_G}ll0zh8"),
        "read_receipt",
    );
    forge(
        "forged-address-no-data",
        "A valid Bech32m string with no data.",
        &mut b,
        &|r| r.address = "tsp188494a".into(),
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
        (
            "malformed-null-field",
            "An optional field given as null: it is a string or absent.",
            json.replacen('{', "{\n  \"not_payable\": null,", 1),
        ),
        (
            "malformed-null-nested-field",
            "A null spend_sig, inside an output.",
            {
                let mut nested: serde_json::Value = serde_json::from_str(&json).unwrap();
                nested["outputs"][0]["spend_sig"] = serde_json::Value::Null;
                serde_json::to_string_pretty(&nested).unwrap()
            },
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

    // ---- More paths ----
    let k = secret("vectors/cancel");
    let cancel = Scenario::new(
        "vectors/cancel",
        vec![Spend::P2wpkh(k), Spend::P2pkh(k.negate())],
        vec![(To::Stranger("vectors/u"), 9_000)],
    );
    let r = prove_received(&bob.keys(), &cancel.checked(), &opts()).unwrap();
    b.mined(
        "not-payable-keys-cancel",
        "The input keys sum to the point at infinity.",
        &cancel,
        &r,
        naming(&r),
        want("NOT_PAID_PROVEN"),
    );
    let none = Scenario::new(
        "vectors/p2wsh-only",
        vec![Spend::P2wsh],
        vec![(To::Stranger("vectors/t"), 9_000)],
    );
    let r = prove_received(&bob.keys(), &none.checked(), &opts()).unwrap();
    b.mined(
        "not-payable-no-eligible-inputs",
        "Only a P2WSH input, which BIP352 skips.",
        &none,
        &r,
        naming(&r),
        want("NOT_PAID_PROVEN"),
    );
    let mut lying = r.clone();
    lying.not_payable = Some(NotPayable::NoTaprootOutputs);
    b.mined(
        "forged-not-payable-reason",
        "The right claim with the wrong reason.",
        &none,
        &lying,
        PolicyJson::defaults(),
        Want {
            failed_step: Some("check_secret"),
            caveats: UNNAMED,
            ..want("INVALID")
        },
    );

    let tiny = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(s.tx.compute_txid(), 1),
            ..Default::default()
        }],
        output: vec![TxOut {
            value: Amount::from_sat(1),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51; 4]),
        }],
    };
    assert_eq!(tiny.base_size(), 64);
    let e = TxEvidence::new(Network::Signet, &tiny, &[], None);
    b.add(
        "sixty-four-byte-transaction",
        "A 64-byte transaction cannot be told apart from a merkle node.",
        paid.to_json(),
        Some(e),
        Some(anchor(&s)),
        PolicyJson::defaults(),
        BTreeMap::new(),
        Want {
            failed_step: Some("read_transaction"),
            ..want("INVALID")
        },
    );

    // Three transactions: the last pairs with itself. Its copy at index 3 reaches the
    // same root, so only the duplicate-node rule rejects it (CVE-2012-2459).
    let txid = s.tx.compute_txid().to_byte_array();
    let (a, c) = ([0x0a; 32], [0x0c; 32]);
    let pair = |l: [u8; 32], r: [u8; 32]| sha256d::Hash::hash(&[l, r].concat()).to_byte_array();
    let root = pair(pair(a, c), pair(txid, txid));
    let odd = silent_receipts_testkit::header(TxMerkleNode::from_byte_array(root), BLOCK_TIME);
    let display = |h: [u8; 32]| Txid::from_byte_array(h).to_string();
    let odd_anchor = Anchor {
        block_hash: odd.block_hash().to_string(),
        ..anchor(&s)
    };
    for (name, description, index, want_) in [
        (
            "odd-block-last-transaction",
            "The last of three transactions, paired with itself.",
            2,
            Want {
                outputs: vec![(1, 0, 40_000)],
                ..want("PAID_PROVEN")
            },
        ),
        (
            "odd-block-duplicate-position",
            "The same transaction claimed at the duplicate position.",
            3,
            Want {
                failed_step: Some("check_block"),
                ..want("INVALID")
            },
        ),
    ] {
        let mut e = s.evidence();
        e.block = Some(BlockEvidence {
            header: header_hex(&odd),
            height: HEIGHT,
            index,
            branch: vec![display(txid), display(pair(a, c))],
        });
        b.add(
            name,
            description,
            paid.to_json(),
            Some(e),
            Some(odd_anchor.clone()),
            vouching(&paid),
            BTreeMap::new(),
            want_,
        );
    }

    let mut pending =
        b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94\x01\x08".to_vec();
    pending.extend(
        silent_receipts::bitcoin::hashes::sha256::Hash::hash(stamped_text.as_bytes())
            .to_byte_array(),
    );
    pending.extend([0x00, 0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e, 5, 4]);
    pending.extend(b"http");
    let r = prove_received(
        &bob.keys(),
        &s.checked(),
        &ProveOptions {
            timestamp: Some(&pending),
            ..opts()
        },
    )
    .unwrap();
    b.mined(
        "timestamp-pending",
        "The stamp has not reached a Bitcoin block yet.",
        &s,
        &r,
        naming(&r),
        Want {
            timestamp: "pending",
            outputs: vec![(1, 0, 40_000)],
            caveats: &["code_not_verified"],
            ..want("PAID_CODE_UNVERIFIED")
        },
    );
    b.add(
        "timestamp-payment-unconfirmed",
        "A finished stamp, but the payment is not in a block.",
        stamped.to_json(),
        Some(TxEvidence {
            block: None,
            ..s.evidence()
        }),
        Some(anchor(&s)),
        naming(&stamped),
        BTreeMap::from([(h, header_hex(&header))]),
        Want {
            failed_step: Some("check_block"),
            timestamp: "payment_unconfirmed",
            outputs: vec![(1, 0, 40_000)],
            caveats: &["code_not_verified"],
            ..want("UNCONFIRMED")
        },
    );

    // On mainnet, heights are compared: 144 blocks by default.
    let main_code = bob.code(Network::Bitcoin);
    let main = Scenario::on(
        Network::Bitcoin,
        "vectors/mainnet",
        vec![Spend::TaprootKey(payer)],
        vec![(To::Code(main_code.clone(), 0), 60_000)],
    );
    for (name, description, stamp_height, status, verdict, caveats) in [
        (
            "mainnet-timestamp-old-enough",
            "Stamped 1000 blocks before the payment.",
            HEIGHT - 1_000,
            "before_payment",
            "PAID_PROVEN",
            &[][..],
        ),
        (
            "mainnet-timestamp-too-close",
            "Stamped 100 blocks before the payment: under 144.",
            HEIGHT - 100,
            "too_close",
            "PAID_CODE_UNVERIFIED",
            &["code_not_verified"][..],
        ),
    ] {
        // A block time after the payment's: only heights count on mainnet.
        let (proof, (h, header)) =
            timestamp(&main_code.to_string(), stamp_height, BLOCK_TIME + 10_000);
        let r = prove_received(
            &bob.keys(),
            &main.checked(),
            &ProveOptions {
                timestamp: Some(&proof),
                ..opts()
            },
        )
        .unwrap();
        b.add(
            name,
            description,
            r.to_json(),
            Some(main.evidence()),
            Some(anchor(&main)),
            naming(&r),
            BTreeMap::from([(h, header_hex(&header))]),
            Want {
                timestamp: status,
                outputs: vec![(0, 0, 60_000)],
                caveats,
                ..want(verdict)
            },
        );
    }

    let reg_code = bob.code(Network::Regtest);
    let reg = Scenario::on(
        Network::Regtest,
        "vectors/regtest",
        vec![Spend::TaprootKey(payer)],
        vec![(To::Code(reg_code, 0), 70_000)],
    );
    let r = prove_received(&bob.keys(), &reg.checked(), &opts()).unwrap();
    b.mined(
        "regtest-paid",
        "A regtest code, with the sprt prefix.",
        &reg,
        &r,
        vouching(&r),
        Want {
            outputs: vec![(0, 0, 70_000)],
            ..want("PAID_PROVEN")
        },
    );

    // ---- Proofs made from the specification, not by the library ----
    let secret_point: PublicKey = paid.shared_secret.as_ref().unwrap().parse().unwrap();
    let tweak_point = multiply(&secret_point, &invert(&bob.scan));
    let output_key = bob
        .spend
        .add_tweak(&Scalar::from(output_tweak(&secret_point, 0)))
        .unwrap();
    let mut by_spec = paid.clone();
    by_spec.dleq_proof = Some(dleq_proof(&bob.scan, &tweak_point, &statement(&by_spec)));
    by_spec.outputs[0].spend_sig = Some(ownership_sig(&output_key, &statement(&by_spec), 1));
    b.mined(
        "receiver-paid-proofs-from-spec",
        "Proof and ownership signature made from SPEC.md sections 5.1, 5.2 and 5.5 alone.",
        &s,
        &by_spec,
        vouching(&by_spec),
        Want {
            outputs: vec![(1, 0, 40_000)],
            ..want("PAID_PROVEN")
        },
    );

    // The strongest denial: the real secret, a valid proof, and the claim "not paid".
    let mut denial = paid.clone();
    denial.claim = Claim::NotPaid;
    denial.outputs.clear();
    denial.dleq_proof = Some(dleq_proof(&bob.scan, &tweak_point, &statement(&denial)));
    b.mined(
        "receiver-denies-payment",
        "The receiver proves the secret honestly but claims nothing arrived.",
        &s,
        &denial,
        naming(&denial),
        Want {
            failed_step: Some("check_claim"),
            ..want("INVALID")
        },
    );
    let mut listed = denial.clone();
    listed.outputs = paid.outputs.clone();
    listed.outputs[0].spend_sig = None;
    b.mined(
        "receiver-denies-listed-payment",
        "As above, with the payment listed: the outputs match, the claim does not.",
        &s,
        &listed,
        naming(&listed),
        Want {
            failed_step: Some("check_claim"),
            ..want("INVALID")
        },
    );

    let mut signed = sent.clone();
    signed.outputs[0].spend_sig = Some(ownership_sig(&output_key, &statement(&signed), 1));
    b.mined(
        "forged-sender-ownership",
        "A valid ownership signature, but on a sender's receipt.",
        &s,
        &signed,
        PolicyJson::defaults(),
        Want {
            failed_step: Some("check_ownership"),
            caveats: UNNAMED,
            ..want("INVALID")
        },
    );

    let unpayable = prove_received(&bob.keys(), &plain.checked(), &opts()).unwrap();
    let mut with_secret = unpayable.clone();
    with_secret.shared_secret = Some(code.spend.to_string());
    b.mined(
        "forged-secret-on-unpayable",
        "A secret where none can exist.",
        &plain,
        &with_secret,
        PolicyJson::defaults(),
        Want {
            failed_step: Some("check_secret"),
            caveats: UNNAMED,
            ..want("INVALID")
        },
    );
    let mut also_unpayable = paid.clone();
    also_unpayable.not_payable = Some(NotPayable::NoEligibleInputs);
    b.mined(
        "forged-not-payable-with-secret",
        "A genuine secret and proof, with a false \"cannot be paid\".",
        &s,
        &also_unpayable,
        PolicyJson::defaults(),
        Want {
            failed_step: Some("check_secret"),
            caveats: UNNAMED,
            ..want("INVALID")
        },
    );

    let high = Scenario::new(
        "vectors/high-k",
        vec![Spend::TaprootKey(payer)],
        vec![
            (To::Stranger("vectors/s"), 1_000),
            (To::Code(code.clone(), 7), 8_000),
        ],
    );
    let r = prove_received(&bob.keys(), &high.checked(), &opts()).unwrap();
    b.mined(
        "payment-at-high-k",
        "k = 7 with two taproot outputs: at least 256 slots are scanned.",
        &high,
        &r,
        vouching(&r),
        Want {
            outputs: vec![(1, 7, 8_000)],
            ..want("PAID_PROVEN")
        },
    );

    let mut short =
        b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94\x01\x08".to_vec();
    short.extend(
        silent_receipts::bitcoin::hashes::sha256::Hash::hash(stamped_text.as_bytes())
            .to_byte_array(),
    );
    short.extend([
        0xf0, 0x01, 0xaa, 0x00, 0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01, 0x03,
    ]);
    short.extend(varint(800_000));
    let mut r = paid.clone();
    r.timestamp = Some(hex::encode(&short));
    b.mined(
        "timestamp-short-message",
        "A Bitcoin attestation on a 33-byte message.",
        &s,
        &r,
        PolicyJson::defaults(),
        Want {
            failed_step: Some("check_timestamp"),
            caveats: UNNAMED,
            ..want("INVALID")
        },
    );

    // A proof whose tree is a list of Bitcoin attestations on the file digest.
    let attesting = |payloads: &[Vec<u8>]| {
        let mut bytes =
            b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94\x01\x08".to_vec();
        bytes.extend(
            silent_receipts::bitcoin::hashes::sha256::Hash::hash(stamped_text.as_bytes())
                .to_byte_array(),
        );
        for (i, payload) in payloads.iter().enumerate() {
            if i + 1 < payloads.len() {
                bytes.push(0xff);
            }
            bytes.extend([0x00, 0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01]);
            bytes.push(payload.len() as u8);
            bytes.extend(payload);
        }
        hex::encode(bytes)
    };
    let mut r = paid.clone();
    r.timestamp = Some(attesting(
        &(0..17).map(|i| varint(800_000 + i)).collect::<Vec<_>>(),
    ));
    b.mined(
        "timestamp-too-many-attestations",
        "17 Bitcoin attestations: a verifier fetches at most 16 headers.",
        &s,
        &r,
        PolicyJson::defaults(),
        Want {
            failed_step: Some("check_timestamp"),
            caveats: UNNAMED,
            ..want("INVALID")
        },
    );
    for (name, description, heights) in [
        (
            "timestamp-sixteen-attestations",
            "16 Bitcoin attestations: the most a proof may have.",
            (0..16).collect::<Vec<u32>>(),
        ),
        (
            "timestamp-repeated-attestation",
            "17 Bitcoin attestations, two the same: 16 distinct ones.",
            (0..16).chain([3]).collect(),
        ),
    ] {
        let mut r = paid.clone();
        r.timestamp = Some(attesting(
            &heights
                .iter()
                .map(|i| varint(800_000 + i))
                .collect::<Vec<_>>(),
        ));
        b.mined(
            name,
            description,
            &s,
            &r,
            naming(&r),
            Want {
                timestamp: "header_missing",
                outputs: vec![(1, 0, 40_000)],
                caveats: &["code_not_verified"],
                ..want("PAID_CODE_UNVERIFIED")
            },
        );
    }
    let mut r = paid.clone();
    r.timestamp = Some(attesting(&[vec![0x80, 0x80, 0x80, 0x80, 0x10]]));
    b.mined(
        "timestamp-height-too-large",
        "A Bitcoin attestation at height 2^32.",
        &s,
        &r,
        PolicyJson::defaults(),
        Want {
            failed_step: Some("check_timestamp"),
            caveats: UNNAMED,
            ..want("INVALID")
        },
    );

    // ---- Output values beyond all the bitcoin there will be ----
    for (name, description, values) in [
        (
            "output-value-negative",
            "An output of -1 satoshi, as a signed integer.",
            vec![u64::MAX],
        ),
        (
            "outputs-sum-too-large",
            "Two outputs, each within the limit, that add up to more than 21 million bitcoin.",
            vec![Amount::MAX_MONEY.to_sat(), 1],
        ),
    ] {
        let mut tx = s.tx.clone();
        tx.output.truncate(1);
        tx.output[0].value = Amount::from_sat(values[0]);
        for value in &values[1..] {
            tx.output.push(TxOut {
                value: Amount::from_sat(*value),
                script_pubkey: tx.output[0].script_pubkey.clone(),
            });
        }
        b.add(
            name,
            description,
            paid.to_json(),
            Some(TxEvidence::new(Network::Signet, &tx, &s.parents, None)),
            Some(anchor(&s)),
            PolicyJson::defaults(),
            BTreeMap::new(),
            Want {
                failed_step: Some("read_transaction"),
                ..want("INVALID")
            },
        );
    }

    // ---- Altered inputs that still carry valid signatures ----
    let receipt_two = prove_received(&bob.keys(), &two.checked(), &opts()).unwrap();
    let mut changed = two.clone();
    changed.tx.input[0].script_sig = ScriptBuf::from_bytes(vec![0x51]);
    changed.mine();
    b.add(
        "altered-taproot-scriptsig",
        "A scriptSig added to a taproot key-path input; its signature still verifies.",
        receipt_two.to_json(),
        Some(changed.evidence()),
        Some(anchor(&changed)),
        PolicyJson::defaults(),
        BTreeMap::new(),
        Want {
            failed_step: Some("authenticate_inputs"),
            ..want("INVALID")
        },
    );

    let other = secret("vectors/other-key");
    let other_pub = public(&other);
    let mut changed = two.clone();
    let coin = two.parents[1].output[1].clone();
    let sig = bip143_sign(&changed.tx, 1, &coin.script_pubkey, coin.value, &other);
    changed.tx.input[1].witness = Witness::from_slice(&[sig, other_pub.to_bytes()]);
    changed.mine();
    b.add(
        "altered-p2wpkh-key",
        "Another key, validly signed, in place of the coin's.",
        receipt_two.to_json(),
        Some(changed.evidence()),
        Some(anchor(&changed)),
        PolicyJson::defaults(),
        BTreeMap::new(),
        Want {
            failed_step: Some("authenticate_inputs"),
            ..want("INVALID")
        },
    );

    let wrapped = Scenario::new(
        "vectors/p2sh",
        vec![Spend::TaprootKey(payer), Spend::P2shP2wpkh(keys[2])],
        vec![(To::Code(code.clone(), 0), 7_000)],
    );
    let receipt_wrapped = prove_received(&bob.keys(), &wrapped.checked(), &opts()).unwrap();
    let mut changed = wrapped.clone();
    let redeem = ScriptBuf::new_p2wpkh(&other_pub.wpubkey_hash().unwrap());
    let mut script_sig = vec![0x16];
    script_sig.extend(redeem.as_bytes());
    changed.tx.input[1].script_sig = ScriptBuf::from_bytes(script_sig);
    let value = wrapped.parents[1].output[1].value;
    let sig = bip143_sign(&changed.tx, 1, &redeem, value, &other);
    changed.tx.input[1].witness = Witness::from_slice(&[sig, other_pub.to_bytes()]);
    changed.mine();
    b.add(
        "altered-p2sh-redeem-script",
        "A redeem script for another key, validly signed, that the coin does not commit to.",
        receipt_wrapped.to_json(),
        Some(changed.evidence()),
        Some(anchor(&changed)),
        PolicyJson::defaults(),
        BTreeMap::new(),
        Want {
            failed_step: Some("authenticate_inputs"),
            ..want("INVALID")
        },
    );

    let receipt_lure = prove_received(
        &bob.keys(),
        &lure.checked(),
        &ProveOptions {
            allow_unproven_inputs: true,
            ..opts()
        },
    )
    .unwrap();
    let mut changed = lure.clone();
    let mut items: Vec<Vec<u8>> = changed.tx.input[0]
        .witness
        .iter()
        .map(|i| i.to_vec())
        .collect();
    items.last_mut().unwrap().extend([0x11; 32]);
    changed.tx.input[0].witness = Witness::from_slice(&items);
    changed.mine();
    b.add(
        "altered-script-path-commitment",
        "A control block that does not commit to the coin's key.",
        receipt_lure.to_json(),
        Some(changed.evidence()),
        Some(anchor(&changed)),
        PolicyJson::defaults(),
        BTreeMap::new(),
        Want {
            failed_step: Some("authenticate_inputs"),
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
