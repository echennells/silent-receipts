//! Real signet transactions, mined by nodes that know nothing of this project.
//! Everything here is public: see tests/vectors/signet/README.md.

use std::process::{Command, Output};

use serde_json::Value;
use silent_receipts::bitcoin::consensus::encode::{deserialize, serialize_hex};
use silent_receipts::bitcoin::secp256k1::{PublicKey, Scalar, SecretKey};
use silent_receipts::bitcoin::{Transaction, Witness};
use silent_receipts::{CheckedTransaction, Receipt, TxEvidence};
use silent_receipts_testkit::{input_hash, invert, secp, smallest_outpoint};

const VECTORS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/signet");
const DEMO_CODE: &str = "tsp1qq2l4h8m0slm5yjednxuq8yhuzfdm9j7wlmuze3mdkzmhhgmz2ag9qq6p7cdwcwhrwcq2ugp8zz50ymdrh8yhnvmfen2a8cwee97hp8ykpg5f65zu";
const FAUCET_CODE: &str = "tsp1qqvshjgl2xxu50ehe26mgzma3pnp47gl2sn3alxt9jmxah599lxggsqn63cmaejpfmeyvtp5kp4vsp3nmfda892vmpl3ujevkw7tw6rnf2g40s6un";

fn verify_with_cache(receipt: &str, cache: &str, extra: &[&str]) -> (i32, Value) {
    let path = format!("{VECTORS}/receipts/{receipt}");
    let mut args = vec!["verify", "--offline", "--cache", cache, "--receipt", &path];
    args.extend(extra);
    let out: Output = Command::new(env!("CARGO_BIN_EXE_receipt"))
        .args(&args)
        .output()
        .unwrap();
    let report = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&out.stderr)));
    (out.status.code().unwrap(), report)
}

fn verify(receipt: &str, extra: &[&str]) -> (i32, Value) {
    verify_with_cache(receipt, &format!("{VECTORS}/cache"), extra)
}

fn verdict(receipt: &str, extra: &[&str]) -> String {
    verify(receipt, extra).1["verdict"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn receipt(name: &str) -> Receipt {
    Receipt::from_json(&std::fs::read_to_string(format!("{VECTORS}/receipts/{name}")).unwrap())
        .unwrap()
}

fn evidence(txid: &str) -> TxEvidence {
    serde_json::from_str(
        &std::fs::read_to_string(format!("{VECTORS}/cache/{txid}.evidence.json")).unwrap(),
    )
    .unwrap()
}

#[test]
fn every_vector_verifies_as_expected() {
    let vouch = ["--code-known-before-payment"];
    for (name, code, unvouched, vouched) in [
        (
            "faucet-payment.json",
            FAUCET_CODE,
            "PAID_CODE_UNVERIFIED",
            "PAID_PROVEN",
        ),
        (
            "demo-payment.json",
            DEMO_CODE,
            "PAID_CODE_UNVERIFIED",
            "PAID_PROVEN",
        ),
        (
            "demo-payment-own.json",
            DEMO_CODE,
            "PAID_CODE_UNVERIFIED",
            "PAID_PROVEN",
        ),
        (
            "second-payment.json",
            DEMO_CODE,
            "PAID_CODE_UNVERIFIED",
            "PAID_PROVEN",
        ),
        (
            "live-payment.json",
            DEMO_CODE,
            "PAID_CODE_UNVERIFIED",
            "PAID_PROVEN",
        ),
        (
            "non-payment.json",
            DEMO_CODE,
            "NOT_PAID_PROVEN",
            "NOT_PAID_PROVEN",
        ),
        (
            "not-paid.json",
            DEMO_CODE,
            "NOT_PAID_PROVEN",
            "NOT_PAID_PROVEN",
        ),
        // A sender cannot choose the code, so naming it is enough.
        (
            "sent-3526a9fe.json",
            DEMO_CODE,
            "PAID_PROVEN",
            "PAID_PROVEN",
        ),
        (
            "sent-aa908a1b.json",
            DEMO_CODE,
            "PAID_PROVEN",
            "PAID_PROVEN",
        ),
        (
            "sent-6842ecdd.json",
            DEMO_CODE,
            "PAID_PROVEN",
            "PAID_PROVEN",
        ),
    ] {
        let expect = [
            "--expect-address",
            code,
            "--expect-verifier",
            "Silent Receipts test vectors",
        ];
        assert_eq!(verdict(name, &expect), unvouched, "{name}");
        let both: Vec<&str> = expect.iter().chain(&vouch).copied().collect();
        let (status, report) = verify(name, &both);
        assert_eq!(report["verdict"], vouched, "{name}");
        assert_eq!(status, 0, "{name}");
        assert!(report["chain"]["confirmations"].as_u64().unwrap() > 20_000);
    }
    // Without naming the code, a sender receipt is not enough either.
    assert_eq!(verdict("sent-3526a9fe.json", &[]), "PAID_CODE_UNVERIFIED");
    let (_, report) = verify("faucet-payment.json", &[]);
    assert_eq!(report["outputs"][0]["amount_sats"], 50_000);
    assert_eq!(report["outputs"][0]["spend_sig"], "valid");
    let (_, report) = verify("non-payment.json", &[]);
    assert!(report["steps"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s["detail"].as_str().unwrap().contains("no taproot output")));
}

/// Plan fix 3, on real data. The demo stamped its code in Bitcoin block 959278 at
/// 15:38:33 UTC and was paid in signet block 314449 at 15:47:25: 532 s later.
#[test]
fn real_timestamp_and_the_gap() {
    let (_, report) = verify("demo-payment.json", &[]);
    assert_eq!(report["timestamp"]["status"], "too_close");
    assert_eq!(report["timestamp"]["height"], 959_278);
    assert_eq!(report["verdict"], "PAID_CODE_UNVERIFIED");
    let (status, report) = verify("demo-payment.json", &["--min-gap-secs", "532"]);
    assert_eq!(
        (status, report["timestamp"]["status"].as_str().unwrap()),
        (0, "before_payment")
    );
    assert_eq!(report["verdict"], "PAID_PROVEN");
    let (_, report) = verify("demo-payment.json", &["--min-gap-secs", "533"]);
    assert_eq!(report["timestamp"]["status"], "too_close");

    // Without the Bitcoin header the stamp cannot be checked.
    let empty = std::env::temp_dir().join(format!("signet-no-headers-{}", std::process::id()));
    std::fs::create_dir_all(&empty).unwrap();
    for entry in std::fs::read_dir(format!("{VECTORS}/cache")).unwrap() {
        let path = entry.unwrap().path();
        if !path.ends_with("bitcoin-headers.json") {
            std::fs::copy(&path, empty.join(path.file_name().unwrap())).unwrap();
        }
    }
    let (_, report) = verify_with_cache(
        "demo-payment.json",
        empty.to_str().unwrap(),
        &["--min-gap-secs", "0"],
    );
    assert_eq!(report["timestamp"]["status"], "header_missing");
    let _ = std::fs::remove_dir_all(&empty);
}

/// Plan fix 1 on real data: the archive turned this payment into "not paid" by
/// editing the saved coins. Now the coins come from parents that must hash right.
#[test]
fn altered_real_evidence_is_invalid() {
    let txid = "3526a9fe1727a8fbc7288381f761d7add7e5cadb800b01316342db3f9b95ab67";
    let honest = evidence(txid);
    assert!(CheckedTransaction::check(&honest, None).is_ok());

    let mut parent: Transaction = deserialize(&hex::decode(&honest.parents[0]).unwrap()).unwrap();
    let tx: Transaction = deserialize(&hex::decode(&honest.tx).unwrap()).unwrap();
    let vout = tx.input[0].previous_output.vout as usize;
    parent.output[vout].script_pubkey =
        silent_receipts::bitcoin::ScriptBuf::from_hex(&format!("0020{}", "22".repeat(32))).unwrap();
    let altered_parent = TxEvidence {
        parents: vec![serialize_hex(&parent)],
        ..honest.clone()
    };
    assert!(CheckedTransaction::check(&altered_parent, None).is_err());

    let mut stripped = tx.clone();
    stripped.input[0].witness = Witness::from_slice(&[[0u8; 64]]);
    let altered_witness = TxEvidence {
        tx: serialize_hex(&stripped),
        ..honest
    };
    assert!(CheckedTransaction::check(&altered_witness, None).is_err());
}

/// What the scope note warns about, on real data. The archive's demo wallet sent
/// every payment from one key, so the input key sum never changed. One receipt's
/// shared secret then gives every sibling's by a multiplier anyone can compute:
/// S_B = (h_B / h_A) · S_A. The wallet now sends change to fresh keys.
#[test]
fn reused_sender_key_links_siblings() {
    let a = "3526a9fe1727a8fbc7288381f761d7add7e5cadb800b01316342db3f9b95ab67";
    let b = "aa908a1b246fd6bec9758c13ef5831ff016d04b0091263982bd63fbfa28c7185";
    let checked = |txid: &str| CheckedTransaction::check(&evidence(txid), None).unwrap();
    let (tx_a, tx_b) = (checked(a), checked(b));
    assert_eq!(
        tx_a.input_keys()[0].key,
        tx_b.input_keys()[0].key,
        "one key paid both"
    );
    let hash = |tx: &CheckedTransaction| {
        let h = input_hash(
            &mut smallest_outpoint(tx.transaction()),
            &tx.input_keys()[0].key,
        );
        SecretKey::from_slice(&h.to_be_bytes()).unwrap()
    };
    let ratio = hash(&tx_b)
        .mul_tweak(&Scalar::from(invert(&hash(&tx_a))))
        .unwrap();
    let secret = |name: &str| {
        receipt(name)
            .shared_secret
            .unwrap()
            .parse::<PublicKey>()
            .unwrap()
    };
    let derived = secret("demo-payment.json")
        .mul_tweak(&secp(), &Scalar::from(ratio))
        .unwrap();
    assert_eq!(derived, secret("second-payment.json"));
}

#[test]
fn receipts_are_public_data() {
    for entry in std::fs::read_dir(format!("{VECTORS}/receipts")).unwrap() {
        let path = entry.unwrap().path();
        // Unknown fields are refused, so nothing beyond the format can hide in one.
        Receipt::from_json(&std::fs::read_to_string(&path).unwrap()).unwrap();
    }
}
