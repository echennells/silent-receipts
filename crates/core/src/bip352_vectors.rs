//! The official BIP352 vectors, run through this crate's own input extraction,
//! scanning and sender arithmetic.
//!
//! The vectors' signatures are not valid for their transactions, so these tests use
//! `classify` rather than `authenticate`.

use std::collections::BTreeSet;
use std::str::FromStr;

use bdk_sp::bitcoin::absolute::LockTime;
use bdk_sp::bitcoin::consensus::encode::deserialize_hex;
use bdk_sp::bitcoin::secp256k1::{Secp256k1, SecretKey, XOnlyPublicKey};
use bdk_sp::bitcoin::transaction::Version;
use bdk_sp::bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};
use bdk_sp::encoding::SilentPaymentCode;
use serde_json::Value;

use crate::evidence::{shared_inputs, SharedInputs};
use crate::inputs::{classify, Contribution};
use crate::prove::combined_secret;
use crate::{dleq, payments, NotPayable};

fn text(value: &Value) -> &str {
    value.as_str().expect("a string")
}

fn list(value: &Value) -> &[Value] {
    value.as_array().expect("a list")
}

fn transaction(given: &Value, outputs: &[Value]) -> (Transaction, Vec<Contribution>) {
    let mut coins = vec![];
    let input: Vec<TxIn> = list(&given["vin"])
        .iter()
        .map(|vin| {
            coins.push(ScriptBuf::from_hex(text(&vin["prevout"]["scriptPubKey"]["hex"])).unwrap());
            let witness = match text(&vin["txinwitness"]) {
                "" => Witness::new(),
                hex => deserialize_hex(hex).unwrap(),
            };
            TxIn {
                previous_output: OutPoint::new(
                    text(&vin["txid"]).parse().unwrap(),
                    vin["vout"].as_u64().unwrap() as u32,
                ),
                script_sig: ScriptBuf::from_hex(text(&vin["scriptSig"])).unwrap(),
                sequence: Sequence::MAX,
                witness,
            }
        })
        .collect();
    let output = outputs
        .iter()
        .map(|key| TxOut {
            value: Amount::from_sat(1000),
            script_pubkey: ScriptBuf::from_hex(&format!("5120{}", text(key))).unwrap(),
        })
        .collect();
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input,
        output,
    };
    let contributions = tx
        .input
        .iter()
        .enumerate()
        .map(|(i, txin)| classify(i, txin, &coins[i]).expect("the vectors are well-formed"))
        .collect();
    (tx, contributions)
}

fn vectors() -> Vec<Value> {
    let file = include_str!("../tests/vectors/bip352_send_and_receive.json");
    let vectors: Vec<Value> = serde_json::from_str(file).unwrap();
    assert!(vectors.len() >= 31, "the vector file was truncated");
    vectors
}

#[test]
fn receiving() {
    for vector in vectors() {
        let name = text(&vector["comment"]);
        for case in list(&vector["receiving"]) {
            let (given, expected) = (&case["given"], &case["expected"]);
            let (tx, contributions) = transaction(given, list(&given["outputs"]));
            let shared: Result<SharedInputs, NotPayable> = shared_inputs(&tx, &contributions);

            let Some(tweak) = expected["tweak"].as_str() else {
                let reason = shared.expect_err(name);
                assert!(
                    matches!(
                        reason,
                        NotPayable::NoEligibleInputs | NotPayable::InputKeysCancel
                    ),
                    "{name}: {reason:?}"
                );
                continue;
            };
            let shared = shared.expect(name);
            assert_eq!(shared.tweak_point.to_string(), tweak, "{name}");

            let scan = SecretKey::from_str(text(&given["key_material"]["scan_priv_key"])).unwrap();
            let secret = dleq::multiply(&shared.tweak_point, &scan);
            assert_eq!(
                secret.to_string(),
                text(&expected["shared_secret"]),
                "{name}"
            );

            // One receipt covers one code. A wallet reports all of its labels at once,
            // so its answer is the union over the codes.
            let mut found = BTreeSet::new();
            for address in list(&expected["addresses"]) {
                let code = SilentPaymentCode::try_from(text(address)).unwrap();
                for payment in payments::find(&tx, &code.spend, &secret) {
                    let spk = &tx.output[payment.vout as usize].script_pubkey;
                    found.insert(hex::encode(payments::output_key(spk).unwrap()));
                }
            }
            match expected["n_outputs"].as_u64() {
                Some(n) => assert_eq!(found.len() as u64, n, "{name}"),
                None => {
                    let wanted: BTreeSet<String> = list(&expected["outputs"])
                        .iter()
                        .map(|o| text(&o["pub_key"]).to_owned())
                        .collect();
                    assert_eq!(found, wanted, "{name}");
                }
            }
        }
    }
}

/// The secret a sender proves with is the discrete log of the point a receiver uses.
#[test]
fn sending() {
    let secp = Secp256k1::new();
    let mut checked = 0;
    for vector in vectors() {
        let name = text(&vector["comment"]);
        for case in list(&vector["sending"]) {
            let given = &case["given"];
            // Any taproot output will do: this is about the inputs.
            let anything = XOnlyPublicKey::from_slice(&bdk_sp::NUMS_H)
                .unwrap()
                .to_string();
            let (tx, contributions) = transaction(given, &[Value::String(anything)]);
            let Ok(shared) = shared_inputs(&tx, &contributions) else {
                continue;
            };
            let keys: Vec<SecretKey> = list(&given["vin"])
                .iter()
                .map(|vin| SecretKey::from_str(text(&vin["private_key"])).unwrap())
                .collect();
            let secret = combined_secret(&keys, &shared).expect(name);
            assert_eq!(secret.public_key(&secp), shared.tweak_point, "{name}");
            checked += 1;
        }
    }
    assert!(checked >= 28, "only {checked} sending cases ran");
}
