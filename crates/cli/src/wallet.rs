//! The demo wallet: pay a silent payment code, and spend what was received.
//!
//! Change never returns to a key that was used before. Reusing the sender's key
//! would give every payment the same input key sum, so one receipt would expose
//! the others. A receiver's change goes to a fresh silent payment to its own code.

use std::path::Path;

use bdk_sp::bitcoin::absolute::LockTime;
use bdk_sp::bitcoin::address::{Address, NetworkUnchecked};
use bdk_sp::bitcoin::consensus::encode::serialize_hex;
use bdk_sp::bitcoin::hashes::{sha256, Hash, HashEngine};
use bdk_sp::bitcoin::key::{Keypair, Parity, TapTweak};
use bdk_sp::bitcoin::secp256k1::ecdh::shared_secret_point;
use bdk_sp::bitcoin::secp256k1::{Message, PublicKey, Secp256k1, SecretKey, XOnlyPublicKey};
use bdk_sp::bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bdk_sp::bitcoin::transaction::Version;
use bdk_sp::bitcoin::{
    Amount, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
};
use bdk_sp::hashes::{get_input_hash, get_shared_secret};
use bdk_sp::LexMin;
use serde::{Deserialize, Serialize};
use serde_json::json;
use silent_receipts::{network_name, parse_code, SilentPaymentCode};

use crate::args::{self, Spec};
use crate::chain::{self, SOURCE_OPTIONS};
use crate::files;
use crate::{Fail, OK};

/// Below this, an output costs more to spend than it is worth.
const DUST: u64 = 330;

#[derive(Serialize, Deserialize)]
pub struct ChangeEntry {
    pub index: u32,
    pub address: String,
}

/// The demo sender: one key, plus change keys derived from it.
#[derive(Serialize, Deserialize)]
pub struct SenderFile {
    pub network: String,
    pub privkey: String,
    pub xonly: String,
    pub address: String,
    #[serde(default)]
    pub change: Vec<ChangeEntry>,
    #[serde(skip)]
    path: String,
}

impl SenderFile {
    pub fn load(path: &str) -> Result<Self, Fail> {
        let mut file: SenderFile = serde_json::from_str(&files::read(path)?)
            .map_err(|e| Fail::Op(format!("{path}: not a sender file: {e}")))?;
        file.path = path.into();
        Ok(file)
    }

    pub fn network(&self) -> Result<Network, Fail> {
        files::network_arg(&self.network)
            .map_err(|_| Fail::Op(format!("{}: unknown network", self.path)))
    }

    fn main_key(&self) -> Result<SecretKey, Fail> {
        hex::decode(&self.privkey)
            .ok()
            .and_then(|b| SecretKey::from_slice(&b).ok())
            .ok_or_else(|| Fail::Op(format!("{}: privkey is not a secret key", self.path)))
    }

    /// Change key `index`: a hash of the main key, so a backup of the file's first
    /// version can recover all of them.
    fn change_key(&self, index: u32) -> Result<SecretKey, Fail> {
        let tag = sha256::Hash::hash(b"SilentReceipts/demo-change");
        let mut engine = sha256::Hash::engine();
        engine.input(tag.as_ref());
        engine.input(tag.as_ref());
        engine.input(&self.main_key()?.secret_bytes());
        engine.input(&index.to_be_bytes());
        SecretKey::from_slice(sha256::Hash::from_engine(engine).as_ref())
            .map_err(|_| Fail::Op("try again: the derived key is out of range".into()))
    }

    pub fn all_keys(&self) -> Result<Vec<SecretKey>, Fail> {
        let mut keys = vec![self.main_key()?];
        for entry in &self.change {
            keys.push(self.change_key(entry.index)?);
        }
        Ok(keys)
    }

    fn save(&self) -> Result<(), Fail> {
        files::replace_secret(
            Path::new(&self.path),
            &serde_json::to_string_pretty(self).expect("serializes"),
        )
    }
}

/// The taproot output the demo wallet uses for a key: the key itself, untweaked.
fn output_script(key: &SecretKey) -> (ScriptBuf, XOnlyPublicKey) {
    let (xonly, _) = Keypair::from_secret_key(&Secp256k1::new(), key).x_only_public_key();
    (
        ScriptBuf::new_p2tr_tweaked(xonly.dangerous_assume_tweaked()),
        xonly,
    )
}

/// The even-Y secret for a taproot key, as BIP341 and BIP352 use it.
fn even(key: SecretKey) -> SecretKey {
    match Keypair::from_secret_key(&Secp256k1::new(), &key)
        .x_only_public_key()
        .1
    {
        Parity::Odd => key.negate(),
        Parity::Even => key,
    }
}

/// The output paying `code`, from a transaction whose only input is `outpoint`,
/// spent by the taproot key `key`. Secret multiplications are constant time.
fn silent_payment_output(
    key: &SecretKey,
    outpoint: &OutPoint,
    code: &SilentPaymentCode,
) -> Result<ScriptBuf, Fail> {
    let secp = Secp256k1::new();
    let a = even(*key);
    let mut smallest = LexMin::default();
    smallest.update(outpoint);
    let smallest = smallest.bytes().map_err(|e| Fail::Op(format!("{e:?}")))?;
    let input_hash = get_input_hash(&smallest, &a.public_key(&secp));
    let combined = a
        .mul_tweak(&input_hash)
        .map_err(|_| Fail::Op("try another coin".into()))?;
    let mut point = [0x04u8; 65];
    point[1..].copy_from_slice(&shared_secret_point(&code.scan, &combined));
    let shared = PublicKey::from_slice(&point).expect("a valid point");
    let tweak = get_shared_secret(shared, 0).public_key(&secp);
    let key = code
        .spend
        .combine(&tweak)
        .map_err(|_| Fail::Op("try another coin".into()))?;
    Ok(ScriptBuf::new_p2tr_tweaked(
        key.x_only_public_key().0.dangerous_assume_tweaked(),
    ))
}

fn sign_key_path(tx: &mut Transaction, coin: &TxOut, key: &SecretKey) -> Result<(), Fail> {
    let secp = Secp256k1::new();
    let sighash = SighashCache::new(&*tx)
        .taproot_key_spend_signature_hash(0, &Prevouts::All(&[coin]), TapSighashType::Default)
        .map_err(|e| Fail::Op(format!("sighash: {e}")))?;
    let pair = Keypair::from_secret_key(&secp, key);
    let signature =
        secp.sign_schnorr_with_aux_rand(&Message::from(sighash), &pair, &files::random32()?);
    tx.input[0].witness = Witness::from_slice(&[signature.as_ref()]);
    Ok(())
}

fn one_input(outpoint: OutPoint, outputs: Vec<TxOut>) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: outpoint,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: outputs,
    }
}

fn amounts(args: &args::Args, default_amount: Option<u64>) -> Result<(u64, u64), Fail> {
    let amount = match (args.parsed("--amount")?, default_amount) {
        (Some(a), _) | (None, Some(a)) => a,
        (None, None) => return Err(Fail::Usage("--amount is required".into())),
    };
    Ok((amount, args.parsed("--fee")?.unwrap_or(400)))
}

/// Pay a silent payment code from one coin of the sender's.
pub fn send(raw: &[String]) -> Result<i32, Fail> {
    let spec = Spec {
        values: vec!["--sender", "--utxo", "--to", "--keys", "--amount", "--fee"],
        repeatable: &[],
        switches: &[],
    };
    let args = args::parse(&spec, raw)?;
    let mut sender = SenderFile::load(args.or("--sender", "data/sender.json"))?;
    let network = sender.network()?;
    let to = match args.get("--to") {
        Some(code) => code.to_owned(),
        None => files::load_keys(args.or("--keys", "data/keys.json"))?
            .1
            .code(network)
            .to_string(),
    };
    let code = parse_code(&to)
        .ok_or_else(|| Fail::Usage("--to: not a silent payment code of version 0".into()))?;
    if (code.network == Network::Bitcoin) != (network == Network::Bitcoin) {
        return Err(Fail::Usage("the code is for another network".into()));
    }
    let (amount, fee) = amounts(&args, Some(21_000))?;

    let utxo = args.require("--utxo")?;
    let parts: Vec<&str> = utxo.split(':').collect();
    let [txid, vout, value, spk] = parts.as_slice() else {
        return Err(Fail::Usage("--utxo: txid:vout:value:script_hex".into()));
    };
    let bad = |what: &str| Fail::Usage(format!("--utxo: bad {what}"));
    let outpoint = OutPoint::new(
        txid.parse::<Txid>().map_err(|_| bad("txid"))?,
        vout.parse().map_err(|_| bad("vout"))?,
    );
    let value: u64 = value.parse().map_err(|_| bad("value"))?;
    let spk = ScriptBuf::from_hex(spk).map_err(|_| bad("script"))?;
    let key = sender
        .all_keys()?
        .into_iter()
        .find(|k| output_script(k).0 == spk)
        .ok_or_else(|| Fail::Op("that coin does not belong to the sender".into()))?;
    let change = value
        .checked_sub(amount)
        .and_then(|v| v.checked_sub(fee))
        .ok_or_else(|| {
            Fail::Op(format!(
                "the coin holds {value} sats, less than {}",
                amount + fee
            ))
        })?;

    let mut outputs = vec![TxOut {
        value: Amount::from_sat(amount),
        script_pubkey: silent_payment_output(&key, &outpoint, &code)?,
    }];
    let mut change_address = None;
    if change >= DUST {
        let index = sender.change.iter().map(|c| c.index).max().unwrap_or(0) + 1;
        let (script, _) = output_script(&sender.change_key(index)?);
        let address = Address::from_script(&script, network)
            .map_err(|e| Fail::Op(e.to_string()))?
            .to_string();
        sender.change.push(ChangeEntry {
            index,
            address: address.clone(),
        });
        // Record the key before the transaction exists, so its coins are never lost.
        sender.save()?;
        outputs.push(TxOut {
            value: Amount::from_sat(change),
            script_pubkey: script,
        });
        change_address = Some(address);
    }
    let mut tx = one_input(outpoint, outputs);
    sign_key_path(
        &mut tx,
        &TxOut {
            value: Amount::from_sat(value),
            script_pubkey: spk,
        },
        &even(key),
    )?;
    let out = json!({
        "txid": tx.compute_txid().to_string(),
        "hex": serialize_hex(&tx),
        "to": to,
        "amount_sats": amount,
        "fee_sats": fee,
        "change_address": change_address,
        "network": network_name(network),
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&out).expect("serializes")
    );
    Ok(OK)
}

/// Spend a payment received at the receiver's code.
pub fn spend(raw: &[String]) -> Result<i32, Fail> {
    let mut values = vec!["--keys", "--txid", "--dest", "--amount", "--fee"];
    values.extend(SOURCE_OPTIONS);
    let args = args::parse(
        &Spec {
            values,
            repeatable: &[],
            switches: &["--offline"],
        },
        raw,
    )?;
    let (network, keys) = files::load_keys(args.or("--keys", "data/keys.json"))?;
    let txid: Txid = args
        .require("--txid")?
        .parse()
        .map_err(|_| Fail::Usage("--txid: not a transaction id".into()))?;
    let (amount, fee) = amounts(&args, None)?;
    let dest = args
        .require("--dest")?
        .parse::<Address<NetworkUnchecked>>()
        .map_err(|e| Fail::Usage(format!("--dest: {e}")))?
        .require_network(network)
        .map_err(|e| Fail::Usage(format!("--dest: {e}")))?;

    let tx = match chain::check(&args, network, &txid, None)? {
        Some((Ok(tx), _)) => tx,
        Some((Err(e), _)) => {
            return Err(Fail::Op(format!("the chain data does not check out: {e}")))
        }
        None => return Err(Fail::Op(format!("the chain source does not know {txid}"))),
    };
    let payment = keys
        .payments(&tx)
        .into_iter()
        .next()
        .ok_or_else(|| Fail::Op("no payment to this code in that transaction".into()))?;
    let key = payment
        .key
        .ok_or_else(|| Fail::Op("spending needs the secret spend key".into()))?;
    let coin = tx.transaction().output[payment.vout as usize].clone();
    let change = payment
        .amount_sats
        .checked_sub(amount)
        .and_then(|v| v.checked_sub(fee))
        .ok_or_else(|| {
            Fail::Op(format!(
                "the output holds {} sats, less than {}",
                payment.amount_sats,
                amount + fee
            ))
        })?;
    let outpoint = OutPoint::new(txid, payment.vout);
    let mut outputs = vec![TxOut {
        value: Amount::from_sat(amount),
        script_pubkey: dest.script_pubkey(),
    }];
    if change >= DUST {
        // Never back to the output just spent: a receipt for the payment names it.
        outputs.push(TxOut {
            value: Amount::from_sat(change),
            script_pubkey: silent_payment_output(&key, &outpoint, &keys.code(network))?,
        });
    }
    let mut spending = one_input(outpoint, outputs);
    sign_key_path(&mut spending, &coin, &even(key))?;
    let out = json!({
        "txid": spending.compute_txid().to_string(),
        "hex": serialize_hex(&spending),
        "spent_outpoint": outpoint.to_string(),
        "dest": dest.to_string(),
        "amount_sats": amount,
        "change_sats": change,
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&out).expect("serializes")
    );
    Ok(OK)
}
