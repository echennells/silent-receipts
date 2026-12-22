//! Finding the outputs of a transaction that pay a silent payment code.

use std::collections::HashMap;

use bdk_sp::bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey, XOnlyPublicKey};
use bdk_sp::bitcoin::{Script, Transaction};
use bdk_sp::hashes::get_shared_secret;

/// BIP352's limit on payments to one recipient in one transaction.
pub const K_MAX: u32 = 2323;
/// The least number of slots to test, whatever the transaction's size.
pub const K_MIN: u32 = 256;

/// An output that pays the code.
#[derive(Clone, Debug)]
pub(crate) struct Payment {
    pub vout: u32,
    pub k: u32,
    pub amount_sats: u64,
    /// `t_k`: added to the spend key, it gives the key that controls the output.
    pub tweak: SecretKey,
}

/// How many values of `k` to test.
///
/// BIP352 numbers payments to one scan key 0, 1, 2, …, so a compliant sender never
/// reaches the number of taproot outputs. Wallets stop at the first number with no
/// match, but a receipt must not: labelled codes share the numbering, so a payment
/// to a label the verifier has never heard of can take slot 0. Testing at least
/// [`K_MIN`] also finds payments from senders that skip numbers, which a wallet
/// would miss.
pub(crate) fn slots(tx: &Transaction) -> u32 {
    let taproot = tx
        .output
        .iter()
        .filter(|o| o.script_pubkey.is_p2tr())
        .count();
    u32::try_from(taproot).unwrap_or(K_MAX).clamp(K_MIN, K_MAX)
}

/// Every output of `tx` paying `spend` under the shared secret, in output order.
pub(crate) fn find(tx: &Transaction, spend: &PublicKey, shared: &PublicKey) -> Vec<Payment> {
    let secp = Secp256k1::new();
    let mut outputs: HashMap<&[u8], Vec<u32>> = HashMap::new();
    for (vout, output) in tx.output.iter().enumerate() {
        if let Some(key) = output_key(&output.script_pubkey) {
            outputs.entry(key).or_default().push(vout as u32);
        }
    }
    let mut found = Vec::new();
    for k in 0..slots(tx) {
        let tweak = get_shared_secret(*shared, k);
        let Ok(point) = spend.combine(&tweak.public_key(&secp)) else {
            continue;
        };
        let (key, _): (XOnlyPublicKey, _) = point.x_only_public_key();
        for &vout in outputs
            .get(key.serialize().as_slice())
            .into_iter()
            .flatten()
        {
            let amount_sats = tx.output[vout as usize].value.to_sat();
            found.push(Payment {
                vout,
                k,
                amount_sats,
                tweak,
            });
        }
    }
    found.sort_by_key(|p| p.vout);
    found
}

/// The 32-byte key of a taproot output.
pub(crate) fn output_key(spk: &Script) -> Option<&[u8]> {
    spk.is_p2tr().then(|| &spk.as_bytes()[2..])
}
