//! Which inputs feed the BIP352 shared secret, and proof that nobody swapped them.
//!
//! A transaction id covers neither the coins being spent nor the witness. Both
//! decide which public keys BIP352 adds up, so both have to be authenticated:
//!
//! * the coins, by hashing the parent transactions (see [`crate::evidence`]);
//! * the witness, here. For each input kind BIP352 reads, the checks below leave
//!   exactly one possible answer for a given coin, so an altered witness is either
//!   harmless or rejected.
//!
//! Inputs BIP352 ignores whatever their witness says (P2WSH, bare scripts, …) are
//! not executed. A verdict of "proven" also needs the transaction to be in a block,
//! and miners have run those scripts.

use bdk_sp::bitcoin::hashes::{hash160, Hash};
use bdk_sp::bitcoin::key::Parity;
use bdk_sp::bitcoin::secp256k1;
use bdk_sp::bitcoin::secp256k1::{Message, PublicKey, Secp256k1, VerifyOnly, XOnlyPublicKey};
use bdk_sp::bitcoin::sighash::{Annex, EcdsaSighashType, Prevouts, SighashCache, TapSighashType};
use bdk_sp::bitcoin::taproot::ControlBlock;
use bdk_sp::bitcoin::{ecdsa, taproot, Script, Transaction, TxIn, TxOut};
use bdk_sp::NUMS_H;
use std::fmt;

/// Compressed public key length.
const COMPRESSED: usize = 33;
/// First byte of a taproot annex (BIP341).
const ANNEX_PREFIX: u8 = 0x50;

/// A public key that BIP352 adds into the shared secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InputKey {
    /// Position of the input in the transaction.
    pub index: usize,
    /// The key. For taproot, the output key with even Y.
    pub key: PublicKey,
    /// True for taproot inputs, whose secret key may need negating.
    pub is_taproot: bool,
    /// What shows that the spender knows the secret for this key.
    pub knowledge: KeyKnowledge,
}

/// What an input shows about who knows its key.
///
/// This matters to whoever is about to issue a receipt. If the key is one the
/// requester merely *chose*, the receipt can be turned into the secret of a
/// different payment. See "Requests that attack the prover" in the specification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyKnowledge {
    /// A signature by this key was verified here.
    Signature,
    /// The key hashes to the coin, but its signature uses a non-standard form that
    /// was not checked here. Being in a block shows that it is valid.
    HashOnly,
    /// A taproot script-path spend. The output key never signs, not even on chain.
    None,
}

/// What one input contributes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Contribution {
    Key(InputKey),
    /// BIP352 skips this input.
    Skipped,
    /// Spends a future SegWit version: BIP352 skips the whole transaction.
    UnknownSegwit,
}

/// The transaction data contradicts the coins it claims to spend.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputError {
    /// Position of the offending input.
    pub index: usize,
    /// What is wrong with it.
    pub problem: &'static str,
}

impl fmt::Display for InputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "input {}: {}", self.index, self.problem)
    }
}

impl std::error::Error for InputError {}

/// Authenticate every input against the coin it spends.
pub(crate) fn authenticate(
    tx: &Transaction,
    prevouts: &[TxOut],
) -> Result<Vec<Contribution>, InputError> {
    let secp = Secp256k1::verification_only();
    let mut sighashes = SighashCache::new(tx);
    tx.input
        .iter()
        .enumerate()
        .map(|(index, txin)| {
            let contribution = classify(index, txin, &prevouts[index].script_pubkey)?;
            match contribution {
                Contribution::Key(key) => check_spend(&secp, &mut sighashes, prevouts, txin, key),
                Contribution::Skipped if prevouts[index].script_pubkey.is_p2tr() => {
                    check_script_path(&secp, index, txin, &prevouts[index].script_pubkey)?;
                    Ok(contribution)
                }
                _ => Ok(contribution),
            }
        })
        .collect()
}

/// Extract the BIP352 input key, enforcing the structure consensus enforces.
pub(crate) fn classify(
    index: usize,
    txin: &TxIn,
    spk: &Script,
) -> Result<Contribution, InputError> {
    let fail = |problem| Err(InputError { index, problem });
    let key = |key, is_taproot| {
        Contribution::Key(InputKey {
            index,
            key,
            is_taproot,
            knowledge: KeyKnowledge::None,
        })
    };
    let program = spk.as_bytes();

    if spk.is_p2tr() {
        if !txin.script_sig.is_empty() {
            return fail("a taproot spend cannot have a scriptSig");
        }
        let Ok(output_key) = XOnlyPublicKey::from_slice(&program[2..]) else {
            return fail("the taproot output key is not a valid point");
        };
        let stack = without_annex(txin);
        return match stack.as_slice() {
            [] => fail("the witness is missing"),
            [_signature] => Ok(key(output_key.public_key(Parity::Even), true)),
            [.., control] => match control.get(1..33) {
                None => fail("the taproot control block is too short"),
                Some(internal) if internal == NUMS_H => Ok(Contribution::Skipped),
                Some(_) => Ok(key(output_key.public_key(Parity::Even), true)),
            },
        };
    }

    let keyhash = if spk.is_p2wpkh() {
        if !txin.script_sig.is_empty() {
            return fail("a P2WPKH spend cannot have a scriptSig");
        }
        &program[2..22]
    } else if spk.is_p2sh() {
        // The wrapped form BIP352 reads is a scriptSig of exactly one 22-byte push.
        let script_sig = txin.script_sig.as_bytes();
        if script_sig.len() != 23 || script_sig[..3] != [0x16, 0x00, 0x14] {
            return Ok(Contribution::Skipped);
        }
        if hash160::Hash::hash(&script_sig[1..]).to_byte_array() != program[2..22] {
            return fail("the redeem script does not match the coin");
        }
        &txin.script_sig.as_bytes()[3..]
    } else if spk.is_p2pkh() {
        if !txin.witness.is_empty() {
            return fail("a P2PKH spend cannot have a witness");
        }
        // BIP352 takes the last 33 bytes that hash to the coin, so that a third
        // party cannot hide the key by re-arranging the scriptSig.
        let found = txin
            .script_sig
            .as_bytes()
            .windows(COMPRESSED)
            .rev()
            .find_map(|bytes| {
                (hash160::Hash::hash(bytes).to_byte_array() == program[3..23])
                    .then(|| PublicKey::from_slice(bytes).ok())
                    .flatten()
            });
        return Ok(found.map_or(Contribution::Skipped, |k| key(k, false)));
    } else {
        let future = spk.witness_version().is_some_and(|v| v.to_num() > 1);
        return Ok(if future {
            Contribution::UnknownSegwit
        } else {
            Contribution::Skipped
        });
    };

    // P2WPKH, bare or wrapped: consensus requires exactly [signature, public key].
    let (2, Some(pubkey)) = (txin.witness.len(), txin.witness.nth(1)) else {
        return fail("the witness is not a signature and a public key");
    };
    if hash160::Hash::hash(pubkey).to_byte_array() != keyhash {
        return fail("the public key in the witness does not match the coin");
    }
    if pubkey.len() != COMPRESSED {
        return Ok(Contribution::Skipped);
    }
    match PublicKey::from_slice(pubkey) {
        Ok(k) => Ok(key(k, false)),
        Err(_) => fail("the public key in the witness is not a valid point"),
    }
}

/// Witness stack items, minus a BIP341 annex.
fn without_annex(txin: &TxIn) -> Vec<&[u8]> {
    let mut stack: Vec<&[u8]> = txin.witness.iter().collect();
    if stack.len() >= 2
        && stack
            .last()
            .is_some_and(|last| last.first() == Some(&ANNEX_PREFIX))
    {
        stack.pop();
    }
    stack
}

/// Check the signature, or for a script path the commitment, behind an input key.
fn check_spend(
    secp: &Secp256k1<VerifyOnly>,
    sighashes: &mut SighashCache<&Transaction>,
    prevouts: &[TxOut],
    txin: &TxIn,
    key: InputKey,
) -> Result<Contribution, InputError> {
    let index = key.index;
    let coin = &prevouts[index];
    let bad_signature = InputError {
        index,
        problem: "the signature is not valid for this transaction",
    };

    let knowledge = if key.is_taproot {
        let stack = without_annex(txin);
        if stack.len() > 1 {
            check_script_path(secp, index, txin, &coin.script_pubkey)?;
            KeyKnowledge::None
        } else {
            // This signature is what stops a script-path spend that BIP352 skips
            // from being passed off as a key-path spend that it counts.
            let raw = stack[0];
            if raw.len() == 65 && raw[64] == TapSighashType::Default as u8 {
                return Err(bad_signature);
            }
            let signature =
                taproot::Signature::from_slice(raw).map_err(|_| bad_signature.clone())?;
            let annex = (txin.witness.len() > 1)
                .then(|| txin.witness.last())
                .flatten()
                .map(|a| Annex::new(a).expect("the prefix was checked"));
            let sighash = sighashes
                .taproot_signature_hash(
                    index,
                    &Prevouts::All(prevouts),
                    annex,
                    None,
                    signature.sighash_type,
                )
                .map_err(|_| bad_signature.clone())?;
            let (output_key, _) = key.key.x_only_public_key();
            secp.verify_schnorr(&signature.signature, &Message::from(sighash), &output_key)
                .map_err(|_| bad_signature)?;
            KeyKnowledge::Signature
        }
    } else {
        let parsed = if coin.script_pubkey.is_p2pkh() {
            // Signatures from before BIP66 need not be DER, and a scriptSig can be
            // laid out in many valid ways. The txid covers the scriptSig, so being
            // in a block settles it; the key is pinned by its hash either way.
            standard_p2pkh_signature(txin).and_then(|raw| ecdsa::Signature::from_slice(raw).ok())
        } else {
            // Every SegWit spend postdates BIP66, so its signature must be strict DER.
            let raw = txin.witness.nth(0).unwrap_or_default();
            let Some((&kind, der)) = raw.split_last() else {
                return Err(bad_signature);
            };
            let signature =
                secp256k1::ecdsa::Signature::from_der(der).map_err(|_| bad_signature.clone())?;
            // Odd sighash bytes are valid, but cannot be hashed here.
            EcdsaSighashType::from_standard(u32::from(kind))
                .ok()
                .map(|sighash_type| ecdsa::Signature {
                    signature,
                    sighash_type,
                })
        };
        match parsed {
            None => KeyKnowledge::HashOnly,
            Some(mut signature) => {
                let kind = signature.sighash_type;
                let message = if coin.script_pubkey.is_p2pkh() {
                    sighashes
                        .legacy_signature_hash(index, &coin.script_pubkey, kind.to_u32())
                        .map(Message::from)
                        .map_err(|_| bad_signature.clone())?
                } else {
                    let program = if coin.script_pubkey.is_p2wpkh() {
                        coin.script_pubkey.as_script()
                    } else {
                        Script::from_bytes(&txin.script_sig.as_bytes()[1..])
                    };
                    sighashes
                        .p2wpkh_signature_hash(index, program, coin.value, kind)
                        .map(Message::from)
                        .map_err(|_| bad_signature.clone())?
                };
                signature.signature.normalize_s();
                secp.verify_ecdsa(&message, &signature.signature, &key.key)
                    .map_err(|_| bad_signature)?;
                KeyKnowledge::Signature
            }
        }
    };
    Ok(Contribution::Key(InputKey { knowledge, ..key }))
}

/// The signature from a scriptSig of exactly `<signature> <compressed key>`.
fn standard_p2pkh_signature(txin: &TxIn) -> Option<&[u8]> {
    let mut pushes = txin.script_sig.instructions_minimal();
    let signature = pushes.next()?.ok()?.push_bytes()?;
    let key = pushes.next()?.ok()?.push_bytes()?;
    (pushes.next().is_none() && key.len() == COMPRESSED).then(|| signature.as_bytes())
}

/// Check that a script-path spend reveals an internal key and script that really
/// are committed to by the coin. Without this, anyone could claim the "nothing up
/// my sleeve" key that makes BIP352 skip an input.
fn check_script_path(
    secp: &Secp256k1<VerifyOnly>,
    index: usize,
    txin: &TxIn,
    spk: &Script,
) -> Result<(), InputError> {
    let fail = InputError {
        index,
        problem: "the revealed script is not committed to by the coin",
    };
    let stack = without_annex(txin);
    let [.., script, control] = stack.as_slice() else {
        return Err(fail);
    };
    let output_key = XOnlyPublicKey::from_slice(&spk.as_bytes()[2..]).map_err(|_| fail.clone())?;
    let control = ControlBlock::decode(control).map_err(|_| fail.clone())?;
    control
        .verify_taproot_commitment(secp, output_key, Script::from_bytes(script))
        .then_some(())
        .ok_or(fail)
}
