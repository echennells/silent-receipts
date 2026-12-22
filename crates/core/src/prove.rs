//! Issuing receipts.

use std::fmt;

use bdk_sp::bitcoin::key::{Keypair, TapTweak};
use bdk_sp::bitcoin::secp256k1::{Message, Parity, PublicKey, Scalar, Secp256k1, SecretKey};
use bdk_sp::bitcoin::Network;
use bdk_sp::encoding::SilentPaymentCode;

use crate::dleq;
use crate::evidence::{CheckedTransaction, NotPayable, SharedInputs};
use crate::inputs::InputKey;
use crate::network::{code_fits, network_name};
use crate::ots::OtsProof;
use crate::payments::{self, Payment};
use crate::receipt::{
    check_verifier_name, ownership_digest, Claim, Prover, Receipt, ReceiptOutput, Statement,
    VERSION,
};

/// The keys behind a silent payment code.
///
/// A watch-only wallet or scanning service has the spend key only in public form.
/// It can issue receipts, but not ownership proofs.
#[derive(Clone)]
pub struct ReceiverKeys {
    scan: SecretKey,
    spend_public: PublicKey,
    spend_secret: Option<SecretKey>,
}

impl ReceiverKeys {
    /// Both secret keys.
    pub fn new(scan: SecretKey, spend: SecretKey) -> Self {
        let spend_public = spend.public_key(&Secp256k1::new());
        ReceiverKeys {
            scan,
            spend_public,
            spend_secret: Some(spend),
        }
    }

    /// The scan key, and the spend key in public form only.
    pub fn watch_only(scan: SecretKey, spend: PublicKey) -> Self {
        ReceiverKeys {
            scan,
            spend_public: spend,
            spend_secret: None,
        }
    }

    /// The silent payment code for these keys.
    pub fn code(&self, network: Network) -> SilentPaymentCode {
        let scan = self.scan.public_key(&Secp256k1::new());
        SilentPaymentCode::new_v0(scan, self.spend_public, network)
    }

    /// The outputs of `tx` paid to these keys' code, as a wallet sees them. With the
    /// secret spend key, each comes with the key that spends it.
    pub fn payments(&self, tx: &CheckedTransaction) -> Vec<OwnedOutput> {
        let Ok(shared) = tx.shared() else {
            return vec![];
        };
        let secret = dleq::multiply(&shared.tweak_point, &self.scan);
        payments::find(tx.transaction(), &self.spend_public, &secret)
            .into_iter()
            .map(|p| OwnedOutput {
                vout: p.vout,
                k: p.k,
                amount_sats: p.amount_sats,
                key: self
                    .spend_secret
                    .and_then(|s| s.add_tweak(&Scalar::from(p.tweak)).ok()),
            })
            .collect()
    }
}

/// An output paid to the receiver.
#[derive(Clone)]
pub struct OwnedOutput {
    /// Output number.
    pub vout: u32,
    /// BIP352 output counter.
    pub k: u32,
    /// Its value.
    pub amount_sats: u64,
    /// The key that spends it, if the spend key is known. Use it for a taproot key-path
    /// spend with no further tweak.
    pub key: Option<SecretKey>,
}

impl fmt::Debug for OwnedOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnedOutput")
            .field("vout", &self.vout)
            .field("k", &self.k)
            .field("amount_sats", &self.amount_sats)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for ReceiverKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReceiverKeys")
            .field("spend_public", &self.spend_public)
            .finish_non_exhaustive()
    }
}

/// Choices for issuing a receipt.
///
/// The `allow_*` switches are off by default. Each one waives a check that protects
/// the *prover*.
#[derive(Clone, Copy, Debug)]
pub struct ProveOptions<'a> {
    /// Whom the receipt is issued to. Anyone can check it, but nobody can change the name.
    pub verifier: &'a str,
    /// Fresh randomness. It hardens the proofs against side channels. The proofs stay
    /// sound and the keys stay safe if it is predictable.
    pub aux_rand: [u8; 32],
    /// OpenTimestamps proof for the code, to include in the receipt.
    pub timestamp: Option<&'a [u8]>,
    /// Sign with each output's own key, to show that the receiver can spend it.
    /// Only for [`prove_received`].
    pub ownership: bool,
    /// Issue a receipt for a transaction that is not in a block. An unconfirmed
    /// transaction may be invented to extract the secret of a real one, so allow this
    /// only for one your own node or wallet has accepted.
    pub allow_unconfirmed: bool,
    /// Issue a receipt although some input key is not known to belong to anyone.
    /// See [`CheckedTransaction::unproven_inputs`].
    pub allow_unproven_inputs: bool,
    /// As the sender, state that a transaction did *not* pay a code. A hostile code
    /// can be built to reveal whether the transaction paid somebody else.
    pub allow_sender_denial: bool,
}

impl<'a> ProveOptions<'a> {
    /// The safe defaults.
    pub fn new(verifier: &'a str, aux_rand: [u8; 32]) -> Self {
        ProveOptions {
            verifier,
            aux_rand,
            timestamp: None,
            ownership: false,
            allow_unconfirmed: false,
            allow_unproven_inputs: false,
            allow_sender_denial: false,
        }
    }
}

/// As the receiver: state what `tx` paid to the code of `keys`.
///
/// The claim is whatever is true. If a silent payment is impossible in `tx`, the
/// receipt says so and discloses nothing.
pub fn prove_received(
    keys: &ReceiverKeys,
    tx: &CheckedTransaction,
    options: &ProveOptions,
) -> Result<Receipt, ProveError> {
    let code = keys.code(tx.network());
    let draft = Draft::new(Prover::Receiver, &code, tx, options)?;
    if options.ownership && keys.spend_secret.is_none() {
        return Err(ProveError::SpendKeyNeeded);
    }
    let shared = match tx.shared() {
        Err(reason) => return Ok(draft.not_payable(reason)),
        Ok(shared) => shared,
    };
    draft.check_disclosure_is_safe()?;

    let secret = dleq::multiply(&shared.tweak_point, &keys.scan);
    let payments = payments::find(tx.transaction(), &code.spend, &secret);
    let digest = draft.statement(claim_for(&payments)).digest();
    let (_, proof) = dleq::prove(
        &keys.scan,
        &shared.tweak_point,
        &options.aux_rand,
        Some(&digest),
    )
    .ok_or(ProveError::Unlucky)?;
    let sign = keys.spend_secret.filter(|_| options.ownership);
    let outputs = payments
        .iter()
        .map(|payment| {
            let spend_sig = sign
                .map(|spend| sign_ownership(&spend, payment, &digest, &options.aux_rand))
                .transpose()?;
            Ok(ReceiptOutput {
                spend_sig,
                ..plain_output(payment)
            })
        })
        .collect::<Result<_, ProveError>>()?;
    Ok(draft.finish(claim_for(&payments), &secret, &proof, outputs))
}

/// As the sender: state what `tx` paid to `code`.
///
/// `input_keys` must hold the secret key of every input that BIP352 counts, in any
/// order. For taproot, either the output key or an untweaked BIP86 key will do.
pub fn prove_sent(
    input_keys: &[SecretKey],
    code: &SilentPaymentCode,
    tx: &CheckedTransaction,
    options: &ProveOptions,
) -> Result<Receipt, ProveError> {
    if options.ownership {
        return Err(ProveError::SpendKeyNeeded);
    }
    let draft = Draft::new(Prover::Sender, code, tx, options)?;
    let shared = match tx.shared() {
        Err(reason) => return Ok(draft.not_payable(reason)),
        Ok(shared) => shared,
    };
    draft.check_disclosure_is_safe()?;

    let sender_secret = combined_secret(input_keys, shared)?;
    let secret = dleq::multiply(&code.scan, &sender_secret);
    let payments = payments::find(tx.transaction(), &code.spend, &secret);
    let claim = claim_for(&payments);
    if claim == Claim::NotPaid && !options.allow_sender_denial {
        return Err(ProveError::SenderDenial);
    }
    let digest = draft.statement(claim).digest();
    let (_, proof) = dleq::prove(&sender_secret, &code.scan, &options.aux_rand, Some(&digest))
        .ok_or(ProveError::Unlucky)?;
    let outputs = payments.iter().map(plain_output).collect();
    Ok(draft.finish(claim, &secret, &proof, outputs))
}

/// The shared secret from a BIP375 ECDH share.
///
/// BIP375 stores `a·B_scan`, without the input hash that BIP352 and these receipts
/// multiply in. `share` must be the global share, or the sum of the input shares.
/// The two forms disclose exactly as much as each other: the input hash is public.
pub fn secret_from_bip375_share(
    share: &PublicKey,
    tx: &CheckedTransaction,
) -> Result<PublicKey, NotPayable> {
    let shared = tx.shared()?;
    Ok(share
        .mul_tweak(&Secp256k1::verification_only(), &shared.input_hash)
        .expect("a hash is a nonzero scalar"))
}

/// `input_hash · (sum of the input secret keys)`: the discrete log of the tweak point.
pub(crate) fn combined_secret(
    input_keys: &[SecretKey],
    shared: &SharedInputs,
) -> Result<SecretKey, ProveError> {
    let mut sum: Option<SecretKey> = None;
    for input in &shared.keys {
        let secret = input_keys
            .iter()
            .find_map(|secret| matching_secret(secret, input))
            .ok_or(ProveError::MissingInputKey(input.index))?;
        sum = match sum {
            None => Some(secret),
            // A running total of exactly zero restarts from the next key.
            Some(total) => total.add_tweak(&Scalar::from(secret)).ok(),
        };
    }
    sum.ok_or(ProveError::Unlucky)?
        .mul_tweak(&shared.input_hash)
        .map_err(|_| ProveError::Unlucky)
}

/// The secret for exactly the point BIP352 adds up, if `secret` belongs to this input.
fn matching_secret(secret: &SecretKey, input: &InputKey) -> Option<SecretKey> {
    let secp = Secp256k1::new();
    if !input.is_taproot {
        return (secret.public_key(&secp) == input.key).then_some(*secret);
    }
    let pair = Keypair::from_secret_key(&secp, secret);
    let bip86 = pair.tap_tweak(&secp, None).to_keypair();
    [pair, bip86].into_iter().find_map(|pair| {
        let (xonly, parity) = pair.x_only_public_key();
        if xonly != input.key.x_only_public_key().0 {
            return None;
        }
        let secret = pair.secret_key();
        Some(if parity == Parity::Odd {
            secret.negate()
        } else {
            secret
        })
    })
}

fn claim_for(payments: &[Payment]) -> Claim {
    if payments.is_empty() {
        Claim::NotPaid
    } else {
        Claim::Paid
    }
}

fn plain_output(payment: &Payment) -> ReceiptOutput {
    let Payment {
        vout,
        k,
        amount_sats,
        ..
    } = *payment;
    ReceiptOutput {
        vout,
        k,
        amount_sats,
        spend_sig: None,
    }
}

fn sign_ownership(
    spend: &SecretKey,
    payment: &Payment,
    statement: &[u8; 32],
    aux_rand: &[u8; 32],
) -> Result<String, ProveError> {
    let secp = Secp256k1::new();
    let key = spend
        .add_tweak(&Scalar::from(payment.tweak))
        .map_err(|_| ProveError::Unlucky)?;
    let message = Message::from_digest(ownership_digest(statement, payment.vout));
    let pair = Keypair::from_secret_key(&secp, &key);
    Ok(secp
        .sign_schnorr_with_aux_rand(&message, &pair, aux_rand)
        .to_string())
}

/// The parts of a receipt that are known before any secret is touched.
struct Draft<'a> {
    prover: Prover,
    address: String,
    tx: &'a CheckedTransaction,
    options: &'a ProveOptions<'a>,
}

impl<'a> Draft<'a> {
    fn new(
        prover: Prover,
        code: &SilentPaymentCode,
        tx: &'a CheckedTransaction,
        options: &'a ProveOptions<'a>,
    ) -> Result<Self, ProveError> {
        check_verifier_name(options.verifier).map_err(ProveError::VerifierName)?;
        if !code_fits(code.network, tx.network()) {
            return Err(ProveError::WrongNetwork);
        }
        let address = code.to_string();
        if let Some(bytes) = options.timestamp {
            let proof = OtsProof::parse(bytes).map_err(|e| ProveError::Timestamp(e.to_string()))?;
            if !proof.commits_to(&address) {
                return Err(ProveError::Timestamp(
                    "it is for something other than this code".into(),
                ));
            }
        }
        Ok(Draft {
            prover,
            address,
            tx,
            options,
        })
    }

    /// Refuse the two situations in which a receipt gives away more than it says.
    fn check_disclosure_is_safe(&self) -> Result<(), ProveError> {
        if self.tx.inclusion().is_none() && !self.options.allow_unconfirmed {
            return Err(ProveError::Unconfirmed);
        }
        match self.tx.unproven_inputs() {
            inputs if inputs.is_empty() || self.options.allow_unproven_inputs => Ok(()),
            inputs => Err(ProveError::UnprovenInputs(inputs)),
        }
    }

    fn statement(&self, claim: Claim) -> Statement<'_> {
        Statement {
            network: self.tx.network(),
            prover: self.prover,
            claim,
            txid: self.tx.txid(),
            address: &self.address,
            verifier: self.options.verifier,
        }
    }

    fn blank(self, claim: Claim) -> Receipt {
        Receipt {
            version: VERSION.into(),
            network: network_name(self.tx.network()).into(),
            prover: self.prover,
            address: self.address,
            txid: self.tx.txid().to_string(),
            verifier: self.options.verifier.into(),
            claim,
            shared_secret: None,
            dleq_proof: None,
            not_payable: None,
            outputs: vec![],
            timestamp: self.options.timestamp.map(hex::encode),
        }
    }

    fn not_payable(self, reason: NotPayable) -> Receipt {
        Receipt {
            not_payable: Some(reason),
            ..self.blank(Claim::NotPaid)
        }
    }

    fn finish(
        self,
        claim: Claim,
        secret: &PublicKey,
        proof: &[u8; 64],
        outputs: Vec<ReceiptOutput>,
    ) -> Receipt {
        Receipt {
            shared_secret: Some(hex::encode(secret.serialize())),
            dleq_proof: Some(hex::encode(proof)),
            outputs,
            ..self.blank(claim)
        }
    }
}

/// Why no receipt was issued.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProveError {
    /// The verifier's name is unusable.
    VerifierName(&'static str),
    /// The code belongs to another network than the transaction.
    WrongNetwork,
    /// The timestamp does not parse, or stamps something else.
    Timestamp(String),
    /// The transaction is not in a block. See [`ProveOptions::allow_unconfirmed`].
    Unconfirmed,
    /// These inputs do not show that anyone knows their key. See
    /// [`ProveOptions::allow_unproven_inputs`].
    UnprovenInputs(Vec<usize>),
    /// The sender's transaction does not pay the code. See
    /// [`ProveOptions::allow_sender_denial`].
    SenderDenial,
    /// No key was supplied for this input.
    MissingInputKey(usize),
    /// An ownership proof needs the receiver's secret spend key.
    SpendKeyNeeded,
    /// An event with probability around 2^-128. Try again with other randomness.
    Unlucky,
}

impl fmt::Display for ProveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::VerifierName(e) => write!(f, "{e}"),
            Self::WrongNetwork => {
                write!(f, "the code and the transaction are on different networks")
            }
            Self::Timestamp(e) => write!(f, "timestamp: {e}"),
            Self::Unconfirmed => write!(
                f,
                "the transaction is not in a block. Whoever invented it could use your receipt to \
                 uncover one of your other payments"
            ),
            Self::UnprovenInputs(inputs) => write!(
                f,
                "input(s) {inputs:?} are taproot script-path spends, so nothing shows that anyone \
                 knows their key. Whoever chose that key could use your receipt to uncover one of \
                 your other payments"
            ),
            Self::SenderDenial => write!(
                f,
                "the transaction does not pay this code. Proving that is possible, but if the code \
                 is a trap your receipt would show whether you paid someone else"
            ),
            Self::MissingInputKey(index) => write!(f, "no key was supplied for input {index}"),
            Self::SpendKeyNeeded => write!(f, "an ownership proof needs the receiver's spend key"),
            Self::Unlucky => write!(f, "try again with other randomness"),
        }
    }
}

impl std::error::Error for ProveError {}
