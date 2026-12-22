//! Chain data, and the checks that turn it into a [`CheckedTransaction`].
//!
//! [`TxEvidence`] can come from anyone, including the other side of a dispute.
//! Nothing in it is believed until [`CheckedTransaction::check`] has tied it to a
//! [`ChainAnchor`], which must come from a source the caller trusts.

use std::collections::HashMap;
use std::fmt;

use bdk_sp::bitcoin::block::Header;
use bdk_sp::bitcoin::consensus::encode::{deserialize, serialize_hex};
use bdk_sp::bitcoin::hashes::Hash;
use bdk_sp::bitcoin::secp256k1::{PublicKey, Scalar, Secp256k1};
use bdk_sp::bitcoin::{Amount, BlockHash, Network, Transaction, TxOut, Txid};
use bdk_sp::hashes::get_input_hash;
use bdk_sp::LexMin;
use serde::{Deserialize, Serialize};

use crate::inputs::{self, Contribution, InputError, InputKey, KeyKnowledge};
use crate::merkle;
use crate::network::{network_name, parse_network};

/// Everything needed to check one transaction offline, except whom to trust about
/// the best chain. This is the `evidence` object of the specification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TxEvidence {
    /// Network name, as in [`network_name`].
    pub network: String,
    /// The transaction, serialized with its witness, in hex.
    pub tx: String,
    /// Every transaction whose outputs are being spent, in hex. Witnesses are not
    /// needed and may be left out.
    pub parents: Vec<String>,
    /// Where the transaction was mined, if it was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block: Option<BlockEvidence>,
}

/// Proof that a transaction is in a particular block.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockEvidence {
    /// The 80-byte block header in hex.
    pub header: String,
    /// The block's height.
    pub height: u32,
    /// The transaction's position in the block.
    pub index: u32,
    /// Merkle branch from the transaction to the root, in the byte order that
    /// explorers and Bitcoin Core display.
    pub branch: Vec<String>,
}

impl TxEvidence {
    /// Build evidence from raw transactions, dropping the parents' witnesses.
    pub fn new(
        network: Network,
        tx: &Transaction,
        parents: &[Transaction],
        block: Option<BlockEvidence>,
    ) -> Self {
        let stripped = |parent: &Transaction| {
            let mut parent = parent.clone();
            for txin in &mut parent.input {
                txin.witness.clear();
            }
            serialize_hex(&parent)
        };
        TxEvidence {
            network: network_name(network).into(),
            tx: serialize_hex(tx),
            parents: parents.iter().map(stripped).collect(),
            block,
        }
    }
}

/// What the caller's own node or server says about the block at one height.
///
/// This is the root of trust for "it happened on chain". Take it from a source you
/// chose, never from whoever sent you the receipt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainAnchor {
    /// Which chain this describes.
    pub network: Network,
    /// The height in question.
    pub height: u32,
    /// Hash of the best chain's block at that height.
    pub block_hash: BlockHash,
    /// Height of the best chain's tip.
    pub tip_height: u32,
}

/// Where a transaction sits in the best chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inclusion {
    /// Height of the block containing the transaction.
    pub height: u32,
    /// That block's hash.
    pub block_hash: BlockHash,
    /// That block's timestamp, in Unix seconds.
    pub block_time: u32,
    /// 1 for a transaction in the tip.
    pub confirmations: u32,
}

/// Why no silent payment can exist in a transaction, whatever the code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotPayable {
    /// Silent payments only ever go to taproot outputs.
    NoTaprootOutputs,
    /// BIP352 skips transactions that spend SegWit versions above 1.
    UnknownSegwitInput,
    /// No input is of a kind BIP352 can use.
    NoEligibleInputs,
    /// The input public keys add up to nothing.
    InputKeysCancel,
}

impl NotPayable {
    /// One sentence for people.
    pub fn explain(self) -> &'static str {
        match self {
            Self::NoTaprootOutputs => {
                "it has no taproot output, and silent payments use no other kind"
            }
            Self::UnknownSegwitInput => {
                "it spends an output of a future SegWit version, which BIP352 skips"
            }
            Self::NoEligibleInputs => {
                "none of its inputs is of a kind that can make a silent payment"
            }
            Self::InputKeysCancel => "its input public keys cancel out, so no shared secret exists",
        }
    }
}

/// The public half of the BIP352 shared secret.
#[derive(Clone, Debug)]
pub(crate) struct SharedInputs {
    pub keys: Vec<InputKey>,
    pub input_hash: Scalar,
    /// `input_hash · A`, where `A` is the sum of the input keys.
    pub tweak_point: PublicKey,
}

/// A transaction whose inputs are authentic, and whose place in the chain is known.
///
/// There is no way to build one except [`CheckedTransaction::check`], and every
/// operation in this crate asks for one. Callers cannot forget the checks.
#[derive(Clone, Debug)]
pub struct CheckedTransaction {
    network: Network,
    txid: Txid,
    tx: Transaction,
    shared: Result<SharedInputs, NotPayable>,
    inclusion: Option<Inclusion>,
}

impl CheckedTransaction {
    /// Check `evidence`, and place it in the chain that `anchor` describes.
    ///
    /// Without an anchor, or without block evidence, the transaction counts as
    /// unconfirmed. Evidence that contradicts itself or the anchor is an error.
    pub fn check(
        evidence: &TxEvidence,
        anchor: Option<&ChainAnchor>,
    ) -> Result<Self, EvidenceError> {
        let network = parse_network(&evidence.network)
            .ok_or_else(|| EvidenceError::Malformed("unknown network".into()))?;
        let tx = decode_tx(&evidence.tx, "transaction")?;
        // Two 32-byte hashes of a merkle tree can read as a transaction. A real one
        // this short is non-standard, and has no room for a taproot output.
        if tx.base_size() == 64 {
            return Err(EvidenceError::Malformed(
                "a 64-byte transaction cannot be told apart from a merkle tree node".into(),
            ));
        }
        // Bitcoin Core's CheckTransaction: no transaction in a block pays out more
        // than all the bitcoin there will ever be. This also bounds every sum below.
        let max = Amount::MAX_MONEY.to_sat();
        tx.output
            .iter()
            .try_fold(0u64, |total, out| {
                total
                    .checked_add(out.value.to_sat())
                    .filter(|total| *total <= max)
            })
            .ok_or_else(|| {
                EvidenceError::Malformed("the outputs pay more than 21 million bitcoin".into())
            })?;
        let txid = tx.compute_txid();

        let shared = if let Some(reason) = no_taproot(&tx) {
            // Then no input can change the answer, so none is looked at. This also
            // spares old transactions, made under older rules, from checks that
            // assume current ones.
            Err(reason)
        } else if tx.is_coinbase() {
            // A coinbase spends nothing, so there is no key to share a secret with.
            Err(NotPayable::NoEligibleInputs)
        } else {
            let prevouts = spent_outputs(&tx, &evidence.parents)?;
            let contributions = inputs::authenticate(&tx, &prevouts)?;
            shared_inputs(&tx, &contributions)
        };

        let inclusion = match (&evidence.block, anchor) {
            (Some(block), Some(anchor)) => Some(locate(network, txid, block, anchor)?),
            _ => None,
        };
        Ok(CheckedTransaction {
            network,
            txid,
            tx,
            shared,
            inclusion,
        })
    }

    /// The network the transaction belongs to.
    pub fn network(&self) -> Network {
        self.network
    }

    /// The transaction id, computed from the bytes.
    pub fn txid(&self) -> Txid {
        self.txid
    }

    /// The transaction itself.
    pub fn transaction(&self) -> &Transaction {
        &self.tx
    }

    /// The block, or `None` while unconfirmed.
    pub fn inclusion(&self) -> Option<Inclusion> {
        self.inclusion
    }

    /// Why nothing in this transaction can be a silent payment, if so.
    pub fn not_payable(&self) -> Option<NotPayable> {
        self.shared.as_ref().err().copied()
    }

    /// The inputs that feed the shared secret. Empty if [`Self::not_payable`].
    pub fn input_keys(&self) -> &[InputKey] {
        self.shared.as_ref().map_or(&[], |s| &s.keys)
    }

    /// Inputs whose key nobody has been shown to know. Issuing a receipt for such a
    /// transaction can expose a different payment.
    pub fn unproven_inputs(&self) -> Vec<usize> {
        self.input_keys()
            .iter()
            .filter(|input| match input.knowledge {
                KeyKnowledge::Signature => false,
                // Consensus checked the signature, whatever its encoding.
                KeyKnowledge::HashOnly => self.inclusion.is_none(),
                KeyKnowledge::None => true,
            })
            .map(|input| input.index)
            .collect()
    }

    pub(crate) fn shared(&self) -> Result<&SharedInputs, NotPayable> {
        self.shared.as_ref().map_err(|reason| *reason)
    }
}

fn decode_tx(hex_str: &str, what: &str) -> Result<Transaction, EvidenceError> {
    let malformed = |e: String| EvidenceError::Malformed(format!("{what}: {e}"));
    let bytes = hex::decode(hex_str).map_err(|e| malformed(e.to_string()))?;
    let tx: Transaction = deserialize(&bytes).map_err(|e| malformed(e.to_string()))?;
    if tx.input.is_empty() || tx.output.is_empty() {
        return Err(malformed("no inputs or no outputs".into()));
    }
    Ok(tx)
}

/// Look every spent coin up in the parent that hashes to the id the input names.
fn spent_outputs(tx: &Transaction, parents: &[String]) -> Result<Vec<TxOut>, EvidenceError> {
    let mut by_id = HashMap::new();
    for parent in parents {
        let parent = decode_tx(parent, "parent transaction")?;
        by_id.insert(parent.compute_txid(), parent);
    }
    tx.input
        .iter()
        .enumerate()
        .map(|(index, txin)| {
            let coin = txin.previous_output;
            let parent = by_id.get(&coin.txid).ok_or(EvidenceError::MissingParent {
                index,
                txid: coin.txid,
            })?;
            parent
                .output
                .get(coin.vout as usize)
                .cloned()
                .ok_or(EvidenceError::NoSuchOutput { index })
        })
        .collect()
}

fn no_taproot(tx: &Transaction) -> Option<NotPayable> {
    let has_taproot = tx.output.iter().any(|o| o.script_pubkey.is_p2tr());
    (!has_taproot).then_some(NotPayable::NoTaprootOutputs)
}

pub(crate) fn shared_inputs(
    tx: &Transaction,
    contributions: &[Contribution],
) -> Result<SharedInputs, NotPayable> {
    if let Some(reason) = no_taproot(tx) {
        return Err(reason);
    }
    if contributions.contains(&Contribution::UnknownSegwit) {
        return Err(NotPayable::UnknownSegwitInput);
    }
    let keys: Vec<InputKey> = contributions
        .iter()
        .filter_map(|c| match c {
            Contribution::Key(key) => Some(*key),
            _ => None,
        })
        .collect();
    if keys.is_empty() {
        return Err(NotPayable::NoEligibleInputs);
    }
    let points: Vec<&PublicKey> = keys.iter().map(|k| &k.key).collect();
    let sum = PublicKey::combine_keys(&points).map_err(|_| NotPayable::InputKeysCancel)?;

    let mut smallest = LexMin::default();
    for txin in &tx.input {
        smallest.update(&txin.previous_output);
    }
    let smallest = smallest.bytes().expect("the transaction has inputs");
    let input_hash = get_input_hash(&smallest, &sum);
    let tweak_point = sum
        .mul_tweak(&Secp256k1::verification_only(), &input_hash)
        .expect("a hash is a nonzero scalar");
    Ok(SharedInputs {
        keys,
        input_hash,
        tweak_point,
    })
}

/// Tie the transaction to the block the caller's own source reports.
fn locate(
    network: Network,
    txid: Txid,
    block: &BlockEvidence,
    anchor: &ChainAnchor,
) -> Result<Inclusion, EvidenceError> {
    if anchor.network != network {
        return Err(EvidenceError::WrongNetwork {
            evidence: network_name(network),
            anchor: network_name(anchor.network),
        });
    }
    let malformed = |e: &str| EvidenceError::MalformedBlock(e.to_string());
    let bytes = hex::decode(&block.header).map_err(|_| malformed("header is not hex"))?;
    let header: Header = deserialize(&bytes).map_err(|_| malformed("not a block header"))?;
    let branch = block
        .branch
        .iter()
        .map(|h| h.parse::<Txid>().map(|h| h.to_byte_array()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| malformed("bad hash in the merkle branch"))?;

    if merkle::root(txid.to_byte_array(), block.index, &branch)
        != Some(header.merkle_root.to_byte_array())
    {
        return Err(EvidenceError::NotInBlock);
    }
    let block_hash = header.block_hash();
    if block.height != anchor.height || block_hash != anchor.block_hash {
        return Err(EvidenceError::NotInBestChain {
            height: block.height,
            block_hash,
        });
    }
    let confirmations = anchor
        .tip_height
        .checked_sub(anchor.height)
        .and_then(|depth| depth.checked_add(1))
        .ok_or_else(|| malformed("the block is above the chain tip"))?;
    Ok(Inclusion {
        height: block.height,
        block_hash,
        block_time: header.time,
        confirmations,
    })
}

/// Why chain data was rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvidenceError {
    /// The data does not parse.
    Malformed(String),
    /// The block evidence does not parse, or names a block above the chain tip.
    MalformedBlock(String),
    /// A parent transaction is missing, or was altered so that its id changed.
    MissingParent {
        /// Position of the input spending it.
        index: usize,
        /// The parent's id.
        txid: Txid,
    },
    /// The parent has no output with the number being spent.
    NoSuchOutput {
        /// Position of the input spending it.
        index: usize,
    },
    /// An input contradicts the coin it spends.
    Input(InputError),
    /// The merkle proof does not lead from the transaction to the block.
    NotInBlock,
    /// The block is not the one the caller's source has at that height.
    NotInBestChain {
        /// The height claimed.
        height: u32,
        /// The block claimed.
        block_hash: BlockHash,
    },
    /// The anchor describes another chain.
    WrongNetwork {
        /// Network named by the evidence.
        evidence: &'static str,
        /// Network named by the anchor.
        anchor: &'static str,
    },
}

impl EvidenceError {
    /// The name of the check that failed, as used in reports.
    pub fn step(&self) -> &'static str {
        match self {
            Self::Malformed(_) => "read_transaction",
            Self::MissingParent { .. } | Self::NoSuchOutput { .. } | Self::Input(_) => {
                "authenticate_inputs"
            }
            Self::MalformedBlock(_)
            | Self::NotInBlock
            | Self::NotInBestChain { .. }
            | Self::WrongNetwork { .. } => "check_block",
        }
    }
}

impl From<InputError> for EvidenceError {
    fn from(e: InputError) -> Self {
        Self::Input(e)
    }
}

impl fmt::Display for EvidenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(e) => write!(f, "{e}"),
            Self::MalformedBlock(e) => write!(f, "block evidence: {e}"),
            Self::MissingParent { index, txid } => write!(
                f,
                "input {index} spends {txid}, but no transaction with that id was supplied"
            ),
            Self::NoSuchOutput { index } => {
                write!(f, "input {index} spends an output its parent does not have")
            }
            Self::Input(e) => write!(f, "{e}"),
            Self::NotInBlock => write!(
                f,
                "the merkle proof does not place the transaction in the block"
            ),
            Self::NotInBestChain { height, block_hash } => write!(
                f,
                "block {block_hash} is not in the best chain at height {height}"
            ),
            Self::WrongNetwork { evidence, anchor } => {
                write!(
                    f,
                    "the transaction is on {evidence}, but the chain source is {anchor}"
                )
            }
        }
    }
}

impl std::error::Error for EvidenceError {}
