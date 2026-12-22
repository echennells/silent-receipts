//! Chain data for `silent-receipts`, from an Esplora server or from Bitcoin Core.
//!
//! [`ChainSource::evidence`] gathers what a receipt needs, from anyone: it is checked
//! later. [`ChainSource::anchor`] is different: it is what the caller *trusts* about
//! the best chain, so take it from a source you chose.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod esplora;
mod node;
mod transport;

use std::fmt;

use silent_receipts::bitcoin::block::Header;
use silent_receipts::bitcoin::consensus::encode::{deserialize, serialize_hex};
use silent_receipts::bitcoin::hashes::{sha256d, Hash};
use silent_receipts::bitcoin::{BlockHash, Network, Transaction, Txid};
use silent_receipts::{BlockEvidence, ChainAnchor, TxEvidence};

pub use esplora::Esplora;
pub use node::{Node, NodeAuth};
#[cfg(feature = "http")]
pub use transport::HttpTransport;
pub use transport::{Response, Transport};

/// Where a transaction is, according to a chain source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxStatus {
    /// The source has never heard of it.
    Unknown,
    /// Waiting in the mempool.
    Unconfirmed,
    /// In the best chain.
    Confirmed {
        /// Block height.
        height: u32,
        /// Block hash.
        block_hash: BlockHash,
    },
}

/// A server that knows the chain.
pub trait ChainSource {
    /// The chain it serves.
    fn network(&self) -> Network;

    /// A short description for people, such as the server's address. Never contains
    /// credentials.
    fn describe(&self) -> String;

    /// The transaction, if known.
    fn transaction(&self, txid: &Txid) -> Result<Option<Transaction>, ChainError>;

    /// Where the transaction is.
    fn status(&self, txid: &Txid) -> Result<TxStatus, ChainError>;

    /// Hash of the best chain's block at `height`.
    fn block_hash(&self, height: u32) -> Result<BlockHash, ChainError>;

    /// Height of the best chain's tip.
    fn tip_height(&self) -> Result<u32, ChainError>;

    /// The header of block `hash`.
    fn header(&self, hash: &BlockHash) -> Result<Header, ChainError>;

    /// Ids of every transaction in block `hash`, in order.
    fn block_txids(&self, hash: &BlockHash) -> Result<Vec<Txid>, ChainError>;

    /// The parents of `tx`, if the source can find them by id alone.
    fn parents(&self, tx: &Transaction) -> Result<Vec<Transaction>, ChainError> {
        let mut ids: Vec<Txid> = tx.input.iter().map(|i| i.previous_output.txid).collect();
        ids.sort_unstable();
        ids.dedup();
        ids.iter()
            .map(|id| {
                self.transaction(id)?
                    .ok_or(ChainError::NotFound(format!("transaction {id}")))
            })
            .collect()
    }

    /// Submit a transaction to the network.
    fn broadcast(&self, tx: &Transaction) -> Result<Txid, ChainError>;

    /// Everything needed to check `txid` offline. `None` if the source does not know it.
    fn evidence(&self, txid: &Txid) -> Result<Option<TxEvidence>, ChainError> {
        let Some(tx) = self.transaction(txid)? else {
            return Ok(None);
        };
        if tx.compute_txid() != *txid {
            return Err(ChainError::Malformed(format!(
                "the source served another transaction for {txid}"
            )));
        }
        let parents = if tx.is_coinbase() {
            vec![]
        } else {
            self.parents(&tx)?
        };
        let block = match self.status(txid)? {
            TxStatus::Confirmed { height, block_hash } => {
                Some(self.block_evidence(txid, height, &block_hash)?)
            }
            _ => None,
        };
        Ok(Some(TxEvidence::new(self.network(), &tx, &parents, block)))
    }

    /// Header and merkle branch for a transaction in block `hash`.
    fn block_evidence(
        &self,
        txid: &Txid,
        height: u32,
        hash: &BlockHash,
    ) -> Result<BlockEvidence, ChainError> {
        let header = self.header(hash)?;
        let txids = self.block_txids(hash)?;
        let index = txids
            .iter()
            .position(|t| t == txid)
            .ok_or_else(|| ChainError::Malformed(format!("block {hash} does not list {txid}")))?;
        let branch = merkle_branch(&txids, index);
        Ok(BlockEvidence {
            header: serialize_hex(&header),
            height,
            index: index as u32,
            branch: branch
                .iter()
                .map(|h| Txid::from_byte_array(*h).to_string())
                .collect(),
        })
    }

    /// The caller's trusted view of the block at `height`.
    fn anchor(&self, height: u32) -> Result<ChainAnchor, ChainError> {
        let tip_height = self.tip_height()?;
        if height > tip_height {
            return Err(ChainError::NotFound(format!(
                "a block at height {height}: the best chain ends at {tip_height}"
            )));
        }
        let block_hash = self.block_hash(height)?;
        Ok(ChainAnchor {
            network: self.network(),
            height,
            block_hash,
            tip_height,
        })
    }

    /// The header of the best chain's block at `height`.
    fn header_at(&self, height: u32) -> Result<Header, ChainError> {
        let hash = self.block_hash(height)?;
        let header = self.header(&hash)?;
        if header.block_hash() != hash {
            return Err(ChainError::Malformed(format!(
                "the header served for block {hash} is another block's"
            )));
        }
        Ok(header)
    }
}

/// The merkle branch for leaf `index`, from leaf to root, in internal byte order.
pub fn merkle_branch(txids: &[Txid], index: usize) -> Vec<[u8; 32]> {
    let mut level: Vec<[u8; 32]> = txids.iter().map(|t| t.to_byte_array()).collect();
    let mut at = index;
    let mut branch = vec![];
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            level.push(*level.last().expect("not empty"));
        }
        branch.push(level[at ^ 1]);
        level = level
            .chunks(2)
            .map(|pair| sha256d::Hash::hash(&pair.concat()).to_byte_array())
            .collect();
        at /= 2;
    }
    branch
}

/// Why a chain source could not answer.
#[derive(Debug)]
pub enum ChainError {
    /// The server could not be reached, or the connection failed.
    Transport(String),
    /// The server answered with an error.
    Server {
        /// HTTP status.
        status: u16,
        /// The start of its message.
        message: String,
    },
    /// The server does not have it.
    NotFound(String),
    /// The answer does not make sense.
    Malformed(String),
}

impl fmt::Display for ChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(e) => write!(f, "cannot reach the chain source: {e}"),
            Self::Server { status, message } => {
                write!(f, "the chain source answered {status}: {message}")
            }
            Self::NotFound(what) => write!(f, "the chain source does not have {what}"),
            Self::Malformed(e) => write!(f, "unexpected answer from the chain source: {e}"),
        }
    }
}

impl std::error::Error for ChainError {}

pub(crate) fn parse_tx(hex_str: &str) -> Result<Transaction, ChainError> {
    let bytes = hex::decode(hex_str.trim())
        .map_err(|_| ChainError::Malformed("transaction is not hex".into()))?;
    deserialize(&bytes).map_err(|_| ChainError::Malformed("not a transaction".into()))
}

pub(crate) fn parse_header(hex_str: &str) -> Result<Header, ChainError> {
    let bytes = hex::decode(hex_str.trim())
        .map_err(|_| ChainError::Malformed("header is not hex".into()))?;
    deserialize(&bytes).map_err(|_| ChainError::Malformed("not a block header".into()))
}

/// Keep server messages short and printable before showing them to anyone.
pub(crate) fn excerpt(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(200).collect()
}
