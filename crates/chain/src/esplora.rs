//! The Esplora REST API, as served by mempool.space and blockstream.info.

use serde::Deserialize;
use silent_receipts::bitcoin::block::Header;
use silent_receipts::bitcoin::consensus::encode::serialize_hex;
use silent_receipts::bitcoin::{BlockHash, Network, Transaction, Txid};
use silent_receipts::BlockEvidence;

use crate::transport::{Response, Transport};
use crate::{excerpt, parse_header, parse_tx, ChainError, ChainSource, TxStatus};

/// An Esplora server.
pub struct Esplora<T> {
    base: String,
    network: Network,
    transport: T,
}

impl<T: Transport> Esplora<T> {
    /// A server at `base`, such as `https://mempool.space/signet/api`.
    pub fn new(base: &str, network: Network, transport: T) -> Self {
        Esplora {
            base: base.trim_end_matches('/').to_owned(),
            network,
            transport,
        }
    }

    /// The public mempool.space server for `network`, if there is one.
    pub fn default_url(network: Network) -> Option<&'static str> {
        match network {
            Network::Bitcoin => Some("https://mempool.space/api"),
            Network::Signet => Some("https://mempool.space/signet/api"),
            Network::Testnet4 => Some("https://mempool.space/testnet4/api"),
            Network::Testnet => Some("https://mempool.space/testnet/api"),
            _ => None,
        }
    }

    fn get(&self, path: &str) -> Result<Option<String>, ChainError> {
        let Response { status, body } = self.transport.get(&format!("{}{path}", self.base))?;
        match status {
            200 => Ok(Some(body)),
            // Esplora says 400 for ids it cannot parse and 404 for ones it does not have.
            404 => Ok(None),
            status => Err(ChainError::Server {
                status,
                message: excerpt(&body),
            }),
        }
    }

    fn need(&self, path: &str, what: impl FnOnce() -> String) -> Result<String, ChainError> {
        self.get(path)?.ok_or_else(|| ChainError::NotFound(what()))
    }

    fn json<D: for<'de> Deserialize<'de>>(text: &str) -> Result<D, ChainError> {
        serde_json::from_str(text).map_err(|e| ChainError::Malformed(e.to_string()))
    }
}

#[derive(Deserialize)]
struct Status {
    confirmed: bool,
    block_height: Option<u32>,
    block_hash: Option<String>,
}

#[derive(Deserialize)]
struct MerkleProof {
    block_height: u32,
    merkle: Vec<String>,
    pos: u32,
}

impl<T: Transport> ChainSource for Esplora<T> {
    fn network(&self) -> Network {
        self.network
    }

    fn describe(&self) -> String {
        self.base.clone()
    }

    fn transaction(&self, txid: &Txid) -> Result<Option<Transaction>, ChainError> {
        self.get(&format!("/tx/{txid}/hex"))?
            .map(|hex| parse_tx(&hex))
            .transpose()
    }

    fn status(&self, txid: &Txid) -> Result<TxStatus, ChainError> {
        let Some(text) = self.get(&format!("/tx/{txid}/status"))? else {
            return Ok(TxStatus::Unknown);
        };
        let status: Status = Self::json(&text)?;
        let block_hash = status.block_hash.map(|h| h.parse::<BlockHash>());
        Ok(match (status.confirmed, status.block_height, block_hash) {
            (true, Some(height), Some(Ok(block_hash))) => {
                TxStatus::Confirmed { height, block_hash }
            }
            (true, ..) => {
                return Err(ChainError::Malformed(
                    "confirmed, but no block given".into(),
                ))
            }
            (false, ..) => TxStatus::Unconfirmed,
        })
    }

    fn block_hash(&self, height: u32) -> Result<BlockHash, ChainError> {
        let text = self.need(&format!("/block-height/{height}"), || {
            format!("a block at height {height}")
        })?;
        text.trim()
            .parse()
            .map_err(|_| ChainError::Malformed("not a block hash".into()))
    }

    fn tip_height(&self) -> Result<u32, ChainError> {
        let text = self.need("/blocks/tip/height", || "the chain tip".into())?;
        text.trim()
            .parse()
            .map_err(|_| ChainError::Malformed("not a height".into()))
    }

    fn header(&self, hash: &BlockHash) -> Result<Header, ChainError> {
        parse_header(&self.need(&format!("/block/{hash}/header"), || format!("block {hash}"))?)
    }

    fn block_txids(&self, hash: &BlockHash) -> Result<Vec<Txid>, ChainError> {
        let ids: Vec<String> =
            Self::json(&self.need(&format!("/block/{hash}/txids"), || format!("block {hash}"))?)?;
        ids.iter()
            .map(|id| {
                id.parse()
                    .map_err(|_| ChainError::Malformed("not a txid".into()))
            })
            .collect()
    }

    /// Esplora serves the branch directly, which saves fetching every txid of the block.
    fn block_evidence(
        &self,
        txid: &Txid,
        height: u32,
        hash: &BlockHash,
    ) -> Result<BlockEvidence, ChainError> {
        let header = self.header(hash)?;
        let text = self.need(&format!("/tx/{txid}/merkle-proof"), || {
            format!("a merkle proof for {txid}")
        })?;
        let proof: MerkleProof = Self::json(&text)?;
        if proof.block_height != height {
            return Err(ChainError::Malformed(
                "the chain changed while fetching; try again".into(),
            ));
        }
        Ok(BlockEvidence {
            header: serialize_hex(&header),
            height,
            index: proof.pos,
            branch: proof.merkle,
        })
    }

    fn broadcast(&self, tx: &Transaction) -> Result<Txid, ChainError> {
        let Response { status, body } =
            self.transport
                .post(&format!("{}/tx", self.base), &serialize_hex(tx), &[])?;
        if status != 200 {
            return Err(ChainError::Server {
                status,
                message: excerpt(&body),
            });
        }
        let txid: Txid = body
            .trim()
            .parse()
            .map_err(|_| ChainError::Malformed("not a txid".into()))?;
        if txid != tx.compute_txid() {
            return Err(ChainError::Malformed(
                "the server reported another txid".into(),
            ));
        }
        Ok(txid)
    }
}
