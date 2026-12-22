//! Bitcoin Core's JSON-RPC interface.
//!
//! Works without `-txindex` if the caller names the block (`with_block`): the
//! block's undo data then says where each parent is.

use std::cell::RefCell;
use std::collections::HashMap;

use serde_json::{json, Value};
use silent_receipts::bitcoin::block::Header;
use silent_receipts::bitcoin::consensus::encode::serialize_hex;
use silent_receipts::bitcoin::{BlockHash, Network, Transaction, Txid};

use crate::transport::{Response, Transport};
use crate::{excerpt, parse_header, parse_tx, ChainError, ChainSource, TxStatus};

/// How to log in to the node.
#[derive(Clone)]
pub enum NodeAuth {
    /// `rpcuser` and `rpcpassword`.
    UserPass(String, String),
    /// The contents of the `.cookie` file.
    Cookie(String),
    /// No credentials, for a proxy that adds them.
    None,
}

impl std::fmt::Debug for NodeAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NodeAuth(..)")
    }
}

/// A Bitcoin Core node.
pub struct Node<T> {
    url: String,
    auth: Option<String>,
    network: Network,
    transport: T,
    block: Option<BlockHash>,
    /// Block hash and height of each transaction seen in a verbose block.
    seen: RefCell<HashMap<Txid, (BlockHash, u32)>>,
}

impl<T: Transport> Node<T> {
    /// A node at `url`, such as `http://127.0.0.1:38332`.
    pub fn new(url: &str, auth: NodeAuth, network: Network, transport: T) -> Self {
        let auth = match auth {
            NodeAuth::UserPass(user, pass) => Some(basic(&format!("{user}:{pass}"))),
            NodeAuth::Cookie(cookie) => Some(basic(cookie.trim())),
            NodeAuth::None => None,
        };
        Node {
            url: url.to_owned(),
            auth,
            network,
            transport,
            block: None,
            seen: RefCell::default(),
        }
    }

    /// Look for transactions in this block. Needed for confirmed transactions on a
    /// node without `-txindex`.
    pub fn with_block(mut self, block: BlockHash) -> Self {
        self.block = Some(block);
        self
    }

    fn call(&self, method: &str, params: Value) -> Result<Value, ChainError> {
        let body =
            json!({"jsonrpc": "1.0", "id": "silent-receipts", "method": method, "params": params});
        let mut headers = vec![("Content-Type", "application/json")];
        if let Some(auth) = &self.auth {
            headers.push(("Authorization", auth));
        }
        let Response { status, body } =
            self.transport
                .post(&self.url, &body.to_string(), &headers)?;
        if status == 401 || status == 403 {
            return Err(ChainError::Server {
                status,
                message: "the node refused the credentials".into(),
            });
        }
        let reply: Value = serde_json::from_str(&body).map_err(|_| ChainError::Server {
            status,
            message: excerpt(&body),
        })?;
        match &reply["error"] {
            Value::Null => Ok(reply["result"].clone()),
            error => {
                let message = error["message"].as_str().unwrap_or_default();
                // RPC_INVALID_ADDRESS_OR_KEY: no such transaction or block.
                if error["code"] == -5 {
                    Err(ChainError::NotFound(excerpt(message)))
                } else {
                    Err(ChainError::Server {
                        status,
                        message: excerpt(message),
                    })
                }
            }
        }
    }

    fn text(value: &Value) -> Result<&str, ChainError> {
        value
            .as_str()
            .ok_or_else(|| ChainError::Malformed("expected text".into()))
    }

    /// The named block, verbose, with the parents' heights. Remembers what it saw.
    fn scan_block(&self, hash: &BlockHash) -> Result<Value, ChainError> {
        let block = self.call("getblock", json!([hash.to_string(), 3]))?;
        let height = block["height"].as_u64().unwrap_or_default() as u32;
        let mut seen = self.seen.borrow_mut();
        for tx in block["tx"].as_array().into_iter().flatten() {
            if let Some(Ok(txid)) = tx["txid"].as_str().map(str::parse::<Txid>) {
                seen.insert(txid, (*hash, height));
            }
        }
        Ok(block)
    }
}

fn basic(credentials: &str) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = credentials.as_bytes();
    let mut out = String::from("Basic ");
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

impl<T: Transport> ChainSource for Node<T> {
    fn network(&self) -> Network {
        self.network
    }

    fn describe(&self) -> String {
        // Never show credentials, even if someone put them in the URL.
        match self.url.split_once("://") {
            Some((scheme, rest)) => {
                format!("{scheme}://{}", rest.rsplit('@').next().unwrap_or(rest))
            }
            None => self.url.clone(),
        }
    }

    fn transaction(&self, txid: &Txid) -> Result<Option<Transaction>, ChainError> {
        if let Some(block) = self.block {
            if !self.seen.borrow().contains_key(txid) {
                self.scan_block(&block)?;
            }
        }
        let place = self.seen.borrow().get(txid).copied();
        let params = match place {
            Some((hash, _)) => json!([txid.to_string(), false, hash.to_string()]),
            None => json!([txid.to_string(), false]),
        };
        match self.call("getrawtransaction", params) {
            Ok(hex) => parse_tx(Self::text(&hex)?).map(Some),
            Err(ChainError::NotFound(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn parents(&self, tx: &Transaction) -> Result<Vec<Transaction>, ChainError> {
        // Without -txindex a parent can only be found in a named block. The child's
        // block undo data gives each parent's height.
        let txid = tx.compute_txid();
        let place = self.seen.borrow().get(&txid).copied();
        if let Some((hash, _)) = place {
            let block = self.call("getblock", json!([hash.to_string(), 3]))?;
            let entry = block["tx"]
                .as_array()
                .and_then(|txs| txs.iter().find(|t| t["txid"] == txid.to_string()))
                .ok_or_else(|| {
                    ChainError::Malformed("the block does not list the transaction".into())
                })?;
            let mut heights = HashMap::new();
            for vin in entry["vin"].as_array().into_iter().flatten() {
                if let (Some(Ok(id)), Some(h)) = (
                    vin["txid"].as_str().map(str::parse::<Txid>),
                    vin["prevout"]["height"].as_u64(),
                ) {
                    heights.insert(id, h as u32);
                }
            }
            for (id, height) in heights {
                let hash = self.block_hash(height)?;
                self.seen.borrow_mut().insert(id, (hash, height));
            }
        }
        let mut ids: Vec<Txid> = tx.input.iter().map(|i| i.previous_output.txid).collect();
        ids.sort_unstable();
        ids.dedup();
        ids.iter()
            .map(|id| {
                self.transaction(id)?.ok_or_else(|| {
                    ChainError::NotFound(format!(
                        "transaction {id}: name its block, or run the node with -txindex"
                    ))
                })
            })
            .collect()
    }

    fn status(&self, txid: &Txid) -> Result<TxStatus, ChainError> {
        let place = self.seen.borrow().get(txid).copied();
        if let Some((hash, height)) = place {
            // The block named by the caller may have left the best chain.
            let header = self.call("getblockheader", json!([hash.to_string(), true]))?;
            if header["confirmations"].as_i64().unwrap_or(-1) >= 1 {
                return Ok(TxStatus::Confirmed {
                    height,
                    block_hash: hash,
                });
            }
            return Ok(TxStatus::Unconfirmed);
        }
        match self.call("getrawtransaction", json!([txid.to_string(), 1])) {
            Ok(info) => match info["blockhash"].as_str() {
                None => Ok(TxStatus::Unconfirmed),
                Some(hash) => {
                    let hash: BlockHash = hash
                        .parse()
                        .map_err(|_| ChainError::Malformed("not a block hash".into()))?;
                    let header = self.call("getblockheader", json!([hash.to_string(), true]))?;
                    // A block that is no longer in the best chain has confirmations -1.
                    if header["confirmations"].as_i64().unwrap_or(-1) < 1 {
                        return Ok(TxStatus::Unconfirmed);
                    }
                    let height = header["height"].as_u64().unwrap_or_default() as u32;
                    Ok(TxStatus::Confirmed {
                        height,
                        block_hash: hash,
                    })
                }
            },
            Err(ChainError::NotFound(_)) => Ok(TxStatus::Unknown),
            Err(e) => Err(e),
        }
    }

    fn block_hash(&self, height: u32) -> Result<BlockHash, ChainError> {
        let hash = self.call("getblockhash", json!([height]))?;
        Self::text(&hash)?
            .parse()
            .map_err(|_| ChainError::Malformed("not a block hash".into()))
    }

    fn tip_height(&self) -> Result<u32, ChainError> {
        let count = self.call("getblockcount", json!([]))?;
        count
            .as_u64()
            .map(|h| h as u32)
            .ok_or_else(|| ChainError::Malformed("not a height".into()))
    }

    fn header(&self, hash: &BlockHash) -> Result<Header, ChainError> {
        parse_header(Self::text(
            &self.call("getblockheader", json!([hash.to_string(), false]))?,
        )?)
    }

    fn block_txids(&self, hash: &BlockHash) -> Result<Vec<Txid>, ChainError> {
        let block = self.call("getblock", json!([hash.to_string(), 1]))?;
        block["tx"]
            .as_array()
            .ok_or_else(|| ChainError::Malformed("a block without transactions".into()))?
            .iter()
            .map(|t| {
                t.as_str()
                    .and_then(|t| t.parse().ok())
                    .ok_or_else(|| ChainError::Malformed("not a txid".into()))
            })
            .collect()
    }

    fn broadcast(&self, tx: &Transaction) -> Result<Txid, ChainError> {
        let txid = self.call("sendrawtransaction", json!([serialize_hex(tx)]))?;
        Self::text(&txid)?
            .parse()
            .map_err(|_| ChainError::Malformed("not a txid".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::basic;

    #[test]
    fn basic_auth_matches_rfc_7617() {
        assert_eq!(
            basic("Aladdin:open sesame"),
            "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
        );
        assert_eq!(basic("__cookie__:ab"), "Basic X19jb29raWVfXzphYg==");
        assert_eq!(basic("a:bc"), "Basic YTpiYw==");
    }
}
