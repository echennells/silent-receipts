//! Choosing a chain source, and turning chain data into a checked transaction.

use std::collections::BTreeMap;

use bdk_sp::bitcoin::block::Header;
use bdk_sp::bitcoin::consensus::encode::{deserialize, serialize_hex};
use bdk_sp::bitcoin::{BlockHash, Network, Txid};
use silent_receipts::{ChainAnchor, CheckedTransaction, EvidenceError, TxEvidence};
use silent_receipts_chain::{ChainSource, Esplora, HttpTransport, Node, NodeAuth};

use crate::args::Args;
use crate::files::{self, Cache};
use crate::Fail;

/// Options shared by every command that reads the chain.
pub const SOURCE_OPTIONS: &[&str] = &[
    "--esplora",
    "--node",
    "--node-cookie",
    "--block",
    "--cache",
    "--bitcoin-esplora",
];

pub fn source(args: &Args, network: Network) -> Result<Box<dyn ChainSource>, Fail> {
    if let Some(url) = args.get("--node") {
        if args.get("--esplora").is_some() {
            return Err(Fail::Usage("give --node or --esplora, not both".into()));
        }
        let auth = match args.get("--node-cookie") {
            // A cookie file and an "rpcuser:rpcpassword" file look the same.
            Some(path) => NodeAuth::Cookie(files::read(path)?),
            None => NodeAuth::None,
        };
        let mut node = Node::new(url, auth, network, HttpTransport::new());
        if let Some(block) = args.get("--block") {
            node = node.with_block(
                block
                    .parse::<BlockHash>()
                    .map_err(|_| Fail::Usage("--block: not a block hash".into()))?,
            );
        }
        return Ok(Box::new(node));
    }
    if args.get("--block").is_some() || args.get("--node-cookie").is_some() {
        return Err(Fail::Usage(
            "--block and --node-cookie only go with --node".into(),
        ));
    }
    let url = match args.get("--esplora") {
        Some(url) => url,
        None => Esplora::<HttpTransport>::default_url(network).ok_or_else(|| {
            Fail::Usage("there is no public server for regtest: give --esplora or --node".into())
        })?,
    };
    Ok(Box::new(Esplora::new(url, network, HttpTransport::new())))
}

fn chain_error(e: silent_receipts_chain::ChainError) -> Fail {
    Fail::Op(e.to_string())
}

/// Where the chain view came from.
pub enum View {
    /// Asked just now.
    Live,
    /// Saved earlier: source and Unix time.
    Saved(String, u64),
}

/// Evidence for `txid` and the trusted view of its block, from the cache when
/// offline and from the source otherwise. `None` if the source has never heard of it.
pub struct Fetched {
    pub evidence: TxEvidence,
    pub anchor: Option<ChainAnchor>,
    pub view: View,
}

pub fn fetch(
    args: &Args,
    network: Network,
    txid: &Txid,
    supplied: Option<TxEvidence>,
) -> Result<Option<Fetched>, Fail> {
    let cache = Cache::new(args.or("--cache", "data/cache"));
    if args.has("--offline") {
        let evidence = match supplied {
            Some(e) => e,
            None => cache.load_evidence(txid)?.ok_or_else(|| {
                Fail::Op(format!(
                    "no saved chain data for {txid}: run `receipt fetch` first, or go online"
                ))
            })?,
        };
        let saved = cache.load_anchor(txid)?;
        let (anchor, view) = match saved {
            Some((anchor, saved)) => (Some(anchor), View::Saved(saved.source, saved.fetched_at)),
            None => (None, View::Saved("nothing".into(), 0)),
        };
        return Ok(Some(Fetched {
            evidence,
            anchor,
            view,
        }));
    }

    let source = source(args, network)?;
    let (evidence, supplied) = match supplied {
        Some(e) if e.block.is_some() => (e, true),
        // Unconfirmed when supplied, or not supplied: ask, it may be mined by now.
        _ => match source.evidence(txid).map_err(chain_error)? {
            Some(e) => {
                cache.save_evidence(txid, &e)?;
                (e, false)
            }
            None => return Ok(None),
        },
    };
    let anchor = match &evidence.block {
        Some(block) => match source.anchor(block.height) {
            Ok(anchor) => {
                cache.save_anchor(txid, &anchor, &source.describe())?;
                Some(anchor)
            }
            // The chain is now shorter than the evidence says: ask where the
            // transaction is today.
            Err(silent_receipts_chain::ChainError::NotFound(_)) if supplied => {
                eprintln!("The supplied chain data is from a longer chain than the source's; fetching it anew.");
                return fetch(args, network, txid, None);
            }
            Err(e) => return Err(chain_error(e)),
        },
        None => None,
    };
    Ok(Some(Fetched {
        evidence,
        anchor,
        view: View::Live,
    }))
}

/// A checked transaction, or why the chain data was refused.
pub type Checked = Result<CheckedTransaction, EvidenceError>;

/// Check, and if the block was replaced since the evidence was saved, fetch it anew once.
/// `None` if the source has never heard of the transaction.
pub fn check(
    args: &Args,
    network: Network,
    txid: &Txid,
    supplied: Option<TxEvidence>,
) -> Result<Option<(Checked, View)>, Fail> {
    let Some(fetched) = fetch(args, network, txid, supplied.clone())? else {
        return Ok(None);
    };
    match CheckedTransaction::check(&fetched.evidence, fetched.anchor.as_ref()) {
        Ok(tx) => Ok(Some((Ok(tx), fetched.view))),
        Err(EvidenceError::NotInBestChain { .. })
            if !args.has("--offline") && supplied.is_some() =>
        {
            eprintln!("The supplied chain data names a block that is no longer in the best chain; fetching it anew.");
            check(args, network, txid, None)
        }
        Err(e) => Ok(Some((Err(e), fetched.view))),
    }
}

/// Bitcoin mainnet headers at `heights`, for checking timestamps.
pub fn bitcoin_headers(args: &Args, network: Network, heights: &[u32]) -> Vec<(u32, Header)> {
    if heights.is_empty() {
        return vec![];
    }
    let cache = Cache::new(args.or("--cache", "data/cache"));
    let mut saved: BTreeMap<u32, String> = cache.load_headers();
    let source = if args.has("--offline") {
        None
    } else if network == Network::Bitcoin {
        source(args, network).ok()
    } else {
        let url = args.or("--bitcoin-esplora", "https://mempool.space/api");
        Some(
            Box::new(Esplora::new(url, Network::Bitcoin, HttpTransport::new()))
                as Box<dyn ChainSource>,
        )
    };
    let mut headers = vec![];
    for &height in heights {
        let fresh = source.as_ref().map(|s| s.header_at(height));
        let header = match fresh {
            Some(Ok(header)) => {
                saved.insert(height, serialize_hex(&header));
                Some(header)
            }
            Some(Err(e)) => {
                eprintln!("warning: no Bitcoin header for height {height}: {e}");
                None
            }
            None => saved
                .get(&height)
                .and_then(|h| hex::decode(h).ok())
                .and_then(|b| deserialize(&b).ok()),
        };
        headers.extend(header.map(|h| (height, h)));
    }
    if source.is_some() {
        let _ = cache.save_headers(&saved);
    }
    headers
}
