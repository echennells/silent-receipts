//! Both adapters, against canned servers built from a synthetic chain.

use std::cell::RefCell;
use std::collections::HashMap;

use serde_json::{json, Value};
use silent_receipts::bitcoin::consensus::encode::serialize_hex;
use silent_receipts::bitcoin::hashes::Hash;
use silent_receipts::bitcoin::{BlockHash, Network, Txid};
use silent_receipts::{CheckedTransaction, TxEvidence};
use silent_receipts_chain::*;
use silent_receipts_testkit::*;

/// Answers from a table; records every request.
#[derive(Default)]
struct Canned {
    gets: HashMap<String, (u16, String)>,
    rpc: HashMap<String, Value>,
    log: RefCell<Vec<String>>,
}

impl Transport for Canned {
    fn get(&self, url: &str) -> Result<Response, ChainError> {
        self.log.borrow_mut().push(url.to_owned());
        let (status, body) = self
            .gets
            .get(url)
            .cloned()
            .unwrap_or((404, "not found".into()));
        Ok(Response { status, body })
    }

    fn post(
        &self,
        url: &str,
        body: &str,
        headers: &[(&str, &str)],
    ) -> Result<Response, ChainError> {
        let request: Value = serde_json::from_str(body).unwrap();
        let key = format!(
            "{} {}",
            request["method"].as_str().unwrap(),
            request["params"]
        );
        self.log
            .borrow_mut()
            .push(format!("{url} {key} {headers:?}"));
        let reply = match self.rpc.get(&key) {
            Some(result) => json!({"result": result, "error": null}),
            None => {
                json!({"result": null, "error": {"code": -5, "message": "No such mempool or blockchain transaction"}})
            }
        };
        Ok(Response {
            status: 200,
            body: reply.to_string(),
        })
    }
}

/// The scenario's block holds four filler transactions plus ours at index 2.
fn block_txids(scenario: &Scenario) -> Vec<Txid> {
    let mut ids: Vec<Txid> = (0..4u8)
        .map(|n| {
            Txid::from_byte_array(
                silent_receipts::bitcoin::hashes::sha256d::Hash::hash(&[n]).to_byte_array(),
            )
        })
        .collect();
    ids.insert(2, scenario.tx.compute_txid());
    ids
}

#[test]
fn merkle_branch_matches_the_block() {
    let scenario = Scenario::paying("branch", &Party::new("bob"), 1_000);
    let branch = merkle_branch(&block_txids(&scenario), 2);
    assert_eq!(branch, scenario.branch);
    let single = [scenario.tx.compute_txid()];
    assert!(merkle_branch(&single, 0).is_empty());
}

const BASE: &str = "https://example.test/api";

fn esplora_table(scenario: &Scenario) -> HashMap<String, (u16, String)> {
    let hash = scenario.header.block_hash();
    let txid = scenario.tx.compute_txid();
    let mut gets = HashMap::new();
    let mut put = |path: String, body: String| {
        gets.insert(format!("{BASE}{path}"), (200, body));
    };
    put(format!("/tx/{txid}/hex"), serialize_hex(&scenario.tx));
    for parent in &scenario.parents {
        put(
            format!("/tx/{}/hex", parent.compute_txid()),
            serialize_hex(parent),
        );
    }
    put(
        format!("/tx/{txid}/status"),
        json!({"confirmed": true, "block_height": HEIGHT, "block_hash": hash.to_string()})
            .to_string(),
    );
    put(
        format!("/tx/{txid}/merkle-proof"),
        json!({"block_height": HEIGHT, "pos": 2, "merkle": scenario.block().branch}).to_string(),
    );
    put(
        format!("/block/{hash}/header"),
        serialize_hex(&scenario.header),
    );
    put(format!("/block-height/{HEIGHT}"), hash.to_string());
    put("/blocks/tip/height".into(), TIP.to_string());
    gets
}

fn esplora(gets: HashMap<String, (u16, String)>) -> Esplora<Canned> {
    Esplora::new(
        &format!("{BASE}/"),
        Network::Signet,
        Canned {
            gets,
            ..Canned::default()
        },
    )
}

#[test]
fn esplora_evidence_checks_out() {
    let scenario = Scenario::paying("esplora", &Party::new("bob"), 1_000);
    let esplora = esplora(esplora_table(&scenario));
    let txid = scenario.tx.compute_txid();
    let evidence = esplora.evidence(&txid).unwrap().unwrap();
    assert_eq!(evidence, scenario.evidence());
    let anchor = esplora.anchor(HEIGHT).unwrap();
    assert_eq!(anchor, scenario.anchor());
    let checked = CheckedTransaction::check(&evidence, Some(&anchor)).unwrap();
    assert_eq!(checked.inclusion().unwrap().confirmations, 6);
    assert_eq!(esplora.header_at(HEIGHT).unwrap(), scenario.header);

    let unknown = Txid::from_byte_array([1; 32]);
    assert_eq!(esplora.evidence(&unknown).unwrap(), None);
    assert_eq!(esplora.status(&unknown).unwrap(), TxStatus::Unknown);
}

#[test]
fn esplora_unconfirmed_and_errors() {
    let scenario = Scenario::paying("esplora-errors", &Party::new("bob"), 1_000);
    let txid = scenario.tx.compute_txid();

    let mut table = esplora_table(&scenario);
    table.insert(
        format!("{BASE}/tx/{txid}/status"),
        (200, json!({"confirmed": false}).to_string()),
    );
    let evidence = esplora(table).evidence(&txid).unwrap().unwrap();
    assert_eq!(
        evidence,
        TxEvidence {
            block: None,
            ..scenario.evidence()
        }
    );

    // Another transaction served under this id.
    let mut table = esplora_table(&scenario);
    let other = Scenario::unrelated("esplora-other");
    table.insert(
        format!("{BASE}/tx/{txid}/hex"),
        (200, serialize_hex(&other.tx)),
    );
    assert!(matches!(
        esplora(table).evidence(&txid),
        Err(ChainError::Malformed(_))
    ));

    // A parent the server does not have.
    let mut table = esplora_table(&scenario);
    table.remove(&format!(
        "{BASE}/tx/{}/hex",
        scenario.parents[0].compute_txid()
    ));
    assert!(matches!(
        esplora(table).evidence(&txid),
        Err(ChainError::NotFound(_))
    ));

    // A reorganisation between two requests.
    let mut table = esplora_table(&scenario);
    table.insert(
        format!("{BASE}/tx/{txid}/merkle-proof"),
        (
            200,
            json!({"block_height": HEIGHT + 1, "pos": 2, "merkle": []}).to_string(),
        ),
    );
    assert!(esplora(table).evidence(&txid).is_err());

    // A header that is not the block asked for.
    let mut table = esplora_table(&scenario);
    let mut header = scenario.header;
    header.nonce += 1;
    table.insert(
        format!("{BASE}/block/{}/header", scenario.header.block_hash()),
        (200, serialize_hex(&header)),
    );
    assert!(matches!(
        esplora(table).header_at(HEIGHT),
        Err(ChainError::Malformed(_))
    ));

    let mut table = esplora_table(&scenario);
    table.insert(
        format!("{BASE}/blocks/tip/height"),
        (503, "busy\u{7}\n".repeat(100)),
    );
    match esplora(table).anchor(HEIGHT) {
        Err(ChainError::Server {
            status: 503,
            message,
        }) => {
            assert!(message.len() <= 200 && !message.chars().any(char::is_control))
        }
        other => panic!("{other:?}"),
    }
}

/// Bitcoin Core without -txindex: the block is named, and its undo data locates
/// the parents.
#[test]
fn node_without_txindex() {
    let scenario = Scenario::paying("node", &Party::new("bob"), 1_000);
    let txid = scenario.tx.compute_txid();
    let hash = scenario.header.block_hash();
    let parent_block = BlockHash::from_byte_array([9; 32]);
    let ids = block_txids(&scenario);
    let mut rpc = HashMap::new();
    let mut put = |method: &str, params: Value, result: Value| {
        rpc.insert(format!("{method} {params}"), result);
    };
    let verbose_txs: Vec<Value> = ids
        .iter()
        .map(|id| {
            let vin: Vec<Value> = if *id == txid {
                scenario
                    .tx
                    .input
                    .iter()
                    .map(|i| json!({"txid": i.previous_output.txid.to_string(), "prevout": {"height": HEIGHT - 10}}))
                    .collect()
            } else {
                vec![]
            };
            json!({"txid": id.to_string(), "vin": vin})
        })
        .collect();
    put(
        "getblock",
        json!([hash.to_string(), 3]),
        json!({"height": HEIGHT, "tx": verbose_txs}),
    );
    put(
        "getblock",
        json!([hash.to_string(), 1]),
        json!({"tx": ids.iter().map(|i| i.to_string()).collect::<Vec<_>>()}),
    );
    put(
        "getrawtransaction",
        json!([txid.to_string(), false, hash.to_string()]),
        json!(serialize_hex(&scenario.tx)),
    );
    for parent in &scenario.parents {
        put(
            "getrawtransaction",
            json!([
                parent.compute_txid().to_string(),
                false,
                parent_block.to_string()
            ]),
            json!(serialize_hex(parent)),
        );
    }
    put(
        "getblockhash",
        json!([HEIGHT - 10]),
        json!(parent_block.to_string()),
    );
    put("getblockhash", json!([HEIGHT]), json!(hash.to_string()));
    put("getblockcount", json!([]), json!(TIP));
    put(
        "getblockheader",
        json!([hash.to_string(), false]),
        json!(serialize_hex(&scenario.header)),
    );
    put(
        "getblockheader",
        json!([hash.to_string(), true]),
        json!({"confirmations": 6, "height": HEIGHT}),
    );

    let transport = Canned {
        rpc,
        ..Canned::default()
    };
    let node = Node::new(
        "http://user:secret@127.0.0.1:38332",
        NodeAuth::Cookie("__cookie__:abc\n".into()),
        Network::Signet,
        transport,
    )
    .with_block(hash);
    assert_eq!(node.describe(), "http://127.0.0.1:38332");
    let evidence = node.evidence(&txid).unwrap().unwrap();
    let anchor = node.anchor(HEIGHT).unwrap();
    assert_eq!(evidence.block, scenario.evidence().block);
    let checked = CheckedTransaction::check(&evidence, Some(&anchor)).unwrap();
    assert_eq!(checked.txid(), txid);
    assert_eq!(
        format!("{:?}", NodeAuth::UserPass("alice".into(), "hunter2".into())),
        "NodeAuth(..)"
    );

    // Without the block, a confirmed transaction cannot be found.
    let lost = Node::new(
        "http://127.0.0.1:38332",
        NodeAuth::None,
        Network::Signet,
        Canned::default(),
    );
    assert_eq!(lost.evidence(&txid).unwrap(), None);
}
