//! The specification's test vectors: what they contain, and how to run one.

use std::collections::BTreeMap;

use bdk_sp::bitcoin::block::Header;
use bdk_sp::bitcoin::consensus::encode::{deserialize, serialize_hex};
use bdk_sp::bitcoin::BlockHash;
use serde::{Deserialize, Serialize};
use silent_receipts::{
    parse_network, verify, ChainAnchor, CheckedTransaction, Policy, Receipt, Report, TxEvidence,
};

/// One test case.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    pub name: String,
    pub description: String,
    /// The receipt file, as text, so that malformed ones can be included.
    pub receipt: String,
    pub evidence: Option<TxEvidence>,
    /// The verifier's trusted chain view. Absent: no source knows the block.
    pub anchor: Option<Anchor>,
    pub policy: PolicyJson,
    /// Bitcoin mainnet headers by height, in hex.
    #[serde(default)]
    pub bitcoin_headers: BTreeMap<u32, String>,
    pub expected: Expected,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Anchor {
    pub network: String,
    pub height: u32,
    pub block_hash: String,
    pub tip_height: u32,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyJson {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_txid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_verifier: Option<String>,
    #[serde(default)]
    pub code_known_before_payment: bool,
    pub min_confirmations: u32,
    pub min_gap_blocks: u32,
    pub min_gap_secs: u32,
}

impl PolicyJson {
    pub fn defaults() -> Self {
        let d = Policy::default();
        PolicyJson {
            min_confirmations: d.min_confirmations,
            min_gap_blocks: d.min_gap_blocks,
            min_gap_secs: d.min_gap_secs,
            ..PolicyJson::default()
        }
    }
}

/// What a conforming verifier must report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expected {
    pub verdict: String,
    /// The check that failed, if one did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_step: Option<String>,
    pub timestamp: String,
    /// (vout, k, amount) of each payment found, in output order.
    pub outputs: Vec<(u32, u32, u64)>,
    pub caveats: Vec<String>,
}

impl Expected {
    pub fn of(report: &Report) -> Self {
        let value = serde_json::to_value(report).expect("serializes");
        Expected {
            verdict: value["verdict"].as_str().unwrap_or_default().into(),
            failed_step: report.steps.iter().find(|s| !s.ok).map(|s| s.step.into()),
            timestamp: value["timestamp"]["status"]
                .as_str()
                .unwrap_or_default()
                .into(),
            outputs: report
                .outputs
                .iter()
                .map(|o| (o.vout, o.k, o.amount_sats))
                .collect(),
            caveats: report.caveats.iter().map(|c| c.code.into()).collect(),
        }
    }
}

impl Case {
    /// Run the case with this crate's verifier.
    pub fn run(&self) -> Report {
        let receipt = match Receipt::from_json(&self.receipt) {
            Ok(r) => r,
            Err(e) => return Report::unreadable(&e),
        };
        let anchor = self.anchor.as_ref().map(|a| ChainAnchor {
            network: parse_network(&a.network).expect("known network"),
            height: a.height,
            block_hash: a.block_hash.parse::<BlockHash>().expect("block hash"),
            tip_height: a.tip_height,
        });
        let Some(evidence) = &self.evidence else {
            return Report::unknown_transaction(&receipt);
        };
        let tx = match CheckedTransaction::check(evidence, anchor.as_ref()) {
            Ok(tx) => tx,
            Err(e) => return Report::bad_evidence(&receipt, &e),
        };
        let p = &self.policy;
        let headers = self
            .bitcoin_headers
            .iter()
            .map(|(h, hex)| {
                (
                    *h,
                    deserialize::<Header>(&hex::decode(hex).expect("hex")).expect("header"),
                )
            })
            .collect();
        let policy = Policy {
            expected_address: p.expected_address.clone(),
            expected_txid: p.expected_txid.as_ref().map(|t| t.parse().expect("txid")),
            expected_verifier: p.expected_verifier.clone(),
            code_known_before_payment: p.code_known_before_payment,
            min_confirmations: p.min_confirmations,
            min_gap_blocks: p.min_gap_blocks,
            min_gap_secs: p.min_gap_secs,
            bitcoin_headers: headers,
        };
        verify(&receipt, &tx, &policy)
    }
}

pub fn header_hex(header: &Header) -> String {
    serialize_hex(header)
}
