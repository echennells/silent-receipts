//! The receipt format, version 1.

use std::fmt;

use bdk_sp::bitcoin::{Network, Txid};
use serde::{Deserialize, Serialize};

/// An optional field: absent, or a value of its type. `null` is refused, as
/// SPEC.md section 3 gives every field a type.
fn present<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(d).map(Some)
}

use crate::dleq::tagged_hash;
use crate::evidence::NotPayable;
use crate::network::{network_name, parse_network};

/// The only format version this library reads and writes.
pub const VERSION: &str = "silent-receipts/v1";
/// Longest accepted verifier name, in bytes.
pub const MAX_VERIFIER_LEN: usize = 256;
/// Largest accepted receipt, in bytes.
pub const MAX_RECEIPT_LEN: usize = 1 << 20;

/// Which side of the payment issued the receipt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Prover {
    /// The owner of the silent payment code.
    Receiver,
    /// The owner of the transaction's inputs.
    Sender,
}

/// What the receipt says about the transaction and the code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Claim {
    /// The transaction paid the code.
    Paid,
    /// The transaction paid the code nothing.
    NotPaid,
}

impl Prover {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Receiver => "receiver",
            Self::Sender => "sender",
        }
    }
}

impl Claim {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Paid => "paid",
            Self::NotPaid => "not_paid",
        }
    }
}

/// One output that pays the code.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptOutput {
    /// Output number in the transaction.
    pub vout: u32,
    /// BIP352 output counter used to derive it.
    pub k: u32,
    /// Its value.
    pub amount_sats: u64,
    /// BIP340 signature by the output's own key, showing that the receiver can spend it.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub spend_sig: Option<String>,
}

/// A receipt: the statement, and the evidence for it.
///
/// Every field is either bound by the proof or recomputed by the verifier. The
/// exception is `timestamp`, which stands on its own and may be added or completed
/// later without the prover.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    /// Always [`VERSION`].
    pub version: String,
    /// Network name.
    pub network: String,
    /// Who issued it.
    pub prover: Prover,
    /// The silent payment code the statement is about.
    pub address: String,
    /// The transaction the statement is about.
    pub txid: String,
    /// The person or organisation it was issued to.
    pub verifier: String,
    /// The statement.
    pub claim: Claim,
    /// The BIP352 shared secret of the transaction and the code: a compressed point.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub shared_secret: Option<String>,
    /// BIP374 proof that `shared_secret` is genuine.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub dleq_proof: Option<String>,
    /// Set instead of the two fields above if no silent payment can exist in the
    /// transaction. Such a receipt discloses nothing.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub not_payable: Option<NotPayable>,
    /// The outputs that pay the code, in output order.
    pub outputs: Vec<ReceiptOutput>,
    /// OpenTimestamps proof, in hex, that the code existed at some date.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub timestamp: Option<String>,
}

impl Receipt {
    /// Parse a receipt. Unknown and repeated fields are errors, so a receipt cannot
    /// show a reader anything that verification does not cover.
    pub fn from_json(json: &str) -> Result<Self, ParseError> {
        if json.len() > MAX_RECEIPT_LEN {
            return Err(ParseError("larger than 1 MiB".into()));
        }
        #[derive(Deserialize)]
        struct Header {
            version: String,
        }
        let header: Header = serde_json::from_str(json).map_err(|e| ParseError(e.to_string()))?;
        if header.version != VERSION {
            return Err(ParseError(format!(
                "this is a {:?} receipt; ask the prover for a new one",
                header.version.chars().take(40).collect::<String>()
            )));
        }
        let receipt: Receipt = serde_json::from_str(json).map_err(|e| ParseError(e.to_string()))?;
        if parse_network(&receipt.network).is_none() {
            return Err(ParseError("unknown network".into()));
        }
        if receipt.txid.parse::<Txid>().is_err() {
            return Err(ParseError("the txid is not 32 bytes of hex".into()));
        }
        Ok(receipt)
    }

    /// The network named by the receipt. Always known after [`Receipt::from_json`].
    pub fn network(&self) -> Option<Network> {
        parse_network(&self.network)
    }

    /// Serialize as indented JSON.
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("receipts always serialize")
    }
}

/// The input is not a version 1 receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseError(pub(crate) String);

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "not a {VERSION} receipt: {}", self.0)
    }
}

impl std::error::Error for ParseError {}

/// Everything a proof is bound to.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Statement<'a> {
    pub network: Network,
    pub prover: Prover,
    pub claim: Claim,
    pub txid: Txid,
    pub address: &'a str,
    pub verifier: &'a str,
}

impl Statement<'_> {
    /// The message signed by the DLEQ proof. Length prefixes keep any two different
    /// statements from producing the same bytes.
    pub fn digest(&self) -> [u8; 32] {
        let txid = self.txid.to_string();
        let mut bytes = Vec::new();
        for field in [
            network_name(self.network),
            self.prover.as_str(),
            self.claim.as_str(),
            &txid,
            self.address,
            self.verifier,
        ] {
            bytes.extend((field.len() as u32).to_be_bytes());
            bytes.extend(field.as_bytes());
        }
        tagged_hash("SilentReceipts/v1/statement", &[&bytes])
    }
}

/// The message signed by an output's own key to show that the prover can spend it.
pub(crate) fn ownership_digest(statement: &[u8; 32], vout: u32) -> [u8; 32] {
    tagged_hash(
        "SilentReceipts/v1/ownership",
        &[statement, &vout.to_be_bytes()],
    )
}

/// Names end up on screens and in logs: no control characters, and not endless.
pub(crate) fn check_verifier_name(name: &str) -> Result<(), &'static str> {
    if name.trim().is_empty() {
        return Err("the verifier's name is empty");
    }
    if name.len() > MAX_VERIFIER_LEN {
        return Err("the verifier's name is longer than 256 bytes");
    }
    if name.chars().any(char::is_control) {
        return Err("the verifier's name contains control characters");
    }
    Ok(())
}
