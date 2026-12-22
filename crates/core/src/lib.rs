//! Receipts for Bitcoin silent payments ([BIP352]).
//!
//! A receipt proves what one transaction paid to one silent payment code. It works
//! for both answers ("it paid" and "it did not") and from both sides (receiver and
//! sender), and the scan key stays secret.
//!
//! This crate has no file or network access. The caller supplies the chain data:
//!
//! 1. Collect [`TxEvidence`]: the transaction, the transactions it spends from, and a
//!    merkle proof. It can come from anywhere.
//! 2. Ask your own node or server for a [`ChainAnchor`]. This is the part you trust.
//! 3. [`CheckedTransaction::check`] ties the two together.
//! 4. Call [`prove_received`], [`prove_sent`] or [`verify`].
//!
//! The `silent-receipts-chain` crate does steps 1 and 2 for Esplora servers and
//! Bitcoin Core. The format is specified in `spec/SPEC.md`.
//!
//! [BIP352]: https://github.com/bitcoin/bips/blob/master/bip-0352.mediawiki
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(test)]
mod bip352_vectors;
mod dleq;
pub mod evidence;
pub mod inputs;
mod merkle;
mod network;
pub mod ots;
mod payments;
mod prove;
mod receipt;
mod verify;

pub use bdk_sp::bitcoin;
pub use bdk_sp::encoding::SilentPaymentCode;

pub use evidence::{
    BlockEvidence, ChainAnchor, CheckedTransaction, EvidenceError, Inclusion, NotPayable,
    TxEvidence,
};
pub use network::{network_name, parse_code, parse_network};
pub use payments::{K_MAX, K_MIN};
pub use prove::{
    prove_received, prove_sent, secret_from_bip375_share, OwnedOutput, ProveError, ProveOptions,
    ReceiverKeys,
};
pub use receipt::{
    Claim, ParseError, Prover, Receipt, ReceiptOutput, MAX_RECEIPT_LEN, MAX_VERIFIER_LEN, VERSION,
};
pub use verify::{
    verify, Caveat, ChainStatus, Policy, Report, ReportOutput, SpendSig, Step, TimestampStatus,
    Verdict,
};
