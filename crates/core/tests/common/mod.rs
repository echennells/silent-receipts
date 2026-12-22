#![allow(dead_code)]

use silent_receipts::bitcoin::secp256k1::PublicKey;
use silent_receipts::*;
use silent_receipts_testkit::*;

pub const AUX: [u8; 32] = [7; 32];
pub const VERIFIER: &str = "Acme Auditors";

pub fn options() -> ProveOptions<'static> {
    ProveOptions::new(VERIFIER, AUX)
}

/// A policy that names everything, as a careful verifier would.
pub fn expecting(receipt: &Receipt) -> Policy {
    Policy {
        expected_address: Some(receipt.address.clone()),
        expected_txid: Some(receipt.txid.parse().unwrap()),
        expected_verifier: Some(receipt.verifier.clone()),
        ..Policy::default()
    }
}

pub fn check(scenario: &Scenario, receipt: &Receipt, policy: &Policy) -> Report {
    verify(receipt, &scenario.checked(), policy)
}

/// The failing step of a report, if any.
pub fn failed_step(report: &Report) -> Option<&'static str> {
    report.steps.iter().find(|s| !s.ok).map(|s| s.step)
}

pub fn caveats(report: &Report) -> Vec<&'static str> {
    report.caveats.iter().map(|c| c.code).collect()
}

pub fn point_sub(a: &PublicKey, b: &PublicKey) -> PublicKey {
    a.combine(&b.negate(&secp())).unwrap()
}
