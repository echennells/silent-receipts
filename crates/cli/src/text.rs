//! A verification report for people.

use std::fmt::Write;

use silent_receipts::{Claim, Report, SpendSig, TimestampStatus};

pub fn report(report: &Report) -> String {
    let mut out = String::new();
    let verdict = serde_json::to_value(report.verdict).expect("serializes");
    let _ = writeln!(out, "{}", verdict.as_str().unwrap_or_default());
    if let (Some(prover), Some(claim)) = (report.prover, report.claim) {
        let _ = writeln!(
            out,
            "{prover:?} receipt issued to {:?}: transaction {} {} {}",
            report.verifier,
            report.txid,
            if claim == Claim::Paid {
                "paid"
            } else {
                "did not pay"
            },
            report.address
        );
    }
    for output in &report.outputs {
        let owned = if output.spend_sig == SpendSig::Valid {
            ", ownership shown"
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "  output {} (k = {}): {} sats{owned}",
            output.vout, output.k, output.amount_sats
        );
    }
    if let Some(chain) = &report.chain {
        let _ = writeln!(
            out,
            "  block {} ({}), {} confirmation(s)",
            chain.height, chain.block_hash, chain.confirmations
        );
    }
    let stamp = match report.timestamp {
        TimestampStatus::Absent => "none".into(),
        TimestampStatus::Pending => "not yet in a Bitcoin block".into(),
        TimestampStatus::HeaderMissing { height } => {
            format!("Bitcoin block {height}, not checked (no header)")
        }
        TimestampStatus::PaymentUnconfirmed { height, .. } => format!("Bitcoin block {height}"),
        TimestampStatus::BeforePayment { height, .. } => {
            format!("Bitcoin block {height}, before the payment")
        }
        TimestampStatus::TooClose { height, .. } => {
            format!("Bitcoin block {height}, too close to the payment")
        }
        TimestampStatus::AfterPayment { height, .. } => {
            format!("Bitcoin block {height}, not before the payment")
        }
    };
    let _ = writeln!(out, "  code timestamp: {stamp}");
    for caveat in &report.caveats {
        let _ = writeln!(out, "  note: {}", caveat.text);
    }
    for step in &report.steps {
        let _ = writeln!(
            out,
            "  [{}] {}: {}",
            if step.ok { "ok" } else { "FAIL" },
            step.step,
            step.detail
        );
    }
    if !report.scope_note.is_empty() {
        let _ = writeln!(out, "  scope: {}", report.scope_note);
    }
    out
}
