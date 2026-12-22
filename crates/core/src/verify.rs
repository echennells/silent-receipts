//! Checking receipts.

use bdk_sp::bitcoin::block::Header;
use bdk_sp::bitcoin::hashes::Hash;
use bdk_sp::bitcoin::secp256k1::{schnorr, Message, PublicKey, Secp256k1, XOnlyPublicKey};
use bdk_sp::bitcoin::{BlockHash, Network, Txid};
use bdk_sp::encoding::SilentPaymentCode;
use serde::{Serialize, Serializer};

use crate::dleq;
use crate::evidence::{CheckedTransaction, EvidenceError};
use crate::inputs::KeyKnowledge;
use crate::network::{code_fits, network_name};
use crate::ots::OtsProof;
use crate::payments;
use crate::receipt::{
    check_verifier_name, ownership_digest, Claim, ParseError, Prover, Receipt, Statement, VERSION,
};

/// The answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Verdict {
    /// The transaction is in the chain and paid the code, and the code is genuine.
    PaidProven,
    /// The transaction is in the chain and paid the code nothing.
    NotPaidProven,
    /// An output matches the code, but nothing shows that the code is genuine. It
    /// could have been built afterwards to match somebody else's payment.
    PaidCodeUnverified,
    /// Consistent so far, but the transaction is not in the chain, or not deep enough.
    Unconfirmed,
    /// False, altered, or not what was asked for.
    Invalid,
}

impl Verdict {
    /// Whether the receipt settles the question.
    pub fn is_proven(self) -> bool {
        matches!(self, Self::PaidProven | Self::NotPaidProven)
    }
}

/// What the verifier knows and requires.
#[derive(Clone, Debug)]
pub struct Policy {
    /// The code the question is about, from the verifier's own records.
    pub expected_address: Option<String>,
    /// The transaction the question is about, from the verifier's own records.
    pub expected_txid: Option<Txid>,
    /// The name the receipt must be issued to.
    pub expected_verifier: Option<String>,
    /// The verifier's own statement that they knew `expected_address` before the
    /// payment, for example from an invoice. This replaces a timestamp. It has no
    /// effect without `expected_address`.
    pub code_known_before_payment: bool,
    /// Confirmations needed for a "proven" verdict. Values below 1 count as 1.
    pub min_confirmations: u32,
    /// How many blocks the timestamp must be older than a payment on mainnet.
    pub min_gap_blocks: u32,
    /// How many seconds the timestamp must be older than a payment on any other
    /// network, where heights cannot be compared.
    pub min_gap_secs: u32,
    /// Bitcoin *mainnet* headers by height, from a source the verifier trusts. The
    /// heights needed are listed by [`Receipt::timestamp_heights`].
    pub bitcoin_headers: Vec<(u32, Header)>,
}

impl Default for Policy {
    /// One confirmation, and a timestamp about a day older than the payment. The gap
    /// makes it hard to build a code for a payment seen waiting in the mempool.
    fn default() -> Self {
        Policy {
            expected_address: None,
            expected_txid: None,
            expected_verifier: None,
            code_known_before_payment: false,
            min_confirmations: 1,
            min_gap_blocks: 144,
            min_gap_secs: 86_400,
            bitcoin_headers: vec![],
        }
    }
}

/// How old the silent payment code is known to be.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "status")]
pub enum TimestampStatus {
    /// The receipt has no timestamp.
    Absent,
    /// The timestamp has not reached a Bitcoin block yet.
    Pending,
    /// The verifier did not supply the Bitcoin header needed to check it.
    HeaderMissing {
        /// The height needed.
        height: u32,
    },
    /// The payment is not in a block, so there is nothing to compare with.
    PaymentUnconfirmed {
        /// Bitcoin block holding the timestamp.
        height: u32,
        /// That block's time.
        time: u32,
    },
    /// The code is older than the payment, by at least the required gap.
    BeforePayment {
        /// Bitcoin block holding the timestamp.
        height: u32,
        /// That block's time.
        time: u32,
    },
    /// The code is older than the payment, but by less than the required gap.
    TooClose {
        /// Bitcoin block holding the timestamp.
        height: u32,
        /// That block's time.
        time: u32,
    },
    /// The code is not shown to be older than the payment.
    AfterPayment {
        /// Bitcoin block holding the timestamp.
        height: u32,
        /// That block's time.
        time: u32,
    },
}

/// Whether the receiver showed that they can spend an output.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SpendSig {
    /// Signed with the output's own key.
    Valid,
    /// Not signed. The receipt shows detection, not ownership.
    None,
}

/// A payment found by the verifier.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ReportOutput {
    /// Output number.
    pub vout: u32,
    /// BIP352 output counter.
    pub k: u32,
    /// Its value.
    pub amount_sats: u64,
    /// Whether ownership was shown.
    pub spend_sig: SpendSig,
}

/// Where the transaction is in the chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct ChainStatus {
    /// Block height.
    pub height: u32,
    /// Block hash.
    #[serde(serialize_with = "as_text")]
    pub block_hash: BlockHash,
    /// Block time, in Unix seconds.
    pub block_time: u32,
    /// 1 for a transaction in the tip.
    pub confirmations: u32,
}

fn as_text<S: Serializer>(hash: &BlockHash, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_str(hash)
}

/// One check, in the order performed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Step {
    /// Stable name of the check.
    pub step: &'static str,
    /// Whether it passed. Only the last step of a report can fail.
    pub ok: bool,
    /// One sentence for people.
    pub detail: String,
}

/// Something the verifier should know before relying on the verdict.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Caveat {
    /// Stable name.
    pub code: &'static str,
    /// One sentence for people.
    pub text: String,
}

impl Caveat {
    /// Build a caveat, for callers that add their own.
    pub fn new(code: &'static str, text: impl Into<String>) -> Self {
        Caveat {
            code,
            text: text.into(),
        }
    }
}

/// The complete result. Everything in it was computed by the verifier, except that
/// after an `INVALID` verdict the identifying fields repeat what the receipt said.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Report {
    /// The answer.
    pub verdict: Verdict,
    /// Who issued the receipt.
    pub prover: Option<Prover>,
    /// What it claims.
    pub claim: Option<Claim>,
    /// Network name.
    pub network: String,
    /// The silent payment code.
    pub address: String,
    /// The transaction.
    pub txid: String,
    /// Whom the receipt was issued to.
    pub verifier: String,
    /// The payments found.
    pub outputs: Vec<ReportOutput>,
    /// Their total value.
    pub total_sats: u64,
    /// Block and confirmations, if confirmed.
    pub chain: Option<ChainStatus>,
    /// Age of the code.
    pub timestamp: TimestampStatus,
    /// What to keep in mind.
    pub caveats: Vec<Caveat>,
    /// Every check, in order.
    pub steps: Vec<Step>,
    /// What this kind of receipt does and does not say.
    pub scope_note: String,
}

impl Report {
    /// The report for input that is not a receipt at all.
    pub fn unreadable(error: &ParseError) -> Self {
        let mut report = Report {
            verdict: Verdict::Invalid,
            prover: None,
            claim: None,
            network: String::new(),
            address: String::new(),
            txid: String::new(),
            verifier: String::new(),
            outputs: vec![],
            total_sats: 0,
            chain: None,
            timestamp: TimestampStatus::Absent,
            caveats: vec![],
            steps: vec![],
            scope_note: String::new(),
        };
        report.steps.push(Step {
            step: "read_receipt",
            ok: false,
            detail: error.to_string(),
        });
        report
    }

    /// The report for a receipt whose chain data failed [`CheckedTransaction::check`].
    pub fn bad_evidence(receipt: &Receipt, error: &EvidenceError) -> Self {
        let mut report = Report::start(receipt);
        report.reject(error.step(), error.to_string());
        report
    }

    /// The report for a receipt about a transaction that the verifier's chain source
    /// has never heard of.
    pub fn unknown_transaction(receipt: &Receipt) -> Self {
        let mut report = Report::start(receipt);
        report.verdict = Verdict::Unconfirmed;
        report.steps.push(Step {
            step: "check_block",
            ok: false,
            detail: "the chain source does not know this transaction".into(),
        });
        report
    }

    fn start(receipt: &Receipt) -> Self {
        Report {
            verdict: Verdict::Invalid,
            prover: Some(receipt.prover),
            claim: Some(receipt.claim),
            network: receipt.network.clone(),
            address: receipt.address.clone(),
            txid: receipt.txid.clone(),
            verifier: receipt.verifier.clone(),
            outputs: vec![],
            total_sats: 0,
            chain: None,
            timestamp: TimestampStatus::Absent,
            caveats: vec![],
            steps: vec![],
            scope_note: scope_note(receipt.prover, receipt.not_payable.is_some()).into(),
        }
    }

    fn pass(&mut self, step: &'static str, detail: impl Into<String>) {
        self.steps.push(Step {
            step,
            ok: true,
            detail: detail.into(),
        });
    }

    fn reject(&mut self, step: &'static str, detail: impl Into<String>) {
        self.verdict = Verdict::Invalid;
        self.outputs.clear();
        self.total_sats = 0;
        self.steps.push(Step {
            step,
            ok: false,
            detail: detail.into(),
        });
    }
}

impl Receipt {
    /// Heights of the Bitcoin mainnet headers that [`verify`] needs to check this
    /// receipt's timestamp. Empty if there is none, or none that is usable.
    pub fn timestamp_heights(&self) -> Vec<u32> {
        let Some(Ok(bytes)) = self.timestamp.as_ref().map(hex::decode) else {
            return vec![];
        };
        OtsProof::parse(&bytes)
            .map(|proof| proof.bitcoin.iter().map(|a| a.height).collect())
            .unwrap_or_default()
    }
}

/// Check a receipt against a checked transaction.
///
/// This never fails and never panics on hostile input: whatever is wrong ends up in
/// the report.
pub fn verify(receipt: &Receipt, tx: &CheckedTransaction, policy: &Policy) -> Report {
    let mut report = Report::start(receipt);
    if let Err((step, detail)) = run(receipt, tx, policy, &mut report) {
        report.reject(step, detail);
    }
    report
}

type Failure = (&'static str, String);

fn run(
    receipt: &Receipt,
    tx: &CheckedTransaction,
    policy: &Policy,
    report: &mut Report,
) -> Result<(), Failure> {
    let code = read_receipt(receipt, tx)?;
    report.pass(
        "read_receipt",
        "a well-formed receipt about this transaction",
    );

    check_expectations(receipt, policy, report)?;

    let inputs = tx.input_keys().len();
    report.pass(
        "authenticate_inputs",
        format!(
            "every coin was looked up in the transaction that created it; {inputs} input key(s) \
             feed the shared secret"
        ),
    );
    if let Some(inclusion) = tx.inclusion() {
        report.chain = Some(ChainStatus {
            height: inclusion.height,
            block_hash: inclusion.block_hash,
            block_time: inclusion.block_time,
            confirmations: inclusion.confirmations,
        });
    }

    let digest = Statement {
        network: tx.network(),
        prover: receipt.prover,
        claim: receipt.claim,
        txid: tx.txid(),
        address: &receipt.address,
        verifier: &receipt.verifier,
    }
    .digest();
    let payments = match check_secret(receipt, tx, &code, &digest, report)? {
        None => vec![],
        Some(secret) => {
            let payments = payments::find(tx.transaction(), &code.spend, &secret);
            report.pass(
                "find_payments",
                format!(
                    "tried {} derived keys against every output; {} match",
                    payments::slots(tx.transaction()),
                    payments.len()
                ),
            );
            payments
        }
    };

    match (receipt.claim, payments.is_empty()) {
        (Claim::Paid, true) => {
            return Err((
                "check_claim",
                "claims a payment, but no output pays this code".into(),
            ))
        }
        (Claim::NotPaid, false) => {
            let vouts: Vec<u32> = payments.iter().map(|p| p.vout).collect();
            return Err((
                "check_claim",
                format!("claims no payment, but output(s) {vouts:?} do pay this code"),
            ));
        }
        _ => {}
    }
    let listed = receipt.outputs.iter().map(|o| (o.vout, o.k, o.amount_sats));
    if !listed.eq(payments.iter().map(|p| (p.vout, p.k, p.amount_sats))) {
        return Err((
            "check_claim",
            "the outputs listed are not the outputs that pay this code".into(),
        ));
    }
    report.pass(
        "check_claim",
        match receipt.claim {
            Claim::Paid => "the outputs listed, and no others, pay this code",
            Claim::NotPaid => "no output pays this code",
        },
    );

    for (listed, payment) in receipt.outputs.iter().zip(&payments) {
        let spend_sig = check_ownership(
            receipt,
            listed.spend_sig.as_deref(),
            payment.vout,
            tx,
            &digest,
        )?;
        if spend_sig == SpendSig::Valid {
            report.pass(
                "check_ownership",
                format!(
                    "the prover could spend output {} when the receipt was issued; it may have \
                     been spent since",
                    payment.vout
                ),
            );
        }
        report.outputs.push(ReportOutput {
            vout: payment.vout,
            k: payment.k,
            amount_sats: payment.amount_sats,
            spend_sig,
        });
        report.total_sats += payment.amount_sats;
    }

    report.timestamp = check_timestamp(receipt, tx, policy)?;
    if let TimestampStatus::BeforePayment { height, .. } = report.timestamp {
        report.pass(
            "check_timestamp",
            format!("Bitcoin block {height} shows that the code is older than the payment"),
        );
    }

    conclude(receipt, tx, policy, report);
    Ok(())
}

/// Format checks, and agreement between the receipt and the transaction.
fn read_receipt(receipt: &Receipt, tx: &CheckedTransaction) -> Result<SilentPaymentCode, Failure> {
    let fail = |detail: &str| Err(("read_receipt", detail.to_string()));
    if receipt.version != VERSION {
        return fail("unknown version");
    }
    if let Err(problem) = check_verifier_name(&receipt.verifier) {
        return fail(problem);
    }
    let Ok(code) = SilentPaymentCode::try_from(receipt.address.as_str()) else {
        return fail("the address is not a silent payment code");
    };
    // One code, one spelling: the text is signed, stamped and compared.
    if code.to_string() != receipt.address {
        return fail("the silent payment code is not in its standard form");
    }
    if receipt.network != network_name(tx.network()) || !code_fits(code.network, tx.network()) {
        return fail("the receipt, the code and the transaction are not all on one network");
    }
    if receipt.txid != tx.txid().to_string() {
        return fail("the receipt is about a different transaction");
    }
    Ok(code)
}

fn check_expectations(
    receipt: &Receipt,
    policy: &Policy,
    report: &mut Report,
) -> Result<(), Failure> {
    let txid = policy.expected_txid.map(|t| t.to_string());
    let mut checked = vec![];
    for (what, expected, actual, caveat) in [
        (
            "code",
            policy.expected_address.as_ref(),
            &receipt.address,
            "address_not_checked",
        ),
        (
            "transaction",
            txid.as_ref(),
            &receipt.txid,
            "txid_not_checked",
        ),
        (
            "verifier",
            policy.expected_verifier.as_ref(),
            &receipt.verifier,
            "verifier_not_checked",
        ),
    ] {
        match expected {
            Some(expected) if expected == actual => checked.push(what),
            Some(expected) => {
                return Err((
                    "check_expectations",
                    format!("expected {what} {expected}, but the receipt is about {actual}"),
                ))
            }
            None => report.caveats.push(Caveat::new(
                caveat,
                format!("You did not say which {what} you expect, so the receipt's own was used."),
            )),
        }
    }
    if !checked.is_empty() {
        report.pass(
            "check_expectations",
            format!("matches the expected {}", checked.join(", ")),
        );
    }
    Ok(())
}

/// Establish the genuine shared secret, or that none exists.
fn check_secret(
    receipt: &Receipt,
    tx: &CheckedTransaction,
    code: &SilentPaymentCode,
    digest: &[u8; 32],
    report: &mut Report,
) -> Result<Option<PublicKey>, Failure> {
    let step = "check_secret";
    let shared = match (tx.shared(), receipt.not_payable) {
        (Err(actual), Some(stated)) if actual == stated => {
            if receipt.shared_secret.is_some() || receipt.dleq_proof.is_some() {
                return Err((step, "gives a shared secret where none can exist".into()));
            }
            report.pass(
                step,
                format!(
                    "this transaction cannot make a silent payment: {}",
                    actual.explain()
                ),
            );
            return Ok(None);
        }
        (Err(actual), _) => {
            return Err((
                step,
                format!(
                    "the transaction cannot make a silent payment: {}",
                    actual.explain()
                ),
            ))
        }
        (Ok(_), Some(stated)) => {
            return Err((
                step,
                format!("the receipt says that {}, which is false", stated.explain()),
            ))
        }
        (Ok(shared), None) => shared,
    };
    let (Some(secret), Some(proof)) = (&receipt.shared_secret, &receipt.dleq_proof) else {
        return Err((step, "the shared secret or its proof is missing".into()));
    };
    let secret = lower_hex::<33>(secret)
        .and_then(|b| PublicKey::from_slice(&b).ok())
        .ok_or((
            step,
            "the shared secret is not a compressed point".to_string(),
        ))?;
    let proof =
        lower_hex::<64>(proof).ok_or((step, "the proof is not 64 bytes of hex".to_string()))?;

    // The receiver knows b with B_scan = b·G and S = b·T, where T is the tweak point.
    // The sender knows t with T = t·G and S = t·B_scan. Same S, roles swapped.
    let (public, base) = match receipt.prover {
        Prover::Receiver => (&code.scan, &shared.tweak_point),
        Prover::Sender => (&shared.tweak_point, &code.scan),
    };
    if !dleq::verify(public, base, &secret, &proof, Some(digest)) {
        return Err((
            step,
            "the shared secret is not proven genuine for this statement: it, or something the \
             proof covers, was altered"
                .into(),
        ));
    }
    report.pass(
        step,
        match receipt.prover {
            Prover::Receiver => "proven genuine by the holder of the code's scan key",
            Prover::Sender => "proven genuine by the holder of the transaction's input keys",
        },
    );
    Ok(Some(secret))
}

fn check_ownership(
    receipt: &Receipt,
    signature: Option<&str>,
    vout: u32,
    tx: &CheckedTransaction,
    digest: &[u8; 32],
) -> Result<SpendSig, Failure> {
    let Some(signature) = signature else {
        return Ok(SpendSig::None);
    };
    let valid = receipt.prover == Prover::Receiver && {
        let message = Message::from_digest(ownership_digest(digest, vout));
        let key = payments::output_key(&tx.transaction().output[vout as usize].script_pubkey)
            .and_then(|k| XOnlyPublicKey::from_slice(k).ok());
        let signature =
            lower_hex::<64>(signature).and_then(|b| schnorr::Signature::from_slice(&b).ok());
        key.zip(signature).is_some_and(|(key, signature)| {
            Secp256k1::verification_only()
                .verify_schnorr(&signature, &message, &key)
                .is_ok()
        })
    };
    if valid {
        Ok(SpendSig::Valid)
    } else {
        Err((
            "check_ownership",
            format!("the ownership signature for output {vout} is not valid"),
        ))
    }
}

/// Date the code. A timestamp that is false makes the receipt invalid. One that is
/// merely unfinished or too young only means that the code's age is not established.
fn check_timestamp(
    receipt: &Receipt,
    tx: &CheckedTransaction,
    policy: &Policy,
) -> Result<TimestampStatus, Failure> {
    let fail = |detail: String| ("check_timestamp", detail);
    let Some(encoded) = &receipt.timestamp else {
        return Ok(TimestampStatus::Absent);
    };
    let bytes = hex::decode(encoded).map_err(|_| fail("the timestamp is not hex".into()))?;
    let proof = OtsProof::parse(&bytes).map_err(|e| fail(e.to_string()))?;
    if !proof.commits_to(&receipt.address) {
        return Err(fail(
            "the timestamp is for something other than this code".into(),
        ));
    }

    let mut missing = None;
    let mut earliest: Option<(u32, u32)> = None;
    for attestation in &proof.bitcoin {
        let height = attestation.height;
        match policy.bitcoin_headers.iter().find(|(h, _)| *h == height) {
            None => missing = missing.or(Some(height)),
            Some((_, header)) => {
                if header.merkle_root.to_byte_array() != attestation.merkle_root {
                    return Err(fail(format!(
                        "Bitcoin block {height} does not contain the timestamp"
                    )));
                }
                // Attestations are sorted by height, so the first is the earliest.
                earliest = earliest.or(Some((height, header.time)));
            }
        }
    }
    let Some((height, time)) = earliest else {
        return Ok(match missing {
            Some(height) => TimestampStatus::HeaderMissing { height },
            None => TimestampStatus::Pending,
        });
    };
    let Some(paid) = tx.inclusion() else {
        return Ok(TimestampStatus::PaymentUnconfirmed { height, time });
    };
    // Timestamps live in Bitcoin mainnet. For a payment there, compare heights. For
    // any other chain only the clocks can be compared, and those are loose.
    let (stamped, paid, gap) = if tx.network() == Network::Bitcoin {
        (height, paid.height, policy.min_gap_blocks)
    } else {
        (time, paid.block_time, policy.min_gap_secs)
    };
    Ok(match paid.checked_sub(stamped) {
        None | Some(0) => TimestampStatus::AfterPayment { height, time },
        Some(age) if age < gap => TimestampStatus::TooClose { height, time },
        Some(_) => TimestampStatus::BeforePayment { height, time },
    })
}

fn conclude(receipt: &Receipt, tx: &CheckedTransaction, policy: &Policy, report: &mut Report) {
    let needed = policy.min_confirmations.max(1);
    let confirmations = tx.inclusion().map_or(0, |i| i.confirmations);
    if (1..6).contains(&confirmations) {
        report.caveats.push(Caveat::new(
            "few_confirmations",
            format!("Only {confirmations} confirmation(s) so far. A reorganisation could still undo it."),
        ));
    }
    if tx
        .input_keys()
        .iter()
        .any(|i| i.knowledge == KeyKnowledge::None)
    {
        report.caveats.push(Caveat::new(
            "script_path_input",
            "Some input is a taproot script-path spend, so its key is not known to belong to anyone.",
        ));
    }
    if receipt.claim == Claim::Paid
        && receipt.prover == Prover::Sender
        && tx.transaction().input.len() > 1
    {
        report.caveats.push(Caveat::new(
            "shared_inputs",
            "The transaction has several inputs. If they belonged to different people, this shows \
             that the code was paid, but not by whom.",
        ));
    }

    let address_known = policy.expected_address.is_some();
    let code_is_genuine = match (receipt.claim, receipt.prover) {
        (Claim::NotPaid, _) => true,
        // A receiver chooses the code, so its age matters.
        (Claim::Paid, Prover::Receiver) => {
            matches!(report.timestamp, TimestampStatus::BeforePayment { .. })
                || (address_known && policy.code_known_before_payment)
        }
        // A sender cannot choose somebody else's code, so it is enough to know whose it is.
        (Claim::Paid, Prover::Sender) => address_known,
    };
    if !code_is_genuine {
        report.caveats.push(Caveat::new(
            "code_not_verified",
            match receipt.prover {
                Prover::Receiver => {
                    "Nothing shows that the code existed before the payment. Anyone can build a \
                     code afterwards that matches an existing output. Ask for a timestamped code, \
                     or compare it with one you recorded before the payment."
                }
                Prover::Sender => {
                    "Nothing shows whose code this is. Compare it with the one the recipient \
                     published."
                }
            },
        ));
    }

    report.verdict = if confirmations < needed {
        report.steps.push(Step {
            step: "check_block",
            ok: false,
            detail: match confirmations {
                0 => "the transaction is not in a block".into(),
                n => format!("{n} confirmation(s), but {needed} are required"),
            },
        });
        Verdict::Unconfirmed
    } else {
        report.pass(
            "check_block",
            format!("in the best chain, with {confirmations} confirmation(s)"),
        );
        match receipt.claim {
            Claim::NotPaid => Verdict::NotPaidProven,
            Claim::Paid if code_is_genuine => Verdict::PaidProven,
            Claim::Paid => Verdict::PaidCodeUnverified,
        }
    };
}

/// Hex has two spellings per letter. Accept one, so that a receipt has one form.
fn lower_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.bytes().any(|b| b.is_ascii_uppercase()) {
        return None;
    }
    hex::decode(text).ok()?.try_into().ok()
}

fn scope_note(prover: Prover, discloses_nothing: bool) -> &'static str {
    if discloses_nothing {
        return "This statement follows from public data alone. It is about one transaction, and \
                discloses nothing about the code's owner.";
    }
    match prover {
        Prover::Receiver => {
            "This receipt is about one code and one transaction. It does not say who paid, or that \
             the code received nothing elsewhere. The shared secret in it also reveals payments to \
             labelled variants of the code, and payments in other transactions made with the same \
             input keys. Anyone holding the file can check it, not only the person named."
        }
        Prover::Sender => {
            "This receipt is about one code and one transaction. It shows that whoever issued it \
             knows the secret behind the transaction's inputs. The shared secret in it also reveals \
             payments to labelled variants of the code, and payments to it in other transactions \
             made with the same input keys. Anyone holding the file can check it, not only the \
             person named."
        }
    }
}
