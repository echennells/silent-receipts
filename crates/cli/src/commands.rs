//! The receipt commands.

use std::path::Path;

use bdk_sp::bitcoin::secp256k1::SecretKey;
use bdk_sp::bitcoin::{Network, Txid};
use serde_json::json;
use silent_receipts::ots::OtsProof;
use silent_receipts::*;

use crate::args::{self, Args, Spec};
use crate::chain::{self, View, SOURCE_OPTIONS};
use crate::files::{self, Cache};
use crate::wallet::SenderFile;
#[allow(unused_imports)]
use crate::FAILED;
use crate::{Fail, NOT_PROVEN, OK};

fn spec(values: &[&'static str], switches: &'static [&'static str]) -> Spec {
    Spec {
        values: values.to_vec(),
        repeatable: &["--sender"],
        switches,
    }
}

fn txid(args: &Args) -> Result<Txid, Fail> {
    args.require("--txid")?
        .parse()
        .map_err(|_| Fail::Usage("--txid: not a transaction id".into()))
}

pub fn keygen(raw: &[String]) -> Result<i32, Fail> {
    let args = args::parse(&spec(&["--network", "--out"], &[]), raw)?;
    let network = files::network_arg(args.or("--network", "signet"))?;
    let path = args.or("--out", "data/keys.json");
    let address = files::keygen(path, network)?;
    eprintln!("Keys written to {path}, readable only by you. Keep them private and backed up.");
    eprintln!(
        "Timestamp the code now, before anyone pays it, or receipts cannot show it is genuine:"
    );
    eprintln!("  printf '%s' {address} > address.txt && ots stamp address.txt");
    println!("{address}");
    Ok(OK)
}

pub fn address(raw: &[String]) -> Result<i32, Fail> {
    let args = args::parse(&spec(&["--keys"], &[]), raw)?;
    let (network, keys) = files::load_keys(args.or("--keys", "data/keys.json"))?;
    println!("{}", keys.code(network));
    Ok(OK)
}

const FETCH: &[&str] = &[
    "--txid",
    "--network",
    "--esplora",
    "--node",
    "--node-cookie",
    "--block",
    "--cache",
    "--bitcoin-esplora",
];

pub fn fetch(raw: &[String]) -> Result<i32, Fail> {
    let args = args::parse(&spec(FETCH, &[]), raw)?;
    let network = files::network_arg(args.or("--network", "signet"))?;
    let txid = txid(&args)?;
    let Some(fetched) = chain::fetch(&args, network, &txid, None)? else {
        return Err(Fail::Op(format!("the chain source does not know {txid}")));
    };
    let tx = CheckedTransaction::check(&fetched.evidence, fetched.anchor.as_ref())
        .map_err(|e| Fail::Op(format!("the chain source served bad data: {e}")))?;
    let cache = Cache::new(args.or("--cache", "data/cache"));
    let out = json!({
        "txid": txid.to_string(),
        "confirmations": tx.inclusion().map_or(0, |i| i.confirmations),
        "height": tx.inclusion().map(|i| i.height),
        "evidence": cache.evidence_path(&txid),
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&out).expect("serializes")
    );
    Ok(OK)
}

fn prove_spec() -> Vec<&'static str> {
    let mut values = vec!["--txid", "--verifier", "--out", "--timestamp"];
    values.extend(SOURCE_OPTIONS);
    values
}

fn options<'a>(args: &'a Args, timestamp: Option<&'a [u8]>) -> Result<ProveOptions<'a>, Fail> {
    Ok(ProveOptions {
        timestamp,
        ownership: args.has("--own"),
        allow_unconfirmed: args.has("--allow-unconfirmed"),
        allow_unproven_inputs: args.has("--allow-unproven-inputs"),
        allow_sender_denial: args.has("--allow-not-paid"),
        ..ProveOptions::new(args.require("--verifier")?, files::random32()?)
    })
}

fn checked_for_proving(
    args: &Args,
    network: Network,
    txid: &Txid,
) -> Result<CheckedTransaction, Fail> {
    match chain::check(args, network, txid, None)? {
        None => Err(Fail::Op(format!("the chain source does not know {txid}"))),
        Some((Ok(tx), _)) => Ok(tx),
        Some((Err(e), _)) => Err(Fail::Op(format!("the chain data does not check out: {e}"))),
    }
}

fn emit(args: &Args, receipt: &Receipt) -> Result<i32, Fail> {
    let json = receipt.to_json();
    match args.get("--out") {
        Some(path) => files::write_receipt(Path::new(path), &format!("{json}\n"))?,
        None => println!("{json}"),
    }
    let outputs: Vec<String> = receipt
        .outputs
        .iter()
        .map(|o| format!("{} ({} sats)", o.vout, o.amount_sats))
        .collect();
    eprintln!(
        "{:?} receipt for {:?}: {}",
        receipt.prover,
        receipt.verifier,
        match (receipt.claim, receipt.not_payable) {
            (_, Some(reason)) => format!("not paid: {}", reason.explain()),
            (Claim::NotPaid, None) => "not paid".into(),
            (Claim::Paid, _) => format!("paid by output(s) {}", outputs.join(", ")),
        }
    );
    Ok(OK)
}

pub fn prove(raw: &[String]) -> Result<i32, Fail> {
    let mut values = prove_spec();
    values.push("--keys");
    let switches = &[
        "--own",
        "--allow-unconfirmed",
        "--allow-unproven-inputs",
        "--offline",
    ];
    let args = args::parse(&spec(&values, switches), raw)?;
    let txid = txid(&args)?;
    args.require("--verifier")?;
    let (network, keys) = files::load_keys(args.or("--keys", "data/keys.json"))?;
    let timestamp = args.get("--timestamp").map(files::read_bytes).transpose()?;
    let options = options(&args, timestamp.as_deref())?;
    let tx = checked_for_proving(&args, network, &txid)?;
    let receipt = prove_received(&keys, &tx, &options).map_err(|e| Fail::Op(e.to_string()))?;
    emit(&args, &receipt)
}

pub fn prove_sent(raw: &[String]) -> Result<i32, Fail> {
    let mut values = prove_spec();
    values.extend(["--to", "--sender"]);
    let switches = &[
        "--allow-not-paid",
        "--allow-unconfirmed",
        "--allow-unproven-inputs",
        "--offline",
    ];
    let args = args::parse(&spec(&values, switches), raw)?;
    let txid = txid(&args)?;
    args.require("--verifier")?;
    let code = parse_code(args.require("--to")?)
        .ok_or_else(|| Fail::Usage("--to: not a silent payment code of version 0".into()))?;
    let mut network = None;
    let mut keys: Vec<SecretKey> = vec![];
    let paths = match args.all("--sender") {
        paths if paths.is_empty() => vec!["data/sender.json"],
        paths => paths,
    };
    for path in paths {
        let file = SenderFile::load(path)?;
        let this = file.network()?;
        if network.is_some_and(|n| n != this) {
            return Err(Fail::Usage(
                "the sender files are for different networks".into(),
            ));
        }
        network = Some(this);
        keys.extend(file.all_keys()?);
    }
    let network = network.expect("at least one sender file");
    let options = options(&args, None)?;
    let tx = checked_for_proving(&args, network, &txid)?;
    let receipt = silent_receipts::prove_sent(&keys, &code, &tx, &options)
        .map_err(|e| Fail::Op(e.to_string()))?;
    emit(&args, &receipt)
}

pub fn verify(raw: &[String]) -> Result<i32, Fail> {
    let mut values = vec![
        "--receipt",
        "--evidence",
        "--expect-address",
        "--expect-txid",
        "--expect-verifier",
        "--min-confirmations",
        "--min-gap-blocks",
        "--min-gap-secs",
        "--format",
    ];
    values.extend(SOURCE_OPTIONS);
    let args = args::parse(
        &spec(&values, &["--code-known-before-payment", "--offline"]),
        raw,
    )?;
    let format = args.or("--format", "json");
    if !matches!(format, "json" | "text") {
        return Err(Fail::Usage("--format: json or text".into()));
    }
    let defaults = Policy::default();
    let policy = Policy {
        expected_address: args.get("--expect-address").map(str::to_owned),
        expected_txid: args.parsed("--expect-txid")?,
        expected_verifier: args.get("--expect-verifier").map(str::to_owned),
        code_known_before_payment: args.has("--code-known-before-payment"),
        min_confirmations: args
            .parsed("--min-confirmations")?
            .unwrap_or(defaults.min_confirmations),
        min_gap_blocks: args
            .parsed("--min-gap-blocks")?
            .unwrap_or(defaults.min_gap_blocks),
        min_gap_secs: args
            .parsed("--min-gap-secs")?
            .unwrap_or(defaults.min_gap_secs),
        bitcoin_headers: vec![],
    };
    if policy.code_known_before_payment && policy.expected_address.is_none() {
        return Err(Fail::Usage(
            "--code-known-before-payment needs --expect-address: say which code you knew".into(),
        ));
    }
    let supplied: Option<TxEvidence> = args
        .get("--evidence")
        .map(|path| {
            serde_json::from_str(&files::read(path)?).map_err(|e| Fail::Op(format!("{path}: {e}")))
        })
        .transpose()?;

    let text = files::read(args.require("--receipt")?)?;
    let report = match Receipt::from_json(&text) {
        Err(e) => Report::unreadable(&e),
        Ok(receipt) => {
            let network = receipt.network().expect("checked when parsed");
            let txid: Txid = receipt.txid.parse().expect("checked when parsed");
            match chain::check(&args, network, &txid, supplied)? {
                None => Report::unknown_transaction(&receipt),
                Some((Err(e), _)) => Report::bad_evidence(&receipt, &e),
                Some((Ok(tx), view)) => {
                    // Headers are fetched only for a receipt that gets as far as its
                    // timestamp, so a forged one costs no requests.
                    let mut report = silent_receipts::verify(&receipt, &tx, &policy);
                    if matches!(report.timestamp, TimestampStatus::HeaderMissing { .. }) {
                        let headers =
                            chain::bitcoin_headers(&args, network, &receipt.timestamp_heights());
                        report = silent_receipts::verify(
                            &receipt,
                            &tx,
                            &Policy {
                                bitcoin_headers: headers,
                                ..policy
                            },
                        );
                    }
                    if let View::Saved(source, at) = view {
                        report.caveats.push(Caveat::new(
                            "offline",
                            format!("Checked against chain data saved earlier from {source} (Unix time {at}), not against the chain as it is now."),
                        ));
                    }
                    report
                }
            }
        }
    };
    match format {
        "json" => println!(
            "{}",
            serde_json::to_string_pretty(&report).expect("serializes")
        ),
        _ => print!("{}", crate::text::report(&report)),
    }
    Ok(if report.verdict.is_proven() {
        OK
    } else {
        NOT_PROVEN
    })
}

/// Show a receipt's timestamp, or attach a newer one: it is not covered by the proof.
pub fn timestamp(raw: &[String]) -> Result<i32, Fail> {
    let args = args::parse(&spec(&["--receipt", "--ots", "--out"], &[]), raw)?;
    let path = args.require("--receipt")?;
    let mut receipt =
        Receipt::from_json(&files::read(path)?).map_err(|e| Fail::Op(format!("{path}: {e}")))?;
    if let Some(ots) = args.get("--ots") {
        let bytes = files::read_bytes(ots)?;
        let proof = OtsProof::parse(&bytes).map_err(|e| Fail::Op(format!("{ots}: {e}")))?;
        if !proof.commits_to(&receipt.address) {
            return Err(Fail::Op(format!(
                "{ots} stamps something other than {}. Stamp a file holding exactly the code, with no newline",
                receipt.address
            )));
        }
        receipt.timestamp = Some(hex::encode(&bytes));
        let out = args.or("--out", path);
        files::write_receipt(Path::new(out), &format!("{}\n", receipt.to_json()))?;
        eprintln!("Timestamp attached; receipt written to {out}");
    } else if args.get("--out").is_some() {
        return Err(Fail::Usage("--out only goes with --ots".into()));
    }
    let status = match receipt.timestamp.as_deref().map(hex::decode) {
        None => json!({"status": "absent"}),
        Some(Err(_)) => json!({"status": "invalid", "detail": "not hex"}),
        Some(Ok(bytes)) => match OtsProof::parse(&bytes) {
            Err(e) => json!({"status": "invalid", "detail": e.to_string()}),
            Ok(proof) => json!({
                "status": if !proof.commits_to(&receipt.address) { "invalid" }
                          else if proof.bitcoin.is_empty() { "pending" } else { "attested" },
                "bitcoin_heights": proof.bitcoin.iter().map(|a| a.height).collect::<Vec<_>>(),
                "calendars_pending": proof.pending,
            }),
        },
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&status).expect("serializes")
    );
    Ok(if status["status"] == "invalid" {
        NOT_PROVEN
    } else {
        OK
    })
}
