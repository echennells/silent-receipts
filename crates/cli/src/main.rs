//! `receipt`: issue and check receipts for Bitcoin silent payments (BIP352).

mod args;
mod chain;
mod commands;
mod files;
mod text;
mod wallet;

use std::process::exit;

/// Success, and for `verify`, a proven verdict.
pub const OK: i32 = 0;
/// Something went wrong that is not about the receipt: files, network, keys.
pub const FAILED: i32 = 1;
/// The command line is wrong.
pub const USAGE: i32 = 2;
/// `verify` ran, and the verdict is not proven.
pub const NOT_PROVEN: i32 = 3;

pub enum Fail {
    Usage(String),
    Op(String),
}

const USAGE_TEXT: &str = "receipt: receipts for Bitcoin silent payments (BIP352)

  receipt keygen      [--network signet] [--out data/keys.json]
  receipt address     [--keys data/keys.json]
  receipt fetch       --txid T [--network signet]                         save chain data
  receipt prove       --txid T --verifier NAME [--keys F] [--own] [--timestamp F.ots] [--out F]
  receipt prove-sent  --txid T --to CODE --verifier NAME [--sender F]... [--out F]
  receipt verify      --receipt F [--evidence F] [--expect-address CODE] [--expect-txid T]
                      [--expect-verifier NAME] [--code-known-before-payment]
                      [--min-confirmations 1] [--min-gap-blocks 144] [--min-gap-secs 86400]
                      [--format json|text]
  receipt timestamp   --receipt F [--ots F.ots [--out F]]                 show or attach
  receipt send        --utxo TXID:VOUT:SATS:SCRIPT [--to CODE] [--amount 21000] [--fee 400]
  receipt spend       --txid T --dest ADDRESS --amount SATS [--fee 400]

Chain data comes from mempool.space for the network unless you give
  --esplora URL, or --node URL [--node-cookie FILE] [--block HASH] (Bitcoin Core).
Timestamps are checked against Bitcoin headers from --bitcoin-esplora URL
(default https://mempool.space/api). --offline uses only data saved in --cache
(default data/cache), and says so in the report.

Proving refuses, unless you allow it: unconfirmed transactions (--allow-unconfirmed),
inputs whose key nobody has shown to know (--allow-unproven-inputs), and, as sender,
stating that a code was not paid (--allow-not-paid).

verify prints a JSON report and exits 0 for PAID_PROVEN or NOT_PAID_PROVEN, 3 for any
other verdict, 1 when it cannot run, and 2 for a wrong command line.";

fn main() {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let Some((command, rest)) = raw.split_first() else {
        eprintln!("{USAGE_TEXT}");
        exit(USAGE);
    };
    let result = match command.as_str() {
        "keygen" => commands::keygen(rest),
        "address" => commands::address(rest),
        "fetch" => commands::fetch(rest),
        "prove" => commands::prove(rest),
        "prove-sent" => commands::prove_sent(rest),
        "verify" => commands::verify(rest),
        "timestamp" => commands::timestamp(rest),
        "send" => wallet::send(rest),
        "spend" => wallet::spend(rest),
        "help" | "--help" | "-h" => {
            println!("{USAGE_TEXT}");
            Ok(OK)
        }
        other => Err(Fail::Usage(format!("unknown command {other:?}"))),
    };
    exit(match result {
        Ok(code) => code,
        Err(Fail::Usage(message)) => {
            eprintln!("receipt: {message}\n\n{USAGE_TEXT}");
            USAGE
        }
        Err(Fail::Op(message)) => {
            eprintln!("receipt: {message}");
            FAILED
        }
    });
}
