//! End to end against a real Bitcoin Core in regtest, without -txindex.
//!
//! Runs only when BITCOIND names a bitcoind binary, with bitcoin-cli beside it:
//!     BITCOIND=/path/to/bitcoind cargo test -p silent-receipts-cli --test regtest

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};

use serde_json::Value;
use silent_receipts::bitcoin::address::Address;
use silent_receipts::bitcoin::key::{Keypair, TapTweak};
use silent_receipts::bitcoin::secp256k1::{Secp256k1, SecretKey};
use silent_receipts::bitcoin::{Network, ScriptBuf};

struct Regtest {
    dir: PathBuf,
    cli: PathBuf,
    rpc_port: u16,
    child: Child,
}

impl Regtest {
    fn start() -> Option<Self> {
        let bitcoind = PathBuf::from(std::env::var_os("BITCOIND")?);
        let cli = bitcoind.with_file_name("bitcoin-cli");
        let dir = std::env::temp_dir().join(format!("receipt-regtest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let rpc_port = 20_000 + (std::process::id() % 20_000) as u16;
        let child = Command::new(&bitcoind)
            .args([
                "-regtest",
                "-listen=0",
                "-txindex=0",
                "-fallbackfee=0.0002",
                "-printtoconsole=0",
            ])
            .arg(format!("-datadir={}", dir.display()))
            .arg(format!("-rpcport={rpc_port}"))
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let node = Regtest {
            dir,
            cli,
            rpc_port,
            child,
        };
        node.rpc(&["-rpcwait", "-rpcwaittimeout=60", "getblockcount"]);
        Some(node)
    }

    fn rpc(&self, args: &[&str]) -> String {
        let out = Command::new(&self.cli)
            .arg("-regtest")
            .arg(format!("-datadir={}", self.dir.display()))
            .arg(format!("-rpcport={}", self.rpc_port))
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "bitcoin-cli {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    fn json(&self, args: &[&str]) -> Value {
        serde_json::from_str(&self.rpc(args)).unwrap()
    }

    fn mine(&self, blocks: u32) -> Vec<String> {
        let address = self.rpc(&["-rpcwallet=miner", "getnewaddress"]);
        let hashes = self.json(&["generatetoaddress", &blocks.to_string(), &address]);
        hashes
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h.as_str().unwrap().to_owned())
            .collect()
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.rpc_port)
    }

    fn cookie(&self) -> String {
        self.dir
            .join("regtest/.cookie")
            .to_string_lossy()
            .into_owned()
    }

    fn receipt(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_receipt"))
            .args(args)
            .current_dir(&self.dir)
            .output()
            .unwrap()
    }

    /// `receipt` with the node as chain source, looking in `block`.
    fn receipt_at(&self, block: &str, args: &[&str]) -> Output {
        let url = self.url();
        let cookie = self.cookie();
        let mut all = args.to_vec();
        all.extend(["--node", &url, "--node-cookie", &cookie, "--block", block]);
        self.receipt(&all)
    }
}

impl Drop for Regtest {
    fn drop(&mut self) {
        let _ = self.rpc(&["stop"]);
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn ok(out: &Output) -> Value {
    assert!(
        out.status.success(),
        "exit {:?}\n{}\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap_or(Value::Null)
}

fn verdict(out: &Output) -> (i32, String) {
    let report: Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&out.stderr)));
    (
        out.status.code().unwrap(),
        report["verdict"].as_str().unwrap().to_owned(),
    )
}

/// The block containing `txid`, among `blocks`.
fn block_of(node: &Regtest, txid: &str, blocks: &[String]) -> String {
    blocks
        .iter()
        .find(|b| {
            node.json(&["getblock", b, "1"])["tx"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t == txid)
        })
        .unwrap()
        .clone()
}

#[test]
fn regtest_end_to_end() {
    let Some(node) = Regtest::start() else {
        eprintln!("BITCOIND is not set: skipping");
        return;
    };
    node.rpc(&["createwallet", "miner"]);
    node.mine(101);

    // The demo sender's key, and its untweaked taproot output.
    let secp = Secp256k1::new();
    let sender_key = SecretKey::from_slice(&[0x5e; 32]).unwrap();
    let (xonly, _) = Keypair::from_secret_key(&secp, &sender_key).x_only_public_key();
    let sender_spk = ScriptBuf::new_p2tr_tweaked(xonly.dangerous_assume_tweaked());
    let sender_address = Address::from_script(&sender_spk, Network::Regtest)
        .unwrap()
        .to_string();
    let sender = serde_json::json!({
        "network": "regtest",
        "privkey": hex::encode(sender_key.secret_bytes()),
        "xonly": xonly.to_string(),
        "address": sender_address,
    });
    std::fs::write(node.dir.join("sender.json"), sender.to_string()).unwrap();

    let funding = node.rpc(&[
        "-rpcwallet=miner",
        "sendtoaddress",
        &sender_address,
        "0.001",
    ]);
    node.mine(1);
    let funding_tx = node.json(&[
        "-rpcwallet=miner",
        "gettransaction",
        &funding,
        "true",
        "true",
    ]);
    let vout = funding_tx["decoded"]["vout"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["scriptPubKey"]["hex"] == sender_spk.to_hex_string())
        .unwrap()["n"]
        .as_u64()
        .unwrap();

    let address = ok(&node.receipt(&["keygen", "--network", "regtest", "--out", "keys.json"]));
    let _ = address;
    let code = String::from_utf8(node.receipt(&["address", "--keys", "keys.json"]).stdout)
        .unwrap()
        .trim()
        .to_owned();
    assert!(code.starts_with("sprt1"), "{code}");

    // Pay Bob's code with a real, signed transaction.
    let utxo = format!("{funding}:{vout}:100000:{}", sender_spk.to_hex_string());
    let sent = ok(&node.receipt(&[
        "send",
        "--sender",
        "sender.json",
        "--utxo",
        &utxo,
        "--to",
        &code,
        "--amount",
        "60000",
        "--fee",
        "500",
    ]));
    let txid = sent["txid"].as_str().unwrap().to_owned();
    node.rpc(&["sendrawtransaction", sent["hex"].as_str().unwrap()]);

    // In the mempool: the prover refuses, the verifier cannot say "proven".
    let tip = node.rpc(&["getbestblockhash"]);
    let refused = node.receipt_at(
        &tip,
        &[
            "prove",
            "--keys",
            "keys.json",
            "--txid",
            &txid,
            "--verifier",
            "Acme",
        ],
    );
    assert_eq!(
        refused.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );

    let blocks = node.mine(6);
    let block = block_of(&node, &txid, &blocks);
    ok(&node.receipt_at(
        &block,
        &[
            "prove",
            "--keys",
            "keys.json",
            "--txid",
            &txid,
            "--verifier",
            "Acme",
            "--own",
            "--out",
            "receipt.json",
        ],
    ));
    let expect = [
        "verify",
        "--receipt",
        "receipt.json",
        "--expect-address",
        &code,
        "--expect-txid",
        &txid,
        "--expect-verifier",
        "Acme",
    ];
    let mut vouched = expect.to_vec();
    vouched.push("--code-known-before-payment");
    let out = node.receipt_at(&block, &vouched);
    assert_eq!(verdict(&out), (0, "PAID_PROVEN".into()));
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["chain"]["confirmations"], 6);
    assert_eq!(report["outputs"][0]["amount_sats"], 60_000);
    assert_eq!(report["outputs"][0]["spend_sig"], "valid");
    assert_eq!(
        verdict(&node.receipt_at(&block, &expect)),
        (3, "PAID_CODE_UNVERIFIED".into())
    );

    // The sender proves it too.
    ok(&node.receipt_at(
        &block,
        &[
            "prove-sent",
            "--sender",
            "sender.json",
            "--to",
            &code,
            "--txid",
            &txid,
            "--verifier",
            "Acme",
            "--out",
            "sent.json",
        ],
    ));
    assert_eq!(
        verdict(&node.receipt_at(
            &block,
            &[
                "verify",
                "--receipt",
                "sent.json",
                "--expect-address",
                &code
            ]
        )),
        (0, "PAID_PROVEN".into())
    );

    // Fix 1 with real chain data: alter the saved parent, supply it as evidence.
    let saved = node.dir.join(format!("data/cache/{txid}.evidence.json"));
    let mut evidence: Value =
        serde_json::from_str(&std::fs::read_to_string(&saved).unwrap()).unwrap();
    let parent = evidence["parents"][0].as_str().unwrap().to_owned();
    let altered = parent.replacen(
        &sender_spk.to_hex_string(),
        &format!("5120{}", "11".repeat(32)),
        1,
    );
    assert_ne!(parent, altered);
    evidence["parents"][0] = altered.into();
    std::fs::write(node.dir.join("altered.json"), evidence.to_string()).unwrap();
    let mut with_altered = vouched.clone();
    with_altered.extend(["--evidence", "altered.json"]);
    assert_eq!(
        verdict(&node.receipt_at(&block, &with_altered)),
        (3, "INVALID".into())
    );

    // Bob spends the payment: bitcoind accepts the key, so the derivation is right.
    let dest = node.rpc(&["-rpcwallet=miner", "getnewaddress", "", "bech32m"]);
    let spent = ok(&node.receipt_at(
        &block,
        &[
            "spend",
            "--keys",
            "keys.json",
            "--txid",
            &txid,
            "--dest",
            &dest,
            "--amount",
            "20000",
            "--fee",
            "500",
        ],
    ));
    let spend_txid = node.rpc(&["sendrawtransaction", spent["hex"].as_str().unwrap()]);
    let blocks = node.mine(1);
    // Its change is a silent payment to Bob's own code, which he can prove.
    ok(&node.receipt_at(
        &blocks[0],
        &[
            "prove",
            "--keys",
            "keys.json",
            "--txid",
            &spend_txid,
            "--verifier",
            "Acme",
            "--out",
            "change.json",
            "--allow-unproven-inputs",
        ],
    ));
    let change: Value =
        serde_json::from_str(&std::fs::read_to_string(node.dir.join("change.json")).unwrap())
            .unwrap();
    assert_eq!(change["claim"], "paid");
    assert_eq!(change["outputs"][0]["amount_sats"], 39_500);

    // The sender's change went to a fresh key, and the sender can spend it.
    let sender_file: Value =
        serde_json::from_str(&std::fs::read_to_string(node.dir.join("sender.json")).unwrap())
            .unwrap();
    let change_address = sender_file["change"][0]["address"].as_str().unwrap();
    assert_ne!(change_address, sender_address);
    let payment = node.json(&["getrawtransaction", &txid, "true", &block]);
    let change_out = payment["vout"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["scriptPubKey"]["address"] == change_address)
        .unwrap();
    let utxo = format!(
        "{txid}:{}:{}:{}",
        change_out["n"],
        39_500,
        change_out["scriptPubKey"]["hex"].as_str().unwrap()
    );
    let again = ok(&node.receipt(&[
        "send",
        "--sender",
        "sender.json",
        "--utxo",
        &utxo,
        "--to",
        &code,
        "--amount",
        "10000",
        "--fee",
        "500",
    ]));
    let second = node.rpc(&["sendrawtransaction", again["hex"].as_str().unwrap()]);
    let blocks = node.mine(1);
    ok(&node.receipt_at(
        &blocks[0],
        &[
            "prove",
            "--keys",
            "keys.json",
            "--txid",
            &second,
            "--verifier",
            "Acme",
            "--out",
            "second.json",
        ],
    ));

    // A reorganisation takes the payment out of the best chain.
    node.rpc(&["invalidateblock", &block]);
    let mut stale = vouched.clone();
    stale.extend(["--evidence", saved.to_str().unwrap()]);
    let tip = node.rpc(&["getbestblockhash"]);
    let out = node.receipt_at(&tip, &stale);
    assert_eq!(
        verdict(&out),
        (3, "UNCONFIRMED".into()),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    node.rpc(&["reconsiderblock", &block]);
    assert_eq!(verdict(&node.receipt_at(&block, &vouched)).1, "PAID_PROVEN");
    let _ = Path::new("");
}
