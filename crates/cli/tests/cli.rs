//! The `receipt` command, offline, on synthetic chains saved in its cache.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;
use silent_receipts::bitcoin::consensus::encode::serialize_hex;
use silent_receipts::bitcoin::Network;
use silent_receipts::{network_name, Receipt};
use silent_receipts_testkit::*;

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("receipt-cli-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("data/cache")).unwrap();
        Dir(dir)
    }

    fn path(&self, name: &str) -> String {
        self.0.join(name).to_string_lossy().into_owned()
    }

    fn write(&self, name: &str, contents: &str) -> String {
        let path = self.path(name);
        std::fs::write(&path, contents).unwrap();
        path
    }

    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.path(name)).unwrap()
    }

    /// Save a scenario's chain data the way `fetch` would.
    fn save(&self, scenario: &Scenario) {
        let txid = scenario.txid();
        self.write(
            &format!("data/cache/{txid}.evidence.json"),
            &serde_json::to_string(&scenario.evidence()).unwrap(),
        );
        let anchor = serde_json::json!({
            "network": network_name(scenario.network),
            "height": HEIGHT,
            "block_hash": scenario.header.block_hash().to_string(),
            "tip_height": TIP,
            "source": "the test",
            "fetched_at": 1,
        });
        self.write(
            &format!("data/cache/{txid}.anchor.json"),
            &anchor.to_string(),
        );
    }

    fn keys(&self, party: &Party, network: Network) -> String {
        let json = serde_json::json!({
            "network": network_name(network),
            "scan_sk": hex::encode(party.scan.secret_bytes()),
            "spend_sk": hex::encode(party.spend.secret_bytes()),
            "address": party.code(network).to_string(),
        });
        self.write("keys.json", &json.to_string())
    }

    fn receipt(&self, args: &[&str]) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_receipt"));
        command.args(args).current_dir(&self.0);
        command.output().unwrap()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn code(output: &Output) -> i32 {
    output.status.code().unwrap()
}

fn stdout_json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "{e}: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Plan item 4: keygen never overwrites keys.
#[test]
fn keygen_refuses_to_overwrite() {
    let dir = Dir::new("keygen");
    let first = dir.receipt(&["keygen", "--network", "signet", "--out", "keys.json"]);
    assert_eq!(code(&first), 0, "{}", stderr(&first));
    let address = String::from_utf8(first.stdout.clone()).unwrap();
    assert!(address.starts_with("tsp1"));
    let saved = dir.read("keys.json");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.path("keys.json"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    let second = dir.receipt(&["keygen", "--network", "signet", "--out", "keys.json"]);
    assert_eq!(code(&second), 1);
    assert!(stderr(&second).contains("already exists"));
    assert_eq!(dir.read("keys.json"), saved, "the keys are untouched");

    let shown = dir.receipt(&["address", "--keys", "keys.json"]);
    assert_eq!(String::from_utf8(shown.stdout).unwrap(), address);
    // Default path, in a fresh directory: data/keys.json is created once.
    assert_eq!(code(&dir.receipt(&["keygen"])), 0);
    assert_eq!(code(&dir.receipt(&["keygen"])), 1);
}

#[test]
fn keys_must_match_their_address() {
    let dir = Dir::new("keys-match");
    let path = dir.keys(&Party::new("bob"), Network::Signet);
    let mut json: Value = serde_json::from_str(&dir.read("keys.json")).unwrap();
    json["address"] = Party::new("carol").code(Network::Signet).to_string().into();
    dir.write("keys.json", &json.to_string());
    let out = dir.receipt(&["address", "--keys", &path]);
    assert_eq!(code(&out), 1);
    assert!(stderr(&out).contains("do not belong"));
}

#[test]
fn command_lines_are_strict() {
    let dir = Dir::new("strict");
    for args in [
        vec!["verify", "--recipt", "r.json"],
        vec!["verify", "--receipt"],
        vec!["verify", "--receipt", "a", "--receipt", "b"],
        vec!["verify", "--receipt", "a", "--offline=yes"],
        vec!["verify", "--receipt", "a", "stray"],
        vec!["verify", "--receipt", "a", "--min-confirmations", "many"],
        vec!["verify", "--receipt", "a", "--code-known-before-payment"],
        vec!["verify", "--receipt", "a", "--format", "xml"],
        vec!["prove", "--txid", "00"],
        vec!["keygen", "--network", "liquid"],
        vec!["frobnicate"],
        vec![],
    ] {
        let out = dir.receipt(&args);
        assert_eq!(code(&out), 2, "{args:?}: {}", stderr(&out));
    }
    assert_eq!(code(&dir.receipt(&["help"])), 0);
}

fn prove(dir: &Dir, scenario: &Scenario, extra: &[&str]) -> Output {
    let txid = scenario.txid();
    let mut args = vec![
        "prove",
        "--offline",
        "--keys",
        "keys.json",
        "--txid",
        &txid,
        "--verifier",
        "Acme",
        "--out",
        "receipt.json",
    ];
    args.extend(extra);
    dir.receipt(&args)
}

fn verify(dir: &Dir, extra: &[&str]) -> (i32, Value) {
    let mut args = vec!["verify", "--offline", "--receipt", "receipt.json"];
    args.extend(extra);
    let out = dir.receipt(&args);
    (code(&out), stdout_json(&out))
}

#[test]
fn prove_and_verify_offline() {
    let dir = Dir::new("roundtrip");
    let bob = Party::new("bob");
    dir.keys(&bob, Network::Signet);
    let scenario = Scenario::paying("cli-roundtrip", &bob, 42_000);
    dir.save(&scenario);

    let out = prove(&dir, &scenario, &["--own"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let receipt = Receipt::from_json(&dir.read("receipt.json")).unwrap();
    assert_eq!(receipt.outputs[0].amount_sats, 42_000);
    assert!(receipt.outputs[0].spend_sig.is_some());

    let (status, report) = verify(&dir, &[]);
    assert_eq!(
        (status, report["verdict"].as_str().unwrap()),
        (3, "PAID_CODE_UNVERIFIED")
    );
    assert!(report["caveats"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["code"] == "offline"));

    let address = bob.code(Network::Signet).to_string();
    let txid = scenario.txid();
    let (status, report) = verify(
        &dir,
        &[
            "--expect-address",
            &address,
            "--expect-txid",
            &txid,
            "--expect-verifier",
            "Acme",
            "--code-known-before-payment",
        ],
    );
    assert_eq!(
        (status, report["verdict"].as_str().unwrap()),
        (0, "PAID_PROVEN")
    );
    assert_eq!(report["outputs"][0]["spend_sig"], "valid");
    assert_eq!(report["chain"]["confirmations"], 6);

    let (status, report) = verify(&dir, &["--expect-verifier", "Someone else"]);
    assert_eq!(
        (status, report["verdict"].as_str().unwrap()),
        (3, "INVALID")
    );

    let (status, _) = verify(
        &dir,
        &[
            "--min-confirmations",
            "7",
            "--expect-address",
            &address,
            "--code-known-before-payment",
        ],
    );
    assert_eq!(status, 3);

    let text = dir.receipt(&[
        "verify",
        "--offline",
        "--receipt",
        "receipt.json",
        "--format",
        "text",
    ]);
    let text = String::from_utf8(text.stdout).unwrap();
    assert!(
        text.starts_with("PAID_CODE_UNVERIFIED\n") && text.contains("42000 sats, ownership shown"),
        "{text}"
    );
}

/// Fix 1 at the command line: chain data altered on disk gives INVALID, exit 3.
#[test]
fn altered_chain_data_is_invalid() {
    let dir = Dir::new("altered");
    let bob = Party::new("bob");
    dir.keys(&bob, Network::Signet);
    let scenario = Scenario::new(
        "cli-altered",
        vec![Spend::TaprootKey(secret("a")), Spend::P2wpkh(secret("b"))],
        vec![(To::Code(bob.code(Network::Signet), 0), 10_000)],
    );
    dir.save(&scenario);
    assert_eq!(code(&prove(&dir, &scenario, &[])), 0);
    let txid = scenario.txid();
    let path = format!("data/cache/{txid}.evidence.json");
    let honest = dir.read(&path);

    // The coin spent by input 1 now looks like a P2WSH coin, which BIP352 skips.
    let mut evidence: Value = serde_json::from_str(&honest).unwrap();
    let mut parent = scenario.parents[1].clone();
    parent.output[1].script_pubkey = Spend::P2wsh.script_pubkey();
    evidence["parents"][1] = serialize_hex(&parent).into();
    dir.write(&path, &evidence.to_string());
    let (status, report) = verify(&dir, &[]);
    assert_eq!(
        (status, report["verdict"].as_str().unwrap()),
        (3, "INVALID")
    );

    // Input 0's witness swapped for a script-path spend of the NUMS key.
    let donor = Scenario::new(
        "cli-nums",
        vec![Spend::nums()],
        vec![(To::Stranger("x"), 1)],
    );
    let mut tx = scenario.tx.clone();
    tx.input[0].witness = donor.tx.input[0].witness.clone();
    let mut evidence: Value = serde_json::from_str(&honest).unwrap();
    evidence["tx"] = serialize_hex(&tx).into();
    dir.write(&path, &evidence.to_string());
    let (status, report) = verify(&dir, &[]);
    assert_eq!(
        (status, report["verdict"].as_str().unwrap()),
        (3, "INVALID")
    );
    assert_eq!(
        report["steps"].as_array().unwrap().last().unwrap()["step"],
        "authenticate_inputs"
    );
}

/// Fix 2 at the command line: no block, no "proven".
#[test]
fn unconfirmed_is_not_proven() {
    let dir = Dir::new("unconfirmed");
    let bob = Party::new("bob");
    dir.keys(&bob, Network::Signet);
    let scenario = Scenario::paying("cli-unconfirmed", &bob, 10_000);
    let txid = scenario.txid();
    let evidence = silent_receipts::TxEvidence {
        block: None,
        ..scenario.evidence()
    };
    dir.write(
        &format!("data/cache/{txid}.evidence.json"),
        &serde_json::to_string(&evidence).unwrap(),
    );

    let refused = prove(&dir, &scenario, &[]);
    assert_eq!(code(&refused), 1);
    assert!(stderr(&refused).contains("not in a block"));
    assert_eq!(code(&prove(&dir, &scenario, &["--allow-unconfirmed"])), 0);
    let address = bob.code(Network::Signet).to_string();
    let (status, report) = verify(
        &dir,
        &["--expect-address", &address, "--code-known-before-payment"],
    );
    assert_eq!(
        (status, report["verdict"].as_str().unwrap()),
        (3, "UNCONFIRMED")
    );
}

/// The "should add" items: sender receipts, and transactions that cannot pay.
#[test]
fn sender_receipts_and_ineligible_transactions() {
    let dir = Dir::new("sender");
    let bob = Party::new("bob");
    dir.keys(&bob, Network::Signet);
    let payer = secret("payer");
    let (xonly, _) = payer.x_only_public_key(&secp());
    let sender = serde_json::json!({
        "network": "signet",
        "privkey": hex::encode(payer.secret_bytes()),
        "xonly": xonly.to_string(),
        "address": "unused",
    });
    dir.write("sender.json", &sender.to_string());
    let scenario = Scenario::paying("cli-sender", &bob, 30_000);
    dir.save(&scenario);
    let address = bob.code(Network::Signet).to_string();
    let txid = scenario.txid();
    let out = dir.receipt(&[
        "prove-sent",
        "--offline",
        "--sender",
        "sender.json",
        "--to",
        &address,
        "--txid",
        &txid,
        "--verifier",
        "Acme",
        "--out",
        "receipt.json",
    ]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let (status, report) = verify(&dir, &["--expect-address", &address]);
    assert_eq!(
        (status, report["verdict"].as_str().unwrap()),
        (0, "PAID_PROVEN")
    );
    assert_eq!(report["prover"], "sender");

    let carol = Party::new("carol").code(Network::Signet).to_string();
    let base = [
        "prove-sent",
        "--offline",
        "--sender",
        "sender.json",
        "--to",
        &carol,
        "--txid",
        &txid,
        "--verifier",
        "Acme",
        "--out",
        "receipt.json",
    ];
    assert_eq!(code(&dir.receipt(&base)), 1);
    let mut allowed = base.to_vec();
    allowed.push("--allow-not-paid");
    assert_eq!(code(&dir.receipt(&allowed)), 0);
    assert_eq!(verify(&dir, &[]).1["verdict"], "NOT_PAID_PROVEN");

    // No taproot output: "not paid", and nothing disclosed.
    let plain = Scenario::new(
        "cli-plain",
        vec![Spend::P2wpkh(secret("w"))],
        vec![(
            To::Script(Spend::P2wpkh(secret("x")).script_pubkey()),
            5_000,
        )],
    );
    dir.save(&plain);
    assert_eq!(code(&prove(&dir, &plain, &[])), 0);
    let receipt: Value = serde_json::from_str(&dir.read("receipt.json")).unwrap();
    assert_eq!(receipt["not_payable"], "no_taproot_outputs");
    assert!(receipt.get("shared_secret").is_none());
    let (status, report) = verify(&dir, &[]);
    assert_eq!(
        (status, report["verdict"].as_str().unwrap()),
        (0, "NOT_PAID_PROVEN")
    );
}

#[test]
fn timestamps_attach_and_count() {
    let dir = Dir::new("timestamps");
    let bob = Party::new("bob");
    dir.keys(&bob, Network::Signet);
    let scenario = Scenario::paying("cli-stamp", &bob, 10_000);
    dir.save(&scenario);
    assert_eq!(code(&prove(&dir, &scenario, &[])), 0);
    let address = bob.code(Network::Signet).to_string();

    let (proof, (height, header)) = timestamp(&address, 800_000, BLOCK_TIME - 3 * 86_400);
    std::fs::write(dir.path("address.txt.ots"), &proof).unwrap();
    let out = dir.receipt(&[
        "timestamp",
        "--receipt",
        "receipt.json",
        "--ots",
        "address.txt.ots",
    ]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(stdout_json(&out)["bitcoin_heights"][0], 800_000);

    // Offline, without the header: the code's age is unknown.
    let (status, report) = verify(&dir, &[]);
    assert_eq!(
        (status, report["timestamp"]["status"].as_str().unwrap()),
        (3, "header_missing")
    );
    // With the header saved earlier.
    let headers = serde_json::json!({ height.to_string(): serialize_hex(&header) });
    dir.write("data/cache/bitcoin-headers.json", &headers.to_string());
    let (status, report) = verify(&dir, &["--expect-address", &address]);
    assert_eq!(
        (status, report["verdict"].as_str().unwrap()),
        (0, "PAID_PROVEN"),
        "{report:#}"
    );
    let (status, report) = verify(&dir, &["--min-gap-secs", "400000"]);
    assert_eq!(
        (status, report["timestamp"]["status"].as_str().unwrap()),
        (3, "too_close")
    );

    // A stamp of something else is refused.
    let (other, _) = timestamp("something else", 800_000, 1);
    std::fs::write(dir.path("other.ots"), &other).unwrap();
    let out = dir.receipt(&[
        "timestamp",
        "--receipt",
        "receipt.json",
        "--ots",
        "other.ots",
    ]);
    assert_eq!(code(&out), 1);
}

#[test]
fn unreadable_and_old_receipts() {
    let dir = Dir::new("unreadable");
    for (contents, expect) in [
        ("not json", "read_receipt"),
        (
            r#"{"version": "silent-receipts/v0", "txid": "00"}"#,
            "read_receipt",
        ),
    ] {
        dir.write("receipt.json", contents);
        let (status, report) = verify(&dir, &[]);
        assert_eq!(
            (status, report["verdict"].as_str().unwrap()),
            (3, "INVALID")
        );
        assert_eq!(report["steps"][0]["step"], expect);
    }
    let missing = dir.receipt(&["verify", "--offline", "--receipt", "nope.json"]);
    assert_eq!(code(&missing), 1);
    let _ = Path::new("");
}

/// `--out` replaces a receipt, and nothing else: a slip cannot destroy keys.
#[test]
fn out_replaces_only_receipts() {
    let dir = Dir::new("out");
    let bob = Party::new("bob");
    dir.keys(&bob, Network::Signet);
    let scenario = Scenario::paying("cli-out", &bob, 10_000);
    dir.save(&scenario);
    let keys = dir.read("keys.json");
    let txid = scenario.txid();
    let to = |out: &str| {
        let args = [
            "prove",
            "--offline",
            "--keys",
            "keys.json",
            "--txid",
            &txid,
            "--verifier",
            "Acme",
            "--out",
            out,
        ];
        dir.receipt(&args)
    };
    let refused = to("keys.json");
    assert_eq!(code(&refused), 1);
    assert!(
        stderr(&refused).contains("not a receipt"),
        "{}",
        stderr(&refused)
    );
    assert_eq!(dir.read("keys.json"), keys, "the keys are untouched");

    assert_eq!(code(&to("receipt.json")), 0);
    assert_eq!(code(&to("receipt.json")), 0, "a receipt may be replaced");
    #[cfg(unix)]
    {
        // A link to the keys is not followed: the keys stay, the link is refused.
        std::os::unix::fs::symlink(dir.path("keys.json"), dir.path("link.json")).unwrap();
        assert_eq!(code(&to("link.json")), 1);
        assert_eq!(dir.read("keys.json"), keys);
        // Nor is a named pipe read: that would wait for a writer forever.
        let made = std::process::Command::new("mkfifo")
            .arg(dir.path("pipe.json"))
            .status()
            .unwrap();
        assert!(made.success());
        assert_eq!(code(&to("pipe.json")), 1);
    }
}
