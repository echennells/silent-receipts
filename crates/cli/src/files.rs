//! Key files, the chain data cache, and writing secrets safely.

use std::fs::{self, File, OpenOptions};
use std::hash::{BuildHasher, Hasher};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use bdk_sp::bitcoin::secp256k1::{PublicKey, SecretKey};
use bdk_sp::bitcoin::{BlockHash, Network, Txid};
use serde::{Deserialize, Serialize};
use silent_receipts::{
    network_name, parse_network, ChainAnchor, ReceiverKeys, TxEvidence, MAX_RECEIPT_LEN,
};

use crate::Fail;

pub fn read(path: &str) -> Result<String, Fail> {
    fs::read_to_string(path).map_err(|e| Fail::Op(format!("{path}: {e}")))
}

pub fn read_bytes(path: &str) -> Result<Vec<u8>, Fail> {
    fs::read(path).map_err(|e| Fail::Op(format!("{path}: {e}")))
}

pub fn network_arg(name: &str) -> Result<Network, Fail> {
    match name {
        "bitcoin" => Ok(Network::Bitcoin),
        name => parse_network(name).ok_or_else(|| {
            Fail::Usage(format!(
                "unknown network {name:?}: use mainnet, testnet, testnet4, signet or regtest"
            ))
        }),
    }
}

/// 32 bytes from the operating system.
pub fn random32() -> Result<[u8; 32], Fail> {
    let mut bytes = [0u8; 32];
    File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .map_err(|e| Fail::Op(format!("no randomness from /dev/urandom: {e}")))?;
    Ok(bytes)
}

fn secret_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

/// Create a file readable only by its owner. Refuses to replace anything.
pub fn write_new_secret(path: &Path, contents: &str) -> Result<(), Fail> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        fs::create_dir_all(dir).map_err(|e| Fail::Op(format!("{}: {e}", dir.display())))?;
    }
    let mut file = secret_options().open(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::AlreadyExists => Fail::Op(format!(
            "{} already exists. It may hold the only copy of a key: move it away yourself if you \
             really mean to replace it",
            path.display()
        )),
        _ => Fail::Op(format!("{}: {e}", path.display())),
    })?;
    file.write_all(contents.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| Fail::Op(format!("{}: {e}", path.display())))
}

/// Replace a secret file in one step, so that a crash leaves the old or the new one.
pub fn replace_secret(path: &Path, contents: &str) -> Result<(), Fail> {
    let temporary = path.with_extension("json.new");
    let _ = fs::remove_file(&temporary);
    write_new_secret(&temporary, contents)?;
    fs::rename(&temporary, path).map_err(|e| Fail::Op(format!("{}: {e}", path.display())))
}

/// Write a file that holds nothing secret. The new file is renamed into place, so
/// a reader sees the old file or the new one, and a symbolic link at `path` is
/// replaced rather than written through.
pub fn write_public(path: &Path, contents: &str) -> Result<(), Fail> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        fs::create_dir_all(dir).map_err(|e| Fail::Op(format!("{}: {e}", dir.display())))?;
    }
    // A random name: processes in separate containers can share a process id.
    let random = std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish();
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(format!(".{random:016x}.new"));
    let temporary = PathBuf::from(temporary);
    let fail = |e: std::io::Error| Fail::Op(format!("{}: {e}", path.display()));
    let written = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .and_then(|mut file| file.write_all(contents.as_bytes()))
        .and_then(|()| fs::rename(&temporary, path));
    if written.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    written.map_err(fail)
}

/// Write a receipt to `path`. A file already there is replaced only if it holds
/// a receipt, so a mistyped `--out` cannot destroy keys or anything else.
pub fn write_receipt(path: &Path, contents: &str) -> Result<(), Fail> {
    if let Ok(found) = fs::symlink_metadata(path) {
        // Only a plain file of a receipt's size is read: not a link, device or pipe.
        let small_file = found.is_file() && found.len() <= MAX_RECEIPT_LEN as u64;
        let holds_receipt = small_file
            && fs::read_to_string(path)
                .ok()
                .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
                .and_then(|json| {
                    Some(
                        json.get("version")?
                            .as_str()?
                            .starts_with("silent-receipts/"),
                    )
                })
                .unwrap_or(false);
        if !holds_receipt {
            return Err(Fail::Op(format!(
                "{} exists and is not a receipt: choose another --out",
                path.display()
            )));
        }
    }
    write_public(path, contents)
}

fn secret_key(hex_key: &str, what: &str, path: &str) -> Result<SecretKey, Fail> {
    hex::decode(hex_key)
        .ok()
        .and_then(|b| SecretKey::from_slice(&b).ok())
        .ok_or_else(|| Fail::Op(format!("{path}: {what} is not a secret key")))
}

/// A receiver's keys. The spend key may be public only, for watch-only use.
#[derive(Serialize, Deserialize)]
pub struct KeysFile {
    pub network: String,
    pub scan_sk: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spend_sk: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spend_pk: Option<String>,
    pub address: String,
}

/// Load a receiver's keys, and check that they belong to the code the file names.
/// A mismatch would silently produce false "not paid" receipts.
pub fn load_keys(path: &str) -> Result<(Network, ReceiverKeys), Fail> {
    let file: KeysFile = serde_json::from_str(&read(path)?)
        .map_err(|e| Fail::Op(format!("{path}: not a key file: {e}")))?;
    let network =
        network_arg(&file.network).map_err(|_| Fail::Op(format!("{path}: unknown network")))?;
    let scan = secret_key(&file.scan_sk, "scan_sk", path)?;
    let keys = match (&file.spend_sk, &file.spend_pk) {
        (Some(spend), _) => ReceiverKeys::new(scan, secret_key(spend, "spend_sk", path)?),
        (None, Some(public)) => ReceiverKeys::watch_only(
            scan,
            public
                .parse::<PublicKey>()
                .map_err(|_| Fail::Op(format!("{path}: spend_pk is not a key")))?,
        ),
        (None, None) => return Err(Fail::Op(format!("{path}: no spend key"))),
    };
    let derived = keys.code(network).to_string();
    if derived != file.address {
        return Err(Fail::Op(format!(
            "{path}: the keys do not belong to the address in the file\n  file says:   {}\n  keys derive: {derived}",
            file.address
        )));
    }
    Ok((network, keys))
}

/// Make new receiver keys. Refuses to replace an existing file.
pub fn keygen(path: &str, network: Network) -> Result<String, Fail> {
    let scan =
        SecretKey::from_slice(&random32()?).map_err(|_| Fail::Op("bad randomness".into()))?;
    let spend =
        SecretKey::from_slice(&random32()?).map_err(|_| Fail::Op("bad randomness".into()))?;
    let keys = ReceiverKeys::new(scan, spend);
    let address = keys.code(network).to_string();
    let file = KeysFile {
        network: network_name(network).into(),
        scan_sk: hex::encode(scan.secret_bytes()),
        spend_sk: Some(hex::encode(spend.secret_bytes())),
        spend_pk: None,
        address: address.clone(),
    };
    let json = serde_json::to_string_pretty(&file).expect("serializes");
    write_new_secret(Path::new(path), &json)?;
    Ok(address)
}

/// Chain data saved by `fetch`, `prove` and `verify`.
pub struct Cache {
    dir: PathBuf,
}

/// A chain view, with where and when it was obtained.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedAnchor {
    pub network: String,
    pub height: u32,
    pub block_hash: String,
    pub tip_height: u32,
    pub source: String,
    pub fetched_at: u64,
}

impl Cache {
    pub fn new(dir: &str) -> Self {
        Cache {
            dir: PathBuf::from(dir),
        }
    }

    pub fn evidence_path(&self, txid: &Txid) -> PathBuf {
        self.dir.join(format!("{txid}.evidence.json"))
    }

    fn anchor_path(&self, txid: &Txid) -> PathBuf {
        self.dir.join(format!("{txid}.anchor.json"))
    }

    fn headers_path(&self) -> PathBuf {
        self.dir.join("bitcoin-headers.json")
    }

    pub fn load_evidence(&self, txid: &Txid) -> Result<Option<TxEvidence>, Fail> {
        let path = self.evidence_path(txid);
        if !path.exists() {
            return Ok(None);
        }
        let text = read(&path.to_string_lossy())?;
        serde_json::from_str(&text)
            .map(Some)
            .map_err(|e| Fail::Op(format!("{}: {e}", path.display())))
    }

    pub fn save_evidence(&self, txid: &Txid, evidence: &TxEvidence) -> Result<(), Fail> {
        write_public(
            &self.evidence_path(txid),
            &serde_json::to_string_pretty(evidence).expect("serializes"),
        )
    }

    pub fn save_anchor(&self, txid: &Txid, anchor: &ChainAnchor, source: &str) -> Result<(), Fail> {
        let saved = SavedAnchor {
            network: network_name(anchor.network).into(),
            height: anchor.height,
            block_hash: anchor.block_hash.to_string(),
            tip_height: anchor.tip_height,
            source: source.into(),
            fetched_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
        };
        write_public(
            &self.anchor_path(txid),
            &serde_json::to_string_pretty(&saved).expect("serializes"),
        )
    }

    pub fn load_anchor(&self, txid: &Txid) -> Result<Option<(ChainAnchor, SavedAnchor)>, Fail> {
        let path = self.anchor_path(txid);
        if !path.exists() {
            return Ok(None);
        }
        let bad = |e: String| Fail::Op(format!("{}: {e}", path.display()));
        let saved: SavedAnchor = serde_json::from_str(&read(&path.to_string_lossy())?)
            .map_err(|e| bad(e.to_string()))?;
        let anchor = ChainAnchor {
            network: parse_network(&saved.network).ok_or_else(|| bad("unknown network".into()))?,
            height: saved.height,
            block_hash: saved
                .block_hash
                .parse::<BlockHash>()
                .map_err(|_| bad("bad block hash".into()))?,
            tip_height: saved.tip_height,
        };
        Ok(Some((anchor, saved)))
    }

    /// Bitcoin mainnet headers by height, as hex.
    pub fn load_headers(&self) -> std::collections::BTreeMap<u32, String> {
        let path = self.headers_path();
        fs::read_to_string(path)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default()
    }

    pub fn save_headers(
        &self,
        headers: &std::collections::BTreeMap<u32, String>,
    ) -> Result<(), Fail> {
        write_public(
            &self.headers_path(),
            &serde_json::to_string_pretty(headers).expect("serializes"),
        )
    }
}
