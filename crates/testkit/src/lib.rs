//! Synthetic chains for tests.
//!
//! Everything built here is what a node would accept: inputs carry real signatures,
//! parents hash to the ids being spent, and blocks have real merkle roots. A test
//! that wants something broken breaks it on purpose, starting from something valid.
//!
//! All of it is deterministic, so that the specification's vectors can be rebuilt.

pub mod forge;
pub mod vectors;

use bdk_sp::bitcoin::absolute::LockTime;
use bdk_sp::bitcoin::block::{Header, Version as BlockVersion};
use bdk_sp::bitcoin::consensus::encode::serialize_hex;
use bdk_sp::bitcoin::hashes::{hash160, sha256, sha256d, Hash};
use bdk_sp::bitcoin::key::{Keypair, Parity, TapTweak};
use bdk_sp::bitcoin::secp256k1::{
    Message, PublicKey, Scalar, Secp256k1, SecretKey, XOnlyPublicKey,
};
use bdk_sp::bitcoin::sighash::{EcdsaSighashType, Prevouts, SighashCache, TapSighashType};
use bdk_sp::bitcoin::taproot::{LeafVersion, TaprootBuilder};
use bdk_sp::bitcoin::transaction::Version;
use bdk_sp::bitcoin::{
    Amount, BlockHash, CompactTarget, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn,
    TxMerkleNode, TxOut, Txid, Witness,
};
use bdk_sp::hashes::get_shared_secret;
use bdk_sp::NUMS_H;
use silent_receipts::{
    BlockEvidence, ChainAnchor, CheckedTransaction, ReceiverKeys, SilentPaymentCode, TxEvidence,
};

/// Height and time of the block holding test transactions.
pub const HEIGHT: u32 = 900_000;
pub const BLOCK_TIME: u32 = 1_790_000_000;
/// Tip that gives six confirmations.
pub const TIP: u32 = HEIGHT + 5;

pub fn secp() -> Secp256k1<bdk_sp::bitcoin::secp256k1::All> {
    Secp256k1::new()
}

/// A secret key that depends only on `label`.
pub fn secret(label: &str) -> SecretKey {
    SecretKey::from_slice(sha256::Hash::hash(label.as_bytes()).as_ref()).expect("a hash is a key")
}

/// `secret · point`.
pub fn multiply(point: &PublicKey, secret: &SecretKey) -> PublicKey {
    point
        .mul_tweak(&secp(), &Scalar::from(*secret))
        .expect("nonzero")
}

/// Somebody with a silent payment code.
#[derive(Clone)]
pub struct Party {
    pub scan: SecretKey,
    pub spend: SecretKey,
}

impl Party {
    pub fn new(name: &str) -> Self {
        Party {
            scan: secret(&format!("{name}/scan")),
            spend: secret(&format!("{name}/spend")),
        }
    }

    pub fn keys(&self) -> ReceiverKeys {
        ReceiverKeys::new(self.scan, self.spend)
    }

    pub fn code(&self, network: Network) -> SilentPaymentCode {
        self.keys().code(network)
    }

    /// The labelled variant number `m` of the code.
    pub fn labelled(&self, network: Network, m: u32) -> SilentPaymentCode {
        let label = SilentPaymentCode::get_label(self.scan, m);
        self.code(network)
            .add_label(label)
            .expect("a hash cannot cancel the key")
    }
}

/// How an input is locked and spent.
#[derive(Clone)]
pub enum Spend {
    TaprootKey(SecretKey),
    /// Key path with a BIP341 annex in the witness.
    TaprootKeyAnnex(SecretKey),
    /// Script path, with this internal key.
    TaprootScript(XOnlyPublicKey),
    P2wpkh(SecretKey),
    P2shP2wpkh(SecretKey),
    P2pkh(SecretKey),
    /// `OP_1` inside P2WSH: valid, and never eligible.
    P2wsh,
    /// An output of SegWit version 2.
    FutureSegwit,
}

impl Spend {
    /// A script-path spend that BIP352 skips.
    pub fn nums() -> Self {
        Self::TaprootScript(XOnlyPublicKey::from_slice(&NUMS_H).expect("a valid point"))
    }

    fn script() -> ScriptBuf {
        ScriptBuf::from_bytes(vec![0x51])
    }

    pub fn script_pubkey(&self) -> ScriptBuf {
        match self {
            Self::TaprootKey(sk) | Self::TaprootKeyAnnex(sk) => {
                let (key, _) = Keypair::from_secret_key(&secp(), sk).x_only_public_key();
                p2tr(&key)
            }
            Self::TaprootScript(internal) => {
                let info = TaprootBuilder::new()
                    .add_leaf(0, Self::script())
                    .expect("one leaf")
                    .finalize(&secp(), *internal)
                    .expect("complete");
                ScriptBuf::new_p2tr_tweaked(info.output_key())
            }
            Self::P2wpkh(sk) => {
                ScriptBuf::new_p2wpkh(&public(sk).wpubkey_hash().expect("compressed"))
            }
            Self::P2shP2wpkh(sk) => {
                let inner = Self::P2wpkh(*sk).script_pubkey();
                ScriptBuf::new_p2sh(&inner.script_hash())
            }
            Self::P2pkh(sk) => ScriptBuf::new_p2pkh(&public(sk).pubkey_hash()),
            Self::P2wsh => ScriptBuf::new_p2wsh(&Self::script().wscript_hash()),
            Self::FutureSegwit => {
                let mut spk = vec![0x52, 0x20];
                spk.extend([7u8; 32]);
                ScriptBuf::from_bytes(spk)
            }
        }
    }

    /// The secret that BIP352 adds up, if this input is eligible and has one.
    pub fn bip352_secret(&self) -> Option<SecretKey> {
        match self {
            Self::TaprootKey(sk) | Self::TaprootKeyAnnex(sk) => {
                let (_, parity) = Keypair::from_secret_key(&secp(), sk).x_only_public_key();
                Some(if parity == Parity::Odd {
                    sk.negate()
                } else {
                    *sk
                })
            }
            Self::P2wpkh(sk) | Self::P2shP2wpkh(sk) | Self::P2pkh(sk) => Some(*sk),
            _ => None,
        }
    }

    fn sign(&self, tx: &Transaction, index: usize, prevouts: &[TxOut]) -> (ScriptBuf, Witness) {
        let mut cache = SighashCache::new(tx);
        let ecdsa = |sk: &SecretKey, message: Message| {
            let mut sig = secp().sign_ecdsa(&message, sk).serialize_der().to_vec();
            sig.push(EcdsaSighashType::All as u8);
            sig
        };
        let coin = &prevouts[index];
        match self {
            Self::TaprootKey(sk) | Self::TaprootKeyAnnex(sk) => {
                let annex = matches!(self, Self::TaprootKeyAnnex(_)).then(|| vec![0x50u8, 1, 2]);
                let sighash = cache
                    .taproot_signature_hash(
                        index,
                        &Prevouts::All(prevouts),
                        annex
                            .as_deref()
                            .map(|a| bdk_sp::bitcoin::sighash::Annex::new(a).unwrap()),
                        None,
                        TapSighashType::Default,
                    )
                    .expect("valid index");
                let pair = Keypair::from_secret_key(&secp(), sk);
                let sig = secp().sign_schnorr_no_aux_rand(&Message::from(sighash), &pair);
                let mut witness = Witness::new();
                witness.push(sig.as_ref());
                if let Some(annex) = annex {
                    witness.push(annex);
                }
                (ScriptBuf::new(), witness)
            }
            Self::TaprootScript(internal) => {
                let script = Self::script();
                let info = TaprootBuilder::new()
                    .add_leaf(0, script.clone())
                    .expect("one leaf")
                    .finalize(&secp(), *internal)
                    .expect("complete");
                let control = info
                    .control_block(&(script.clone(), LeafVersion::TapScript))
                    .expect("the leaf exists");
                let witness = Witness::from_slice(&[script.to_bytes(), control.serialize()]);
                (ScriptBuf::new(), witness)
            }
            Self::P2wpkh(sk) | Self::P2shP2wpkh(sk) => {
                let program = Self::P2wpkh(*sk).script_pubkey();
                let sighash = cache
                    .p2wpkh_signature_hash(index, &program, coin.value, EcdsaSighashType::All)
                    .expect("p2wpkh");
                let sig = ecdsa(sk, Message::from(sighash));
                let witness = Witness::from_slice(&[sig, public(sk).to_bytes()]);
                let script_sig = match self {
                    Self::P2shP2wpkh(_) => push(program.as_bytes()),
                    _ => ScriptBuf::new(),
                };
                (script_sig, witness)
            }
            Self::P2pkh(sk) => {
                let sighash = cache
                    .legacy_signature_hash(
                        index,
                        &coin.script_pubkey,
                        EcdsaSighashType::All.to_u32(),
                    )
                    .expect("valid index");
                let sig = ecdsa(sk, Message::from(sighash));
                let script_sig = [
                    push(&sig).into_bytes(),
                    push(&public(sk).to_bytes()).into_bytes(),
                ];
                (ScriptBuf::from_bytes(script_sig.concat()), Witness::new())
            }
            Self::P2wsh => (
                ScriptBuf::new(),
                Witness::from_slice(&[Self::script().to_bytes()]),
            ),
            Self::FutureSegwit => (ScriptBuf::new(), Witness::new()),
        }
    }
}

fn push(bytes: &[u8]) -> ScriptBuf {
    let mut script = vec![bytes.len() as u8];
    script.extend(bytes);
    ScriptBuf::from_bytes(script)
}

pub fn public(sk: &SecretKey) -> bdk_sp::bitcoin::PublicKey {
    bdk_sp::bitcoin::PublicKey::new(sk.public_key(&secp()))
}

pub fn p2tr(key: &XOnlyPublicKey) -> ScriptBuf {
    ScriptBuf::new_p2tr_tweaked(key.dangerous_assume_tweaked())
}

/// Where an output goes.
#[derive(Clone)]
pub enum To {
    /// A silent payment, using this output counter.
    Code(SilentPaymentCode, u32),
    /// A plain taproot output to nobody in particular.
    Stranger(&'static str),
    /// A specific script.
    Script(ScriptBuf),
}

/// A transaction, everything it spends, and a block containing it.
#[derive(Clone)]
pub struct Scenario {
    pub network: Network,
    pub tx: Transaction,
    pub parents: Vec<Transaction>,
    pub header: Header,
    pub index: u32,
    pub branch: Vec<[u8; 32]>,
    pub spends: Vec<Spend>,
}

impl Scenario {
    /// Build a mined signet transaction. `label` makes the coins, and therefore the
    /// transaction, unique. The spending keys come from `spends`.
    pub fn new(label: &str, spends: Vec<Spend>, outputs: Vec<(To, u64)>) -> Self {
        Self::on(Network::Signet, label, spends, outputs)
    }

    /// The common case: one taproot input, one payment, one unrelated output.
    pub fn paying(label: &str, receiver: &Party, sats: u64) -> Self {
        let code = receiver.code(Network::Signet);
        Self::new(
            label,
            vec![Spend::TaprootKey(secret("payer"))],
            vec![(To::Code(code, 0), sats), (To::Stranger("change"), 12_345)],
        )
    }

    /// As [`Self::paying`], but nobody we know gets paid.
    pub fn unrelated(label: &str) -> Self {
        Self::new(
            label,
            vec![Spend::TaprootKey(secret("payer"))],
            vec![
                (To::Stranger("somebody"), 50_000),
                (To::Stranger("change"), 12_345),
            ],
        )
    }

    pub fn on(network: Network, label: &str, spends: Vec<Spend>, outputs: Vec<(To, u64)>) -> Self {
        let parents: Vec<Transaction> = spends
            .iter()
            .enumerate()
            .map(|(i, spend)| parent(&format!("{label}/{i}"), spend.script_pubkey()))
            .collect();
        let input = parents
            .iter()
            .map(|p| TxIn {
                previous_output: OutPoint::new(p.compute_txid(), 1),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                ..Default::default()
            })
            .collect();
        let mut tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input,
            output: vec![],
        };
        let sender = sender_secret(&spends, &tx);
        tx.output = outputs
            .iter()
            .map(|(to, sats)| TxOut {
                value: Amount::from_sat(*sats),
                script_pubkey: match to {
                    To::Script(spk) => spk.clone(),
                    To::Stranger(name) => p2tr(&secret(name).x_only_public_key(&secp()).0),
                    To::Code(code, k) => {
                        let sender = sender.expect("paying a code needs an eligible input");
                        let shared = multiply(&code.scan, &sender);
                        let tweak = get_shared_secret(shared, *k).public_key(&secp());
                        p2tr(&code.spend.combine(&tweak).unwrap().x_only_public_key().0)
                    }
                },
            })
            .collect();
        let mut scenario = Scenario {
            network,
            tx,
            parents,
            header: header(TxMerkleNode::all_zeros(), BLOCK_TIME),
            index: 0,
            branch: vec![],
            spends,
        };
        scenario.sign_and_mine();
        scenario
    }

    /// Sign every input and put the transaction in a block, after changing something.
    pub fn sign_and_mine(&mut self) {
        let prevouts: Vec<TxOut> = self.parents.iter().map(|p| p.output[1].clone()).collect();
        let unsigned = self.tx.clone();
        for (i, spend) in self.spends.iter().enumerate() {
            let (script_sig, witness) = spend.sign(&unsigned, i, &prevouts);
            self.tx.input[i].script_sig = script_sig;
            self.tx.input[i].witness = witness;
        }
        self.mine();
    }

    /// Put the transaction in a block with four others, as it is.
    pub fn mine(&mut self) {
        let others = |n: u8| sha256d::Hash::hash(&[n]).to_byte_array();
        let mut level: Vec<[u8; 32]> = (0..4).map(others).collect();
        level.insert(2, self.tx.compute_txid().to_byte_array());
        self.index = 2;
        self.branch.clear();
        let mut at = 2usize;
        while level.len() > 1 {
            if level.len() % 2 == 1 {
                level.push(*level.last().expect("not empty"));
            }
            self.branch.push(level[at ^ 1]);
            level = level
                .chunks(2)
                .map(|p| sha256d::Hash::hash(&p.concat()).to_byte_array())
                .collect();
            at /= 2;
        }
        self.header = header(TxMerkleNode::from_byte_array(level[0]), BLOCK_TIME);
    }

    pub fn block(&self) -> BlockEvidence {
        BlockEvidence {
            header: serialize_hex(&self.header),
            height: HEIGHT,
            index: self.index,
            branch: self
                .branch
                .iter()
                .map(|h| Txid::from_byte_array(*h).to_string())
                .collect(),
        }
    }

    pub fn evidence(&self) -> TxEvidence {
        TxEvidence::new(self.network, &self.tx, &self.parents, Some(self.block()))
    }

    pub fn anchor(&self) -> ChainAnchor {
        ChainAnchor {
            network: self.network,
            height: HEIGHT,
            block_hash: self.header.block_hash(),
            tip_height: TIP,
        }
    }

    pub fn checked(&self) -> CheckedTransaction {
        CheckedTransaction::check(&self.evidence(), Some(&self.anchor())).expect("valid evidence")
    }

    pub fn unconfirmed(&self) -> CheckedTransaction {
        CheckedTransaction::check(&self.evidence(), None).expect("valid evidence")
    }

    pub fn txid(&self) -> String {
        self.tx.compute_txid().to_string()
    }

    /// The input secrets a cooperative sender would have.
    pub fn sender_keys(&self) -> Vec<SecretKey> {
        self.spends
            .iter()
            .filter_map(Spend::bip352_secret)
            .collect()
    }
}

/// `input_hash · (sum of input secrets)`, computed the way BIP352 tells senders to.
fn sender_secret(spends: &[Spend], tx: &Transaction) -> Option<SecretKey> {
    if spends.iter().any(|s| matches!(s, Spend::FutureSegwit)) {
        return None;
    }
    let mut keys = spends.iter().filter_map(Spend::bip352_secret);
    let first = keys.next()?;
    let sum = keys
        .try_fold(first, |a, b| a.add_tweak(&Scalar::from(b)))
        .ok()?;
    let mut smallest = bdk_sp::LexMin::default();
    for txin in &tx.input {
        smallest.update(&txin.previous_output);
    }
    let hash = bdk_sp::hashes::get_input_hash(&smallest.bytes().ok()?, &sum.public_key(&secp()));
    sum.mul_tweak(&hash).ok()
}

/// A transaction whose output 1 is locked by `spk`.
fn parent(label: &str, spk: ScriptBuf) -> Transaction {
    let coin = Txid::from_byte_array(sha256::Hash::hash(label.as_bytes()).to_byte_array());
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(coin, 0),
            // Real parents carry witnesses, which evidence is allowed to drop.
            witness: Witness::from_slice(&[[1u8; 64]]),
            ..Default::default()
        }],
        output: vec![
            TxOut {
                value: Amount::from_sat(777),
                script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
            },
            TxOut {
                value: Amount::from_sat(1_000_000),
                script_pubkey: spk,
            },
        ],
    }
}

pub fn header(merkle_root: TxMerkleNode, time: u32) -> Header {
    Header {
        version: BlockVersion::TWO,
        prev_blockhash: BlockHash::all_zeros(),
        merkle_root,
        time,
        bits: CompactTarget::from_consensus(0x207f_ffff),
        nonce: 0,
    }
}

/// An OpenTimestamps proof for `text` in Bitcoin block `height`, and that block's header.
pub fn timestamp(text: &str, height: u32, time: u32) -> (Vec<u8>, (u32, Header)) {
    let digest = sha256::Hash::hash(text.as_bytes()).to_byte_array();
    let nonce = [9u8; 16];
    let committed = sha256::Hash::hash(&[digest.as_slice(), &nonce].concat()).to_byte_array();

    let mut ots =
        b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94\x01\x08".to_vec();
    ots.extend(digest);
    ots.extend([0xf0, 16]);
    ots.extend(nonce);
    ots.push(0x08);
    // One calendar still pending, next to the finished one.
    ots.extend([
        0xff, 0x00, 0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e, 5, 4,
    ]);
    ots.extend(b"http");
    ots.extend([0x00, 0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01]);
    let height_bytes = varint(height);
    ots.push(height_bytes.len() as u8);
    ots.extend(height_bytes);
    (
        ots,
        (
            height,
            header(TxMerkleNode::from_byte_array(committed), time),
        ),
    )
}

pub fn varint(mut n: u32) -> Vec<u8> {
    let mut out = vec![];
    loop {
        let byte = (n & 0x7f) as u8;
        n >>= 7;
        out.push(if n > 0 { byte | 0x80 } else { byte });
        if n == 0 {
            return out;
        }
    }
}

/// `hash160` of anything, for building mismatched coins.
pub fn keyhash(bytes: &[u8]) -> [u8; 20] {
    hash160::Hash::hash(bytes).to_byte_array()
}

/// The smallest outpoint, serialized, as BIP352 uses it.
pub fn smallest_outpoint(tx: &Transaction) -> [u8; 36] {
    let mut smallest = bdk_sp::LexMin::default();
    for txin in &tx.input {
        smallest.update(&txin.previous_output);
    }
    smallest.bytes().expect("the transaction has inputs")
}

/// BIP352's input hash.
pub fn input_hash(smallest: &mut [u8; 36], sum: &PublicKey) -> Scalar {
    bdk_sp::hashes::get_input_hash(smallest, sum)
}

/// `t_k`: what is added to the spend key for the `k`-th output.
pub fn output_tweak(shared: &PublicKey, k: u32) -> SecretKey {
    get_shared_secret(*shared, k)
}

/// `1 / x mod n`, by Fermat: x^(n-2). Only for tests: not constant time.
pub fn invert(x: &SecretKey) -> SecretKey {
    let mut n_minus_2 = bdk_sp::bitcoin::secp256k1::constants::CURVE_ORDER;
    n_minus_2[31] -= 2;
    let mut result: Option<SecretKey> = None;
    for byte in n_minus_2 {
        for bit in (0..8).rev() {
            if let Some(r) = result {
                result = Some(r.mul_tweak(&Scalar::from(r)).unwrap());
            }
            if byte >> bit & 1 == 1 {
                result = Some(match result {
                    None => *x,
                    Some(r) => r.mul_tweak(&Scalar::from(*x)).unwrap(),
                });
            }
        }
    }
    result.unwrap()
}
