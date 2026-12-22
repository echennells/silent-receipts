//! OpenTimestamps proofs, read natively.
//!
//! A "paid" receipt is only worth something if the silent payment code is older than
//! the payment: a code can be built backwards to match any existing output. An
//! OpenTimestamps proof ties the code to a Bitcoin block and settles that.
//!
//! Stamps are made with the usual `ots` client, on a file holding exactly the code
//! and no trailing newline.

use std::fmt;

use bdk_sp::bitcoin::hashes::{ripemd160, sha1, sha256, Hash};

const MAGIC: &[u8] = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94";
const BITCOIN: [u8; 8] = [0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01];
const PENDING: [u8; 8] = [0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e];

/// Largest accepted proof. Complete ones are a few kilobytes.
pub const MAX_LEN: usize = 64 * 1024;
const MAX_MESSAGE: usize = 4096;
const MAX_ATTESTATION: usize = 8192;
const MAX_DEPTH: usize = 256;
/// Distinct Bitcoin attestations: each costs the verifier a header to fetch.
const MAX_BITCOIN: usize = 16;

/// A parsed proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OtsProof {
    /// SHA256 of the stamped file.
    pub file_digest: [u8; 32],
    /// Bitcoin blocks the proof leads to, earliest first.
    pub bitcoin: Vec<BitcoinAttestation>,
    /// Whether some calendar has yet to deliver its Bitcoin block.
    pub pending: bool,
}

/// "The stamped file is committed to by the block at this height."
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct BitcoinAttestation {
    /// Height on Bitcoin mainnet.
    pub height: u32,
    /// The merkle root that block must have, in internal byte order.
    pub merkle_root: [u8; 32],
}

/// The proof does not parse.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OtsError(&'static str);

impl fmt::Display for OtsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "not a usable OpenTimestamps proof: {}", self.0)
    }
}

impl std::error::Error for OtsError {}

impl OtsProof {
    /// Parse the bytes of an `.ots` file.
    pub fn parse(bytes: &[u8]) -> Result<Self, OtsError> {
        if bytes.len() > MAX_LEN {
            return Err(OtsError("larger than 64 KiB"));
        }
        let mut reader = Reader(bytes);
        if reader.take(MAGIC.len())? != MAGIC {
            return Err(OtsError("wrong file type"));
        }
        if reader.varint()? != 1 {
            return Err(OtsError("unknown version"));
        }
        if reader.byte()? != 0x08 {
            return Err(OtsError("the file was not hashed with SHA256"));
        }
        let file_digest: [u8; 32] = reader.take(32)?.try_into().expect("32 bytes");
        let mut proof = OtsProof {
            file_digest,
            bitcoin: vec![],
            pending: false,
        };
        proof.walk(&mut reader, file_digest.to_vec(), 0)?;
        if !reader.0.is_empty() {
            return Err(OtsError("trailing data"));
        }
        proof.bitcoin.sort_unstable();
        proof.bitcoin.dedup();
        if proof.bitcoin.len() > MAX_BITCOIN {
            return Err(OtsError("more than 16 Bitcoin attestations"));
        }
        Ok(proof)
    }

    /// Whether this proof is about exactly this text.
    pub fn commits_to(&self, text: &str) -> bool {
        sha256::Hash::hash(text.as_bytes()).to_byte_array() == self.file_digest
    }

    /// One node of the tree: any number of branches, all but the last marked 0xff.
    fn walk(
        &mut self,
        reader: &mut Reader,
        message: Vec<u8>,
        depth: usize,
    ) -> Result<(), OtsError> {
        if depth > MAX_DEPTH {
            return Err(OtsError("nested too deeply"));
        }
        loop {
            let mut tag = reader.byte()?;
            let more = tag == 0xff;
            if more {
                tag = reader.byte()?;
            }
            if tag == 0x00 {
                self.attestation(reader, &message)?;
            } else {
                let next = apply(tag, reader, &message)?;
                self.walk(reader, next, depth + 1)?;
            }
            if !more {
                return Ok(());
            }
        }
    }

    fn attestation(&mut self, reader: &mut Reader, message: &[u8]) -> Result<(), OtsError> {
        let kind: [u8; 8] = reader.take(8)?.try_into().expect("8 bytes");
        let payload = reader.varbytes(MAX_ATTESTATION)?;
        if kind == PENDING {
            self.pending = true;
        } else if kind == BITCOIN {
            let mut payload = Reader(payload);
            let height = u32::try_from(payload.varint()?)
                .map_err(|_| OtsError("a height not below 2^32"))?;
            if !payload.0.is_empty() {
                return Err(OtsError("trailing data in an attestation"));
            }
            let merkle_root = message
                .try_into()
                .map_err(|_| OtsError("a Bitcoin attestation must commit to 32 bytes"))?;
            self.bitcoin.push(BitcoinAttestation {
                height,
                merkle_root,
            });
        }
        // Attestations by other chains say nothing about Bitcoin blocks: skip them.
        Ok(())
    }
}

fn apply(tag: u8, reader: &mut Reader, message: &[u8]) -> Result<Vec<u8>, OtsError> {
    let result = match tag {
        0x02 => sha1::Hash::hash(message).to_byte_array().to_vec(),
        0x03 => ripemd160::Hash::hash(message).to_byte_array().to_vec(),
        0x08 => sha256::Hash::hash(message).to_byte_array().to_vec(),
        0xf0 => [message, operand(reader)?].concat(),
        0xf1 => [operand(reader)?, message].concat(),
        _ => return Err(OtsError("unknown operation")),
    };
    if result.len() > MAX_MESSAGE {
        return Err(OtsError("message too long"));
    }
    Ok(result)
}

fn operand<'a>(reader: &mut Reader<'a>) -> Result<&'a [u8], OtsError> {
    match reader.varbytes(MAX_MESSAGE)? {
        [] => Err(OtsError("empty operand")),
        bytes => Ok(bytes),
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], OtsError> {
        if n > self.0.len() {
            return Err(OtsError("truncated"));
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }

    fn byte(&mut self) -> Result<u8, OtsError> {
        Ok(self.take(1)?[0])
    }

    /// Little-endian base 128.
    fn varint(&mut self) -> Result<u64, OtsError> {
        let mut value = 0u64;
        for shift in (0..63).step_by(7) {
            let byte = self.byte()?;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(OtsError("number too large"))
    }

    fn varbytes(&mut self, max: usize) -> Result<&'a [u8], OtsError> {
        match usize::try_from(self.varint()?) {
            Ok(n) if n <= max => self.take(n),
            _ => Err(OtsError("field too long")),
        }
    }
}
