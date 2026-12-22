//! Proofs made by hand, from SPEC.md rather than from the library, for vectors
//! that need a valid proof of a false statement. Test use only: the nonce is
//! deterministic.

use bdk_sp::bitcoin::hashes::{sha256, Hash, HashEngine};
use bdk_sp::bitcoin::secp256k1::{Keypair, Message, PublicKey, Scalar, SecretKey};

use crate::secp;

/// BIP340 tagged hash.
pub fn tagged_hash(tag: &str, parts: &[&[u8]]) -> [u8; 32] {
    let tag = sha256::Hash::hash(tag.as_bytes()).to_byte_array();
    let mut engine = sha256::Hash::engine();
    engine.input(&tag);
    engine.input(&tag);
    for part in parts {
        engine.input(part);
    }
    sha256::Hash::from_engine(engine).to_byte_array()
}

/// The statement digest `m` of SPEC.md section 5.1.
pub fn statement_digest(fields: [&str; 6]) -> [u8; 32] {
    let mut bytes = vec![];
    for field in fields {
        bytes.extend((field.len() as u32).to_be_bytes());
        bytes.extend(field.as_bytes());
    }
    tagged_hash("SilentReceipts/v1/statement", &[&bytes])
}

/// An ownership signature, SPEC.md section 5.5.
pub fn ownership_sig(output_key: &SecretKey, statement: &[u8; 32], vout: u32) -> String {
    let digest = tagged_hash(
        "SilentReceipts/v1/ownership",
        &[statement, &vout.to_be_bytes()],
    );
    let keypair = Keypair::from_secret_key(&secp(), output_key);
    let sig =
        secp().sign_schnorr_with_aux_rand(&Message::from_digest(digest), &keypair, &[7u8; 32]);
    hex::encode(sig.serialize())
}

/// A BIP374 proof that `a·base` is the product, for `A = a·G`, bound to `message`.
pub fn dleq_proof(a: &SecretKey, base: &PublicKey, message: &[u8; 32]) -> String {
    let s = secp();
    let mut one = [0u8; 32];
    one[31] = 1;
    let g = PublicKey::from_secret_key(&s, &SecretKey::from_slice(&one).expect("one"));
    let public = PublicKey::from_secret_key(&s, a);
    let product = base.mul_tweak(&s, &Scalar::from(*a)).expect("nonzero");
    let k = SecretKey::from_slice(&tagged_hash("vectors/nonce", &[&a.secret_bytes(), message]))
        .expect("a hash is below n");
    let r1 = PublicKey::from_secret_key(&s, &k);
    let r2 = base.mul_tweak(&s, &Scalar::from(k)).expect("nonzero");
    let points = [public, *base, product, g, r1, r2].map(|p| p.serialize());
    let mut parts: Vec<&[u8]> = points.iter().map(|p| p.as_slice()).collect();
    parts.push(message);
    // The challenge is reduced mod n; a hash at or above n has negligible odds.
    let e = SecretKey::from_slice(&tagged_hash("BIP0374/challenge", &parts)).expect("below n");
    let s_value = a
        .mul_tweak(&Scalar::from(e))
        .and_then(|ea| ea.add_tweak(&Scalar::from(k)))
        .expect("nonzero");
    hex::encode([e.secret_bytes(), s_value.secret_bytes()].concat())
}
