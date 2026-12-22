//! BIP374 proofs that two points share one discrete logarithm.
//!
//! The statement is always "`A = a·G` and `C = a·B` for the same secret `a`", with
//! `G` fixed to the secp256k1 generator.
//!
//! This is implemented here, on top of libsecp256k1, for two reasons: bdk's `dleq`
//! crate is not on crates.io, and it multiplies by the secret with
//! `secp256k1_ec_pubkey_tweak_mul`, which is variable time. Every multiplication
//! by a secret below uses the constant-time generator or ECDH routines.

use bdk_sp::bitcoin::hashes::{sha256, Hash, HashEngine};
use bdk_sp::bitcoin::secp256k1::constants::CURVE_ORDER;
use bdk_sp::bitcoin::secp256k1::ecdh::shared_secret_point;
use bdk_sp::bitcoin::secp256k1::{PublicKey, Scalar, Secp256k1, SecretKey};

/// BIP340-style tagged hash over the concatenation of `parts`.
pub(crate) fn tagged_hash(tag: &str, parts: &[&[u8]]) -> [u8; 32] {
    let tag = sha256::Hash::hash(tag.as_bytes()).to_byte_array();
    let mut engine = sha256::Hash::engine();
    engine.input(&tag);
    engine.input(&tag);
    for part in parts {
        engine.input(part);
    }
    sha256::Hash::from_engine(engine).to_byte_array()
}

/// `secret · point`, in constant time.
pub(crate) fn multiply(point: &PublicKey, secret: &SecretKey) -> PublicKey {
    let mut bytes = [0x04u8; 65];
    bytes[1..].copy_from_slice(&shared_secret_point(point, secret));
    PublicKey::from_slice(&bytes).expect("a nonzero multiple of a valid point is a valid point")
}

/// Reduce a hash modulo the curve order. A 256-bit value is below twice the order,
/// so one subtraction is enough.
fn reduce(hash: [u8; 32]) -> [u8; 32] {
    if hash < CURVE_ORDER {
        return hash;
    }
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let digit = i16::from(hash[i]) - i16::from(CURVE_ORDER[i]) - borrow;
        borrow = i16::from(digit < 0);
        out[i] = digit.rem_euclid(256) as u8;
    }
    out
}

fn challenge(points: [&PublicKey; 6], message: Option<&[u8; 32]>) -> [u8; 32] {
    let points = points.map(|p| p.serialize());
    let mut parts: Vec<&[u8]> = points.iter().map(|p| p.as_slice()).collect();
    if let Some(m) = message {
        parts.push(m);
    }
    reduce(tagged_hash("BIP0374/challenge", &parts))
}

/// Prove that `secret·G` and `secret·base` share `secret`. Returns `secret·base`
/// and the 64-byte proof, or `None` on an event of negligible probability.
pub(crate) fn prove(
    secret: &SecretKey,
    base: &PublicKey,
    aux_rand: &[u8; 32],
    message: Option<&[u8; 32]>,
) -> Option<(PublicKey, [u8; 64])> {
    let secp = Secp256k1::new();
    let g = generator();
    let public = secret.public_key(&secp);
    let product = multiply(base, secret);

    let mut masked = tagged_hash("BIP0374/aux", &[aux_rand]);
    for (m, s) in masked.iter_mut().zip(secret.secret_bytes()) {
        *m ^= s;
    }
    let (a, c) = (public.serialize(), product.serialize());
    let mut parts: Vec<&[u8]> = vec![&masked, &a, &c];
    if let Some(m) = message {
        parts.push(m);
    }
    let nonce = SecretKey::from_slice(&reduce(tagged_hash("BIP0374/nonce", &parts))).ok()?;

    let r1 = nonce.public_key(&secp);
    let r2 = multiply(base, &nonce);
    let e = challenge([&public, base, &product, &g, &r1, &r2], message);
    let s = secret
        .mul_tweak(&Scalar::from_be_bytes(e).ok()?)
        .ok()?
        .add_tweak(&Scalar::from(nonce))
        .ok()?;

    let mut proof = [0u8; 64];
    proof[..32].copy_from_slice(&e);
    proof[32..].copy_from_slice(&s.secret_bytes());
    // BIP374 requires the prover to check its own output: a faulty proof can leak the key.
    verify(&public, base, &product, &proof, message).then_some((product, proof))
}

/// Check that `public = a·G` and `product = a·base` for one and the same `a`.
pub(crate) fn verify(
    public: &PublicKey,
    base: &PublicKey,
    product: &PublicKey,
    proof: &[u8; 64],
    message: Option<&[u8; 32]>,
) -> bool {
    let g = generator();
    let e: [u8; 32] = proof[..32].try_into().expect("32 bytes");
    let s: [u8; 32] = proof[32..].try_into().expect("32 bytes");
    let (Ok(e_scalar), Ok(s_scalar)) = (Scalar::from_be_bytes(e), Scalar::from_be_bytes(s)) else {
        return false;
    };
    let Some(r1) = subtract_multiples(&g, &s_scalar, public, &e_scalar) else {
        return false;
    };
    let Some(r2) = subtract_multiples(base, &s_scalar, product, &e_scalar) else {
        return false;
    };
    challenge([public, base, product, &g, &r1, &r2], message) == e
}

/// `s·p − e·q`, or `None` for the point at infinity. Public data only.
fn subtract_multiples(p: &PublicKey, s: &Scalar, q: &PublicKey, e: &Scalar) -> Option<PublicKey> {
    let secp = Secp256k1::verification_only();
    let left = (*s != Scalar::ZERO).then(|| p.mul_tweak(&secp, s).expect("in range"));
    let right =
        (*e != Scalar::ZERO).then(|| q.mul_tweak(&secp, e).expect("in range").negate(&secp));
    match (left, right) {
        (Some(l), Some(r)) => l.combine(&r).ok(),
        (l, r) => l.or(r),
    }
}

/// The secp256k1 generator `G`.
pub(crate) fn generator() -> PublicKey {
    let mut one = [0u8; 32];
    one[31] = 1;
    let one = SecretKey::from_slice(&one).expect("1 is a valid scalar");
    one.public_key(&Secp256k1::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The official BIP374 vectors, v0.3.1. The generator column is checked rather
    /// than used, because this implementation only supports the standard one.
    fn rows(file: &str) -> Vec<Vec<String>> {
        file.lines()
            .skip(1)
            .map(|l| l.split(',').map(str::to_string).collect())
            .collect()
    }

    fn message(field: &str) -> Option<[u8; 32]> {
        (!field.is_empty()).then(|| hex::decode(field).unwrap().try_into().unwrap())
    }

    #[test]
    fn official_generation_vectors() {
        let mut generated = 0;
        for r in rows(include_str!("../tests/vectors/bip374_generate_proof.csv")) {
            let (g, a, b, aux, m, want, comment) =
                (&r[1], &r[2], &r[3], &r[4], &r[5], &r[6], &r[7]);
            let (Ok(secret), Ok(base)) = (
                SecretKey::from_slice(&hex::decode(a).unwrap()),
                b.parse::<PublicKey>(),
            ) else {
                assert_eq!(want, "INVALID", "{comment}");
                continue;
            };
            if g.parse::<PublicKey>().unwrap() != generator() {
                continue;
            }
            let aux = hex::decode(aux).unwrap().try_into().unwrap();
            let (_, proof) = prove(&secret, &base, &aux, message(m).as_ref()).unwrap();
            assert_eq!(&hex::encode(proof), want, "{comment}");
            generated += 1;
        }
        assert!(generated > 0, "no vector uses the standard generator");
    }

    #[test]
    fn official_verification_vectors() {
        let (mut accepted, mut rejected) = (0, 0);
        for r in rows(include_str!("../tests/vectors/bip374_verify_proof.csv")) {
            if r[1].parse::<PublicKey>().unwrap() != generator() {
                continue;
            }
            let point = |i: usize| r[i].parse::<PublicKey>();
            let got = match (point(2), point(3), point(4)) {
                (Ok(a), Ok(b), Ok(c)) => {
                    let proof = hex::decode(&r[5]).unwrap().try_into().unwrap();
                    verify(&a, &b, &c, &proof, message(&r[6]).as_ref())
                }
                _ => false,
            };
            assert_eq!(got, r[7] == "TRUE", "vector {}: {}", r[0], r[8]);
            if got {
                accepted += 1
            } else {
                rejected += 1
            }
        }
        assert!(
            accepted > 0 && rejected > 0,
            "{accepted} accepted, {rejected} rejected"
        );
    }

    #[test]
    fn reduction_wraps_at_the_curve_order() {
        assert_eq!(reduce(CURVE_ORDER), [0u8; 32]);
        let mut above = CURVE_ORDER;
        above[31] += 5;
        let mut five = [0u8; 32];
        five[31] = 5;
        assert_eq!(reduce(above), five);
        let mut below = CURVE_ORDER;
        below[31] -= 1;
        assert_eq!(reduce(below), below);
        // 2^256 − 1 mod n, computed independently.
        let max = "000000000000000000000000000000014551231950b75fc4402da1732fc9bebe";
        assert_eq!(hex::encode(reduce([0xff; 32])), max);
    }
}
