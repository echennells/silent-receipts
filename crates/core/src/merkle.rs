//! Proof that a transaction is in a block.

use bdk_sp::bitcoin::hashes::{sha256d, Hash};

/// More levels than any block can have.
const MAX_DEPTH: usize = 32;

/// Compute the merkle root that `branch` implies for the transaction `txid` at
/// position `index`. All hashes are in internal byte order.
///
/// Returns `None` if the branch cannot belong to an honest block:
///
/// * `index` does not fit the depth, so one proof would have several positions;
/// * a right-hand node equals its left sibling, the CVE-2012-2459 duplication;
/// * an inner node also reads as a 64-byte transaction. Someone could mine such a
///   transaction and hang an invented one below it (CVE-2017-12842).
pub(crate) fn root(txid: [u8; 32], index: u32, branch: &[[u8; 32]]) -> Option<[u8; 32]> {
    if branch.len() > MAX_DEPTH || u64::from(index) >> branch.len() != 0 {
        return None;
    }
    let mut node = txid;
    for (level, sibling) in branch.iter().enumerate() {
        let is_right = index >> level & 1 == 1;
        if is_right && node == *sibling {
            return None;
        }
        let mut pair = [0u8; 64];
        let (left, right) = if is_right {
            (sibling, &node)
        } else {
            (&node, sibling)
        };
        pair[..32].copy_from_slice(left);
        pair[32..].copy_from_slice(right);
        if reads_as_transaction(&pair) {
            return None;
        }
        node = sha256d::Hash::hash(&pair).to_byte_array();
    }
    Some(node)
}

/// True if 64 bytes could be a transaction that a block can hold: one input, one
/// output, and a value of at most 21 million bitcoin. No other transaction shape is
/// that short. Random hashes match about once in 2^42, so a genuine proof of a
/// dozen levels is wrongly refused about once in 2^38.
pub(crate) fn reads_as_transaction(bytes: &[u8; 64]) -> bool {
    // version(4) | 1 | outpoint(36) | len | script_sig | sequence(4) | 1 | value(8) | len | …
    let script_sig = usize::from(bytes[41]);
    if bytes[4] != 1 || script_sig > 4 {
        return false;
    }
    let value = u64::from_le_bytes(
        bytes[47 + script_sig..55 + script_sig]
            .try_into()
            .expect("8 bytes"),
    );
    bytes[46 + script_sig] == 1
        && value <= MAX_MONEY
        && usize::from(bytes[55 + script_sig]) == 4 - script_sig
}

/// 21 million bitcoin, in satoshis.
const MAX_MONEY: u64 = 21_000_000 * 100_000_000;

#[cfg(test)]
mod tests {
    use super::*;
    use bdk_sp::bitcoin::consensus::encode::{deserialize, serialize};
    use bdk_sp::bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid};

    fn leaf(n: u8) -> [u8; 32] {
        [n; 32]
    }

    fn parent(l: [u8; 32], r: [u8; 32]) -> [u8; 32] {
        sha256d::Hash::hash(&[l, r].concat()).to_byte_array()
    }

    #[test]
    fn three_transactions() {
        let (a, b, c) = (leaf(2), leaf(3), leaf(4));
        let (ab, cc) = (parent(a, b), parent(c, c));
        let top = parent(ab, cc);
        assert_eq!(root(a, 0, &[b, cc]), Some(top));
        assert_eq!(root(b, 1, &[a, cc]), Some(top));
        assert_eq!(
            root(c, 2, &[c, ab]),
            Some(top),
            "an odd last leaf pairs with itself"
        );
        assert_eq!(
            root(c, 3, &[c, ab]),
            None,
            "its duplicate is not a second transaction"
        );
    }

    #[test]
    fn single_transaction_block() {
        assert_eq!(root(leaf(9), 0, &[]), Some(leaf(9)));
        assert_eq!(root(leaf(9), 1, &[]), None);
    }

    #[test]
    fn index_must_fit_the_depth() {
        assert!(root(leaf(2), 1, &[leaf(3)]).is_some());
        assert_eq!(root(leaf(2), 2, &[leaf(3)]), None);
        assert_eq!(root(leaf(2), 0, &[leaf(3); MAX_DEPTH + 1]), None);
        assert!(root(leaf(2), 0, &[leaf(3); MAX_DEPTH]).is_some());
    }

    /// Mine a 64-byte transaction whose second half is the id of an invented one,
    /// and the invented one gets a branch to a genuine root.
    #[test]
    fn invented_transaction_below_a_64_byte_one() {
        for split in 0..=4usize {
            let small = Transaction {
                version: bdk_sp::bitcoin::transaction::Version::TWO,
                lock_time: bdk_sp::bitcoin::absolute::LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: OutPoint::new(Txid::from_byte_array([7; 32]), 1),
                    script_sig: ScriptBuf::from_bytes(vec![0x51; split]),
                    ..Default::default()
                }],
                output: vec![TxOut {
                    value: Amount::from_sat(1),
                    script_pubkey: ScriptBuf::from_bytes(vec![0x51; 4 - split]),
                }],
            };
            let bytes: [u8; 64] = serialize(&small).try_into().unwrap();
            assert!(reads_as_transaction(&bytes));

            let (left, invented): ([u8; 32], [u8; 32]) = (
                bytes[..32].try_into().unwrap(),
                bytes[32..].try_into().unwrap(),
            );
            let other = leaf(5);
            let real_root = parent(small.compute_txid().to_byte_array(), other);
            assert_eq!(
                parent(parent(left, invented), other),
                real_root,
                "the attack is real"
            );
            assert_eq!(root(invented, 1, &[left, other]), None);
        }
    }

    /// The hand-written layout test agrees with a real transaction parser.
    #[test]
    fn layout_test_matches_the_parser() {
        let mut bytes = [0u8; 64];
        for fill in [0u8, 1, 0xff] {
            // 0x01 fill gives a value above 21 million bitcoin; 0x00 one below.
            for (n_in, script_sig, n_out, spk) in [
                (1u8, 0u8, 1u8, 4u8),
                (1, 4, 1, 0),
                (1, 2, 1, 2),
                (1, 2, 1, 1),
                (2, 0, 1, 4),
                (1, 0, 2, 4),
                (1, 5, 1, 0),
                (0, 0, 1, 4),
                (1, 1, 1, 4),
            ] {
                bytes.fill(fill);
                bytes[4] = n_in;
                bytes[41] = script_sig;
                bytes[46 + usize::from(script_sig)] = n_out;
                bytes[55 + usize::from(script_sig)] = spk;
                let valid = deserialize::<Transaction>(&bytes)
                    .is_ok_and(|tx| tx.output[0].value <= Amount::MAX_MONEY);
                assert_eq!(
                    reads_as_transaction(&bytes),
                    valid,
                    "{fill} {n_in} {script_sig} {n_out} {spk}"
                );
            }
        }
    }
}
