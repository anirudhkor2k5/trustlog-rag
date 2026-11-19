//! RFC 6962 / RFC 9162 Merkle tree: MTH, audit paths and audit-path verification.
//!
//! leaf = SHA256(0x00 || data), node = SHA256(0x01 || left || right).
//! Odd-sized trees split at the largest power of two < n (no last-node duplication,
//! which avoids the CVE-2012-2459 style ambiguity).

use crate::canonical::{sha256, sha256_parts, Hash, LEAF_PREFIX, NODE_PREFIX};

pub fn leaf_hash(data: &[u8]) -> Hash {
    sha256_parts(&[&[LEAF_PREFIX][..], data])
}

pub fn node_hash(l: &Hash, r: &Hash) -> Hash {
    sha256_parts(&[&[NODE_PREFIX][..], &l[..], &r[..]])
}

/// Largest power of two strictly less than n (n >= 2).
fn split(n: usize) -> usize {
    let mut k = 1;
    while (k << 1) < n {
        k <<= 1;
    }
    k
}

/// Merkle Tree Hash over already-computed leaf hashes.
pub fn root(leaves: &[Hash]) -> Hash {
    match leaves.len() {
        0 => sha256(&[]),
        1 => leaves[0],
        n => {
            let k = split(n);
            node_hash(&root(&leaves[..k]), &root(&leaves[k..]))
        }
    }
}

/// Audit path for leaf m (RFC 6962 §2.1.1 PATH(m, D[n])).
pub fn proof(m: usize, leaves: &[Hash]) -> Vec<Hash> {
    let n = leaves.len();
    if n <= 1 {
        return vec![];
    }
    let k = split(n);
    if m < k {
        let mut p = proof(m, &leaves[..k]);
        p.push(root(&leaves[k..]));
        p
    } else {
        let mut p = proof(m - k, &leaves[k..]);
        p.push(root(&leaves[..k]));
        p
    }
}

/// RFC 9162 §2.1.3.2 inclusion-proof verification.
pub fn verify_proof(index: usize, size: usize, leaf: &Hash, proof: &[Hash], root: &Hash) -> bool {
    if index >= size {
        return false;
    }
    let (mut f, mut s) = (index, size - 1);
    let mut r = *leaf;
    for p in proof {
        if s == 0 {
            return false;
        }
        if f & 1 == 1 || f == s {
            r = node_hash(p, &r);
            while f & 1 == 0 && f != 0 {
                f >>= 1;
                s >>= 1;
            }
        } else {
            r = node_hash(&r, p);
        }
        f >>= 1;
        s >>= 1;
    }
    s == 0 && &r == root
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaves(n: usize) -> Vec<Hash> {
        (0..n).map(|i| leaf_hash(format!("leaf-{i}").as_bytes())).collect()
    }

    #[test]
    fn proofs_verify_for_all_sizes() {
        for n in 1..=40 {
            let l = leaves(n);
            let r = root(&l);
            for m in 0..n {
                let p = proof(m, &l);
                assert!(verify_proof(m, n, &l[m], &p, &r), "n={n} m={m}");
                // wrong leaf must fail
                let bad = leaf_hash(b"evil");
                assert!(!verify_proof(m, n, &bad, &p, &r));
            }
        }
    }

    #[test]
    fn any_change_changes_root() {
        let mut l = leaves(7);
        let r = root(&l);
        l.swap(2, 3);
        assert_ne!(r, root(&l));
    }
}
