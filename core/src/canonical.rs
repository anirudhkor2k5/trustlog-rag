//! Deterministic serialization + hashing primitives.
//!
//! Canonical form = compact JSON with lexicographically sorted keys, UTF-8, no floats.
//! serde_json's default `Map` is a BTreeMap, so keys are always emitted sorted.

use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::model::{BatchHeader, Record};

pub type Hash = [u8; 32];

/// Domain-separation prefixes (RFC 6962 style) so a leaf can never be confused with a node or header.
pub const LEAF_PREFIX: u8 = 0x00;
pub const NODE_PREFIX: u8 = 0x01;
pub const HEADER_PREFIX: u8 = 0x02;

pub fn sha256(data: &[u8]) -> Hash {
    Sha256::digest(data).into()
}

pub fn sha256_parts(parts: &[&[u8]]) -> Hash {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

pub fn canonical_bytes(v: &Value) -> Vec<u8> {
    serde_json::to_vec(v).expect("JSON serialization cannot fail for Value")
}

pub fn record_value(r: &Record) -> Value {
    json!({
        "record_id": r.record_id,
        "batch_id": r.batch_id,
        "seq": r.seq,
        "ts": r.ts,
        "source": r.source,
        "host": r.host,
        "event_type": r.event_type,
        "action": r.action,
        "severity": r.severity,
        "user": r.user,
        "src_ip": r.src_ip,
        "src_country": r.src_country,
        "dst_ip": r.dst_ip,
        "dst_country": r.dst_country,
        "dst_port": r.dst_port,
        "protocol": r.protocol,
        "bytes_out": r.bytes_out,
        "origin": r.origin,
        "message": r.message,
    })
}

pub fn record_canonical(r: &Record) -> Vec<u8> {
    canonical_bytes(&record_value(r))
}

pub fn header_value(h: &BatchHeader) -> Value {
    json!({
        "version": h.version,
        "batch_id": h.batch_id,
        "prev_hash": h.prev_hash,
        "merkle_root": h.merkle_root,
        "chunks_root": h.chunks_root,
        "record_count": h.record_count,
        "first_ts": h.first_ts,
        "last_ts": h.last_ts,
        "sealed_at": h.sealed_at,
        "key_id": h.key_id,
        "policy_hash": h.policy_hash,
    })
}

pub fn manifest_value(chunk_id: &str, record_ids: &[String], text_hash: &str) -> Value {
    json!({ "chunk_id": chunk_id, "record_ids": record_ids, "text_hash": text_hash })
}

/// batch_hash = SHA256(0x02 || canonical(header))
pub fn batch_hash(h: &BatchHeader) -> Hash {
    sha256_parts(&[&[HEADER_PREFIX][..], &canonical_bytes(&header_value(h))])
}

pub fn to_hex(h: &Hash) -> String {
    hex::encode(h)
}

pub fn from_hex32(s: &str) -> Result<Hash> {
    let v = hex::decode(s)?;
    v.try_into().map_err(|_| anyhow!("expected 32-byte hex string"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_sorted_and_compact() {
        let v = json!({"b": 1, "a": null, "c": "x"});
        assert_eq!(String::from_utf8(canonical_bytes(&v)).unwrap(), r#"{"a":null,"b":1,"c":"x"}"#);
    }
}
