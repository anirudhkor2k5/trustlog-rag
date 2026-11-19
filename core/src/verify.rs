//! Verification: header chain + signatures + witness, batch contents (Merkle + chunk manifest),
//! per-chunk evidence verification for RAG, and Merkle inclusion proofs for single records.

use anyhow::{anyhow, Result};
use ed25519_dalek::VerifyingKey;
use rusqlite::Connection;
use serde::Serialize;
use std::collections::HashMap;
use std::path::Path;
use std::time::Instant;

use crate::canonical::{batch_hash, from_hex32, record_canonical, sha256, to_hex};
use crate::chunk::{render_text, Policy};
use crate::db;
use crate::merkle::{leaf_hash, proof, root, verify_proof};
use crate::model::{BatchRow, Record, ZERO_HASH};
use crate::seal::{chunks_root, record_leaves};
use crate::sign::{self, key_id, verify_hex};

fn ms(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1000.0
}

#[derive(Debug, Clone, Serialize)]
pub struct BatchCheck {
    pub batch_id: i64,
    pub record_count: i64,
    pub first_ts: String,
    pub last_ts: String,
    pub batch_hash: String,
    pub prev_hash: String,
    pub merkle_root: String,
    /// OK | CHAIN_BROKEN | BAD_SIGNATURE
    pub chain_status: String,
    pub chain_detail: String,
    /// VERIFIED | BATCH_TAMPERED (only filled when contents were checked)
    pub content_status: Option<String>,
    pub content_detail: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ChainReport {
    pub ok: bool,
    pub n_batches: usize,
    pub head_batch: Option<i64>,
    pub head_hash: Option<String>,
    pub key_id: String,
    pub witness_status: String,
    pub witness_detail: String,
    pub n_chain_failures: usize,
    pub n_content_failures: usize,
    pub batches: Vec<BatchCheck>,
    pub t_ms: f64,
}

/// Walk the ledger: header hash, prev link, contiguity, Ed25519 signature.
pub fn check_chain(conn: &Connection, vk: &VerifyingKey) -> Result<(Vec<BatchRow>, Vec<BatchCheck>)> {
    let rows = db::load_batches(conn)?;
    let mut prev = ZERO_HASH.to_string();
    let mut checks = Vec::with_capacity(rows.len());
    for (i, row) in rows.iter().enumerate() {
        let h = &row.header;
        let recomputed = to_hex(&batch_hash(h));
        let (status, detail) = if h.batch_id != i as i64 {
            ("CHAIN_BROKEN", format!("ledger gap: expected batch #{i}, found #{}", h.batch_id))
        } else if recomputed != row.batch_hash {
            (
                "CHAIN_BROKEN",
                format!("header hash mismatch: recomputed {}…, stored {}…", &recomputed[..12], short(&row.batch_hash)),
            )
        } else if h.prev_hash != prev {
            (
                "CHAIN_BROKEN",
                format!("prev_hash {}… does not match batch #{} hash {}…", short(&h.prev_hash), i as i64 - 1, short(&prev)),
            )
        } else if !verify_hex(vk, &row.batch_hash, &row.signature) {
            ("BAD_SIGNATURE", format!("Ed25519 signature invalid under pinned key {}", key_id(vk)))
        } else {
            ("OK", String::new())
        };
        checks.push(BatchCheck {
            batch_id: h.batch_id,
            record_count: h.record_count,
            first_ts: h.first_ts.clone(),
            last_ts: h.last_ts.clone(),
            batch_hash: row.batch_hash.clone(),
            prev_hash: h.prev_hash.clone(),
            merkle_root: h.merkle_root.clone(),
            chain_status: status.to_string(),
            chain_detail: detail,
            content_status: None,
            content_detail: None,
        });
        prev = row.batch_hash.clone();
    }
    Ok((rows, checks))
}

fn short(s: &str) -> &str {
    &s[..s.len().min(12)]
}

pub fn check_witness(keys_dir: &Path, vk: &VerifyingKey, rows: &[BatchRow]) -> (String, String) {
    let Some(w) = sign::read_witness(keys_dir) else {
        return ("MISSING".into(), "no witness file found".into());
    };
    if !verify_hex(vk, &w.batch_hash, &w.signature) {
        return ("BAD_SIGNATURE".into(), "witness signature invalid under pinned key".into());
    }
    match rows.last() {
        None => ("WITNESS_MISMATCH".into(), format!("ledger is empty but witness says head is #{}", w.batch_id)),
        Some(last) if last.header.batch_id != w.batch_id || last.batch_hash != w.batch_hash => (
            "WITNESS_MISMATCH".into(),
            format!(
                "ledger head is #{} ({}…) but signed witness says #{} ({}…) — batches removed or replaced",
                last.header.batch_id,
                short(&last.batch_hash),
                w.batch_id,
                short(&w.batch_hash)
            ),
        ),
        Some(_) => ("OK".into(), format!("head #{} matches signed witness", w.batch_id)),
    }
}

pub struct ContentCheck {
    pub status: String,
    pub detail: String,
    /// chunk_id -> canonical evidence text (only when VERIFIED)
    pub texts: HashMap<String, String>,
}

fn tampered(detail: String) -> ContentCheck {
    ContentCheck { status: "BATCH_TAMPERED".into(), detail, texts: HashMap::new() }
}

/// Recompute the Merkle root over the stored records and every chunk hash + the chunk manifest root.
pub fn check_contents(conn: &Connection, row: &BatchRow) -> Result<ContentCheck> {
    let h = &row.header;
    let records = db::load_records_of_batch(conn, h.batch_id)?;
    if records.len() as i64 != h.record_count {
        return Ok(tampered(format!("record count {} != sealed count {}", records.len(), h.record_count)));
    }
    for (i, r) in records.iter().enumerate() {
        if r.seq != i as i64 {
            return Ok(tampered(format!("sequence gap or duplicate at position {i} (found seq {})", r.seq)));
        }
    }
    let mroot = to_hex(&root(&record_leaves(&records)));
    if mroot != h.merkle_root {
        return Ok(tampered(format!(
            "Merkle root mismatch: recomputed {}…, sealed {}… (a record was altered, inserted, removed or reordered)",
            short(&mroot),
            short(&h.merkle_root)
        )));
    }
    let chunks = db::load_chunks_of_batch(conn, h.batch_id)?;
    let policy = Policy::load(conn);
    if policy.hash() != h.policy_hash {
        return Ok(tampered(format!(
            "detection policy changed since sealing: current {}…, sealed {}…",
            short(&policy.hash()),
            short(&h.policy_hash)
        )));
    }
    let by_id: HashMap<&str, &Record> = records.iter().map(|r| (r.record_id.as_str(), r)).collect();
    let mut texts = HashMap::new();
    for c in &chunks {
        let mut refs = Vec::with_capacity(c.record_ids.len());
        for id in &c.record_ids {
            match by_id.get(id.as_str()) {
                Some(r) => refs.push(*r),
                None => return Ok(tampered(format!("chunk {} references record {id} not in batch", c.chunk_id))),
            }
        }
        let text = render_text(&refs, &policy);
        if to_hex(&sha256(text.as_bytes())) != c.text_hash {
            return Ok(tampered(format!("chunk {} text hash mismatch", c.chunk_id)));
        }
        texts.insert(c.chunk_id.clone(), text);
    }
    let croot = chunks_root(&chunks);
    if croot != h.chunks_root {
        return Ok(tampered(format!("chunk manifest root mismatch: recomputed {}…, sealed {}…", short(&croot), short(&h.chunks_root))));
    }
    Ok(ContentCheck { status: "VERIFIED".into(), detail: String::new(), texts })
}

/// Verify the whole ledger: chain + witness, optionally every batch's contents.
pub fn verify_all(conn: &Connection, keys_dir: &Path, contents: bool) -> Result<ChainReport> {
    let t0 = Instant::now();
    let vk = sign::load_public(keys_dir)?;
    let (rows, mut checks) = check_chain(conn, &vk)?;
    let (ws, wd) = check_witness(keys_dir, &vk, &rows);
    let mut n_content_failures = 0;
    if contents {
        for (row, check) in rows.iter().zip(checks.iter_mut()) {
            let c = check_contents(conn, row)?;
            if c.status != "VERIFIED" {
                n_content_failures += 1;
            }
            check.content_status = Some(c.status);
            check.content_detail = Some(c.detail);
        }
    }
    let n_chain_failures = checks.iter().filter(|c| c.chain_status != "OK").count();
    Ok(ChainReport {
        ok: n_chain_failures == 0 && n_content_failures == 0 && ws == "OK",
        n_batches: rows.len(),
        head_batch: rows.last().map(|r| r.header.batch_id),
        head_hash: rows.last().map(|r| r.batch_hash.clone()),
        key_id: key_id(&vk),
        witness_status: ws,
        witness_detail: wd,
        n_chain_failures,
        n_content_failures,
        batches: checks,
        t_ms: ms(t0),
    })
}

#[derive(Debug, Serialize)]
pub struct ChunkResult {
    pub chunk_id: String,
    pub batch_id: Option<i64>,
    /// VERIFIED | INDEX_POISONED | BATCH_TAMPERED | CHAIN_BROKEN | BAD_SIGNATURE | UNKNOWN_CHUNK
    pub status: String,
    /// Whether the canonical evidence may be given to the LLM.
    pub usable: bool,
    pub detail: String,
    pub text: Option<String>,
    pub record_ids: Vec<String>,
    pub source: Option<String>,
    pub ts_start: Option<String>,
    pub ts_end: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ChunkVerifyReport {
    pub results: Vec<ChunkResult>,
    pub chain_ok: bool,
    pub n_chain_failures: usize,
    pub witness_status: String,
    pub witness_detail: String,
    pub head_batch: Option<i64>,
    pub key_id: String,
    pub t_chain_ms: f64,
    pub t_content_ms: f64,
    pub t_ms: f64,
}

/// Verify retrieved chunks before they reach the LLM. `indexed_texts[i]` is the text the vector
/// store returned for chunk i (to detect index poisoning); the LLM always receives the canonical text.
pub fn verify_chunks(
    conn: &Connection,
    keys_dir: &Path,
    chunk_ids: &[String],
    indexed_texts: Option<&[Option<String>]>,
) -> Result<ChunkVerifyReport> {
    let t0 = Instant::now();
    let vk = sign::load_public(keys_dir)?;
    let (rows, checks) = check_chain(conn, &vk)?;
    let (ws, wd) = check_witness(keys_dir, &vk, &rows);
    let t_chain = ms(t0);
    let t1 = Instant::now();
    let row_map: HashMap<i64, (&BatchRow, &BatchCheck)> =
        rows.iter().zip(checks.iter()).map(|(r, c)| (r.header.batch_id, (r, c))).collect();
    let mut content_cache: HashMap<i64, ContentCheck> = HashMap::new();
    let mut results = Vec::with_capacity(chunk_ids.len());

    for (i, cid) in chunk_ids.iter().enumerate() {
        let indexed = indexed_texts.and_then(|v| v.get(i)).and_then(|o| o.as_ref());
        let Some(chunk) = db::load_chunk(conn, cid)? else {
            results.push(ChunkResult {
                chunk_id: cid.clone(),
                batch_id: None,
                status: "UNKNOWN_CHUNK".into(),
                usable: false,
                detail: "chunk id is not in the sealed chunk manifest (injected index entry?)".into(),
                text: None,
                record_ids: vec![],
                source: None,
                ts_start: None,
                ts_end: None,
            });
            continue;
        };
        let mut res = ChunkResult {
            chunk_id: cid.clone(),
            batch_id: Some(chunk.batch_id),
            status: String::new(),
            usable: false,
            detail: String::new(),
            text: None,
            record_ids: chunk.record_ids.clone(),
            source: Some(chunk.source.clone()),
            ts_start: Some(chunk.ts_start.clone()),
            ts_end: Some(chunk.ts_end.clone()),
        };
        match row_map.get(&chunk.batch_id) {
            None => {
                res.status = "CHAIN_BROKEN".into();
                res.detail = format!("batch #{} is missing from the ledger", chunk.batch_id);
            }
            Some((_, check)) if check.chain_status != "OK" => {
                res.status = check.chain_status.clone();
                res.detail = format!("batch #{}: {}", chunk.batch_id, check.chain_detail);
            }
            Some((row, _)) => {
                if !content_cache.contains_key(&chunk.batch_id) {
                    content_cache.insert(chunk.batch_id, check_contents(conn, row)?);
                }
                let cc = &content_cache[&chunk.batch_id];
                if cc.status != "VERIFIED" {
                    res.status = "BATCH_TAMPERED".into();
                    res.detail = format!("batch #{}: {}", chunk.batch_id, cc.detail);
                } else if let Some(text) = cc.texts.get(cid) {
                    res.usable = true;
                    res.text = Some(text.clone());
                    match indexed {
                        Some(t) if t != text => {
                            res.status = "INDEX_POISONED".into();
                            res.detail =
                                "vector-store copy differs from sealed evidence; sealed canonical text used instead".into();
                        }
                        _ => {
                            res.status = "VERIFIED".into();
                        }
                    }
                } else {
                    res.status = "BATCH_TAMPERED".into();
                    res.detail = "chunk missing from batch manifest".into();
                }
            }
        }
        results.push(res);
    }
    let n_chain_failures = checks.iter().filter(|c| c.chain_status != "OK").count();
    Ok(ChunkVerifyReport {
        results,
        chain_ok: n_chain_failures == 0 && ws == "OK",
        n_chain_failures,
        witness_status: ws,
        witness_detail: wd,
        head_batch: rows.last().map(|r| r.header.batch_id),
        key_id: key_id(&vk),
        t_chain_ms: t_chain,
        t_content_ms: ms(t1),
        t_ms: ms(t0),
    })
}

#[derive(Debug, Serialize)]
pub struct MerkleProof {
    pub record_id: String,
    pub batch_id: i64,
    pub leaf_index: usize,
    pub tree_size: usize,
    pub record_canonical_json: String,
    pub leaf_hash: String,
    pub audit_path: Vec<String>,
    pub merkle_root_sealed: String,
    pub proof_valid: bool,
    pub batch_hash: String,
    pub header_hash_valid: bool,
    pub signature: String,
    pub signature_valid: bool,
    pub key_id: String,
}

/// Inclusion proof for one record: record -> leaf -> audit path -> sealed root -> signed batch hash.
pub fn merkle_proof(conn: &Connection, keys_dir: &Path, record_id: &str) -> Result<MerkleProof> {
    let vk = sign::load_public(keys_dir)?;
    let rec = db::load_record(conn, record_id)?.ok_or_else(|| anyhow!("record {record_id} not found"))?;
    let row = db::load_batch(conn, rec.batch_id)?.ok_or_else(|| anyhow!("batch {} missing", rec.batch_id))?;
    let records = db::load_records_of_batch(conn, rec.batch_id)?;
    let leaves = record_leaves(&records);
    let idx = records.iter().position(|r| r.record_id == record_id).unwrap_or(0);
    let path = proof(idx, &leaves);
    let leaf = leaf_hash(&record_canonical(&rec));
    let sealed_root = from_hex32(&row.header.merkle_root).unwrap_or([0u8; 32]);
    Ok(MerkleProof {
        record_id: record_id.to_string(),
        batch_id: rec.batch_id,
        leaf_index: idx,
        tree_size: records.len(),
        record_canonical_json: String::from_utf8_lossy(&record_canonical(&rec)).to_string(),
        leaf_hash: to_hex(&leaf),
        audit_path: path.iter().map(to_hex).collect(),
        merkle_root_sealed: row.header.merkle_root.clone(),
        proof_valid: verify_proof(idx, records.len(), &leaf, &path, &sealed_root),
        batch_hash: row.batch_hash.clone(),
        header_hash_valid: to_hex(&batch_hash(&row.header)) == row.batch_hash,
        signature: row.signature.clone(),
        signature_valid: verify_hex(&vk, &row.batch_hash, &row.signature),
        key_id: key_id(&vk),
    })
}
