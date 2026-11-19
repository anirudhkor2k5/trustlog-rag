//! Sealing: records -> batches -> Merkle roots -> chained, signed headers + chunk manifest.

use anyhow::{bail, Result};
use ed25519_dalek::SigningKey;
use rusqlite::Connection;
use serde::Serialize;
use std::collections::HashMap;
use std::path::Path;
use std::time::Instant;

use crate::canonical::{batch_hash, canonical_bytes, manifest_value, record_canonical, sha256, to_hex};
use crate::chunk::{plan_chunks, render_text, Policy, CHUNK_KIND};
use crate::db;
use crate::merkle::{leaf_hash, root};
use crate::model::{BatchHeader, ChunkRow, Record, HEADER_VERSION, ZERO_HASH};
use crate::parse::parse_dir_counted;
use crate::sign::{self, key_id, sign_hex, Witness};

pub const DEFAULT_BATCH_SIZE: usize = 256;

pub fn record_leaves(records: &[Record]) -> Vec<[u8; 32]> {
    records.iter().map(|r| leaf_hash(&record_canonical(r))).collect()
}

pub fn chunks_root(chunks: &[ChunkRow]) -> String {
    let leaves: Vec<[u8; 32]> = chunks
        .iter()
        .map(|c| leaf_hash(&canonical_bytes(&manifest_value(&c.chunk_id, &c.record_ids, &c.text_hash))))
        .collect();
    to_hex(&root(&leaves))
}

/// Compute header + chunk manifest for a batch whose records already carry batch_id/seq (sorted by seq).
pub fn build_batch(
    batch_id: i64,
    prev_hash: &str,
    records: &[Record],
    key_id: &str,
    sealed_at: &str,
    policy: &Policy,
) -> (BatchHeader, Vec<ChunkRow>) {
    let merkle_root = to_hex(&root(&record_leaves(records)));
    let by_id: HashMap<&str, &Record> = records.iter().map(|r| (r.record_id.as_str(), r)).collect();
    let chunks: Vec<ChunkRow> = plan_chunks(batch_id, records)
        .into_iter()
        .map(|p| {
            let refs: Vec<&Record> = p.record_ids.iter().map(|id| by_id[id.as_str()]).collect();
            let text = render_text(&refs, policy);
            ChunkRow {
                chunk_id: p.chunk_id,
                batch_id,
                chunk_idx: p.chunk_idx,
                kind: CHUNK_KIND.to_string(),
                source: p.source,
                record_ids: p.record_ids,
                ts_start: p.ts_start,
                ts_end: p.ts_end,
                text_hash: to_hex(&sha256(text.as_bytes())),
            }
        })
        .collect();
    let header = BatchHeader {
        version: HEADER_VERSION,
        batch_id,
        prev_hash: prev_hash.to_string(),
        merkle_root,
        chunks_root: chunks_root(&chunks),
        record_count: records.len() as i64,
        first_ts: records.first().map(|r| r.ts.clone()).unwrap_or_default(),
        last_ts: records.last().map(|r| r.ts.clone()).unwrap_or_default(),
        sealed_at: sealed_at.to_string(),
        key_id: key_id.to_string(),
        policy_hash: policy.hash(),
    };
    (header, chunks)
}

#[derive(Debug, Serialize)]
pub struct SealSummary {
    pub records: usize,
    pub unparsed_lines: usize,
    pub batches: usize,
    pub chunks: usize,
    pub head_batch: i64,
    pub head_hash: String,
    pub key_id: String,
    pub t_parse_ms: f64,
    pub t_seal_ms: f64,
}

/// Assign IDs, batch, hash, sign and persist. Returns (n_batches, n_chunks, head_batch, head_hash).
pub fn seal_records(
    conn: &mut Connection,
    records: Vec<Record>,
    sk: &SigningKey,
    batch_size: usize,
) -> Result<(usize, usize, i64, String)> {
    seal_from(conn, records, sk, batch_size, 0, 0, ZERO_HASH)
}

/// Seal `records` as new batches starting at `first_batch`, numbering records after `first_record_no`,
/// chaining the first new batch to `prev_hash`. Used both for a fresh ledger and for appends.
pub fn seal_from(
    conn: &mut Connection,
    mut records: Vec<Record>,
    sk: &SigningKey,
    batch_size: usize,
    first_batch: i64,
    first_record_no: i64,
    prev_hash: &str,
) -> Result<(usize, usize, i64, String)> {
    if records.is_empty() {
        bail!("no records to seal");
    }
    let kid = key_id(&sk.verifying_key());
    let sealed_at = sign::now_rfc3339();
    let policy = Policy::load(conn);
    for (i, r) in records.iter_mut().enumerate() {
        r.record_id = format!("R{:07}", first_record_no + i as i64 + 1);
    }
    let tx = conn.transaction()?;
    let mut prev = prev_hash.to_string();
    let mut n_chunks = 0;
    let mut head_batch = first_batch - 1;
    let mut n_batches = 0;
    for (b, batch) in records.chunks_mut(batch_size).enumerate() {
        let batch_id = first_batch + b as i64;
        for (seq, r) in batch.iter_mut().enumerate() {
            r.batch_id = batch_id;
            r.seq = seq as i64;
        }
        let (header, chunks) = build_batch(batch_id, &prev, batch, &kid, &sealed_at, &policy);
        let h = to_hex(&batch_hash(&header));
        let sig = sign_hex(sk, &h)?;
        for r in batch.iter() {
            db::insert_record(&tx, r)?;
        }
        for c in &chunks {
            db::insert_chunk(&tx, c)?;
        }
        db::insert_batch(&tx, &header, &h, &sig)?;
        n_chunks += chunks.len();
        prev = h;
        head_batch = batch_id;
        n_batches += 1;
    }
    tx.commit()?;
    Ok((n_batches, n_chunks, head_batch, prev))
}

pub fn write_head_witness(keys_dir: &Path, sk: &SigningKey, head_batch: i64, head_hash: &str) -> Result<()> {
    sign::write_witness(
        keys_dir,
        &Witness {
            batch_id: head_batch,
            batch_hash: head_hash.to_string(),
            signature: sign_hex(sk, head_hash)?,
            key_id: key_id(&sk.verifying_key()),
            updated_at: sign::now_rfc3339(),
        },
    )
}

/// Full ingest: parse raw logs, create a fresh DB, seal everything, write the signed witness.
pub fn ingest(raw_dir: &Path, db_path: &Path, keys_dir: &Path, batch_size: usize) -> Result<SealSummary> {
    let t0 = Instant::now();
    let (records, unparsed) = parse_dir_counted(raw_dir)?;
    let t_parse = t0.elapsed().as_secs_f64() * 1000.0;
    let n_records = records.len();
    let sk = sign::load_or_create(keys_dir)?;
    let t1 = Instant::now();
    let mut conn = db::create_fresh(db_path)?;
    if let Some(cc) = crate::parse::meta_expected_countries(raw_dir) {
        db::set_policy(&conn, "expected_countries", &cc.join(","))?;
    }
    let (n_batches, n_chunks, head_batch, head_hash) = seal_records(&mut conn, records, &sk, batch_size)?;
    write_head_witness(keys_dir, &sk, head_batch, &head_hash)?;
    Ok(SealSummary {
        records: n_records,
        unparsed_lines: unparsed,
        batches: n_batches,
        chunks: n_chunks,
        head_batch,
        head_hash,
        key_id: key_id(&sk.verifying_key()),
        t_parse_ms: t_parse,
        t_seal_ms: t1.elapsed().as_secs_f64() * 1000.0,
    })
}

#[derive(Debug, Serialize)]
pub struct AppendSummary {
    pub records: usize,
    pub new_batches: usize,
    pub new_chunks: usize,
    pub first_batch: i64,
    pub head_batch: i64,
    pub head_hash: String,
    pub t_ms: f64,
}

/// Live sealing: parse one new log file and append its records to the existing signed chain
/// (new batches link to the current head; the witness is re-signed). The existing ledger must verify first.
pub fn append(log_file: &Path, raw_dir: &Path, db_path: &Path, keys_dir: &Path, batch_size: usize) -> Result<AppendSummary> {
    let t0 = Instant::now();
    let sk = sign::load_or_create(keys_dir)?;
    let mut conn = db::open(db_path)?;
    let report = crate::verify::verify_all(&conn, keys_dir, false)?;
    if !report.ok {
        bail!("refusing to append: the existing ledger does not verify (witness {}, {} chain failure(s))",
              report.witness_status, report.n_chain_failures);
    }
    let batches = db::load_batches(&conn)?;
    let (first_batch, prev) = match batches.last() {
        Some(b) => (b.header.batch_id + 1, b.batch_hash.clone()),
        None => (0, ZERO_HASH.to_string()),
    };
    let max_no: i64 = conn
        .query_row("SELECT COALESCE(MAX(CAST(substr(record_id, 2) AS INTEGER)), 0) FROM records", [], |r| r.get(0))?;
    let records = crate::parse::parse_file(log_file, raw_dir)?;
    let n = records.len();
    if n == 0 {
        bail!("no parseable log lines in {}", log_file.display());
    }
    let (nb, nc, head, head_hash) = seal_from(&mut conn, records, &sk, batch_size, first_batch, max_no, &prev)?;
    write_head_witness(keys_dir, &sk, head, &head_hash)?;
    Ok(AppendSummary {
        records: n,
        new_batches: nb,
        new_chunks: nc,
        first_batch,
        head_batch: head,
        head_hash,
        t_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}
