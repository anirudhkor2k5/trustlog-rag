//! TrustLog integrity core.
//!
//! Records are canonicalized and hashed into RFC 6962 Merkle trees per batch; batch headers are
//! hash-chained and Ed25519-signed; a signed witness pins the chain head. Verification recomputes
//! everything from the stored evidence and reports exactly what broke.

pub mod bench;
pub mod canonical;
pub mod chunk;
pub mod db;
pub mod merkle;
pub mod model;
pub mod parse;
pub mod seal;
pub mod sign;
pub mod tamper;
pub mod verify;

#[cfg(feature = "python")]
mod python;

use anyhow::Result;
use serde::Serialize;
use std::path::Path;

#[derive(Debug, Serialize)]
pub struct ChunkExport {
    pub chunk_id: String,
    pub batch_id: i64,
    pub source: String,
    pub ts_start: String,
    pub ts_end: String,
    pub record_ids: Vec<String>,
    pub text: String,
    pub embed_text: String,
}

/// Export every chunk with its canonical text (for indexing) and compact embedding text.
pub fn export_chunks(db_path: &Path) -> Result<Vec<ChunkExport>> {
    let conn = db::open(db_path)?;
    let policy = chunk::Policy::load(&conn);
    let mut out = Vec::new();
    for b in db::load_batches(&conn)? {
        let records = db::load_records_of_batch(&conn, b.header.batch_id)?;
        let by_id: std::collections::HashMap<&str, &model::Record> =
            records.iter().map(|r| (r.record_id.as_str(), r)).collect();
        for c in db::load_chunks_of_batch(&conn, b.header.batch_id)? {
            let refs: Vec<&model::Record> = c.record_ids.iter().filter_map(|id| by_id.get(id.as_str()).copied()).collect();
            if refs.is_empty() {
                continue;
            }
            out.push(ChunkExport {
                chunk_id: c.chunk_id.clone(),
                batch_id: c.batch_id,
                source: c.source.clone(),
                ts_start: c.ts_start.clone(),
                ts_end: c.ts_end.clone(),
                record_ids: c.record_ids.clone(),
                text: chunk::render_text(&refs, &policy),
                embed_text: chunk::render_embed_text(&refs, &policy),
            });
        }
    }
    Ok(out)
}
