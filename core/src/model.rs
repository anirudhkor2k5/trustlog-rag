//! Core data types shared by every module.

use serde::{Deserialize, Serialize};

/// One normalized log event. This is the unit of evidence that gets hashed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Record {
    pub record_id: String,
    pub batch_id: i64,
    /// Position inside the batch (0..n). Part of the hash, so reordering is detectable.
    pub seq: i64,
    /// RFC 3339 UTC timestamp, e.g. 2026-11-03T02:14:07Z
    pub ts: String,
    /// "auth" | "firewall"
    pub source: String,
    pub host: String,
    pub event_type: String,
    pub action: Option<String>,
    pub severity: String,
    pub user: Option<String>,
    pub src_ip: Option<String>,
    pub src_country: Option<String>,
    pub dst_ip: Option<String>,
    pub dst_country: Option<String>,
    pub dst_port: Option<i64>,
    pub protocol: Option<String>,
    pub bytes_out: Option<i64>,
    /// Provenance: raw file and line number, e.g. "auth.log:000123"
    pub origin: String,
    /// The raw log message as originally emitted.
    pub message: String,
}

pub const RECORD_COLUMNS: &str = "record_id, batch_id, seq, ts, source, host, event_type, action, \
     severity, user, src_ip, src_country, dst_ip, dst_country, dst_port, protocol, bytes_out, origin, message";

impl Record {
    pub fn from_row(row: &rusqlite::Row) -> rusqlite::Result<Self> {
        Ok(Record {
            record_id: row.get(0)?,
            batch_id: row.get(1)?,
            seq: row.get(2)?,
            ts: row.get(3)?,
            source: row.get(4)?,
            host: row.get(5)?,
            event_type: row.get(6)?,
            action: row.get(7)?,
            severity: row.get(8)?,
            user: row.get(9)?,
            src_ip: row.get(10)?,
            src_country: row.get(11)?,
            dst_ip: row.get(12)?,
            dst_country: row.get(13)?,
            dst_port: row.get(14)?,
            protocol: row.get(15)?,
            bytes_out: row.get(16)?,
            origin: row.get(17)?,
            message: row.get(18)?,
        })
    }
}

/// Header of a sealed batch. Its canonical JSON is hashed to produce `batch_hash`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BatchHeader {
    pub version: i64,
    pub batch_id: i64,
    pub prev_hash: String,
    pub merkle_root: String,
    pub chunks_root: String,
    pub record_count: i64,
    pub first_ts: String,
    pub last_ts: String,
    pub sealed_at: String,
    pub key_id: String,
    /// SHA-256 of the canonical detection policy in force at sealing time
    pub policy_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchRow {
    pub header: BatchHeader,
    pub batch_hash: String,
    pub signature: String,
}

/// A searchable chunk: a window of consecutive records from one batch and one source.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChunkRow {
    pub chunk_id: String,
    pub batch_id: i64,
    pub chunk_idx: i64,
    pub kind: String,
    pub source: String,
    pub record_ids: Vec<String>,
    pub ts_start: String,
    pub ts_end: String,
    pub text_hash: String,
}

pub const ZERO_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
pub const HEADER_VERSION: i64 = 2;
