//! SQLite storage for records, the signed batch ledger and the chunk manifest.
//
use anyhow::Result;
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;

use crate::model::{BatchHeader, BatchRow, ChunkRow, Record, RECORD_COLUMNS};

pub const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS records (
  record_id    TEXT    PRIMARY KEY,
  batch_id     INTEGER NOT NULL,
  seq          INTEGER NOT NULL,
  ts           TEXT    NOT NULL,
  source       TEXT    NOT NULL,
  host         TEXT    NOT NULL,
  event_type   TEXT    NOT NULL,
  action       TEXT,
  severity     TEXT    NOT NULL,
  user         TEXT,
  src_ip       TEXT,
  src_country  TEXT,
  dst_ip       TEXT,
  dst_country  TEXT,
  dst_port     INTEGER,
  protocol     TEXT,
  bytes_out    INTEGER,
  origin       TEXT    NOT NULL,
  message      TEXT    NOT NULL,
  UNIQUE (batch_id, seq)
) STRICT;
CREATE INDEX IF NOT EXISTS idx_records_batch ON records(batch_id, seq);
CREATE INDEX IF NOT EXISTS idx_records_ts ON records(ts);

CREATE TABLE IF NOT EXISTS batches (
  batch_id     INTEGER PRIMARY KEY,
  version      INTEGER NOT NULL,
  prev_hash    TEXT    NOT NULL,
  merkle_root  TEXT    NOT NULL,
  chunks_root  TEXT    NOT NULL,
  record_count INTEGER NOT NULL,
  first_ts     TEXT    NOT NULL,
  last_ts      TEXT    NOT NULL,
  sealed_at    TEXT    NOT NULL,
  key_id       TEXT    NOT NULL,
  policy_hash  TEXT    NOT NULL,
  batch_hash   TEXT    NOT NULL UNIQUE,
  signature    TEXT    NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS chunks (
  chunk_id     TEXT    PRIMARY KEY,
  batch_id     INTEGER NOT NULL,
  chunk_idx    INTEGER NOT NULL,
  kind         TEXT    NOT NULL,
  source       TEXT    NOT NULL,
  record_ids   TEXT    NOT NULL,
  ts_start     TEXT    NOT NULL,
  ts_end       TEXT    NOT NULL,
  text_hash    TEXT    NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS idx_chunks_batch ON chunks(batch_id, chunk_idx);

CREATE TABLE IF NOT EXISTS policy (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
) STRICT;
"#;

pub fn open(path: &Path) -> Result<Connection> {
    let conn = Connection::open(path)?;
    conn.execute_batch(SCHEMA)?;
    Ok(conn)
}

/// Delete any existing database at `path` and create a fresh one.
pub fn create_fresh(path: &Path) -> Result<Connection> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    for suffix in ["", "-journal", "-wal", "-shm"] {
        let p = format!("{}{}", path.display(), suffix);
        let _ = std::fs::remove_file(p);
    }
    open(path)
}

pub fn insert_record(conn: &Connection, r: &Record) -> Result<()> {
    conn.prepare_cached(&format!(
        "INSERT INTO records ({RECORD_COLUMNS}) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19)"
    ))?
    .execute(params![
        r.record_id, r.batch_id, r.seq, r.ts, r.source, r.host, r.event_type, r.action, r.severity, r.user,
        r.src_ip, r.src_country, r.dst_ip, r.dst_country, r.dst_port, r.protocol, r.bytes_out, r.origin, r.message
    ])?;
    Ok(())
}

pub fn update_record(conn: &Connection, r: &Record) -> Result<()> {
    conn.execute(
        "UPDATE records SET batch_id=?2, seq=?3, ts=?4, source=?5, host=?6, event_type=?7, action=?8, severity=?9,
           user=?10, src_ip=?11, src_country=?12, dst_ip=?13, dst_country=?14, dst_port=?15, protocol=?16,
           bytes_out=?17, origin=?18, message=?19 WHERE record_id=?1",
        params![
            r.record_id, r.batch_id, r.seq, r.ts, r.source, r.host, r.event_type, r.action, r.severity, r.user,
            r.src_ip, r.src_country, r.dst_ip, r.dst_country, r.dst_port, r.protocol, r.bytes_out, r.origin, r.message
        ],
    )?;
    Ok(())
}

pub fn insert_batch(conn: &Connection, h: &BatchHeader, batch_hash: &str, signature: &str) -> Result<()> {
    conn.prepare_cached(
        "INSERT INTO batches (batch_id, version, prev_hash, merkle_root, chunks_root, record_count, first_ts,
           last_ts, sealed_at, key_id, batch_hash, signature, policy_hash) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
    )?
    .execute(params![
        h.batch_id, h.version, h.prev_hash, h.merkle_root, h.chunks_root, h.record_count, h.first_ts, h.last_ts,
        h.sealed_at, h.key_id, batch_hash, signature, h.policy_hash
    ])?;
    Ok(())
}

pub fn update_batch(conn: &Connection, h: &BatchHeader, batch_hash: &str, signature: &str) -> Result<()> {
    conn.execute(
        "UPDATE batches SET version=?2, prev_hash=?3, merkle_root=?4, chunks_root=?5, record_count=?6, first_ts=?7,
           last_ts=?8, sealed_at=?9, key_id=?10, batch_hash=?11, signature=?12, policy_hash=?13 WHERE batch_id=?1",
        params![
            h.batch_id, h.version, h.prev_hash, h.merkle_root, h.chunks_root, h.record_count, h.first_ts, h.last_ts,
            h.sealed_at, h.key_id, batch_hash, signature, h.policy_hash
        ],
    )?;
    Ok(())
}

pub fn insert_chunk(conn: &Connection, c: &ChunkRow) -> Result<()> {
    conn.prepare_cached(
        "INSERT INTO chunks (chunk_id, batch_id, chunk_idx, kind, source, record_ids, ts_start, ts_end, text_hash)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
    )?
    .execute(params![
        c.chunk_id,
        c.batch_id,
        c.chunk_idx,
        c.kind,
        c.source,
        serde_json::to_string(&c.record_ids)?,
        c.ts_start,
        c.ts_end,
        c.text_hash
    ])?;
    Ok(())
}

pub fn update_chunk_hash(conn: &Connection, chunk_id: &str, text_hash: &str) -> Result<()> {
    conn.execute("UPDATE chunks SET text_hash=?2 WHERE chunk_id=?1", params![chunk_id, text_hash])?;
    Ok(())
}

const BATCH_COLS: &str = "batch_id, version, prev_hash, merkle_root, chunks_root, record_count, first_ts, last_ts, \
                          sealed_at, key_id, batch_hash, signature, policy_hash";

fn batch_from_row(row: &rusqlite::Row) -> rusqlite::Result<BatchRow> {
    Ok(BatchRow {
        header: BatchHeader {
            batch_id: row.get(0)?,
            version: row.get(1)?,
            prev_hash: row.get(2)?,
            merkle_root: row.get(3)?,
            chunks_root: row.get(4)?,
            record_count: row.get(5)?,
            first_ts: row.get(6)?,
            last_ts: row.get(7)?,
            sealed_at: row.get(8)?,
            key_id: row.get(9)?,
            policy_hash: row.get(12)?,
        },
        batch_hash: row.get(10)?,
        signature: row.get(11)?,
    })
}

pub fn load_batches(conn: &Connection) -> Result<Vec<BatchRow>> {
    let mut st = conn.prepare(&format!("SELECT {BATCH_COLS} FROM batches ORDER BY batch_id"))?;
    let rows = st.query_map([], batch_from_row)?.collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn load_batch(conn: &Connection, batch_id: i64) -> Result<Option<BatchRow>> {
    Ok(conn
        .query_row(&format!("SELECT {BATCH_COLS} FROM batches WHERE batch_id=?1"), [batch_id], batch_from_row)
        .optional()?)
}

pub fn load_records_of_batch(conn: &Connection, batch_id: i64) -> Result<Vec<Record>> {
    let mut st = conn.prepare_cached(&format!("SELECT {RECORD_COLUMNS} FROM records WHERE batch_id=?1 ORDER BY seq"))?;
    let rows = st.query_map([batch_id], Record::from_row)?.collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn load_record(conn: &Connection, record_id: &str) -> Result<Option<Record>> {
    Ok(conn
        .query_row(&format!("SELECT {RECORD_COLUMNS} FROM records WHERE record_id=?1"), [record_id], Record::from_row)
        .optional()?)
}

pub fn load_records(conn: &Connection, ids: &[String]) -> Result<Vec<Record>> {
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        if let Some(r) = load_record(conn, id)? {
            out.push(r);
        }
    }
    Ok(out)
}

fn chunk_from_row(row: &rusqlite::Row) -> rusqlite::Result<ChunkRow> {
    let ids: String = row.get(5)?;
    Ok(ChunkRow {
        chunk_id: row.get(0)?,
        batch_id: row.get(1)?,
        chunk_idx: row.get(2)?,
        kind: row.get(3)?,
        source: row.get(4)?,
        record_ids: serde_json::from_str(&ids).unwrap_or_default(),
        ts_start: row.get(6)?,
        ts_end: row.get(7)?,
        text_hash: row.get(8)?,
    })
}

const CHUNK_COLS: &str = "chunk_id, batch_id, chunk_idx, kind, source, record_ids, ts_start, ts_end, text_hash";

pub fn load_chunks_of_batch(conn: &Connection, batch_id: i64) -> Result<Vec<ChunkRow>> {
    let mut st = conn.prepare_cached(&format!("SELECT {CHUNK_COLS} FROM chunks WHERE batch_id=?1 ORDER BY chunk_idx"))?;
    let rows = st.query_map([batch_id], chunk_from_row)?.collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn load_chunk(conn: &Connection, chunk_id: &str) -> Result<Option<ChunkRow>> {
    Ok(conn
        .query_row(&format!("SELECT {CHUNK_COLS} FROM chunks WHERE chunk_id=?1"), [chunk_id], chunk_from_row)
        .optional()?)
}

pub fn load_all_chunks(conn: &Connection) -> Result<Vec<ChunkRow>> {
    let mut st = conn.prepare(&format!("SELECT {CHUNK_COLS} FROM chunks ORDER BY batch_id, chunk_idx"))?;
    let rows = st.query_map([], chunk_from_row)?.collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn count_records(conn: &Connection) -> Result<i64> {
    Ok(conn.query_row("SELECT COUNT(*) FROM records", [], |r| r.get(0))?)
}

pub fn get_policy(conn: &Connection, key: &str) -> Option<String> {
    conn.query_row("SELECT value FROM policy WHERE key=?1", [key], |r| r.get(0)).optional().ok().flatten()
}

pub fn set_policy(conn: &Connection, key: &str, value: &str) -> Result<()> {
    conn.execute("INSERT OR REPLACE INTO policy (key, value) VALUES (?1, ?2)", params![key, value])?;
    Ok(())
}
