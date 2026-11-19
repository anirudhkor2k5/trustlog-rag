//! Scaling benchmark for RQ2: sealing throughput and verification cost vs ledger size.

use anyhow::Result;
use serde::Serialize;
use std::time::Instant;

use crate::db;
use crate::model::Record;
use crate::seal::{seal_records, write_head_witness};
use crate::sign;
use crate::verify::{verify_all, verify_chunks};

#[derive(Debug, Serialize)]
pub struct BenchResult {
    pub n_records: usize,
    pub batch_size: usize,
    pub n_batches: usize,
    pub n_chunks: usize,
    pub seal_ms: f64,
    pub seal_records_per_s: f64,
    pub verify_chain_ms: f64,
    pub verify_full_ms: f64,
    pub verify_5_chunks_ms_avg: f64,
}

fn synth(n: usize) -> Vec<Record> {
    let base = chrono::DateTime::parse_from_rfc3339("2026-11-01T00:00:00Z").unwrap().with_timezone(&chrono::Utc);
    (0..n)
        .map(|i| {
            let ts = (base + chrono::Duration::seconds(i as i64 * 3)).format("%Y-%m-%dT%H:%M:%SZ").to_string();
            let fw = i % 3 == 0;
            Record {
                record_id: String::new(),
                batch_id: 0,
                seq: 0,
                ts,
                source: if fw { "firewall".into() } else { "auth".into() },
                host: if fw { "fw-edge-01".into() } else { "ssh-bastion".into() },
                event_type: if fw { "conn_deny".into() } else { "login_failure".into() },
                action: Some(if fw { "deny".into() } else { "failure".into() }),
                severity: "low".into(),
                user: if fw { None } else { Some(format!("user{}", i % 50)) },
                src_ip: Some(format!("203.0.113.{}", i % 250)),
                src_country: Some("US".into()),
                dst_ip: Some("10.0.0.5".into()),
                dst_country: Some("LAN".into()),
                dst_port: Some(if fw { (i % 1024) as i64 } else { 22 }),
                protocol: Some("tcp".into()),
                bytes_out: None,
                origin: format!("bench.log:{i:07}"),
                message: format!("Failed password for user{} from 203.0.113.{} port {} ssh2", i % 50, i % 250, 40000 + i % 20000),
            }
        })
        .collect()
}

pub fn run(n_records: usize, batch_size: usize) -> Result<BenchResult> {
    let dir = std::env::temp_dir().join(format!("trustlog-bench-{}-{}", std::process::id(), n_records));
    std::fs::create_dir_all(&dir)?;
    let db_path = dir.join("bench.sqlite");
    let keys = dir.join("keys");
    let sk = sign::load_or_create(&keys)?;
    let mut conn = db::create_fresh(&db_path)?;
    let t0 = Instant::now();
    let (n_batches, n_chunks, head, head_hash) = seal_records(&mut conn, synth(n_records), &sk, batch_size)?;
    write_head_witness(&keys, &sk, head, &head_hash)?;
    let seal_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let t1 = Instant::now();
    let r = verify_all(&conn, &keys, false)?;
    let verify_chain_ms = t1.elapsed().as_secs_f64() * 1000.0;
    assert!(r.ok);
    let t2 = Instant::now();
    let r = verify_all(&conn, &keys, true)?;
    let verify_full_ms = t2.elapsed().as_secs_f64() * 1000.0;
    assert!(r.ok);

    let chunks = db::load_all_chunks(&conn)?;
    let runs = 20;
    let t3 = Instant::now();
    for k in 0..runs {
        let ids: Vec<String> =
            (0..5).map(|j| chunks[(k * 7919 + j * 104729) % chunks.len()].chunk_id.clone()).collect();
        verify_chunks(&conn, &keys, &ids, None)?;
    }
    let verify_5 = t3.elapsed().as_secs_f64() * 1000.0 / runs as f64;
    drop(conn);
    let _ = std::fs::remove_dir_all(&dir);
    Ok(BenchResult {
        n_records,
        batch_size,
        n_batches,
        n_chunks,
        seal_ms,
        seal_records_per_s: n_records as f64 / (seal_ms / 1000.0),
        verify_chain_ms,
        verify_full_ms,
        verify_5_chunks_ms_avg: verify_5,
    })
}
