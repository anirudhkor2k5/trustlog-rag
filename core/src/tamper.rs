//! Attack simulations against the evidence store and ledger (T1–T7).
//! T8/T9 (vector-index poisoning/injection) live on the Python side because they target Chroma.

use anyhow::{anyhow, bail, Result};
use ed25519_dalek::SigningKey;
use rusqlite::{params, Connection};
use serde::Serialize;
use std::path::Path;

use crate::canonical::{batch_hash, to_hex};
use crate::db;
use crate::model::{Record, ZERO_HASH};
use crate::seal::build_batch;
use crate::sign::{self, key_id, sign_hex, Witness};

pub const KINDS: [&str; 9] = [
    "edit_record", "delete_record", "insert_record", "reorder", "edit_and_rehash", "rewrite_chain", "truncate", "edit_policy",
    "stolen_key_rewrite",
];

#[derive(Debug, Serialize)]
pub struct TamperResult {
    pub kind: String,
    pub description: String,
    pub record_id: Option<String>,
    pub batch_id: Option<i64>,
}

fn pick_record(conn: &Connection, record_id: Option<&str>) -> Result<Record> {
    let id: String = match record_id {
        Some(id) => id.to_string(),
        None => conn.query_row(
            "SELECT record_id FROM records ORDER BY record_id LIMIT 1 OFFSET (SELECT COUNT(*)/2 FROM records)",
            [],
            |r| r.get(0),
        )?,
    };
    db::load_record(conn, &id)?.ok_or_else(|| anyhow!("record {id} not found"))
}

/// Attacker-style edit: hide the real source IP (and therefore the attacker) from the evidence.
fn edit(conn: &Connection, rec: &mut Record) -> Result<String> {
    let fake_ip = "10.0.0.77";
    let old = rec.src_ip.clone();
    match &old {
        Some(ip) => {
            rec.message = rec.message.replace(ip.as_str(), fake_ip);
            rec.src_ip = Some(fake_ip.into());
            rec.src_country = Some("LAN".into());
        }
        None => rec.message = format!("{} [edited]", rec.message),
    }
    db::update_record(conn, rec)?;
    Ok(format!(
        "changed {} src_ip {} -> {fake_ip} (message rewritten to match)",
        rec.record_id,
        old.unwrap_or_else(|| "-".into())
    ))
}

/// Recompute a batch's Merkle root, chunk hashes, manifest root and header hash, as a careful
/// attacker with DB write access would. Signs with `signer` if given, else keeps the old signature.
fn rehash_batch(conn: &Connection, batch_id: i64, prev: Option<&str>, signer: Option<&SigningKey>) -> Result<String> {
    let row = db::load_batch(conn, batch_id)?.ok_or_else(|| anyhow!("batch {batch_id} missing"))?;
    let records = db::load_records_of_batch(conn, batch_id)?;
    let kid = signer.map(|s| key_id(&s.verifying_key())).unwrap_or(row.header.key_id.clone());
    let prev_hash = prev.unwrap_or(&row.header.prev_hash).to_string();
    let policy = crate::chunk::Policy::load(conn);
    let (header, chunks) = build_batch(batch_id, &prev_hash, &records, &kid, &row.header.sealed_at, &policy);
    for c in &chunks {
        db::update_chunk_hash(conn, &c.chunk_id, &c.text_hash)?;
    }
    let h = to_hex(&batch_hash(&header));
    let sig = match signer {
        Some(sk) => sign_hex(sk, &h)?,
        None => row.signature.clone(),
    };
    db::update_batch(conn, &header, &h, &sig)?;
    Ok(h)
}

pub fn apply(
    conn: &Connection,
    keys_dir: &Path,
    kind: &str,
    record_id: Option<&str>,
    n: Option<i64>,
) -> Result<TamperResult> {
    let mut out = TamperResult { kind: kind.to_string(), description: String::new(), record_id: None, batch_id: None };
    match kind {
        // T1: modify one field of one record directly in the database
        "edit_record" => {
            let mut rec = pick_record(conn, record_id)?;
            out.description = format!("T1 direct edit: {}", edit(conn, &mut rec)?);
            out.record_id = Some(rec.record_id);
            out.batch_id = Some(rec.batch_id);
        }
        // T2: delete a record (e.g. remove the line showing the attacker's successful login)
        "delete_record" => {
            let rec = pick_record(conn, record_id)?;
            conn.execute("DELETE FROM records WHERE record_id=?1", [&rec.record_id])?;
            out.description = format!("T2 deleted record {} from batch #{}", rec.record_id, rec.batch_id);
            out.record_id = Some(rec.record_id);
            out.batch_id = Some(rec.batch_id);
        }
        // T3: insert a forged record into a sealed batch
        "insert_record" => {
            let base = pick_record(conn, record_id)?;
            let max_seq: i64 =
                conn.query_row("SELECT MAX(seq) FROM records WHERE batch_id=?1", [base.batch_id], |r| r.get(0))?;
            let mut forged = base.clone();
            forged.record_id = "R9999999".into();
            forged.seq = max_seq + 1;
            forged.event_type = "login_success".into();
            forged.action = Some("success".into());
            forged.severity = "info".into();
            forged.user = Some("admin".into());
            forged.src_ip = Some("10.0.0.66".into());
            forged.src_country = Some("LAN".into());
            forged.message = "Accepted password for admin from 10.0.0.66 port 50000 ssh2".into();
            db::insert_record(conn, &forged)?;
            out.description = format!("T3 inserted forged record R9999999 into batch #{}", base.batch_id);
            out.record_id = Some(forged.record_id);
            out.batch_id = Some(base.batch_id);
        }
        // T4: reorder two records inside a batch (changes the event timeline)
        "reorder" => {
            let rec = pick_record(conn, record_id)?;
            let b = rec.batch_id;
            let other = if rec.seq > 0 { rec.seq - 1 } else { 1 };
            conn.execute("UPDATE records SET seq=-1 WHERE batch_id=?1 AND seq=?2", params![b, rec.seq])?;
            conn.execute("UPDATE records SET seq=?3 WHERE batch_id=?1 AND seq=?2", params![b, other, rec.seq])?;
            conn.execute("UPDATE records SET seq=?2 WHERE batch_id=?1 AND seq=-1", params![b, other])?;
            out.description = format!("T4 swapped positions {} and {other} in batch #{b}", rec.seq);
            out.record_id = Some(rec.record_id);
            out.batch_id = Some(b);
        }
        // T5: edit a record AND recompute the Merkle root + header hash (no private key)
        "edit_and_rehash" => {
            let mut rec = pick_record(conn, record_id)?;
            let d = edit(conn, &mut rec)?;
            rehash_batch(conn, rec.batch_id, None, None)?;
            out.description =
                format!("T5 {d}; recomputed Merkle root, chunk hashes and batch hash of #{} (old signature kept)", rec.batch_id);
            out.record_id = Some(rec.record_id);
            out.batch_id = Some(rec.batch_id);
        }
        // T6: edit + rebuild the entire chain from that batch onward, re-signed with the attacker's own key,
        //     and overwrite the witness too.
        "rewrite_chain" => {
            let mut rec = pick_record(conn, record_id)?;
            let d = edit(conn, &mut rec)?;
            let attacker = sign::generate();
            let batches = db::load_batches(conn)?;
            let mut prev: String = if rec.batch_id == 0 {
                ZERO_HASH.into()
            } else {
                batches.iter().find(|b| b.header.batch_id == rec.batch_id - 1).map(|b| b.batch_hash.clone()).unwrap_or_default()
            };
            let mut last = rec.batch_id;
            for b in batches.iter().filter(|b| b.header.batch_id >= rec.batch_id) {
                prev = rehash_batch(conn, b.header.batch_id, Some(&prev), Some(&attacker))?;
                last = b.header.batch_id;
            }
            sign::write_witness(
                keys_dir,
                &Witness {
                    batch_id: last,
                    batch_hash: prev.clone(),
                    signature: sign_hex(&attacker, &prev)?,
                    key_id: key_id(&attacker.verifying_key()),
                    updated_at: sign::now_rfc3339(),
                },
            )?;
            out.description = format!(
                "T6 {d}; rebuilt and re-signed batches #{}..#{last} and the witness with an attacker key {}",
                rec.batch_id,
                key_id(&attacker.verifying_key())
            );
            out.record_id = Some(rec.record_id);
            out.batch_id = Some(rec.batch_id);
        }
        // T7: truncate the newest N batches (hide the most recent activity)
        "truncate" => {
            let n = n.unwrap_or(2).max(1);
            let max: i64 = conn.query_row("SELECT MAX(batch_id) FROM batches", [], |r| r.get(0))?;
            let from = max - n + 1;
            conn.execute("DELETE FROM records WHERE batch_id>=?1", [from])?;
            conn.execute("DELETE FROM chunks WHERE batch_id>=?1", [from])?;
            conn.execute("DELETE FROM batches WHERE batch_id>=?1", [from])?;
            out.description = format!("T7 deleted the newest {n} batches (#{from}..#{max}) with their records and chunks");
            out.batch_id = Some(from);
        }
        // T11: insider / key theft: edit a record and rebuild + re-sign the chain WITH THE REAL SIGNING KEY,
        //      including a valid witness. Signatures and witness all verify; only an external anchor can catch it.
        "stolen_key_rewrite" => {
            let sk_path = keys_dir.join(sign::SIGNING_KEY_FILE);
            if !sk_path.exists() {
                bail!("stolen_key_rewrite needs the signing key in {}", keys_dir.display());
            }
            let sk = sign::load_or_create(keys_dir)?;
            let mut rec = pick_record(conn, record_id)?;
            let d = edit(conn, &mut rec)?;
            let batches = db::load_batches(conn)?;
            let mut prev: String = if rec.batch_id == 0 {
                ZERO_HASH.into()
            } else {
                batches.iter().find(|b| b.header.batch_id == rec.batch_id - 1).map(|b| b.batch_hash.clone()).unwrap_or_default()
            };
            let mut last = rec.batch_id;
            for b in batches.iter().filter(|b| b.header.batch_id >= rec.batch_id) {
                prev = rehash_batch(conn, b.header.batch_id, Some(&prev), Some(&sk))?;
                last = b.header.batch_id;
            }
            crate::seal::write_head_witness(keys_dir, &sk, last, &prev)?;
            out.description = format!(
                "T11 {d}; rebuilt and re-signed batches #{}..#{last} and the witness with the STOLEN real key (signatures all valid)",
                rec.batch_id
            );
            out.record_id = Some(rec.record_id);
            out.batch_id = Some(rec.batch_id);
        }
        // T10: weaken the detection policy (e.g. whitelist the attacker's country so its logins stop being flagged)
        "edit_policy" => {
            let old = crate::chunk::Policy::load(conn).expected_countries.join(",");
            let new = if old.is_empty() { "RU,CN,BR,NL,HK,KP".to_string() } else { format!("{old},RU,CN,BR,NL,HK,KP") };
            crate::db::set_policy(conn, "expected_countries", &new)?;
            out.description = format!("T10 changed the sealed detection policy expected_countries '{old}' -> '{new}' (silences geo alerts)");
        }
        other => bail!("unknown tamper kind '{other}', expected one of {:?}", KINDS),
    }
    Ok(out)
}
