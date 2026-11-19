//! `trustlog` CLI: an auditor can seal, verify, prove and attack the evidence store
//! without any of the AI components.

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;

use trustlog_core::{bench, db, seal, tamper, verify};

#[derive(Parser)]
#[command(name = "trustlog", about = "TrustLog integrity core: seal, verify, prove and tamper-test log evidence")]
struct Cli {
    #[arg(long, default_value = "data/db/trustlog.sqlite", global = true)]
    db: PathBuf,
    #[arg(long, default_value = "keys", global = true)]
    keys: PathBuf,
    /// Print raw JSON instead of a human summary
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Parse raw logs, seal them into a signed hash chain and write the witness
    Ingest {
        #[arg(long, default_value = "data/raw")]
        raw: PathBuf,
        #[arg(long, default_value_t = seal::DEFAULT_BATCH_SIZE)]
        batch_size: usize,
    },
    /// Live sealing: append a new log file to the existing signed chain
    Append {
        file: PathBuf,
        #[arg(long, default_value = "data/raw")]
        raw: PathBuf,
        #[arg(long, default_value_t = seal::DEFAULT_BATCH_SIZE)]
        batch_size: usize,
    },
    /// Verify the chain, signatures, witness and (by default) every batch's contents
    Verify {
        /// Only check headers/signatures/witness (skip Merkle recomputation)
        #[arg(long)]
        chain_only: bool,
    },
    /// Print a Merkle inclusion proof for a record
    Proof { record_id: String },
    /// Apply an attack: edit_record | delete_record | insert_record | reorder | edit_and_rehash | rewrite_chain | truncate
    Tamper {
        kind: String,
        #[arg(long)]
        record: Option<String>,
        #[arg(long)]
        n: Option<i64>,
    },
    /// Benchmark sealing/verification at a given ledger size
    Bench {
        #[arg(long, default_value_t = 100_000)]
        records: usize,
        #[arg(long, default_value_t = seal::DEFAULT_BATCH_SIZE)]
        batch_size: usize,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Ingest { raw, batch_size } => {
            let s = seal::ingest(&raw, &cli.db, &cli.keys, batch_size)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&s)?);
            } else {
                println!(
                    "sealed {} records into {} batches ({} chunks); head #{} {}…; key {}; parse {:.0} ms, seal {:.0} ms",
                    s.records, s.batches, s.chunks, s.head_batch, &s.head_hash[..16], s.key_id, s.t_parse_ms, s.t_seal_ms
                );
            }
        }
        Cmd::Append { file, raw, batch_size } => {
            let s = seal::append(&file, &raw, &cli.db, &cli.keys, batch_size)?;
            println!("{}", serde_json::to_string_pretty(&s)?);
        }
        Cmd::Verify { chain_only } => {
            let conn = db::open(&cli.db)?;
            let r = verify::verify_all(&conn, &cli.keys, !chain_only)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&r)?);
            } else {
                println!(
                    "{} | {} batches | head #{} | key {} | witness {} | chain failures {} | content failures {} | {:.1} ms",
                    if r.ok { "OK ✅" } else { "FAILED ❌" },
                    r.n_batches,
                    r.head_batch.unwrap_or(-1),
                    r.key_id,
                    r.witness_status,
                    r.n_chain_failures,
                    r.n_content_failures,
                    r.t_ms
                );
                if r.witness_status != "OK" {
                    println!("  witness: {}", r.witness_detail);
                }
                for b in r.batches.iter().filter(|b| {
                    b.chain_status != "OK" || b.content_status.as_deref().is_some_and(|s| s != "VERIFIED")
                }) {
                    println!(
                        "  batch #{}: chain={} {} | content={} {}",
                        b.batch_id,
                        b.chain_status,
                        b.chain_detail,
                        b.content_status.clone().unwrap_or_default(),
                        b.content_detail.clone().unwrap_or_default()
                    );
                }
                if !r.ok {
                    std::process::exit(2);
                }
            }
        }
        Cmd::Proof { record_id } => {
            let conn = db::open(&cli.db)?;
            let p = verify::merkle_proof(&conn, &cli.keys, &record_id)?;
            println!("{}", serde_json::to_string_pretty(&p)?);
        }
        Cmd::Tamper { kind, record, n } => {
            let conn = db::open(&cli.db)?;
            let r = tamper::apply(&conn, &cli.keys, &kind, record.as_deref(), n)?;
            println!("{}", if cli.json { serde_json::to_string_pretty(&r)? } else { r.description });
        }
        Cmd::Bench { records, batch_size } => {
            let r = bench::run(records, batch_size)?;
            println!("{}", serde_json::to_string_pretty(&r)?);
        }
    }
    Ok(())
}
