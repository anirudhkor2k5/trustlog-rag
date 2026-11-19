//! PyO3 bindings. Every function returns a JSON string, parsed on the Python side.

use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;
use std::path::Path;

use crate::{bench, db, export_chunks, seal, tamper, verify};

fn err(e: anyhow::Error) -> PyErr {
    PyRuntimeError::new_err(format!("{e:#}"))
}

fn js<T: serde::Serialize>(v: &T) -> PyResult<String> {
    serde_json::to_string(v).map_err(|e| PyRuntimeError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(signature = (raw_dir, db_path, keys_dir, batch_size=256))]
fn ingest(raw_dir: &str, db_path: &str, keys_dir: &str, batch_size: usize) -> PyResult<String> {
    js(&seal::ingest(Path::new(raw_dir), Path::new(db_path), Path::new(keys_dir), batch_size).map_err(err)?)
}

#[pyfunction]
#[pyo3(signature = (log_file, raw_dir, db_path, keys_dir, batch_size=256))]
fn append(log_file: &str, raw_dir: &str, db_path: &str, keys_dir: &str, batch_size: usize) -> PyResult<String> {
    js(&seal::append(Path::new(log_file), Path::new(raw_dir), Path::new(db_path), Path::new(keys_dir), batch_size).map_err(err)?)
}

#[pyfunction]
#[pyo3(signature = (db_path, keys_dir, contents=true))]
fn verify_all(db_path: &str, keys_dir: &str, contents: bool) -> PyResult<String> {
    let conn = db::open(Path::new(db_path)).map_err(err)?;
    js(&verify::verify_all(&conn, Path::new(keys_dir), contents).map_err(err)?)
}

#[pyfunction]
#[pyo3(signature = (db_path, keys_dir, chunk_ids, indexed_texts=None))]
fn verify_chunks(
    db_path: &str,
    keys_dir: &str,
    chunk_ids: Vec<String>,
    indexed_texts: Option<Vec<Option<String>>>,
) -> PyResult<String> {
    let conn = db::open(Path::new(db_path)).map_err(err)?;
    js(&verify::verify_chunks(&conn, Path::new(keys_dir), &chunk_ids, indexed_texts.as_deref()).map_err(err)?)
}

#[pyfunction]
fn merkle_proof(db_path: &str, keys_dir: &str, record_id: &str) -> PyResult<String> {
    let conn = db::open(Path::new(db_path)).map_err(err)?;
    js(&verify::merkle_proof(&conn, Path::new(keys_dir), record_id).map_err(err)?)
}

#[pyfunction]
fn list_chunks(db_path: &str) -> PyResult<String> {
    js(&export_chunks(Path::new(db_path)).map_err(err)?)
}

#[pyfunction]
fn get_records(db_path: &str, record_ids: Vec<String>) -> PyResult<String> {
    let conn = db::open(Path::new(db_path)).map_err(err)?;
    js(&db::load_records(&conn, &record_ids).map_err(err)?)
}

#[pyfunction]
#[pyo3(name = "tamper", signature = (db_path, keys_dir, kind, record_id=None, n=None))]
fn apply_tamper(db_path: &str, keys_dir: &str, kind: &str, record_id: Option<String>, n: Option<i64>) -> PyResult<String> {
    let conn = db::open(Path::new(db_path)).map_err(err)?;
    js(&tamper::apply(&conn, Path::new(keys_dir), kind, record_id.as_deref(), n).map_err(err)?)
}

#[pyfunction]
#[pyo3(signature = (n_records, batch_size=256))]
fn run_bench(n_records: usize, batch_size: usize) -> PyResult<String> {
    js(&bench::run(n_records, batch_size).map_err(err)?)
}

#[pymodule]
fn trustlog_core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(ingest, m)?)?;
    m.add_function(wrap_pyfunction!(append, m)?)?;
    m.add_function(wrap_pyfunction!(verify_all, m)?)?;
    m.add_function(wrap_pyfunction!(verify_chunks, m)?)?;
    m.add_function(wrap_pyfunction!(merkle_proof, m)?)?;
    m.add_function(wrap_pyfunction!(list_chunks, m)?)?;
    m.add_function(wrap_pyfunction!(get_records, m)?)?;
    m.add_function(wrap_pyfunction!(apply_tamper, m)?)?;
    m.add_function(wrap_pyfunction!(run_bench, m)?)?;
    m.add("TAMPER_KINDS", tamper::KINDS.to_vec())?;
    Ok(())
}
