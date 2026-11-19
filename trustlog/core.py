"""Thin Python wrapper around the Rust integrity core (trustlog_core, built with PyO3).
Paths default to the currently selected dataset (resolved at call time)."""
from __future__ import annotations

import json
from pathlib import Path

import trustlog_core as _c

from trustlog import config

TAMPER_KINDS = list(_c.TAMPER_KINDS)


def _db(db):
    return str(db or config.DB_PATH)


def _keys(keys):
    return str(keys or config.KEYS_DIR)


def ingest(raw_dir: Path | None = None, db: Path | None = None, keys: Path | None = None,
           batch_size: int = config.BATCH_SIZE) -> dict:
    return json.loads(_c.ingest(str(raw_dir or config.RAW_DIR), _db(db), _keys(keys), batch_size))


def verify_all(db: Path | None = None, keys: Path | None = None, contents: bool = True) -> dict:
    return json.loads(_c.verify_all(_db(db), _keys(keys), contents))


def verify_chunks(chunk_ids: list[str], indexed_texts: list[str | None] | None = None,
                  db: Path | None = None, keys: Path | None = None) -> dict:
    return json.loads(_c.verify_chunks(_db(db), _keys(keys), list(chunk_ids), indexed_texts))


def merkle_proof(record_id: str, db: Path | None = None, keys: Path | None = None) -> dict:
    return json.loads(_c.merkle_proof(_db(db), _keys(keys), record_id))


def list_chunks(db: Path | None = None) -> list[dict]:
    return json.loads(_c.list_chunks(_db(db)))


def get_records(record_ids: list[str], db: Path | None = None) -> list[dict]:
    return json.loads(_c.get_records(_db(db), list(record_ids)))


def tamper(kind: str, record_id: str | None = None, n: int | None = None,
           db: Path | None = None, keys: Path | None = None) -> dict:
    return json.loads(_c.tamper(_db(db), _keys(keys), kind, record_id, n))


def bench(n_records: int, batch_size: int = config.BATCH_SIZE) -> dict:
    return json.loads(_c.run_bench(n_records, batch_size))


def append(log_file: Path, raw_dir: Path | None = None, db: Path | None = None, keys: Path | None = None,
           batch_size: int = config.BATCH_SIZE) -> dict:
    """Live sealing: append one new log file to the existing signed chain."""
    return json.loads(_c.append(str(log_file), str(raw_dir or config.RAW_DIR), _db(db), _keys(keys), batch_size))
