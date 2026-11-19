"""Application-side SQLite (separate from the evidence DB): LLM/embedding caches and the query log."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import time

from trustlog import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS llm_cache (
  prompt_hash TEXT PRIMARY KEY, provider TEXT, model TEXT, response TEXT NOT NULL, created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS emb_cache (
  key TEXT PRIMARY KEY, vector TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS query_log (
  query_id INTEGER PRIMARY KEY AUTOINCREMENT, asked_at REAL NOT NULL, question TEXT NOT NULL,
  retriever TEXT NOT NULL, verify_enabled INTEGER NOT NULL, provider TEXT, model TEXT, cache_hit INTEGER,
  k INTEGER NOT NULL, t_retrieve_ms REAL, t_verify_ms REAL, t_llm_ms REAL, t_total_ms REAL,
  n_verified INTEGER, n_quarantined INTEGER, chunk_ids TEXT, answer_json TEXT
);
"""


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(config.APP_DB, timeout=30)
    conn.executescript(SCHEMA)
    return conn


def sha(*parts: str) -> str:
    h = hashlib.sha256()
    for p in parts:
        h.update(p.encode())
        h.update(b"\x1f")
    return h.hexdigest()


def cache_get(prompt_hash: str) -> dict | None:
    with connect() as c:
        row = c.execute("SELECT provider, model, response FROM llm_cache WHERE prompt_hash=?", (prompt_hash,)).fetchone()
    return {"provider": row[0], "model": row[1], "response": row[2]} if row else None


def cache_put(prompt_hash: str, provider: str, model: str, response: str) -> None:
    with connect() as c:
        c.execute("INSERT OR REPLACE INTO llm_cache VALUES (?,?,?,?,?)", (prompt_hash, provider, model, response, time.time()))


def emb_get_many(keys: list[str]) -> dict[str, list[float]]:
    out: dict[str, list[float]] = {}
    with connect() as c:
        for i in range(0, len(keys), 500):
            part = keys[i:i + 500]
            q = f"SELECT key, vector FROM emb_cache WHERE key IN ({','.join('?' * len(part))})"
            for k, v in c.execute(q, part):
                out[k] = json.loads(v)
    return out


def emb_put_many(items: dict[str, list[float]]) -> None:
    with connect() as c:
        c.executemany("INSERT OR REPLACE INTO emb_cache VALUES (?,?)", [(k, json.dumps(v)) for k, v in items.items()])


def log_query(row: dict) -> None:
    cols = ["asked_at", "question", "retriever", "verify_enabled", "provider", "model", "cache_hit", "k",
            "t_retrieve_ms", "t_verify_ms", "t_llm_ms", "t_total_ms", "n_verified", "n_quarantined", "chunk_ids", "answer_json"]
    with connect() as c:
        c.execute(f"INSERT INTO query_log ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})", [row.get(k) for k in cols])
