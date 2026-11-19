"""Paths and settings. Everything is overridable through environment variables / .env.

Datasets: "synthetic" lives at the project root (data/, keys/, results/); every other dataset lives in
datasets/<name>/{raw,data,keys,results}. Switch with `use_dataset(name)` or TRUSTLOG_DATASET=<name>.
"""
from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(os.environ.get("TRUSTLOG_HOME", Path(__file__).resolve().parent.parent))
load_dotenv(ROOT / ".env")

DATASETS_DIR = ROOT / "datasets"
APP_DB = ROOT / "data" / "app.sqlite"  # shared caches (LLM responses, embeddings) + query log
QUESTIONS = ROOT / "eval" / "questions.yaml"

BATCH_SIZE = int(os.environ.get("BATCH_SIZE", 256))
TOP_K = int(os.environ.get("TOP_K", 5))

GROQ_API_KEY = os.environ.get("GROQ_API_KEY", "").strip()
GOOGLE_API_KEY = (os.environ.get("GOOGLE_API_KEY") or os.environ.get("GEMINI_API_KEY") or "").strip()
GROQ_MODEL = os.environ.get("GROQ_MODEL", "openai/gpt-oss-120b")
GEMINI_CHAT_MODEL = os.environ.get("GEMINI_CHAT_MODEL", "gemini-3.5-flash-lite")
EMBED_MODEL = os.environ.get("EMBED_MODEL", "gemini-embedding-2")
EMBED_DIM = int(os.environ.get("EMBED_DIM", 768))
LLM_ORDER = [p.strip() for p in os.environ.get("LLM_ORDER", "groq,gemini").split(",") if p.strip()]

DATASET_LABELS = {
    "synthetic": "Synthetic SOC",
    "loghub_openssh": "Real · OpenSSH server",
    "loghub_linux": "Real · Linux server",
}

# set by use_dataset()
DATASET = ""
DATA_DIR = RAW_DIR = DB_DIR = DB_PATH = PRISTINE_DB = PRISTINE_WITNESS = ROOT
INDEX_DIR = CHROMA_DIR = BM25_CORPUS = INDEX_JOURNAL = KEYS_DIR = RESULTS_DIR = GROUND_TRUTH = ROOT
COLLECTION = "trustlog_chunks"


def use_dataset(name: str) -> None:
    global DATASET, DATA_DIR, RAW_DIR, DB_DIR, DB_PATH, PRISTINE_DB, PRISTINE_WITNESS, INDEX_DIR, CHROMA_DIR
    global BM25_CORPUS, INDEX_JOURNAL, KEYS_DIR, RESULTS_DIR, GROUND_TRUTH, COLLECTION
    DATASET = name
    base = ROOT if name == "synthetic" else DATASETS_DIR / name
    DATA_DIR = base / "data"
    RAW_DIR = DATA_DIR / "raw" if name == "synthetic" else base / "raw"
    DB_DIR = DATA_DIR / "db"
    DB_PATH = DB_DIR / "trustlog.sqlite"
    PRISTINE_DB = DB_DIR / "pristine.sqlite"
    PRISTINE_WITNESS = DB_DIR / "pristine_witness.json"
    INDEX_DIR = DATA_DIR / "index"
    CHROMA_DIR = INDEX_DIR / "chroma"
    BM25_CORPUS = INDEX_DIR / "corpus.json"
    INDEX_JOURNAL = INDEX_DIR / "tamper_journal.json"
    KEYS_DIR = base / "keys"
    RESULTS_DIR = base / "results"
    GROUND_TRUTH = RAW_DIR / "ground_truth.json"
    COLLECTION = "trustlog_chunks"
    for d in (RAW_DIR, DB_DIR, INDEX_DIR, KEYS_DIR, RESULTS_DIR, APP_DB.parent):
        d.mkdir(parents=True, exist_ok=True)


def list_datasets(ready_only: bool = False) -> list[str]:
    names = ["synthetic"]
    if DATASETS_DIR.exists():
        names += sorted(d.name for d in DATASETS_DIR.iterdir() if (d / "raw").is_dir())
    if ready_only:
        names = [n for n in names if (ROOT / "data" / "db" / "trustlog.sqlite" if n == "synthetic"
                                      else DATASETS_DIR / n / "data" / "db" / "trustlog.sqlite").exists()]
    return names


use_dataset(os.environ.get("TRUSTLOG_DATASET", "synthetic"))
