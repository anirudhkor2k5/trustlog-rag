"""Shared UI helpers for the TrustLog Streamlit app."""
from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import streamlit as st

from trustlog import config, groundtruth, index, retrieval

# status -> (badge color, material icon, short human label)
STATUS = {
    "VERIFIED": ("green", ":material/verified:", "Verified"),
    "OK": ("green", ":material/check_circle:", "OK"),
    "INDEX_POISONED": ("orange", ":material/warning:", "Index poisoned"),
    "UNVERIFIED": ("gray", ":material/help:", "Unverified"),
    "BATCH_TAMPERED": ("red", ":material/gpp_bad:", "Batch tampered"),
    "CHAIN_BROKEN": ("red", ":material/link_off:", "Chain broken"),
    "BAD_SIGNATURE": ("red", ":material/gpp_bad:", "Bad signature"),
    "UNKNOWN_CHUNK": ("red", ":material/block:", "Unknown chunk"),
    "WITNESS_MISMATCH": ("red", ":material/history_toggle_off:", "Witness mismatch"),
    "ANCHOR_MISMATCH": ("red", ":material/schedule:", "Anchor mismatch"),
    "MISSING": ("orange", ":material/help:", "Missing"),
}
SEVERITY = {"critical": "red", "high": "red", "medium": "orange", "low": "blue", "info": "gray"}

SYNTHETIC_QUESTIONS = [
    "Which user had a large number of failed SSH logins followed by a successful one?",
    "Is someone trying a few passwords across many different employee accounts?",
    "Has anyone's VPN account been used from an unexpected foreign country?",
    "Is anyone scanning our network for open ports?",
    "Did anyone gain root privileges at an unusual hour?",
    "Is any internal machine sending unusually large amounts of data outside the company?",
    "What do the nightly service account logins look like? Are they normal?",
]


def status_badge(status: str, container=st) -> None:
    color, icon, label = STATUS.get(status, ("gray", ":material/circle:", status))
    container.badge(label, icon=icon, color=color)


def inline_badge(status: str) -> str:
    """Markdown inline badge (for use inside st.markdown / captions)."""
    color, icon, label = STATUS.get(status, ("gray", ":material/circle:", status))
    return f":{color}-badge[{icon} {label}]"


def status_icon(status: str) -> str:
    return STATUS.get(status, ("gray", ":material/circle:", ""))[1]


def select_dataset(name: str) -> None:
    """Point the backend at a dataset; reset per-dataset caches when it changes."""
    if config.DATASET != name:
        config.use_dataset(name)
        retrieval.reset_cache()
        groundtruth.clear()
        for k in ("result", "lab_result", "lab_msg", "full_verify", "dates", "question", "example", "proof_rid",
                  "proof_record", "lab_record", "lab_chunk", "lab_q"):
            st.session_state.pop(k, None)


def dataset_ready() -> bool:
    return config.DB_PATH.exists() and config.PRISTINE_DB.exists() and config.BM25_CORPUS.exists()


def sample_questions() -> list[str]:
    if groundtruth.has_ground_truth():
        return SYNTHETIC_QUESTIONS
    from trustlog.realeval import QUESTIONS
    return [q["question"] for q in QUESTIONS]


@st.cache_data(show_spinner=False)
def _time_bounds(db: str, mtime: float) -> tuple[str, str]:
    with sqlite3.connect(f"file:{db}?mode=ro", uri=True) as c:
        return c.execute("SELECT MIN(ts), MAX(ts) FROM records").fetchone()


def time_bounds() -> tuple[str, str]:
    return _time_bounds(str(config.PRISTINE_DB), config.PRISTINE_DB.stat().st_mtime)


@st.cache_data(show_spinner=False)
def _default_target(dataset: str, mtime: float) -> tuple[str, str]:
    from trustlog import lab
    return lab.default_target()


def default_target() -> tuple[str, str]:
    return _default_target(config.DATASET, config.PRISTINE_DB.stat().st_mtime)
