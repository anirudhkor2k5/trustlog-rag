"""Map ground-truth scenarios (raw-line origins) to sealed record IDs and chunk IDs."""
from __future__ import annotations

import json
import sqlite3
from functools import lru_cache

from trustlog import config, index


def has_ground_truth() -> bool:
    return config.GROUND_TRUTH.exists()


def scenarios() -> list[dict]:
    return json.loads(config.GROUND_TRUTH.read_text())["scenarios"] if has_ground_truth() else []


@lru_cache(maxsize=1)
def _origin_map() -> dict[str, str]:
    db = config.PRISTINE_DB if config.PRISTINE_DB.exists() else config.DB_PATH
    with sqlite3.connect(f"file:{db}?mode=ro", uri=True) as c:
        return dict(c.execute("SELECT origin, record_id FROM records"))


def scenario_record_ids(sid: str) -> list[str]:
    om = _origin_map()
    s = next(x for x in scenarios() if x["scenario_id"] == sid)
    return [om[o] for o in s["origins"] if o in om]


@lru_cache(maxsize=1)
def _chunk_records() -> dict[str, set[str]]:
    import re
    rid = re.compile(r"\bR\d{7}\b")
    return {c["chunk_id"]: set(rid.findall(c["text"])) for c in index.load_corpus()}


def relevant_chunks(sid: str) -> set[str]:
    ids = set(scenario_record_ids(sid))
    return {cid for cid, recs in _chunk_records().items() if recs & ids}


def clear() -> None:
    _origin_map.cache_clear()
    _chunk_records.cache_clear()
