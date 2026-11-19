"""The TrustLog RAG pipeline, orchestrated with LangChain (LCEL runnables):

    expand query -> retrieve -> VERIFY (Rust integrity core) -> ledger statistics -> generate (LLM) -> validate citations

Verification happens *before* generation: only evidence that is proven untampered reaches the LLM,
and the text the LLM sees is rebuilt from the sealed evidence store, never taken from the index.
"""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timezone

from langchain_core.runnables import RunnableLambda

from trustlog import anchor, appdb, config, core, embeddings, llm, retrieval, stats
from trustlog.prompts import build_user_prompt

RID = re.compile(r"\bR\d{7}\b")


def _ms(t0: float) -> float:
    return (time.perf_counter() - t0) * 1000


def expand_step(s: dict) -> dict:
    """LLM query rewriting: analyst wording -> literal log vocabulary, used only by the lexical (BM25/keyword) side.
    Semantic search keeps the original question. Cached, and skipped silently if no LLM is available."""
    s["expansion"] = []
    if s.get("expand", True) and s["retriever"] in ("hybrid", "bm25", "keyword") and llm.providers():
        t0 = time.perf_counter()
        s["expansion"] = llm.expand_query(s["question"])
        s["timings"]["expand_ms"] = _ms(t0)
    return s


def retrieve_step(s: dict) -> dict:
    t0 = time.perf_counter()
    r = retrieval.get(s["retriever"])
    s["retriever_used"] = r.name
    s["retrieval_note"] = None
    lexical_q = (s["question"] + " " + " ".join(s["expansion"])) if s.get("expansion") else None
    try:
        s["hits"] = r.search(s["question"], s["k"], s.get("date_from"), s.get("date_to"), lexical_q=lexical_q)
    except embeddings.EmbeddingUnavailable as e:  # dense retriever with no quota left -> BM25
        s["retrieval_note"] = f"Semantic search unavailable ({e}); used BM25 instead."
        r = retrieval.get("bm25")
        s["retriever_used"] = r.name
        s["hits"] = r.search(s["question"], s["k"], s.get("date_from"), s.get("date_to"), lexical_q=lexical_q)
    if getattr(r, "degraded", None):
        s["retrieval_note"] = f"Semantic search unavailable; used BM25 only. ({r.degraded})"
        s["retriever_used"] = "bm25 (fallback)"
    s["timings"]["retrieve_ms"] = _ms(t0)
    return s


def verify_step(s: dict) -> dict:
    t0 = time.perf_counter()
    hits = s["hits"]
    if s["verify"]:
        rep = core.verify_chunks([h.chunk_id for h in hits], [h.indexed_text for h in hits])
        s["verification"] = {k: v for k, v in rep.items() if k != "results"}
        results = rep["results"]
        # External RFC 3161 anchors: the only defence if the signing key itself was stolen (T11).
        an = anchor.cached_verify()
        s["verification"]["anchor_status"], s["verification"]["anchor_detail"] = an["status"], an["detail"]
        if an["status"] == "ANCHOR_MISMATCH":
            s["verification"]["chain_ok"] = False
            for r in results:
                if r["usable"]:
                    r.update(status="ANCHOR_MISMATCH", usable=False, text=None,
                             detail="ledger history no longer matches its external timestamp: " + an["detail"])
    else:
        s["verification"] = None
        results = [{"chunk_id": h.chunk_id, "batch_id": h.meta.get("batch_id"), "status": "UNVERIFIED", "usable": True,
                    "detail": "integrity verification disabled", "text": h.indexed_text,
                    "record_ids": RID.findall(h.indexed_text or ""), "source": h.meta.get("source")} for h in hits]
    for res, h in zip(results, hits):
        res["score"] = h.score
    s["evidence"] = [r for r in results if r["usable"]]
    s["quarantined"] = [r for r in results if not r["usable"]]
    s["timings"]["verify_ms"] = _ms(t0)
    return s


def stats_step(s: dict) -> dict:
    """Exact aggregates over every verified record (see trustlog/stats.py). Skipped when verification is off,
    because the statistics are only trustworthy if they are computed over verified batches."""
    s["stats"] = None
    if s["verify"] and s.get("use_stats", True):
        t0 = time.perf_counter()
        s["stats"] = stats.compute(s["question"])
        s["timings"]["stats_ms"] = _ms(t0)
    return s


def generate_step(s: dict) -> dict:
    s["answer"], s["llm"] = None, None
    if not s["use_llm"]:
        return s
    if not s["evidence"] and not s.get("stats"):
        s["llm_error"] = "No verified evidence available; the LLM was not called."
        return s
    t0 = time.perf_counter()
    try:
        out = llm.answer(build_user_prompt(s["question"], s["evidence"], (s.get("stats") or {}).get("text")))
        s["answer"] = out["answer"].model_dump()
        s["llm"] = {k: out[k] for k in ("provider", "model", "cache_hit", "errors")}
    except llm.LLMUnavailable as e:
        s["llm_error"] = str(e)
    s["timings"]["llm_ms"] = _ms(t0)
    return s


def validate_step(s: dict) -> dict:
    allowed = {rid for e in s["evidence"] for rid in e.get("record_ids", [])}
    allowed |= set((s.get("stats") or {}).get("record_ids", []))
    cited = []
    if s["answer"]:
        for f in s["answer"].get("findings", []):
            cited += f.get("evidence_record_ids", [])
    cited = list(dict.fromkeys(cited))
    s["citations"] = {
        "cited": cited,
        "valid": [c for c in cited if c in allowed],
        "invalid": [c for c in cited if c not in allowed],
    }
    return s


CHAIN = (
    RunnableLambda(expand_step, name="expand_query")
    | RunnableLambda(retrieve_step, name="retrieve")
    | RunnableLambda(verify_step, name="verify_integrity")
    | RunnableLambda(stats_step, name="ledger_statistics")
    | RunnableLambda(generate_step, name="generate")
    | RunnableLambda(validate_step, name="validate_citations")
)


def ask(question: str, retriever: str = "hybrid", k: int = config.TOP_K, verify: bool = True, use_llm: bool = True,
        date_from: datetime | None = None, date_to: datetime | None = None, log: bool = True,
        use_stats: bool = True, expand: bool = True) -> dict:
    t0 = time.perf_counter()
    state = {
        "question": question, "retriever": retriever, "k": k, "verify": verify, "use_llm": use_llm,
        "use_stats": use_stats, "expand": expand,
        "date_from": int(date_from.replace(tzinfo=date_from.tzinfo or timezone.utc).timestamp()) if date_from else None,
        "date_to": int(date_to.replace(tzinfo=date_to.tzinfo or timezone.utc).timestamp()) if date_to else None,
        "timings": {},
    }
    s = CHAIN.invoke(state)
    s["timings"]["total_ms"] = _ms(t0)
    if log:
        appdb.log_query({
            "asked_at": time.time(), "question": question, "retriever": s.get("retriever_used", retriever),
            "verify_enabled": int(verify), "provider": (s["llm"] or {}).get("provider"), "model": (s["llm"] or {}).get("model"),
            "cache_hit": int(bool((s["llm"] or {}).get("cache_hit"))), "k": k,
            "t_retrieve_ms": s["timings"].get("retrieve_ms"), "t_verify_ms": s["timings"].get("verify_ms"),
            "t_llm_ms": s["timings"].get("llm_ms"), "t_total_ms": s["timings"]["total_ms"],
            "n_verified": len(s["evidence"]), "n_quarantined": len(s["quarantined"]),
            "chunk_ids": json.dumps([h.chunk_id for h in s["hits"]]), "answer_json": json.dumps(s["answer"]),
        })
    s["hits"] = [h.__dict__ for h in s["hits"]]
    return s
