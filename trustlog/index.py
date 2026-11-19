"""Search indexes built at ingestion time: Chroma (dense vectors) + a BM25 corpus snapshot.

The index only stores *copies* of the evidence for search. The verifier rebuilds the canonical
evidence from the sealed SQLite store, so a poisoned index can never change what the LLM reads.
"""
from __future__ import annotations

import json
from datetime import datetime

from trustlog import config, core, embeddings


def epoch(ts: str) -> int:
    return int(datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").timestamp()) if ts else 0


_clients: dict[str, object] = {}


def chroma_collection(create: bool = False):
    import chromadb
    from chromadb.config import Settings
    path = str(config.CHROMA_DIR)
    if path not in _clients:
        _clients[path] = chromadb.PersistentClient(path=path, settings=Settings(anonymized_telemetry=False))
    client = _clients[path]
    if create:
        try:
            client.delete_collection(config.COLLECTION)
        except Exception:
            pass
    return client.get_or_create_collection(config.COLLECTION, embedding_function=None)


def build(progress=print) -> dict:
    chunks = core.list_chunks()
    corpus = [{"chunk_id": c["chunk_id"], "batch_id": c["batch_id"], "source": c["source"],
               "ts_start": epoch(c["ts_start"]), "ts_end": epoch(c["ts_end"]), "text": c["text"]} for c in chunks]
    config.BM25_CORPUS.write_text(json.dumps(corpus))
    if config.INDEX_JOURNAL.exists():
        config.INDEX_JOURNAL.unlink()
    out = {"chunks": len(chunks), "bm25": True, "dense": False}
    if not embeddings.available():
        progress("GOOGLE_API_KEY missing -> skipped dense index (BM25 + keyword only)")
        return out
    try:
        vecs = embeddings.embed([c["embed_text"] for c in chunks],
                                progress=lambda d, n: progress(f"  embedded {d}/{n} new chunks"))
    except embeddings.EmbeddingUnavailable as e:
        progress(f"semantic index not built ({e}); BM25 and keyword search still work — re-run `index` later")
        return out
    col = chroma_collection(create=True)
    for i in range(0, len(chunks), 500):
        part = chunks[i:i + 500]
        col.add(
            ids=[c["chunk_id"] for c in part],
            embeddings=vecs[i:i + 500],
            documents=[c["text"] for c in part],
            metadatas=[{"batch_id": c["batch_id"], "source": c["source"],
                        "ts_start": epoch(c["ts_start"]), "ts_end": epoch(c["ts_end"])} for c in part],
        )
    out["dense"] = True
    return out


def load_corpus() -> list[dict]:
    return json.loads(config.BM25_CORPUS.read_text()) if config.BM25_CORPUS.exists() else []


def save_corpus(corpus: list[dict]) -> None:
    config.BM25_CORPUS.write_text(json.dumps(corpus))
