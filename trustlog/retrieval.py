"""Retrievers: keyword (grep-style baseline), BM25, dense (Gemini embeddings + Chroma), hybrid (RRF)."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from rank_bm25 import BM25Okapi

from trustlog import config, embeddings, index

STOP = set("""a an the is are was were be been any anyone anything there this that these those of on in at to for from
with by and or not no do does did has have had what which who whom whose when where why how can could should would
we our us you your i me my it its as if than then so such into over under about between during after before
show find list tell give me please look see seem seems seen happen happened happening going trying try tried
someone something some all also just only very more most other""".split())

TOKEN = re.compile(r"[a-z0-9_][a-z0-9_.\-/]*[a-z0-9_]|[a-z0-9_]")


def tokenize(text: str) -> list[str]:
    return TOKEN.findall(text.lower())


def query_terms(q: str) -> list[str]:
    return [t for t in tokenize(q) if t not in STOP and len(t) > 2]


@dataclass
class Hit:
    chunk_id: str
    score: float
    indexed_text: str | None
    meta: dict = field(default_factory=dict)


def _in_range(meta: dict, date_from: int | None, date_to: int | None) -> bool:
    if date_from is not None and meta.get("ts_end", 0) < date_from:
        return False
    if date_to is not None and meta.get("ts_start", 0) > date_to:
        return False
    return True


class _CorpusRetriever:
    def __init__(self):
        self.corpus = index.load_corpus()
        self.by_id = {c["chunk_id"]: c for c in self.corpus}

    def _hit(self, c: dict, score: float) -> Hit:
        return Hit(c["chunk_id"], float(score), c["text"],
                   {k: c[k] for k in ("batch_id", "source", "ts_start", "ts_end")})


class KeywordRetriever(_CorpusRetriever):
    """Baseline: what an analyst gets from a SIEM search box -- count matching query terms."""
    name = "keyword"

    def search(self, q: str, k: int, date_from=None, date_to=None, lexical_q: str | None = None) -> list[Hit]:
        terms = query_terms(lexical_q or q)
        scored = []
        for c in self.corpus:
            if not _in_range(c, date_from, date_to):
                continue
            text = c["text"].lower()
            distinct = sum(1 for t in terms if t in text)
            if distinct:
                scored.append((distinct + 0.001 * sum(text.count(t) for t in terms), c))
        scored.sort(key=lambda x: -x[0])
        return [self._hit(c, s) for s, c in scored[:k]]


class BM25Retriever(_CorpusRetriever):
    name = "bm25"

    def __init__(self):
        super().__init__()
        self.bm25 = BM25Okapi([tokenize(c["text"]) for c in self.corpus]) if self.corpus else None

    def search(self, q: str, k: int, date_from=None, date_to=None, lexical_q: str | None = None) -> list[Hit]:
        if not self.bm25:
            return []
        lq = lexical_q or q
        scores = self.bm25.get_scores(query_terms(lq) or tokenize(lq))
        order = sorted(range(len(self.corpus)), key=lambda i: -scores[i])
        out = []
        for i in order:
            c = self.corpus[i]
            if scores[i] <= 0:
                break
            if _in_range(c, date_from, date_to):
                out.append(self._hit(c, scores[i]))
            if len(out) >= k:
                break
        return out


class DenseRetriever:
    name = "dense"

    def __init__(self):
        self.col = index.chroma_collection()

    def search(self, q: str, k: int, date_from=None, date_to=None, lexical_q: str | None = None) -> list[Hit]:
        where = None
        conds = []
        if date_from is not None:
            conds.append({"ts_end": {"$gte": int(date_from)}})
        if date_to is not None:
            conds.append({"ts_start": {"$lte": int(date_to)}})
        if len(conds) == 1:
            where = conds[0]
        elif conds:
            where = {"$and": conds}
        res = self.col.query(query_embeddings=[embeddings.embed_query(q)], n_results=k, where=where,
                             include=["documents", "metadatas", "distances"])
        return [Hit(cid, 1.0 - float(d), doc, meta or {})
                for cid, doc, meta, d in zip(res["ids"][0], res["documents"][0], res["metadatas"][0], res["distances"][0])]


class HybridRetriever:
    """Reciprocal Rank Fusion of dense + BM25. Falls back to BM25 alone if embeddings are unavailable."""
    name = "hybrid"

    def __init__(self, dense: DenseRetriever, bm25: BM25Retriever, rrf_k: int = 60):
        self.dense, self.bm25, self.rrf_k = dense, bm25, rrf_k
        self.degraded: str | None = None

    def search(self, q: str, k: int, date_from=None, date_to=None, lexical_q: str | None = None) -> list[Hit]:
        pool = max(20, 4 * k)
        self.degraded = None
        try:
            dense_hits = self.dense.search(q, pool, date_from, date_to)
        except embeddings.EmbeddingUnavailable as e:
            self.degraded = f"semantic search unavailable ({e}); used BM25 only"
            return self.bm25.search(q, k, date_from, date_to, lexical_q=lexical_q)
        lists = [dense_hits, self.bm25.search(q, pool, date_from, date_to, lexical_q=lexical_q)]
        scores: dict[str, float] = {}
        hits: dict[str, Hit] = {}
        for lst in lists:
            for rank, h in enumerate(lst):
                scores[h.chunk_id] = scores.get(h.chunk_id, 0.0) + 1.0 / (self.rrf_k + rank + 1)
                hits.setdefault(h.chunk_id, h)
        best = sorted(scores, key=lambda c: -scores[c])[:k]
        return [Hit(c, scores[c], hits[c].indexed_text, hits[c].meta) for c in best]


_cache: dict[str, object] = {}


def get(name: str):
    """Retriever factory (cached). Dense/hybrid require the Gemini key; fall back to BM25 otherwise."""
    if name in ("dense", "hybrid") and not embeddings.available():
        name = "bm25"
    if name not in _cache:
        if name == "keyword":
            _cache[name] = KeywordRetriever()
        elif name == "bm25":
            _cache[name] = BM25Retriever()
        elif name == "dense":
            _cache[name] = DenseRetriever()
        elif name == "hybrid":
            _cache[name] = HybridRetriever(get("dense"), get("bm25"))
        else:
            raise ValueError(f"unknown retriever {name}")
    return _cache[name]


def reset_cache() -> None:
    _cache.clear()


RETRIEVERS = ["hybrid", "dense", "bm25", "keyword"]


def search(name: str, q: str, k: int, date_from=None, date_to=None):
    """Search by retriever name; a "+qe" suffix (e.g. "hybrid+qe") adds LLM query expansion to the lexical side."""
    if name.endswith("+qe"):
        from trustlog import llm
        kws = llm.expand_query(q)
        return get(name[:-3]).search(q, k, date_from, date_to, lexical_q=(q + " " + " ".join(kws)) if kws else None)
    return get(name).search(q, k, date_from, date_to)
