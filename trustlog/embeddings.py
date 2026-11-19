"""Gemini embeddings (free tier) with rate pacing, retry/backoff, a persistent cache, and graceful
degradation: when the free-tier daily quota is used up, callers get `EmbeddingUnavailable` and the
retrievers fall back to BM25 instead of failing.

Free-tier facts (observed Nov 2026): ~30k input tokens/min and 1,000 embedded items/day per model.
`gemini-embedding-2` embeds a list of inputs as ONE combined vector, so it is called once per text;
`gemini-embedding-001` embeds each list item separately, so it is batched.
"""
from __future__ import annotations

import collections
import math
import os
import time

from trustlog import appdb, config

_client = None
TOKENS_PER_MIN = int(os.environ.get("EMBED_TOKENS_PER_MIN", 27000))
REQUESTS_PER_MIN = int(os.environ.get("EMBED_REQUESTS_PER_MIN", 80))
_window: collections.deque = collections.deque()  # (timestamp, tokens) per request
_exhausted_until = 0.0  # set when the daily quota is hit


class EmbeddingUnavailable(RuntimeError):
    pass


def available() -> bool:
    return bool(config.GOOGLE_API_KEY) and time.time() >= _exhausted_until


def _per_item() -> bool:
    return "embedding-2" in config.EMBED_MODEL


def _est_tokens(texts: list[str]) -> int:
    return sum(int(len(t) / 1.5) + 8 for t in texts)  # logs tokenize densely (~1.6 chars/token)


def _pace(tokens: int) -> None:
    while True:
        now = time.time()
        while _window and now - _window[0][0] > 60:
            _window.popleft()
        used = sum(t for _, t in _window)
        if not _window or (used + tokens <= TOKENS_PER_MIN and len(_window) < REQUESTS_PER_MIN):
            _window.append((now, tokens))
            return
        time.sleep(max(0.5, 60 - (now - _window[0][0]) + 0.5))


def _get_client():
    global _client
    if _client is None:
        if not config.GOOGLE_API_KEY:
            raise EmbeddingUnavailable("GOOGLE_API_KEY is not set")
        from google import genai
        _client = genai.Client(api_key=config.GOOGLE_API_KEY)
    return _client


def _normalize(v: list[float]) -> list[float]:
    n = math.sqrt(sum(x * x for x in v)) or 1.0
    return [x / n for x in v]


def _request(contents, task: str):
    global _exhausted_until
    from google.genai import errors, types
    client = _get_client()
    _pace(_est_tokens(contents if isinstance(contents, list) else [contents]))
    delay = 10.0
    for attempt in range(6):
        try:
            return client.models.embed_content(
                model=config.EMBED_MODEL, contents=contents,
                config=types.EmbedContentConfig(task_type=task, output_dimensionality=config.EMBED_DIM),
            )
        except errors.APIError as e:
            msg = str(e)
            if getattr(e, "code", None) == 429 and "per day" in msg:
                _exhausted_until = time.time() + 3600
                raise EmbeddingUnavailable("the free-tier daily embedding quota is used up") from None
            if getattr(e, "code", None) in (429, 500, 503) and attempt < 5:
                time.sleep(delay)
                delay = min(delay * 2, 65)
                continue
            raise EmbeddingUnavailable(f"embedding API error: {msg[:160]}") from None


def _call(texts: list[str], task: str) -> list[list[float]]:
    if not available():
        raise EmbeddingUnavailable("the free-tier daily embedding quota is used up")
    if _per_item():
        return [_normalize(list(_request(t, task).embeddings[0].values)) for t in texts]
    return [_normalize(list(e.values)) for e in _request(texts, task).embeddings]


def embed(texts: list[str], task: str = "RETRIEVAL_DOCUMENT", batch: int = 12, progress=None) -> list[list[float]]:
    keys = [appdb.sha(config.EMBED_MODEL, str(config.EMBED_DIM), task, t) for t in texts]
    cached = appdb.emb_get_many(keys)
    missing = [i for i, k in enumerate(keys) if k not in cached]
    for start in range(0, len(missing), batch):
        idx = missing[start:start + batch]
        vecs = _call([texts[i] for i in idx], task)
        appdb.emb_put_many({keys[i]: v for i, v in zip(idx, vecs)})
        cached.update({keys[i]: v for i, v in zip(idx, vecs)})
        if progress:
            progress(min(start + batch, len(missing)), len(missing))
    return [cached[k] for k in keys]


def embed_query(text: str) -> list[float]:
    return embed([text], task="RETRIEVAL_QUERY")[0]
