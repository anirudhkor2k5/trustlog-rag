# TrustLog RAG

**Ask questions about security logs in plain English, with cryptographic proof that the evidence behind
every answer has not been tampered with.**

An LLM is only as honest as the log lines it reads. TrustLog seals logs in a Rust core
(SHA-256 · RFC 6962 Merkle trees · hash-chained batches · Ed25519 signatures · signed witness ·
RFC 3161 timestamps) and **re-verifies every retrieved chunk before the LLM sees it**. Tampered
evidence is quarantined, the LLM text is rebuilt from sealed records, and every cited record ID is checked.

```
SEAL    raw logs → parse → canonical JSON → Merkle root per batch → chained, signed header → SQLite ledger
                                                                  └→ search indexes (Chroma + BM25), untrusted copies
ANSWER  question → expand → retrieve (hybrid, RRF) → VERIFY (Rust) → ledger stats → LLM (JSON) → citation check
```

| Layer | Tech |
|---|---|
| Integrity core | Rust (`core/`): `sha2`, `ed25519-dalek`, `rusqlite`, PyO3 bindings, `trustlog` auditor CLI |
| RAG pipeline | Python 3.12, LangChain runnables, ChromaDB, BM25, Gemini embeddings |
| LLM | Groq `gpt-oss-120b`, Gemini fallback (free tiers) |
| UI | Streamlit: Ask · Integrity · Tamper lab · Evaluation |

Details: [docs/HOW_IT_WORKS.md](docs/HOW_IT_WORKS.md) (module-by-module tour, hashing scheme, attacks).

## Run it

Requires Linux/macOS with [Rust](https://rustup.rs) and [uv](https://docs.astral.sh/uv/) installed (and `openssl` for anchors).

```bash
uv sync                                    # creates .venv and builds the Rust core via maturin
cp .env.example .env                       # add free GROQ_API_KEY and GOOGLE_API_KEY (both optional)
uv run python -m trustlog.cli setup        # generate logs → seal → build indexes → anchor (needs network)
uv run streamlit run app/streamlit_app.py  # open the UI
```

`setup` creates the data, indexes and a fresh Ed25519 signing key under `data/` and `keys/`. Both folders and
`.env` are git-ignored. Without API keys, retrieval and verification still work and only the LLM explanation is
skipped. Without embedding quota, hybrid search falls back to BM25.

## Useful commands

```bash
uv run python -m trustlog.cli verify                          # verify the whole ledger
uv run python -m trustlog.cli ask "Is anyone guessing SSH passwords?"
uv run python -m trustlog.cli ask "..." --retriever bm25 --no-llm   # no API use
uv run python -m trustlog.cli tamper edit_record --record R0001352  # simulate an attack (T1)
uv run python -m trustlog.cli tamper reset                    # always run after a tamper demo
uv run python -m trustlog.cli eval all                        # writes results/REPORT.md (uses API quota)

uv run python -m pytest                                       # 17 integration tests
(cd core && cargo test)                                       # Rust unit tests
```

Real logs: `uv run python -m trustlog.cli fetch`, then
`uv run python -m trustlog.cli --dataset loghub_openssh setup` (or `loghub_linux`).

## Tamper attacks it detects (all 11 simulated)

| | Attack | Caught by |
|---|---|---|
| T1–T4 | edit / delete / insert / reorder a record | Merkle root mismatch → `BATCH_TAMPERED` |
| T5 | edit and recompute all hashes | bad signature + broken `prev_hash` |
| T6 | rewrite the chain with an attacker key | signature invalid under the pinned public key |
| T7 | delete the newest batches | signed witness ≠ ledger head |
| T8 / T9 | poison / inject into the search index | `INDEX_POISONED` / `UNKNOWN_CHUNK` |
| T10 | weaken the sealed detection policy | policy hash in the signed header |
| T11 | insider with the stolen signing key | only the external RFC 3161 anchor → `ANCHOR_MISMATCH` |

Results (synthetic SOC, see [results/REPORT.md](results/REPORT.md)): hybrid retrieval Hit@5 0.958; verification
median 8 ms vs 26 s of LLM time; 100k records seal in 0.8 s.

## Limitations

Tampering before first sealing is undetectable; integrity is not truthfulness (the LLM can still misreason);
the signing key is a file (use an HSM/KMS in production) and anchors only protect history up to the last
anchor; free LLM tiers send prompts to third parties.
