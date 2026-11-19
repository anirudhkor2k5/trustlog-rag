# How TrustLog RAG works

A walkthrough of the whole system: what problem each part solves, how the parts connect, and what every
file does. Read sections 1–3 for the big picture, and section 4 when you need the details.

---

## 1. The problem and the idea in one paragraph

Security analysts drown in logs. An LLM can explain them in plain English, but an LLM answer is only as
trustworthy as the log lines it read. If someone edited the logs, or poisoned the search index the AI reads
from, the AI will confidently explain a lie. TrustLog combines two things:

* **RAG (Retrieval-Augmented Generation).** It finds the few log lines relevant to a question and lets an LLM explain them.
* **Cryptographic integrity.** Every log line is hashed and sealed into a signed hash chain when it is stored.
  Before the AI is allowed to read any line, the system re-checks that it is still exactly what was sealed.

Tampered evidence is detected and **withheld from the AI**, and every record ID the AI cites is checked.

---

## 2. The two phases

### Phase A: ingest (once, or continuously with `append` / `follow`)

```
raw .log files ──► Rust parser ──► records (one per log line, normalised fields)
                                       │
                         grouped into batches of 256
                                       │
     per record:  leaf = SHA-256(0x00 ‖ canonical JSON of the record)
     per batch:   Merkle root over the leaves (RFC 6962 tree)
                  chunks: 20-line windows rendered as text, each text hashed, chunk manifest → chunks_root
                  header = {prev_hash, merkle_root, chunks_root, policy_hash, counts, times, key_id}
                  batch_hash = SHA-256(0x02 ‖ canonical JSON of the header)
                  signature = Ed25519(batch_hash)       ← next batch's prev_hash = this batch_hash (the chain)
     at the end:  witness.json = signed copy of the newest head
                  RFC 3161 timestamp of the head from freetsa.org (external anchor)
                                       │
          SQLite evidence store (records, batches, chunks, policy)
                                       │
          search indexes: Chroma (Gemini embeddings) + BM25 corpus  ← copies used ONLY to find things
```

### Phase B: answering a question (every time someone clicks "Ask")

```
question
  │ 1. expand    LLM rewrites the question into log vocabulary ("break-in" → "POSSIBLE BREAK-IN ATTEMPT")
  │ 2. retrieve  hybrid search = semantic (Gemini vectors in Chroma) + BM25 keyword, fused by rank (RRF)
  │ 3. VERIFY    Rust re-checks chain + signatures + witness, recomputes each retrieved batch's Merkle root,
  │              re-renders every chunk from the sealed records and compares hashes.
  │              Tampered → quarantined (never shown to the LLM).
  │              Index copy differs → the LLM gets the sealed text instead.
  │ 4. stats     exact SQL counts over ALL verified batches (top attackers, success after failures,
  │              impossible travel, scans, data leaving…), with example record IDs
  │ 5. generate  LLM (Groq gpt-oss-120b, falling back to Gemini) answers in strict JSON with cited record IDs
  │ 6. validate  every cited record ID must exist in the verified evidence/statistics, otherwise it is
  ▼              flagged as hallucinated
answer + evidence with ✅/❌ badges + timings
```

Steps 1–6 are chained as LangChain runnables in `trustlog/pipeline.py`.

---

## 3. The cryptography, explained simply

| Mechanism | What it is | What it catches |
|---|---|---|
| **Canonical JSON** | Every record serialised the same way every time (sorted keys, no spaces) | Makes hashes reproducible, so an identical record always hashes identically |
| **SHA-256 leaf hash** | A fingerprint of one record | Changing even one character changes the fingerprint |
| **Merkle tree (RFC 6962)** | Hashes paired upward into one root per batch | Any edit, deletion, insertion or reorder inside the batch changes the root. You can also prove that one record is in a batch with ~8 hashes (the "audit path") |
| **Domain separation (0x00 / 0x01 / 0x02)** | Different prefixes for leaf, node and header hashes | Stops an attacker passing off a node as a leaf (second-preimage tricks) |
| **Hash chain** | Each batch header contains the previous batch's hash | Changing an old batch breaks every later link |
| **Ed25519 signature** | Each batch hash is signed with a private key; verifiers only need the public key | An attacker who edits the data and recomputes all the hashes still can't produce valid signatures |
| **Signed witness** | A signed note recording the newest head | Deleting the newest batches (truncation) is detected |
| **Chunk manifest root** | The search chunks are committed into each header too | Fake chunks injected into the search index are detected |
| **Policy hash** | The detection policy (expected countries) is hashed into each header | Weakening the rules after the fact is detected |
| **RFC 3161 anchor** | An independent timestamp authority signs "this head hash existed at time T" | Even an insider who **stole the signing key** cannot rewrite history before an anchor |

The 11 tamper scenarios (T1–T11) in the Tamper lab and the evaluation exercise each row of this table.

---

## 4. Every file, explained

### 4.1 `core/`: the Rust integrity engine (fast, memory-safe, independent of the AI)

Built two ways: as a Python extension (`trustlog_core`, via PyO3/maturin) and as a standalone `trustlog` CLI
that an auditor can run without any AI parts.

| File | What it does |
|---|---|
| `Cargo.toml` / `pyproject.toml` | Rust dependencies (sha2, ed25519-dalek, rusqlite, regex, pyo3) and the maturin build config |
| `src/model.rs` | Data types: `Record` (one log event), `BatchHeader`, `BatchRow`, `ChunkRow` |
| `src/parse.rs` | Turns raw log lines into `Record`s. Understands RFC 3339 and classic BSD syslog (`Dec 10 06:55:46 host sshd[123]: …`), sshd/pam/sudo/su/openvpn/sso/ftpd/klogind messages and iptables-style firewall lines. Adds countries from `geoip.csv`. Lines it can't classify are kept as `other`, never dropped. Also `parse_file` for live appends |
| `src/canonical.rs` | Canonical JSON plus the SHA-256 helpers; `batch_hash()` |
| `src/merkle.rs` | RFC 6962 Merkle tree: `root`, `proof` (audit path), `verify_proof`, plus unit tests for every tree size 1–40 |
| `src/chunk.rs` | Splits each batch into 20-line chunks and **renders the chunk text**: a summary header (counts, users, IPs, ports, bytes) plus **detection signals** (repeated failures, spraying, port probing, large egress, sensitive sudo, off-hours, unexpected country, multi-country user, reverse-DNS warnings, FTP bursts), then the log lines. Rust is the single source of truth for this text, so the text hashed at sealing is byte-identical to the text re-rendered at verification. Also holds the `Policy` struct |
| `src/db.rs` | SQLite schema (STRICT tables: `records`, `batches`, `chunks`, `policy`) and all reads and writes |
| `src/sign.rs` | Ed25519 key generation, loading, signing and verification; reads and writes the witness file |
| `src/seal.rs` | `ingest` (parse → batch → hash → sign → store → witness), `seal_from` (shared sealing loop), `append` (live sealing onto an existing chain; refuses if the current chain doesn't verify) |
| `src/verify.rs` | `check_chain` (header hashes, prev links, signatures), `check_witness`, `check_contents` (policy hash, Merkle root, chunk hashes, manifest root), `verify_all`, `verify_chunks` (what the RAG pipeline calls) and `merkle_proof` for a single record |
| `src/tamper.rs` | The attacks T1–T7, T10, T11: edit, delete, insert, reorder, edit + rehash, rewrite the chain with an attacker key, truncate, edit the policy, rewrite with the stolen real key |
| `src/bench.rs` | Synthetic ledgers of N records, to time sealing and verification at scale |
| `src/python.rs` | PyO3 bindings: every function returns JSON to Python |
| `src/main.rs` | The `trustlog` command-line tool: `ingest`, `append`, `verify`, `proof`, `tamper`, `bench` |
| `src/lib.rs` | Module list plus `export_chunks` (chunk texts for building the search index) |

### 4.2 `trustlog/`: the Python side (data, AI, orchestration, evaluation)

| File | What it does |
|---|---|
| `config.py` | All paths and settings, and dataset switching (`use_dataset`). `synthetic` lives at the project root; real datasets live in `datasets/<name>/` |
| `core.py` | Thin wrapper that calls the Rust module and parses its JSON |
| `generate.py` | **Log simulator**: a 50-person company over 7 days (VPN, SSO and SSH logins, sudo, service accounts, internet noise, firewall traffic) with 6 planted attacks; writes `ground_truth.json` |
| `geoip.py` | Downloads the free DB-IP Lite country database and writes `geoip.csv` for real logs |
| `embeddings.py` | Gemini embeddings: rate pacing for the free tier, caching, and switching to BM25 when the daily quota runs out |
| `index.py` | Builds the two search indexes from Rust's chunk texts: Chroma (vectors) and a BM25 corpus |
| `retrieval.py` | Four retrievers: `keyword` (SIEM-style baseline), `bm25`, `dense` (semantic) and `hybrid` (reciprocal rank fusion of dense + BM25). `search("hybrid+qe", …)` adds query expansion |
| `stats.py` | **Ledger statistics.** Routes the question by keywords, then runs exact SQL aggregations over every batch that passed verification (top failing IPs, most targeted accounts, success after ≥3 failures within 30 min, impossible-travel pairs, unexpected-country logins, break-in warnings, port probing, biggest outbound transfers, root/off-hours activity, FTP bursts). Each row comes with example record IDs |
| `llm.py` | The LLM layer (LangChain `ChatGroq`, then `ChatGoogleGenerativeAI`): response cache, JSON parsing with one repair attempt, and `expand_query` (query rewriting) |
| `prompts.py` | The system prompt (rules, attack patterns, JSON format), the answer schema (pydantic) and the prompt builder |
| `pipeline.py` | **The orchestrator**: the LangChain chain `expand → retrieve → verify → stats → generate → validate`, plus `ask()`, which runs it and logs timings |
| `appdb.py` | `data/app.sqlite`: LLM and embedding caches and the query log. Kept separate from the evidence database on purpose |
| `lab.py` | Tamper lab: apply an attack to the live data or index; `reset` restores the pristine snapshot; `default_target` picks a demo record |
| `anchor.py` | RFC 3161 anchoring: `anchor()` timestamps the head at freetsa.org via `openssl`; `verify()` checks the token signatures and that anchored hashes are still in the ledger |
| `groundtruth.py` | Maps the simulator's labels (raw line numbers) to sealed record and chunk IDs |
| `evaluation.py` | Synthetic evaluation: retrieval metrics (Hit@5, P@5, Recall@10, MRR) for 6 retriever variants, LLM answer scoring, latency with and without verification, scaling benchmark, tamper matrix → `results/REPORT.md` and charts. Refuses to run while an attack is active |
| `realeval.py` | Real-log evaluation without labels: "silver" ground truth computed from the records (e.g. brute-force IPs = sources with ≥10 failures), then the same retrieval and answer checks |
| `cli.py` | `python -m trustlog.cli …`: `fetch`, `geoip`, `generate`, `ingest`, `index`, `setup`, `append`, `follow`, `anchor`, `verify`, `ask`, `tamper`, `eval` |

### 4.3 `app/`: the web UI (Streamlit)

| File | What it does |
|---|---|
| `streamlit_app.py` | Entry point: page config, the sidebar (dataset picker, live ledger status, LLM/search status), top navigation |
| `ui.py` | Shared helpers: status badges, dataset switching, example questions, cached lookups |
| `app_pages/ask.py` | Question form → trust banner → timings → answer cards with severity and citations → ledger statistics → evidence chunks with badges → Merkle proof of any cited record |
| `app_pages/integrity.py` | Verify-everything button, per-batch table, Merkle proof explorer, external anchors table, public key and witness |
| `app_pages/tamper_lab.py` | Pick an attack, apply it, run a question, see what gets quarantined and what an unprotected pipeline would have shown; reset |
| `app_pages/evaluation.py` | Shows the selected dataset's `REPORT.md` and charts |
| `.streamlit/config.toml` | Theme (light and dark) and server settings |

### 4.4 Data and other folders

| Path | Contents |
|---|---|
| `data/raw/` | Synthetic logs: `auth.log`, `firewall.log`, `geoip.csv`, `ground_truth.json` |
| `data/db/trustlog.sqlite` | The sealed evidence store (synthetic); `pristine.sqlite` is the reset snapshot |
| `data/index/` | Chroma vectors and the BM25 corpus (search copies, **not** trusted) |
| `data/app.sqlite` | Caches and the query log, shared by all datasets |
| `keys/` | `signing_key.hex` (private, keep secret), `public_key.hex`, `witness.json`, `anchors/` (TSA tokens) |
| `datasets/loghub_*/` | The same layout for each real dataset (`raw/`, `data/`, `keys/`, `results/`) |
| `datasets/_geo`, `datasets/_tsa` | The DB-IP database and the FreeTSA certificates |
| `results/` | `REPORT.md`, JSON results, charts (each real dataset has its own `results/`) |
| `eval/questions.yaml` | The 28 evaluation questions for the synthetic dataset |
| `tests/` | pytest integration tests (sealing, all attacks, poisoning, proofs, real-log formats, append) |

---

## 5. Walking through one question end to end

*"Did any user log in from two countries that are too far apart in a short time?"*

1. **expand:** the LLM suggests `UNEXPECTED COUNTRY`, `MULTIPLE COUNTRIES`, `Accepted password`, … These words go to BM25 only.
2. **retrieve:** hybrid search returns 5 chunk IDs, e.g. `B0015-C04` (bob's Brazil login).
3. **verify:** Rust checks all 30 batch signatures and the witness, recomputes the Merkle root of batch 15,
   re-renders `B0015-C04` from the sealed records and compares its hash: ✅ VERIFIED (about 10 ms).
4. **stats:** the question mentions countries, so the "travel" statistics run over all verified batches and find
   `bob: IN (10:40) → BR (11:05), only 25 min apart (R0004042, R0004080)`. The India login sits in a different chunk
   and was never retrieved; the statistics surface it anyway.
5. **generate:** the LLM receives the statistics plus the 5 verified excerpts and answers in JSON, citing R0004042 and R0004080.
6. **validate:** both IDs are in the verified statistics, so the citations are valid. The UI shows everything with ✅ badges.

If an attacker had edited bob's Brazil line in the database, step 3 would report `BATCH_TAMPERED` for batch 15.
That chunk would be withheld, batch 15 would also drop out of the step 4 statistics, and the UI would show a red
"Tampered evidence detected" banner.

---

## 6. Commands you'll actually use

```bash
uv run streamlit run app/streamlit_app.py                       # the web app
uv run python -m trustlog.cli ask "Is anyone scanning our ports?"
uv run python -m trustlog.cli verify                             # whole ledger + external anchors
uv run python -m trustlog.cli --dataset loghub_openssh verify
uv run python -m trustlog.cli append new_lines.log               # live sealing (+ re-index + anchor)
uv run python -m trustlog.cli follow /var/log/auth.log           # keep sealing a growing file
uv run python -m trustlog.cli eval all                           # regenerate results/REPORT.md
uv run pytest && (cd core && cargo test)                         # tests
```
