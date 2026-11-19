# TrustLog RAG — Evaluation Results · Real · Linux server

_Generated 2026-11-17 23:34_

## Real-log validation (silver-standard ground truth derived from parsed records)

| retriever | hit@5 | p@5 |
|---|---|---|
| keyword | 1.00 | 0.73 |
| bm25 | 1.00 | 0.53 |
| dense | 1.00 | 1.00 |
| hybrid | 1.00 | 0.87 |
| bm25+qe | 1.00 | 0.53 |
| hybrid+qe | 1.00 | 0.87 |

| answer metric | value |
|---|---|
| IPs named by the LLM that are truly involved (precision) | 0.92 |
| questions where the LLM named a truly involved IP | 1.00 |
| usernames named that are truly involved (precision) | 1.00 |
| answers citing supporting records | 1.00 |
| hallucinated citations | 0 / 79 |

| qid | question | silver records | answer IPs | summary |
|---|---|---|---|---|
| R1 | Which IP addresses are trying to brute-force logins, and which accounts are they targeting? | 391 | 150.183.249.110, 195.129.24.210, 202.181.236.180, 207.243.167.114 | Multiple sources are conducting brute‑force attempts against the privileged root account. The most active attackers are 150.183.249.110, n219076184117.netvigator.com, 207.243.167.114, 60.30.224.116, 1 |
| R5 | Is anyone hammering the FTP service with repeated connections? | 893 | 203.101.45.59, 81.171.220.226, 83.116.116.207, 83.116.207.11 | Multiple external hosts generated rapid bursts of FTP connections, indicating possible scanning or brute‑force activity against the FTP service. |
| R6 | Is anyone repeatedly failing to authenticate as root? | 351 | 150.183.249.110, 195.129.24.210, 202.181.236.180, 207.243.167.114 | Yes, multiple external sources are repeatedly failing to authenticate as root. The ledger statistics show that the root account experienced 351 failures from 28 different sources, with notable contrib |

## RQ2 · Latency overhead of integrity verification

| stage | median ms | p95 ms |
|---|---|---|
| retrieve_ms | 1.84 | 2.35 |
| verify_ms_with_integrity | 5.09 | 7.08 |
| verify_ms_without_integrity | 0.11 | 0.13 |
| total_ms_no_llm_with_integrity | 20.06 | 22.81 |
| total_ms_no_llm_without_integrity | 3.10 | 5.03 |
| llm_ms | 25271.90 | 54943.69 |

Verification = **0.02%** of median end-to-end latency.

_retrieve_ms uses cached query embeddings; a first-time question adds one Gemini embedding call (network). llm_ms includes free-tier rate-limit waits and Groq→Gemini fallbacks._


![latency](latency.png)

## Integrity · Tamper detection (100% detected)

Target: brute-force break-in record `R0000001` in chunk `B0000-C00`.

| attack | detected | signals | evidence_chunk_status | external_anchor | without_trustlog |
|---|---|---|---|---|---|
| edit_record | True | BATCH_TAMPERED | BATCH_TAMPERED | OK | undetected |
| delete_record | True | BATCH_TAMPERED | BATCH_TAMPERED | OK | undetected |
| insert_record | True | BATCH_TAMPERED | BATCH_TAMPERED | OK | undetected |
| reorder | True | BATCH_TAMPERED | BATCH_TAMPERED | OK | undetected |
| edit_and_rehash | True | BAD_SIGNATURE, CHAIN_BROKEN | BAD_SIGNATURE | OK | undetected |
| rewrite_chain | True | ANCHOR_MISMATCH, BAD_SIGNATURE, WITNESS:BAD_SIGNATURE | BAD_SIGNATURE | ANCHOR_MISMATCH | undetected |
| truncate | True | ANCHOR_MISMATCH, WITNESS:WITNESS_MISMATCH | VERIFIED | ANCHOR_MISMATCH | undetected |
| edit_policy | True | BATCH_TAMPERED | BATCH_TAMPERED | OK | undetected |
| stolen_key_rewrite | True | ANCHOR_MISMATCH | VERIFIED | ANCHOR_MISMATCH | undetected |
| poison_index | True | INDEX_POISONED | INDEX_POISONED | n/a (index attack) | LLM reads poisoned text |
| inject_chunk | True | UNKNOWN_CHUNK | UNKNOWN_CHUNK | n/a (index attack) | LLM reads fake chunk |
