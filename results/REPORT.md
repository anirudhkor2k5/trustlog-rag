# TrustLog RAG — Evaluation Results · Synthetic SOC

_Generated 2026-11-17 23:34_

## RQ1a · Retrieval quality (24 attack questions, top-k chunks)

| retriever | hit@5 | p@5 | recall@10 | mrr |
|---|---|---|---|---|
| keyword | 0.792 | 0.450 | 0.634 | 0.708 |
| bm25 | 0.833 | 0.433 | 0.662 | 0.792 |
| dense | 0.833 | 0.367 | 0.681 | 0.773 |
| hybrid | 0.958 | 0.467 | 0.697 | 0.899 |
| bm25+qe | 0.958 | 0.425 | 0.701 | 0.851 |
| hybrid+qe | 0.958 | 0.467 | 0.722 | 0.903 |

`keyword` = SIEM-style term matching baseline. Relevant chunk = contains ≥1 ground-truth attack record.

![retrieval](retrieval.png)

## RQ1b · Answer quality (verified RAG, scored against ground truth)

| metric | value |
|---|---|
| questions | 8 |
| answered | 8 |
| rag_names_attacker_ip | 1.00 |
| rag_names_target_user | 1.00 |
| rag_cites_true_evidence | 1.00 |
| rag_evidence_has_ip | 1.00 |
| keyword_evidence_has_ip | 1.00 |
| invalid_citation_total | 1 |
| citations_total | 54 |
| benign_false_alarm_rate | 0.00 |

Attack questions where the answer did not name the attacker IP: none. Impossible travel (S3) is the hard case: the India login and the Brazil login usually land in neighbouring chunks, so the model sees only one of them and correctly declines to call it impossible travel. Cross-chunk entity correlation is future work.


| qid | scenario | provider | findings | invalid cites | summary |
|---|---|---|---|---|---|
| Q01 | S1 | gemini | 2 | 0 | Yes, there is evidence of password guessing and brute-force activity targeting the SSH server (ssh-bastion). Specifically, source IP 203.0.113.45 conducted 148 failed login attempts against the account 'alice' before suc |
| Q05 | S2 | gemini | 1 | 0 | Yes, evidence confirms password spraying activity against employee accounts. Specifically, source 198.51.100.77/CN generated 52 failed login attempts across 40 different employee accounts between 2026-11-04T14:00:30Z and |
| Q09 | S3 | gemini | 2 | 0 | Yes, the log ledger indicates potential impossible travel events involving users bob and neha. User bob logged in from India (IN) and Brazil (BR) within 25 and 21 minutes on November 5, 2026. Similarly, user neha logged  |
| Q13 | S4 | gemini | 1 | 0 | Yes, external sources are scanning the network for open ports. The most active source is 192.0.2.77/KP, which probed 323 distinct destination ports resulting in 320 dropped connections between 2026-11-06T14:20:00Z and 20 |
| Q17 | S5 | groq | 1 | 0 | User rahul obtained root privileges during off‑hours (03:12‑03:18 UTC) by logging in and executing multiple sudo commands, including a shell, reading /etc/shadow and creating a privileged account. |
| Q21 | S6 | gemini | 1 | 0 | Yes, internal host 10.0.0.14 sent an unusually large amount of data outside the company (2,403 MB in total across 24 connections) to an external destination in Hong Kong (198.51.100.200) between 2026-11-08T22:40:47Z and  |
| Q25 | - | groq | 1 | 1 | Nightly logins by service accounts (svc_backup, svc_ci, svc_monitor) occur between 02:00 and 05:00 UTC and use public‑key authentication to start backup.service. These events match the expected schedule and show no anoma |
| Q26 | - | gemini | 1 | 0 | Priya did not log in from the UK in the provided evidence. Instead, user priya successfully authenticated via VPN from an Indian IP address (IN), while UK logins in the logs were performed by other users such as grace an |

## RQ2 · Latency overhead of integrity verification

| stage | median ms | p95 ms |
|---|---|---|
| retrieve_ms | 3.08 | 5.57 |
| verify_ms_with_integrity | 8.07 | 12.89 |
| verify_ms_without_integrity | 0.12 | 0.19 |
| total_ms_no_llm_with_integrity | 63.63 | 93.61 |
| total_ms_no_llm_without_integrity | 4.79 | 7.42 |
| llm_ms | 25765.56 | 54943.69 |

Verification = **0.03%** of median end-to-end latency.

_retrieve_ms uses cached query embeddings; a first-time question adds one Gemini embedding call (network). llm_ms includes free-tier rate-limit waits and Groq→Gemini fallbacks._


### Scaling (Rust core, synthetic ledgers)

| n_records | n_batches | seal_ms | seal_records_per_s | verify_chain_ms | verify_full_ms | verify_5_chunks_ms_avg |
|---|---|---|---|---|---|---|
| 10000 | 40 | 74.801 | 133687.323 | 1.517 | 59.570 | 8.727 |
| 100000 | 391 | 783.482 | 127635.355 | 13.499 | 595.109 | 20.585 |

![latency](latency.png)

## Integrity · Tamper detection (100% detected)

Target: brute-force break-in record `R0001352` in chunk `B0005-C03`.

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
