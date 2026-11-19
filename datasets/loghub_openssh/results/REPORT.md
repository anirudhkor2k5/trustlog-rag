# TrustLog RAG — Evaluation Results · Real · OpenSSH server

_Generated 2026-11-17 23:34_

## Real-log validation (silver-standard ground truth derived from parsed records)

| retriever | hit@5 | p@5 |
|---|---|---|
| keyword | 0.60 | 0.60 |
| bm25 | 0.60 | 0.60 |
| dense | 1.00 | 0.84 |
| hybrid | 1.00 | 0.84 |
| bm25+qe | 1.00 | 0.84 |
| hybrid+qe | 1.00 | 0.84 |

| answer metric | value |
|---|---|
| IPs named by the LLM that are truly involved (precision) | 0.97 |
| questions where the LLM named a truly involved IP | 1.00 |
| usernames named that are truly involved (precision) | 0.98 |
| answers citing supporting records | 1.00 |
| hallucinated citations | 0 / 50 |

| qid | question | silver records | answer IPs | summary |
|---|---|---|---|---|
| R1 | Which IP addresses are trying to brute-force logins, and which accounts are they targeting? | 1060 | 103.99.0.122, 112.95.230.3, 183.62.140.253, 185.190.58.151 | Multiple external IP addresses are conducting brute-force and password spraying attacks against SSH services, primarily targeting administrative and service accounts such as root, admin, support, and  |
| R2 | Were there any successful logins, and could any of them be an attacker who got in? | 1 | 119.137.62.142 | There was exactly one successful login in the verified logs, performed by user fztu from IP 119.137.62.142. No evidence shows preceding failed attempts from that source, so it does not match a comprom |
| R3 | Which hosts did sshd flag as a possible break-in attempt because of reverse DNS problems? | 85 | 173.234.31.186, 187.141.143.180, 191.210.223.172, 195.154.37.122 | Based on the verified logs and ledger statistics, sshd flagged four source hosts as a possible break-in attempt due to reverse DNS mismatch problems: 187.141.143.180 (80 warnings), 195.154.37.122 (2 w |
| R4 | Which non-existent usernames are attackers trying to log in with? | 250 | 103.207.39.212, 103.99.0.122, 183.136.162.51, 185.190.58.151 | Attackers are probing for a variety of usernames that do not exist on the LabSZ host, indicating credential‑guessing activity. |
| R6 | Is anyone repeatedly failing to authenticate as root? | 741 | 103.99.0.122, 112.95.230.3, 183.62.140.253, 187.141.143.180 | Yes, multiple external sources are repeatedly failing to authenticate as the root user. The ledger statistics show 741 failures targeting the root account from 11 different source IPs. |

## RQ2 · Latency overhead of integrity verification

| stage | median ms | p95 ms |
|---|---|---|
| retrieve_ms | 1.95 | 4.80 |
| verify_ms_with_integrity | 5.33 | 7.99 |
| verify_ms_without_integrity | 0.13 | 0.15 |
| total_ms_no_llm_with_integrity | 21.23 | 32.25 |
| total_ms_no_llm_without_integrity | 3.17 | 4.32 |
| llm_ms | 25518.73 | 54943.69 |

Verification = **0.02%** of median end-to-end latency.

_retrieve_ms uses cached query embeddings; a first-time question adds one Gemini embedding call (network). llm_ms includes free-tier rate-limit waits and Groq→Gemini fallbacks._


![latency](latency.png)

## Integrity · Tamper detection (100% detected)

Target: brute-force break-in record `R0000956` in chunk `B0003-C09`.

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
