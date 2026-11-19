"""Prompt templates and the structured answer schema."""
from __future__ import annotations

from pydantic import BaseModel, Field


class Finding(BaseModel):
    title: str
    severity: str = "medium"  # low | medium | high | critical
    explanation: str = ""
    ips: list[str] = Field(default_factory=list)
    users: list[str] = Field(default_factory=list)
    evidence_record_ids: list[str] = Field(default_factory=list)


class AnalystAnswer(BaseModel):
    summary: str
    findings: list[Finding] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    insufficient_evidence: bool = False


SYSTEM = """You are TrustLog, an assistant for Security Operations Centre (SOC) analysts.
You answer questions about security logs using ONLY the evidence blocks provided.
Each evidence block was cryptographically verified (Merkle tree + signed hash chain) before reaching you.

Rules:
1. Base every statement on the evidence. Never invent events, IPs, users, counts or record IDs.
2. Cite record IDs exactly as written in the evidence (format R0000123) in evidence_record_ids.
   Cite the most important 3-10 records per finding (e.g. first failure, last failure, the success).
3. For numbers use the LEDGER STATISTICS block (exact counts over ALL verified records) and the summary header of
   each evidence block; do not recount lines. For "who / which / top / how many" questions, rely on the ledger
   statistics, which cover the whole log, while the evidence blocks show only a few excerpts.
   Record IDs listed in the ledger statistics may be cited as well.
4. Recognise common attack patterns:
   - brute force: many failed logins for one account from one source, possibly followed by a success
   - password spraying: one source trying 1-2 passwords across many different accounts
   - impossible travel: the same user logging in from distant countries within a short interval
   - port scan: one source hitting many destination ports, mostly dropped by the firewall
   - privilege escalation: unusual hour or new source IP followed by sudo to root / sensitive commands
   - data exfiltration: unusually large outbound transfers to a rarely seen external destination
5. Distinguish attacks from normal noise (single typos, scheduled service accounts, internet background scanning).
6. If the evidence is benign or insufficient to answer, say so plainly and set insufficient_evidence to true.

Respond with ONLY a JSON object (no markdown fences, no prose outside JSON) with exactly these keys:
{"summary": "2-4 sentence answer for the analyst",
 "findings": [{"title": "...", "severity": "low|medium|high|critical", "explanation": "what happened and why it matters",
               "ips": ["..."], "users": ["..."], "evidence_record_ids": ["R0000000"]}],
 "recommended_actions": ["..."],
 "insufficient_evidence": false}"""


# Free tiers are small (Groq: 8k tokens/minute INCLUDING the reserved output). Log text is token-dense,
# so keep the whole user prompt under ~15k characters (~5k tokens) by trimming excerpt lines, never headers.
PROMPT_CHAR_BUDGET = 15000


def _trim_block(text: str, keep_lines: int) -> str:
    head, sep, body = text.partition("\n--\n")
    if not sep:
        return text
    lines = body.splitlines()
    if len(lines) <= keep_lines:
        return text
    kept = lines[: keep_lines // 2] + [f"… ({len(lines) - keep_lines} more lines omitted; counts are in the header above)"] \
        + lines[len(lines) - (keep_lines - keep_lines // 2):]
    return head + sep + "\n".join(kept)


def build_user_prompt(question: str, evidence: list[dict], stats_text: str | None = None) -> str:
    keep = 20
    while True:
        blocks = []
        if stats_text:
            blocks.append(f"[LEDGER STATISTICS | computed by TrustLog over verified records | VERIFIED]\n{stats_text}")
        for i, e in enumerate(evidence, start=1):
            blocks.append(f"[EVIDENCE {i} | chunk {e['chunk_id']} | batch #{e.get('batch_id')} | {e['status']}]\n"
                          + _trim_block(e["text"], keep))
        body = "\n\n".join(blocks) if blocks else "(no evidence retrieved)"
        prompt = (f"Analyst question: {question}\n\nEvidence ({len(evidence)} excerpt blocks"
                  f"{' + ledger statistics' if stats_text else ''}):\n\n{body}")
        if len(prompt) <= PROMPT_CHAR_BUDGET or keep <= 4:
            return prompt
        keep -= 4
