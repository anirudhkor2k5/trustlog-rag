"""Validation on REAL logs (no labels): silver-standard ground truth derived from the parsed records.

For each analyst question we compute the set of records/IPs/users that *should* support the answer
(e.g. brute force = sources with >=10 failed/invalid login events), then measure
  * retrieval: does the top-5 contain supporting evidence (keyword vs BM25 vs dense vs hybrid)?
  * answer:    are the IPs/users the LLM names actually in the silver set (precision), does it name any (hit)?
  * citations: are all cited record IDs present in the verified evidence?
"""
from __future__ import annotations

import json
import re
import sqlite3

from trustlog import config, embeddings, retrieval

FAIL_TYPES = ("login_failure", "auth_failure", "invalid_user")
IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")

QUESTIONS = [
    {"qid": "R1", "kind": "bruteforce", "question": "Which IP addresses are trying to brute-force logins, and which accounts are they targeting?"},
    {"qid": "R2", "kind": "success", "question": "Were there any successful logins, and could any of them be an attacker who got in?"},
    {"qid": "R3", "kind": "breakin", "question": "Which hosts did sshd flag as a possible break-in attempt because of reverse DNS problems?"},
    {"qid": "R4", "kind": "invalid", "question": "Which non-existent usernames are attackers trying to log in with?"},
    {"qid": "R5", "kind": "ftp", "question": "Is anyone hammering the FTP service with repeated connections?"},
    {"qid": "R6", "kind": "root", "question": "Is anyone repeatedly failing to authenticate as root?"},
]


def _db():
    return sqlite3.connect(f"file:{config.PRISTINE_DB}?mode=ro", uri=True)


def silver(kind: str) -> dict:
    """Return {'records': set, 'ips': set, 'users': set} supporting the given question kind."""
    q = ",".join("?" * len(FAIL_TYPES))
    with _db() as c:
        if kind == "bruteforce":
            ips = {r[0] for r in c.execute(
                f"SELECT src_ip FROM records WHERE event_type IN ({q}) AND src_ip IS NOT NULL GROUP BY src_ip HAVING COUNT(*)>=10",
                FAIL_TYPES)}
            rows = [r for r in c.execute(f"SELECT record_id, src_ip, user FROM records WHERE event_type IN ({q})", FAIL_TYPES) if r[1] in ips]
        elif kind == "success":
            rows = list(c.execute("SELECT record_id, src_ip, user FROM records WHERE event_type='login_success'"))
        elif kind == "breakin":
            rows = list(c.execute("SELECT record_id, src_ip, user FROM records WHERE event_type='breakin_warning'"))
        elif kind == "invalid":
            rows = list(c.execute("SELECT record_id, src_ip, user FROM records WHERE event_type='invalid_user' "
                                  "OR (event_type='login_failure' AND message LIKE '%invalid user%')"))
        elif kind == "ftp":
            ips = {r[0] for r in c.execute("SELECT src_ip FROM records WHERE event_type='ftp_connection' GROUP BY src_ip HAVING COUNT(*)>=10")}
            rows = [r for r in c.execute("SELECT record_id, src_ip, user FROM records WHERE event_type='ftp_connection'") if r[1] in ips]
        elif kind == "root":
            rows = list(c.execute(f"SELECT record_id, src_ip, user FROM records WHERE event_type IN ({q}) AND user='root'", FAIL_TYPES))
        else:
            rows = []
    return {"records": {r[0] for r in rows}, "ips": {r[1] for r in rows if r[1]}, "users": {r[2] for r in rows if r[2]}}


def _chunk_records() -> dict[str, set[str]]:
    from trustlog import index
    rid = re.compile(r"\bR\d{7}\b")
    return {c["chunk_id"]: set(rid.findall(c["text"])) for c in index.load_corpus()}


def run(use_llm: bool = True) -> dict:
    from trustlog.pipeline import ask
    chunks = _chunk_records()
    from trustlog import llm
    names = ["keyword", "bm25"] + (["dense", "hybrid"] if embeddings.available() else [])
    if llm.providers():
        names += ["bm25+qe"] + (["hybrid+qe"] if embeddings.available() else [])
    rows = []
    for q in QUESTIONS:
        sv = silver(q["kind"])
        if not sv["records"]:
            continue
        rel = {cid for cid, recs in chunks.items() if recs & sv["records"]}
        row = {"qid": q["qid"], "kind": q["kind"], "question": q["question"], "silver_records": len(sv["records"]),
               "silver_ips": len(sv["ips"]), "relevant_chunks": len(rel)}
        for name in list(names):
            try:
                top = [h.chunk_id for h in retrieval.search(name, q["question"], 5)]
            except embeddings.EmbeddingUnavailable:
                print(f"  ! {name}: embeddings unavailable, dropping this retriever")
                names.remove(name)
                for r in rows:
                    r.pop(f"{name}_hit@5", None), r.pop(f"{name}_p@5", None)
                continue
            row[f"{name}_hit@5"] = float(any(c in rel for c in top))
            row[f"{name}_p@5"] = sum(c in rel for c in top) / 5
        if use_llm:
            s = ask(q["question"], retriever="hybrid" if embeddings.available() else "bm25")
            ans = s["answer"] or {}
            blob = json.dumps(ans)
            ips = set(IP_RE.findall(blob))
            users = {u for f in ans.get("findings", []) for u in f.get("users", [])}
            row.update({
                "provider": (s["llm"] or {}).get("provider"), "llm_error": s.get("llm_error"),
                "summary": ans.get("summary", ""),
                "answer_ips": sorted(ips), "ip_precision": (len(ips & sv["ips"]) / len(ips)) if ips else None,
                "names_silver_ip": bool(ips & sv["ips"]) if sv["ips"] else None,
                "user_precision": (len(users & sv["users"]) / len(users)) if (users and sv["users"]) else None,
                "cited": len(s["citations"]["cited"]), "invalid_citations": len(s["citations"]["invalid"]),
                "cites_silver_evidence": bool(set(s["citations"]["valid"]) & sv["records"]),
                "verified_chunks": sum(e["status"] == "VERIFIED" for e in s["evidence"]),
                "quarantined": len(s["quarantined"]),
            })
        rows.append(row)
        print(f"  {q['qid']} {q['kind']:<10} silver={row['silver_records']:<4} "
              + " ".join(f"{n}={row[f'{n}_hit@5']:.0f}" for n in names)
              + (f" | ip_prec={row.get('ip_precision')} cites_silver={row.get('cites_silver_evidence')} invalid={row.get('invalid_citations')}" if use_llm else ""))

    def mean(k):
        v = [r[k] for r in rows if r.get(k) is not None]
        return sum(v) / len(v) if v else None

    summary = {f"{n}_hit@5": mean(f"{n}_hit@5") for n in names} | {f"{n}_p@5": mean(f"{n}_p@5") for n in names}
    if use_llm:
        summary |= {"ip_precision": mean("ip_precision"), "names_silver_ip": mean("names_silver_ip"),
                    "user_precision": mean("user_precision"), "cites_silver_evidence": mean("cites_silver_evidence"),
                    "invalid_citations": sum(r.get("invalid_citations", 0) for r in rows),
                    "citations": sum(r.get("cited", 0) for r in rows)}
    res = {"dataset": config.DATASET, "retrievers": names, "summary": summary, "rows": rows}
    (config.RESULTS_DIR / "real.json").write_text(json.dumps(res, indent=2))
    print(json.dumps(summary, indent=2))
    return res


def report_section(res: dict) -> list[str]:
    s, names = res["summary"], res["retrievers"]
    out = ["## Real-log validation (silver-standard ground truth derived from parsed records)\n",
           "| retriever | hit@5 | p@5 |", "|---|---|---|"]
    out += [f"| {n} | {s[f'{n}_hit@5']:.2f} | {s[f'{n}_p@5']:.2f} |" for n in names]
    if "ip_precision" in s:
        f = lambda v: "—" if v is None else (f"{v:.2f}" if isinstance(v, float) else str(v))  # noqa: E731
        out += ["", "| answer metric | value |", "|---|---|",
                f"| IPs named by the LLM that are truly involved (precision) | {f(s['ip_precision'])} |",
                f"| questions where the LLM named a truly involved IP | {f(s['names_silver_ip'])} |",
                f"| usernames named that are truly involved (precision) | {f(s['user_precision'])} |",
                f"| answers citing supporting records | {f(s['cites_silver_evidence'])} |",
                f"| hallucinated citations | {s['invalid_citations']} / {s['citations']} |", "",
                "| qid | question | silver records | answer IPs | summary |", "|---|---|---|---|---|"]
        out += [f"| {r['qid']} | {r['question']} | {r['silver_records']} | {', '.join(r.get('answer_ips', [])[:4])} | "
                f"{(r.get('summary') or r.get('llm_error') or '').replace('|', '/')[:200]} |" for r in res["rows"]]
    out.append("")
    return out
