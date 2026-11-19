"""Ledger-wide statistics over VERIFIED records only (the "analytics tool" of the pipeline).

Why: RAG shows the LLM ~5 chunks (~100 log lines). Questions like "who are the top attackers?" or
"did anyone log in from two countries?" need counts over the *whole* log, which no top-k retrieval can
provide. So, before generation, we run a few fixed SQL aggregations over every record whose batch passed
full cryptographic verification (Merkle root + chain + signature), and hand the results to the LLM as an
extra evidence block. Every row carries example record IDs, so the LLM can cite them and the citation
checker can validate them. Tampered batches are excluded, so the statistics are as trustworthy as the
evidence chunks.

Which statistics are computed is decided by simple keyword routing on the question (no LLM call).
"""
from __future__ import annotations

import re
import sqlite3
import time
from datetime import datetime

from trustlog import config, core

FAIL_TYPES = ("login_failure", "auth_failure", "invalid_user")
EXPECTED_COUNTRIES = {"IN", "US", "GB", "DE", "LAN"}

ROUTES = {
    "failures": r"brute|guess|password|fail|attempt|spray|many (different )?(employee )?accounts|invalid|non-?existent|username|hammer|authenticat",
    "success": r"success|logged in|got in|get in|compromis|breach|accessed|takeover|take over",
    "travel": r"travel|countr|geograph|foreign|abroad|location|far apart|unexpected",
    "breakin": r"break-?in|reverse|dns|spoof",
    "scan": r"scan|port|probe|probing|recon|sweep",
    "egress": r"exfil|upload|transfer|outbound|outside the company|gigabyte|\bgb\b|large amounts?|bytes|data (leav|theft|out)",
    "privilege": r"root|privilege|sudo|escalat|unusual hour|off-?hours|late-?night|night|admin|shadow|new (privileged )?account",
    "ftp": r"\bftp\b",
}
OVERVIEW = r"suspicious|attack|threat|incident|unusual|anomal|summar|overview|anything wrong|security posture"


def route(question: str) -> list[str]:
    q = question.lower()
    cats = [c for c, rx in ROUTES.items() if re.search(rx, q)]
    if not cats and re.search(OVERVIEW, q):
        cats = ["failures", "success", "travel", "scan", "egress", "privilege"]
    return cats


def _verified_batches() -> tuple[list[int], int]:
    rep = core.verify_all(contents=True)
    ok = [b["batch_id"] for b in rep["batches"] if b["chain_status"] == "OK" and b["content_status"] == "VERIFIED"]
    return ok, len(rep["batches"])


def _fmt_ip(ip, cc):
    return f"{ip}/{cc}" if cc and cc not in ("??",) else str(ip)


def _ex(*ids) -> str:
    ids = [i for i in dict.fromkeys(ids) if i]
    return "e.g. " + ", ".join(ids[:3]) if ids else ""


def compute(question: str, top: int = 6) -> dict | None:
    """Return {"categories", "text", "record_ids", "n_batches", "n_records", "t_ms"} or None if not routed."""
    cats = route(question)
    if not cats:
        return None
    from trustlog import anchor
    if anchor.cached_verify()["status"] == "ANCHOR_MISMATCH":
        return None  # history was rewritten after an external timestamp: no batch can be trusted
    t0 = time.perf_counter()
    ok, n_total = _verified_batches()
    if not ok:
        return None
    c = sqlite3.connect(f"file:{config.DB_PATH}?mode=ro", uri=True)
    c.row_factory = sqlite3.Row
    c.execute("CREATE TEMP TABLE vb(batch_id INTEGER PRIMARY KEY)")
    c.executemany("INSERT INTO vb VALUES (?)", [(b,) for b in ok])
    V = "batch_id IN (SELECT batch_id FROM vb)"
    ft = ",".join(f"'{t}'" for t in FAIL_TYPES)
    n_records = c.execute(f"SELECT COUNT(*) FROM records WHERE {V}").fetchone()[0]
    lines: list[str] = []
    cited: list[str] = []

    def add(title: str, rows: list[str]):
        if rows:
            lines.append(f"## {title}")
            lines.extend(rows)

    def cite(*ids):
        cited.extend(i for i in ids if i)
        return _ex(*ids)

    if "failures" in cats:
        rows = c.execute(f"""
            SELECT src_ip, MAX(src_country) cc, COUNT(*) n, COUNT(DISTINCT user) nu,
                   GROUP_CONCAT(DISTINCT user) users, MIN(ts) t0, MAX(ts) t1, MIN(record_id) r0, MAX(record_id) r1
            FROM records WHERE {V} AND event_type IN ({ft}) AND src_ip IS NOT NULL
            GROUP BY src_ip ORDER BY n DESC LIMIT ?""", (top,)).fetchall()
        add("Top sources of failed / invalid logins", [
            f"- {_fmt_ip(r['src_ip'], r['cc'])}: {r['n']} failures against {r['nu']} account(s) "
            f"[{', '.join((r['users'] or '').split(',')[:5])}{', …' if (r['nu'] or 0) > 5 else ''}] "
            f"between {r['t0']} and {r['t1']} ({cite(r['r0'], r['r1'])})" for r in rows])
        rows = c.execute(f"""
            SELECT user, COUNT(*) n, COUNT(DISTINCT src_ip) ns, MIN(record_id) r0, MAX(record_id) r1
            FROM records WHERE {V} AND event_type IN ({ft}) AND user IS NOT NULL
            GROUP BY user ORDER BY n DESC LIMIT ?""", (top,)).fetchall()
        add("Most targeted accounts", [f"- {r['user']}: {r['n']} failures from {r['ns']} source(s) ({cite(r['r0'], r['r1'])})"
                                        for r in rows])

    if "failures" in cats or "success" in cats:
        # successes preceded by >=3 failures from the same source within the previous 30 minutes
        import bisect
        fails: dict[str, list[tuple[str, str]]] = {}
        for r in c.execute(f"SELECT src_ip, ts, record_id FROM records WHERE {V} AND event_type IN ({ft}) "
                           "AND src_ip IS NOT NULL ORDER BY ts"):
            fails.setdefault(r[0], []).append((r[1], r[2]))
        hits = {}
        for r in c.execute(f"SELECT record_id, ts, user, src_ip, src_country FROM records WHERE {V} "
                           "AND event_type='login_success' AND src_ip IS NOT NULL ORDER BY ts"):
            fl = fails.get(r[3])
            if not fl:
                continue
            t_end = r[1]
            t_start = (datetime.fromisoformat(t_end.replace("Z", "+00:00")).timestamp() - 1800)
            t_start = datetime.utcfromtimestamp(t_start).strftime("%Y-%m-%dT%H:%M:%SZ")
            lo, hi = bisect.bisect_left(fl, (t_start, "")), bisect.bisect_right(fl, (t_end, "~"))
            n = hi - lo
            if n >= 3 and n > hits.get((r[2], r[3]), (0,))[0]:
                hits[(r[2], r[3])] = (n, r, fl[hi - 1][1])
        rows = sorted(hits.values(), key=lambda x: -x[0])[:top]
        add("Successful logins preceded by 3+ failures from the same source within 30 minutes (possible compromise)", [
            f"- {r[2]} logged in from {_fmt_ip(r[3], r[4])} at {r[1]} after {n} failure(s) from that source "
            f"({cite(r[0], last)})" for n, r, last in rows] or ["- none found"])

    if "success" in cats:
        total, users = c.execute(f"SELECT COUNT(*), COUNT(DISTINCT user) FROM records WHERE {V} AND event_type='login_success'").fetchone()
        rows = c.execute(f"""SELECT record_id rid, ts, user, src_ip, src_country cc FROM records
                             WHERE {V} AND event_type='login_success' ORDER BY ts""").fetchall()
        unusual = [r for r in rows if (r["cc"] and r["cc"] not in EXPECTED_COUNTRIES and r["cc"] != "??")
                   or (int(r["ts"][11:13]) < 6 and not (r["user"] or "").startswith("svc_"))]
        show = rows if total <= top else unusual[:top]
        add(f"Successful logins: {total} in total by {users} account(s)" + ("" if total <= top else "; unusual ones (unexpected country or 00-06 UTC):"),
            [f"- {r['user']} from {_fmt_ip(r['src_ip'], r['cc'])} at {r['ts']} ({cite(r['rid'])})" for r in show]
            or ["- none unusual"])

    if "travel" in cats:
        rows = c.execute(f"""SELECT record_id rid, ts, user, src_ip, src_country cc FROM records
                             WHERE {V} AND event_type='login_success' AND user IS NOT NULL
                               AND src_country IS NOT NULL AND src_country NOT IN ('LAN','??') ORDER BY user, ts""").fetchall()
        out, prev = [], {}
        for r in rows:
            p = prev.get(r["user"])
            if p and p["cc"] != r["cc"]:
                gap = (datetime.fromisoformat(r["ts"].replace("Z", "+00:00")) -
                       datetime.fromisoformat(p["ts"].replace("Z", "+00:00"))).total_seconds() / 60
                if gap <= 360:
                    out.append(f"- {r['user']}: {p['cc']} ({p['src_ip']}, {p['ts']}) -> {r['cc']} ({r['src_ip']}, {r['ts']}) "
                               f"only {gap:.0f} min apart ({cite(p['rid'], r['rid'])})")
            prev[r["user"]] = r
        foreign = c.execute(f"""SELECT user, src_country cc, COUNT(*) n, MIN(record_id) r0 FROM records
                                WHERE {V} AND event_type='login_success' AND src_country IS NOT NULL
                                  AND src_country NOT IN ('LAN','??','IN','US','GB','DE') GROUP BY user, cc LIMIT ?""", (top,)).fetchall()
        add("Same account logging in from different countries within 6 hours (impossible-travel candidates)", out[:top] or ["- none found"])
        add("Successful logins from outside the expected countries (IN, US, GB, DE)",
            [f"- {r['user']} from {r['cc']}: {r['n']} login(s) ({cite(r['r0'])})" for r in foreign])

    if "breakin" in cats:
        rows = c.execute(f"""SELECT src_ip, COUNT(*) n, MIN(record_id) r0, MAX(record_id) r1 FROM records
                             WHERE {V} AND event_type='breakin_warning' GROUP BY src_ip ORDER BY n DESC LIMIT ?""", (top,)).fetchall()
        add("Hosts flagged by sshd as POSSIBLE BREAK-IN ATTEMPT (reverse-DNS mismatch)",
            [f"- {r['src_ip']}: {r['n']} warning(s) ({cite(r['r0'], r['r1'])})" for r in rows])

    if "scan" in cats:
        rows = c.execute(f"""SELECT src_ip, MAX(src_country) cc, COUNT(DISTINCT dst_port) np, COUNT(*) n,
                                    SUM(event_type='conn_deny') nd, MIN(ts) t0, MAX(ts) t1, MIN(record_id) r0, MAX(record_id) r1
                             FROM records WHERE {V} AND event_type IN ('conn_deny','conn_allow') AND src_ip NOT LIKE '10.%'
                             GROUP BY src_ip HAVING np >= 5 ORDER BY np DESC LIMIT ?""", (top,)).fetchall()
        add("External sources probing many destination ports", [
            f"- {_fmt_ip(r['src_ip'], r['cc'])}: {r['np']} distinct ports, {r['n']} connections ({r['nd']} dropped) "
            f"between {r['t0']} and {r['t1']} ({cite(r['r0'], r['r1'])})" for r in rows])

    if "egress" in cats:
        rows = c.execute(f"""SELECT src_ip, dst_ip, MAX(dst_country) cc, SUM(bytes_out) b, COUNT(*) n, MIN(ts) t0, MAX(ts) t1,
                                    MIN(record_id) r0, MAX(record_id) r1,
                                    (SELECT COUNT(DISTINCT r2.src_ip) FROM records r2 WHERE r2.{V} AND r2.dst_ip = r.dst_ip) nsrc
                             FROM records r WHERE {V} AND event_type='conn_allow' AND src_ip LIKE '10.%' AND bytes_out IS NOT NULL
                             GROUP BY src_ip, dst_ip ORDER BY b DESC LIMIT ?""", (top,)).fetchall()
        add("Largest outbound transfers (internal host -> external destination)", [
            f"- {r['src_ip']} -> {_fmt_ip(r['dst_ip'], r['cc'])}: {r['b'] / 1e6:.0f} MB in {r['n']} connection(s) "
            f"between {r['t0']} and {r['t1']}; destination contacted by {r['nsrc']} internal host(s) in total ({cite(r['r0'], r['r1'])})"
            for r in rows])

    if "privilege" in cats:
        rows = c.execute(f"""SELECT record_id rid, ts, user, message FROM records WHERE {V}
                             AND ((event_type='sudo' AND severity='high') OR (event_type='su_session' AND user='root'))
                             ORDER BY ts LIMIT ?""", (top,)).fetchall()
        add("Sensitive root commands / root sessions", [f"- {r['user']} at {r['ts']}: {r['message'][:110]} ({cite(r['rid'])})" for r in rows])
        rows = c.execute(f"""SELECT record_id rid, ts, user, src_ip, src_country cc, event_type FROM records WHERE {V}
                             AND event_type IN ('login_success','sudo') AND CAST(substr(ts,12,2) AS INTEGER) < 6
                             AND (user IS NULL OR user NOT LIKE 'svc\\_%' ESCAPE '\\') ORDER BY ts LIMIT ?""", (top,)).fetchall()
        add("Off-hours (00:00-06:00 UTC) logins and sudo by non-service accounts", [
            f"- {r['user']} {r['event_type']} at {r['ts']}" + (f" from {_fmt_ip(r['src_ip'], r['cc'])}" if r["src_ip"] else "")
            + f" ({cite(r['rid'])})" for r in rows])

    if "ftp" in cats:
        rows = c.execute(f"""SELECT src_ip, MAX(src_country) cc, COUNT(*) n, MIN(ts) t0, MAX(ts) t1, MIN(record_id) r0, MAX(record_id) r1
                             FROM records WHERE {V} AND event_type='ftp_connection' GROUP BY src_ip ORDER BY n DESC LIMIT ?""",
                         (top,)).fetchall()
        add("Most frequent FTP clients", [f"- {_fmt_ip(r['src_ip'], r['cc'])}: {r['n']} connections between {r['t0']} and {r['t1']} "
                                          f"({cite(r['r0'], r['r1'])})" for r in rows])
    c.close()
    if not lines:
        return None
    n_bad = n_total - len(ok)
    header = (f"Exact aggregates over ALL {n_records} records in the {len(ok)} batches that passed verification"
              + (f" ({n_bad} tampered batch(es) excluded)" if n_bad else "") + ".")
    return {"categories": cats, "text": header + "\n" + "\n".join(lines), "record_ids": list(dict.fromkeys(cited)),
            "n_batches": len(ok), "n_records": n_records, "t_ms": (time.perf_counter() - t0) * 1000}
