from datetime import date, datetime, time as dtime, timezone

import streamlit as st

import ui
from trustlog import config, core, retrieval
from trustlog.pipeline import ask

st.caption("Retrieve evidence → verify it cryptographically → explain it with an LLM → check every citation.")

RETRIEVER_LABELS = {"hybrid": "Hybrid", "dense": "Semantic", "bm25": "BM25", "keyword": "Keyword"}


def _use_example() -> None:
    if st.session_state.get("example"):
        st.session_state["question"] = st.session_state["example"]


st.selectbox("Try an example", ui.sample_questions(), index=None, key="example",
             placeholder="Pick an example question…", on_change=_use_example)

lo, hi = ui.time_bounds()
d_lo, d_hi = date.fromisoformat(lo[:10]), date.fromisoformat(hi[:10])

with st.form("ask_form", border=True):
    question = st.text_input("Question", key="question",
                             placeholder="e.g. Is anyone trying to guess passwords on the SSH server?")
    c1, c2 = st.columns([3, 2], vertical_alignment="bottom")
    retr = c1.segmented_control("Retriever", retrieval.RETRIEVERS, default="hybrid",
                                format_func=RETRIEVER_LABELS.get, key="retriever",
                                help="Hybrid = semantic + BM25 fused with reciprocal rank fusion. Keyword = SIEM-style baseline.")
    k = c2.slider("Evidence chunks", 2, 10, config.TOP_K, key="k")
    with st.container(horizontal=True):
        verify = st.toggle("Verify integrity", value=True, key="verify")
        use_llm = st.toggle("LLM explanation", value=True, key="use_llm")
    with st.expander("Date range filter", icon=":material/date_range:"):
        use_dates = st.toggle("Only search this date range", value=False, key="use_dates")
        dates = st.date_input("Date range", value=(d_lo, d_hi), min_value=d_lo, max_value=d_hi, key="dates")
    submitted = st.form_submit_button("Ask", icon=":material/send:", type="primary")

if submitted:
    if not question.strip():
        st.toast("Type a question first.", icon=":material/edit:")
    else:
        d_from = d_to = None
        if use_dates and isinstance(dates, tuple) and len(dates) == 2:
            d_from = datetime.combine(dates[0], dtime.min, timezone.utc)
            d_to = datetime.combine(dates[1], dtime.max, timezone.utc)
        with st.spinner("Retrieving, verifying and reasoning…"):
            st.session_state["result"] = ask(question, retriever=retr or "hybrid", k=k, verify=verify,
                                             use_llm=use_llm, date_from=d_from, date_to=d_to)

s = st.session_state.get("result")
if not s:
    st.stop()

ev, qu = s["evidence"], s["quarantined"]
n = len(ev) + len(qu)
v = s.get("verification")

# ---------------------------------------------------------------- trust banner
if v is None:
    st.warning(f"{n} chunks were used straight from the search index without integrity checks.",
               title="Integrity verification was off", icon=":material/gpp_maybe:")
elif n == 0:
    st.info("No evidence matched this question.", icon=":material/search_off:")
else:
    n_ok = sum(e["status"] == "VERIFIED" for e in ev)
    n_poisoned = sum(e["status"] == "INDEX_POISONED" for e in ev)
    detail = (f"{n_ok} of {n} evidence chunks verified against the signed ledger "
              f"(head #{v['head_batch']}, key `{v['key_id']}`, witness {v['witness_status'].lower()}).")
    if qu or not v["chain_ok"]:
        extra = f" {len(qu)} chunk(s) failed verification and were withheld from the LLM." if qu else ""
        if not v["chain_ok"]:
            extra += f" Ledger: {v['witness_detail']}" if v["witness_status"] != "OK" else " The ledger chain is broken."
        st.error(detail + extra, title="Tampered evidence detected", icon=":material/gpp_bad:")
    elif n_poisoned:
        st.warning(detail + f" {n_poisoned} search-index entr{'y' if n_poisoned == 1 else 'ies'} did not match the sealed "
                   "evidence, so the LLM was given the sealed text instead.",
                   title="Search index out of sync with the ledger", icon=":material/sync_problem:")
    else:
        st.success(detail, title="Evidence verified", icon=":material/verified_user:")

if s.get("retrieval_note"):
    st.info(s["retrieval_note"], icon=":material/travel_explore:")
if s.get("expansion"):
    st.caption(":material/manage_search: Keyword search also used: " + ", ".join(f"`{k}`" for k in s["expansion"]))

t = s["timings"]
llm_info = s.get("llm") or {}
with st.container(horizontal=True):
    st.metric("Retrieve", f"{t.get('retrieve_ms', 0):.0f} ms", border=True)
    st.metric("Verify", f"{t.get('verify_ms', 0) + t.get('stats_ms', 0):.0f} ms", border=True,
              help="Verifying retrieved chunks plus computing ledger statistics over every verified batch.")
    st.metric("LLM", f"{t['llm_ms'] / 1000:.1f} s" if t.get("llm_ms") else "—", border=True)
    st.metric("Total", f"{t['total_ms'] / 1000:.2f} s", border=True)
    st.metric("Model", (llm_info.get("provider") or "—") + (" · cached" if llm_info.get("cache_hit") else ""), border=True)

# ---------------------------------------------------------------- answer
a = s.get("answer")
if s.get("llm_error"):
    st.info(s["llm_error"], icon=":material/smart_toy:")
if a:
    st.subheader("Answer", icon=":material/psychology:")
    with st.container(border=True):
        st.markdown(a["summary"])
        if a.get("insufficient_evidence"):
            st.caption("The model reports that the retrieved evidence is insufficient or benign.")
    for i, f in enumerate(a.get("findings", [])):
        with st.container(border=True):
            sev = str(f.get("severity", "")).lower()
            with st.container(horizontal=True, vertical_alignment="center"):
                st.badge(sev.capitalize() or "Finding", color=ui.SEVERITY.get(sev, "gray"), icon=":material/flag:")
                st.markdown(f"**{f['title']}**")
            if f.get("explanation"):
                st.markdown(f["explanation"])
            cites = f.get("evidence_record_ids", [])
            parts = []
            if f.get("ips"):
                parts.append(":material/lan: " + ", ".join(f"`{x}`" for x in f["ips"]))
            if f.get("users"):
                parts.append(":material/person: " + ", ".join(f"`{x}`" for x in f["users"]))
            if cites:
                parts.append(":material/description: " + " ".join(
                    f"`{c}`" if c in s["citations"]["valid"] else f":red[~~{c}~~]" for c in cites))
            if parts:
                st.caption(" · ".join(parts))
    if a.get("recommended_actions"):
        st.markdown("**Recommended actions**\n" + "\n".join(f"- {x}" for x in a["recommended_actions"]))
    cit = s["citations"]
    if cit["invalid"]:
        st.error(", ".join(cit["invalid"]), title="Citations not found in the verified evidence", icon=":material/report:")
    elif cit["cited"]:
        st.caption(f":material/task_alt: All {len(cit['cited'])} cited record IDs exist in the verified evidence.")

# ---------------------------------------------------------------- evidence
st.subheader("Evidence", icon=":material/inventory_2:")
if s.get("stats"):
    stt = s["stats"]
    with st.expander(f"Ledger statistics: exact counts over {stt['n_records']:,} verified records "
                     f"({', '.join(stt['categories'])})", icon=":material/query_stats:"):
        st.caption("Computed by SQL over every batch that passed verification, then given to the LLM so it can answer "
                   "'who / how many / top' questions about the whole log, not just the retrieved excerpts.")
        st.code(stt["text"], language=None, wrap_lines=True)
for e in ev + qu:
    label = f"{e['chunk_id']} · batch #{e.get('batch_id')} · {e.get('source') or ''} — {ui.STATUS.get(e['status'], ('', '', e['status']))[2]}"
    with st.expander(label, icon=ui.status_icon(e["status"])):
        st.markdown(ui.inline_badge(e["status"]) + (f" {e['detail']}" if e.get("detail") else ""))
        if e.get("text"):
            st.code(e["text"], language=None, wrap_lines=True)
        else:
            st.caption("Evidence withheld from the LLM because it failed verification.")

# ---------------------------------------------------------------- proof
if s["citations"]["valid"]:
    st.subheader("Prove a cited record", icon=":material/account_tree:")
    rid = st.selectbox("Record", s["citations"]["valid"], key="proof_record")
    if rid:
        p = core.merkle_proof(rid)
        with st.container(horizontal=True):
            ui.status_badge("VERIFIED" if p["proof_valid"] else "BATCH_TAMPERED")
            st.caption("Merkle inclusion")
            ui.status_badge("OK" if p["header_hash_valid"] else "CHAIN_BROKEN")
            st.caption("Batch header hash")
            ui.status_badge("OK" if p["signature_valid"] else "BAD_SIGNATURE")
            st.caption("Ed25519 signature")
        st.caption(f"Leaf {p['leaf_index']} of {p['tree_size']} in batch #{p['batch_id']} · "
                   f"audit path of {len(p['audit_path'])} hashes to root `{p['merkle_root_sealed'][:16]}…`")
        with st.expander("Full proof (JSON)", icon=":material/data_object:"):
            st.json(p)
