import pandas as pd
import streamlit as st

import ui
from trustlog import core, lab
from trustlog.pipeline import ask

st.caption("Attack the evidence store or the search index, then ask the same question again. "
           "Tampered evidence is detected and never reaches the LLM.")

target, tchunk = ui.default_target()
st.markdown(f"Default target: record `{target}` in chunk `{tchunk}`"
            + (" — the line where the brute-force attacker logs in as `alice`." if ui.groundtruth.has_ground_truth() else "."))

kind = st.selectbox("Attack", list(lab.ATTACKS), format_func=lambda k: lab.ATTACKS[k], key="lab_kind")
c1, c2, c3 = st.columns(3)
rec = c1.text_input("Target record", value=target, key="lab_record")
chk = c2.text_input("Target chunk (T8, T9)", value=tchunk, key="lab_chunk")
nb = c3.number_input("Batches to delete (T7)", 1, 10, 2, key="lab_n")


def _apply() -> None:
    try:
        msg = lab.apply(st.session_state["lab_kind"], record_id=st.session_state["lab_record"],
                        chunk_id=st.session_state["lab_chunk"], n=int(st.session_state["lab_n"]))
        st.session_state["lab_msg"] = msg
        st.toast("Attack applied", icon=":material/bolt:")
    except Exception as e:  # noqa: BLE001
        st.session_state["lab_msg"] = f"Could not apply attack: {e}"
    st.session_state.pop("lab_result", None)
    st.session_state.pop("full_verify", None)


def _reset() -> None:
    st.session_state["lab_msg"] = lab.reset()
    st.session_state.pop("lab_result", None)
    st.session_state.pop("full_verify", None)
    st.toast("Restored the pristine sealed state", icon=":material/restart_alt:")


with st.container(horizontal=True):
    st.button("Apply attack", icon=":material/bolt:", type="primary", on_click=_apply, key="lab_apply")
    st.button("Reset to pristine", icon=":material/restart_alt:", on_click=_reset, key="lab_reset")

tampered = lab.is_tampered()
st.markdown("**Current state** " + (":red-badge[:material/gpp_bad: Tampered]" if tampered
                                    else ":green-badge[:material/verified: Pristine]"))
if st.session_state.get("lab_msg"):
    st.caption(st.session_state["lab_msg"])

st.subheader("Ask with verification", icon=":material/forum:")
q = st.text_input("Demo question", ui.sample_questions()[0], key="lab_q")
call_llm = st.toggle("Also call the LLM", value=False, key="lab_llm",
                     help="Off shows only retrieval and verification, which saves free-tier quota.")
if st.button("Run", icon=":material/play_arrow:", key="lab_run"):
    with st.spinner("Retrieving and verifying…"):
        st.session_state["lab_result"] = ask(q, retriever="hybrid", verify=True, use_llm=call_llm)

s = st.session_state.get("lab_result")
if s:
    v = s["verification"]
    results = s["evidence"] + s["quarantined"]
    # Always check the attacked chunk directly too, so the demo does not depend on retrieval ranking.
    corpus_text = next((c["text"] for c in ui.index.load_corpus() if c["chunk_id"] == chk), None)
    target_res = core.verify_chunks([chk], [corpus_text])["results"][0]
    if target_res["chunk_id"] not in {r["chunk_id"] for r in results}:
        results = [target_res | {"_target": True}] + results

    from trustlog import anchor
    try:
        an = anchor.verify()
    except Exception:  # noqa: BLE001
        an = {"status": "n/a", "detail": ""}
    n_bad = sum(not r["usable"] for r in results)
    n_poison = sum(r["status"] == "INDEX_POISONED" for r in results)
    if v["chain_ok"] and n_bad == 0 and n_poison == 0 and an["status"] != "ANCHOR_MISMATCH":
        st.success("All evidence verified against the signed ledger.", icon=":material/verified_user:")
    else:
        parts = []
        if n_bad:
            parts.append(f"{n_bad} chunk{'s' if n_bad != 1 else ''} failed verification and {'were' if n_bad != 1 else 'was'} withheld from the LLM")
        if n_poison:
            parts.append(f"{n_poison} search-index entr{'ies' if n_poison != 1 else 'y'} did not match the sealed evidence and "
                         f"{'were' if n_poison != 1 else 'was'} replaced with the sealed text")
        if v["witness_status"] != "OK":
            parts.append(v["witness_detail"])
        if an["status"] == "ANCHOR_MISMATCH":
            parts.append("external timestamp anchor: " + an["detail"])
        msg = "; ".join(parts)
        st.error(msg[:1].upper() + msg[1:] + ".", title="Tampering detected", icon=":material/gpp_bad:")

    rows = [{"Chunk": e["chunk_id"] + ("  (attack target)" if e["chunk_id"] == chk else ""),
             "Batch": e.get("batch_id"), "Status": ui.STATUS.get(e["status"], ("", "", e["status"]))[2],
             "Sent to LLM": "Yes (sealed text)" if e["usable"] else "No, quarantined", "Detail": e.get("detail", "")}
            for e in results]
    st.dataframe(pd.DataFrame(rows), hide_index=True, alt="Verification result for each retrieved chunk",
                 column_config={"Detail": st.column_config.TextColumn(width="large")})
    if s.get("answer"):
        st.markdown("**Answer** " + s["answer"]["summary"])

    bad = {r["chunk_id"] for r in results if not r["usable"] or r["status"] == "INDEX_POISONED"}
    if bad:
        with st.expander("What an unprotected RAG pipeline would have fed the LLM", icon=":material/visibility:"):
            st.caption("Without verification, the pipeline trusts whatever the store and the index return:")
            import sqlite3
            from trustlog import config
            for cid in sorted(bad):
                text = next((c["text"] for c in ui.index.load_corpus() if c["chunk_id"] == cid), None)
                st.markdown(f"**{cid}**")
                if text is None:
                    st.caption("Not in the search index.")
                    continue
                if target_res["status"] in ("BATCH_TAMPERED", "BAD_SIGNATURE", "CHAIN_BROKEN") and cid == chk:
                    # show the tampered database rows the unprotected pipeline would read
                    with sqlite3.connect(f"file:{config.DB_PATH}?mode=ro", uri=True) as c:
                        rid = st.session_state.get("lab_record")
                        row = c.execute("SELECT record_id, ts, message FROM records WHERE record_id=?", (rid,)).fetchone()
                    if row:
                        st.code(f"{row[0]} {row[1]} {row[2]}", language=None, wrap_lines=True)
                        st.caption("The altered record as it now sits in the database.")
                        continue
                st.code(text, language=None, wrap_lines=True)
