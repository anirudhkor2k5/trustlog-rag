"""TrustLog RAG — analyst web UI.

Run from the project root:  uv run streamlit run app/streamlit_app.py
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import streamlit as st

import ui
from trustlog import config, core, embeddings, lab, llm

st.set_page_config(page_title="TrustLog RAG", page_icon=":material/shield_lock:", layout="wide")

# ---------------------------------------------------------------- dataset (shared by all pages)
available = config.list_datasets(ready_only=True) or ["synthetic"]
# The active dataset lives in its own (non-widget) key so it survives page navigation.
if st.session_state.get("active_dataset") not in available:
    st.session_state["active_dataset"] = "synthetic" if "synthetic" in available else available[0]
ui.select_dataset(st.session_state["active_dataset"])


def _on_dataset_change() -> None:
    st.session_state["active_dataset"] = st.session_state["dataset_select"]

pages = [
    st.Page("app_pages/ask.py", title="Ask", icon=":material/forum:", default=True,
            help="Ask questions about the logs. Evidence is cryptographically verified before the LLM sees it."),
    st.Page("app_pages/integrity.py", title="Integrity", icon=":material/verified_user:",
            help="The signed hash-chained ledger: verify every batch and inspect Merkle proofs for single records."),
    st.Page("app_pages/tamper_lab.py", title="Tamper lab", icon=":material/science:",
            help="Attack the evidence store or the search index, then watch TrustLog detect and quarantine it."),
    st.Page("app_pages/evaluation.py", title="Evaluation", icon=":material/monitoring:",
            help="Retrieval quality, answer quality, latency overhead and tamper-detection results."),
]
page = st.navigation(pages, position="top")

# ---------------------------------------------------------------- sidebar
with st.sidebar:
    st.subheader("TrustLog RAG", icon=":material/shield_lock:")
    st.caption("Integrity-verified AI assistant for security log analysis")
    st.selectbox("Dataset", available, index=available.index(st.session_state["active_dataset"]), key="dataset_select",
                 on_change=_on_dataset_change, format_func=lambda d: config.DATASET_LABELS.get(d, d),
                 help="Synthetic SOC: 7-day simulated company with 6 labelled attacks. "
                      "Real datasets: public LogHub logs (OpenSSH_2k from a server under attack, Linux_2k from a 2005 server).")
    if ui.dataset_ready():
        try:
            chain = core.verify_all(contents=True)
            from trustlog import anchor
            an = anchor.cached_verify()
            if an["status"] == "ANCHOR_MISMATCH":
                ui.status_badge("ANCHOR_MISMATCH")
            elif chain["ok"]:
                ui.status_badge("OK")
            elif chain["n_chain_failures"]:
                ui.status_badge("CHAIN_BROKEN")
            elif chain["n_content_failures"]:
                ui.status_badge("BATCH_TAMPERED")
            else:
                ui.status_badge("WITNESS_MISMATCH")
            st.caption(f"{chain['n_batches']} sealed batches · head #{chain['head_batch']} · key `{chain['key_id']}` · "
                       f"verified in {chain['t_ms']:.0f} ms · "
                       + (f"{len(an['anchors'])} external anchor(s)" if an["anchors"] else "no external anchor"))
        except Exception as e:  # noqa: BLE001
            st.error(f"Ledger could not be read: {e}", icon=":material/error:")
        if lab.is_tampered():
            st.warning("A Tamper lab attack is active. Reset it from the Tamper lab page.", icon=":material/science:")
    providers = llm.providers()
    st.markdown(
        f":material/smart_toy: **LLM** {' → '.join(providers) if providers else 'not configured'}  \n"
        f":material/travel_explore: **Semantic search** {'on' if embeddings.available() else 'off (BM25 only)'}"
    )

if not ui.dataset_ready():
    st.title(page.title, icon=page.icon)
    st.info(f"Dataset **{config.DATASET}** is not set up yet. Run "
            f"`uv run python -m trustlog.cli --dataset {config.DATASET} setup`.", icon=":material/info:")
    st.stop()

st.title(page.title, icon=page.icon)
page.run()
