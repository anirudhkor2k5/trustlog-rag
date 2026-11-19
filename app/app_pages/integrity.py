import json

import pandas as pd
import streamlit as st

import ui
from trustlog import config, core

st.caption("Every batch of 256 records → RFC 6962 Merkle root → header chained to the previous batch → "
           "Ed25519 signature. A signed witness pins the newest head.")

if st.button("Verify everything", icon=":material/refresh:", type="primary", key="verify_all",
             help="Recompute every Merkle root, chunk hash, header hash and signature.") or "full_verify" not in st.session_state:
    st.session_state["full_verify"] = core.verify_all(contents=True)
r = st.session_state["full_verify"]

with st.container(horizontal=True):
    st.metric("Status", "Intact" if r["ok"] else "Compromised", border=True)
    st.metric("Batches", r["n_batches"], border=True)
    st.metric("Chain failures", r["n_chain_failures"], border=True)
    st.metric("Content failures", r["n_content_failures"], border=True)
    st.metric("Verification time", f"{r['t_ms']:.0f} ms", border=True)

st.markdown(f"**Witness** {ui.inline_badge(r['witness_status'])} {r['witness_detail']}")

df = pd.DataFrame([{
    "Batch": b["batch_id"],
    "Records": b["record_count"],
    "First event": b["first_ts"],
    "Last event": b["last_ts"],
    "Chain": b["chain_status"],
    "Contents": b["content_status"] or "—",
    "Batch hash": b["batch_hash"][:16] + "…",
    "Prev hash": b["prev_hash"][:16] + "…",
    "Merkle root": b["merkle_root"][:16] + "…",
    "Detail": " ".join(x for x in (b["chain_detail"], b["content_detail"]) if x),
} for b in r["batches"]])


def _color(v):
    return "color: #16A34A" if v in ("OK", "VERIFIED") else ("color: #DC2626; font-weight: 600" if v not in ("", "—") else "")


st.dataframe(df.style.map(_color, subset=["Chain", "Contents"]), hide_index=True, height=380,
             alt="Ledger batches with their chain and content verification status")

st.subheader("Merkle proof explorer", icon=":material/account_tree:")
default_rid, _ = ui.default_target()
rid = st.text_input("Record ID", value=default_rid, key="proof_rid")
if rid.strip():
    try:
        p = core.merkle_proof(rid.strip())
        with st.container(horizontal=True):
            ui.status_badge("VERIFIED" if p["proof_valid"] else "BATCH_TAMPERED")
            st.caption("Merkle inclusion")
            ui.status_badge("OK" if p["signature_valid"] else "BAD_SIGNATURE")
            st.caption("Ed25519 signature")
        st.caption(f"Leaf {p['leaf_index']} of {p['tree_size']} in batch #{p['batch_id']} — "
                   f"audit path of {len(p['audit_path'])} hashes")
        st.code(p["record_canonical_json"], language="json", wrap_lines=True)
        with st.expander("Full proof (JSON)", icon=":material/data_object:"):
            st.json(p)
    except RuntimeError as e:
        st.error(str(e), icon=":material/error:")

st.subheader("External timestamp anchors", icon=":material/schedule:")
st.caption("The signed chain head is timestamped by an independent RFC 3161 Time-Stamping Authority (freetsa.org). "
           "Even someone who steals the signing key cannot rewrite or truncate history before an anchor without it showing.")
from trustlog import anchor  # noqa: E402

try:
    an = anchor.verify()
except Exception as e:  # noqa: BLE001
    an = {"status": "ERROR", "anchors": [], "detail": str(e)}
if an["anchors"]:
    st.dataframe(pd.DataFrame([{"Batch": a["batch_id"], "Anchored hash": a["batch_hash"][:16] + "…", "TSA time": a["gen_time"],
                                "Status": a["status"], "Detail": a["detail"]} for a in an["anchors"]]),
                 hide_index=True, alt="RFC 3161 timestamp anchors of the chain head")
else:
    st.caption(an["detail"])


def _anchor_now() -> None:
    try:
        e = anchor.anchor()
        st.toast(f"Anchored batch #{e['batch_id']} at {e['gen_time']}", icon=":material/schedule:")
    except Exception as ex:  # noqa: BLE001
        st.toast(f"Anchoring failed: {ex}", icon=":material/error:")


st.button("Anchor current head", icon=":material/schedule:", on_click=_anchor_now, key="anchor_now",
          help="Request a signed timestamp for the current chain head from freetsa.org (needs internet).")

with st.expander("Public key and witness", icon=":material/key:"):
    st.code((config.KEYS_DIR / "public_key.hex").read_text(), language=None)
    st.json(json.loads((config.KEYS_DIR / "witness.json").read_text()))
