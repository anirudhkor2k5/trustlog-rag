import streamlit as st

from trustlog import config

rep = config.RESULTS_DIR / "REPORT.md"
if not rep.exists():
    st.info(f"No results for this dataset yet. Run `uv run python -m trustlog.cli --dataset {config.DATASET} eval all`.",
            icon=":material/info:")
    st.stop()

text = rep.read_text()
# drop the report's own H1 (the page already has a title) and inline image links (rendered below with captions)
lines = [ln for ln in text.splitlines() if not ln.startswith("![")]
if lines and lines[0].startswith("# "):
    st.caption(lines[0][2:])
    lines = lines[1:]
# step report headings down one level so they sit under the page title
lines = ["#" + ln if ln.startswith("##") else ln for ln in lines]
st.markdown("\n".join(lines))

for img, caption in (("retrieval.png", "Retrieval quality by retriever"), ("latency.png", "Latency and verification scaling")):
    p = config.RESULTS_DIR / img
    if p.exists():
        st.image(str(p), caption=caption, alt=caption)
