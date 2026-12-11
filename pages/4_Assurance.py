"""Module 12 in the browser: the coverage matrix, open risk, and the evidence behind one threat."""
from __future__ import annotations

import pandas as pd
import streamlit as st

from assure import assurance as asr

st.set_page_config(page_title="Assurance: Adolfiro Market AI", page_icon="🛒", layout="wide")
st.title("Module 12: assurance capstone")
st.caption("Every cell is a fresh run of the lab, the red team and the detections. It shows the lab agrees with its own threat model, not that a real model or attacker would behave this way.")

s = asr.summary()
c = st.columns(4)
c[0].metric("Assured", f"{s['assured']} / {s['threats']}")
c[1].metric("Open: no attack yet", s["untested"])
c[2].metric("Open: accepted gap", s["accepted_gap"])
c[3].metric("Risk assured", f"{s['risk_assured_share']:.0%}")

tabs = st.tabs(["Coverage matrix", "Open risk", "One threat"])
mark = lambda ok: "yes" if ok else "NO"                                                   # noqa: E731

with tabs[0]:
    st.dataframe(pd.DataFrame([{"id": r["id"], "threat": r["title"], "risk": f"{r['risk']} {r['band']}",
                                **{k: (mark(r["links"][k]) if r["verdict"] in ("assured", "broken") else "n/a") for k in asr.LINKS},
                                "verdict": r["verdict"]} for r in asr.matrix()]), hide_index=True, use_container_width=True)

with tabs[1]:
    st.write("Open items stay open until an attack, a control or a rule closes them. Each carries its written reason.")
    st.dataframe(pd.DataFrame([{"id": r["id"], "verdict": r["verdict"], "risk": r["risk"], "threat": r["title"], "reason": r["reason"]}
                               for r in asr.open_risk()]), hide_index=True, use_container_width=True)
    if s["high_risk_open"]:
        st.warning("High-risk and still open: " + ", ".join(s["high_risk_open"]))

with tabs[2]:
    tid = st.selectbox("Threat", [r["id"] for r in asr.matrix()], key="tid")
    r = next(x for x in asr.matrix() if x["id"] == tid)
    st.subheader(f"{r['id']} {r['title']}")
    st.caption(f"Risk {r['risk']} ({r['band']}). Verdict: {r['verdict']}. Controls: {', '.join(r['controls']) or 'none'}. Detections: {', '.join(r['detections']) or 'none'}.")
    if r["verdict"] in ("assured", "broken"):
        st.dataframe(pd.DataFrame([{"link": k, "holds": mark(r["links"][k]), "evidence": r["evidence"][k]} for k in asr.LINKS]), hide_index=True, use_container_width=True)
    else:
        st.info(r["reason"])
