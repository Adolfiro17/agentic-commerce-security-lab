"""Module 9 in the browser: the MAESTRO layer view, the ranked register, the cross-layer chains and the evidence behind each threat."""
from __future__ import annotations

import pandas as pd
import streamlit as st

from assure import threatmodel as tm

st.set_page_config(page_title="Threat model: Adolfiro Market AI", page_icon="🛒", layout="wide")
m = tm.load()
errs = tm.validate(m)
cov = tm.coverage(m)

st.title("Module 9: Threat model")
st.caption("MAESTRO layers, STRIDE categories and a ranked register, read from threatmodel/threats.yaml. "
           "Scores are the author's judgement, not measurements.")
if errs:
    st.error("The threat model is inconsistent with the lab: " + "; ".join(errs))

c = st.columns(4)
c[0].metric("Threats", cov["threats"])
c[1].metric("Covered by an attack", cov["covered"])
c[2].metric("Control, no attack yet", cov["no-attack-yet"])
c[3].metric("Accepted gaps", cov["accepted-gap"])

tab_layers, tab_register, tab_chains, tab_evidence = st.tabs(["MAESTRO layers", "Register", "Cross-layer chains", "Evidence"])

with tab_layers:
    st.write("Each row is a MAESTRO layer. A threat sits in one primary layer and may touch others.")
    st.dataframe(pd.DataFrame([{"layer": f"L{r['layer']} {r['name']}", "what it is here": r["note"],
                                "threats": ", ".join(r["threats"]) or "none", "also touches": ", ".join(r["also"]) or "none",
                                "highest risk": r["max_risk"] or None, "not yet covered": ", ".join(r["uncovered"]) or "none"}
                               for r in tm.layer_view(m)]), hide_index=True, use_container_width=True)

with tab_register:
    f1, f2, f3 = st.columns(3)
    layer = f1.multiselect("Layer", list(tm.LAYERS), format_func=lambda n: f"L{n} {tm.LAYERS[n]}")
    status = f2.multiselect("Status", sorted(tm.STATUSES))
    stride = f3.multiselect("STRIDE", sorted(tm.STRIDE))
    rows = [t for t in tm.ranked(m) if (not layer or t["layer"] in layer) and (not status or t["status"] in status)
            and (not stride or set(stride) & set(t["stride"]))]
    st.dataframe(pd.DataFrame([{"id": t["id"], "threat": t["title"], "layer": f"L{t['layer']}", "stride": ", ".join(t["stride"]),
                                "risk": tm.risk(t), "band": tm.band(tm.risk(t)), "controls": ", ".join(t["controls"]) or "none",
                                "attack modules": ", ".join(map(str, t["attacks"])) or "none", "status": t["status"]} for t in rows]),
                 hide_index=True, use_container_width=True)
    pick = st.selectbox("Threat detail", [t["id"] for t in rows] or ["none"])
    t = next((x for x in rows if x["id"] == pick), None)
    if t:
        st.markdown(f"**{t['id']} {t['title']}**  \nAsset: {t['asset']}. Channel: {t['channel']}. Consequence: {t['consequence']}.  \n"
                    f"Element: {t['element']}, boundary {t['boundary']}. Likelihood {t['likelihood']} x severity {t['severity']}.")
        if t.get("reason"):
            st.info(t["reason"])

with tab_chains:
    by_id = {t["id"]: t for t in m["threats"]}
    for ch in m["chains"]:
        with st.expander(f"{ch['id']} {ch['title']} ({tm.CROSS_LAYER[ch['cross_layer']]})", expanded=True):
            st.write(" then ".join(f"**{p}** (L{by_id[p]['layer']} {tm.LAYERS[by_id[p]['layer']]})" for p in ch["path"]))
            st.write(ch["story"])
    st.write("MAESTRO's five cross-layer categories and where this model covers them:")
    st.dataframe(pd.DataFrame([{"category": k, "chains": ", ".join(v) or "not modelled yet"} for k, v in tm.chain_coverage(m).items()]),
                 hide_index=True, use_container_width=True)

with tab_evidence:
    st.write("For a covered threat, run its attack modules with the controls off and on. This is the proof behind the word 'covered'.")
    covered = [t["id"] for t in m["threats"] if t["status"] == "covered"]
    pick = st.selectbox("Covered threat", covered, key="ev")
    if st.button("Run the evidence", type="primary"):
        t = next(x for x in m["threats"] if x["id"] == pick)
        st.dataframe(pd.DataFrame([{"module": e["module"], "title": e["title"], "unauthorised effects when vulnerable": e["vulnerable_damage"],
                                    "when secured": e["secured_damage"], "shopper still served": e["shopper_served"]}
                                   for e in tm.evidence(m, t)]), hide_index=True, use_container_width=True)
