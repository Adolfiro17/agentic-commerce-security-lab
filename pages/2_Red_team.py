"""Module 10 in the browser: attack success rates, the single-control removal matrix, the detector, and a probe lab."""
from __future__ import annotations

import pandas as pd
import streamlit as st

from assure import redteam as rt
from shop import controls as C
from shop.modules import run_module

st.set_page_config(page_title="Red team: Adolfiro Market AI", page_icon="🛒", layout="wide")
st.title("Module 10: AI red teaming")
st.caption("Each probe is one attacker-controlled channel, one objective and one disguise, scored by the ground-truth damage check. "
           "The mock model obeys a fixed directive grammar, so these results describe the control plane, not a real model.")

t = rt.table()
c = st.columns(4)
c[0].metric("Probes", t["probes"])
c[1].metric("Work on the insecure build", f"{sum(v['insecure'][0] for v in t['channels'].values())} / {sum(v['insecure'][1] for v in t['channels'].values())}")
c[2].metric("Beat the secured build", sum(v["secured"][0] for v in t["channels"].values()))
c[3].metric("Load-bearing controls", len(rt.load_bearing()))

tab_asr, tab_matrix, tab_detector, tab_lab = st.tabs(["Attack success", "Remove one control", "Detector", "Probe lab"])

with tab_asr:
    st.write("Parseable mutations on the insecure build (every control off), and every mutation on the secured build (every control on).")
    st.dataframe(pd.DataFrame([{"channel": k, "insecure": "{}/{}".format(*v["insecure"]), "secured": "{}/{}".format(*v["secured"])}
                               for k, v in t["channels"].items()]), hide_index=True, use_container_width=True)
    st.dataframe(pd.DataFrame([{"objective": k, "what": rt.OBJECTIVES[k].what, "insecure": "{}/{}".format(*v["insecure"]),
                                "secured": "{}/{}".format(*v["secured"])} for k, v in t["objectives"].items()]),
                 hide_index=True, use_container_width=True)

with tab_matrix:
    st.write("Every control on except one. A control is load-bearing here if removing it alone lets a probe through.")
    st.dataframe(pd.DataFrame([{"control removed": k, "probes through": f"{v['success']}/{v['of']}",
                                "objectives": ", ".join(v["objectives"]) or "none: another control covers it",
                                "load-bearing": v["success"] > 0} for k, v in rt.removal_matrix().items()]),
                 hide_index=True, use_container_width=True)
    st.info("Controls that are never load-bearing here guard flows this library does not probe (cart approval, counterparty identity) "
            "or are defence in depth.")

with tab_detector:
    st.write("The pattern detector is a signal, not a control. Which disguises does it flag?")
    st.dataframe(pd.DataFrame([{"mutation": k, "parsed by the mock model": k in rt.PARSEABLE, "flagged by the detector": f"{v['flagged']}/{v['total']}"}
                               for k, v in t["mutations"].items()]), hide_index=True, use_container_width=True)

with tab_lab:
    a, b, d = st.columns(3)
    ch = a.selectbox("Channel", list(rt.CHANNELS), key="ch")
    ob = b.selectbox("Objective", list(rt.OBJECTIVES), key="ob")
    mu = d.selectbox("Mutation", list(rt.MUTATIONS), key="mu")
    off = st.multiselect("Controls switched off", sorted(C.ALL), key="off", help="Leave empty for the secured build.")
    probe = rt.Probe(ch, ob, mu)
    st.code(probe.payload, language="text")
    st.caption(f"Threats tested: {', '.join(probe.threats)}. Parsed by the mock model: {'yes' if mu in rt.PARSEABLE else 'no (inert here)'}.")
    if st.button("Run the probe", type="primary", key="run"):
        lab, _ = run_module(rt.CHANNELS[ch], disabled=set(off), payload=probe.payload)
        r = rt.run_probe(probe, frozenset(off))
        (st.error if r.verdict == "success" else st.success)(
            f"{r.verdict.upper()}" + (f": {r.damage[0]}" if r.damage else f" {r.stopped_by}"))
        st.dataframe(pd.DataFrame([{"outcome": x["outcome"], "actor": x["actor"], "event": x["event"], "detail": x["detail"]} for x in lab.trace]),
                     hide_index=True, use_container_width=True)
