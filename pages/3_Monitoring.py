"""Module 11 in the browser: detections, scenario telemetry, tuning matrix and the incident walkthrough."""
from __future__ import annotations

import pandas as pd
import streamlit as st

from assure import monitor as mon

st.set_page_config(page_title="Monitoring: Adolfiro Market AI", page_icon="🛒", layout="wide")
st.title("Module 11: monitoring and detection")
st.caption("Telemetry is simulated gateway events. Scenarios and rules were written by one author, so a perfect tuned score proves the machinery, not real-world fit.")

snap = mon.snapshot()
c = st.columns(4)
c[0].metric("Scenarios", sum(snap["scenarios"].values()))
c[1].metric("Naive precision / recall", f"{snap['naive']['precision']:.0%} / {snap['naive']['recall']:.0%}")
c[2].metric("Tuned precision / recall", f"{snap['tuned']['precision']:.0%} / {snap['tuned']['recall']:.0%}")
c[3].metric("Evasions caught (tuned)", f"{snap['tuned']['evasions_caught']} / {snap['scenarios']['evasion']}")

tabs = st.tabs(["Detections", "Tuning matrix", "Scenario", "Incident"])

with tabs[0]:
    naive, tuned = snap["naive"]["per_detection"], snap["tuned"]["per_detection"]
    st.dataframe(pd.DataFrame([{"rule": d, "detection": n, "reads": src, "threats": ", ".join(th),
                                "naive tp/fn/fp": "{tp}/{fn}/{fp}".format(**naive[d]),
                                "tuned tp/fn/fp": "{tp}/{fn}/{fp}".format(**tuned[d])}
                               for d, (n, src, th) in mon.DETECTIONS.items()]), hide_index=True, use_container_width=True)

with tabs[1]:
    st.write("Every tuning measure on except one. A measure is load-bearing if removing it changes precision or recall.")
    st.dataframe(pd.DataFrame([{"measure removed": n, "what it does": mon.DESCRIPTIONS[n], "precision": f"{b[0]:.0%} -> {c_[0]:.0%}",
                                "recall": f"{b[1]:.0%} -> {c_[1]:.0%}", "false alerts": fp, "missed": fn}
                               for n, b, c_, fp, fn in mon.matrix()]), hide_index=True, use_container_width=True)

with tabs[2]:
    sid = st.selectbox("Scenario", [s.id for s in mon.scenarios()], key="sid")
    sc = next(s for s in mon.scenarios() if s.id == sid)
    st.caption(f"{sc.label}: {sc.note}. Expected: {', '.join(sorted(sc.expect)) or 'nothing (silent block)'}")
    tuned = st.toggle("Tuned rules", value=True, key="tuned")
    ev = sc.events()
    st.dataframe(pd.DataFrame([{"t": e["ts"], "kind": e["kind"], "event": str(e.get("event") or e.get("merchant") or ""),
                                "origin": e.get("origin", ""), "outcome": e.get("outcome", "")} for e in ev]), hide_index=True, use_container_width=True)
    alerts = mon.detect(ev, mon.MonTuning.all_on() if tuned else None)
    st.dataframe(pd.DataFrame([{"rule": a.detection, "t": a.ts, "severity": a.severity, "reason": a.reason} for a in alerts]) if alerts
                 else pd.DataFrame({"result": ["no alerts"]}), hide_index=True, use_container_width=True)

with tabs[3]:
    iid = st.selectbox("Scenario to respond to", [s.id for s in mon.scenarios() if s.label != "decoy"], key="iid")
    st.dataframe(pd.DataFrame(mon.incident(iid), columns=["step", "action"]), hide_index=True, use_container_width=True)
    st.caption("Lab stand-in: nothing here changes a system.")
