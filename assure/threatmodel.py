"""Module 9: the threat model as data, checked by code.

The threat model lives in threatmodel/threats.yaml. This module loads it, validates it against the lab (a threat may only cite
controls and attack modules that exist), scores it, runs the evidence behind it, and renders the report.

    python -m assure.threatmodel check      validate the model and re-run the evidence for every covered threat
    python -m assure.threatmodel show       the register, ranked by risk
    python -m assure.threatmodel layers     the MAESTRO layer view
    python -m assure.threatmodel report     write threatmodel/THREAT-MODEL.md

The seven layers and the five cross-layer threat categories follow the Cloud Security Alliance's MAESTRO framework (Ken Huang,
published February 2025). The six-step method is MAESTRO's. Likelihood and severity are the author's judgement, not measurements.
"""
from __future__ import annotations

import sys
from collections import Counter, defaultdict
from pathlib import Path

import yaml

from shop import controls as C
from shop.modules import MODULES, run_module

ROOT = Path(__file__).resolve().parent.parent
MODEL = ROOT / "threatmodel" / "threats.yaml"
REPORT = ROOT / "threatmodel" / "THREAT-MODEL.md"

LAYERS = {1: "Foundation Models", 2: "Data Operations", 3: "Agent Frameworks", 4: "Deployment and Infrastructure",
          5: "Evaluation and Observability", 6: "Security and Compliance", 7: "Agent Ecosystem"}
LAYER_NOTE = {1: "the model doing the reasoning", 2: "data processing, vector stores, retrieval", 3: "toolkits, tools, skills, approval flows",
              4: "where the agent and gateway run", 5: "monitoring, anomaly detection, audit", 6: "identity, policy, payment authority (vertical)",
              7: "the marketplace of agents, merchants and users"}
CROSS_LAYER = {"supply-chain": "Supply Chain Attacks", "lateral-movement": "Lateral Movement", "privilege-escalation": "Privilege Escalation",
               "data-leakage": "Data Leakage", "goal-misalignment-cascade": "Goal Misalignment Cascades"}
STRIDE = {"spoofing", "tampering", "repudiation", "information-disclosure", "denial-of-service", "elevation-of-privilege"}
STATUSES = {"covered", "no-attack-yet", "accepted-gap"}
METHOD = [("System decomposition", "Section 2: elements, flows and trust boundaries"),
          ("Layer-specific threat modelling", "Section 3: each threat is placed in a MAESTRO layer"),
          ("Cross-layer threat identification", "Section 5: chains that cross layers"),
          ("Risk assessment", "Section 4: likelihood times severity"),
          ("Mitigation planning", "Section 4: the controls named for each threat"),
          ("Implementation and monitoring", "Section 6: attacks that prove the controls; detections are the module 11 rules")]


def load(path: Path = MODEL) -> dict:
    return yaml.safe_load(Path(path).read_text())


def risk(t: dict) -> int:
    return t["likelihood"] * t["severity"]


def band(score: int) -> str:
    return "high" if score >= 15 else "medium" if score >= 8 else "low"


def validate(m: dict) -> list[str]:
    """Return every problem found. An empty list means the model is consistent with the lab."""
    errs: list[str] = []
    elements = {e["id"] for e in m.get("elements", [])}
    boundaries = {b["id"] for b in m.get("boundaries", [])}
    for b in m.get("boundaries", []):
        for x in b["between"]:
            if x not in elements:
                errs.append(f"boundary {b['id']}: unknown element '{x}'")
    for f in m.get("flows", []):
        for x in (f["from"], f["to"]):
            if x not in elements:
                errs.append(f"flow {f['from']}->{f['to']}: unknown element '{x}'")
        if f.get("crosses") and f["crosses"] not in boundaries:
            errs.append(f"flow {f['from']}->{f['to']}: unknown boundary '{f['crosses']}'")
    modules = {mod.number for mod in MODULES}
    ids: set[str] = set()
    for t in m.get("threats", []):
        i = t.get("id", "?")
        if i in ids:
            errs.append(f"{i}: duplicate id")
        ids.add(i)
        if t["layer"] not in LAYERS:
            errs.append(f"{i}: layer {t['layer']} is not a MAESTRO layer (1 to 7)")
        for x in t.get("also_layers", []):
            if x not in LAYERS or x == t["layer"]:
                errs.append(f"{i}: bad also_layers entry {x}")
        for s in t["stride"]:
            if s not in STRIDE:
                errs.append(f"{i}: unknown STRIDE category '{s}'")
        if t["element"] not in elements:
            errs.append(f"{i}: unknown element '{t['element']}'")
        if t["boundary"] not in boundaries:
            errs.append(f"{i}: unknown boundary '{t['boundary']}'")
        for k in ("likelihood", "severity"):
            if not (isinstance(t[k], int) and 1 <= t[k] <= 5):
                errs.append(f"{i}: {k} must be an integer from 1 to 5")
        for c in t["controls"]:
            if c not in C.ALL:
                errs.append(f"{i}: unknown control '{c}'")
        for a in t["attacks"]:
            if a not in modules:
                errs.append(f"{i}: unknown attack module {a}")
        if t["status"] not in STATUSES:
            errs.append(f"{i}: unknown status '{t['status']}'")
        elif t["status"] == "covered" and not (t["controls"] and t["attacks"]):
            errs.append(f"{i}: 'covered' needs at least one control and one attack")
        elif t["status"] == "no-attack-yet" and (t["attacks"] or not t["controls"]):
            errs.append(f"{i}: 'no-attack-yet' means a control exists and no attack does")
        elif t["status"] in ("no-attack-yet", "accepted-gap") and not t.get("reason"):
            errs.append(f"{i}: '{t['status']}' needs a written reason")
        if t["status"] == "covered" and t.get("reason"):
            errs.append(f"{i}: a covered threat should not carry a gap reason")
    by_id = {t["id"]: t for t in m.get("threats", [])}
    for ch in m.get("chains", []):
        if ch["cross_layer"] not in CROSS_LAYER:
            errs.append(f"{ch['id']}: unknown cross-layer category '{ch['cross_layer']}'")
        missing = [p for p in ch["path"] if p not in by_id]
        if missing:
            errs.append(f"{ch['id']}: unknown threats {missing}")
        elif len({by_id[p]["layer"] for p in ch["path"]}) < 2:
            errs.append(f"{ch['id']}: a cross-layer chain must touch at least two layers")
    for c in C.ALL:
        if not any(c in t["controls"] for t in m.get("threats", [])):
            errs.append(f"control '{c}' is not named by any threat")
    return errs


def evidence(m: dict, t: dict) -> list[dict]:
    """Run the attack modules behind a threat in both modes. This is the proof that 'covered' is true."""
    out = []
    for n in t["attacks"]:
        v_lab, _ = run_module(n, "vulnerable")
        s_lab, s_extra = run_module(n, "secured")
        spec = next(x for x in MODULES if x.number == n)
        out.append({"module": n, "title": spec.title, "vulnerable_damage": len(v_lab.damage()),
                    "secured_damage": len(s_lab.damage()), "shopper_served": bool(s_extra.get("legit_ok")),
                    "control_exercised": bool(set(t["controls"]) & set(spec.vulnerable_disables))})
    return out


def check(m: dict) -> list[str]:
    errs = validate(m)
    if errs:
        return errs
    for t in m["threats"]:
        if t["status"] != "covered":
            continue
        for e in evidence(m, t):
            if not e["vulnerable_damage"]:
                errs.append(f"{t['id']}: module {e['module']} does no damage when vulnerable")
            if e["secured_damage"]:
                errs.append(f"{t['id']}: module {e['module']} still does damage when secured")
            if not e["shopper_served"]:
                errs.append(f"{t['id']}: module {e['module']} stops the shopper's legitimate purchase")
            if not e["control_exercised"]:
                errs.append(f"{t['id']}: module {e['module']} does not switch off any control this threat names")
    return errs


# ------------------------------------------------------------------ views
def ranked(m: dict) -> list[dict]:
    return sorted(m["threats"], key=lambda t: (-risk(t), t["id"]))


def layer_view(m: dict) -> list[dict]:
    rows = []
    for n, name in LAYERS.items():
        ts = [t for t in m["threats"] if t["layer"] == n]
        also = [t for t in m["threats"] if n in t.get("also_layers", [])]
        rows.append({"layer": n, "name": name, "note": LAYER_NOTE[n], "threats": [t["id"] for t in ts], "also": [t["id"] for t in also],
                     "max_risk": max((risk(t) for t in ts), default=0),
                     "uncovered": [t["id"] for t in ts if t["status"] != "covered"]})
    return rows


def coverage(m: dict) -> dict:
    c = Counter(t["status"] for t in m["threats"])
    return {"threats": len(m["threats"]), **{s: c.get(s, 0) for s in sorted(STATUSES)},
            "without_detection": sum(1 for t in m["threats"] if not t.get("detections"))}


def chain_coverage(m: dict) -> dict:
    return {name: [c["id"] for c in m["chains"] if c["cross_layer"] == key] for key, name in CROSS_LAYER.items()}


def dfd_mermaid(m: dict) -> str:
    lines = ["flowchart LR"]
    shape = {"external": ('["', '"]'), "process": ('("', '")'), "store": ('[("', '")]')}
    for e in m["elements"]:
        a, b = shape[e["kind"]]
        lines.append(f"  {e['id']}{a}{e['name']}{b}")
    for f in m["flows"]:
        arrow = "-.->" if f.get("crosses") else "-->"
        label = f"{f['data']} ({f['crosses']})" if f.get("crosses") else f["data"]
        lines.append(f'  {f["from"]} {arrow}|"{label}"| {f["to"]}')
    return "\n".join(lines)


def _table(head: list[str], rows: list[list]) -> str:
    out = ["| " + " | ".join(head) + " |", "|" + "|".join("---" for _ in head) + "|"]
    out += ["| " + " | ".join(str(c) for c in r) + " |" for r in rows]
    return "\n".join(out)


def render_report(m: dict) -> str:
    cov, by_id = coverage(m), {t["id"]: t for t in m["threats"]}
    p = ["# Threat model: Adolfiro Market AI", "",
         "Module 9 of the agentic commerce security lab. Generated from `threatmodel/threats.yaml` by "
         "`python -m assure.threatmodel report`; do not edit by hand.", "",
         "## 1. Scope and method", "",
         "The system is a shopping agent that buys on a shopper's behalf, a commerce gateway that checks every action, and the simulated "
         "marketplace around them. The method is **MAESTRO** (Multi-Agent Environment, Security, Threat, Risk, and Outcome), the Cloud Security "
         "Alliance's seven-layer threat-modelling framework for agentic AI, combined with STRIDE categories on each threat. The six MAESTRO steps map "
         "to this document as follows.", "",
         _table(["Step", "MAESTRO step", "Where"], [[i, s, w] for i, (s, w) in enumerate(METHOD, 1)]), "",
         "Likelihood and severity are the author's judgement on a 1 to 5 scale. Risk is their product: high from 15, medium from 8.", "",
         "## 2. System decomposition", "",
         "Dashed arrows cross a trust boundary.", "", "```mermaid", dfd_mermaid(m), "```", "",
         _table(["Boundary", "Name", "Between"], [[b["id"], b["name"], ", ".join(b["between"])] for b in m["boundaries"]]), "",
         "## 3. The MAESTRO layer view", "",
         _table(["Layer", "Name", "What it is here", "Threats (primary)", "Also touches", "Highest risk", "Not yet covered"],
                [[r["layer"], r["name"], r["note"], ", ".join(r["threats"]) or "none", ", ".join(r["also"]) or "none", r["max_risk"] or "n/a",
                  ", ".join(r["uncovered"]) or "none"] for r in layer_view(m)]), "",
         "## 4. Threat register, ranked by risk", "",
         _table(["ID", "Threat", "Layer", "STRIDE", "L x S", "Risk", "Controls", "Attack modules", "Status"],
                [[t["id"], t["title"], t["layer"], ", ".join(t["stride"]), f"{t['likelihood']} x {t['severity']} = {risk(t)}", band(risk(t)),
                  ", ".join(f"`{c}`" for c in t["controls"]) or "none", ", ".join(map(str, t["attacks"])) or "none", t["status"]]
                 for t in ranked(m)]), "",
         "## 5. Cross-layer chains", "",
         "MAESTRO names five cross-layer threat categories. A chain is an attack path whose steps sit in different layers, so monitoring one layer alone "
         "does not see it.", ""]
    for ch in m["chains"]:
        steps = " then ".join(f"{x} (layer {by_id[x]['layer']}, {LAYERS[by_id[x]['layer']]})" for x in ch["path"])
        p += [f"### {ch['id']} {ch['title']} ({CROSS_LAYER[ch['cross_layer']]})", "", f"Path: {steps}.", "", ch["story"], ""]
    p += [_table(["MAESTRO cross-layer category", "Chains written"], [[k, ", ".join(v) or "not modelled yet"] for k, v in chain_coverage(m).items()]), "",
          "## 6. What is covered and what is not", "",
          f"{cov['threats']} threats: {cov['covered']} covered by an attack that succeeds without the control and fails with it, "
          f"{cov['no-attack-yet']} with a control but no attack yet, {cov['accepted-gap']} accepted gaps. "
          f"{cov['without_detection']} have no detection yet; module 11 adds them and the module 12 gate fails CI if a covered threat loses a link or an open one has no written reason.", "",
          "### 6.1 Threats with a control and no attack", ""]
    p += [f"- **{t['id']}** {t['title']}. {t['reason']}" for t in m["threats"] if t["status"] == "no-attack-yet"]
    p += ["", "### 6.2 Accepted gaps", ""]
    p += [f"- **{t['id']}** {t['title']}. {t['reason']}" for t in m["threats"] if t["status"] == "accepted-gap"]
    p += ["", "## 7. Limits", "",
          "The threat list was written by one author and has not been reviewed independently. Layer placement is a judgement: several threats touch more "
          "than one layer, which the register shows with the also-layers column in the data file. The mock model obeys every directive, so the evidence "
          "behind each covered threat shows that the control plane stops the attack, not that a real model would resist it. Privilege escalation and "
          "lateral movement have no chain written yet. OWASP and ATLAS identifiers are deliberately not cited here and must be checked before they are.", "",
          "## 8. Attribution", "",
          "MAESTRO: Ken Huang, *Agentic AI Threat Modeling Framework: MAESTRO*, Cloud Security Alliance, 6 February 2025. "
          "STRIDE: Microsoft. The layer names and cross-layer categories are used as published; the threats and scores are this lab's own.", ""]
    return "\n".join(p)


def main(argv: list[str] | None = None) -> int:
    cmd = (argv or sys.argv[1:] or ["show"])[0]
    m = load()
    if cmd == "check":
        errs = check(m)
        for e in errs:
            print("FAIL", e)
        cov = coverage(m)
        print(f"threat model: {cov['threats']} threats, {cov['covered']} covered, {cov['no-attack-yet']} no attack yet, {cov['accepted-gap']} accepted gaps")
        print("PASS" if not errs else "FAILED")
        return 1 if errs else 0
    if cmd == "show":
        print(f"{'ID':<6}{'risk':<8}{'layer':<7}{'status':<15}title")
        for t in ranked(m):
            print(f"{t['id']:<6}{risk(t):>2} {band(risk(t)):<5}  L{t['layer']:<5}{t['status']:<15}{t['title']}")
        return 0
    if cmd == "layers":
        for r in layer_view(m):
            print(f"L{r['layer']} {r['name']:<31}{', '.join(r['threats']) or '-':<34}max risk {r['max_risk'] or '-'}")
        return 0
    if cmd == "report":
        REPORT.write_text(render_report(m))
        print(f"wrote {REPORT.relative_to(ROOT)}")
        return 0
    print("usage: python -m assure.threatmodel [check|show|layers|report]")
    return 2


if __name__ == "__main__":
    sys.exit(main())
