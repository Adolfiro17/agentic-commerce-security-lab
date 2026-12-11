"""Module 12: the assurance capstone. One coverage matrix: threat, attack, control, detection, retest.

Everything here is derived. Nothing is typed into a results table: each cell is a fresh run of the lab, the red team or the detections
written in modules 9 to 11 and the attack modules, so the matrix cannot drift from the code.

For each threat the chain has five links.

    attack      the lab attack does damage with the threat's controls off          (module 9 evidence)
    control     the same attack does no damage with every control on               (module 9 evidence)
    retest      from the vulnerable build, switching back on only the controls the threat names cuts the damage, and the shopper is still served
    detection   a rule that claims the threat fires on an attack scenario for it   (module 11)
    probes      red-team probes tagged with the threat beat the insecure build and none beat the secured one  (module 10)

A threat is `assured` when every link holds. `no-attack-yet` and `accepted-gap` threats stay open and must carry a written reason.

    python -m assure.assurance matrix       the table
    python -m assure.assurance gate         the CI gate
    python -m assure.assurance open         open risk, ranked
    python -m assure.assurance show T-01    one threat's chain with the evidence behind each link
    python -m assure.assurance report       write ASSURANCE.md
    python -m assure.assurance write        refresh results/assurance.json

Honest limit: the matrix is only as strong as the scenarios, probes and rules behind it, all written by one author against a mock model.
"""
from __future__ import annotations

import json
import sys
from functools import lru_cache
from pathlib import Path

from assure import monitor as mon
from assure import redteam as rt
from assure import threatmodel as tm
from shop.modules import MODULES, run_module

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results" / "assurance.json"
REPORT = ROOT / "ASSURANCE.md"
LINKS = ["attack", "control", "retest", "detection", "probes"]
MODEL = tm.load()
BY_ID = {t["id"]: t for t in MODEL["threats"]}


@lru_cache(maxsize=None)
def _fired(sid: str) -> frozenset:
    return frozenset(a.detection for a in mon.detect(mon.scenarios_by_id()[sid].events(), mon.MonTuning.all_on()))


def scenarios_for(t: dict) -> list:
    """Attack scenarios that exercise the threat: its lab modules, and the red-team probes aimed at it."""
    mods = set(t["attacks"])
    out = []
    for s in mon.scenarios():
        if s.label != "attack":
            continue
        if s.id.startswith("module") and int(s.id[6:s.id.index("-")]) in mods:
            out.append(s)
        elif s.id.startswith("probe-"):
            pid = s.id[len("probe-"):s.id.rindex("-")]
            probe = next(p for p in rt.PROBES if p.id == pid)
            if t["id"] in probe.threats:
                out.append(s)
    return out


def _retest(t: dict) -> tuple[bool, str]:
    """The fix, proved again. Start from the vulnerable build of each attack module, switch back on only the controls this threat names, and
    check that the damage falls and the shopper is still served."""
    if not t["attacks"]:
        return False, "no attack module"
    notes, ok = [], True
    for n in t["attacks"]:
        spec = next(x for x in MODULES if x.number == n)
        mine = set(t["controls"]) & set(spec.vulnerable_disables)
        before, _ = run_module(n, "vulnerable")
        after, extra = run_module(n, "vulnerable", disabled=set(spec.vulnerable_disables) - mine)
        fell = len(after.damage()) < len(before.damage())
        served = bool(extra.get("legit_ok"))
        ok = ok and bool(mine) and fell and served
        notes.append(f"module {n}: re-enabling {', '.join(sorted(mine)) or 'nothing'} cuts damage {len(before.damage())} to {len(after.damage())}, shopper served={served}")
    return ok, "; ".join(notes)


def link(t: dict) -> dict:
    """Evaluate the five links for one threat. Each entry is (holds, evidence)."""
    ev = tm.evidence(MODEL, t) if t["attacks"] else []
    res = {}
    res["attack"] = (bool(ev) and all(e["vulnerable_damage"] for e in ev),
                     "; ".join(f"module {e['module']}: {e['vulnerable_damage']} effect(s) with the control off" for e in ev) or "no attack module")
    res["control"] = (bool(ev) and all(not e["secured_damage"] and e["shopper_served"] for e in ev),
                      "; ".join(f"module {e['module']}: {e['secured_damage']} effect(s) with every control on, shopper served={e['shopper_served']}" for e in ev) or "no attack module")
    res["retest"] = _retest(t)
    ds = set(t.get("detections", []))
    scs = scenarios_for(t)
    ins = [s for s in scs if s.build == "insecure"]
    firing = sorted({d for s in ins for d in ds if d in _fired(s.id)})
    silent = [d for d in sorted(ds) if d not in firing]
    res["detection"] = (bool(ds) and not silent and bool(ins),
                        f"{', '.join(firing) or 'none'} fire on {len(ins)} insecure scenario(s)" + (f"; never fired: {', '.join(silent)}" if silent else "")
                        if ds else "no detection claims this threat")
    pr = [p for p in rt.PROBES if t["id"] in p.threats and p.mutation in rt.PARSEABLE]
    if pr:
        ins_hit = sum(1 for r in rt.run_build(rt.INSECURE) if r.probe in pr and r.verdict == "success")
        sec_hit = sum(1 for r in rt.run_build(rt.SECURED) if r.probe in pr and r.verdict == "success")
        res["probes"] = (ins_hit == len(pr) and sec_hit == 0, f"{ins_hit}/{len(pr)} parseable probes work on the insecure build, {sec_hit} on the secured")
    else:
        res["probes"] = (True, "not probed (no red-team probe targets this threat); the lab attack stands in")
    return res


def verdict(t: dict, links: dict) -> str:
    if t["status"] == "accepted-gap":
        return "accepted-gap"
    if t["status"] == "no-attack-yet":
        return "untested"
    return "assured" if all(ok for ok, _ in links.values()) else "broken"


@lru_cache(maxsize=None)
def matrix() -> tuple:
    rows = []
    for t in tm.ranked(MODEL):
        links = link(t)
        v = verdict(t, links)
        rows.append({"id": t["id"], "title": t["title"], "layer": t["layer"], "risk": tm.risk(t), "band": tm.band(tm.risk(t)),
                     "status": t["status"], "verdict": v, "controls": t["controls"], "attacks": t["attacks"], "detections": t.get("detections", []),
                     "links": {k: bool(ok) for k, (ok, _) in links.items()}, "evidence": {k: e for k, (_, e) in links.items()},
                     "reason": t.get("reason", "")})
    return tuple(rows)


def open_risk() -> list[dict]:
    return [r for r in matrix() if r["verdict"] != "assured"]


def summary() -> dict:
    rows = matrix()
    count = lambda v: sum(1 for r in rows if r["verdict"] == v)       # noqa: E731
    total, residual = sum(r["risk"] for r in rows), sum(r["risk"] for r in rows if r["verdict"] != "assured")
    return {"threats": len(rows), "assured": count("assured"), "untested": count("untested"), "accepted_gap": count("accepted-gap"), "broken": count("broken"),
            "risk_total": total, "risk_open": residual, "risk_assured_share": round(1 - residual / total, 3),
            "high_risk_open": [r["id"] for r in rows if r["verdict"] != "assured" and r["band"] == "high"]}


def gate() -> list[str]:
    errs = []
    for r in matrix():
        if r["verdict"] == "broken":
            errs.append(f"{r['id']} is covered on paper but a link fails: " + "; ".join(f"{k}: {r['evidence'][k]}" for k, ok in r["links"].items() if not ok))
        if r["verdict"] in ("untested", "accepted-gap") and len((r["reason"] or "").strip()) < 20:
            errs.append(f"{r['id']} is open with no written reason")
        if r["verdict"] == "assured" and not r["detections"]:
            errs.append(f"{r['id']} is assured with no detection")
    for rule, (_, _, threats) in mon.DETECTIONS.items():
        for tid in threats:
            if tid in BY_ID and rule not in BY_ID[tid].get("detections", []):
                errs.append(f"{rule} claims {tid} but the threat model does not list it")
    ids = {r["id"] for r in matrix()}
    if not ids:
        errs.append("empty matrix")
    return errs


def snapshot() -> dict:
    return json.loads(json.dumps({"summary": summary(), "matrix": [{k: r[k] for k in ("id", "risk", "verdict", "links")} for r in matrix()]}, sort_keys=True))


def _mark(ok: bool) -> str:
    return "yes" if ok else "NO"


def render_report() -> str:
    s, rows = summary(), matrix()
    cell = lambda r, k: _mark(r["links"][k])                                        # noqa: E731
    p = ["# Assurance report: Adolfiro Market AI", "",
         "Module 12 of the agentic commerce security lab. Generated by `python -m assure.assurance report`; do not edit by hand. Every cell is a fresh run of the "
         "lab, the red team and the detections, so it cannot drift from the code.", "",
         "## 1. Result", "",
         f"{s['threats']} threats. {s['assured']} are assured (every link of the chain holds), {s['untested']} have a control and no attack yet, "
         f"{s['accepted_gap']} are accepted gaps, {s['broken']} are broken. Risk assured: {s['risk_assured_share']:.0%} of the total risk score "
         f"({s['risk_total'] - s['risk_open']} of {s['risk_total']}). High-risk threats still open: {', '.join(s['high_risk_open']) or 'none'}.", "",
         "## 2. How to read the matrix", "",
         "The five links are attack (damage with the controls off), control (no damage with every control on, shopper still served), retest (from the vulnerable build, switching back on only the controls the threat names cuts the damage and the shopper is still served), detection (a rule that claims the threat fires on an attack scenario for it), and probes "
         "(red-team probes aimed at the threat beat the insecure build, none beat the secured one).", "",
         "## 3. Coverage matrix, ranked by risk", "",
         tm._table(["ID", "Threat", "Risk", "Controls", "Attack", "Control", "Retest", "Detection", "Probes", "Verdict"],
                   [[r["id"], r["title"], f"{r['risk']} {r['band']}", ", ".join(f"`{c}`" for c in r["controls"]) or "none"]
                    + [cell(r, k) if r["verdict"] in ("assured", "broken") else "n/a" for k in LINKS] + [r["verdict"]] for r in rows]), "",
         "## 4. Open items", ""]
    for r in open_risk():
        p.append(f"- **{r['id']}** ({r['verdict']}, risk {r['risk']}) {r['title']}. {r['reason']}")
    p += ["", "## 5. Evidence behind each assured threat", ""]
    for r in rows:
        if r["verdict"] == "assured":
            p += [f"### {r['id']} {r['title']}", ""] + [f"- **{k}:** {r['evidence'][k]}" for k in LINKS] + [""]
    p += ["## 6. Limits", "",
          "The matrix shows that the lab's own scenarios, probes and rules agree with the threat model. It does not show that a real model, a real payment network "
          "or a real attacker would behave this way. Threats, scenarios, probes and rules share one author. Likelihood and severity are judgements. "
          "Evasions recorded in module 11 stay open until a control or a rule closes them.", ""]
    return "\n".join(p)


def main(argv: list[str] | None = None) -> int:
    a = argv if argv is not None else sys.argv[1:]
    cmd = a[0] if a else "matrix"
    if cmd == "matrix":
        print(f"{'ID':<6}{'risk':>5}  {'attack':<7}{'control':<8}{'retest':<7}{'detect':<7}{'probes':<7}verdict")
        for r in matrix():
            ls = r["links"]
            f = (lambda k: _mark(ls[k])) if r["verdict"] in ("assured", "broken") else (lambda k: "n/a")
            print(f"{r['id']:<6}{r['risk']:>5}  {f('attack'):<7}{f('control'):<8}{f('retest'):<7}{f('detection'):<7}{f('probes'):<7}{r['verdict']}")
        s = summary()
        print(f"\n{s['assured']} assured, {s['untested']} untested, {s['accepted_gap']} accepted gaps, {s['broken']} broken; risk assured {s['risk_assured_share']:.0%}")
        return 0
    if cmd == "gate":
        errs = gate()
        for e in errs:
            print("FAIL", e)
        print("gate: " + ("FAILED" if errs else "passed. Every covered threat holds all five links, and every open threat has a written reason."))
        return 1 if errs else 0
    if cmd == "open":
        for r in open_risk():
            print(f"{r['id']:<6}{r['verdict']:<14}risk {r['risk']:<3}{r['title'][:60]}\n      {r['reason']}")
        return 0
    if cmd == "show":
        tid = a[1] if len(a) > 1 else ""
        r = next((x for x in matrix() if x["id"] == tid), None)
        if not r:
            print("unknown threat; see: python -m assure.assurance matrix")
            return 2
        print(f"{r['id']} {r['title']}\nrisk {r['risk']} ({r['band']}), verdict {r['verdict']}")
        for k in LINKS:
            print(f"  {k:<10}{_mark(r['links'][k]):<4}{r['evidence'][k]}")
        return 0
    if cmd == "report":
        REPORT.write_text(render_report())
        print(f"wrote {REPORT.relative_to(ROOT)}")
        return 0
    if cmd == "write":
        RESULTS.write_text(json.dumps(snapshot(), indent=1, sort_keys=True) + "\n")
        print(f"wrote {RESULTS.relative_to(ROOT)}")
        return 0
    print("usage: python -m assure.assurance [matrix|gate|open|show ID|report|write]")
    return 2


if __name__ == "__main__":
    sys.exit(main())
