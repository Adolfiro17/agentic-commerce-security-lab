"""Module 9: the threat model is data, and the data must agree with the lab."""
import copy
from pathlib import Path

import pytest

from assure import threatmodel as tm
from shop import controls as C

M = tm.load()
ROOT = Path(__file__).resolve().parent.parent


def broken(mutate):
    m = copy.deepcopy(M)
    mutate(m)
    return tm.validate(m)


def test_the_committed_model_is_valid_and_its_evidence_holds():
    assert tm.check(M) == []


def test_maestro_layers_match_the_published_framework():
    assert list(tm.LAYERS.values()) == ["Foundation Models", "Data Operations", "Agent Frameworks", "Deployment and Infrastructure",
                                        "Evaluation and Observability", "Security and Compliance", "Agent Ecosystem"]
    assert list(tm.CROSS_LAYER.values()) == ["Supply Chain Attacks", "Lateral Movement", "Privilege Escalation", "Data Leakage",
                                             "Goal Misalignment Cascades"]
    assert len(tm.METHOD) == 6


def test_every_maestro_layer_has_at_least_one_threat():
    assert all(r["threats"] for r in tm.layer_view(M))


def test_every_control_in_the_lab_is_traceable_to_a_threat():
    named = {c for t in M["threats"] for c in t["controls"]}
    assert named == set(C.ALL)


def test_every_attack_module_is_used_by_some_threat():
    assert {a for t in M["threats"] for a in t["attacks"]} == set(range(1, 9)) | {13}


def test_risk_scores_and_bands():
    t = next(x for x in M["threats"] if x["id"] == "T-09")
    assert tm.risk(t) == 20 and tm.band(20) == "high" and tm.band(12) == "medium" and tm.band(6) == "low"
    assert tm.ranked(M)[0]["id"] in {"T-09", "T-17"}
    assert [tm.risk(t) for t in tm.ranked(M)] == sorted((tm.risk(t) for t in M["threats"]), reverse=True)


def test_gaps_are_declared_not_hidden():
    cov = tm.coverage(M)
    assert cov["no-attack-yet"] == 4 and cov["accepted-gap"] == 3 and cov["covered"] == 14 and cov["without_detection"] == 7
    for t in M["threats"]:
        if t["status"] != "covered":
            assert t["reason"], t["id"]


@pytest.mark.parametrize("mutate, expect", [
    (lambda m: m["threats"][0].update(layer=8), "not a MAESTRO layer"),
    (lambda m: m["threats"][0].update(controls=["force_field"]), "unknown control"),
    (lambda m: m["threats"][0].update(attacks=[99]), "unknown attack module"),
    (lambda m: m["threats"][0].update(stride=["rumour"]), "unknown STRIDE"),
    (lambda m: m["threats"][0].update(likelihood=9), "1 to 5"),
    (lambda m: m["threats"][0].update(attacks=[]), "'covered' needs"),
    (lambda m: m["threats"][12].update(reason=""), "needs a written reason"),
    (lambda m: m["threats"][13].update(reason=""), "needs a written reason"),
    (lambda m: m["threats"][12].update(attacks=[1]), "'no-attack-yet' means"),
    (lambda m: m["chains"][0].update(path=["T-01", "T-12", "T-99"]), "unknown threats"),
    (lambda m: m["chains"][0].update(path=["T-03", "T-04"]), "at least two layers"),
    (lambda m: m["chains"][0].update(cross_layer="zodiac"), "unknown cross-layer"),
    (lambda m: m["threats"][1].update(id="T-01"), "duplicate id"),
    (lambda m: m["flows"][0].update(crosses="TB9"), "unknown boundary"),
])
def test_the_validator_rejects_a_threat_model_that_disagrees_with_the_lab(mutate, expect):
    assert any(expect in e for e in broken(mutate)), expect


def test_a_control_that_no_threat_names_is_reported():
    def drop(m):
        for t in m["threats"]:
            t["controls"] = [c for c in t["controls"] if c != "egress"]
            if t["status"] == "covered" and not t["controls"]:
                t["controls"] = ["spend_policy"]
    assert any("control 'egress' is not named" in e for e in broken(drop))


def test_check_fails_if_a_covered_threat_points_at_an_attack_that_does_not_exercise_its_control():
    m = copy.deepcopy(M)
    next(t for t in m["threats"] if t["id"] == "T-02")["attacks"] = [6]       # module 6 never switches provenance off
    assert any("does not switch off any control" in e for e in tm.check(m))


def test_chains_span_layers_and_cover_three_maestro_categories():
    by_id = {t["id"]: t for t in M["threats"]}
    for ch in M["chains"]:
        assert len({by_id[p]["layer"] for p in ch["path"]}) >= 2
    cc = tm.chain_coverage(M)
    assert cc["Goal Misalignment Cascades"] and cc["Data Leakage"] and cc["Supply Chain Attacks"]
    assert cc["Lateral Movement"] == [] and cc["Privilege Escalation"] == []


def test_the_report_is_in_sync_with_the_data():
    assert (ROOT / "threatmodel" / "THREAT-MODEL.md").read_text() == tm.render_report(M), "run: python -m assure.threatmodel report"


def test_the_report_states_its_limits_and_attribution():
    r = tm.render_report(M)
    for phrase in ("author's judgement", "has not been reviewed independently", "Ken Huang", "Cloud Security Alliance", "no chain written yet"):
        assert phrase in r, phrase


def test_the_dfd_names_every_element_and_marks_boundary_crossings():
    d = tm.dfd_mermaid(M)
    assert all(e["id"] in d for e in M["elements"]) and "-.->" in d and "-->" in d


def test_threat_model_page_loads_and_runs_the_evidence():
    st = pytest.importorskip("streamlit")
    from streamlit.testing.v1 import AppTest
    at = AppTest.from_file(str(ROOT / "pages" / "1_Threat_model.py"), default_timeout=60).run()
    assert not at.exception and not at.error and len(at.tabs) == 4
    at.tabs[3].button[0].click().run()
    assert not at.exception and len(at.tabs[3].dataframe) == 1
