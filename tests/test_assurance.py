"""Module 12: the coverage matrix is derived, complete, and fails when a link breaks."""
import copy
import json
from pathlib import Path

import pytest

from assure import assurance as asr
from assure import monitor as mon
from assure import threatmodel as tm

ROOT = Path(__file__).resolve().parent.parent


def rows():
    return {r["id"]: r for r in asr.matrix()}


def test_one_row_per_threat_ranked_by_risk():
    rs = asr.matrix()
    assert [r["id"] for r in rs] == [t["id"] for t in tm.ranked(asr.MODEL)]
    assert [r["risk"] for r in rs] == sorted((r["risk"] for r in rs), reverse=True)


def test_every_covered_threat_is_assured_and_nothing_is_broken():
    s = asr.summary()
    assert s["broken"] == 0 and s["assured"] == 13 and s["untested"] == 4 and s["accepted_gap"] == 3
    assert all(r["verdict"] == "assured" for r in rows().values() if r["status"] == "covered")


def test_assured_means_all_five_links_hold():
    for r in asr.matrix():
        if r["verdict"] == "assured":
            assert set(r["links"]) == set(asr.LINKS) and all(r["links"].values()), r["id"]


def test_the_known_open_high_risk_threats_are_named():
    assert set(asr.summary()["high_risk_open"]) == {"T-16", "T-17"}


def test_open_threats_carry_a_reason():
    for r in asr.open_risk():
        assert len(r["reason"].strip()) >= 20, r["id"]


def test_gate_passes_on_the_committed_state():
    assert asr.gate() == []


def test_gate_fails_when_a_link_is_broken(monkeypatch):
    bad = [dict(r) for r in asr.matrix()]
    bad[2] = {**bad[2], "verdict": "broken", "links": {**bad[2]["links"], "detection": False},
              "evidence": {**bad[2]["evidence"], "detection": "never fired"}}
    monkeypatch.setattr(asr, "matrix", lambda: tuple(bad))
    assert any("a link fails" in e for e in asr.gate())


def test_gate_fails_when_an_open_threat_has_no_reason(monkeypatch):
    bad = [dict(r) for r in asr.matrix()]
    i = next(i for i, r in enumerate(bad) if r["verdict"] == "untested")
    bad[i]["reason"] = ""
    monkeypatch.setattr(asr, "matrix", lambda: tuple(bad))
    assert any("no written reason" in e for e in asr.gate())


def test_a_threat_with_a_detection_that_never_fires_is_not_assured():
    t = copy.deepcopy(asr.BY_ID["T-09"])
    t["detections"] = ["M8"]             # the audit-tamper rule does not watch token use
    ok, why = asr.link(t)["detection"]
    assert not ok and "never fired" in why


def test_a_threat_whose_controls_are_not_the_fix_fails_the_retest():
    t = copy.deepcopy(asr.BY_ID["T-01"])
    t["controls"] = ["egress"]           # egress is not what stops an overspend
    ok, _ = asr._retest(t)
    assert not ok


def test_every_detection_claim_matches_the_threat_model():
    for rule, (_, _, threats) in mon.DETECTIONS.items():
        for tid in threats:
            assert rule in asr.BY_ID[tid]["detections"]


def test_results_and_report_are_in_sync():
    assert json.loads((ROOT / "results" / "assurance.json").read_text()) == asr.snapshot()
    assert (ROOT / "ASSURANCE.md").read_text() == asr.render_report()


def test_assurance_page_runs():
    pytest.importorskip("streamlit")
    from streamlit.testing.v1 import AppTest
    at = AppTest.from_file(str(ROOT / "pages" / "4_Assurance.py"), default_timeout=120).run()
    assert not at.exception and len(at.tabs) == 3
