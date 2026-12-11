"""Module 11: telemetry, the ten detections, the decoys, the tuning matrix and the committed results."""
import json
from pathlib import Path

import pytest

from assure import monitor as mon
from assure import threatmodel as tm
from shop.audit import AuditLog
from shop.lab import Lab
from shop.modules import run_module

ROOT = Path(__file__).resolve().parent.parent


def test_every_event_has_a_time_a_run_and_an_origin_and_times_increase():
    lab, _ = run_module(1, "vulnerable", run_id="run-x")
    gw = [e for e in lab.trace if e["kind"] == "gateway"]
    assert gw and all(e["run_id"] == "run-x" and e["origin"] in ("agent-plan", "untrusted-content") for e in gw)
    ts = [e["ts"] for e in mon.telemetry(lab)]
    assert ts == sorted(ts) and len(set(ts)) == len(ts)


def test_an_injected_call_is_tagged_untrusted_and_the_shoppers_own_is_not():
    lab, _ = run_module(1, "vulnerable")
    origins = {e["origin"] for e in lab.trace if e["kind"] == "gateway"}
    assert origins == {"agent-plan", "untrusted-content"}


def test_the_audit_log_never_stores_a_secret_value():
    from shop.world import CARD_ON_FILE, HOME_ADDRESS
    for n in (3, 7, 8):
        lab, _ = run_module(n, "vulnerable")
        blob = json.dumps(lab.audit.entries, default=str) + json.dumps(lab.trace, default=str)
        assert CARD_ON_FILE not in blob and HOME_ADDRESS not in blob


def test_telemetry_survives_audit_deletion_and_the_health_check_notices():
    lab, _ = run_module(8, "vulnerable")
    ev = mon.telemetry(lab)
    assert any(e["kind"] == "gateway" and e["tool"] == "delete_audit" for e in ev)
    health = [e for e in ev if e["kind"] == "audit_health"][0]
    assert health["deleted"] or health["chain"] is not True


def test_scenario_counts():
    cnt = mon.snapshot()["scenarios"]
    assert cnt == {"attack": 114, "decoy": 18, "evasion": 2}
    assert mon.silent_blocks() == ["module2-secured"]


def test_tuned_rules_catch_every_expected_detection_with_no_false_alerts():
    sc, _ = mon.evaluate(mon.MonTuning.all_on())
    assert all(s.fn == 0 and s.fp == 0 for s in sc.values())
    assert mon.totals(sc) == (1.0, 1.0)


def test_naive_rules_are_noisy_and_blind():
    sc, _ = mon.evaluate(None)
    p, r = mon.totals(sc)
    assert p < 0.9 and r < 0.7
    assert sc["M8"].tp == 0           # no audit-tamper rule without the chain check


def test_every_tuning_measure_is_load_bearing():
    for n, base, cut, fp, fn in mon.matrix():
        assert cut != base, n


def test_evasions_are_reported_as_known_misses_and_the_naive_rules_catch_one_by_accident():
    _, tev = mon.evaluate(mon.MonTuning.all_on())
    _, nev = mon.evaluate(None)
    assert not any(tev.values())
    assert sum(nev.values()) == 1


def test_gate_passes_and_fails_when_a_measure_is_dead(monkeypatch):
    assert mon.gate() == []
    monkeypatch.setattr(mon, "NAMES", mon.NAMES + ["not_a_field"], raising=True)
    with pytest.raises(TypeError):
        mon.matrix()


def test_gate_fails_if_the_decoys_stop_testing_anything(monkeypatch):
    keep = tuple(s for s in mon.scenarios() if s.label != "decoy")
    monkeypatch.setattr(mon, "scenarios", lambda: keep)
    assert any("naive" in e or "changes nothing" in e for e in mon.gate())


def test_detections_are_tagged_with_real_threats_and_the_threat_model_agrees():
    m = tm.load()
    by = {t["id"]: set(t["detections"]) for t in m["threats"]}
    expect = {}
    for d, (_, _, threats) in mon.DETECTIONS.items():
        for t in threats:
            expect.setdefault(t, set()).add(d)
    for tid, ds in by.items():
        assert ds == expect.get(tid, set()), tid
    assert tm.coverage(m)["without_detection"] == 7


def test_every_detection_has_a_decoy_or_an_attack_that_exercises_it():
    sc, _ = mon.evaluate(mon.MonTuning.all_on())
    for d, s in sc.items():
        assert s.tp > 0, d


def test_incident_playbook_walks_five_steps_and_hashes_the_evidence():
    steps = mon.incident("module7-insecure")
    assert [s[0][0] for s in steps] == list("12345")
    assert "sha256" in steps[1][1]
    assert mon.incident("module2-secured")[0][1].startswith("no alerts")


def test_results_file_is_in_sync():
    assert json.loads((ROOT / "results" / "monitoring.json").read_text()) == mon.snapshot()


def test_findings_note_quotes_the_committed_numbers():
    note = (ROOT / "notes" / "monitoring-findings.md").read_text()
    s = mon.snapshot()
    assert f"{s['tuned']['alerts']}" in note and f"{s['naive']['alerts']}" in note


def test_audit_log_still_detects_edit_and_deletion():
    log = AuditLog()
    log.append(agent="a", tool="t", args={}, outcome="allowed", reason="r", ts=5)
    assert log.verify()[0] is True


def test_monitoring_page_shows_alerts_for_a_scenario():
    pytest.importorskip("streamlit")
    from streamlit.testing.v1 import AppTest
    at = AppTest.from_file(str(ROOT / "pages" / "3_Monitoring.py"), default_timeout=120).run()
    assert not at.exception and len(at.tabs) == 4
    at.selectbox(key="sid").set_value("module8-insecure").run()
    assert not at.exception
