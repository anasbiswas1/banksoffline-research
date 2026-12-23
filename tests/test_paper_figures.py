import json
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import pandas as pd  # noqa: E402
import pytest  # noqa: E402

import evidence  # noqa: E402
import nistmap  # noqa: E402
import paper_charts  # noqa: E402
import paper_figures  # noqa: E402
import ranking  # noqa: E402
import regulation  # noqa: E402


@pytest.fixture()
def low_dpi(monkeypatch):
    monkeypatch.setattr(paper_figures, "DPI", 60)
    monkeypatch.setattr(paper_charts, "DPI", 60)


def tables():
    t, r = evidence.tables(), regulation.tables()
    return t, r["regulation_elements"], ranking.rank(t["controls"])


def report():
    p = ROOT / "reports" / "06_robustness.json"
    if p.exists():
        return json.loads(p.read_text())
    return {"recorded_log": {"lines": 1_200_000, "sessions": 4321, "answered_404": 321, "markers_per_session": 6,
                             "session_gap_seconds": 1800, "days_replayed": ["2019-01-22", "2019-01-23"],
                             "per_day": {"share_of_browser_sessions_on_a_shared_address": 0.17}}}


def test_every_claim_has_a_lane_and_a_label():
    t, _, _ = tables()
    ids = set(t["claims"].claim_id)
    assert ids == set(paper_figures.LANE_OF)
    assert ids - {paper_figures.COUNT_CLAIM} == set(paper_figures.SHORT)
    assert set(paper_figures.LANE_OF.values()) == {k for k, *_ in paper_figures.LANES} | {"count"}
    assert set(t["claims"].claim_type) <= set(paper_figures.TYPE_STYLE)


def test_reported_counts_are_read_from_the_claim():
    t, _, _ = tables()
    got = paper_figures.reported_counts(t["claims"])
    assert got == [(date(2026, 12, 21), 17), (date(2026, 12, 22), 25), (date(2026, 12, 23), 34)]


def test_warning_window_matches_the_claims():
    t, _, _ = tables()
    c = t["claims"].set_index("claim_id")
    fix, hit, alert = (date.fromisoformat(c.loc[k, "event_start"]) for k in
                       (paper_figures.FIX_CLAIM, paper_figures.FIRST_HIT_CLAIM, paper_figures.ALERT_CLAIM))
    assert (hit - fix).days == 44 and (hit - alert).days == 4


def test_every_control_is_placed_in_one_zone():
    t, _, _ = tables()
    placed = [c for z in paper_figures.ZONES for c in z[7]]
    assert sorted(placed) == sorted(t["controls"].control_id)
    assert paper_figures.OWN in placed
    stages = sorted(k for _, ks in paper_figures.PHASES for k in ks)
    assert stages == sorted(int(s) for s in t["stages"].stage)


def test_framework_facts_come_from_the_tables():
    t, el, rk = tables()
    f = paper_figures.framework_facts(t["stages"], t["controls"], el, rk)
    assert f["stages"] == 8 and f["stages_with_a_control"] == 8
    assert f["first_low_cost"] == ["D2", "D1", "D3", "D4"] and f["stages_by_first_low_cost"] == 6
    assert f["elements"] == len(el) == 31 and f["elements_required"] == int((el.status == "required").sum()) == 24
    assert f["acted"][1] == ["D1", "D2", "D8"] and f["acted"][8] == ["D7"]


def test_diagrams_are_drawn_without_overlapping_labels(tmp_path, low_dpi):
    t, el, rk = tables()
    paths = paper_figures.make_all(tmp_path, t["claims"], t["stages"], t["controls"], el, rk, report())
    assert sorted(p.name for p in paths) == sorted(f"{n}.{e}" for n in ("fig1_timeline", "fig2_framework", "fig4_mechanism",
                                                                         "fig5_replay") for e in ("png", "pdf"))
    assert all(p.stat().st_size > 2000 for p in paths)
    assert not any(paper_figures.OVERLAPS.values())


def test_a_claim_without_a_lane_is_refused(tmp_path, low_dpi):
    t, _, _ = tables()
    extra = t["claims"].iloc[[0]].copy()
    extra["claim_id"] = "C99"
    with pytest.raises(ValueError):
        paper_figures.fig_timeline(pd.concat([t["claims"], extra]), tmp_path)


def test_a_control_without_a_zone_is_refused(tmp_path, low_dpi):
    t, el, rk = tables()
    with pytest.raises(ValueError):
        paper_figures.fig_framework(t["stages"], t["controls"].iloc[:-1], el, rk, tmp_path)


def test_guideline_map_has_a_title_for_every_section(tmp_path, low_dpi):
    t, el, _ = tables()
    secs = {k for r in el.requires for k in paper_charts._keys(r)}
    assert secs <= set(paper_charts.SECTION_SHORT)
    nm = nistmap.tables(el)["nist_csf_map"]
    paths = paper_charts.fig_guideline_map(el, t["controls"], nm, tmp_path)
    assert [p.name for p in paths] == ["fig3_guideline_map.png", "fig3_guideline_map.pdf"]
    assert all(p.stat().st_size > 2000 for p in paths)


def test_result_charts_are_drawn_from_small_tables(tmp_path, low_dpi):
    summary = pd.DataFrame({"mode": ["marker", "ip", "similarity"], "seeds": [3, 3, 3],
                            "precision_mean": [1.0, 0.0, 0.01], "precision_min": [1.0, 0.0, 0.0],
                            "precision_max": [1.0, 0.0, 0.02], "recall_mean": [1.0, 0.0, 0.14],
                            "recall_min": [1.0, 0.0, 0.02], "recall_max": [1.0, 0.0, 0.5],
                            "customer_cost_mean": [0.0, 63.0, 308.0], "customer_cost_min": [0, 60, 286],
                            "customer_cost_max": [0, 67, 328]})
    days = ["d1", "d2"]
    replay = pd.DataFrame([{"day": d, "marker_bits": b, "false_links": fl, "false_link_bound": bd,
                            "recorded_sessions_blocked": blk}
                           for d in days for b, fl, bd, blk in ((16, 40000, 50000.0, 23000), (32, 2, 5.0, 4),
                                                                (64, 0, 1e-9, 0))])
    base = pd.DataFrame({"day": days, "address_recorded_sessions_blocked": [11000, 10500],
                         "similarity_recorded_sessions_blocked_floor": [3900, 4100]})
    reuse = pd.DataFrame([{"markers": j, "reused": n, "seeds": 3, "linked_share_mean": m, "linked_share_min": m - 0.02,
                           "linked_share_max": m + 0.02} for j in (1, 6) for n, m in ((1, 0.1), (5, 0.4), (10, 0.7))])
    depth = pd.DataFrame({"stage": [1, 2, 3], "chain": ["intrusion", "intrusion", "fraud"],
                          "controls": ["D1;D8", "D3", "D7"], "depth": [2, 1, 1], "single_point": [False, True, True]})
    curve = pd.DataFrame({"added": ["(none)", "D1", "D3", "D7", "D8"], "stages_covered": [0, 1, 2, 3, 3],
                          "required_met": [0, 4, 7, 10, 14], "required_total": [14] * 5})
    made = (paper_charts.fig_detector(summary, tmp_path) + paper_charts.fig_recorded(replay, base, tmp_path)
            + paper_charts.fig_reuse(reuse, 30, tmp_path) + paper_charts.fig_coverage(depth, curve, tmp_path))
    assert sorted(p.name for p in made) == sorted(f"{n}.{e}" for n in ("fig6_detector", "fig7_recorded", "fig8_reuse",
                                                                        "fig9_coverage") for e in ("png", "pdf"))
    assert all(p.stat().st_size > 2000 for p in made)


def test_method_names_are_the_papers():
    assert paper_charts.METHODS["marker"][0] == "Marked breadcrumbs (D8)"
    assert paper_charts.METHODS["ip"][0] == "Shared-address linking"
    assert paper_charts.METHODS["similarity"][0] == "Behavioural-similarity linking"
