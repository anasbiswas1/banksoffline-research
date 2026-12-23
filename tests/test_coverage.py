import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import pandas as pd
import pytest
import coverage as cov


@pytest.fixture
def case():
    here = os.path.dirname(__file__)
    c = os.path.join(here, "..", "case")
    if not os.path.exists(os.path.join(c, "controls.csv")):
        c = "/tmp/casedata"
    return {
        "stages": pd.read_csv(os.path.join(c, "stages.csv")),
        "controls": pd.read_csv(os.path.join(c, "controls.csv")),
        "elements": pd.read_csv(os.path.join(c, "regulation_elements.csv")),
        "ranking": pd.read_csv(os.path.join(c, "control_ranking.csv")),
    }


def test_chain_of():
    assert cov.chain_of(1) == "intrusion"
    assert cov.chain_of(7) == "intrusion"
    assert cov.chain_of(8) == "fraud"
    with pytest.raises(KeyError):
        cov.chain_of(99)


def test_every_stage_covered(case):
    d = cov.stage_depth(case["stages"], case["controls"])
    assert len(d) == 8
    assert (d["depth"] > 0).all()
    assert d["uncovered"].sum() == 0


def test_single_point_stages_are_depth_one(case):
    d = cov.stage_depth(case["stages"], case["controls"])
    singles = set(d[d["single_point"]]["stage"])
    assert singles == {3, 4, 7, 8}
    for s in singles:
        assert d[d["stage"] == s]["depth"].iloc[0] == 1


def test_depth_counts_match_controls(case):
    d = cov.stage_depth(case["stages"], case["controls"])
    # stage 1 is acted on by D1, D2 and D8
    row = d[d["stage"] == 1].iloc[0]
    assert row["depth"] == 3
    assert set(row["controls"].split(";")) == {"D1", "D2", "D8"}


def test_both_chains_broken_but_fraud_fragile(case):
    d = cov.stage_depth(case["stages"], case["controls"])
    ch = cov.chain_summary(d)
    assert ch["broken"].all()
    fragile = set(ch[ch["single_control"]]["chain"])
    assert fragile == {"fraud"}
    intr = ch[ch["chain"] == "intrusion"].iloc[0]
    assert intr["break_points"] == 7
    assert intr["earliest_break"] == 1


def test_adoption_curve_monotone(case):
    order = list(case["ranking"].sort_values("rank")["control_id"]) + ["D8"]
    cu = cov.adoption_curve(order, case["stages"], case["controls"], case["elements"])
    assert len(cu) == len(order) + 1
    for col in ["stages_covered", "chains_broken", "techniques_covered", "required_met"]:
        assert cu[col].is_monotonic_increasing
    last = cu.iloc[-1]
    assert last["stages_covered"] == 8
    assert last["chains_broken"] == 2
    assert last["required_met"] == 24


def test_fraud_chain_breaks_only_with_d7(case):
    order = list(case["ranking"].sort_values("rank")["control_id"]) + ["D8"]
    cu = cov.adoption_curve(order, case["stages"], case["controls"], case["elements"])
    before_d7 = cu[cu["step"] < cu[cu["added"] == "D7"]["step"].iloc[0]]
    assert (before_d7["chains_broken"] <= 1).all()
    at_d7 = cu[cu["added"] == "D7"].iloc[0]
    assert at_d7["chains_broken"] == 2


def test_regulatory_coverage(case):
    reg = cov.regulatory_coverage(case["elements"], case["controls"])
    assert reg["elements_total"] == 31
    assert reg["required"] == 24
    assert reg["required_met_by_framework"] == 24
    assert reg["not_in_rulebooks"] == 2
    assert set(reg["beyond_rulebooks"]) == {"D7", "D8"}


def test_techniques_total_is_unique_count(case):
    order = list(case["ranking"].sort_values("rank")["control_id"]) + ["D8"]
    cu = cov.adoption_curve(order, case["stages"], case["controls"], case["elements"])
    assert cu.iloc[-1]["techniques_total"] == 19
    assert cu.iloc[-1]["techniques_covered"] == 19
