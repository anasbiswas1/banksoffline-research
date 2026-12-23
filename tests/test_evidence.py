import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import evidence  # noqa: E402


def fresh():
    return evidence.tables()


def test_evidence_base_passes_all_checks():
    result = evidence.check(fresh())
    assert result["ok"], result["problems"]


def test_every_stage_has_a_control():
    result = evidence.check(fresh())
    assert all(result["counts"]["controls_per_stage"].values())


def test_stage_seven_is_covered_by_d3():
    assert "D3" in evidence.check(fresh())["counts"]["controls_per_stage"]["7"]


def test_conflicts_are_recorded_both_ways():
    cl = fresh()["claims"].set_index("claim_id")
    for cid, row in cl.iterrows():
        for other in [x for x in row.conflicts_with.split(";") if x]:
            assert cid in cl.loc[other, "conflicts_with"].split(";")


def test_uncovered_stage_is_caught():
    t = fresh()
    t["controls"] = t["controls"][t["controls"].control_id != "D3"].reset_index(drop=True)
    problems = evidence.check(t)["problems"]
    assert "stage 7: no control acts on it" in problems


def test_unknown_source_is_caught():
    t = fresh()
    t["claims"].loc[0, "source_ids"] = "S99"
    assert any("unknown source S99" in p for p in evidence.check(t)["problems"])


def test_one_sided_conflict_is_caught():
    t = fresh()
    i = t["claims"].index[t["claims"].claim_id == "C08"][0]
    t["claims"].loc[i, "conflicts_with"] = ""
    assert any("not recorded both ways" in p for p in evidence.check(t)["problems"])


def test_claim_after_cutoff_is_caught():
    t = fresh()
    t["claims"].loc[0, "event_end"] = "2026-12-30"
    assert any(p.startswith("C01: event dates") for p in evidence.check(t)["problems"])


def test_malformed_attack_id_is_caught():
    t = fresh()
    t["stages"].loc[0, "attack_ids"] = "T19O"
    assert any("malformed ATT&CK id" in p for p in evidence.check(t)["problems"])


def test_write_produces_four_tables(tmp_path):
    paths = evidence.write(fresh(), tmp_path / "case")
    assert sorted(p.name for p in paths) == ["claims.csv", "controls.csv", "sources.csv", "stages.csv"]
