import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import pandas as pd  # noqa: E402

import evidence  # noqa: E402
import regulation  # noqa: E402


def fresh():
    return evidence.tables(), regulation.tables()


def run(t, r):
    return regulation.check(r, t["controls"], t["claims"], t["stages"])


def test_regulation_map_passes_all_checks():
    t, r = fresh()
    res = run(t, r)
    assert res["ok"], res["problems"]


def test_every_control_has_a_required_element():
    t, r = fresh()
    el = r["regulation_elements"]
    for cid in t["controls"].control_id:
        assert ((el.control_id == cid) & (el.status == "required")).any(), cid


def test_summary_counts_add_up():
    t, r = fresh()
    summ = regulation.summary(r, t["controls"])
    el = r["regulation_elements"]
    for row in summ.itertuples():
        assert row.required + row.optional + row.not_found == int((el.control_id == row.control_id).sum())
        assert row.coverage in {"fully required", "partly required", "not required"}


def test_unknown_section_is_caught():
    t, r = fresh()
    r["regulation_elements"].loc[0, "section"] = "9.99"
    assert any("unknown section" in p for p in run(t, r)["problems"])


def test_not_found_with_a_section_is_caught():
    t, r = fresh()
    i = r["regulation_elements"].index[r["regulation_elements"].status == "not_found"][0]
    r["regulation_elements"].loc[i, "section"] = "5.4"
    assert any("is not_found but names section" in p for p in run(t, r)["problems"])


def test_cited_section_missing_from_checked_is_caught():
    t, r = fresh()
    i = r["regulation_elements"].index[r["regulation_elements"].status == "required"][0]
    r["regulation_elements"].loc[i, "checked"] = "6.3"
    assert any("missing from its checked list" in p for p in run(t, r)["problems"])


def test_unused_clause_is_caught():
    t, r = fresh()
    extra = r["clauses"].iloc[[0]].copy()
    extra.loc[:, "section"] = "4.3"
    r["clauses"] = pd.concat([r["clauses"], extra], ignore_index=True)
    assert "section 4.3: listed but not used" in run(t, r)["problems"]


def test_enforcement_claim_must_exist():
    t, r = fresh()
    r["enforcement"].loc[0, "claim_id"] = "C99"
    assert any("unknown claim C99" in p for p in run(t, r)["problems"])
