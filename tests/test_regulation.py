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
        total = row.required + row.recommended + row.partly + row.not_found
        assert total == int((el.control_id == row.control_id).sum())
        assert row.coverage in {"fully required", "partly required", "not required"}


def test_in_force_flag_follows_the_2023_guideline():
    _, r = fresh()
    el = r["regulation_elements"]
    for row in el.itertuples():
        expected = any(k.strip().startswith("ICT") for k in row.requires.split(";") if k.strip())
        assert row.in_force_during_incident == expected


def test_required_without_a_section_is_caught():
    t, r = fresh()
    i = r["regulation_elements"].index[r["regulation_elements"].status == "required"][0]
    r["regulation_elements"].loc[i, "requires"] = ""
    assert any("names no requiring section" in p for p in run(t, r)["problems"])


def test_partly_with_a_requiring_section_is_caught():
    t, r = fresh()
    i = r["regulation_elements"].index[r["regulation_elements"].status == "partly"][0]
    r["regulation_elements"].loc[i, "requires"] = "ICT 5.4"
    assert any("is partly but names a requiring section" in p for p in run(t, r)["problems"])


def test_unknown_section_is_caught():
    t, r = fresh()
    r["regulation_elements"].loc[0, "requires"] = "ICT 9.99"
    assert any("unknown section 'ICT 9.99'" in p for p in run(t, r)["problems"])


def test_unused_section_is_caught():
    t, r = fresh()
    extra = pd.DataFrame([("ICT 4.3", "ICT", "4.3", "Incident Management", 14)], columns=r["clauses"].columns)
    r["clauses"] = pd.concat([r["clauses"], extra], ignore_index=True)
    assert "section ICT 4.3: listed but not used" in run(t, r)["problems"]


def test_enforcement_only_uses_rules_in_force():
    t, r = fresh()
    r["enforcement"].loc[0, "sections"] = "CSF 4.1.2"
    assert any("was not yet due during the incident" in p for p in run(t, r)["problems"])


def test_enforcement_claim_must_exist():
    t, r = fresh()
    r["enforcement"].loc[0, "claim_id"] = "C99"
    assert any("unknown claim C99" in p for p in run(t, r)["problems"])
