import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import pandas as pd  # noqa: E402

import evidence  # noqa: E402
import nistmap  # noqa: E402
import regulation  # noqa: E402


def fresh():
    el = regulation.tables()["regulation_elements"]
    return el, nistmap.tables(el)


def test_map_passes_all_checks():
    el, t = fresh()
    res = nistmap.check(t, el)
    assert res["ok"], res["problems"]
    assert res["elements"] == len(el) == 31
    assert sum(res["by_fit"].values()) == 31


def test_every_checklist_element_is_mapped_once_and_in_order():
    el, t = fresh()
    m = t["nist_csf_map"]
    assert list(zip(m.control_id, m.element)) == list(zip(el.control_id, el.element))
    assert list(m.bangladesh_bank_status) == list(el.status)


def test_identifiers_are_well_formed_and_in_core_order():
    _, t = fresh()
    subs = list(t["nist_csf_subcategories"].subcategory)
    assert subs == sorted(subs, key=nistmap.core_key)
    for s in subs:
        assert nistmap.function(s) in nistmap.FUNCTIONS
        assert nistmap.category(s) in dict(nistmap.CATEGORIES)


def test_bank_sections_are_not_mistaken_for_nist_identifiers():
    _, t = fresh()
    for cell in t["nist_csf_map"].nist_csf_2_0:
        for s in nistmap.ids(cell):
            assert not s.startswith(("CSF ", "ICT "))


def test_none_lists_nothing_and_loose_fits_carry_a_note():
    _, t = fresh()
    m = t["nist_csf_map"]
    assert (m[m.fit == "none"].nist_csf_2_0 == "").all()
    assert (m[m.fit != "none"].nist_csf_2_0 != "").all()
    assert (m[m.fit != "direct"].note.str.len() > 0).all()


def test_missing_element_is_caught():
    el, t = fresh()
    t["nist_csf_map"] = t["nist_csf_map"].iloc[1:].reset_index(drop=True)
    assert any("map and checklist differ" in p for p in nistmap.check(t, el)["problems"])


def test_unknown_subcategory_is_caught():
    el, t = fresh()
    t["nist_csf_map"].loc[0, "nist_csf_2_0"] = "PR.ZZ-99"
    assert any("not in the list" in p for p in nistmap.check(t, el)["problems"])


def test_none_with_a_subcategory_is_caught():
    el, t = fresh()
    i = t["nist_csf_map"].index[t["nist_csf_map"].fit == "none"][0]
    t["nist_csf_map"].loc[i, "nist_csf_2_0"] = "RS.CO-02"
    assert any("is none but lists a subcategory" in p for p in nistmap.check(t, el)["problems"])


def test_per_control_counts_add_up():
    el, t = fresh()
    controls = evidence.tables()["controls"]
    summ = nistmap.per_control(t, controls)
    assert list(summ.control_id) == list(controls.control_id)
    assert int(summ.elements.sum()) == 31
    for row in summ.itertuples():
        assert row.direct + row.nearest + row.none == row.elements == int((el.control_id == row.control_id).sum())
        assert row.subcategories


def test_cross_table_totals():
    el, t = fresh()
    x = nistmap.cross(t)
    assert int(x["all"].sum()) == 31
    for row in x.itertuples():
        assert row.direct + row.nearest + row.none == row.all == int((el.status == row.bangladesh_bank_status).sum())


def test_compact_form():
    assert nistmap.compact("ID.RA-01; ID.RA-06; PR.PS-02") == "ID.RA-01, -06; PR.PS-02"
    assert nistmap.compact("") == ""


def test_control_names_match_the_paper():
    names = dict(zip(*[evidence.tables()["controls"][c] for c in ("control_id", "name")]))
    assert names["D3"] == "Website and web server guard"
    assert names["D8"] == "Selective response"


def test_write_makes_three_tables(tmp_path):
    el, t = fresh()
    summ = nistmap.per_control(t, evidence.tables()["controls"])
    paths = nistmap.write(t, summ, tmp_path)
    assert sorted(p.name for p in paths) == ["nist_csf_map.csv", "nist_csf_subcategories.csv", "nist_csf_summary.csv"]
    back = pd.read_csv(tmp_path / "nist_csf_map.csv", keep_default_na=False)
    assert len(back) == 31
