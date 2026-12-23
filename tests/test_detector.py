import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import detector  # noqa: E402
import evaluate  # noqa: E402
import traffic  # noqa: E402

SMALL = {"B1": 60, "B2_customers": 30, "B2_ips": 3, "B3a": 10, "B3b": 6, "B4": 4, "B5": 20, "B5_scans": 4,
         "B7": 8, "H1": 10, "H2": 3, "H2_workers": 4}


def run(d):
    sc = dict(zip(d["sessions"].session, d["sessions"].customer))
    return detector.run_marker(d["events"], sc, d["b"], d["key"], d["J"], d["crawlers"])


def test_marker_is_deterministic_keyed_and_truncated():
    a = detector.marker("S1", 0, 64, b"k")
    assert a == detector.marker("S1", 0, 64, b"k")
    assert a != detector.marker("S1", 0, 64, b"other")
    assert a != detector.marker("S2", 0, 64, b"k")
    assert len(detector.marker("S1", 0, 32, b"k")) == 8


def test_union_find_groups():
    uf = detector.UnionFind()
    uf.union("a", "b")
    uf.union("b", "c")
    uf.union("x", "y")
    comps = [c for c in uf.components().values()]
    assert {"a", "b", "c"} in comps and {"x", "y"} in comps


def test_marker_rule_catches_hostile_only_at_full_length():
    d = traffic.generate(seed=2, b=64, counts=SMALL)
    r = run(d)
    s = evaluate.evaluate(r, d["sessions"])
    assert s["precision"] == 1.0 and s["recall"] == 1.0
    assert s["customer_cost"] == 0


def test_customer_guard_keeps_returning_customer():
    d = traffic.generate(seed=3, b=64, counts=SMALL)
    r = run(d)
    b7 = set(d["sessions"][d["sessions"].cls == "B7"].session)
    assert not (b7 & r.blocked)


def test_crawlers_are_not_linked():
    d = traffic.generate(seed=4, b=64, counts=SMALL)
    r = run(d)
    b4 = set(d["sessions"][d["sessions"].cls == "B4"].session)
    assert not (b4 & r.blocked)


def test_aggressive_reader_is_flagged_not_blocked():
    d = traffic.generate(seed=5, b=64, counts=SMALL)
    r = run(d)
    b3b = set(d["sessions"][d["sessions"].cls == "B3b"].session)
    assert b3b & set(r.risk)          # reads its own markers: risk raised
    assert not (b3b & r.blocked)      # but never linked to another session


def test_ip_baseline_blocks_shared_address_customers():
    d = traffic.generate(seed=6, b=64, counts=SMALL)
    sc = dict(zip(d["sessions"].session, d["sessions"].customer))
    si = dict(zip(d["sessions"].session, d["sessions"].ip))
    r = detector.run_ip(d["events"], sc, si, d["crawlers"])
    assert evaluate.customer_cost(r.blocked, d["sessions"]) > 0


def test_similarity_baseline_overlinks_more_than_marker():
    d = traffic.generate(seed=7, b=64, counts=SMALL)
    sc = dict(zip(d["sessions"].session, d["sessions"].customer))
    rm = run(d)
    rs = detector.run_similarity(d["events"], sc, traffic.features(d["events"], d["sessions"]))
    assert evaluate.customer_cost(rs.blocked, d["sessions"]) > evaluate.customer_cost(rm.blocked, d["sessions"])


def test_short_markers_cost_customers_and_long_markers_do_not():
    costs = {}
    for b in (8, 24, 64):
        d = traffic.generate(seed=8, b=b, counts=SMALL)
        costs[b] = evaluate.customer_cost(run(d).blocked, d["sessions"])
    assert costs[8] > 0
    assert costs[24] == 0 and costs[64] == 0


def test_markers_issued_matches_sessions():
    d = traffic.generate(seed=9, b=64, counts=SMALL)
    assert d["markers_issued"] == len(d["sessions"]) * d["J"]
