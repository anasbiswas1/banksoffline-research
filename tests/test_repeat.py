import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import repeat  # noqa: E402
import traffic  # noqa: E402


def test_scaled_counts_keep_the_shape_of_the_mix():
    c = repeat.scaled_counts(4)
    assert c["B1"] == 4 * repeat.BASE["B1"] and c["H2"] == 4 * repeat.BASE["H2"]
    assert c["B2_customers"] // c["B2_ips"] == repeat.BASE["B2_customers"] // repeat.BASE["B2_ips"]
    assert c["B5_scans"] == repeat.BASE["B5_scans"] and c["H2_workers"] == repeat.BASE["H2_workers"]


def test_false_link_bound():
    assert repeat.false_link_bound(100, 1000, 8) == 100.0          # never more than the requests made
    assert repeat.false_link_bound(457, 3660, 64) < 1e-12
    assert repeat.false_link_bound(200, 4096, 16) == 200 * 4096 / 2 ** 16


def test_marker_space_requests_counts_only_marker_paths():
    events = [{"kind": "serve", "path": ""}, {"kind": "req", "path": "/login"},
              {"kind": "req", "path": "/_m/abcd"}, {"kind": "req", "path": "/_m/0000"}]
    assert repeat.marker_space_requests(events) == 2


def test_no_false_links_at_full_length_and_some_at_eight_bits():
    d = traffic.generate(seed=3, b=64)
    res, _ = repeat._marker(d)
    assert repeat.false_links(res, d["sessions"]) == 0
    d8 = traffic.generate(seed=3, b=8)
    res8, _ = repeat._marker(d8)
    assert repeat.false_links(res8, d8["sessions"]) > 0


def test_repeat_main_and_summary():
    df = repeat.repeat_main([1, 2])
    assert len(df) == 6 and set(df["mode"]) == {"marker", "ip", "similarity"}
    marker = df[df["mode"] == "marker"]
    assert (marker["precision"] == 1.0).all() and (marker["recall"] == 1.0).all()
    assert (marker["customer_cost"] == 0).all()
    s = repeat.summarise_main(df)
    assert list(s["mode"]) == ["marker", "ip", "similarity"] and (s["seeds"] == 2).all()


def test_sweep_and_scale_tables():
    sw = repeat.summarise_sweep(repeat.repeat_sweep([1, 2], bits=(8, 64)))
    assert list(sw["marker_bits"]) == [8, 64]
    assert sw.loc[sw["marker_bits"] == 64, "customer_cost_max"].iloc[0] == 0
    sc = repeat.summarise_scale(repeat.scale_runs([1], scales=(1, 2), bits=(64,)))
    assert list(sc["sessions"]) == [610, 1220]
    assert (sc["false_links_max"] == 0).all()
