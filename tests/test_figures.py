import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import evidence  # noqa: E402
import figures  # noqa: E402
import regulation  # noqa: E402


def test_every_claim_has_a_timeline_label():
    assert set(evidence.tables()["claims"].claim_id) <= set(figures.SHORT)


def test_every_control_and_section_has_a_figure_name():
    t, r = evidence.tables(), regulation.tables()
    assert set(t["controls"].control_id) <= set(figures.CONTROL_NAMES)
    assert set(r["clauses"].key) <= set(figures.SECTION_SHORT)


def test_figures_are_written(tmp_path):
    t, r = evidence.tables(), regulation.tables()
    paths = [figures.fig_timeline(t["claims"], tmp_path / "f1.png"),
             figures.fig_pipeline(t["stages"], t["controls"], tmp_path / "f2.png"),
             figures.fig_regulation(r["clauses"], r["regulation_elements"], t["controls"], tmp_path / "f3.png")]
    assert all(p.exists() and p.stat().st_size > 50_000 for p in paths)


def test_every_linking_method_has_a_figure_name():
    main = pd.read_csv(ROOT / "reports" / "02_main.csv")
    assert set(main["mode"]) <= set(figures.METHODS)


def test_result_and_framework_figures_are_written(tmp_path):
    t = evidence.tables()
    main = pd.read_csv(ROOT / "reports" / "02_main.csv")
    sweep = pd.read_csv(ROOT / "reports" / "02_marker_length_sweep.csv")
    depth = pd.read_csv(ROOT / "case" / "coverage_stage_depth.csv")
    curve = pd.read_csv(ROOT / "case" / "coverage_adoption_curve.csv")
    paths = [figures.fig_detector(main, tmp_path / "f4.png"),
             figures.fig_marker_sweep(sweep, tmp_path / "f5.png"),
             figures.fig_architecture(t["controls"], tmp_path / "f6.png"),
             figures.fig_coverage(depth, curve, tmp_path / "f7.png"),
             figures.fig_mechanism(tmp_path / "f8.png")]
    assert all(p.exists() and p.stat().st_size > 50_000 for p in paths)


def test_regulation_figure_accepts_tables_read_from_csv(tmp_path):
    t = evidence.tables()
    clauses = pd.read_csv(ROOT / "case" / "clauses.csv")
    elements = pd.read_csv(ROOT / "case" / "regulation_elements.csv")
    p = figures.fig_regulation(clauses, elements, t["controls"], tmp_path / "f3.png")
    assert p.exists() and p.stat().st_size > 50_000


def test_figures_are_saved_at_600_dpi(tmp_path):
    from PIL import Image

    p = figures.fig_mechanism(tmp_path / "f8.png")
    with Image.open(p) as im:
        assert min(im.info["dpi"]) > 599


def test_result_figures_accept_repeat_summaries(tmp_path):
    import repeat

    ms = repeat.summarise_main(repeat.repeat_main([1, 2]))
    ss = repeat.summarise_sweep(repeat.repeat_sweep([1, 2], bits=(8, 32, 64)))
    paths = [figures.fig_detector(ms, tmp_path / "f4.png"), figures.fig_marker_sweep(ss, tmp_path / "f5.png")]
    assert all(p.exists() and p.stat().st_size > 50_000 for p in paths)


def test_reuse_and_recorded_traffic_figures_are_written(tmp_path):
    from PIL import Image

    import robust

    s = robust.summarise(robust.reuse_runs([1, 2], groups=50), ["markers", "reused"])
    rep = pd.DataFrame({"day": ["d1", "d1", "d2", "d2"], "marker_bits": [16, 64, 16, 64],
                        "false_links": [900, 0, 700, 0], "false_link_bound": [2000.0, 1e-9, 1800.0, 1e-9],
                        "recorded_sessions_blocked": [1500, 0, 1300, 0]})
    base = pd.DataFrame({"day": ["d1", "d2"], "address_recorded_sessions_blocked": [40000, 52000],
                         "similarity_recorded_sessions_blocked_floor": [9000, 11000]})
    paths = [figures.fig_reuse(s, 30, tmp_path / "f9.png"), figures.fig_recorded(rep, base, tmp_path / "f10.png")]
    for p in paths:
        assert p.exists() and p.stat().st_size > 50_000
        with Image.open(p) as im:
            assert min(im.info["dpi"]) > 599 and im.size[0] / 600 <= 7.3
