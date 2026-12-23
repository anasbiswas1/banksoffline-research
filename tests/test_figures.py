import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import evidence  # noqa: E402
import figures  # noqa: E402
import regulation  # noqa: E402


def test_every_claim_has_a_timeline_label():
    assert set(evidence.tables()["claims"].claim_id) <= set(figures.SHORT)


def test_every_control_and_section_has_a_figure_name():
    t, r = evidence.tables(), regulation.tables()
    assert set(t["controls"].control_id) <= set(figures.CONTROL_NAMES)
    assert set(r["clauses"].section) <= set(figures.SECTION_SHORT)


def test_figures_are_written(tmp_path):
    t, r = evidence.tables(), regulation.tables()
    paths = [figures.fig_timeline(t["claims"], tmp_path / "f1.png"),
             figures.fig_pipeline(t["stages"], t["controls"], tmp_path / "f2.png"),
             figures.fig_regulation(r["clauses"], r["regulation_elements"], t["controls"], tmp_path / "f3.png")]
    assert all(p.exists() and p.stat().st_size > 50_000 for p in paths)
