import sys
from math import comb
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import robust  # noqa: E402


def test_link_probability_closed_form():
    assert robust.link_probability(30, 6, 1) == pytest.approx(6 / 36)
    assert robust.link_probability(30, 6, 5) == pytest.approx(1 - comb(30, 5) / comb(36, 5))
    assert robust.link_probability(30, 0, 10) == 0.0
    assert robust.link_probability(30, 6, 0) == 0.0
    assert robust.link_probability(30, 6, 31) == 1.0          # more addresses than real links: a marker is certain
    assert robust.link_probability(30, 6, 500) == 1.0


def test_link_probability_rises_with_markers_and_reuse():
    by_markers = [robust.link_probability(30, j, 5) for j in (1, 3, 6, 12)]
    by_reuse = [robust.link_probability(30, 6, n) for n in (1, 2, 3, 5, 10, 20)]
    assert by_markers == sorted(by_markers) and by_reuse == sorted(by_reuse)
    with pytest.raises(ValueError):
        robust.link_probability(-1, 6, 1)


def test_markers_needed_is_the_smallest_count():
    j = robust.markers_needed(30, 10, 0.95)
    assert robust.link_probability(30, j, 10) >= 0.95 > robust.link_probability(30, j - 1, 10)
    assert robust.markers_needed(30, 0) is None


def test_simulation_follows_the_closed_form():
    df = robust.reuse_runs(range(1, 6), real_links=30, marker_counts=(3, 6), reused=(1, 5, 20), groups=300)
    s = robust.summarise(df, ["markers", "reused"])
    assert (abs(s.linked_share_mean - s.expected) < 0.05).all()
    assert int(s.links_outside_pairs.sum()) == 0             # the rule never links two different pairs


def test_a_pair_that_recognises_every_marker_is_not_linked():
    s = robust.summarise(robust.recognised_runs(range(1, 4), recognised=(0, 3, 6), groups=200), ["recognised"])
    share = dict(zip(s.recognised, s.linked_share_mean))
    assert share[6] == 0.0 and share[0] > share[3] > 0.0
    with pytest.raises(ValueError):
        robust.reuse_trial(1, 30, 6, 5, recognised=7)


def test_trial_is_repeatable():
    assert robust.reuse_trial(3, 30, 6, 5) == robust.reuse_trial(3, 30, 6, 5)
