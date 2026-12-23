import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import evidence  # noqa: E402
import ranking  # noqa: E402


def test_prevented_counts_the_rest_of_the_chain():
    assert ranking.prevented([1]) == 7
    assert ranking.prevented([7]) == 1
    assert ranking.prevented([3, 5]) == 5
    assert ranking.prevented([8]) == 1


def test_method_under_test_is_not_ranked():
    df = ranking.rank(evidence.tables()["controls"])
    assert "D8" not in set(df.control_id)
    assert list(df["rank"]) == list(range(1, len(df) + 1))


def test_order_follows_the_stated_rule():
    df = ranking.rank(evidence.tables()["controls"])
    keys = list(zip(-df.score, -df.stages_acted_on, df.control_id))
    assert keys == sorted(keys)


def test_medium_cost_halves_the_score():
    df = ranking.rank(evidence.tables()["controls"]).set_index("control_id")
    assert df.loc["D6", "score"] == df.loc["D6", "prevented"] / 2
