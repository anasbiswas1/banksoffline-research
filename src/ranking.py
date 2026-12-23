"""Order of adoption for the established controls, by protection per unit of cost.

An attack runs as a chain of stages. A control that stops stage s also prevents every later stage of the same chain,
so a control's protection is the number of stages it can cut off, counted from the earliest stage it acts on:

    prevented(D) = max over s in S(D) of ( |C(s)| - pos(s) + 1 )
    score(D)     = prevented(D) / w(cost(D)),  w(low) = 1, w(medium) = 2

where S(D) is the set of stages D acts on, C(s) the chain holding stage s and pos(s) its position in that chain.
Ties are broken by the number of stages acted on (more is more defence in depth), then by control id.

Only D1 to D7 are ranked here. D8 is the method under test, so it enters the order only from lab measurements.
"""
from __future__ import annotations

from pathlib import Path

import pandas as pd

CHAINS = {"intrusion": [1, 2, 3, 4, 5, 6, 7], "fraud": [8]}
COST_WEIGHT = {"low": 1, "medium": 2, "high": 3}
EXCLUDED = {"D8"}


def chain_of(stage: int) -> tuple[str, list[int]]:
    for name, chain in CHAINS.items():
        if stage in chain:
            return name, chain
    raise KeyError(f"stage {stage} is in no chain")


def prevented(stages: list[int]) -> int:
    best = 0
    for s in stages:
        _, chain = chain_of(s)
        best = max(best, len(chain) - chain.index(s))
    return best


def rank(controls: pd.DataFrame) -> pd.DataFrame:
    rows = []
    for c in controls.itertuples():
        if c.control_id in EXCLUDED:
            continue
        stages = [int(x) for x in str(c.stages).split(";") if x]
        prev = prevented(stages)
        w = COST_WEIGHT[c.cost]
        rows.append({"control_id": c.control_id, "name": c.name, "stages": c.stages, "cost": c.cost,
                     "earliest_stage": min(stages), "stages_acted_on": len(stages), "prevented": prev,
                     "score": prev / w})
    df = pd.DataFrame(rows).sort_values(["score", "stages_acted_on", "control_id"],
                                        ascending=[False, False, True]).reset_index(drop=True)
    df.insert(0, "rank", range(1, len(df) + 1))
    return df


def write(df: pd.DataFrame, case_dir: Path) -> Path:
    case_dir.mkdir(parents=True, exist_ok=True)
    p = case_dir / "control_ranking.csv"
    df.to_csv(p, index=False)
    return p
