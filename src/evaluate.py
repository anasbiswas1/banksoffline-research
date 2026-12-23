"""Score the detector against the generated ground truth.

Pairwise precision and recall treat every unordered pair of sessions in one detected component as a predicted link, and
every pair in one true cooperation group as a true link. Customer cost counts benign sessions caught in any isolated
group, which is the headline measure. A per-class table shows where any blocking falls.
"""
from __future__ import annotations

from itertools import combinations

import pandas as pd

from traffic import BENIGN_CLASSES


def _pairs(groups: list[set]) -> set[frozenset]:
    out: set[frozenset] = set()
    for g in groups:
        for a, b in combinations(sorted(g), 2):
            out.add(frozenset((a, b)))
    return out


def true_groups(sessions: pd.DataFrame) -> list[set]:
    """Cooperation groups the detector is meant to catch: multi-session groups whose members are not benign.
    A benign multi-session group (a returning customer across two sessions) is not a detection target; leaving it
    unlinked is the correct outcome, and it is scored through customer cost, not recall."""
    members: dict[str, set] = {}
    benign: dict[str, bool] = {}
    for r in sessions.itertuples():
        members.setdefault(r.group, set()).add(r.session)
        benign[r.group] = benign.get(r.group, True) and bool(r.benign)
    return [m for gid, m in members.items() if len(m) > 1 and not benign[gid]]


def pair_scores(components: list[set], sessions: pd.DataFrame) -> dict:
    pred = _pairs(components)
    true = _pairs(true_groups(sessions))
    tp = len(pred & true)
    prec = tp / len(pred) if pred else 1.0
    rec = tp / len(true) if true else 1.0
    f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
    return {"predicted_pairs": len(pred), "true_pairs": len(true), "true_positive_pairs": tp,
            "precision": round(prec, 4), "recall": round(rec, 4), "f1": round(f1, 4)}


def customer_cost(blocked: set[str], sessions: pd.DataFrame) -> int:
    benign = set(sessions[sessions.benign].session)
    return len(blocked & benign)


def per_class(blocked: set[str], risk: dict, sessions: pd.DataFrame) -> pd.DataFrame:
    rows = []
    for cls, grp in sessions.groupby("cls"):
        ss = set(grp.session)
        rows.append({"cls": cls, "benign": cls in BENIGN_CLASSES, "sessions": len(ss),
                     "blocked": len(ss & blocked), "flagged_risk": len(ss & set(risk))})
    return pd.DataFrame(rows).sort_values("cls").reset_index(drop=True)


def evaluate(result, sessions: pd.DataFrame) -> dict:
    return {"mode": result.mode, **pair_scores(result.components, sessions),
            "customer_cost": customer_cost(result.blocked, sessions),
            "groups_isolated": len(result.components)}
