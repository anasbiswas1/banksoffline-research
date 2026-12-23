"""Analytical coverage model for the defence framework.

The incident is read as a set of attack stages joined into chains. A control acts on one or more stages. Because a
control that stops a stage also cuts off every later stage of the same chain, coverage is modelled at three levels:

  stage level   -- how many controls act on each stage (depth); a stage with one control is a single point of failure
  chain level   -- a chain is broken when any adopted control acts on one of its stages; the number of distinct stages
                   of a chain that carry a control is the chain's break-point count (its defence in depth)
  technique     -- each stage lists the attack techniques reported in it; a control covers those techniques by acting
                   on the stage

The model also crosses the controls with the regulation elements of the two rulebooks: an element is met when the
control it belongs to is adopted. No attack is run; every number here comes from the recorded case tables.
"""
from __future__ import annotations

from pathlib import Path

import pandas as pd

CHAINS = {"intrusion": [1, 2, 3, 4, 5, 6, 7], "fraud": [8]}


def _stages_of(cell) -> list[int]:
    return [int(x) for x in str(cell).split(";") if x and x != "nan"]


def _techniques_of(cell) -> list[str]:
    return [x for x in str(cell).split(";") if x and x != "nan"]


def chain_of(stage: int) -> str:
    for name, chain in CHAINS.items():
        if stage in chain:
            return name
    raise KeyError(f"stage {stage} is in no chain")


def stage_depth(stages: pd.DataFrame, controls: pd.DataFrame) -> pd.DataFrame:
    """One row per stage: the controls acting on it, the depth, the chain and the techniques reported."""
    acts: dict[int, list[str]] = {int(s.stage): [] for s in stages.itertuples()}
    for c in controls.itertuples():
        for s in _stages_of(c.stages):
            acts.setdefault(s, []).append(c.control_id)
    rows = []
    for s in stages.itertuples():
        sid = int(s.stage)
        cs = sorted(acts.get(sid, []))
        techs = _techniques_of(s.attack_ids)
        rows.append({"stage": sid, "name": s.name, "chain": chain_of(sid),
                     "controls": ";".join(cs), "depth": len(cs),
                     "single_point": len(cs) == 1, "uncovered": len(cs) == 0,
                     "techniques": ";".join(techs), "n_techniques": len(techs)})
    return pd.DataFrame(rows).sort_values("stage").reset_index(drop=True)


def chain_summary(depth: pd.DataFrame) -> pd.DataFrame:
    """One row per chain: length, stages that carry a control (break points), earliest break, whether broken."""
    rows = []
    for name, chain in CHAINS.items():
        d = depth[depth["stage"].isin(chain)]
        covered = d[d["depth"] > 0]["stage"].tolist()
        rows.append({"chain": name, "length": len(chain),
                     "break_points": len(covered),
                     "earliest_break": min(covered) if covered else None,
                     "broken": len(covered) > 0,
                     "single_control": len(covered) == 1})
    return pd.DataFrame(rows)


def adoption_curve(order: list[str], stages: pd.DataFrame, controls: pd.DataFrame,
                   elements: pd.DataFrame) -> pd.DataFrame:
    """Adopt controls one at a time in the given order; after each, report cumulative coverage.

    stages_covered    distinct stages with at least one adopted control
    chains_broken     chains with at least one adopted control on them
    techniques_covered distinct techniques on stages that an adopted control acts on
    required_met      regulation elements marked required whose control is adopted
    """
    cmap = {c.control_id: _stages_of(c.stages) for c in controls.itertuples()}
    tmap = {int(s.stage): _techniques_of(s.attack_ids) for s in stages.itertuples()}
    all_stages = {int(s.stage) for s in stages.itertuples()}
    all_chains = set(CHAINS)
    all_techs = {t for ts in tmap.values() for t in ts}
    req = elements[elements["status"] == "required"]
    req_total = len(req)
    tech_total = len(all_techs)

    adopted: list[str] = []
    cov_stages: set[int] = set()
    cov_techs: set[str] = set()
    rows = [{"step": 0, "added": "(none)", "stages_covered": 0, "stages_total": len(all_stages),
             "chains_broken": 0, "chains_total": len(all_chains),
             "techniques_covered": 0, "techniques_total": tech_total,
             "required_met": 0, "required_total": req_total}]
    for i, cid in enumerate(order, start=1):
        adopted.append(cid)
        for s in cmap.get(cid, []):
            cov_stages.add(s)
            cov_techs.update(tmap.get(s, []))
        broken = {name for name, chain in CHAINS.items() if cov_stages.intersection(chain)}
        req_met = req[req["control_id"].isin(adopted)]
        rows.append({"step": i, "added": cid,
                     "stages_covered": len(cov_stages), "stages_total": len(all_stages),
                     "chains_broken": len(broken), "chains_total": len(all_chains),
                     "techniques_covered": len(cov_techs), "techniques_total": tech_total,
                     "required_met": len(req_met), "required_total": req_total})
    return pd.DataFrame(rows)


def regulatory_coverage(elements: pd.DataFrame, controls: pd.DataFrame) -> dict:
    """How the framework's controls stand against the rulebook elements, by status."""
    by_status = elements["status"].value_counts().to_dict()
    adopted = set(controls["control_id"])
    required = elements[elements["status"] == "required"]
    required_met = required[required["control_id"].isin(adopted)]
    beyond = elements[elements["status"] == "not_found"]  # framework adds these; no rulebook requires them
    return {"elements_total": int(len(elements)),
            "required": int(by_status.get("required", 0)),
            "partly": int(by_status.get("partly", 0)),
            "not_in_rulebooks": int(by_status.get("not_found", 0)),
            "required_met_by_framework": int(len(required_met)),
            "beyond_rulebooks": sorted(set(beyond["control_id"]))}


def summary(depth: pd.DataFrame, chains: pd.DataFrame, curve: pd.DataFrame, reg: dict) -> dict:
    singles = depth[depth["single_point"]]["stage"].tolist()
    uncovered = depth[depth["uncovered"]]["stage"].tolist()
    fragile = chains[chains["single_control"]]["chain"].tolist()
    last = curve.iloc[-1]
    return {"stages_total": int(len(depth)),
            "stages_covered": int((depth["depth"] > 0).sum()),
            "min_depth": int(depth["depth"].min()),
            "single_point_stages": singles,
            "uncovered_stages": uncovered,
            "chains_all_broken": bool(chains["broken"].all()),
            "fragile_chains": fragile,
            "techniques_total": int(last["techniques_total"]),
            "techniques_covered_full": int(last["techniques_covered"]),
            "required_met_full": int(last["required_met"]),
            "required_total": int(last["required_total"]),
            "regulatory": reg}


def write_tables(depth: pd.DataFrame, chains: pd.DataFrame, curve: pd.DataFrame, case_dir: Path) -> list[Path]:
    case_dir.mkdir(parents=True, exist_ok=True)
    out = []
    for name, df in [("coverage_stage_depth.csv", depth), ("coverage_chains.csv", chains),
                     ("coverage_adoption_curve.csv", curve)]:
        p = case_dir / name
        df.to_csv(p, index=False)
        out.append(p)
    return out
