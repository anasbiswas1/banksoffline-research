"""Repeat runs of the detector study: many seeds, the marker-length sweep across seeds, and larger traffic.

Notebook 02 scored one generated request log. This module repeats the same study over independent seeds, so every
headline number is reported with its spread, and re-runs the marker rule on larger traffic to check that the
false-link bound

    false links <= R x M / 2^b      (R requests into the marker space, M markers issued, b marker bits)

keeps holding as traffic grows. R counts every request for a marker path, whoever makes it: scanners guessing,
clients reading their own markers, and reuse. No system is touched; every session is generated.
"""
from __future__ import annotations

import pandas as pd

import detector
import evaluate
import traffic

BASE = {"B1": 300, "B2_customers": 60, "B2_ips": 3, "B3a": 40, "B3b": 20, "B4": 10, "B5": 50, "B5_scans": 4,
        "B7": 20, "H1": 25, "H2": 8, "H2_workers": 4}
SCALED_KEYS = ("B1", "B2_customers", "B2_ips", "B3a", "B3b", "B4", "B5", "B7", "H1", "H2")


def scaled_counts(scale: int) -> dict:
    """Traffic `scale` times the base mix; customers per shared address, guesses per scanner and group size stay."""
    return {k: (v * scale if k in SCALED_KEYS else v) for k, v in BASE.items()}


def marker_space_requests(events) -> int:
    return sum(1 for e in events if e["kind"] == "req" and e["path"].startswith(detector.MARKER_PREFIX))


def false_link_bound(requests: int, markers_issued: int, b: int) -> float:
    """Union bound on false links: each marker-space request matches some other session's marker with
    probability at most M / 2^b. It cannot exceed the number of requests."""
    return min(float(requests), requests * markers_issued / (2 ** b))


def _marker(d):
    sc = dict(zip(d["sessions"].session, d["sessions"].customer))
    return detector.run_marker(d["events"], sc, d["b"], d["key"], d["J"], d["crawlers"]), sc


def false_links(result, sessions: pd.DataFrame) -> int:
    """Links the rule made between two sessions that do not belong to one true cooperation group."""
    group_of = {}
    for i, g in enumerate(evaluate.true_groups(sessions)):
        for s in g:
            group_of[s] = i
    n = 0
    for pair in result.links:
        a, b = tuple(pair)
        if a not in group_of or group_of.get(a) != group_of.get(b):
            n += 1
    return n


def repeat_main(seeds, b: int = 64) -> pd.DataFrame:
    """The three linking methods on the base traffic mix, one row per seed and method."""
    rows = []
    for seed in seeds:
        d = traffic.generate(seed=seed, b=b)
        s = d["sessions"]
        res, sc = _marker(d)
        ip = detector.run_ip(d["events"], sc, dict(zip(s.session, s.ip)), d["crawlers"])
        sim = detector.run_similarity(d["events"], sc, traffic.features(d["events"], s))
        for r in (res, ip, sim):
            e = evaluate.evaluate(r, s)
            rows.append({"seed": seed, "mode": e["mode"], "sessions": len(s), "precision": e["precision"],
                         "recall": e["recall"], "customer_cost": e["customer_cost"],
                         "true_pairs": e["true_pairs"], "predicted_pairs": e["predicted_pairs"]})
    return pd.DataFrame(rows)


def repeat_sweep(seeds, bits=(8, 12, 16, 24, 32, 48, 64)) -> pd.DataFrame:
    """The marker rule across marker lengths, one row per seed and length, with the expected false links."""
    rows = []
    for seed in seeds:
        for b in bits:
            d = traffic.generate(seed=seed, b=b)
            res, _ = _marker(d)
            e = evaluate.evaluate(res, d["sessions"])
            rows.append({"seed": seed, "marker_bits": b, "precision": e["precision"], "recall": e["recall"],
                         "customer_cost": e["customer_cost"], "false_links": false_links(res, d["sessions"]),
                         "false_link_bound": false_link_bound(marker_space_requests(d["events"]),
                                                              d["markers_issued"], b)})
    return pd.DataFrame(rows)


def scale_runs(seeds, scales=(1, 4, 16), bits=(16, 24, 32, 64)) -> pd.DataFrame:
    """The marker rule on traffic 1, 4 and 16 times the base mix."""
    rows = []
    for scale in scales:
        counts = scaled_counts(scale)
        for seed in seeds:
            for b in bits:
                d = traffic.generate(seed=seed, b=b, counts=counts)
                res, _ = _marker(d)
                e = evaluate.evaluate(res, d["sessions"])
                rows.append({"scale": scale, "seed": seed, "sessions": len(d["sessions"]),
                             "markers_issued": d["markers_issued"], "marker_bits": b,
                             "precision": e["precision"], "recall": e["recall"],
                             "customer_cost": e["customer_cost"], "false_links": false_links(res, d["sessions"]),
                             "false_link_bound": false_link_bound(marker_space_requests(d["events"]),
                                                                  d["markers_issued"], b)})
    return pd.DataFrame(rows)


def summarise_main(df: pd.DataFrame) -> pd.DataFrame:
    g = df.groupby("mode")
    out = g.agg(seeds=("seed", "nunique"),
                precision_mean=("precision", "mean"), precision_min=("precision", "min"),
                precision_max=("precision", "max"),
                recall_mean=("recall", "mean"), recall_min=("recall", "min"), recall_max=("recall", "max"),
                customer_cost_mean=("customer_cost", "mean"), customer_cost_min=("customer_cost", "min"),
                customer_cost_max=("customer_cost", "max")).reset_index()
    order = {"marker": 0, "ip": 1, "similarity": 2}
    return out.sort_values("mode", key=lambda c: c.map(order)).reset_index(drop=True).round(4)


def summarise_sweep(df: pd.DataFrame) -> pd.DataFrame:
    g = df.groupby("marker_bits")
    return g.agg(seeds=("seed", "nunique"),
                 precision_mean=("precision", "mean"), recall_min=("recall", "min"),
                 customer_cost_mean=("customer_cost", "mean"), customer_cost_min=("customer_cost", "min"),
                 customer_cost_max=("customer_cost", "max"), false_links_mean=("false_links", "mean"),
                 false_links_max=("false_links", "max"),
                 false_link_bound=("false_link_bound", "mean")).reset_index().round(6)


def summarise_scale(df: pd.DataFrame) -> pd.DataFrame:
    g = df.groupby(["scale", "marker_bits"])
    return g.agg(seeds=("seed", "nunique"), sessions=("sessions", "first"),
                 markers_issued=("markers_issued", "first"), recall_min=("recall", "min"),
                 customer_cost_mean=("customer_cost", "mean"), customer_cost_max=("customer_cost", "max"),
                 false_links_mean=("false_links", "mean"), false_links_max=("false_links", "max"),
                 false_link_bound=("false_link_bound", "mean")).reset_index().round(6)
