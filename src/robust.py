"""Careful cooperation: the marker link rule when cooperating sessions reuse only part of what they collect.

Notebooks 02 and 05 scored cooperating sessions that reuse a hidden marker outright. A more careful group passes on
only some of the addresses its first session collected, or drops the hidden addresses it knows how to recognise. This
module measures how the link rule holds in that case and gives the closed form behind it.

One page shows L real links and J hidden markers. A client that works from the raw page cannot tell the two apart. If
a second session asks for n of those L + J addresses, picked without regard to which are markers, the chance that at
least one of them is a marker, and so the chance that the two sessions are linked, is

    P(link) = 1 - C(L, n) / C(L + J, n)

where C is the binomial coefficient. A client that recognises k of the J markers faces the same formula with J - k
markers. A client that recognises every marker, which in practice means one that renders each page the way a browser
does and passes on only what is visibly shown, is never linked by this rule; that case is recorded here as a stated
limit of the rule, and the other controls of the framework are what stand in its way.

Nothing here touches a real system: every session is generated and the module only reads the generated request log.
"""
from __future__ import annotations

import random
from math import comb

import pandas as pd

import detector

KEY = b"banksoffline-demo-key"


def link_probability(real_links: int, markers: int, reused: int) -> float:
    """Chance that `reused` addresses drawn without replacement from `real_links` real links and `markers` hidden
    markers include at least one marker."""
    if real_links < 0 or markers < 0 or reused < 0:
        raise ValueError("counts must not be negative")
    total = real_links + markers
    n = min(reused, total)
    if markers == 0 or n == 0:
        return 0.0
    if n > real_links:
        return 1.0
    return 1.0 - comb(real_links, n) / comb(total, n)


def markers_needed(real_links: int, reused: int, target: float = 0.95, ceiling: int = 500) -> int | None:
    """Smallest number of markers per page that links a pair reusing `reused` addresses with probability >= target."""
    if reused <= 0:
        return None
    for j in range(1, ceiling + 1):
        if link_probability(real_links, j, reused) >= target:
            return j
    return None


def reuse_trial(seed: int, real_links: int, markers: int, reused: int, groups: int = 200, recognised: int = 0,
                b: int = 64, key: bytes = KEY) -> dict:
    """`groups` pairs of cooperating sessions. In each pair the first session is served a page; the second asks for
    `reused` of the addresses the first collected. `recognised` of the markers are known to the pair and dropped
    before anything is passed on. Returns the share of pairs the marker rule links."""
    if not 0 <= recognised <= markers:
        raise ValueError("recognised must lie between 0 and markers")
    rng = random.Random(seed * 1_000_003 + real_links * 7919 + markers * 104_729 + reused * 31 + recognised)
    events: list[dict] = []
    sessions: dict[str, str] = {}
    pairs: list[tuple[str, str]] = []
    t = 0
    for g in range(groups):
        first, second = f"R-{g:05d}", f"W-{g:05d}"
        sessions[first] = ""
        sessions[second] = ""
        pairs.append((first, second))
        t += 1
        events.append({"t": t, "session": first, "ip": f"ip-a{g}", "customer": "", "kind": "serve", "path": ""})
        pool = [f"/p/{g}/{i}" for i in range(real_links)]
        pool += [detector.marker_path(first, j, b, key) for j in range(recognised, markers)]
        for path in rng.sample(pool, min(reused, len(pool))):
            t += 1
            events.append({"t": t, "session": second, "ip": f"ip-b{g}", "customer": "", "kind": "req", "path": path})
    res = detector.run_marker(events, sessions, b, key, markers, set())
    linked = sum(1 for a, c in pairs if frozenset((a, c)) in res.links)
    wrong = len(res.links) - linked
    return {"seed": seed, "real_links": real_links, "markers": markers, "recognised": recognised, "reused": reused,
            "groups": groups, "linked": linked, "linked_share": linked / groups, "links_outside_pairs": wrong,
            "expected": link_probability(real_links, markers - recognised, reused)}


def reuse_runs(seeds, real_links: int = 30, marker_counts=(1, 3, 6, 12), reused=(1, 2, 3, 5, 10, 20),
               groups: int = 200) -> pd.DataFrame:
    """Partial reuse: one row per seed, markers per page and number of addresses reused."""
    rows = [reuse_trial(seed, real_links, j, n, groups) for seed in seeds for j in marker_counts for n in reused]
    return pd.DataFrame(rows)


def recognised_runs(seeds, real_links: int = 30, markers: int = 6, recognised=(0, 2, 4, 5, 6), reused: int = 10,
                    groups: int = 200) -> pd.DataFrame:
    """Recognition: the pair knows `recognised` of the markers and drops them; recognised == markers is the client
    that passes on only what a browser would show."""
    rows = [reuse_trial(seed, real_links, markers, reused, groups, recognised=k) for seed in seeds for k in recognised]
    return pd.DataFrame(rows)


def summarise(df: pd.DataFrame, by) -> pd.DataFrame:
    g = df.groupby(list(by))
    return g.agg(seeds=("seed", "nunique"), groups=("groups", "first"), linked_share_mean=("linked_share", "mean"),
                 linked_share_min=("linked_share", "min"), linked_share_max=("linked_share", "max"),
                 expected=("expected", "first"),
                 links_outside_pairs=("links_outside_pairs", "sum")).reset_index().round(4)


def design_table(real_links=(15, 30, 60), reused=(3, 5, 10, 20), target: float = 0.95) -> pd.DataFrame:
    """Markers per page needed to link, with probability `target`, a pair that reuses a given number of addresses."""
    rows = [{"real_links": L, "reused": n, "target": target, "markers_needed": markers_needed(L, n, target)}
            for L in real_links for n in reused]
    return pd.DataFrame(rows)
