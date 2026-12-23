"""Selective-response detector (D8), evaluated on traffic.

A plain web application serves ordinary pages that carry hidden per-session markers. A marker names a path that does
not exist; a real visitor never sees it, and it cannot be guessed without the site's key. When a session asks for a
marker that was issued to a different session, and the two are not the same signed-in customer, they are linked. The
linked sessions form a group that is isolated, while every other session keeps browsing. Nothing here attacks anything:
the module reads a request log and decides which sessions to link.

The marker link rule is the method under study. Two blunt baselines are included for comparison: linking sessions that
share a public address, and linking sessions whose request behaviour looks alike.
"""
from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass, field

MARKER_PREFIX = "/_m/"


def marker(session: str, j: int, b: int, key: bytes) -> str:
    """Marker j for a session: a keyed hash truncated to b bits (b a multiple of 4), as hex."""
    if b % 4:
        raise ValueError("b must be a multiple of 4")
    digest = hmac.new(key, f"{session}|{j}".encode(), hashlib.sha256).hexdigest()
    return digest[: b // 4]


def marker_path(session: str, j: int, b: int, key: bytes) -> str:
    return MARKER_PREFIX + marker(session, j, b, key)


class UnionFind:
    def __init__(self) -> None:
        self.parent: dict[str, str] = {}

    def add(self, x: str) -> None:
        self.parent.setdefault(x, x)

    def find(self, x: str) -> str:
        self.add(x)
        root = x
        while self.parent[root] != root:
            root = self.parent[root]
        while self.parent[x] != root:
            self.parent[x], x = root, self.parent[x]
        return root

    def union(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[ra] = rb

    def components(self) -> dict[str, set[str]]:
        comps: dict[str, set[str]] = {}
        for x in self.parent:
            comps.setdefault(self.find(x), set()).add(x)
        return comps


@dataclass
class Result:
    links: set[frozenset] = field(default_factory=set)      # unordered session pairs that were linked
    components: list[set[str]] = field(default_factory=list)  # connected components over the links
    blocked: set[str] = field(default_factory=set)           # sessions in a component of size > 1
    risk: dict[str, int] = field(default_factory=dict)       # sessions that read their own hidden marker
    mode: str = "marker"


def _components_from(uf: UnionFind, linked_sessions: set[str]) -> list[set[str]]:
    comps = [c for c in uf.components().values() if c & linked_sessions]
    return [c for c in comps if len(c) > 1]


def run_marker(events, sessions, b: int, key: bytes, J: int, crawlers: set[str]) -> Result:
    """The marker link rule. events: list of dicts with kind serve/req. sessions: dict session -> customer (or '')."""
    own: dict[str, str] = {}
    risk: dict[str, int] = {}
    uf = UnionFind()
    links: set[frozenset] = set()
    for s in sessions:
        uf.add(s)
    for e in events:
        if e["kind"] == "serve":
            for j in range(J):
                own[marker(e["session"], j, b, key)] = e["session"]
        elif e["kind"] == "req" and e["path"].startswith(MARKER_PREFIX):
            tok = e["path"][len(MARKER_PREFIX):]
            owner = own.get(tok)
            if owner is None:
                continue
            s = e["session"]
            if owner == s:
                risk[s] = risk.get(s, 0) + 1
            elif s in crawlers or owner in crawlers:
                continue
            elif sessions.get(owner) and sessions.get(s) and sessions[owner] == sessions[s]:
                continue  # same signed-in customer: never link a customer to themselves
            else:
                uf.union(owner, s)
                links.add(frozenset((owner, s)))
    linked = {x for pair in links for x in pair}
    comps = _components_from(uf, linked)
    blocked = {x for c in comps for x in c}
    return Result(links=links, components=comps, blocked=blocked, risk=risk, mode="marker")


def run_ip(events, sessions, session_ip, crawlers: set[str]) -> Result:
    """Baseline: link sessions that share a public address (except the same customer, and crawlers)."""
    by_ip: dict[str, list[str]] = {}
    for s, ip in session_ip.items():
        by_ip.setdefault(ip, []).append(s)
    uf = UnionFind()
    for s in sessions:
        uf.add(s)
    links: set[frozenset] = set()
    for ip, ss in by_ip.items():
        ss = [s for s in ss if s not in crawlers]
        for i in range(len(ss)):
            for k in range(i + 1, len(ss)):
                a, b_ = ss[i], ss[k]
                if sessions.get(a) and sessions.get(b_) and sessions[a] == sessions[b_]:
                    continue
                uf.union(a, b_)
                links.add(frozenset((a, b_)))
    linked = {x for pair in links for x in pair}
    comps = _components_from(uf, linked)
    return Result(links=links, components=comps, blocked={x for c in comps for x in c}, risk={}, mode="ip")


def run_similarity(events, sessions, features, jaccard_min: float = 0.8) -> Result:
    """Baseline: link sessions with the same user agent and a high overlap of requested real paths."""
    uf = UnionFind()
    for s in sessions:
        uf.add(s)
    links: set[frozenset] = set()
    ss = list(features)
    for i in range(len(ss)):
        for k in range(i + 1, len(ss)):
            a, b_ = ss[i], ss[k]
            fa, fb = features[a], features[b_]
            if fa["ua"] != fb["ua"]:
                continue
            pa, pb = fa["paths"], fb["paths"]
            if not pa or not pb:
                continue
            jac = len(pa & pb) / len(pa | pb)
            if jac >= jaccard_min:
                uf.union(a, b_)
                links.add(frozenset((a, b_)))
    linked = {x for pair in links for x in pair}
    comps = _components_from(uf, linked)
    return Result(links=links, components=comps, blocked={x for c in comps for x in c}, risk={}, mode="similarity")
