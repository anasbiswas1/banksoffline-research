"""Generate request-log traffic for the detector study, with recorded ground truth.

No real system is touched. Every session is synthetic. Benign sessions request real paths; the one adversarial-shaped
class reads a page and reuses a hidden marker from another session, which is the mechanical signal the detector keys on,
and exploits nothing.

Classes:
  B1  normal customers, one session each, real paths
  B2  shared-address customers, many distinct customers behind one public address (tests that linking is not by address)
  B3a legitimate automated clients that follow only real links (well behaved)
  B3b aggressive automated clients that read hidden markers but stay within their own session (risk up, no cross link)
  B4  verified crawlers, on the allowlist, that read markers (must not be linked)
  B5  benign scanners that probe random marker-space tokens (for the marker-length sweep; worst-case guessing)
  B7  returning signed-in customer: same customer, two sessions, reuses their own marker (the customer guard must hold)
  H1  marker-reusing pair: a reader session and a second session, different customers, that reuses the reader's marker
  H2  coordinated readers: one reader and several workers that reuse the reader's marker

Ground truth: `group` ties the sessions that truly cooperate (H1, H2, and the two sessions of one B7 customer). Every
other benign session is its own singleton. `benign` marks whether a session is a real customer or legitimate client,
which is what the customer-cost measure counts.
"""
from __future__ import annotations

import random

import pandas as pd

from detector import marker_path

REAL_PATHS = ["/", "/login", "/accounts", "/transfer", "/statements", "/help", "/profile", "/payees"]
USER_AGENTS = ["ua-chrome", "ua-firefox", "ua-safari", "ua-edge", "ua-mobile"]
BENIGN_CLASSES = {"B1", "B2", "B3a", "B3b", "B4", "B5", "B7"}


def _rand_token(rng: random.Random, b: int) -> str:
    return "".join(rng.choice("0123456789abcdef") for _ in range(b // 4))


class Builder:
    def __init__(self, b: int, key: bytes, J: int, rng: random.Random):
        self.b, self.key, self.J, self.rng = b, key, J, rng
        self.events: list[dict] = []
        self.sessions: list[dict] = []
        self._t = 0
        self._n = 0

    def _sid(self, cls: str) -> str:
        self._n += 1
        return f"{cls}-{self._n:04d}"

    def _ev(self, session, ip, customer, kind, path=""):
        self._t += 1
        self.events.append({"t": self._t, "session": session, "ip": ip, "customer": customer, "kind": kind,
                            "path": path})

    def session(self, cls, ip, customer, group, ua, benign, serve=True, reqs=None, reads_markers=0,
                reuse_from=None, reuse_j=0, scan_tokens=0):
        s = self._sid(cls)
        self.sessions.append({"session": s, "ip": ip, "customer": customer, "cls": cls, "group": group, "ua": ua,
                              "benign": benign})
        if serve:
            self._ev(s, ip, customer, "serve")
        for path in (reqs if reqs is not None else self._browse()):
            self._ev(s, ip, customer, "req", path)
        for j in range(reads_markers):            # reads its own hidden markers (aggressive, within its own session)
            self._ev(s, ip, customer, "req", marker_path(s, j, self.b, self.key))
        if reuse_from is not None:                # reuses a marker issued to another session
            self._ev(s, ip, customer, "req", marker_path(reuse_from, reuse_j, self.b, self.key))
        for _ in range(scan_tokens):              # probes random marker-space tokens
            self._ev(s, ip, customer, "req", "/_m/" + _rand_token(self.rng, self.b))
        return s

    def _browse(self):
        k = self.rng.randint(3, 7)
        return [self.rng.choice(REAL_PATHS) for _ in range(k)]

    def frame(self):
        return pd.DataFrame(self.sessions)


def generate(seed: int = 0, b: int = 64, J: int = 6, key: bytes = b"banksoffline-demo-key",
             counts: dict | None = None) -> dict:
    rng = random.Random(seed)
    c = {"B1": 300, "B2_customers": 60, "B2_ips": 3, "B3a": 40, "B3b": 20, "B4": 10, "B5": 50, "B5_scans": 4,
         "B7": 20, "H1": 25, "H2": 8, "H2_workers": 4}
    if counts:
        c.update(counts)
    g = Builder(b, key, J, rng)
    gid = 0

    def ngid():
        nonlocal gid
        gid += 1
        return f"g{gid:04d}"

    for _ in range(c["B1"]):
        cust = f"cust-{rng.randrange(10 ** 6)}" if rng.random() < 0.6 else ""
        g.session("B1", f"ip-{rng.randrange(10 ** 5)}", cust, ngid(), rng.choice(USER_AGENTS), True)
    for i in range(c["B2_ips"]):                              # many customers behind one shared address
        ip = f"cgnat-{i}"
        for _ in range(c["B2_customers"] // c["B2_ips"]):
            g.session("B2", ip, f"cust-{rng.randrange(10 ** 6)}", ngid(), rng.choice(USER_AGENTS), True)
    for _ in range(c["B3a"]):
        g.session("B3a", f"ip-{rng.randrange(10 ** 5)}", "", ngid(), "ua-assistant", True)
    for _ in range(c["B3b"]):                                 # reads hidden markers, but only its own
        g.session("B3b", f"ip-{rng.randrange(10 ** 5)}", "", ngid(), "ua-assistant", True, reads_markers=J)
    crawler_sessions = set()
    for _ in range(c["B4"]):
        s = g.session("B4", f"ip-{rng.randrange(10 ** 5)}", "", ngid(), "ua-googlebot", True, reads_markers=J)
        crawler_sessions.add(s)
    for _ in range(c["B5"]):                                  # benign scanners probing random tokens
        g.session("B5", f"ip-{rng.randrange(10 ** 5)}", "", ngid(), "ua-scanner", True, scan_tokens=c["B5_scans"])
    for _ in range(c["B7"]):                                  # same customer, two sessions, reuses own marker
        cust = f"cust-{rng.randrange(10 ** 6)}"
        grp = ngid()
        ua = rng.choice(USER_AGENTS)
        reader = g.session("B7", f"ip-{rng.randrange(10 ** 5)}", cust, grp, ua, True)
        g.session("B7", f"ip-{rng.randrange(10 ** 5)}", cust, grp, ua, True, reuse_from=reader, reuse_j=0)
    for _ in range(c["H1"]):                                  # reader + one reusing session, different customers
        grp = ngid()
        reader = g.session("H1", f"ip-{rng.randrange(10 ** 5)}", "", grp, "ua-tool", False)
        g.session("H1", f"ip-{rng.randrange(10 ** 5)}", "", grp, "ua-tool", False, reuse_from=reader, reuse_j=0)
    for _ in range(c["H2"]):                                  # one reader, several workers reuse its marker
        grp = ngid()
        reader = g.session("H2", f"ip-{rng.randrange(10 ** 5)}", "", grp, "ua-tool", False)
        for k in range(c["H2_workers"]):
            g.session("H2", f"ip-{rng.randrange(10 ** 5)}", "", grp, "ua-tool", False, reuse_from=reader,
                      reuse_j=k % J)
    df = g.frame()
    return {"events": g.events, "sessions": df, "crawlers": crawler_sessions, "b": b, "J": J, "key": key,
            "markers_issued": int((df.shape[0]) * J)}


def features(events, sessions) -> dict:
    """Per-session features for the similarity baseline: user agent and the set of real paths requested."""
    paths: dict[str, set] = {s: set() for s in sessions.session}
    for e in events:
        if e["kind"] == "req" and not e["path"].startswith("/_m/"):
            paths.setdefault(e["session"], set()).add(e["path"])
    ua = dict(zip(sessions.session, sessions.ua))
    return {s: {"ua": ua.get(s, ""), "paths": paths.get(s, set())} for s in sessions.session}
