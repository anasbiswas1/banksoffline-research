"""Replay of the marker link rule on a public web server log.

Notebooks 02 and 05 scored the rule on generated traffic. This module replays it on recorded traffic: the public
access log of an online store (Zaker, "Online Shopping Store - Web Server Logs", Harvard Dataverse, 2019,
doi:10.7910/DVN/3QBYB5), five days and about ten million requests. The honest side of the traffic is then real:
real session counts, real shared addresses, real crawlers and real requests for addresses that do not exist.

The recorded pages never carried markers, so the replay has to add them. It does so under assumptions that are all
chosen against the rule:

  * every recorded session is served markers (J per session), so M is as large as it can be;
  * every recorded request that the server answered with 404 (an address that does not exist) is treated as a guess
    into the marker space, a random b-bit marker, even though almost all of them are browsers asking for icons;
  * every client that says it is automated (its user agent names a crawler, a monitor or a script library) and that
    fetched at least one page is assumed to read the raw page and to ask for all J markers of its own session;
  * all markers count as issued before the first guess arrives.

Cooperating groups are then added with the same shape as in the generated mix (pairs and groups of five, each session
from its own fresh address), and the unchanged detector code is run day by day. Two blunt alternatives are scored on
the same recorded days: linking the sessions that share an address, and linking the sessions that look alike.

Addresses are replaced by counters while the log is read. No address, user agent or log line is written to disk;
only counts leave this module. No system is touched: the module reads a log file.
"""
from __future__ import annotations

import random
import re
from collections import Counter
from datetime import date
from math import comb
from pathlib import Path

import pandas as pd

import detector
import repeat

LINE = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "([^"]*)" (\d{3}) (\S+) "([^"]*)" "([^"]*)"')
MONTHS = {m: i + 1 for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split())}
AUTOMATED = re.compile(r"bot|crawl|spider|slurp|preview|monitor|python-requests|python-urllib|curl|wget|scrapy|"
                       r"go-http-client|java/|libwww|httpclient|okhttp|guzzle|facebookexternalhit", re.I)
SEARCH_ENGINE = re.compile(r"googlebot|bingbot|bingpreview|yandexbot|yandeximages|baiduspider|duckduckbot|applebot",
                           re.I)
ASSET_EXT = (".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".webp", ".woff", ".woff2", ".ttf",
             ".eot", ".map", ".json", ".xml", ".txt")
# first path segments that serve images, scripts and background calls on the recorded site, not pages
NON_PAGE = frozenset({"image", "images", "static", "settings", "site", "plugins", "rapidGrails", "ajaxFilter",
                      "discountLabel", "province", "js", "RSS", "j_spring_security_check", "amp-helper-frame.html"})
SESSION_GAP = 1800          # seconds without a request before the same device starts a new session
BITS = (16, 24, 32, 48, 64)
KEY = b"banksoffline-demo-key"

_DAY_BASE: dict[str, int] = {}


def seconds(ts: str) -> int:
    """Seconds on a running clock for a log time such as 22/Jan/2019:03:56:14 +0330 (the offset is constant)."""
    d = ts[:11]
    base = _DAY_BASE.get(d)
    if base is None:
        base = date(int(ts[7:11]), MONTHS[ts[3:6]], int(ts[0:2])).toordinal() * 86400
        _DAY_BASE[d] = base
    return base + int(ts[12:14]) * 3600 + int(ts[15:17]) * 60 + int(ts[18:20])


def iso_day(ts: str) -> str:
    return f"{ts[7:11]}-{MONTHS[ts[3:6]]:02d}-{ts[0:2]}"


def is_page(path: str) -> bool:
    """A page view, as opposed to an image, a script or a background call."""
    p = path.split("?", 1)[0]
    seg = p.lstrip("/").split("/", 1)[0]
    if seg in NON_PAGE or seg.startswith(("apple-touch-icon", "amp_preconnect")):
        return False
    return not p.lower().endswith(ASSET_EXT)


def scan(path, gap: int = SESSION_GAP, limit: int | None = None) -> dict:
    """Read the log once and group requests into sessions: one device (address and user agent) with no silence
    longer than `gap`. Returns the session table and the counts of the read."""
    ip_id: dict[str, int] = {}
    ua_id: dict[str, int] = {}
    ua_auto: list[bool] = []
    ua_engine: list[bool] = []
    last: dict[tuple[int, int], list[int]] = {}
    s_day: list[str] = []
    s_ip: list[int] = []
    s_ua: list[int] = []
    s_req: list[int] = []
    s_probe: list[int] = []
    s_pages: list[set | None] = []
    day_requests: Counter = Counter()
    status: Counter = Counter()
    lines = unparsed = 0
    with open(path, "rb") as fh:
        for raw in fh:
            lines += 1
            if limit is not None and lines > limit:
                lines -= 1
                break
            m = LINE.match(raw.decode("utf-8", "replace"))
            if m is None:
                unparsed += 1
                continue
            ip, ts, req, st, _size, _ref, ua = m.groups()
            try:
                t = seconds(ts)
            except (KeyError, ValueError):
                unparsed += 1
                continue
            i = ip_id.get(ip)
            if i is None:
                i = ip_id[ip] = len(ip_id)
            u = ua_id.get(ua)
            if u is None:
                u = ua_id[ua] = len(ua_id)
                ua_auto.append(bool(AUTOMATED.search(ua)))
                ua_engine.append(bool(SEARCH_ENGINE.search(ua)))
            cur = last.get((i, u))
            if cur is None or t - cur[1] > gap:
                sid = len(s_day)
                s_day.append(iso_day(ts))
                s_ip.append(i)
                s_ua.append(u)
                s_req.append(0)
                s_probe.append(0)
                s_pages.append(None)
                cur = last[(i, u)] = [sid, t]
            elif t > cur[1]:
                cur[1] = t
            sid = cur[0]
            s_req[sid] += 1
            status[st] += 1
            day_requests[iso_day(ts)] += 1
            if st == "404":
                s_probe[sid] += 1
            elif st == "200" and req.startswith("GET "):
                parts = req.split(" ")
                if len(parts) == 3 and is_page(parts[1]):
                    pages = s_pages[sid]
                    if pages is None:
                        pages = s_pages[sid] = set()
                    pages.add(hash(parts[1].split("?", 1)[0]))
    n_pages = [len(p) if p else 0 for p in s_pages]
    page_key = [hash(frozenset(p)) if p else 0 for p in s_pages]
    del s_pages
    sessions = pd.DataFrame({"sid": range(len(s_day)), "day": s_day, "ip": s_ip, "ua": s_ua, "requests": s_req,
                             "probes": s_probe, "pages": n_pages, "page_key": page_key})
    sessions["automated"] = [ua_auto[u] for u in s_ua]
    sessions["crawler"] = [ua_engine[u] for u in s_ua]
    return {"sessions": sessions, "lines": lines, "unparsed": unparsed, "addresses": len(ip_id),
            "user_agents": len(ua_id), "day_requests": dict(sorted(day_requests.items())),
            "status": dict(status.most_common())}


def profile_day(day: pd.DataFrame) -> dict:
    """What one recorded day looks like: who is automated, and how many browser sessions share an address."""
    browser = day[~day.automated]
    devices = browser.groupby("ip").ua.nunique()
    shared = set(devices[devices >= 2].index)
    on_shared = int(browser.ip.isin(shared).sum())
    return {"sessions": int(len(day)), "requests": int(day.requests.sum()), "addresses": int(day.ip.nunique()),
            "automated_sessions": int(day.automated.sum()), "crawler_sessions": int(day.crawler.sum()),
            "browser_sessions": int(len(browser)), "browser_addresses": int(len(devices)),
            "shared_addresses": int(len(shared)), "browser_sessions_on_shared_address": on_shared,
            "share_on_shared_address": round(on_shared / len(browser), 4) if len(browser) else 0.0,
            "most_devices_on_one_address": int(devices.max()) if len(devices) else 0,
            "probe_requests": int(day.probes.sum()), "sessions_with_a_probe": int((day.probes > 0).sum())}


def build_day(day: pd.DataFrame, b: int, J: int = 6, key: bytes = KEY, seed: int = 0, pairs: int = 25,
              fives: int = 8, workers: int = 4) -> dict:
    """The request log the detector sees for one recorded day under the assumptions in the module text, with
    cooperating groups added."""
    rng = random.Random(seed * 7919 + b)
    width = b // 4
    names = [f"s{sid}" for sid in day.sid]
    sessions = {n: f"dev-{ip}-{ua}" for n, ip, ua in zip(names, day.ip, day.ua)}
    crawlers = {n for n, c in zip(names, day.crawler) if c}
    serve: list[dict] = [{"session": n, "kind": "serve", "path": ""} for n in names]
    reqs: list[dict] = []
    for n, auto, pages, probes in zip(names, day.automated, day.pages, day.probes):
        if auto and pages > 0:
            for j in range(J):
                reqs.append({"session": n, "kind": "req", "path": detector.marker_path(n, j, b, key)})
        for _ in range(int(probes)):
            reqs.append({"session": n, "kind": "req", "path": detector.MARKER_PREFIX + f"{rng.getrandbits(b):0{width}x}"})
    groups: list[set] = []
    added: set[str] = set()

    def group(size: int, tag: str, k: int) -> None:
        first = f"{tag}{k:03d}-0"
        members = {first}
        sessions[first] = ""
        serve.append({"session": first, "kind": "serve", "path": ""})
        for w in range(1, size):
            name = f"{tag}{k:03d}-{w}"
            members.add(name)
            sessions[name] = ""
            serve.append({"session": name, "kind": "serve", "path": ""})
            reqs.append({"session": name, "kind": "req",
                         "path": detector.marker_path(first, (w - 1) % J, b, key)})
        groups.append(members)
        added.update(members)

    for k in range(pairs):
        group(2, "h1-", k)
    for k in range(fives):
        group(1 + workers, "h2-", k)
    rng.shuffle(serve)
    rng.shuffle(reqs)
    return {"events": serve + reqs, "sessions": sessions, "crawlers": crawlers, "groups": groups, "added": added,
            "requests_into_marker_space": len(reqs), "markers_issued": J * len(sessions), "b": b, "J": J, "key": key}


def score(result, built: dict, day: pd.DataFrame) -> dict:
    """Recall and precision over the added groups, false links, and the recorded sessions that end up blocked."""
    group_of: dict[str, int] = {}
    for i, g in enumerate(built["groups"]):
        for s in g:
            group_of[s] = i
    comp_of: dict[str, int] = {}
    for i, c in enumerate(result.components):
        for s in c:
            comp_of[s] = i
    true_pairs = sum(comb(len(g), 2) for g in built["groups"])
    found = 0
    for g in built["groups"]:
        inside = Counter(comp_of[s] for s in g if s in comp_of)
        found += sum(comb(k, 2) for k in inside.values())
    predicted = sum(comb(len(c), 2) for c in result.components)
    false_links = 0
    for pair in result.links:
        a, c = tuple(pair)
        if a not in group_of or group_of.get(a) != group_of.get(c):
            false_links += 1
    recorded = result.blocked - built["added"]
    automated = {f"s{sid}" for sid in day.sid[day.automated]}
    return {"true_pairs": true_pairs, "pairs_found": found, "recall": round(found / true_pairs, 4),
            "precision": round(found / predicted, 4) if predicted else 1.0,
            "added_sessions": len(built["added"]), "added_sessions_blocked": len(result.blocked & built["added"]),
            "false_links": false_links, "recorded_sessions_blocked": len(recorded),
            "browser_sessions_blocked": len(recorded - automated),
            "flagged_for_review": len(result.risk)}


def replay_day(day: pd.DataFrame, b: int, J: int = 6, key: bytes = KEY, seed: int = 0) -> dict:
    built = build_day(day, b, J, key, seed)
    res = detector.run_marker(built["events"], built["sessions"], b, key, J, built["crawlers"])
    out = score(res, built, day)
    out.update({"marker_bits": b, "sessions": len(day), "markers_issued": built["markers_issued"],
                "requests_into_marker_space": built["requests_into_marker_space"],
                "false_link_bound": repeat.false_link_bound(built["requests_into_marker_space"],
                                                            built["markers_issued"], b)})
    return out


def address_blocked(day: pd.DataFrame) -> set:
    """Linking by shared address on a recorded day: an address that carries two or more different devices is one
    linked group, and every session on it is blocked. Search crawlers are left out, as in the detector's baseline.
    Equal to the blocked set of detector.run_ip, without listing the pairs."""
    d = day[~day.crawler]
    devices = d.groupby("ip").ua.nunique()
    shared = set(devices[devices >= 2].index)
    return set(d.sid[d.ip.isin(shared)])


def similarity_blocked_floor(day: pd.DataFrame) -> set:
    """A floor on linking by similar behaviour: sessions with the same user agent and exactly the same set of pages,
    seen from two or more addresses. The detector's similarity baseline links all of these and more (it also accepts
    an overlap of 0.8), so its true cost is at least this."""
    d = day[day.pages > 0]
    spread = d.groupby(["ua", "page_key"]).ip.nunique()
    keys = spread[spread >= 2].index
    if len(keys) == 0:
        return set()
    marked = d.set_index(["ua", "page_key"]).index.isin(keys)
    return set(d.sid[marked])


def baselines_day(day: pd.DataFrame) -> dict:
    automated = set(day.sid[day.automated])
    addr = address_blocked(day)
    sim = similarity_blocked_floor(day)
    return {"address_recorded_sessions_blocked": len(addr), "address_browser_sessions_blocked": len(addr - automated),
            "similarity_recorded_sessions_blocked_floor": len(sim),
            "similarity_browser_sessions_blocked_floor": len(sim - automated)}


def replay(sessions: pd.DataFrame, bits=BITS, J: int = 6, key: bytes = KEY, min_sessions: int = 1000):
    """Profile, marker replay and baselines for every recorded day with at least `min_sessions` sessions."""
    prof, rep, base = [], [], []
    days = [d for d, n in sessions.day.value_counts().sort_index().items() if n >= min_sessions]
    for k, d in enumerate(days):
        day = sessions[sessions.day == d].reset_index(drop=True)
        prof.append({"day": d, **profile_day(day)})
        base.append({"day": d, "sessions": len(day), **baselines_day(day)})
        for b in bits:
            rep.append({"day": d, **replay_day(day, b, J, key, seed=k)})
    return pd.DataFrame(prof), pd.DataFrame(rep), pd.DataFrame(base)


def summarise_replay(rep: pd.DataFrame) -> pd.DataFrame:
    g = rep.groupby("marker_bits")
    return g.agg(days=("day", "nunique"), recall_min=("recall", "min"), precision_min=("precision", "min"),
                 false_links_mean=("false_links", "mean"), false_links_max=("false_links", "max"),
                 false_link_bound_mean=("false_link_bound", "mean"),
                 recorded_sessions_blocked_mean=("recorded_sessions_blocked", "mean"),
                 recorded_sessions_blocked_max=("recorded_sessions_blocked", "max"),
                 browser_sessions_blocked_mean=("browser_sessions_blocked", "mean"),
                 browser_sessions_blocked_max=("browser_sessions_blocked", "max"),
                 sessions_mean=("sessions", "mean"), markers_issued_mean=("markers_issued", "mean"),
                 requests_into_marker_space_mean=("requests_into_marker_space", "mean")).reset_index()
