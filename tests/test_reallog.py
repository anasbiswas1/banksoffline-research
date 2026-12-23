import random
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import detector  # noqa: E402
import reallog  # noqa: E402

CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/71.0 Safari/537.36"
PHONE = "Mozilla/5.0 (Linux; Android 6.0; ALE-L21) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/66.0 Mobile"
GOOGLE = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
TOOL = "Mozilla/5.0 (compatible; ExampleBot/1.0)"


def line(ip, day, clock, path, status=200, ua=CHROME, method="GET"):
    return (f'{ip} - - [{day:02d}/Jan/2019:{clock} +0330] "{method} {path} HTTP/1.1" {status} 512 '
            f'"https://shop.example/" "{ua}" "-"\n')


def write_log(tmp_path, days=(22, 23), seed=0):
    """A small log in the recorded format, on documentation addresses."""
    rng = random.Random(seed)
    rows = []
    for d in days:
        for k in range(40):                                   # lone browsers
            ip = f"192.0.2.{k + 1}"
            rows.append((d, f"10:{k:02d}:00", line(ip, d, f"10:{k:02d}:00", f"/product/{rng.randrange(9)}")))
            rows.append((d, f"10:{k:02d}:05", line(ip, d, f"10:{k:02d}:05", "/image/7/productModel/200x200")))
        for k in range(12):                                   # two devices behind one address
            for ua in (CHROME, PHONE):
                rows.append((d, f"11:{k:02d}:00", line(f"198.51.100.{k + 1}", d, f"11:{k:02d}:00", "/", ua=ua)))
        for k in range(6):                                    # a search crawler and a small tool
            rows.append((d, f"12:{k:02d}:00", line(f"203.0.113.{k + 1}", d, f"12:{k:02d}:00", f"/browse/{k}",
                                                    ua=GOOGLE)))
            rows.append((d, f"12:{k:02d}:30", line(f"203.0.113.{k + 50}", d, f"12:{k:02d}:30", f"/filter/{k}",
                                                    ua=TOOL)))
        for k in range(15):                                   # requests for addresses that do not exist
            rows.append((d, f"13:{k:02d}:00", line(f"192.0.2.{k + 1}", d, f"13:{k:02d}:00",
                                                    "/apple-touch-icon.png", status=404)))
    rows.sort(key=lambda r: (r[0], r[1]))
    path = tmp_path / "access.log"
    path.write_text("".join(r[2] for r in rows) + "not a log line\n")
    return path


def test_seconds_day_and_page_rule():
    a = reallog.seconds("22/Jan/2019:03:56:14 +0330")
    assert reallog.seconds("22/Jan/2019:03:56:44 +0330") - a == 30
    assert reallog.seconds("23/Jan/2019:03:56:14 +0330") - a == 86400
    assert reallog.iso_day("22/Jan/2019:03:56:14 +0330") == "2019-01-22"
    assert reallog.is_page("/product/31893/x?y=1") and reallog.is_page("/")
    assert not reallog.is_page("/image/60844/productModel/200x200")
    assert not reallog.is_page("/static/css/font.woff") and not reallog.is_page("/apple-touch-icon-120x120.png")


def test_scan_groups_requests_into_sessions(tmp_path):
    out = reallog.scan(write_log(tmp_path))
    s = out["sessions"]
    assert out["unparsed"] == 1 and out["lines"] == sum(out["day_requests"].values()) + 1
    assert sorted(out["day_requests"]) == ["2019-01-22", "2019-01-23"]
    assert int(s.requests.sum()) == sum(out["day_requests"].values())
    assert int(s.probes.sum()) == 30 == out["status"]["404"]
    # the 13:00 request for a missing icon comes three hours after the 10:00 visit: a new session of the same device
    one = s[(s.ip == s.ip.iloc[0]) & (s.day == "2019-01-22")]
    assert len(one) == 2 and sorted(one.pages) == [0, 1]
    assert int(s.crawler.sum()) == 12 and int(s.automated.sum()) == 24
    assert not {"address", "user_agent"} & set(s.columns)     # addresses and user agents are kept as counters only


def test_gap_splits_and_joins_sessions(tmp_path):
    p = tmp_path / "access.log"
    p.write_text(line("192.0.2.9", 22, "10:00:00", "/") + line("192.0.2.9", 22, "10:20:00", "/product/1")
                 + line("192.0.2.9", 22, "11:00:00", "/product/2"))
    assert len(reallog.scan(p)["sessions"]) == 2
    assert len(reallog.scan(p, gap=3600)["sessions"]) == 1


def test_profile_counts_shared_addresses(tmp_path):
    s = reallog.scan(write_log(tmp_path))["sessions"]
    prof = reallog.profile_day(s[s.day == "2019-01-22"].reset_index(drop=True))
    assert prof["shared_addresses"] == 12 and prof["browser_sessions_on_shared_address"] == 24
    assert prof["most_devices_on_one_address"] == 2 and prof["probe_requests"] == 15
    assert prof["automated_sessions"] == 12 and prof["crawler_sessions"] == 6


def test_replay_links_every_added_group_and_blocks_no_recorded_session(tmp_path):
    s = reallog.scan(write_log(tmp_path))["sessions"]
    day = s[s.day == "2019-01-22"].reset_index(drop=True)
    r = reallog.replay_day(day, 64, seed=1)
    assert r["recall"] == 1.0 and r["precision"] == 1.0 and r["false_links"] == 0
    assert r["recorded_sessions_blocked"] == 0 and r["added_sessions_blocked"] == r["added_sessions"] == 90
    assert r["true_pairs"] == 105
    assert r["flagged_for_review"] == 12                      # automated clients that read their own markers
    assert r["markers_issued"] == 6 * (len(day) + 90)
    assert r["requests_into_marker_space"] == 15 + 12 * 6 + 25 + 8 * 4
    assert 0 < r["false_link_bound"] < 1e-6


def test_short_markers_collide_and_stay_under_the_bound(tmp_path):
    s = reallog.scan(write_log(tmp_path))["sessions"]
    day = s[s.day == "2019-01-22"].reset_index(drop=True)
    r = reallog.replay_day(day, 8, seed=1)
    assert r["false_links"] > 0 and r["recorded_sessions_blocked"] > 0
    assert r["false_links"] <= r["false_link_bound"]
    assert r["recall"] < 1.0                                  # colliding markers also hide who a marker belongs to


def test_address_blocking_equals_the_detector_baseline(tmp_path):
    s = reallog.scan(write_log(tmp_path))["sessions"]
    day = s[s.day == "2019-01-22"].reset_index(drop=True)
    built = reallog.build_day(day, 64, seed=1)
    recorded = {n: c for n, c in built["sessions"].items() if n not in built["added"]}
    ips = {f"s{sid}": f"a{ip}" for sid, ip in zip(day.sid, day.ip)}
    slow = detector.run_ip([], recorded, ips, built["crawlers"]).blocked
    fast = {f"s{sid}" for sid in reallog.address_blocked(day)}
    assert fast == slow and len(fast) == 24


def test_similarity_floor_is_inside_the_detector_baseline(tmp_path):
    p = tmp_path / "access.log"
    rows = []
    for k in range(8):                                        # same browser, same single page, different addresses
        rows.append(line(f"192.0.2.{k + 1}", 22, f"10:{k:02d}:00", "/"))
    for k in range(4):                                        # same browser, each its own page
        rows.append(line(f"198.51.100.{k + 1}", 22, f"11:{k:02d}:00", f"/product/{k}"))
    p.write_text("".join(rows))
    day = reallog.scan(p)["sessions"]
    floor = reallog.similarity_blocked_floor(day)
    assert len(floor) == 8
    feats = {f"s{sid}": {"ua": ua, "paths": {key}} for sid, ua, key in zip(day.sid, day.ua, day.page_key)}
    slow = detector.run_similarity([], {n: "" for n in feats}, feats).blocked
    assert {f"s{sid}" for sid in floor} <= slow


def test_replay_over_days_and_summary(tmp_path):
    s = reallog.scan(write_log(tmp_path, days=(22, 23, 24)))["sessions"]
    prof, rep, base = reallog.replay(s, bits=(16, 64), min_sessions=10)
    assert list(prof.day) == ["2019-01-22", "2019-01-23", "2019-01-24"] and len(rep) == 6 and len(base) == 3
    summ = reallog.summarise_replay(rep)
    row = summ[summ.marker_bits == 64].iloc[0]
    assert row.days == 3 and row.recall_min == 1.0 and row.false_links_max == 0
    assert row.recorded_sessions_blocked_max == 0
    assert (base.address_recorded_sessions_blocked == 24).all()
    assert (base.similarity_recorded_sessions_blocked_floor >= 24).all()
    with pytest.raises(KeyError):
        reallog.seconds("22/Foo/2019:03:56:14 +0330")
