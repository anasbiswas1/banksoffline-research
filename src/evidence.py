"""Evidence base for the December 2026 incidents.

Four tables: public sources (from 1 October 2026, to cover the October PHP precursors), dated claims (each with its sources, type and any recorded conflict), the reported
attack stages mapped to MITRE ATT&CK, and the defence controls with the stages each one acts on. Claims are
paraphrased; victims are not named; indicator file paths from the advisories are not reprinted.
"""
from __future__ import annotations

import re
from datetime import date
from pathlib import Path

import pandas as pd

import config

SOURCE_KINDS = {"government_advisory", "press", "industry"}
CLAIM_TYPES = {
    "official_advisory",             # the advisory text itself
    "official_advisory_via_press",   # an advisory known only through press reports
    "official_statement_via_press",  # a named official quoted by the press
    "press_report",                  # the press's own reporting
    "industry_advisory",             # a software vendor's or industry security release
}
ATTACK_ID = re.compile(r"^T\d{4}(\.\d{3})?$")

SOURCES = [
    ("S01", "BGD e-GOV CIRT", "Multi-Stage Cyber Intrusion Targeting Government Infrastructure Through Vulnerability "
     "Exploitation, Credential Abuse, Persistence and Lateral Movement", "2026-12-09",
     "https://www.cirt.gov.bd/advisories/multi-stage-cyber-government-infrastructure", "government_advisory"),
    ("S02", "Dhaka Tribune", "Govt networks face multi-stage cyberattacks, CIRT warns", "2026-12-10",
     "https://www.dhakatribune.com/feature/tech/427146/govt-networks-face-multi-stage-cyberattacks-cirt", "press"),
    ("S03", "The Daily Star", "Hackers breach government systems; CIRT issues critical alert", "2026-12-10",
     "https://www.thedailystar.net/news/technology/news/hackers-breach-government-systems-cirt-issues-critical-alert-4357501",
     "press"),
    ("S04", "bdnews24", "Government servers and networks targeted in a series of cyber intrusions", "2026-12-10",
     "https://bdnews24.com/tech/sbtn289yj2", "press"),
    ("S05", "The Financial Express", "National Savings server hit by 'AI-powered' cyberattack", "2026-12-13",
     "https://thefinancialexpress.com.bd/national/national-savings-server-hit-by-ai-powered-cyberattack", "press"),
    ("S06", "TOB News", "Espionage campaign probes Bangladeshi Microsoft accounts, CIRT warns", "2026-12-17",
     "https://tob.news/espionage-campaign-probes-bangladeshi-microsoft-accounts-cirt-warns/", "press"),
    ("S07", "bdnews24", "Cybersecurity concerns force several banks to halt digital transactions", "2026-12-20",
     "https://bdnews24.com/bangladesh/4m4akq9vip", "press"),
    ("S08", "The Financial Express", "Tk 1m disappears from BDBL account as 'cyberattack threats' rattle banks",
     "2026-12-20", "https://thefinancialexpress.com.bd/home/tk-1m-disappears-from-bdbl-account-amid-cyber-scare", "press"),
    ("S09", "The Daily Star", "Banks go offline following cyberattack warning", "2026-12-20",
     "https://www.thedailystar.net/news/technology/news/cyber-threats-put-banks-alert-4365536", "press"),
    ("S10", "The Daily Star", "Cyber threats: Several banks suspend digital services", "2026-12-21",
     "https://www.thedailystar.net/news/crime-justice/news/cyber-threats-several-banks-suspend-digital-services-4365766",
     "press"),
    ("S11", "Asia News Network", "Bangladesh banks go offline following cyberattack warning", "2026-12-21",
     "https://asianews.network/bangladesh-banks-go-offline-following-cyberattack-warning/", "press"),
    ("S12", "The Business Standard", "Banks expect to resume limited digital services within 2-3 days amid AI "
     "cyberattack fears", "2026-12-21",
     "https://www.tbsnews.net/economy/banking/banks-expect-resume-limited-digital-services-within-2-3-days-amid-ai-cyberattack",
     "press"),
    ("S13", "Borneo Bulletin (ANN, The Daily Star)", "Bangladesh banks suspend digital services amid cyberattack "
     "concerns", "2026-12-21",
     "https://borneobulletin.com.bn/bangladesh-banks-suspend-digital-services-amid-cyberattack-concerns/", "press"),
]

SOURCES += [
    ("S14", "Docker", "Security Update on PHP2Shell: Impact for Docker Customers", "2026-10-22",
     "https://docker.com/blog/security-update-on-php2shell-impact-for-docker-customers", "industry"),
    ("S15", "Bonik Barta", "Several banks' websites shut down in Bangladesh due to global PHP vulnerability", "2026-10-24",
     "https://en.bonikbarta.com/bangladesh/5OyxGoWryrsEOtqQ", "press"),
    ("S16", "cryptonews", "Bangladesh banks begin restoring online services after cyberattack fears", "2026-12-22",
     "https://cryptonews.net/news/security/33932155/", "press"),
    ("S17", "Prothom Alo", "Nine banks resume limited digital transactions amid cyberattack concerns", "2026-12-23",
     "https://en.prothomalo.com/business/local/nb00r0d5vq", "press"),
    ("S18", "SecurityWeek", "PHP Security Updates Resolve Critical Code Execution Vulnerabilities", "2026-12-17",
     "https://www.securityweek.com/php-security-updates-resolve-critical-code-execution-vulnerabilities/", "press"),
    ("S19", "Dhaka Tribune", "Digital banking limps back amid lingering cyber fears", "2026-12-22",
     "https://www.dhakatribune.com/business/banks/428208/digital-banking-limps-back-amid-lingering-cyber", "press"),
    ("S20", "Business Standard (India)", "Bangladesh banks suspend digital services after AI-driven cyberattacks",
     "2026-12-23",
     "https://www.business-standard.com/amp/world-news/bangladesh-banks-suspend-digital-services-after-ai-driven-cyberattacks-126122300662_1.html",
     "press"),
    ("S21", "Bangladesh Pratidin", "Cyberattack fears lay bare vulnerabilities in banking sector", "2026-12-22",
     "https://en.bd-pratidin.com/economy/2026/12/22/75123", "press"),
]

# claim_id, event_start, event_end, claim, sources, type, stages, conflicts_with
CLAIMS = [
    ("C01", "2026-12-06", "2026-12-13",
     "The National Savings online system had technical problems from 6 December that halted savings certificate "
     "services; the Bangladesh Computer Council (BCC) handed the repaired and upgraded server back on 13 December.",
     "S05;S07", "press_report", "", ""),
    ("C02", "2026-12-13", "2026-12-13",
     "The director of the BCC data centre said AI agents had been used in the attack on the National Savings system, "
     "and BCC officials said damage from sustained attacks made the repair take longer.",
     "S05", "official_statement_via_press", "", ""),
    ("C03", "2026-12-09", "2026-12-09",
     "BGD e-GOV CIRT issued an advisory rated critical on multi-stage intrusions at several government organisations, "
     "based on forensic work with BCC. It sets out a seven-stage pattern, does not name the organisations or the "
     "number of servers, and does not mention AI agents.",
     "S01;S02;S03", "official_advisory", "1;2;3;4;5;6;7", ""),
    ("C04", "2026-12-09", "2026-12-09",
     "The advisory reports weak administrative credentials, PHP and JSP webshells, local privilege escalation, theft "
     "of password and configuration files, persistence through SSH keys, cron, PAM and systemd, custom tunnelling "
     "and command tools, and gambling content served through changed Nginx and Apache settings.",
     "S01", "official_advisory", "1;2;3;4;5;7", ""),
    ("C05", "2026-12-10", "2026-12-10",
     "Warning signs listed with the alert include unexpected files, new administrator accounts, successful logins "
     "after repeated failures, connections to unfamiliar internet addresses and unusual database activity.",
     "S04", "official_advisory_via_press", "1;2;3;6", ""),
    ("C06", "2026-12-15", "2026-12-15",
     "A CIRT advisory dated 15 December said the intrusions largely used known vulnerabilities in outdated legacy "
     "technologies.",
     "S10", "official_advisory_via_press", "1", ""),
    ("C07", "2026-12-15", "2026-12-21",
     "Sonali Bank's internet-based banking was suspended from 15 December after warnings from two government "
     "cybersecurity agencies; its core banking system and ATMs kept running.",
     "S07", "press_report", "", "C08"),
    ("C08", "2026-12-16", "2026-12-21",
     "Sonali Bank received its alert on 16 December and suspended SWIFT and internet banking as a precaution.",
     "S09;S11", "press_report", "", "C07"),
    ("C09", "2026-12-15", "2026-12-21",
     "Bangladesh Bank has received no remittance data from Sonali Bank since 15 December and left Sonali out of its "
     "remittance figures.",
     "S07", "press_report", "", ""),
    ("C10", "2026-12-17", "2026-12-21",
     "At Sonali Bank, the interbank services RTGS, BACH, BEFTN, RPS and SPG have been suspended since 17 December on "
     "verbal instructions; a bank letter of that date cites maintenance and modernisation of IT systems, and core "
     "banking is still running.",
     "S11", "press_report", "", ""),
    ("C11", "2026-12-17", "2026-12-17",
     "CIRT rated a campaign tracked as Caspian Raven, probing Bangladeshi Microsoft 365 accounts since April 2026, "
     "as high severity, with no compromise found.",
     "S06;S11", "official_advisory_via_press", "1", ""),
    ("C12", "2026-12-19", "2026-12-19",
     "On Saturday night a BDBL customer received five transfer alerts between 9:25 and 9:30 pm for a total of "
     "Tk 10 lakh and says no one-time password (OTP) arrived.",
     "S07;S08", "press_report", "8", ""),
    ("C13", "2026-12-20", "2026-12-20",
     "BDBL reported about Tk 13 lakh moved out of three customer accounts without permission, froze the receiving "
     "account and is checking whether the cause lies with the customers or with its own network.",
     "S07;S08", "press_report", "8", "C17"),
    ("C14", "2026-12-20", "2026-12-20",
     "Sonali, BRAC, City and United Commercial Bank announced suspensions of digital and e-commerce services on "
     "Sunday night; Eastern Bank paused its app citing upgrades; Bangladesh Krishi Bank paused its app and said this "
     "was not prompted by cyberattack fears. ATM and card-machine payments continued.",
     "S07", "press_report", "", ""),
    ("C15", "2026-12-20", "2026-12-20",
     "More than a dozen banks suspended or restricted digital banking; some cut daily digital transaction limits "
     "from Tk 5 lakh to Tk 1 lakh or Tk 5,000.",
     "S12", "press_report", "", ""),
    ("C16", "2026-12-21", "2026-12-21",
     "At least 17 banks suspended, restricted or warned of disruption to digital services, and Bangladesh Bank "
     "described the shutdowns as precautionary.",
     "S09;S11;S13", "press_report", "", ""),
    ("C17", "2026-12-21", "2026-12-21",
     "A Mutual Trust Bank official said newly found PHP vulnerabilities needed 40 to 100 patches and updates, that "
     "banks saw unusually high traffic and login attempts, and that no core system was hacked and no customer lost "
     "money.",
     "S12", "official_statement_via_press", "1", "C13"),
    ("C18", "2026-12-20", "2026-12-20",
     "BCC officials said recent attacks appeared to involve AI agents and had damaged parts of servers.",
     "S07;S08", "official_statement_via_press", "", ""),
    ("C19", "2026-12-21", "2026-12-21",
     "Sonali Bank's managing director said Sonali itself had not been attacked, although other banks had, and that "
     "its SWIFT and internet banking were suspended as a precaution and are being restored step by step.",
     "S11;S21", "official_statement_via_press", "", "C25"),
    ("C20", "2026-10-20", "2026-10-20",
     "Two critical PHP flaws in how PHP manages request memory, CVE-2026-109618 and CVE-2026-109619 (named PHP2Shell), "
     "were disclosed; PHP released fixed versions 8.5.12, 8.4.27, 8.3.36 and 8.2.35.",
     "S14", "industry_advisory", "1", ""),
    ("C21", "2026-10-22", "2026-10-22",
     "Bangladesh Bank took its website offline as a precaution over a serious PHP vulnerability and nine other banks "
     "followed; its spokesperson said no incident had been heard of.",
     "S15", "press_report", "", ""),
    ("C22", "2026-11-29", "2026-11-29",
     "A national alert flagged global vulnerabilities, PHP in particular, and the risk of AI-enabled attacks.",
     "S16", "official_advisory_via_press", "1", ""),
    ("C23", "2026-12-03", "2026-12-03",
     "Islami Bank was reported hit on 3 December, before the other institutions.",
     "S17", "press_report", "", ""),
    ("C24", "2026-12-22", "2026-12-22",
     "Bangladesh Bank disclosed that 14 institutions had come under cyberattack: 12 banks, one financial institution "
     "and one mobile financial services provider.",
     "S17", "official_statement_via_press", "", ""),
    ("C25", "2026-12-15", "2026-12-15",
     "Sonali Bank was reported hit by a cyberattack on 15 December, after which it restricted digital transactions.",
     "S17", "press_report", "", "C19"),
    ("C26", "2026-12-17", "2026-12-17",
     "PHP's regular security release fixed 15 vulnerabilities across all supported branches, five of them critical, "
     "including flaws that allow remote code execution.",
     "S18", "industry_advisory", "1", ""),
    ("C27", "2026-12-21", "2026-12-22",
     "Banks began restoring digital services with lower transaction limits: City Bank, BRAC Bank, Eastern Bank and "
     "United Commercial Bank on 21 December and Dhaka Bank on 22 December; Sonali Bank restored ACH, BEFTN, RTGS, "
     "NPSB and e-Challan services on 21 December.",
     "S17;S21", "press_report", "", ""),
    ("C28", "2026-12-20", "2026-12-23",
     "Reported counts of banks that suspended or restricted digital services rose as reporting continued: at least 17 "
     "on 21 December, at least 25 on 22 December and at least 34 on 23 December; outlets count differently.",
     "S11;S19;S20", "press_report", "", ""),
    ("C29", "2026-12-21", "2026-12-23",
     "Bangladesh Bank told lenders to keep suspended services offline until risks were addressed and said online "
     "services should not resume before a national-level security clearance; the disruption spread to mobile "
     "financial services.",
     "S19;S20", "official_statement_via_press", "", ""),
]

ATTACK_NAMES = {
    "T1190": "Exploit Public-Facing Application",
    "T1078": "Valid Accounts",
    "T1110": "Brute Force",
    "T1505.003": "Server Software Component: Web Shell",
    "T1059": "Command and Scripting Interpreter",
    "T1068": "Exploitation for Privilege Escalation",
    "T1136": "Create Account",
    "T1003.008": "OS Credential Dumping: /etc/passwd and /etc/shadow",
    "T1552.001": "Unsecured Credentials: Credentials In Files",
    "T1098.004": "Account Manipulation: SSH Authorized Keys",
    "T1053.003": "Scheduled Task/Job: Cron",
    "T1556.003": "Modify Authentication Process: Pluggable Authentication Modules",
    "T1543.002": "Create or Modify System Process: Systemd Service",
    "T1572": "Protocol Tunneling",
    "T1110.003": "Brute Force: Password Spraying",
    "T1046": "Network Service Discovery",
    "T1557.001": "Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay",
    "T1005": "Data from Local System",
    "T1491.002": "Defacement: External Defacement",
}

# stage, name, what the advisory reports, ATT&CK techniques
STAGES = [
    (1, "Initial access and reconnaissance",
     "Automated scanning and exploitation attempts, attempts on administrative interfaces, weak application and "
     "service credentials, vulnerable application components", "T1190;T1078;T1110"),
    (2, "Code execution and webshells",
     "Commands run through vulnerable applications or management interfaces; PHP and JSP webshells", "T1505.003;T1059"),
    (3, "Privilege escalation",
     "Local privilege escalation, misconfigured administrative permissions, new accounts with root-level privileges",
     "T1068;T1136"),
    (4, "Credential and information collection",
     "System password files, SSH keys, application environment files, database connection strings, source files",
     "T1003.008;T1552.001"),
    (5, "Persistence and command channel",
     "Unauthorised SSH keys and accounts, cron and systemd entries, modified PAM modules, hidden webshells, custom "
     "command and tunnelling tools, mesh VPN connections", "T1098.004;T1053.003;T1556.003;T1543.002;T1572"),
    (6, "Internal reconnaissance and lateral movement",
     "SSH password spraying, internal port and service discovery, database probing, credential reuse, NTLM relay",
     "T1110.003;T1046;T1557.001"),
    (7, "Data access and infrastructure manipulation",
     "Access to application and database environments; gambling content served through changed Nginx and Apache "
     "settings", "T1005;T1491.002"),
    (8, "Bank transfer fraud",
     "Transfers out of customer accounts without a one-time password reaching the customer (BDBL); cause not "
     "established", ""),
]

# control, short name, what it does, stages it acts on, cost to a bank
CONTROLS = [
    ("D1", "Patch triage",
     "List every internet-facing application, patch known-exploited holes first, and block the attack pattern at the "
     "web application firewall where patching is slow", "1", "low"),
    ("D2", "Login protection",
     "Two-step login on every admin panel, slow down repeated attempts, alert on many failures followed by a success",
     "1;6", "low"),
    ("D3", "Website folder and web server configuration guard",
     "Alert on any change to files in the website folder or to the web server's configuration files; PHP cannot run "
     "from upload folders; dangerous PHP functions are turned off", "2;7", "low"),
    ("D4", "Least privilege",
     "The website runs as a low-power user; alert on new accounts, SSH keys, cron jobs, services and PAM changes",
     "3;5", "low"),
    ("D5", "Secrets off the web server",
     "No database passwords or API keys in files the website can read", "4", "medium"),
    ("D6", "Separation and outbound control",
     "Web servers cannot reach core banking or internal Windows systems directly; outbound connections go only to "
     "an allowed list", "5;6", "medium"),
    ("D7", "Transfer safeguards",
     "The server checks the OTP on every transfer, new payees wait before large transfers, each account has a speed "
     "limit", "8", "medium"),
    ("D8", "Marked breadcrumbs and selective blocking",
     "Hidden per-session marks link cooperating agents; the linked group is blocked and every other session stays "
     "online", "1;2", "low"),
]


def tables() -> dict[str, pd.DataFrame]:
    return {
        "sources": pd.DataFrame(SOURCES, columns=["source_id", "outlet", "title", "date_published", "url", "kind"]),
        "claims": pd.DataFrame(CLAIMS, columns=["claim_id", "event_start", "event_end", "claim", "source_ids",
                                                "claim_type", "stages", "conflicts_with"]),
        "stages": pd.DataFrame(STAGES, columns=["stage", "name", "reported_activity", "attack_ids"]),
        "controls": pd.DataFrame(CONTROLS, columns=["control_id", "name", "description", "stages", "cost"]),
    }


def _split(cell: str) -> list[str]:
    return [x for x in str(cell).split(";") if x]


def _iso(d: str) -> date | None:
    try:
        return date.fromisoformat(d)
    except ValueError:
        return None


def check(t: dict[str, pd.DataFrame], start: str = config.EVIDENCE_START,
          cutoff: str = config.EVIDENCE_CUTOFF) -> dict:
    problems: list[str] = []
    lo, hi = date.fromisoformat(start), date.fromisoformat(cutoff)
    src, cl, st, ct = t["sources"], t["claims"], t["stages"], t["controls"]

    for name, frame, key in (("sources", src, "source_id"), ("claims", cl, "claim_id"),
                             ("stages", st, "stage"), ("controls", ct, "control_id")):
        dup = frame[key][frame[key].duplicated()].tolist()
        if dup:
            problems.append(f"{name}: duplicate ids {dup}")

    source_ids = set(src.source_id)
    for r in src.itertuples():
        if r.kind not in SOURCE_KINDS:
            problems.append(f"{r.source_id}: unknown kind {r.kind!r}")
        d = _iso(r.date_published)
        if d is None or not lo <= d <= hi:
            problems.append(f"{r.source_id}: date {r.date_published!r} missing or outside {start} to {cutoff}")
        if not str(r.url).startswith("https://"):
            problems.append(f"{r.source_id}: url is not https")

    used: set[str] = set()
    stage_ids = set(int(s) for s in st.stage)
    claims_by_id = {r.claim_id: r for r in cl.itertuples()}
    for r in cl.itertuples():
        refs = _split(r.source_ids)
        if not refs:
            problems.append(f"{r.claim_id}: no source")
        for s in refs:
            used.add(s)
            if s not in source_ids:
                problems.append(f"{r.claim_id}: unknown source {s}")
        if r.claim_type not in CLAIM_TYPES:
            problems.append(f"{r.claim_id}: unknown type {r.claim_type!r}")
        a, b = _iso(r.event_start), _iso(r.event_end)
        if a is None or b is None:
            problems.append(f"{r.claim_id}: bad event dates")
        elif not (lo <= a <= b <= hi):
            problems.append(f"{r.claim_id}: event dates {r.event_start} to {r.event_end} out of order or range")
        else:
            latest_source = max((_iso(src.set_index("source_id").date_published.get(s, "")) or hi) for s in refs) \
                if refs else hi
            if a > latest_source:
                problems.append(f"{r.claim_id}: event starts after its latest source was published")
        for s in _split(r.stages):
            if not s.isdigit() or int(s) not in stage_ids:
                problems.append(f"{r.claim_id}: unknown stage {s}")
        for c in _split(r.conflicts_with):
            other = claims_by_id.get(c)
            if other is None:
                problems.append(f"{r.claim_id}: conflict with unknown claim {c}")
            elif r.claim_id not in _split(other.conflicts_with):
                problems.append(f"{r.claim_id}: conflict with {c} not recorded both ways")
        if "\u2014" in r.claim:
            problems.append(f"{r.claim_id}: em dash in claim text")
    for s in sorted(source_ids - used):
        problems.append(f"{s}: source not cited by any claim")

    for r in st.itertuples():
        for a in _split(r.attack_ids):
            if not ATTACK_ID.match(a):
                problems.append(f"stage {r.stage}: malformed ATT&CK id {a!r}")
            elif a not in ATTACK_NAMES:
                problems.append(f"stage {r.stage}: ATT&CK id {a} has no name")

    covered: dict[int, list[str]] = {s: [] for s in stage_ids}
    for r in ct.itertuples():
        for s in _split(r.stages):
            if not s.isdigit() or int(s) not in stage_ids:
                problems.append(f"{r.control_id}: unknown stage {s}")
            else:
                covered[int(s)].append(r.control_id)
        if r.cost not in {"low", "medium", "high"}:
            problems.append(f"{r.control_id}: unknown cost {r.cost!r}")
    for s, ids in sorted(covered.items()):
        if not ids:
            problems.append(f"stage {s}: no control acts on it")

    counts = {
        "sources": int(len(src)),
        "government_advisories": int((src.kind == "government_advisory").sum()),
        "claims": int(len(cl)),
        "claims_by_type": {k: int(v) for k, v in cl.claim_type.value_counts().sort_index().items()},
        "conflict_pairs": int(sum(len(_split(x)) for x in cl.conflicts_with) // 2),
        "stages": int(len(st)),
        "controls": int(len(ct)),
        "controls_per_stage": {str(s): ids for s, ids in sorted(covered.items())},
        "evidence_cutoff": cutoff,
    }
    return {"ok": not problems, "problems": problems, "counts": counts}


def timeline(t: dict[str, pd.DataFrame]) -> pd.DataFrame:
    cl = t["claims"].sort_values(["event_start", "claim_id"]).reset_index(drop=True)
    return cl[["event_start", "event_end", "claim_id", "claim", "claim_type", "source_ids", "conflicts_with"]]


def stage_map(t: dict[str, pd.DataFrame]) -> pd.DataFrame:
    st = t["stages"].copy()
    st["techniques"] = st.attack_ids.map(lambda x: "; ".join(f"{a} {ATTACK_NAMES[a]}" for a in _split(x))
                                         or "not established")
    controls = {int(s): [] for s in st.stage}
    for r in t["controls"].itertuples():
        for s in _split(r.stages):
            controls[int(s)].append(r.control_id)
    st["controls"] = st.stage.map(lambda s: ", ".join(controls[int(s)]))
    return st[["stage", "name", "techniques", "controls"]]


def write(t: dict[str, pd.DataFrame], case_dir: Path) -> list[Path]:
    case_dir.mkdir(parents=True, exist_ok=True)
    paths = []
    for name, frame in t.items():
        p = case_dir / f"{name}.csv"
        frame.to_csv(p, index=False)
        paths.append(p)
    return paths
