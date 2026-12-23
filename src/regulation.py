"""Defence controls D1 to D8 checked against Bangladesh Bank's Guideline on ICT Security, version 4.0 (2023).

Each control is broken into elements. For every element the table records the guideline section that requires it, or
says it was not found in the sections checked, with a short paraphrase of what the section asks for (no quotations).
Section titles are taken from the guideline's table of contents; page numbers are where each section starts.

Status values:
  required   the section requires the element
  optional   the section mentions the element but leaves it optional ("where possible")
  not_found  the element was not found in the sections listed in `checked`; this is a finding about those sections,
             not a claim that the whole guideline is silent, and is confirmed against the full text before writing
"""
from __future__ import annotations

from pathlib import Path

import pandas as pd

GUIDELINE = "Bangladesh Bank, Guideline on ICT Security, version 4.0 (2023)"
GUIDELINE_URL = "https://www.bb.org.bd/aboutus/regulationguideline/brpd/jun192023_ictsecurityv4.pdf"
STATUSES = ("required", "optional", "not_found")

# section, title as in the table of contents, page where the section starts
CLAUSES = [
    ("5.4", "Server Security Management", 26),
    ("5.5", "Network Security Management", 27),
    ("5.6", "Local Area Network/Wide Area Network Management", 29),
    ("5.8", "Application Security Management", 31),
    ("5.9", "Database Security Management", 31),
    ("5.11", "System Upgrade and Patch Management", 32),
    ("5.17", "Log Management", 38),
    ("6.1", "Threat and Vulnerability Management", 40),
    ("6.2", "Vulnerability Assessment and Penetration Testing (VAPT)", 41),
    ("6.3", "Security Incident Management and Monitoring", 42),
    ("6.4", "Formation of CIRT", 43),
    ("8.1", "User Identity and Access Management", 48),
    ("8.2", "Credential Management", 48),
    ("8.3", "Privileged Access Management", 49),
    ("8.5", "Input Control", 50),
    ("11.4", "Internet and App Banking", 61),
]

# control, element, status, section ("" when not found), basis, sections checked
ELEMENTS = [
    ("D1", "Patch known holes within a set time", "required", "5.11",
     "Patches are sorted into categories, each with a time limit, and tested before they go live.", "5.11"),
    ("D1", "Track new weaknesses and use a stopgap when no patch exists", "required", "6.1",
     "Weaknesses are found from outside sources, rated by risk, and covered by other controls when no patch exists.",
     "6.1"),
    ("D1", "Scan for weaknesses and run penetration tests regularly", "required", "6.2",
     "Internal scans at least every six months and after big changes; independent scans of critical systems and "
     "penetration tests at least once a year.", "6.2"),
    ("D1", "Block known attack patterns at a web application firewall while patching", "not_found", "",
     "Network firewalls and intrusion detection are required at critical points; a web application firewall is not "
     "mentioned.", "5.5; 5.8"),
    ("D2", "Strong passwords and lock-out after failed logins", "required", "8.2",
     "A strong password policy, with accounts locked after repeated failed logins.", "8.2"),
    ("D2", "Strong sign-in for administrators", "required", "8.3",
     "Privileged users need strong authentication and controlled remote access.", "8.3"),
    ("D2", "Two-step login on applications and admin panels", "optional", "5.8",
     "Applications need a password policy; multi-factor login is asked for only where possible.", "5.8"),
    ("D2", "Alert when many failed logins are followed by a success", "not_found", "",
     "Monitoring of alerts is required in general; this login pattern is not named.", "8.2; 6.3; 5.17"),
    ("D3", "Harden web servers: switch off unneeded services, accounts and ports", "required", "5.4",
     "Servers are hardened by removing unneeded services, software and accounts and opening only needed ports.",
     "5.4"),
    ("D3", "Keep a central log with event correlation", "required", "5.17",
     "Logs from many sources go to a central system linked to a SIEM and are kept under a retention policy.", "5.17"),
    ("D3", "Alert on changes to website files and web server settings", "not_found", "",
     "Administrator activity must be logged; watching files and settings for changes is not mentioned.", "5.4; 5.17"),
    ("D4", "Least privilege and few privileged accounts", "required", "8.3",
     "Privileged access is limited to need, kept to a small number of users and reviewed in time.", "8.3"),
    ("D4", "Access by role, approved, and removed when no longer needed", "required", "8.1",
     "Access is granted by role and approved by an authority, removed when not needed, and user activity is logged.",
     "8.1"),
    ("D4", "No shared administrator accounts; review of administrator activity", "required", "8.3",
     "Privileged accounts are not shared and their activity is reviewed.", "8.3"),
    ("D4", "Alert on new accounts, keys, scheduled jobs and services", "not_found", "",
     "User activity is logged; alerting on these specific changes is not mentioned.", "8.1; 8.3; 5.4"),
    ("D5", "Database access through named accounts and roles, with reviews", "required", "5.9",
     "Database access uses defined accounts and roles with privilege reviews; confidential data is restricted.",
     "5.9"),
    ("D5", "Keep database passwords and keys out of files the website can read", "not_found", "",
     "Database passwords must be strong and administrator passwords kept sealed; where application secrets are "
     "stored is not mentioned.", "5.9; 8.2"),
    ("D6", "Split the network into separate security zones", "required", "5.6",
     "Networks are segregated, for example by VLANs, and wide-area designs set separate security zones.", "5.6"),
    ("D6", "Send internet traffic only through secure gateways", "required", "5.5",
     "Internet access goes through secure gateways and direct local internet connections are not allowed.", "5.5"),
    ("D6", "Firewalls and intrusion detection at critical points", "required", "5.5",
     "Firewalls and intrusion detection or prevention are required at critical points of the network.", "5.5"),
    ("D7", "Second factor for every online money transfer", "required", "11.4",
     "Multi-factor authentication is required for all online financial transactions.", "11.4"),
    ("D7", "Watch for unusual transactions", "required", "11.4",
     "Abnormal or unusual transactions are monitored.", "11.4"),
    ("D7", "Maker-checker and audit trails for changes", "required", "8.5",
     "Data changes keep an audit trail with user and time, and maker and checker roles are separate.", "8.5"),
    ("D7", "Transfer limits, holds on new payees and customer alerts", "not_found", "",
     "Multi-factor authentication and monitoring are required; limits, new-payee holds and alerts are not mentioned.",
     "11.4"),
    ("D8", "Round-the-clock monitoring with an incident response plan", "required", "6.3",
     "An incident response plan reviewed yearly, an incident monitoring system and a security operations centre "
     "staffed around the clock.", "6.3"),
    ("D8", "An incident response team that reports to the Bangladesh Bank CIRT", "required", "6.4",
     "Each organisation forms an incident response team that acts at once and reports to the Bangladesh Bank CIRT.",
     "6.4"),
    ("D8", "Isolate a hostile group of automated sessions while serving everyone else", "not_found", "",
     "Monitoring and response are required; isolating a linked group of sessions is not mentioned.", "6.3; 6.4"),
]

# stage, incident claim, section, what the record suggests against the guideline
ENFORCEMENT = [
    (1, "C06", "5.11; 6.1",
     "Intrusions through known holes in outdated technology point to patches not applied within the required times."),
    (1, "C04", "8.2; 8.3",
     "Weak administrator passwords point to the password and privileged-access rules not being enforced."),
    (2, "C04", "5.4",
     "Web shells on internet-facing servers point to servers not hardened to the required baseline."),
    (7, "C04", "5.4; 5.17",
     "Changed web server settings went unnoticed long enough to serve gambling pages; change alerts are not required."),
    (8, "C12", "11.4",
     "A transfer made without a second factor reaching the customer would conflict with the multi-factor rule for "
     "online transactions; the cause is not yet established."),
]


def tables() -> dict[str, pd.DataFrame]:
    return {
        "clauses": pd.DataFrame(CLAUSES, columns=["section", "title", "page"]),
        "regulation_elements": pd.DataFrame(ELEMENTS, columns=["control_id", "element", "status", "section", "basis",
                                                               "checked"]),
        "enforcement": pd.DataFrame(ENFORCEMENT, columns=["stage", "claim_id", "section", "reading"]),
    }


def summary(t: dict[str, pd.DataFrame], controls: pd.DataFrame) -> pd.DataFrame:
    el = t["regulation_elements"]
    rows = []
    for c in controls.itertuples():
        e = el[el.control_id == c.control_id]
        n = {s: int((e.status == s).sum()) for s in STATUSES}
        if n["optional"] == 0 and n["not_found"] == 0:
            cover = "fully required"
        elif n["required"] == 0:
            cover = "not required"
        else:
            cover = "partly required"
        sections = sorted({s for s in e.section if s}, key=section_key)
        rows.append((c.control_id, c.name, n["required"], n["optional"], n["not_found"], cover, "; ".join(sections)))
    return pd.DataFrame(rows, columns=["control_id", "name", "required", "optional", "not_found", "coverage",
                                       "sections"])


def section_key(s: str) -> tuple[int, ...]:
    return tuple(int(x) for x in s.split("."))


def check(t: dict[str, pd.DataFrame], controls: pd.DataFrame, claims: pd.DataFrame, stages: pd.DataFrame) -> dict:
    problems: list[str] = []
    known = set(t["clauses"].section)
    el = t["regulation_elements"]
    if t["clauses"].section.duplicated().any():
        problems.append("clauses: duplicate sections")
    for r in el.itertuples():
        if r.status not in STATUSES:
            problems.append(f"{r.control_id}: unknown status {r.status!r}")
        if r.status == "not_found":
            if r.section:
                problems.append(f"{r.control_id}: '{r.element}' is not_found but names section {r.section}")
        elif r.section not in known:
            problems.append(f"{r.control_id}: '{r.element}' cites unknown section {r.section!r}")
        for s in [x.strip() for x in r.checked.split(";") if x.strip()]:
            if s not in known:
                problems.append(f"{r.control_id}: checked section {s!r} not in the clause table")
        if r.status != "not_found" and r.section not in [x.strip() for x in r.checked.split(";")]:
            problems.append(f"{r.control_id}: cited section {r.section} missing from its checked list")
        if "\u2014" in r.basis or "\u2014" in r.element:
            problems.append(f"{r.control_id}: em dash in text")
    for cid in controls.control_id:
        if not (el.control_id == cid).any():
            problems.append(f"{cid}: no guideline elements")
        elif not ((el.control_id == cid) & (el.status == "required")).any():
            problems.append(f"{cid}: no element is required by the guideline")
    for s in sorted(known - set(el.section)):
        problems.append(f"section {s}: listed but not used")
    claim_ids, stage_ids = set(claims.claim_id), set(int(x) for x in stages.stage)
    for r in t["enforcement"].itertuples():
        if r.claim_id not in claim_ids:
            problems.append(f"enforcement: unknown claim {r.claim_id}")
        if int(r.stage) not in stage_ids:
            problems.append(f"enforcement: unknown stage {r.stage}")
        for s in [x.strip() for x in r.section.split(";")]:
            if s not in known:
                problems.append(f"enforcement: unknown section {s}")
    counts = {s: int((el.status == s).sum()) for s in STATUSES}
    return {"ok": not problems, "problems": problems, "elements": int(len(el)), "by_status": counts,
            "sections": int(len(known)), "guideline": GUIDELINE}


def write(t: dict[str, pd.DataFrame], summ: pd.DataFrame, case_dir: Path) -> list[Path]:
    case_dir.mkdir(parents=True, exist_ok=True)
    out = []
    for name, frame in list(t.items()) + [("regulation_summary", summ)]:
        p = case_dir / f"{name}.csv"
        frame.to_csv(p, index=False)
        out.append(p)
    return out
