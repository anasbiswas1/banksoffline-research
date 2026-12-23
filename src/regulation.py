"""Defence controls D1 to D8 checked against Bangladesh Bank's two security rulebooks, read in full:

  ICT  Guideline on ICT Security, version 4.0 (2023), in force during the incident
  CSF  Cybersecurity Framework, version 1.0 (2026), issued March 2026, full implementation due 31 December 2026

Each control is broken into elements. For each element the table records the sections that require it (`requires`),
the nearest related sections when nothing requires it (`related`), the exact items cited, and a paraphrase of what
those items ask for (no quotations). Section keys carry the document, for example "ICT 6.3" or "CSF 4.1.2". Titles are
the documents' own section titles; `page` is the page of the first item cited.

Status values:
  required     a section requires the element (shall, must, have to)
  recommended  a section asks for it with should, or where possible
  partly       related requirements cover part of it, or cover it only for other systems; the element itself is not
               required
  not_found    neither document mentions it
"""
from __future__ import annotations

from pathlib import Path

import pandas as pd

STATUSES = ("required", "recommended", "partly", "not_found")
ICT_URL = "https://www.bb.org.bd/aboutus/regulationguideline/brpd/jun192023_ictsecurityv4.pdf"
CSF_URL = "https://www.bb.org.bd/aboutus/regulationguideline/brpd/Cybersecurity%20Framework.pdf"

# document, title, issued, status during the incident, where the dates come from
INSTRUMENTS = [
    ("ICT", "Bangladesh Bank, Guideline on ICT Security, version 4.0", "2023", "in force", ICT_URL),
    ("CSF", "Bangladesh Bank, Cybersecurity Framework, version 1.0", "March 2026",
     "full implementation due 31 December 2026",
     "https://www.tbsnews.net/economy/banking/cenbank-introduces-new-cybersecurity-framework-financial-sector-1397126"),
]

# key, document, number, title, page of the first item cited
SECTIONS = [
    ("ICT 5.4", "ICT", "5.4", "Server Security Management", 26),
    ("ICT 5.5", "ICT", "5.5", "Network Security Management", 27),
    ("ICT 5.6", "ICT", "5.6", "Local Area Network/Wide Area Network Management", 29),
    ("ICT 5.8", "ICT", "5.8", "Application Security Management", 31),
    ("ICT 5.9", "ICT", "5.9", "Database Security Management", 31),
    ("ICT 5.11", "ICT", "5.11", "System Upgrade and Patch Management", 32),
    ("ICT 5.17", "ICT", "5.17", "Log Management", 38),
    ("ICT 5.18", "ICT", "5.18", "Cryptography", 38),
    ("ICT 6.1", "ICT", "6.1", "Threat and Vulnerability Management", 40),
    ("ICT 6.2", "ICT", "6.2", "Vulnerability Assessment and Penetration Testing (VAPT)", 41),
    ("ICT 6.3", "ICT", "6.3", "Security Incident Management and Monitoring", 42),
    ("ICT 6.4", "ICT", "6.4", "Formation of CIRT", 43),
    ("ICT 6.7", "ICT", "6.7", "Social Engineering", 44),
    ("ICT 8.1", "ICT", "8.1", "User Identity and Access Management", 48),
    ("ICT 8.2", "ICT", "8.2", "Credential Management", 48),
    ("ICT 8.3", "ICT", "8.3", "Privileged Access Management", 49),
    ("ICT 8.5", "ICT", "8.5", "Input Control", 50),
    ("ICT 11.3", "ICT", "11.3", "QR Based Transactions", 61),
    ("ICT 11.4", "ICT", "11.4", "Internet and App Banking", 62),
    ("ICT 11.5", "ICT", "11.5", "Payment Cards", 63),
    ("ICT 11.7", "ICT", "11.7", "Mobile Financial Services", 64),
    ("ICT 11.8", "ICT", "11.8", "SWIFT System", 67),
    ("CSF 3.1.9", "CSF", "3.1.9", "Recording Logs", 19),
    ("CSF 4.1.2", "CSF", "4.1.2", "Access Control", 22),
    ("CSF 4.1.3", "CSF", "4.1.3", "ICT Infrastructure Security and Procedures", 23),
    ("CSF 4.1.5", "CSF", "4.1.5", "Encryption and Data Security", 26),
    ("CSF 6.1.3", "CSF", "6.1.3", "Analysis", 36),
    ("CSF 6.1.4", "CSF", "6.1.4", "Mitigation", 37),
]

# control, element, status, requires, related, items cited, basis
ELEMENTS = [
    ("D1", "Patch known holes within a set time", "required", "ICT 5.11", "", "ICT 5.11",
     "Patches are sorted into categories, each with a time limit, and tested before they go live."),
    ("D1", "Track new weaknesses and use a stopgap when no patch exists", "required", "ICT 6.1", "", "ICT 6.1",
     "Weaknesses are found from outside sources, rated by risk, and covered by other controls when no patch exists."),
    ("D1", "Scan for weaknesses and run penetration tests regularly", "required", "ICT 6.2", "", "ICT 6.2",
     "Internal scans at least every six months and after big changes; independent scans of critical systems and "
     "penetration tests at least once a year."),
    ("D1", "Web application firewall in front of internet-facing applications", "required", "ICT 11.4; CSF 6.1.3", "",
     "ICT 11.4.15; CSF 6.1.3.12(f)",
     "Internet and app banking must be protected by layered controls that include a web application firewall, and "
     "the framework lists a web application firewall among the tools that must be deployed."),
    ("D2", "Strong passwords and lock-out after failed logins", "required", "ICT 8.2; CSF 4.1.2", "",
     "ICT 8.2.5; CSF 4.1.2.13", "A strong password policy, with accounts locked after a set number of failed logins."),
    ("D2", "Strong sign-in for administrators", "required", "ICT 8.3", "", "ICT 8.3.2",
     "Privileged users need strong authentication and controlled remote access."),
    ("D2", "Two-step login for administrator access", "required", "CSF 4.1.2; ICT 6.7", "ICT 5.8",
     "CSF 4.1.2.12; ICT 6.7.5",
     "All non-console administrative access and all remote access must use multi-factor authentication; the "
     "guideline requires it for critical systems and asks for it on other applications where possible."),
    ("D2", "Alert when many failed logins are followed by a success", "partly", "", "CSF 3.1.9; ICT 11.7",
     "CSF 3.1.9.9(c); ICT 11.7.19(h)",
     "Logs must record unauthorised access attempts and be monitored, and mobile financial services apps should "
     "watch for login anomalies; an alert on this pattern is not named."),
    ("D3", "Harden web servers: switch off unneeded services, accounts and ports", "required", "ICT 5.4", "",
     "ICT 5.4", "Servers are hardened by removing unneeded services, software and accounts and opening only needed "
     "ports."),
    ("D3", "Keep a central log with event correlation", "required", "ICT 5.17", "", "ICT 5.17",
     "Logs from many sources go to a central system linked to a SIEM and are kept under a retention policy."),
    ("D3", "Alert on changes to website files and web server settings", "required", "ICT 6.3; CSF 4.1.5", "",
     "ICT 6.3.8, 6.3.11; CSF 4.1.5.11",
     "Unauthorised changes to critical file systems and configuration files must be monitored, with alerts from "
     "file-integrity monitoring, and integrity checks must verify software and information."),
    ("D4", "Access by role, approved, and removed when no longer needed", "required", "ICT 8.1", "", "ICT 8.1",
     "Access is granted by role and approved by an authority, removed when not needed, and user activity is logged."),
    ("D4", "Least privilege and few privileged accounts", "required", "ICT 8.3", "", "ICT 8.3",
     "Privileged access is limited to need, kept to a small number of users and reviewed in time."),
    ("D4", "No shared administrator accounts; review of administrator activity", "required", "ICT 8.3", "",
     "ICT 8.3", "Privileged accounts are not shared and their activity is reviewed."),
    ("D4", "Alert on new accounts, keys, scheduled jobs and services", "partly", "", "CSF 3.1.9; ICT 6.3",
     "CSF 3.1.9.9(d); ICT 6.3.11",
     "Changes to security settings must be logged and changes to configuration files monitored, which can include "
     "these; an alert on each of these events is not named."),
    ("D5", "Database access through named accounts and roles, with reviews", "required", "ICT 5.9", "", "ICT 5.9",
     "Database access uses defined accounts and roles with privilege reviews; confidential data is restricted."),
    ("D5", "Keep database passwords and keys out of files the website can read", "partly", "",
     "ICT 11.8; ICT 5.18", "ICT 11.8.2(i); ICT 5.18.3, 5.18.4",
     "Passwords may not be kept in plain files on SWIFT servers, and cryptographic keys must be stored and protected "
     "securely; the same rule is not stated for application secrets on web servers."),
    ("D6", "Split the network into separate security zones", "required", "ICT 5.6", "", "ICT 5.6",
     "Networks are segregated, for example by VLANs, and wide-area designs set separate security zones."),
    ("D6", "Send internet traffic only through secure gateways", "required", "ICT 5.5", "", "ICT 5.5",
     "Internet access goes through secure gateways and direct local internet connections are not allowed."),
    ("D6", "Firewalls and intrusion detection at critical points", "required", "ICT 5.5", "", "ICT 5.5",
     "Firewalls and intrusion detection or prevention are required at critical points of the network."),
    ("D7", "Second factor for every online money transfer", "required", "ICT 11.4", "", "ICT 11.4.6",
     "Multi-factor authentication is required for all online financial transactions."),
    ("D7", "Watch for unusual transactions", "required", "ICT 11.4", "", "ICT 11.4.8",
     "Abnormal activity and unusual online transactions are monitored and followed up."),
    ("D7", "Maker-checker and audit trails for changes", "required", "ICT 8.5", "", "ICT 8.5",
     "Data changes keep an audit trail with user and time, and maker and checker roles are separate."),
    ("D7", "Daily and per-transfer limits", "partly", "", "ICT 11.3; ICT 11.7", "ICT 11.3.4; ICT 11.7.2",
     "Limits are required for QR payments and mobile financial services; for internet banking transfers they are "
     "set by separate payment circulars, not by these two documents."),
    ("D7", "Hold or cooling-off period for newly added payees", "not_found", "", "", "",
     "Neither document mentions holds or cooling-off periods for new payees."),
    ("D7", "Transaction alerts to the customer", "partly", "", "ICT 11.5; ICT 11.7", "ICT 11.5.11; ICT 11.7.17",
     "Alerts are required for card transactions and new-device notices for mobile financial services; alerts for "
     "internet banking transfers are not stated."),
    ("D8", "Round-the-clock monitoring with an incident response plan", "required", "ICT 6.3", "", "ICT 6.3",
     "An incident response plan reviewed yearly, an incident monitoring system and a security operations centre "
     "staffed around the clock."),
    ("D8", "An incident response team that reports to the Bangladesh Bank CIRT", "required", "ICT 6.4", "",
     "ICT 6.4", "Each organisation forms an incident response team that acts at once and reports to the Bangladesh "
     "Bank CIRT."),
    ("D8", "Decoy systems that lure attackers into fake environments", "required", "CSF 6.1.3", "",
     "CSF 6.1.3.12(n)", "Deception or decoy systems are listed among the security tools that must be deployed."),
    ("D8", "Quickly block, isolate or quarantine what is compromised", "required", "CSF 4.1.3; CSF 6.1.4", "",
     "CSF 4.1.3.17, 4.1.3.18; CSF 6.1.4.8",
     "Unauthorised access must be detected and blocked automatically, compromised devices isolated quickly, and "
     "attacks contained by quarantining affected devices or systems."),
    ("D8", "Link cooperating sessions and isolate the group while serving everyone else", "not_found", "",
     "CSF 6.1.3; CSF 4.1.3", "",
     "Decoys and isolation of devices are required; linking web sessions into a group and isolating that group is "
     "not described."),
]

# stage, incident claim, sections in force at the time, what the record suggests against them
ENFORCEMENT = [
    (1, "C06", "ICT 5.11; ICT 6.1",
     "Intrusions through known holes in outdated technology point to patches not applied within the required times."),
    (1, "C04", "ICT 8.2; ICT 8.3",
     "Weak administrator passwords point to the password and privileged-access rules not being enforced."),
    (2, "C04", "ICT 5.4",
     "Web shells on internet-facing servers point to servers not hardened to the required baseline."),
    (7, "C04", "ICT 6.3",
     "Web server settings were changed to serve gambling pages, although changes to configuration files must be "
     "monitored and alerted on."),
    (8, "C12", "ICT 11.4",
     "A transfer made without a second factor reaching the customer would conflict with the multi-factor rule for "
     "online transactions; the cause is not yet established."),
]


def _keys(cell: str) -> list[str]:
    return [x.strip() for x in str(cell).split(";") if x.strip()]


def section_key(key: str) -> tuple:
    doc, num = key.split(" ", 1)
    return (0 if doc == "ICT" else 1,) + tuple(int(x) for x in num.split("."))


def tables() -> dict[str, pd.DataFrame]:
    el = pd.DataFrame(ELEMENTS, columns=["control_id", "element", "status", "requires", "related", "items", "basis"])
    el["in_force_during_incident"] = el.requires.map(
        lambda r: any(k.startswith("ICT") for k in _keys(r)) if _keys(r) else False)
    return {
        "instruments": pd.DataFrame(INSTRUMENTS, columns=["document", "title", "issued", "status_during_incident",
                                                          "source"]),
        "clauses": pd.DataFrame(SECTIONS, columns=["key", "document", "section", "title", "page"]),
        "regulation_elements": el,
        "enforcement": pd.DataFrame(ENFORCEMENT, columns=["stage", "claim_id", "sections", "reading"]),
    }


def summary(t: dict[str, pd.DataFrame], controls: pd.DataFrame) -> pd.DataFrame:
    el = t["regulation_elements"]
    rows = []
    for c in controls.itertuples():
        e = el[el.control_id == c.control_id]
        n = {s: int((e.status == s).sum()) for s in STATUSES}
        if n["required"] == len(e):
            cover = "fully required"
        elif n["required"] + n["recommended"] == 0:
            cover = "not required"
        else:
            cover = "partly required"
        secs = sorted({k for r in e.requires for k in _keys(r)}, key=section_key)
        rows.append((c.control_id, c.name, n["required"], n["recommended"], n["partly"], n["not_found"], cover,
                     "; ".join(secs)))
    return pd.DataFrame(rows, columns=["control_id", "name", "required", "recommended", "partly", "not_found",
                                       "coverage", "requiring_sections"])


def check(t: dict[str, pd.DataFrame], controls: pd.DataFrame, claims: pd.DataFrame, stages: pd.DataFrame) -> dict:
    problems: list[str] = []
    cl, el = t["clauses"], t["regulation_elements"]
    docs = set(t["instruments"].document)
    known = set(cl.key)
    if cl.key.duplicated().any():
        problems.append("clauses: duplicate keys")
    for r in cl.itertuples():
        if r.document not in docs:
            problems.append(f"{r.key}: unknown document {r.document}")
        if r.key != f"{r.document} {r.section}":
            problems.append(f"{r.key}: key does not match document and section")
    used = set()
    for r in el.itertuples():
        req, rel = _keys(r.requires), _keys(r.related)
        used |= set(req) | set(rel)
        if r.status not in STATUSES:
            problems.append(f"{r.control_id}: unknown status {r.status!r}")
        if r.status in ("required", "recommended") and not req:
            problems.append(f"{r.control_id}: '{r.element}' is {r.status} but names no requiring section")
        if r.status in ("partly", "not_found") and req:
            problems.append(f"{r.control_id}: '{r.element}' is {r.status} but names a requiring section")
        if r.status == "partly" and not rel:
            problems.append(f"{r.control_id}: '{r.element}' is partly but names no related section")
        if r.status != "not_found" and not str(r.items).strip():
            problems.append(f"{r.control_id}: '{r.element}' cites no items")
        for k in req + rel:
            if k not in known:
                problems.append(f"{r.control_id}: '{r.element}' cites unknown section {k!r}")
        if "\u2014" in r.basis or "\u2014" in r.element:
            problems.append(f"{r.control_id}: em dash in text")
    for cid in controls.control_id:
        if not ((el.control_id == cid) & (el.status == "required")).any():
            problems.append(f"{cid}: no element is required")
    for k in sorted(known - used, key=section_key):
        problems.append(f"section {k}: listed but not used")
    claim_ids, stage_ids = set(claims.claim_id), set(int(x) for x in stages.stage)
    for r in t["enforcement"].itertuples():
        if r.claim_id not in claim_ids:
            problems.append(f"enforcement: unknown claim {r.claim_id}")
        if int(r.stage) not in stage_ids:
            problems.append(f"enforcement: unknown stage {r.stage}")
        for k in _keys(r.sections):
            if k not in known:
                problems.append(f"enforcement: unknown section {k}")
            elif not k.startswith("ICT"):
                problems.append(f"enforcement: {k} was not yet due during the incident")
    by = {s: int((el.status == s).sum()) for s in STATUSES}
    return {"ok": not problems, "problems": problems, "elements": int(len(el)), "by_status": by,
            "sections": int(len(known)), "in_force_required": int((el.status.eq("required")
                                                                   & el.in_force_during_incident).sum()),
            "documents": sorted(docs)}


def write(t: dict[str, pd.DataFrame], summ: pd.DataFrame, case_dir: Path) -> list[Path]:
    case_dir.mkdir(parents=True, exist_ok=True)
    out = []
    for name, frame in list(t.items()) + [("regulation_summary", summ)]:
        p = case_dir / f"{name}.csv"
        frame.to_csv(p, index=False)
        out.append(p)
    return out
