"""The 31 control elements of the defence framework mapped to the NIST Cybersecurity Framework (CSF) 2.0.

Source: National Institute of Standards and Technology, "The NIST Cybersecurity Framework (CSF) 2.0", NIST CSWP 29,
26 February 2024, doi:10.6028/NIST.CSWP.29, Appendix A (the Core: 6 Functions, 22 Categories, 106 Subcategories).

The Core is a list of outcomes, not of measures. Each element of `regulation.ELEMENTS` is therefore read as one way
to reach an outcome, and the map records how well a Subcategory fits it:

  direct   the element is one way to reach the outcome the Subcategory states
  nearest  no Subcategory states this outcome; the one listed is the closest wider outcome
  none     no Subcategory is close

Subcategory texts below are short paraphrases, not quotations. Identifiers are NIST's own, for example "PR.PS-02".
They are not the section keys of Bangladesh Bank's Cybersecurity Framework, which `regulation.py` writes as "CSF 4.1.2".
"""
from __future__ import annotations

import re
from pathlib import Path

import pandas as pd

SOURCE = {"title": "The NIST Cybersecurity Framework (CSF) 2.0", "number": "NIST CSWP 29", "date": "2024-02-26",
          "doi": "10.6028/NIST.CSWP.29", "url": "https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf",
          "functions": 6, "categories": 22, "subcategories": 106}

FITS = ("direct", "nearest", "none")
FUNCTIONS = {"GV": "Govern", "ID": "Identify", "PR": "Protect", "DE": "Detect", "RS": "Respond", "RC": "Recover"}

# category, title, position in the Core
CATEGORIES = [
    ("ID.RA", "Risk Assessment"),
    ("ID.IM", "Improvement"),
    ("PR.AA", "Identity Management, Authentication, and Access Control"),
    ("PR.DS", "Data Security"),
    ("PR.PS", "Platform Security"),
    ("PR.IR", "Technology Infrastructure Resilience"),
    ("DE.CM", "Continuous Monitoring"),
    ("DE.AE", "Adverse Event Analysis"),
    ("RS.MA", "Incident Management"),
    ("RS.CO", "Incident Response Reporting and Communication"),
    ("RS.MI", "Incident Mitigation"),
]

# identifier, paraphrase of the outcome
SUBCATEGORIES = [
    ("ID.RA-01", "Weaknesses in assets are found, checked and recorded"),
    ("ID.RA-06", "Responses to risk are chosen, ranked, planned and tracked"),
    ("ID.IM-02", "Improvements are drawn from security tests and exercises"),
    ("PR.AA-01", "Identities and credentials of users, services and hardware are managed"),
    ("PR.AA-03", "Users, services and hardware are authenticated"),
    ("PR.AA-05", "Access rights are set by policy, enforced and reviewed, with least privilege and separation of "
                 "duties"),
    ("PR.DS-01", "Stored data is protected"),
    ("PR.PS-01", "Configuration management is set up and applied"),
    ("PR.PS-02", "Software is maintained, replaced and removed in line with risk"),
    ("PR.PS-04", "Log records are produced and made available for monitoring"),
    ("PR.IR-01", "Networks and environments are protected from unauthorised logical access and use"),
    ("PR.IR-03", "Mechanisms keep services resilient in normal and adverse situations"),
    ("DE.CM-01", "Networks and network services are monitored for adverse events"),
    ("DE.CM-03", "Activity of personnel and use of technology are monitored for adverse events"),
    ("DE.CM-09", "Hardware, software, runtime environments and their data are monitored for adverse events"),
    ("DE.AE-02", "Possible adverse events are analysed to understand the activity linked to them"),
    ("DE.AE-03", "Information from several sources is correlated"),
    ("RS.MA-01", "The incident response plan is carried out once an incident is declared"),
    ("RS.CO-02", "Internal and external stakeholders are told of incidents"),
    ("RS.MI-01", "Incidents are contained"),
]

# control, element (as in regulation.ELEMENTS), fit, subcategories, note
MAP = [
    ("D1", "Patch known holes within a set time", "direct", "PR.PS-02", ""),
    ("D1", "Track new weaknesses and use a stopgap when no patch exists", "direct", "ID.RA-01; ID.RA-06", ""),
    ("D1", "Scan for weaknesses and run penetration tests regularly", "direct", "ID.RA-01; ID.IM-02", ""),
    ("D1", "Web application firewall in front of internet-facing applications", "direct", "PR.IR-01", ""),
    ("D2", "Strong passwords and lock-out after failed logins", "direct", "PR.AA-01; PR.AA-03", ""),
    ("D2", "Strong sign-in for administrators", "direct", "PR.AA-03", ""),
    ("D2", "Two-step login for administrator access", "direct", "PR.AA-03", ""),
    ("D2", "Alert when many failed logins are followed by a success", "direct", "DE.CM-03",
     "Sign-in attempts are a use of technology that the outcome asks to be watched."),
    ("D3", "Harden web servers: switch off unneeded services, accounts and ports", "direct", "PR.PS-01", ""),
    ("D3", "Keep a central log with event correlation", "direct", "PR.PS-04; DE.AE-03", ""),
    ("D3", "Alert on changes to website files and web server settings", "direct", "DE.CM-09", ""),
    ("D4", "Access by role, approved, and removed when no longer needed", "direct", "PR.AA-05", ""),
    ("D4", "Least privilege and few privileged accounts", "direct", "PR.AA-05", ""),
    ("D4", "No shared administrator accounts; review of administrator activity", "direct", "PR.AA-01; DE.CM-03", ""),
    ("D4", "Alert on new accounts, keys, scheduled jobs and services", "direct", "DE.CM-09", ""),
    ("D5", "Database access through named accounts and roles, with reviews", "direct", "PR.AA-01; PR.AA-05", ""),
    ("D5", "Keep database passwords and keys out of files the website can read", "direct", "PR.AA-01; PR.DS-01",
     "The credentials of a service are credentials the outcome asks to be managed."),
    ("D6", "Split the network into separate security zones", "direct", "PR.IR-01", ""),
    ("D6", "Send internet traffic only through secure gateways", "direct", "PR.IR-01", ""),
    ("D6", "Firewalls and intrusion detection at critical points", "direct", "PR.IR-01; DE.CM-01", ""),
    ("D7", "Second factor for every online money transfer", "direct", "PR.AA-03", ""),
    ("D7", "Watch for unusual transactions", "nearest", "DE.CM-09",
     "The Core asks for software and its data to be monitored; it does not mention transactions or fraud."),
    ("D7", "Maker-checker and audit trails for changes", "direct", "PR.AA-05; PR.PS-04",
     "Maker-checker is separation of duties; the audit trail is a log record."),
    ("D7", "Daily and per-transfer limits", "nearest", "PR.AA-05",
     "A limit bounds what an authorised user may do; the Core names no limit on the value of a transaction."),
    ("D7", "Hold or cooling-off period for newly added payees", "nearest", "PR.AA-05",
     "A hold delays a newly granted permission; the Core names no waiting period."),
    ("D7", "Transaction alerts to the customer", "none", "",
     "The Core asks for stakeholders to be told of incidents, not for customers to be told of each transaction."),
    ("D8", "Round-the-clock monitoring with an incident response plan", "direct", "DE.CM-01; RS.MA-01", ""),
    ("D8", "An incident response team that reports to the Bangladesh Bank CIRT", "direct", "RS.MA-01; RS.CO-02", ""),
    ("D8", "Decoy systems that lure attackers into fake environments", "nearest", "DE.CM-01",
     "A decoy is a way to find adverse events on the network; the Core does not mention decoys or deception."),
    ("D8", "Quickly block, isolate or quarantine what is compromised", "direct", "RS.MI-01", ""),
    ("D8", "Link cooperating sessions and isolate the group while serving everyone else", "direct",
     "DE.AE-02; RS.MI-01; PR.IR-03",
     "Linking sessions shows which activity belongs together, blocking the group contains it, and serving everyone "
     "else keeps the service up in an adverse situation. The Core states these outcomes and names no mechanism."),
]

_ID = re.compile(r"^(GV|ID|PR|DE|RS|RC)\.[A-Z]{2}-\d{2}$")
_FUNC_ORDER = list(FUNCTIONS)
_CAT_ORDER = [c for c, _ in CATEGORIES]


def ids(cell) -> list[str]:
    return [x.strip() for x in str(cell).split(";") if x.strip() and x.strip() != "nan"]


def category(sub: str) -> str:
    return sub.split("-")[0]


def function(sub: str) -> str:
    return sub.split(".")[0]


def core_key(sub: str) -> tuple:
    """Sort key that follows the order of the Core."""
    cat = category(sub)
    return (_FUNC_ORDER.index(function(sub)), _CAT_ORDER.index(cat) if cat in _CAT_ORDER else 99, sub)


def tables(elements: pd.DataFrame) -> dict[str, pd.DataFrame]:
    """`elements` is regulation.tables()["regulation_elements"]; its status is carried into the map."""
    m = pd.DataFrame(MAP, columns=["control_id", "element", "fit", "nist_csf_2_0", "note"])
    status = dict(zip(zip(elements.control_id, elements.element), elements.status))
    m.insert(2, "bangladesh_bank_status", [status.get((c, e), "") for c, e in zip(m.control_id, m.element)])
    cats = dict(CATEGORIES)
    sub = pd.DataFrame(SUBCATEGORIES, columns=["subcategory", "outcome_paraphrased"])
    sub.insert(1, "function", sub.subcategory.map(lambda s: FUNCTIONS[function(s)]))
    sub.insert(2, "category", sub.subcategory.map(lambda s: cats[category(s)]))
    used = {}
    for row in m.itertuples():
        for s in ids(row.nist_csf_2_0):
            used.setdefault(s, set()).add(row.control_id)
    sub["elements"] = sub.subcategory.map(lambda s: sum(s in ids(c) for c in m.nist_csf_2_0))
    sub["controls"] = sub.subcategory.map(lambda s: "; ".join(sorted(used.get(s, []))))
    return {"nist_csf_map": m, "nist_csf_subcategories": sub}


def check(t: dict[str, pd.DataFrame], elements: pd.DataFrame) -> dict:
    m, sub = t["nist_csf_map"], t["nist_csf_subcategories"]
    problems = []
    want = list(zip(elements.control_id, elements.element))
    have = list(zip(m.control_id, m.element))
    if have != want:
        missing = [x for x in want if x not in have]
        extra = [x for x in have if x not in want]
        problems.append(f"map and checklist differ: missing {missing}, extra {extra}, or the order differs")
    if len(set(have)) != len(have):
        problems.append("an element is mapped twice")
    known = list(sub.subcategory)
    if len(set(known)) != len(known):
        problems.append("a subcategory is listed twice")
    if known != sorted(known, key=core_key):
        problems.append("subcategories are not in the order of the Core")
    for s in known:
        if not _ID.match(s):
            problems.append(f"{s}: not a CSF 2.0 identifier")
        elif category(s) not in _CAT_ORDER:
            problems.append(f"{s}: category has no title")
    for row in m.itertuples():
        got = ids(row.nist_csf_2_0)
        if row.fit not in FITS:
            problems.append(f"{row.control_id}: '{row.element}' has unknown fit {row.fit}")
        if row.fit == "none" and got:
            problems.append(f"{row.control_id}: '{row.element}' is none but lists a subcategory")
        if row.fit in ("direct", "nearest") and not got:
            problems.append(f"{row.control_id}: '{row.element}' is {row.fit} but lists no subcategory")
        if row.fit in ("nearest", "none") and not str(row.note).strip():
            problems.append(f"{row.control_id}: '{row.element}' is {row.fit} and needs a note")
        for s in got:
            if s not in known:
                problems.append(f"{row.control_id}: '{row.element}' cites {s}, which is not in the list")
        if got != sorted(set(got), key=got.index) or len(set(got)) != len(got):
            problems.append(f"{row.control_id}: '{row.element}' repeats a subcategory")
    unused = [s for s in known if int(sub.loc[sub.subcategory == s, "elements"].iloc[0]) == 0]
    if unused:
        problems.append(f"listed but never cited: {unused}")
    by_fit = {f: int((m.fit == f).sum()) for f in FITS}
    return {"ok": not problems, "problems": problems, "elements": int(len(m)), "by_fit": by_fit,
            "subcategories_used": int(len(known)), "categories_used": int(sub.subcategory.map(category).nunique()),
            "functions_used": sorted({FUNCTIONS[function(s)] for s in known}, key=list(FUNCTIONS.values()).index)}


def per_control(t: dict[str, pd.DataFrame], controls: pd.DataFrame) -> pd.DataFrame:
    m = t["nist_csf_map"]
    rows = []
    for c in controls.itertuples():
        e = m[m.control_id == c.control_id]
        subs = sorted({s for cell in e.nist_csf_2_0 for s in ids(cell)}, key=core_key)
        n = {f: int((e.fit == f).sum()) for f in FITS}
        rows.append((c.control_id, c.name, len(e), n["direct"], n["nearest"], n["none"], "; ".join(subs),
                     "; ".join(sorted({category(s) for s in subs}, key=lambda k: core_key(k + "-00"))),
                     "; ".join(sorted({FUNCTIONS[function(s)] for s in subs}, key=list(FUNCTIONS.values()).index))))
    return pd.DataFrame(rows, columns=["control_id", "name", "elements", "direct", "nearest", "none",
                                       "subcategories", "categories", "functions"])


def cross(t: dict[str, pd.DataFrame]) -> pd.DataFrame:
    """Fit in CSF 2.0 against the status in Bangladesh Bank's two rulebooks."""
    m = t["nist_csf_map"]
    out = pd.crosstab(m.bangladesh_bank_status, m.fit).reindex(columns=list(FITS), fill_value=0)
    out["all"] = out.sum(axis=1)
    return out.reset_index()


def compact(subcategories: str) -> str:
    """'ID.RA-01; ID.RA-06; PR.PS-02' -> 'ID.RA-01, -06; PR.PS-02' for a narrow table column."""
    groups: dict[str, list[str]] = {}
    for s in ids(subcategories):
        groups.setdefault(category(s), []).append(s.split("-")[1])
    return "; ".join(f"{cat}-{nums[0]}" + "".join(f", -{n}" for n in nums[1:]) for cat, nums in groups.items())


def write(t: dict[str, pd.DataFrame], summ: pd.DataFrame, case_dir: Path) -> list[Path]:
    case_dir.mkdir(parents=True, exist_ok=True)
    out = []
    for name, frame in list(t.items()) + [("nist_csf_summary", summ)]:
        p = case_dir / f"{name}.csv"
        frame.to_csv(p, index=False)
        out.append(p)
    return out
