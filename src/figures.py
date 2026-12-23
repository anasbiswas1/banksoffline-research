"""Case-study figures: F1 incident timeline, F2 attack stages with the controls that act on them, F3 controls against
Bangladesh Bank's Guideline on ICT Security v4.0. All saved at 600 dpi with the paper's own names."""
from __future__ import annotations

import textwrap
from datetime import date
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.lines import Line2D  # noqa: E402
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch, Patch, Rectangle  # noqa: E402

DPI = 600
WIDTH = 7.2  # inches, double-column width
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 7, "axes.linewidth": 0.6,
                     "savefig.dpi": DPI, "pdf.fonttype": 42})

TYPE_STYLE = {
    "official_advisory": ("#1F4E79", "Official advisory"),
    "official_advisory_via_press": ("#4A86C5", "Official advisory, reported by the press"),
    "official_statement_via_press": ("#2A9D8F", "Official statement, reported by the press"),
    "press_report": ("#8C8C8C", "Press report"),
    "industry_advisory": ("#C98A00", "Software security release"),
}
STATUS_STYLE = {"required": ("#1F4E79", "Required"), "recommended": ("#4A86C5", "Recommended"),
                "partly": ("#9DC3E6", "Partly covered"), "not_found": ("#C98A00", "Not found in either document")}
PHASES = [("Getting in", [1, 2], "#DCE9F5", "#1F4E79"),
          ("Holding on", [3, 4, 5], "#D6EFEC", "#2A9D8F"),
          ("Spreading and acting", [6, 7], "#FCEFD3", "#C98A00"),
          ("Customer money", [8], "#E7E6E6", "#595959")]
CONTROL_NAMES = {"D1": "Patch triage", "D2": "Login protection", "D3": "Website and web server guard",
                 "D4": "Least privilege", "D5": "Secrets off the web server", "D6": "Separation and outbound control",
                 "D7": "Transfer safeguards", "D8": "Selective response (dashed: under test)"}
SECTION_SHORT = {"ICT 5.4": "Server security", "ICT 5.5": "Network security", "ICT 5.6": "LAN and WAN",
                 "ICT 5.8": "Application security", "ICT 5.9": "Database security", "ICT 5.11": "Patching",
                 "ICT 5.17": "Logs", "ICT 5.18": "Cryptography", "ICT 6.1": "Threats and weaknesses",
                 "ICT 6.2": "Scans and pen tests", "ICT 6.3": "Incident monitoring", "ICT 6.4": "Response team",
                 "ICT 6.7": "Social engineering", "ICT 8.1": "Identity and access", "ICT 8.2": "Credentials",
                 "ICT 8.3": "Privileged access", "ICT 8.5": "Input control", "ICT 11.3": "QR payments",
                 "ICT 11.4": "Internet and app banking", "ICT 11.5": "Payment cards",
                 "ICT 11.7": "Mobile financial services", "ICT 11.8": "SWIFT", "CSF 3.1.9": "Recording logs",
                 "CSF 4.1.2": "Access control", "CSF 4.1.3": "Infrastructure security", "CSF 4.1.5": "Data security",
                 "CSF 6.1.3": "Analysis (security tools)", "CSF 6.1.4": "Mitigation"}
SHORT = {"5.4": "Server security", "5.5": "Network security", "5.6": "LAN and WAN", "5.8": "Application security",
                 "5.9": "Database security", "5.11": "Patching", "5.17": "Logs", "6.1": "Threats and weaknesses",
                 "6.2": "Scans and pen tests", "6.3": "Incident monitoring", "6.4": "Incident response team",
                 "8.1": "Identity and access", "8.2": "Credentials", "8.3": "Privileged access", "8.5": "Input control",
                 "11.4": "Internet and app banking"}
SHORT = {
    "C01": "National Savings system down (6 to 13 Dec)",
    "C02": "BCC official: AI agents used in National Savings attack",
    "C03": "CIRT critical advisory: seven-stage intrusions",
    "C04": "Advisory detail: weak passwords, web shells, persistence",
    "C05": "Warning signs published with the alert",
    "C06": "CIRT: known holes in outdated legacy technology",
    "C07": "Sonali internet banking off from 15 Dec",
    "C08": "Sonali alert on 16 Dec; SWIFT and internet banking off",
    "C09": "No Sonali remittance data from 15 Dec",
    "C10": "Sonali interbank services off from 17 Dec",
    "C11": "CIRT: Microsoft 365 probing campaign, rated high",
    "C12": "BDBL customer: five transfers, no OTP received",
    "C13": "BDBL: three accounts hit; receiving account frozen",
    "C14": "Banks announce suspensions; ATMs and cards continue",
    "C15": "More than a dozen banks restrict; limits cut",
    "C16": "At least 17 banks affected; called precautionary",
    "C17": "Bank official: many PHP patches; no money lost",
    "C18": "BCC: recent attacks appeared to involve AI agents",
    "C19": "Sonali MD: Sonali itself not attacked",
    "C20": "PHP2Shell flaws disclosed and fixed",
    "C21": "Central bank and nine banks take websites offline",
    "C22": "National alert: PHP flaws, risk of AI-enabled attacks",
    "C23": "Islami Bank reported hit first (3 Dec)",
    "C24": "Central bank: 14 institutions attacked",
    "C25": "Sonali reported hit on 15 Dec",
    "C26": "PHP security release: 15 flaws, 5 critical",
    "C27": "Banks restore services with lower limits",
    "C28": "Reported count rises: 17, 25, then 34 banks",
    "C29": "No resumption before national clearance",
}


def _day(d: str) -> str:
    x = date.fromisoformat(d)
    return f"{x.day} {x.strftime('%b')}"


def _when(a: str, b: str) -> str:
    return _day(a) if a == b else f"{_day(a)} to {_day(b)}"


def _save(fig, out: Path) -> Path:
    out.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out, dpi=DPI, bbox_inches="tight", pad_inches=0.03)
    plt.close(fig)
    return out


def fig_timeline(claims, out: Path) -> Path:
    missing = sorted(set(claims.claim_id) - set(SHORT))
    if missing:
        raise KeyError(f"no short label for {missing}")
    cl = claims.sort_values(["event_start", "claim_id"]).reset_index(drop=True)
    n = len(cl)
    fig, ax = plt.subplots(figsize=(WIDTH, 0.205 * n + 0.75))
    fig.subplots_adjust(left=0.005, right=0.995, top=0.995, bottom=0.06)
    ax.set_xlim(0, 10)
    ax.set_ylim(-0.8, n - 0.2)
    ax.axis("off")
    ax.plot([1.75, 1.75], [-0.3, n - 0.6], color="#BFBFBF", lw=0.8, zorder=1)
    prev_month = None
    for i, r in cl.iterrows():
        y = n - 1 - i
        month = r.event_start[:7]
        if prev_month is not None and month != prev_month:
            ax.plot([0.05, 9.95], [y + 0.5, y + 0.5], color="#E0E0E0", lw=0.5, zorder=0)
        prev_month = month
        color = TYPE_STYLE[r.claim_type][0]
        ax.text(1.6, y, _when(r.event_start, r.event_end), ha="right", va="center", fontsize=6.6, color="#404040")
        ax.scatter([1.75], [y], s=22, color=color, zorder=3, edgecolors="white", linewidths=0.5)
        ax.text(1.95, y, r.claim_id, ha="left", va="center", fontsize=6.4, color="#595959")
        ax.text(2.45, y, SHORT[r.claim_id], ha="left", va="center", fontsize=6.9, color="#1A1A1A")
        if r.conflicts_with:
            ax.text(9.95, y, f"conflicts with {r.conflicts_with.replace(';', ', ')}", ha="right", va="center",
                    fontsize=6.2, color="#8C5A00", style="italic")
    handles = [Line2D([0], [0], marker="o", lw=0, markersize=4.5, markerfacecolor=c, markeredgecolor="white",
                      label=lab) for c, lab in TYPE_STYLE.values()]
    ax.legend(handles=handles, loc="upper center", bbox_to_anchor=(0.5, 0.0), ncol=3, frameon=False, fontsize=6.6,
              handletextpad=0.3, columnspacing=1.2)
    return _save(fig, out)


def fig_pipeline(stages, controls, out: Path) -> Path:
    acts = {int(s): [] for s in stages.stage}
    for c in controls.itertuples():
        for s in str(c.stages).split(";"):
            if s:
                acts[int(s)].append(c.control_id)
    fill = {s: (f, e) for _, ss, f, e in PHASES for s in ss}
    w, gap, h = 0.95, 0.18, 1.3
    x0 = {k: (k - 1) * (w + gap) for k in range(1, 8)}
    x0[8] = 7 * (w + gap) + 0.25
    fig, ax = plt.subplots(figsize=(WIDTH, 3.0))
    fig.subplots_adjust(left=0.005, right=0.995, top=0.995, bottom=0.005)
    ax.set_xlim(-0.05, x0[8] + w + 0.05)
    ax.set_ylim(-2.48, 1.95)
    ax.axis("off")
    for name, ss, f, e in PHASES:
        a, b = x0[ss[0]], x0[ss[-1]] + w
        ax.plot([a + 0.02, b - 0.02], [h + 0.2, h + 0.2], color=e, lw=1.4, solid_capstyle="butt")
        ax.text((a + b) / 2, h + 0.3, name, ha="center", va="bottom", fontsize=7.2, color=e, fontweight="bold")
    for r in stages.itertuples():
        k = int(r.stage)
        f, e = fill[k]
        ax.add_patch(FancyBboxPatch((x0[k], 0), w, h, boxstyle="round,pad=0,rounding_size=0.06", fc=f, ec=e, lw=0.9))
        ax.text(x0[k] + w / 2, h - 0.12, f"Stage {k}", ha="center", va="top", fontsize=7, fontweight="bold",
                color=e)
        ax.text(x0[k] + w / 2, h - 0.38, "\n".join(textwrap.wrap(r.name, 13, break_long_words=False)), ha="center", va="top", fontsize=5.8,
                color="#1A1A1A", linespacing=1.15)
        for j, cid in enumerate(acts[k]):
            cy = -0.42 - 0.36 * j
            tested = cid == "D8"
            ax.add_patch(FancyBboxPatch((x0[k] + 0.15, cy), w - 0.3, 0.27,
                                        boxstyle="round,pad=0,rounding_size=0.05",
                                        fc="white" if tested else "#F2F2F2", ec="#404040", lw=0.7,
                                        ls=(0, (2, 1.5)) if tested else "-"))
            ax.text(x0[k] + w / 2, cy + 0.135, cid, ha="center", va="center", fontsize=6.6, fontweight="bold")
    for k in range(1, 7):
        ax.add_patch(FancyArrowPatch((x0[k] + w + 0.01, h / 2), (x0[k + 1] - 0.01, h / 2), arrowstyle="-|>",
                                     mutation_scale=7, color="#595959", lw=0.8))
    items = list(CONTROL_NAMES.items())
    span = x0[8] + w
    for idx, (cid, nm) in enumerate(items):
        col, row = divmod(idx, 4)
        cx = col * span / 2
        ax.text(cx, -1.62 - 0.25 * row, cid, ha="left", va="center", fontsize=6.3, fontweight="bold")
        ax.text(cx + 0.27, -1.62 - 0.25 * row, nm, ha="left", va="center", fontsize=6.1, color="#1A1A1A")
    return _save(fig, out)


def fig_regulation(clauses, elements, controls, out: Path) -> Path:
    from regulation import STATUSES, section_key

    def keys(cell):
        return [x.strip() for x in str(cell).split(";") if x.strip()]

    secs = sorted({k for r in elements.requires for k in keys(r)}, key=section_key)
    n_ict = sum(1 for k in secs if k.startswith("ICT"))
    cids = list(controls.control_id)
    nrow, ncol = len(cids), len(secs)
    fig = plt.figure(figsize=(WIDTH - 1.1, 3.9))
    gs = fig.add_gridspec(1, 2, width_ratios=[4.0, 1.15], wspace=0.06)
    ax = fig.add_subplot(gs[0])
    bx = fig.add_subplot(gs[1], sharey=ax)
    strength = {"required": 2, "recommended": 1}
    for i, cid in enumerate(cids):
        y = nrow - 1 - i
        e = elements[elements.control_id == cid]
        for j, k in enumerate(secs):
            ax.add_patch(Rectangle((j, y), 1, 1, fc="white", ec="#D9D9D9", lw=0.5))
            hits = e[e.requires.map(lambda r: k in keys(r))]
            if len(hits):
                st = max(hits.status, key=lambda v: strength.get(v, 0))
                ax.add_patch(Rectangle((j + 0.08, y + 0.08), 0.84, 0.84, fc=STATUS_STYLE[st][0], ec="none"))
                if len(hits) > 1:
                    ax.text(j + 0.5, y + 0.5, str(len(hits)), ha="center", va="center", fontsize=5.8,
                            color="white", fontweight="bold")
    ax.plot([n_ict, n_ict], [0, nrow + 1.0], color="#404040", lw=0.9, clip_on=False)
    for x0, x1, lab in [(0, n_ict, "ICT Security Guideline v4.0 (2023)\nin force during the incident"),
                        (n_ict, ncol, "Cybersecurity Framework\nv1.0, due 31 Dec 2026")]:
        ax.text((x0 + x1) / 2, nrow + 0.18, lab, ha="center", va="bottom", fontsize=6.1, color="#1A1A1A",
                linespacing=1.15)
    ax.set_xlim(0, ncol)
    ax.set_ylim(0, nrow)
    ax.set_yticks([nrow - 1 - i + 0.5 for i in range(nrow)])
    ax.set_yticklabels([f"{c}  {CONTROL_NAMES[c].split(' (')[0]}" for c in cids], fontsize=6.5)
    ax.set_xticks([j + 0.5 for j in range(ncol)])
    ax.set_xticklabels([f"{k.split(' ', 1)[1]}  {SECTION_SHORT[k]}" for k in secs], rotation=90, ha="center",
                       va="top", fontsize=5.9)
    ax.tick_params(length=0)
    for sp in ax.spines.values():
        sp.set_visible(False)
    ax.set_title("(a) Sections that require each control", fontsize=7.2, loc="left", pad=24)
    left = [0.0] * nrow
    present = []
    for st in STATUSES:
        vals = [int(((elements.control_id == c) & (elements.status == st)).sum()) for c in cids]
        if sum(vals):
            present.append(st)
        ys = [nrow - 1 - i + 0.5 for i in range(nrow)]
        bx.barh(ys, vals, left=left, height=0.62, color=STATUS_STYLE[st][0], edgecolor="white", linewidth=0.5)
        left = [a + b for a, b in zip(left, vals)]
    bx.set_xlim(0, max(left) + 0.5)
    bx.set_xlabel("Elements of each control", fontsize=6.5)
    bx.tick_params(axis="y", left=False, labelleft=False)
    bx.tick_params(axis="x", labelsize=6.2, length=2)
    for sp in ("top", "right", "left"):
        bx.spines[sp].set_visible(False)
    bx.set_title("(b) What the two documents cover", fontsize=7.2, loc="left", pad=24)
    handles = [Patch(fc=STATUS_STYLE[s][0], label=STATUS_STYLE[s][1]) for s in present]
    bx.legend(handles=handles, loc="upper left", bbox_to_anchor=(-0.05, -0.2), ncol=1, frameon=False, fontsize=6.4,
              handlelength=1.4)
    return _save(fig, out)
