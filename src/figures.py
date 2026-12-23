"""Paper figures. Case study: F1 incident timeline, F2 attack stages with the controls that act on them, F3 controls
against Bangladesh Bank's two security rulebooks. Results and framework: F4 detector results, F5 marker length,
F6 framework architecture, F7 coverage model, F8 marker mechanism, F9 partial reuse, F10 recorded traffic. All saved
at 600 dpi with the paper's own names."""
from __future__ import annotations

import textwrap
from datetime import date
from math import comb
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.lines import Line2D  # noqa: E402
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch, Patch, Rectangle  # noqa: E402
from matplotlib.ticker import MaxNLocator  # noqa: E402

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
    "C04": "Advisory detail: weak passwords, webshells, persistence",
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
        return [x.strip() for x in str(cell).split(";") if x.strip() and x.strip() != "nan"]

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
    ax.plot([n_ict, n_ict], [0, nrow + 1.3], color="#404040", lw=0.9, clip_on=False)
    for x0, x1, lab in [(0, n_ict, "ICT Security Guideline v4.0 (2023)\nin force during the incident"),
                        (n_ict, ncol, "Cybersecurity\nFramework v1.0,\ndue 31 Dec 2026")]:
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
    ax.set_title("(a) Sections that require each control", fontsize=7.2, loc="left", pad=32)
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
    bx.xaxis.set_major_locator(MaxNLocator(integer=True))
    for sp in ("top", "right", "left"):
        bx.spines[sp].set_visible(False)
    bx.set_title("(b) What the two documents cover", fontsize=7.2, loc="left", pad=32)
    handles = [Patch(fc=STATUS_STYLE[s][0], label=STATUS_STYLE[s][1]) for s in present]
    bx.legend(handles=handles, loc="upper left", bbox_to_anchor=(-0.05, -0.2), ncol=1, frameon=False, fontsize=6.4,
              handlelength=1.4)
    return _save(fig, out)


# --- Result and framework figures (notebook 04) ---------------------------------------------------------------------

METHODS = {"marker": ("Marked breadcrumbs (D8)", "#1F4E79"),
           "ip": ("Shared-address linking", "#C98A00"),
           "similarity": ("Behavioural-similarity linking", "#8C8C8C")}
METRIC_COLOR = {"precision": "#1F4E79", "recall": "#4A86C5"}
ZONE = {"edge": "#DCE9F5", "web": "#D6EFEC", "app": "#FCEFD3", "data": "#EAE6F2", "core": "#E7E6E6"}


def fig_detector(main, out: Path) -> Path:
    """F4. Precision and recall of the three linking methods, and the customers each wrongly blocks.

    `main` is either one run (columns precision, recall, customer_cost) or the summary over repeat runs (columns
    precision_mean, precision_min, precision_max and so on); with repeat runs the bars are means and the whiskers
    span the lowest and highest run."""
    order = ["marker", "ip", "similarity"]
    m = main.set_index("mode").loc[order]
    rep = "precision_mean" in m.columns

    def val(k, metric):
        return float(m.loc[k, f"{metric}_mean" if rep else metric])

    def span(k, metric):
        v = val(k, metric)
        return (v - float(m.loc[k, f"{metric}_min"]), float(m.loc[k, f"{metric}_max"]) - v) if rep else (0.0, 0.0)

    labels = ["\n".join(textwrap.wrap(METHODS[k][0], 16, break_long_words=False)) for k in order]
    fig, (ax, bx) = plt.subplots(1, 2, figsize=(WIDTH, 2.7), gridspec_kw={"width_ratios": [1.55, 1.0], "wspace": 0.3})
    x = range(len(order))
    ekw = dict(ecolor="#404040", elinewidth=0.7, capsize=1.8, capthick=0.7)
    for off, metric in [(-0.2, "precision"), (0.2, "recall")]:
        vals = [val(k, metric) for k in order]
        err = [[span(k, metric)[0] for k in order], [span(k, metric)[1] for k in order]]
        ax.bar([i + off for i in x], vals, width=0.38, color=METRIC_COLOR[metric], edgecolor="white", linewidth=0.5,
               label=metric.capitalize(), yerr=err if rep else None, error_kw=ekw)
        for i, v, hi in zip(x, vals, err[1]):
            ax.text(i + off, v + hi + 0.02, f"{v:.2f}", ha="center", va="bottom", fontsize=6.0, color="#1A1A1A")
    ax.set_ylim(0, 1.12)
    ax.set_xticks(list(x))
    ax.set_xticklabels(labels, fontsize=6.4)
    ax.set_ylabel("Score (pairwise)", fontsize=6.8)
    ax.set_title("(a) Precision and recall", fontsize=7.4, loc="left", pad=6)
    ax.legend(frameon=False, fontsize=6.6, loc="upper right", handlelength=1.2)
    ax.tick_params(length=2)
    for sp in ("top", "right"):
        ax.spines[sp].set_visible(False)
    costs = [val(k, "customer_cost") for k in order]
    cerr = [[span(k, "customer_cost")[0] for k in order], [span(k, "customer_cost")[1] for k in order]]
    bx.bar(list(x), costs, width=0.6, color=[METHODS[k][1] for k in order], edgecolor="white", linewidth=0.5,
           yerr=cerr if rep else None, error_kw=ekw)
    top = max(c + h for c, h in zip(costs, cerr[1]))
    for i, v, hi in zip(x, costs, cerr[1]):
        bx.text(i, v + hi + top * 0.02 + 1, f"{v:.0f}", ha="center", va="bottom", fontsize=6.4, color="#1A1A1A")
    bx.set_ylim(0, top * 1.16)
    bx.set_xticks(list(x))
    bx.set_xticklabels(labels, fontsize=6.4)
    bx.set_ylabel("Honest sessions wrongly blocked", fontsize=6.8)
    bx.set_title("(b) Customer cost", fontsize=7.4, loc="left", pad=6)
    bx.tick_params(length=2)
    for sp in ("top", "right"):
        bx.spines[sp].set_visible(False)
    if rep:
        n = int(m["seeds"].iloc[0])
        fig.text(0.5, -0.06, f"Mean of {n} runs; whiskers span the lowest and highest run.", ha="center", va="top",
                 fontsize=6.0, color="#595959")
    return _save(fig, out)


def fig_marker_sweep(sweep, out: Path) -> Path:
    """F5. How long a marker must be: customer cost falls to zero as markers lengthen, with precision rising to one.

    `sweep` is either one run (columns customer_cost, precision) or the summary over repeat runs (columns
    customer_cost_mean, customer_cost_min, customer_cost_max, precision_mean)."""
    s = sweep.sort_values("marker_bits").reset_index(drop=True)
    rep = "customer_cost_mean" in s.columns
    cost = s["customer_cost_mean"] if rep else s["customer_cost"]
    worst = s["customer_cost_max"] if rep else s["customer_cost"]
    prec = s["precision_mean"] if rep else s["precision"]
    x = range(len(s))
    fig, ax = plt.subplots(figsize=(WIDTH * 0.62, 2.7))
    fig.subplots_adjust(left=0.12, right=0.86, top=0.9, bottom=0.16)
    err = [list(cost - s["customer_cost_min"]), list(s["customer_cost_max"] - cost)] if rep else None
    ax.bar(list(x), cost, width=0.6, color="#C98A00", edgecolor="white", linewidth=0.5,
           label="Honest sessions wrongly blocked", yerr=err,
           error_kw=dict(ecolor="#404040", elinewidth=0.7, capsize=1.8, capthick=0.7))
    ax.set_xticks(list(x))
    ax.set_xticklabels([str(int(b)) for b in s["marker_bits"]], fontsize=6.6)
    ax.set_xlabel("Marker length (bits)", fontsize=6.8)
    ax.set_ylabel("Honest sessions wrongly blocked", fontsize=6.8, color="#8C5A00")
    ax.tick_params(axis="y", labelcolor="#8C5A00", length=2)
    ax.tick_params(axis="x", length=2)
    ax.set_ylim(0, float(worst.max()) * 1.08)
    for sp in ("top",):
        ax.spines[sp].set_visible(False)
    rx = ax.twinx()
    rx.plot(list(x), prec, color="#1F4E79", marker="o", markersize=3.2, lw=1.2, label="Precision")
    rx.set_ylim(0, 1.06)
    rx.set_ylabel("Precision (pairwise)", fontsize=6.8, color="#1F4E79")
    rx.tick_params(axis="y", labelcolor="#1F4E79", length=2)
    for sp in ("top",):
        rx.spines[sp].set_visible(False)
    zero = s.index[worst == 0]
    if len(zero):
        j = int(zero[0])
        bits = int(s.loc[j, "marker_bits"])
        note = (f"no false links in any\nof {int(s['seeds'].iloc[0])} runs from {bits} bits" if rep
                else f"zero false links\nat {bits} bits")
        ax.axvline(j, color="#595959", lw=0.8, ls=(0, (3, 2)))
        ax.annotate(note, xy=(j, 0), xytext=(j + 1.3, float(worst.max()) * 0.2), fontsize=6.2, color="#404040",
                    ha="center", va="center", arrowprops=dict(arrowstyle="->", color="#595959", lw=0.7))
    h1, l1 = ax.get_legend_handles_labels()
    h2, l2 = rx.get_legend_handles_labels()
    ax.legend(h1 + h2, l1 + l2, frameon=False, fontsize=6.4, loc="lower center", bbox_to_anchor=(0.5, 1.0),
              ncol=2, handlelength=1.4, columnspacing=1.6)
    return _save(fig, out)


def fig_architecture(controls, out: Path) -> Path:
    """F6. The bank's web-facing stack in trust zones, with each control placed where it acts."""
    zones = [("Internet\n(untrusted)", "edge"),
             ("Web tier\nweb server, website\nfolder, PHP", "web"),
             ("Application tier\napp logic,\nadmin panels", "app"),
             ("Secrets and\ndatabase tier", "data"),
             ("Internal network\ncore banking,\ntransfers", "core")]
    placed = {0: ["D8"], 1: ["D1", "D3", "D4"], 2: ["D2"], 3: ["D5"], 4: ["D6", "D7"]}
    cw, gap = 2.3, 0.55
    fig, ax = plt.subplots(figsize=(WIDTH, 3.1))
    fig.subplots_adjust(left=0.01, right=0.99, top=0.99, bottom=0.01)
    top, bot = 3.1, 0.2
    for i, (name, key) in enumerate(zones):
        x = i * (cw + gap)
        ax.add_patch(FancyBboxPatch((x, bot), cw, top - bot, boxstyle="round,pad=0,rounding_size=0.08",
                                    fc=ZONE[key], ec="#8C8C8C", lw=0.8))
        ax.text(x + cw / 2, top - 0.12, name, ha="center", va="top", fontsize=6.9, fontweight="bold",
                color="#1A1A1A", linespacing=1.2)
        for j, cid in enumerate(placed[i]):
            cy = bot + 0.35 + 0.62 * j
            tested = cid == "D8"
            ax.add_patch(FancyBboxPatch((x + 0.22, cy), cw - 0.44, 0.5, boxstyle="round,pad=0,rounding_size=0.06",
                                        fc="white", ec="#404040", lw=0.8, ls=(0, (2, 1.5)) if tested else "-"))
            nm = CONTROL_NAMES[cid].split(" (")[0]
            ax.text(x + cw / 2, cy + 0.33, cid, ha="center", va="center", fontsize=6.6, fontweight="bold")
            ax.text(x + cw / 2, cy + 0.14, "\n".join(textwrap.wrap(nm, 20, break_long_words=False)), ha="center",
                    va="center", fontsize=5.5, color="#1A1A1A", linespacing=1.0)
    for i in range(len(zones) - 1):
        x = i * (cw + gap) + cw
        ax.add_patch(FancyArrowPatch((x + 0.04, top - 0.55), (x + gap - 0.04, top - 0.55), arrowstyle="-|>",
                                     mutation_scale=8, color="#595959", lw=0.9))
    ax.text(0.0, bot - 0.02, "Request flow", fontsize=6.0, color="#595959", va="top")
    ax.text((len(zones)) * (cw + gap) - gap, bot - 0.02,
            "D8 shown dashed: the component evaluated in this paper", fontsize=6.0, color="#595959",
            va="top", ha="right", style="italic")
    ax.set_xlim(-0.1, len(zones) * (cw + gap) - gap + 0.1)
    ax.set_ylim(bot - 0.4, top + 0.1)
    ax.axis("off")
    return _save(fig, out)


def fig_coverage(depth, curve, out: Path) -> Path:
    """F7. Which control acts on which stage, and how coverage grows as controls are added."""
    cids = ["D1", "D2", "D3", "D4", "D5", "D6", "D7", "D8"]
    stages = list(depth.sort_values("stage")["stage"])
    acts = {int(r.stage): set(str(r.controls).split(";")) for r in depth.itertuples()}
    singles = set(depth[depth["single_point"]]["stage"])
    fig = plt.figure(figsize=(WIDTH, 3.0))
    gs = fig.add_gridspec(1, 2, width_ratios=[1.25, 1.0], wspace=0.28)
    ax = fig.add_subplot(gs[0])
    nrow, ncol = len(cids), len(stages)
    for i, cid in enumerate(cids):
        y = nrow - 1 - i
        for j, s in enumerate(stages):
            on = cid in acts.get(int(s), set())
            ax.add_patch(Rectangle((j, y), 1, 1, fc="white", ec="#D9D9D9", lw=0.5))
            if on:
                col = "#1F4E79" if cid != "D8" else "#4A86C5"
                ax.add_patch(Rectangle((j + 0.1, y + 0.1), 0.8, 0.8, fc=col, ec="none"))
    for j, s in enumerate(stages):
        d = int(depth[depth["stage"] == s]["depth"].iloc[0])
        ax.text(j + 0.5, -0.45, str(d), ha="center", va="center", fontsize=6.4,
                color="#8C5A00" if int(s) in singles else "#404040",
                fontweight="bold" if int(s) in singles else "normal")
        if int(s) in singles:
            ax.add_patch(Rectangle((j + 0.02, 0.02), 0.96, nrow - 0.04, fc="none", ec="#C98A00", lw=1.1))
    ax.plot([7, 7], [0, nrow], color="#404040", lw=0.9)
    ax.text(3.5, nrow + 0.35, "Intrusion chain", ha="center", va="bottom", fontsize=6.6, color="#1A1A1A")
    ax.text(7.5, nrow + 0.35, "Fraud", ha="center", va="bottom", fontsize=6.6, color="#1A1A1A")
    ax.set_xlabel("Attack stage. The number under each column counts its controls;\n"
                  "an amber box marks a stage with only one control.", fontsize=6.0, color="#595959", labelpad=3)
    ax.set_xlim(0, ncol)
    ax.set_ylim(-0.8, nrow + 0.9)
    ax.set_xticks([j + 0.5 for j in range(ncol)])
    ax.set_xticklabels([f"S{int(s)}" for s in stages], fontsize=6.4)
    ax.set_yticks([nrow - 1 - i + 0.5 for i in range(nrow)])
    ax.set_yticklabels(cids, fontsize=6.6)
    ax.tick_params(length=0)
    for sp in ax.spines.values():
        sp.set_visible(False)
    ax.set_title("(a) Control coverage by stage", fontsize=7.4, loc="left", pad=16)

    bx = fig.add_subplot(gs[1])
    steps = list(range(len(curve)))
    bx.plot(steps, curve["stages_covered"], color="#1F4E79", marker="o", markersize=3.0, lw=1.2,
            label="Attack stages covered (of 8)")
    bx.set_ylim(0, 8.6)
    bx.set_ylabel("Attack stages covered", fontsize=6.8, color="#1F4E79")
    bx.tick_params(axis="y", labelcolor="#1F4E79", length=2)
    bx.set_xticks(steps)
    bx.set_xticklabels(["-"] + list(curve["added"])[1:], fontsize=6.2)
    bx.set_xlabel("Control added, in adoption order", fontsize=6.8)
    rx = bx.twinx()
    rx.plot(steps, curve["required_met"], color="#2A9D8F", marker="s", markersize=3.0, lw=1.2,
            label="Required rulebook elements met (of 24)")
    rx.set_ylim(0, 26)
    rx.set_ylabel("Required elements met", fontsize=6.8, color="#1F7A6F")
    rx.tick_params(axis="y", labelcolor="#1F7A6F", length=2)
    d7 = list(curve["added"]).index("D7")
    bx.axvline(d7, color="#595959", lw=0.8, ls=(0, (3, 2)))
    bx.text(d7 - 0.15, 1.3, "fraud chain\nbroken from\nhere on", fontsize=6.0, color="#404040", ha="right",
            va="center", linespacing=1.15)
    for sp in ("top",):
        bx.spines[sp].set_visible(False); rx.spines[sp].set_visible(False)
    h1, l1 = bx.get_legend_handles_labels()
    h2, l2 = rx.get_legend_handles_labels()
    bx.legend(h1 + h2, l1 + l2, frameon=False, fontsize=6.0, loc="upper center", bbox_to_anchor=(0.5, -0.2),
              handlelength=1.4)
    bx.set_title("(b) Coverage as controls are adopted", fontsize=7.4, loc="left", pad=16)
    return _save(fig, out)


def fig_mechanism(out: Path) -> Path:
    """F8. How marked breadcrumbs link a cooperating group and block only that group."""
    ben = ("#D6EFEC", "#2A9D8F")
    hos = ("#FCEFD3", "#C98A00")
    neu = ("#DCE9F5", "#1F4E79")
    cw, gap, top = 2.5, 0.32, 3.05
    fig, ax = plt.subplots(figsize=(WIDTH, 2.75))
    fig.subplots_adjust(left=0.005, right=0.995, top=0.995, bottom=0.005)

    def box(x, y, w, h, label, style, fs=6.2, dashed=False, bold=False):
        ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0,rounding_size=0.06", fc=style[0],
                                    ec=style[1], lw=0.9, ls=(0, (2, 1.5)) if dashed else "-"))
        ax.text(x + w / 2, y + h / 2, label, ha="center", va="center", fontsize=fs, color="#1A1A1A",
                fontweight="bold" if bold else "normal", linespacing=1.1)

    def arrow(p, q, label=None, dy=0.1, color="#595959"):
        ax.add_patch(FancyArrowPatch(p, q, arrowstyle="-|>", mutation_scale=7, color=color, lw=0.9))
        if label:
            ax.text((p[0] + q[0]) / 2, (p[1] + q[1]) / 2 + dy, label, ha="center", va="bottom", fontsize=5.6,
                    color="#404040", linespacing=1.05)

    titles = ["1. Each session gets its\nown hidden markers", "2. A second session uses a\nmarker it was never shown",
              "3. The bank looks up who\nwas shown the marker", "4. Only the linked\ngroup is blocked"]
    x0 = [i * (cw + gap) for i in range(4)]
    for i, t in enumerate(titles):
        ax.add_patch(FancyBboxPatch((x0[i], 0.0), cw, top, boxstyle="round,pad=0,rounding_size=0.08", fc="#FAFAFA",
                                    ec="#BFBFBF", lw=0.7))
        ax.text(x0[i] + cw / 2, top - 0.1, t, ha="center", va="top", fontsize=6.7, fontweight="bold",
                color="#1F4E79", linespacing=1.15)
        if i < 3:
            arrow((x0[i] + cw + 0.03, top / 2), (x0[i + 1] - 0.03, top / 2))

    # panel 1: sessions and their marks
    rows = [("Customer A", "marker a", ben), ("Session B", "marker b", hos), ("Customer C", "marker c", ben)]
    for k, (name, mark, st) in enumerate(rows):
        y = 1.72 - 0.62 * k
        box(x0[0] + 0.12, y, 1.12, 0.44, name, st)
        arrow((x0[0] + 1.26, y + 0.22), (x0[0] + 1.52, y + 0.22))
        box(x0[0] + 1.54, y, 0.84, 0.44, mark, ("white", st[1]), fs=5.9)
    ax.text(x0[0] + cw / 2, 0.2, "A marker is a page address that\ndoes not exist, hidden in the page.",
            ha="center", va="center", fontsize=5.5, color="#404040", linespacing=1.1)

    # panel 2: reuse by a second session
    box(x0[1] + 0.14, 1.62, 0.98, 0.44, "Session B", hos)
    box(x0[1] + 1.38, 1.62, 0.98, 0.44, "Session D", hos)
    arrow((x0[1] + 1.14, 1.84), (x0[1] + 1.36, 1.84))
    ax.text(x0[1] + cw / 2, 2.12, "B passes marker b to D", ha="center", va="bottom", fontsize=5.6, color="#404040")
    box(x0[1] + 0.75, 0.42, 1.0, 0.44, "Bank website", neu)
    arrow((x0[1] + 1.87, 1.6), (x0[1] + 1.4, 0.9))
    ax.text(x0[1] + 1.72, 1.22, "D asks for\nmarker b", ha="left", va="center", fontsize=5.6, color="#404040",
            linespacing=1.05)

    # panel 3: owner table and link rule
    ax.text(x0[2] + cw / 2, 2.24, "Record of markers shown", ha="center", va="center", fontsize=5.9, color="#1A1A1A",
            fontweight="bold")
    for k, (mark, who, st) in enumerate([("marker a", "A", ben), ("marker b", "B", hos), ("marker c", "C", ben)]):
        y = 1.74 - 0.42 * k
        box(x0[2] + 0.35, y, 0.95, 0.3, mark, ("white", st[1]), fs=5.7)
        box(x0[2] + 1.36, y, 0.8, 0.3, f"shown to {who}", ("white", "#8C8C8C"), fs=5.7)
    ax.add_patch(Rectangle((x0[2] + 0.29, 1.265), 1.93, 0.41, fc="none", ec="#C98A00", lw=1.1))
    ax.text(x0[2] + cw / 2, 0.44, "Marker b was shown to B but\nasked for by D, so B and D\nare linked.",
            ha="center", va="center", fontsize=5.6, color="#404040", linespacing=1.1)

    # panel 4: selective response
    ax.add_patch(FancyBboxPatch((x0[3] + 0.14, 1.3), cw - 0.28, 0.98, boxstyle="round,pad=0,rounding_size=0.06",
                                fc="none", ec="#C98A00", lw=1.0, ls=(0, (3, 2))))
    box(x0[3] + 0.26, 1.42, 0.92, 0.44, "Session B", hos)
    box(x0[3] + 1.32, 1.42, 0.92, 0.44, "Session D", hos)
    ax.plot([x0[3] + 1.18, x0[3] + 1.32], [1.64, 1.64], color="#C98A00", lw=1.2)
    ax.text(x0[3] + cw / 2, 2.08, "linked group: blocked", ha="center", va="center", fontsize=5.9, color="#8C5A00",
            fontweight="bold")
    box(x0[3] + 0.26, 0.5, 0.92, 0.44, "Customer A", ben)
    box(x0[3] + 1.32, 0.5, 0.92, 0.44, "Customer C", ben)
    ax.text(x0[3] + cw / 2, 0.22, "everyone else stays online", ha="center", va="center", fontsize=5.9,
            color="#1F7A6F", fontweight="bold")

    ax.set_xlim(-0.05, x0[3] + cw + 0.05)
    ax.set_ylim(-0.05, top + 0.05)
    ax.axis("off")
    return _save(fig, out)


REUSE_STYLE = {1: ("#8C8C8C", 1.0), 3: ("#4A86C5", 1.0), 6: ("#1F4E79", 1.6), 12: ("#2A9D8F", 1.0)}


def fig_reuse(summary, real_links: int, out: Path, used: int = 6) -> Path:
    """F9. Partial reuse: the chance that two cooperating sessions are linked when the second asks for only some of
    the addresses the first collected. Lines are the closed form, points the simulated share with its range.

    `summary` has columns markers, reused, linked_share_mean, linked_share_min, linked_share_max and seeds."""
    s = summary.sort_values(["markers", "reused"])
    top = int(s["reused"].max())
    fig, ax = plt.subplots(figsize=(WIDTH * 0.62, 2.7))
    fig.subplots_adjust(left=0.12, right=0.97, top=0.96, bottom=0.2)
    xs = list(range(1, top + 1))
    for j, grp in s.groupby("markers"):
        colour, lw = REUSE_STYLE.get(int(j), ("#595959", 1.0))
        curve = [1.0 - comb(real_links, n) / comb(real_links + int(j), n) if n <= real_links else 1.0 for n in xs]
        label = f"{int(j)} marker per page" if int(j) == 1 else f"{int(j)} markers per page"
        if int(j) == used:
            label += " (used here)"
        ax.plot(xs, curve, color=colour, lw=lw, label=label, zorder=2)
        mean = grp["linked_share_mean"]
        err = [list(mean - grp["linked_share_min"]), list(grp["linked_share_max"] - mean)]
        ax.errorbar(list(grp["reused"]), list(mean), yerr=err, fmt="o", color=colour, markersize=2.8,
                    elinewidth=0.7, capsize=1.6, capthick=0.7, zorder=3)
    ax.set_xlim(0.4, top + 0.6)
    ax.set_ylim(0, 1.04)
    ax.set_xticks([x for x in (1, 2, 3, 5, 10, 15, 20) if x <= top])
    ax.set_xlabel("Addresses the second session reuses from the first", fontsize=6.8)
    ax.set_ylabel("Chance the two sessions are linked", fontsize=6.8)
    ax.tick_params(length=2)
    ax.grid(axis="y", color="#E3E3E3", lw=0.5)
    ax.set_axisbelow(True)
    for sp in ("top", "right"):
        ax.spines[sp].set_visible(False)
    ax.legend(frameon=False, fontsize=6.3, loc="lower right", handlelength=1.6, borderaxespad=0.6)
    n = int(s["seeds"].iloc[0])
    fig.text(0.545, 0.012, f"{real_links} real links per page. Lines: closed form. Points: mean of {n} runs, with "
             "the lowest and highest run.", ha="center", va="bottom", fontsize=6.0, color="#595959")
    return _save(fig, out)


def fig_recorded(replay, baselines, out: Path, bits: int = 64) -> Path:
    """F10. The rule on recorded traffic. (a) Recorded sessions blocked per day by three ways of grouping sessions.
    (b) False links per day against marker length, with the bound.

    `replay` has one row per day and marker length (columns marker_bits, false_links, false_link_bound,
    recorded_sessions_blocked); `baselines` has one row per day (columns address_recorded_sessions_blocked and
    similarity_recorded_sessions_blocked_floor)."""
    days = int(replay["day"].nunique())
    at = replay[replay["marker_bits"] == bits]["recorded_sessions_blocked"]
    series = [("Marked\nbreadcrumbs (D8)", at, "#1F4E79"),
              ("Shared-address\nlinking", baselines["address_recorded_sessions_blocked"], "#C98A00"),
              ("Behavioural-\nsimilarity linking\n(at least)", baselines["similarity_recorded_sessions_blocked_floor"],
               "#8C8C8C")]
    fig, (ax, bx) = plt.subplots(1, 2, figsize=(WIDTH, 2.8), gridspec_kw={"width_ratios": [1.0, 1.25], "wspace": 0.32})
    fig.subplots_adjust(left=0.08, right=0.985, top=0.9, bottom=0.2)
    means = [float(v.mean()) for _, v, _ in series]
    err = [[m - float(v.min()) for m, (_, v, _) in zip(means, series)],
           [float(v.max()) - m for m, (_, v, _) in zip(means, series)]]
    ax.bar(range(3), means, width=0.6, color=[c for _, _, c in series], edgecolor="white", linewidth=0.5, yerr=err,
           error_kw=dict(ecolor="#404040", elinewidth=0.7, capsize=1.8, capthick=0.7))
    top = max(m + e for m, e in zip(means, err[1])) or 1.0
    for i, (m, e) in enumerate(zip(means, err[1])):
        ax.text(i, m + e + top * 0.02, f"{m:,.0f}", ha="center", va="bottom", fontsize=6.4, color="#1A1A1A")
    ax.set_ylim(0, top * 1.14)
    ax.set_xticks(range(3))
    ax.set_xticklabels([n for n, _, _ in series], fontsize=6.3)
    ax.set_ylabel("Recorded sessions blocked per day", fontsize=6.8)
    ax.yaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: f"{v:,.0f}"))
    ax.set_title("(a) Who is cut off on a recorded day", fontsize=7.4, loc="left", pad=6)
    ax.tick_params(length=2)
    for sp in ("top", "right"):
        ax.spines[sp].set_visible(False)

    g = replay.groupby("marker_bits").agg(seen=("false_links", "mean"), bound=("false_link_bound", "mean")).reset_index()
    x = list(range(len(g)))
    floor = 10.0 ** -12
    bx.set_yscale("log")
    bx.plot(x, [max(v, floor) for v in g["bound"]], color="#595959", lw=1.0, ls=(0, (4, 2)), marker="s", markersize=2.6,
            label="Bound", zorder=2)
    hit = [(i, v) for i, v in zip(x, g["seen"]) if v > 0]
    none = [i for i, v in zip(x, g["seen"]) if v == 0]
    if hit:
        bx.plot([i for i, _ in hit], [v for _, v in hit], color="#C98A00", lw=0, marker="o", markersize=4.2,
                label="Observed", zorder=3)
    if none:
        bx.plot(none, [floor * 6] * len(none), color="#1F4E79", lw=0, marker="o", markersize=4.2, markerfacecolor="white",
                markeredgewidth=0.9, label="None observed", zorder=3, clip_on=False)
    bx.axhline(1.0, color="#B0B0B0", lw=0.6)
    bx.text(-0.42, 0.45, "one false link per day", ha="left", va="top", fontsize=5.8, color="#7A7A7A")
    bx.set_xlim(-0.5, len(g) - 0.5)
    bx.set_ylim(floor, max(float(g["bound"].max()), float(g["seen"].max()), 1.0) * 30)
    bx.set_xticks(x)
    bx.set_xticklabels([str(int(b)) for b in g["marker_bits"]], fontsize=6.6)
    bx.set_xlabel("Marker length (bits)", fontsize=6.8)
    bx.set_ylabel("False links per day", fontsize=6.8)
    bx.set_title("(b) False links against marker length", fontsize=7.4, loc="left", pad=6)
    bx.tick_params(length=2, which="both")
    bx.legend(frameon=False, fontsize=6.4, loc="upper right", handlelength=1.8)
    for sp in ("top", "right"):
        bx.spines[sp].set_visible(False)
    fig.text(0.5, 0.015, f"Mean of {days} recorded days; whiskers span the lowest and highest day.", ha="center",
             va="bottom", fontsize=6.0, color="#595959")
    return _save(fig, out)
