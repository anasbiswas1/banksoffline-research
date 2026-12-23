"""Result charts of the paper (600 dpi PNG and vector PDF), all drawn from the case tables and the committed reports,
with the paper's names in legends and axes:

  fig3_guideline_map  the eight controls against the two rulebooks and the NIST CSF 2.0
  fig6_detector       three ways of grouping sessions on generated traffic
  fig7_recorded       the rule on recorded traffic
  fig8_reuse          cooperating sessions that reuse only part of what they collect
  fig9_coverage       coverage of the framework by stage and as controls are adopted

Marked breadcrumbs, the control designed in the paper, is always blue, with a light-blue band behind its row and a
bold blue label; shared-address linking is orange and similarity linking grey. No pink.
"""
from __future__ import annotations

from math import comb
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import matplotlib.ticker  # noqa: E402
from matplotlib.lines import Line2D  # noqa: E402
from matplotlib.patches import Patch, Rectangle  # noqa: E402

DPI = 600
WIDTH = 7.2
BLUE, DBLUE, MBLUE, BAND = "#257de0", "#0b4fa0", "#8fbbee", "#e3eefb"
ORANGE, GREEN, LGREEN, AQUA = "#f47230", "#00a37a", "#9bdcc8", "#00b894"
AMBER, DAMBER = "#d98e04", "#7a5200"
GREY, DGREY, LIGHT, GRID = "#a6a6a6", "#5f5f5f", "#d9dee2", "#e8e8e8"
INK, MUTED = "#191919", "#5c5c5c"
OWN = "D8"
METHODS = {"marker": ("Marked breadcrumbs (D8)", BLUE), "ip": ("Shared-address linking", ORANGE),
           "similarity": ("Behavioural-similarity linking", GREY)}
STATUS = {"required": (DBLUE, "Required"), "recommended": (BLUE, "Recommended"), "partly": (MBLUE, "Partly covered"),
          "not_found": (AMBER, "In neither")}
FIT = {"direct": (GREEN, "Outcome stated"), "nearest": (LGREEN, "Wider outcome"), "none": (GREY, "None")}
SECTION_SHORT = {"ICT 5.4": "Server security", "ICT 5.5": "Network security", "ICT 5.6": "LAN and WAN",
                 "ICT 5.9": "Database security", "ICT 5.11": "Patching", "ICT 5.17": "Logs",
                 "ICT 6.1": "Threats and weaknesses", "ICT 6.2": "Scans and pen tests", "ICT 6.3": "Incident monitoring",
                 "ICT 6.4": "Response team", "ICT 6.7": "Social engineering", "ICT 8.1": "Identity and access",
                 "ICT 8.2": "Credentials", "ICT 8.3": "Privileged access", "ICT 8.5": "Input control",
                 "ICT 11.4": "Internet and app banking", "CSF 4.1.2": "Access control",
                 "CSF 4.1.3": "Infrastructure security", "CSF 4.1.5": "Data security",
                 "CSF 6.1.3": "Analysis (security tools)", "CSF 6.1.4": "Mitigation"}
REUSE_STYLE = {1: (GREY, 1.0), 3: (MBLUE, 1.2), 6: (BLUE, 2.0), 12: (AQUA, 1.2)}


def style():
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 6.8, "axes.titlesize": 7.2, "axes.labelsize": 6.8,
                         "xtick.labelsize": 6.4, "ytick.labelsize": 6.6, "legend.fontsize": 6.4, "axes.spines.top": False,
                         "axes.spines.right": False, "axes.edgecolor": MUTED, "axes.linewidth": 0.6, "xtick.color": MUTED,
                         "ytick.color": INK, "axes.labelcolor": INK, "text.color": INK, "axes.grid": False,
                         "xtick.major.width": 0.5, "ytick.major.width": 0.5, "xtick.major.size": 2.5, "ytick.major.size": 0,
                         "legend.frameon": False, "savefig.dpi": DPI, "pdf.fonttype": 42, "ps.fonttype": 42,
                         "mathtext.fontset": "dejavusans"})


def save(fig, out_dir, name):
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = [out_dir / f"{name}.png", out_dir / f"{name}.pdf"]
    fig.savefig(paths[0], dpi=DPI, bbox_inches="tight", pad_inches=0.03, facecolor="white")
    fig.savefig(paths[1], bbox_inches="tight", pad_inches=0.03, facecolor="white")
    plt.close(fig)
    return paths


def _title(ax, letter, text, pad=7):
    ax.set_title(f"({letter}) {text}", loc="left", fontsize=7.2, fontweight="bold", pad=pad)


def _keys(cell):
    return [x.strip() for x in str(cell).split(";") if x.strip() and x.strip() != "nan"]


def _own_row(ax, y, height=1.0):
    ax.axhspan(y - height / 2, y + height / 2, color=BAND, lw=0, zorder=0)


def _method_axis(ax, order, wrap=None):
    ax.set_yticks(range(len(order)))
    labels = [METHODS[k][0] if wrap is None else METHODS[k][0].replace(" linking", "\nlinking").replace(" (D8)", "\n(D8)")
              for k in order]
    ax.set_yticklabels(labels)
    for lab, k in zip(ax.get_yticklabels(), order):
        if k == "marker":
            lab.set_color(BLUE)
            lab.set_fontweight("bold")
    ax.set_ylim(len(order) - 0.5, -0.5)


# ---------------------------------------------------------------- Fig. 3: the rulebooks and the NIST CSF 2.0
def fig_guideline_map(elements, controls, nist_map, out_dir):
    """`elements` is the 31-element checklist, `nist_map` the map of the same elements to the NIST CSF 2.0."""
    style()

    def section_key(key):
        doc, num = key.split(" ", 1)
        return (0 if doc == "ICT" else 1, tuple(int(x) for x in num.split(".")))

    secs = sorted({k for r in elements.requires for k in _keys(r)}, key=section_key)
    missing = [k for k in secs if k not in SECTION_SHORT]
    if missing:
        raise ValueError(f"sections without a short title: {missing}")
    n_ict = sum(1 for k in secs if k.startswith("ICT"))
    cids = list(controls.control_id)
    name = dict(zip(controls.control_id, controls.name))
    nrow, ncol = len(cids), len(secs)
    fig = plt.figure(figsize=(WIDTH - 0.75, 3.75))
    gs = fig.add_gridspec(1, 3, width_ratios=[4.1, 1.0, 1.0], wspace=0.1)
    ax = fig.add_subplot(gs[0])
    bx = fig.add_subplot(gs[1], sharey=ax)
    cx = fig.add_subplot(gs[2], sharey=ax)
    ys = [nrow - 1 - i + 0.5 for i in range(nrow)]
    own_y = ys[cids.index(OWN)] if OWN in cids else None
    for i, cid in enumerate(cids):
        y = nrow - 1 - i
        e = elements[elements.control_id == cid]
        for j, k in enumerate(secs):
            ax.add_patch(Rectangle((j, y), 1, 1, fc=BAND if cid == OWN else "white", ec=LIGHT, lw=0.5))
            hits = e[e.requires.map(lambda r: k in _keys(r))]
            if len(hits):
                ax.add_patch(Rectangle((j + 0.09, y + 0.09), 0.82, 0.82, fc=BLUE if cid == OWN else DBLUE, ec="none"))
                if len(hits) > 1:
                    ax.text(j + 0.5, y + 0.5, str(len(hits)), ha="center", va="center", fontsize=5.8, color="white",
                            fontweight="bold")
    ax.plot([n_ict, n_ict], [0, nrow + 1.35], color=DGREY, lw=0.9, clip_on=False)
    for x0, x1, lab in [(0, n_ict, "Guideline on ICT Security v4.0 (2023),\nin force during the incidents"),
                        (n_ict, ncol, "Cybersecurity\nFramework v1.0,\ndue 31 Dec 2026")]:
        ax.text((x0 + x1) / 2, nrow + 0.2, lab, ha="center", va="bottom", fontsize=6.1, color=INK, linespacing=1.15)
    ax.set_xlim(0, ncol)
    ax.set_ylim(0, nrow)
    ax.set_yticks(ys)
    ax.set_yticklabels([f"{c}  {name[c]}" for c in cids], fontsize=6.5)
    for lab, c in zip(ax.get_yticklabels(), cids):
        if c == OWN:
            lab.set_color(BLUE)
            lab.set_fontweight("bold")
    ax.set_xticks([j + 0.5 for j in range(ncol)])
    ax.set_xticklabels([f"{k.split(' ', 1)[1]}  {SECTION_SHORT[k]}" for k in secs], rotation=90, ha="center", va="top",
                       fontsize=5.9, color=INK)
    ax.tick_params(length=0)
    for sp in ax.spines.values():
        sp.set_visible(False)
    _title(ax, "a", "Sections that require each control", pad=33)

    def bars(axis, groups, table, column, letter, title, xlabel):
        left = [0.0] * nrow
        present = []
        for key, (col, lab) in groups.items():
            vals = [int(((table.control_id == c) & (table[column] == key)).sum()) for c in cids]
            if sum(vals):
                present.append(Patch(fc=col, label=lab))
            axis.barh(ys, vals, left=left, height=0.6, color=col, edgecolor="white", linewidth=0.5, zorder=2)
            left = [a + b for a, b in zip(left, vals)]
        if own_y is not None:
            axis.axhspan(own_y - 0.5, own_y + 0.5, color=BAND, lw=0, zorder=0)
        axis.set_xlim(0, max(left) + 0.4)
        axis.set_xlabel(xlabel, fontsize=6.4)
        axis.tick_params(axis="y", left=False, labelleft=False)
        axis.tick_params(axis="x", labelsize=6.2, length=2)
        axis.xaxis.set_major_locator(matplotlib.ticker.MaxNLocator(integer=True, nbins=4))
        for sp in ("top", "right", "left"):
            axis.spines[sp].set_visible(False)
        _title(axis, letter, title, pad=33)
        axis.legend(handles=present, loc="upper left", bbox_to_anchor=(-0.06, -0.2), ncol=1, fontsize=6.0, handlelength=1.1,
                    handletextpad=0.5, borderaxespad=0)

    bars(bx, STATUS, elements, "status", "b", "Rulebooks", "Elements")
    bars(cx, FIT, nist_map, "fit", "c", "NIST CSF 2.0", "Elements")
    return save(fig, out_dir, "fig3_guideline_map")


# ---------------------------------------------------------------- Fig. 6: three ways of grouping, generated traffic
def fig_detector(summary, out_dir):
    """`summary` is the summary over repeat runs: one row per mode with precision, recall and customer_cost as
    _mean, _min and _max, and the number of seeds."""
    style()
    order = ["marker", "ip", "similarity"]
    m = summary.set_index("mode").loc[order]
    fig, (ax, bx) = plt.subplots(1, 2, figsize=(WIDTH, 2.05), gridspec_kw={"width_ratios": [1.25, 1.0], "wspace": 0.08})
    fig.subplots_adjust(left=0.2, right=0.985, top=0.86, bottom=0.26)
    ekw = dict(ecolor=DGREY, elinewidth=0.7, capsize=1.8, capthick=0.7)
    for i, k in enumerate(order):
        col = METHODS[k][1]
        for off, metric, alpha in ((-0.19, "precision", 1.0), (0.19, "recall", 0.45)):
            v = float(m.loc[k, f"{metric}_mean"])
            err = [[v - float(m.loc[k, f"{metric}_min"])], [float(m.loc[k, f"{metric}_max"]) - v]]
            ax.barh([i + off], [v], height=0.34, color=col, alpha=alpha, edgecolor="none", xerr=err, error_kw=ekw, zorder=2)
            ax.text(v + err[1][0] + 0.02, i + off, f"{v:.2f}", va="center", ha="left", fontsize=6.2,
                    color=BLUE if k == "marker" else INK, fontweight="bold" if k == "marker" else "normal")
    _own_row(ax, 0)
    _method_axis(ax, order)
    ax.set_xlim(0, 1.16)
    ax.set_xticks([0, 0.25, 0.5, 0.75, 1.0])
    ax.set_xlabel("Score over session pairs")
    ax.grid(axis="x", color=GRID, lw=0.5)
    ax.set_axisbelow(True)
    ax.legend(handles=[Patch(fc=DGREY, label="Precision"), Patch(fc=DGREY, alpha=0.45, label="Recall")], loc="lower right",
              fontsize=6.2, handlelength=1.3)
    _title(ax, "a", "Precision and recall")

    top = float(m["customer_cost_max"].max())
    for i, k in enumerate(order):
        v = float(m.loc[k, "customer_cost_mean"])
        err = [[v - float(m.loc[k, "customer_cost_min"])], [float(m.loc[k, "customer_cost_max"]) - v]]
        bx.barh([i], [v], height=0.5, color=METHODS[k][1], edgecolor="none", xerr=err, error_kw=ekw, zorder=2)
        bx.text(v + err[1][0] + top * 0.02, i, f"{v:.0f}", va="center", ha="left", fontsize=6.4,
                color=BLUE if k == "marker" else INK, fontweight="bold" if k == "marker" else "normal")
    _own_row(bx, 0)
    bx.set_ylim(len(order) - 0.5, -0.5)
    bx.set_yticks([])
    bx.set_xlim(0, top * 1.14)
    bx.set_xlabel("Honest sessions wrongly blocked, per run")
    bx.grid(axis="x", color=GRID, lw=0.5)
    bx.set_axisbelow(True)
    _title(bx, "b", "Customer cost")
    n = int(m["seeds"].iloc[0])
    fig.text(0.5, 0.02, f"Mean of {n} runs; whiskers span the lowest and highest run.", ha="center", va="bottom",
             fontsize=6.0, color=MUTED)
    return save(fig, out_dir, "fig6_detector")


# ---------------------------------------------------------------- Fig. 7: the rule on recorded traffic
def fig_recorded(replay, baselines, out_dir, bits: int = 64):
    """`replay` has one row per day and marker length (marker_bits, false_links, false_link_bound,
    recorded_sessions_blocked); `baselines` one row per day (address_recorded_sessions_blocked and
    similarity_recorded_sessions_blocked_floor)."""
    style()
    days = int(replay["day"].nunique())
    series = [("marker", replay[replay["marker_bits"] == bits]["recorded_sessions_blocked"], ""),
              ("ip", baselines["address_recorded_sessions_blocked"], ""),
              ("similarity", baselines["similarity_recorded_sessions_blocked_floor"], " at least")]
    fig, (ax, bx) = plt.subplots(1, 2, figsize=(WIDTH, 2.25), gridspec_kw={"width_ratios": [1.15, 1.0], "wspace": 0.3})
    fig.subplots_adjust(left=0.2, right=0.985, top=0.87, bottom=0.25)
    ekw = dict(ecolor=DGREY, elinewidth=0.7, capsize=1.8, capthick=0.7)
    top = max(float(v.max()) for _, v, _ in series) or 1.0
    for i, (k, v, note) in enumerate(series):
        mean = float(v.mean())
        err = [[mean - float(v.min())], [float(v.max()) - mean]]
        ax.barh([i], [mean], height=0.5, color=METHODS[k][1], edgecolor="none", xerr=err, error_kw=ekw, zorder=2)
        ax.text(mean + err[1][0] + top * 0.02, i, f"{mean:,.0f}{note}", va="center", ha="left", fontsize=6.4,
                color=BLUE if k == "marker" else INK, fontweight="bold" if k == "marker" else "normal")
    _own_row(ax, 0)
    _method_axis(ax, [k for k, _, _ in series])
    ax.set_xlim(0, top * 1.3)
    ax.xaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: f"{v:,.0f}"))
    ax.xaxis.set_major_locator(matplotlib.ticker.MaxNLocator(nbins=4))
    ax.set_xlabel("Recorded sessions blocked per day")
    ax.grid(axis="x", color=GRID, lw=0.5)
    ax.set_axisbelow(True)
    _title(ax, "a", "Who is cut off on a recorded day")

    g = replay.groupby("marker_bits").agg(seen=("false_links", "mean"), bound=("false_link_bound", "mean")).reset_index()
    x = list(range(len(g)))
    floor = 10.0 ** -12
    bx.set_yscale("log")
    bx.plot(x, [max(v, floor) for v in g["bound"]], color=DGREY, lw=1.0, ls=(0, (4, 2)), marker="s", markersize=2.8,
            label="Bound of (7)", zorder=2)
    hit = [(i, v) for i, v in zip(x, g["seen"]) if v > 0]
    none = [i for i, v in zip(x, g["seen"]) if v == 0]
    if hit:
        bx.plot([i for i, _ in hit], [v for _, v in hit], color=BLUE, lw=0, marker="o", markersize=4.4, label="Observed",
                zorder=3)
    if none:
        bx.plot(none, [floor * 6] * len(none), color=BLUE, lw=0, marker="o", markersize=4.4, markerfacecolor="white",
                markeredgewidth=1.0, label="None observed", zorder=3, clip_on=False)
    bx.axhline(1.0, color=GREY, lw=0.6)
    bx.text(-0.42, 0.45, "one false link per day", ha="left", va="top", fontsize=5.8, color=MUTED)
    bx.set_xlim(-0.5, len(g) - 0.5)
    bx.set_ylim(floor, max(float(g["bound"].max()), float(g["seen"].max()), 1.0) * 30)
    bx.set_xticks(x)
    bx.set_xticklabels([str(int(b)) for b in g["marker_bits"]])
    for lab, b in zip(bx.get_xticklabels(), g["marker_bits"]):
        if int(b) == bits:
            lab.set_color(BLUE)
            lab.set_fontweight("bold")
    bx.set_xlabel("Marker length (bits)")
    bx.set_ylabel("False links per day")
    bx.tick_params(axis="y", length=2, which="both", color=MUTED)
    bx.legend(loc="upper right", handlelength=1.8, fontsize=6.2)
    _title(bx, "b", "False links against marker length")
    fig.text(0.5, 0.02, f"Mean of {days} recorded days; whiskers span the lowest and highest day.", ha="center",
             va="bottom", fontsize=6.0, color=MUTED)
    return save(fig, out_dir, "fig7_recorded")


# ---------------------------------------------------------------- Fig. 8: partial reuse
def fig_reuse(summary, real_links: int, out_dir, used: int = 6):
    """`summary` has columns markers, reused, linked_share_mean, linked_share_min, linked_share_max and seeds. Lines are
    the closed form, points the simulated share with its range."""
    style()
    s = summary.sort_values(["markers", "reused"])
    top = int(s["reused"].max())
    fig, ax = plt.subplots(figsize=(WIDTH * 0.62, 2.6))
    fig.subplots_adjust(left=0.12, right=0.97, top=0.96, bottom=0.21)
    xs = list(range(1, top + 1))
    for j, grp in s.groupby("markers"):
        colour, lw = REUSE_STYLE.get(int(j), (DGREY, 1.0))
        curve = [1.0 - comb(real_links, n) / comb(real_links + int(j), n) if n <= real_links else 1.0 for n in xs]
        label = f"{int(j)} marker per page" if int(j) == 1 else f"{int(j)} markers per page"
        if int(j) == used:
            label += " (used here)"
        ax.plot(xs, curve, color=colour, lw=lw, label=label, zorder=3 if int(j) == used else 2)
        mean = grp["linked_share_mean"]
        err = [list(mean - grp["linked_share_min"]), list(grp["linked_share_max"] - mean)]
        ax.errorbar(list(grp["reused"]), list(mean), yerr=err, fmt="o", color=colour, markersize=3.0, elinewidth=0.7,
                    capsize=1.6, capthick=0.7, zorder=4 if int(j) == used else 3)
    ax.set_xlim(0.4, top + 0.6)
    ax.set_ylim(0, 1.04)
    ax.set_xticks([x for x in (1, 2, 3, 5, 10, 15, 20) if x <= top])
    ax.set_xlabel("Addresses the second session reuses from the first")
    ax.set_ylabel("Chance the two sessions are linked")
    ax.tick_params(axis="y", length=2, color=MUTED)
    ax.grid(axis="y", color=GRID, lw=0.5)
    ax.set_axisbelow(True)
    leg = ax.legend(loc="lower right", handlelength=1.6, borderaxespad=0.6, fontsize=6.3)
    for t in leg.get_texts():
        if "used here" in t.get_text():
            t.set_color(BLUE)
            t.set_fontweight("bold")
    n = int(s["seeds"].iloc[0])
    fig.text(0.545, 0.012, f"{real_links} real links per page. Lines: closed form. Points: mean of {n} runs, with the "
             "lowest and highest run.", ha="center", va="bottom", fontsize=6.0, color=MUTED)
    return save(fig, out_dir, "fig8_reuse")


# ---------------------------------------------------------------- Fig. 9: coverage of the framework
def fig_coverage(depth, curve, out_dir):
    """`depth` has one row per stage (stage, controls, depth, single_point); `curve` one row per adoption step (added,
    stages_covered, required_met, required_total)."""
    style()
    acts = {int(r.stage): set(str(r.controls).split(";")) for r in depth.itertuples()}
    cids = sorted({c for v in acts.values() for c in v if c})
    stages = [int(s) for s in depth.sort_values("stage")["stage"]]
    singles = {int(s) for s in depth[depth["single_point"]]["stage"]}
    chains = list(depth.sort_values("stage")["chain"]) if "chain" in depth.columns else []
    fig = plt.figure(figsize=(WIDTH, 2.9))
    gs = fig.add_gridspec(1, 2, width_ratios=[1.25, 1.0], wspace=0.28)
    ax = fig.add_subplot(gs[0])
    nrow, ncol = len(cids), len(stages)
    for i, cid in enumerate(cids):
        y = nrow - 1 - i
        for j, s in enumerate(stages):
            ax.add_patch(Rectangle((j, y), 1, 1, fc=BAND if cid == OWN else "white", ec=LIGHT, lw=0.5))
            if cid in acts.get(s, set()):
                ax.add_patch(Rectangle((j + 0.1, y + 0.1), 0.8, 0.8, fc=BLUE if cid == OWN else DBLUE, ec="none"))
    for j, s in enumerate(stages):
        d = int(depth[depth["stage"] == s]["depth"].iloc[0])
        ax.text(j + 0.5, -0.45, str(d), ha="center", va="center", fontsize=6.4, color=DAMBER if s in singles else DGREY,
                fontweight="bold" if s in singles else "normal")
        if s in singles:
            ax.add_patch(Rectangle((j + 0.02, 0.02), 0.96, nrow - 0.04, fc="none", ec=AMBER, lw=1.2))
    cut = chains.index("fraud") if "fraud" in chains else ncol - 1
    ax.plot([cut, cut], [0, nrow], color=DGREY, lw=0.9)
    ax.text(cut / 2, nrow + 0.35, "Intrusion chain", ha="center", va="bottom", fontsize=6.6, color=INK)
    ax.text((cut + ncol) / 2, nrow + 0.35, "Fraud", ha="center", va="bottom", fontsize=6.6, color=INK)
    ax.set_xlabel("Attack stage. The number under each column counts its controls;\nan amber box marks a stage with "
                  "only one control.", fontsize=6.0, color=MUTED, labelpad=3)
    ax.set_xlim(0, ncol)
    ax.set_ylim(-0.8, nrow + 0.9)
    ax.set_xticks([j + 0.5 for j in range(ncol)])
    ax.set_xticklabels([f"S{s}" for s in stages], color=INK)
    ax.set_yticks([nrow - 1 - i + 0.5 for i in range(nrow)])
    ax.set_yticklabels(cids)
    for lab, c in zip(ax.get_yticklabels(), cids):
        if c == OWN:
            lab.set_color(BLUE)
            lab.set_fontweight("bold")
    ax.tick_params(length=0)
    for sp in ax.spines.values():
        sp.set_visible(False)
    _title(ax, "a", "Control coverage by stage", pad=16)

    bx = fig.add_subplot(gs[1])
    steps = list(range(len(curve)))
    total_stages = int(depth["stage"].nunique())
    required_total = int(curve["required_total"].iloc[0])
    bx.plot(steps, curve["stages_covered"], color=BLUE, marker="o", markersize=3.2, lw=1.4,
            label=f"Attack stages covered (of {total_stages})")
    bx.set_ylim(0, total_stages + 0.6)
    bx.set_ylabel("Attack stages covered", color=DBLUE)
    bx.tick_params(axis="y", labelcolor=DBLUE, length=2, color=MUTED)
    bx.set_xticks(steps)
    bx.set_xticklabels(["-"] + list(curve["added"])[1:], fontsize=6.2, color=INK)
    bx.set_xlabel("Control added, in adoption order")
    rx = bx.twinx()
    rx.plot(steps, curve["required_met"], color=GREEN, marker="s", markersize=3.2, lw=1.4,
            label=f"Required rulebook elements met (of {required_total})")
    rx.set_ylim(0, required_total + 2)
    rx.set_ylabel("Required elements met", color="#04704f")
    rx.tick_params(axis="y", labelcolor="#04704f", length=2, color=MUTED)
    rx.spines["right"].set_visible(True)
    last_chain = [c for c in curve["added"] if c in acts.get(stages[-1], set())]
    if last_chain:
        at = list(curve["added"]).index(last_chain[0])
        bx.axvline(at, color=DGREY, lw=0.8, ls=(0, (3, 2)))
        bx.text(at - 0.15, 1.3, "fraud chain\nbroken from\nhere on", fontsize=6.0, color=DGREY, ha="right", va="center",
                linespacing=1.15)
    h1, l1 = bx.get_legend_handles_labels()
    h2, l2 = rx.get_legend_handles_labels()
    bx.legend(h1 + h2, l1 + l2, fontsize=6.0, loc="upper center", bbox_to_anchor=(0.5, -0.2), handlelength=1.4)
    _title(bx, "b", "Coverage as controls are adopted", pad=16)
    return save(fig, out_dir, "fig9_coverage")
