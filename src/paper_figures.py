"""Explanatory figures of the paper, drawn from simple icons in numbered colour panels with a key row:

  fig1_timeline   the dated claims on a date axis, in lanes
  fig2_framework  the reported attack stages, the bank's web-facing systems and the eight controls
  fig4_mechanism  how marked breadcrumbs link cooperating sessions
  fig5_replay     how a recorded access log becomes a test of the rule

Each is saved at 600 dpi (PNG) and as vector PDF. Names, counts and dates come from the case tables and the committed
reports passed in; nothing is typed in twice. Each function records the pairs of text labels that overlap, and
make_all fails if there are any. No pink.
"""
from __future__ import annotations

import textwrap
from datetime import date
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt                                    # noqa: E402
from matplotlib.patches import Arc, Circle, Ellipse, FancyArrowPatch, FancyBboxPatch, Polygon, Rectangle, Wedge  # noqa: E402

INK, MUTED = "#191919", "#5c5c5c"
WHITE, LGREY, GREY = "#ffffff", "#e6e6e6", "#8a8a8a"
BLUE, DBLUE, LBLUE, MBLUE = "#257de0", "#0b4fa0", "#dce9fa", "#8fbbee"
CYAN, DCYAN, LCYAN = "#0e8fa3", "#0b5f6c", "#dff2f5"
GREEN, DGREEN, LGREEN = "#00a37a", "#04704f", "#dff5ee"
PURPLE, DPURPLE, LPURPLE = "#7c3aed", "#4c1d95", "#ece7fb"
AMBER, DAMBER, LAMBER = "#d98e04", "#7a5200", "#fdf1d4"
SLATE, DSLATE, LSLATE = "#546e7a", "#263238", "#eceff1"
RED, DRED, LRED = "#e03b2f", "#a3241b", "#fde6e3"
OK_G = "#1d8a36"
HILITE = "#ffd28f"
DPI = 600
WIDTH = 7.2

OVERLAPS: dict = {}


# ---------------------------------------------------------------- drawing primitives
def _rbox(ax, xy, w, h, fc, ec="none", lw=0.8, r=0.6, z=1, ls="-"):
    ax.add_patch(FancyBboxPatch(xy, w, h, boxstyle=f"round,pad=0,rounding_size={r}", fc=fc, ec=ec, lw=lw, ls=ls, zorder=z))


def _arr(ax, a, b, color=INK, lw=1.0, ls="-", ms=7, z=4, rad=0.0):
    ax.add_patch(FancyArrowPatch(a, b, arrowstyle="-|>", mutation_scale=ms, color=color, lw=lw, linestyle=ls, zorder=z,
                                 shrinkA=0, shrinkB=0, connectionstyle=f"arc3,rad={rad}"))


def _txt(ax, x, y, s, fs=5.0, color=INK, ha="center", va="center", weight="normal", z=7, style="normal", family=None):
    kw = {"family": family} if family else {}
    return ax.text(x, y, s, fontsize=fs, color=color, ha=ha, va=va, weight=weight, zorder=z, linespacing=1.2, style=style,
                   **kw)


def _panel(ax, x0, x1, y0, y1, num, title, fc, ec, fs=6.2, ls="-", border=None, tcolor=INK):
    _rbox(ax, (x0, y0), x1 - x0, y1 - y0, fc, ec=border or "none", lw=1.0, r=1.0, z=0, ls=ls)
    ax.add_patch(Circle((x0 + 2.2, y1 - 2.3), 1.45, fc=ec, ec="none", zorder=2))
    _txt(ax, x0 + 2.2, y1 - 2.3, num, fs=6.4, color=WHITE, weight="bold")
    _txt(ax, x0 + 4.2, y1 - 2.3, title, fs=fs, weight="bold", ha="left", color=tcolor)


def _agent(ax, x, y, s=1.0, color=AMBER, z=5):
    """A small robot head: an automated session."""
    _rbox(ax, (x - 1.5 * s, y - 1.1 * s), 3.0 * s, 2.3 * s, color, r=0.55 * s, z=z)
    for dx in (-0.62, 0.62):
        ax.add_patch(Circle((x + dx * s, y + 0.1 * s), 0.36 * s, fc=WHITE, ec="none", zorder=z + 1))
    ax.plot([x - 0.5 * s, x + 0.5 * s], [y - 0.62 * s, y - 0.62 * s], color=WHITE, lw=0.8, zorder=z + 1, solid_capstyle="round")
    ax.plot([x, x], [y + 1.2 * s, y + 1.75 * s], color=color, lw=0.9, zorder=z)
    ax.add_patch(Circle((x, y + 1.9 * s), 0.3 * s, fc=color, ec="none", zorder=z))


def _person(ax, x, y, s=1.0, color=BLUE, z=5):
    ax.add_patch(Circle((x, y + 1.6 * s), 0.95 * s, fc=color, ec="none", zorder=z))
    ax.add_patch(Wedge((x, y - 0.2 * s), 1.9 * s, 0, 180, fc=color, ec="none", zorder=z))


def _lock(ax, x, y, s=1.0, color=RED, z=8):
    ax.add_patch(Arc((x, y + 0.45 * s), 1.1 * s, 1.3 * s, theta1=0, theta2=180, color=color, lw=1.1 * s, zorder=z))
    ax.plot([x - 0.55 * s, x - 0.55 * s], [y + 0.1 * s, y + 0.45 * s], color=color, lw=1.1 * s, zorder=z)
    ax.plot([x + 0.55 * s, x + 0.55 * s], [y + 0.1 * s, y + 0.45 * s], color=color, lw=1.1 * s, zorder=z)
    _rbox(ax, (x - 0.85 * s, y - 0.75 * s), 1.7 * s, 1.0 * s, color, r=0.15 * s, z=z)


def _key(ax, x, y, s=1.0, color=CYAN, z=6):
    ax.add_patch(Circle((x - 1.1 * s, y), 0.65 * s, fc=WHITE, ec=color, lw=1.4 * s, zorder=z))
    ax.plot([x - 0.45 * s, x + 1.3 * s], [y, y], color=color, lw=1.4 * s, zorder=z, solid_capstyle="round")
    for dx in (0.75, 1.2):
        ax.plot([x + dx * s, x + dx * s], [y, y - 0.5 * s], color=color, lw=1.2 * s, zorder=z, solid_capstyle="round")


def _page(ax, x, y, w=2.6, h=3.2, ec=BLUE, fc=WHITE, lw=0.9, z=5, lines=3, hl=None):
    f = 0.6
    ax.add_patch(Polygon([(x - w / 2, y - h / 2), (x + w / 2, y - h / 2), (x + w / 2, y + h / 2 - f), (x + w / 2 - f, y + h / 2),
                          (x - w / 2, y + h / 2)], closed=True, fc=fc, ec=ec, lw=lw, zorder=z))
    top, bot = y + h / 2 - 0.9, y - h / 2 + 0.6
    for i in range(lines):
        yy = top - i * (top - bot) / max(lines - 1, 1)
        x0, x1 = x - w / 2 + 0.4, x + w / 2 - 0.4 - (0.5 if i == lines - 1 else 0)
        if hl == i:
            ax.add_patch(Rectangle((x0 - 0.1, yy - 0.32), x1 - x0 + 0.2, 0.64, fc=HILITE, ec="none", zorder=z + 1))
        ax.plot([x0, x1], [yy, yy], color=ec, lw=0.6, zorder=z + 2)


def _bank(ax, x, y, s=1.0, color=SLATE, z=5):
    """A bank front: roof, four columns and a base."""
    ax.add_patch(Polygon([(x - 2.0 * s, y + 0.9 * s), (x, y + 2.1 * s), (x + 2.0 * s, y + 0.9 * s)], closed=True, fc=color,
                         ec="none", zorder=z))
    for dx in (-1.35, -0.45, 0.45, 1.35):
        ax.add_patch(Rectangle((x + (dx - 0.22) * s, y - 1.0 * s), 0.44 * s, 1.7 * s, fc=color, ec="none", zorder=z))
    ax.add_patch(Rectangle((x - 2.0 * s, y - 1.5 * s), 4.0 * s, 0.42 * s, fc=color, ec="none", zorder=z))


def _server(ax, x, y, s=1.0, color=CYAN, z=5):
    for i in range(3):
        yy = y + (0.95 - i * 0.95) * s
        _rbox(ax, (x - 1.5 * s, yy - 0.36 * s), 3.0 * s, 0.72 * s, WHITE, ec=color, lw=0.8, r=0.15 * s, z=z)
        ax.add_patch(Circle((x - 1.05 * s, yy), 0.16 * s, fc=color, ec="none", zorder=z + 1))
        ax.plot([x - 0.5 * s, x + 1.1 * s], [yy, yy], color=color, lw=0.6, zorder=z + 1)


def _window(ax, x, y, s=1.0, color=AMBER, z=5):
    _rbox(ax, (x - 1.6 * s, y - 1.25 * s), 3.2 * s, 2.5 * s, WHITE, ec=color, lw=0.8, r=0.2 * s, z=z)
    ax.add_patch(Rectangle((x - 1.6 * s, y + 0.65 * s), 3.2 * s, 0.6 * s, fc=color, ec="none", zorder=z + 1))
    for i in range(2):
        yy = y + (0.1 - i * 0.7) * s
        ax.plot([x - 1.1 * s, x + 1.1 * s], [yy, yy], color=color, lw=0.7, zorder=z + 1)


def _database(ax, x, y, s=1.0, color=PURPLE, z=5):
    w, h = 2.6 * s, 2.4 * s
    ax.add_patch(Rectangle((x - w / 2, y - h / 2), w, h, fc=WHITE, ec="none", zorder=z))
    ax.plot([x - w / 2, x - w / 2], [y - h / 2, y + h / 2], color=color, lw=0.8, zorder=z + 1)
    ax.plot([x + w / 2, x + w / 2], [y - h / 2, y + h / 2], color=color, lw=0.8, zorder=z + 1)
    ax.add_patch(Ellipse((x, y + h / 2), w, 0.9 * s, fc=WHITE, ec=color, lw=0.8, zorder=z + 2))
    for yy in (y, y - h / 2):
        ax.add_patch(Arc((x, yy), w, 0.9 * s, theta1=180, theta2=360, color=color, lw=0.8, zorder=z + 2))


def _globe(ax, x, y, s=1.0, color=BLUE, z=5):
    ax.add_patch(Circle((x, y), 1.5 * s, fc=WHITE, ec=color, lw=0.8, zorder=z))
    ax.add_patch(Ellipse((x, y), 1.3 * s, 3.0 * s, fc="none", ec=color, lw=0.6, zorder=z + 1))
    ax.plot([x - 1.5 * s, x + 1.5 * s], [y, y], color=color, lw=0.6, zorder=z + 1)
    for dy in (-0.75, 0.75):
        ax.plot([x - 1.3 * s, x + 1.3 * s], [y + dy * s, y + dy * s], color=color, lw=0.5, zorder=z + 1)


def _check(ax, x, y, s=0.9, color=OK_G, z=8, lw=1.4):
    ax.plot([x - 0.5 * s, x - 0.1 * s, x + 0.6 * s], [y, y - 0.5 * s, y + 0.5 * s], color=color, lw=lw, zorder=z,
            solid_capstyle="round")


def _cross(ax, x, y, s=0.6, color=RED, z=8, lw=1.4):
    ax.plot([x - s, x + s], [y - s, y + s], color=color, lw=lw, zorder=z, solid_capstyle="round")
    ax.plot([x - s, x + s], [y + s, y - s], color=color, lw=lw, zorder=z, solid_capstyle="round")


def _magnifier(ax, x, y, s=1.0, color=SLATE, z=8):
    ax.add_patch(Circle((x, y), 0.8 * s, fc=WHITE, ec=color, lw=1.2, zorder=z))
    ax.plot([x + 0.6 * s, x + 1.4 * s], [y - 0.6 * s, y - 1.4 * s], color=color, lw=1.6, zorder=z, solid_capstyle="round")


def _token(ax, x, y, text, fc=WHITE, ec=CYAN, color=DCYAN, fs=4.8, z=6, w=None, h=1.6):
    w = w or 0.62 * len(text) + 1.2
    _rbox(ax, (x - w / 2, y - h / 2), w, h, fc, ec=ec, lw=0.8, r=h / 2 - 0.05, z=z)
    _txt(ax, x, y, text, fs=fs, color=color, z=z + 1, weight="bold")


def _badge(ax, x, y, r, text, fc, color=WHITE, fs=5.4, ec="none", z=6):
    ax.add_patch(Circle((x, y), r, fc=fc, ec=ec, lw=0.9, zorder=z))
    _txt(ax, x, y, text, fs=fs, color=color, weight="bold", z=z + 1)


def _pill(ax, x, y, label, w=7.0, h=2.0, fc=WHITE, ec=INK, fs=5.0, z=5, color=INK, weight="normal", lw=0.8, ls="-"):
    _rbox(ax, (x - w / 2, y - h / 2), w, h, fc, ec=ec, lw=lw, r=min(h / 2, 1.0) - 0.05, z=z, ls=ls)
    _txt(ax, x, y, label, fs=fs, color=color, z=z + 1, weight=weight)


def _keyrow(ax, items, y=2.2, fs=5.0, h=3.0):
    _rbox(ax, (0.5, y - h / 2), 99, h, "#f7f7f7", ec=LGREY, lw=0.6, r=0.5, z=0)
    for xk, col, lab in items:
        _rbox(ax, (xk, y - 0.62), 1.6, 1.24, col, r=0.2, z=6)
        _txt(ax, xk + 2.2, y, lab, fs=fs, ha="left")


def text_overlaps(fig, ax) -> list:
    fig.canvas.draw()
    r = fig.canvas.get_renderer()
    items = [(t, t.get_window_extent(renderer=r)) for t in ax.texts if t.get_text().strip()]
    bad = []
    for i in range(len(items)):
        for j in range(i + 1, len(items)):
            if items[i][1].overlaps(items[j][1]):
                bad.append((items[i][0].get_text()[:30], items[j][0].get_text()[:30]))
    return bad


def _canvas(h_in):
    plt.rcParams.update({"font.family": "DejaVu Sans", "mathtext.fontset": "dejavusans", "axes.grid": False,
                         "pdf.fonttype": 42, "ps.fonttype": 42})
    ymax = 100.0 * h_in / WIDTH
    fig, ax = plt.subplots(figsize=(WIDTH, h_in))
    fig.subplots_adjust(0, 0, 1, 1)
    ax.set_xlim(0, 100)
    ax.set_ylim(0, ymax)
    ax.axis("off")
    return fig, ax, ymax


def _finish(fig, ax, out_dir, name):
    OVERLAPS[name] = text_overlaps(fig, ax)
    fig.patch.set_facecolor(WHITE)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = [out_dir / f"{name}.png", out_dir / f"{name}.pdf"]
    fig.savefig(paths[0], dpi=DPI, facecolor=WHITE)
    fig.savefig(paths[1], facecolor=WHITE)
    plt.close(fig)
    return paths


def _wrap(s, n):
    return "\n".join(textwrap.wrap(s, n, break_long_words=False))


# ---------------------------------------------------------------- Fig. 4: how marked breadcrumbs work
def fig_mechanism(out_dir):
    fig, ax, ymax = _canvas(3.05)
    T0, T1 = 4.6, ymax - 0.5
    w, g = (99 - 3 * 1.7) / 4, 1.7
    X = [0.5 + i * (w + g) for i in range(4)]
    heads = (("1", "Hide markers", LBLUE, BLUE, "each session's pages carry\nits own hidden markers"),
             ("2", "A marker is passed on", LAMBER, AMBER, "session D asks for a marker\nthat only session B was shown"),
             ("3", "Look up who was shown it", LCYAN, CYAN, "the bank keeps a record of\nthe markers it has shown"),
             ("4", "Block only the group", LGREEN, GREEN, "B and D are linked and blocked;\neveryone else stays online"))
    for x0, (num, title, fc, ec, sub) in zip(X, heads):
        _panel(ax, x0, x0 + w, T0, T1, num, title, fc, ec, fs=6.0)
        _txt(ax, x0 + w / 2, T1 - 6.0, sub, fs=5.0, color=MUTED)
    for x0 in X[:-1]:
        _arr(ax, (x0 + w + 0.15, (T0 + T1) / 2), (x0 + w + g - 0.15, (T0 + T1) / 2), color=INK, lw=1.0, ms=6, z=9)

    # 1: each session gets its own markers
    x0 = X[0]
    rows = (("customer A", "a", "person"), ("session B", "b", "agent"), ("customer C", "c", "person"))
    for i, (who, m, kind) in enumerate(rows):
        yy = T1 - 12.6 - 7.0 * i
        if kind == "person":
            _person(ax, x0 + 3.4, yy - 0.6, s=0.8, color=BLUE)
        else:
            _agent(ax, x0 + 3.4, yy, s=0.85, color=AMBER)
        _txt(ax, x0 + 3.4, yy - 2.7, who, fs=4.8, color=DBLUE if kind == "person" else DAMBER)
        _arr(ax, (x0 + 6.3, yy), (x0 + 9.0, yy), color=MUTED, lw=0.9, ms=5)
        _page(ax, x0 + 11.6, yy, w=3.0, h=3.6, ec=SLATE, lines=4, hl=2)
        _arr(ax, (x0 + 13.9, yy), (x0 + 16.0, yy), color=CYAN, lw=0.9, ms=5)
        _token(ax, x0 + 19.4, yy, f"marker {m}", w=6.2)
    _txt(ax, x0 + w / 2, T0 + 2.2, "a marker is a page address that\ndoes not exist, hidden in the page", fs=4.8, color=DBLUE,
         style="italic")

    # 2: a marker is passed on and used
    x0 = X[1]
    yb = T1 - 13.6
    _agent(ax, x0 + 4.6, yb, s=1.0, color=AMBER)
    _txt(ax, x0 + 4.6, yb - 3.0, "session B", fs=4.8, color=DAMBER)
    _agent(ax, x0 + 18.9, yb, s=1.0, color=AMBER)
    _txt(ax, x0 + 18.9, yb - 3.0, "session D", fs=4.8, color=DAMBER)
    _arr(ax, (x0 + 7.0, yb), (x0 + 16.4, yb), color=AMBER, lw=1.0, ms=6)
    _token(ax, x0 + 11.7, yb + 2.0, "marker b", w=6.2)
    _txt(ax, x0 + 11.7, yb - 1.5, "passes it on", fs=4.8, color=DAMBER)
    _bank(ax, x0 + w / 2, T0 + 6.4, s=1.25, color=SLATE)
    _txt(ax, x0 + w / 2, T0 + 2.6, "bank website", fs=4.8, color=DSLATE)
    _arr(ax, (x0 + 18.0, yb - 4.6), (x0 + w / 2 + 2.2, T0 + 9.9), color=RED, lw=1.1, ms=6)
    _txt(ax, x0 + 10.4, yb - 8.2, "D asks for\nmarker b", fs=5.0, color=DRED, weight="bold")

    # 3: the bank looks up who was shown the marker
    x0 = X[2]
    _txt(ax, x0 + w / 2, T1 - 10.6, "markers shown", fs=5.0, color=DCYAN, weight="bold")
    for i, (m, who) in enumerate((("a", "A"), ("b", "B"), ("c", "C"))):
        yy = T1 - 13.9 - 3.6 * i
        hit = m == "b"
        _rbox(ax, (x0 + 1.6, yy - 1.35), w - 6.2, 2.7, WHITE, ec=AMBER if hit else CYAN, lw=1.3 if hit else 0.8, r=0.4, z=4)
        ax.add_patch(Rectangle((x0 + 1.6, yy - 1.35), 0.55, 2.7, fc=AMBER if hit else CYAN, ec="none", zorder=5))
        _txt(ax, x0 + 3.0, yy, f"marker {m}", fs=4.9, color=DCYAN, ha="left", weight="bold")
        _txt(ax, x0 + w - 5.4, yy, f"shown to {who}", fs=4.9, color=INK, ha="right")
    _magnifier(ax, x0 + w - 2.9, T1 - 17.2, s=1.0, color=DAMBER)
    _txt(ax, x0 + w / 2, T0 + 4.6, "marker b was shown to B\nbut asked for by D,\nso B and D are linked", fs=5.0, color=DCYAN)

    # 4: only the linked group is blocked
    x0 = X[3]
    yg = T1 - 13.4
    _rbox(ax, (x0 + 2.4, yg - 4.3), w - 4.8, 8.0, WHITE, ec=RED, lw=1.0, r=0.7, z=3, ls=(0, (3, 2)))
    _agent(ax, x0 + 6.4, yg, s=0.9, color=AMBER)
    _agent(ax, x0 + w - 6.4, yg, s=0.9, color=AMBER)
    ax.plot([x0 + 8.1, x0 + w - 8.1], [yg, yg], color=RED, lw=1.2, zorder=4)
    _cross(ax, x0 + w / 2, yg, s=0.9, color=RED, lw=1.8)
    _txt(ax, x0 + 6.4, yg - 2.8, "session B", fs=4.8, color=DAMBER)
    _txt(ax, x0 + w - 6.4, yg - 2.8, "session D", fs=4.8, color=DAMBER)
    _txt(ax, x0 + w / 2, yg - 5.9, "linked group: blocked", fs=5.0, color=DRED, weight="bold")
    yc = T0 + 6.6
    for dx, who in ((6.4, "A"), (w - 6.4, "C")):
        _person(ax, x0 + dx, yc - 0.6, s=0.85, color=BLUE)
        _check(ax, x0 + dx + 2.6, yc + 0.6, s=0.9, color=OK_G, lw=1.5)
        _txt(ax, x0 + dx, yc - 2.7, f"customer {who}", fs=4.8, color=DBLUE)
    _txt(ax, x0 + w / 2, T0 + 1.5, "customers stay online", fs=5.0, color=DGREEN, weight="bold")

    _keyrow(ax, ((3.0, BLUE, "customer"), (17.0, AMBER, "automated session"), (38.5, CYAN, "hidden marker"),
                 (57.0, SLATE, "bank"), (68.0, RED, "blocked"), (82.0, OK_G, "stays online")), y=2.1)
    return _finish(fig, ax, out_dir, "fig4_mechanism")


# ---------------------------------------------------------------- Fig. 1: the dated claims on a date axis
TYPE_STYLE = {
    "official_advisory": (DBLUE, "Official advisory"),
    "official_advisory_via_press": (BLUE, "Official advisory, reported by the press"),
    "official_statement_via_press": (GREEN, "Official statement, reported by the press"),
    "press_report": (GREY, "Press report"),
    "industry_advisory": (AMBER, "Software security release"),
}
# lane, title, fill, edge
LANES = [("fixes", "Software\nfixes", LAMBER, AMBER),
         ("state", "Government\nalerts and\nstatements", LBLUE, BLUE),
         ("banks", "Banks and\ntheir services", LSLATE, SLATE),
         ("money", "Customers'\nmoney", LRED, RED)]
LANE_OF = {"C20": "fixes", "C26": "fixes",
           "C22": "state", "C01": "state", "C03": "state", "C04": "state", "C05": "state", "C02": "state", "C06": "state",
           "C11": "state", "C18": "state", "C24": "state", "C29": "state",
           "C21": "banks", "C23": "banks", "C25": "banks", "C07": "banks", "C08": "banks", "C09": "banks", "C10": "banks",
           "C14": "banks", "C15": "banks", "C16": "banks", "C17": "banks", "C19": "banks", "C27": "banks",
           "C12": "money", "C13": "money",
           "C28": "count"}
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
    "C29": "No resumption before national clearance",
}
FIX_CLAIM, FIRST_HIT_CLAIM, ALERT_CLAIM, COUNT_CLAIM = "C20", "C23", "C22", "C28"
MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]


def _d(s) -> date:
    return date.fromisoformat(str(s))


def _dm(d: date) -> str:
    return f"{d.day} {MONTHS[d.month - 1]}"


def reported_counts(claims) -> list:
    """(date, count) pairs read from the text of the count claim, for example 'at least 17 on 21 December'."""
    import re
    row = claims[claims.claim_id == COUNT_CLAIM].iloc[0]
    year = _d(row.event_start).year
    out = []
    for n, day, month in re.findall(r"at least (\d+) on (\d+) ([A-Z][a-z]+)", row.claim):
        out.append((date(year, MONTHS.index(month[:3]) + 1, int(day)), int(n)))
    return out


def fig_timeline(claims, out_dir):
    c = claims.copy()
    missing = sorted(set(c.claim_id) - set(LANE_OF))
    if missing:
        raise ValueError(f"claims without a lane: {missing}")
    c["start"], c["end"] = c.event_start.map(_d), c.event_end.map(_d)
    first, last = c.start.min(), c.end.max()
    dense = _d(c[c.claim_type == "official_advisory"].event_start.min())      # the first official advisory
    counts = reported_counts(c)
    rows = {k: c[c.claim_id.map(LANE_OF) == k].sort_values(["start", "end", "claim_id"]) for k, *_ in LANES}
    pitch, pad = 1.32, 0.75
    heights = {k: max((len(rows[k]) + (1 if k == "fixes" else 0)) * pitch + 2 * pad, 4.7) for k, *_ in LANES}
    count_h, axis_h, key_h = 6.8, 3.3, 4.4
    total = sum(heights.values()) + 0.5 * len(LANES) + count_h + axis_h + key_h + 0.9
    fig, ax, ymax = _canvas(total * WIDTH / 100.0)

    XA0, XA1, XB0, XB1 = 15.5, 33.0, 36.0, 84.5      # early, sparse part and the dense part of the axis

    def xpos(d: date) -> float:
        if d < dense:
            return XA0 + (d - first).days / max((dense - first).days - 1, 1) * (XA1 - XA0)
        return XB0 + (d - dense).days / max((last - dense).days, 1) * (XB1 - XB0)

    y = ymax - 0.4
    tops = {}
    for k, title, fc, ec in LANES:
        h = heights[k]
        _rbox(ax, (0.5, y - h), 99, h, fc, r=0.8, z=0)
        ax.add_patch(Rectangle((0.5, y - h + 0.5), 0.55, h - 1.0, fc=ec, ec="none", zorder=1))
        _txt(ax, 1.8, y - h / 2, title, fs=5.6, color=INK, weight="bold", ha="left")
        tops[k] = y
        y -= h + 0.5
    lanes_bottom = y + 0.5

    # count lane
    yc1, yc0 = y, y - count_h
    _rbox(ax, (0.5, yc0), 99, count_h, LPURPLE, r=0.8, z=0)
    ax.add_patch(Rectangle((0.5, yc0 + 0.5), 0.55, count_h - 1.0, fc=PURPLE, ec="none", zorder=1))
    _txt(ax, 1.8, (yc0 + yc1) / 2, "Banks reported\nas suspending\nor restricting", fs=5.6, weight="bold", ha="left")
    y = yc0 - 0.4

    # date axis
    ya = y - 0.9
    ax.plot([XA0 - 0.8, XA1 + 0.6], [ya, ya], color=MUTED, lw=0.7, zorder=3)
    ax.plot([XB0 - 0.6, XB1 + 0.8], [ya, ya], color=MUTED, lw=0.7, zorder=3)
    for dx in (-0.35, 0.35):
        ax.plot([(XA1 + XB0) / 2 + dx - 0.35, (XA1 + XB0) / 2 + dx + 0.35], [ya - 0.6, ya + 0.6], color=MUTED, lw=0.7, zorder=3)
    early = [first] + [date(first.year, m, 1) for m in range(first.month + 1, dense.month + 1)]
    late = [dense] + [d for d in (date.fromordinal(o) for o in range(dense.toordinal() + 2, last.toordinal() + 1, 2))]
    for d in early + late:
        x = xpos(d)
        ax.plot([x, x], [ya, ya - 0.45], color=MUTED, lw=0.6, zorder=3)
        _txt(ax, x, ya - 1.5, _dm(d), fs=5.0, color=MUTED)
        ax.plot([x, x], [ya + 0.5, ymax - 0.9], color="#ffffff", lw=0.7, zorder=1)
    _txt(ax, 99.0, ya - 1.5, str(last.year), fs=5.0, color=MUTED, ha="right")

    # the claims
    r = fig.canvas.get_renderer()
    inv = ax.transData.inverted()

    def width(t):
        bb = t.get_window_extent(renderer=r)
        return inv.transform((bb.x1, 0))[0] - inv.transform((bb.x0, 0))[0]

    fig.canvas.draw()
    for k, *_ in LANES:
        h = heights[k]
        n = len(rows[k])
        y0 = tops[k] - (h - (n + (1 if k == "fixes" else 0)) * pitch) / 2 - pitch / 2
        for i, row in enumerate(rows[k].itertuples()):
            yy = y0 - i * pitch
            col = TYPE_STYLE[row.claim_type][0]
            xs, xe = xpos(row.start), xpos(row.end)
            if row.end > row.start:
                ax.plot([xs, xe], [yy, yy], color=col, lw=2.4, solid_capstyle="round", zorder=4)
            ax.add_patch(Circle((xs, yy), 0.42, fc=col, ec=WHITE, lw=0.4, zorder=5))
            label = SHORT[row.claim_id]
            clash = f"conflicts with {row.conflicts_with}" if str(row.conflicts_with).strip() else ""
            t = _txt(ax, xe + 0.9, yy, label, fs=5.2, ha="left", color=INK)
            w_lab = width(t)
            right = xe + 0.9 + w_lab + 3.6 + (9.6 if clash else 0)
            if right > 99.2:
                t.set_ha("right")
                t.set_x(xs - 0.9)
                _txt(ax, xs - 0.9 - w_lab - 0.7, yy, row.claim_id, fs=4.6, color=MUTED, ha="right")
                if clash:
                    _txt(ax, xe + 0.9, yy, clash, fs=4.6, color=DRED, ha="left", style="italic")
            else:
                _txt(ax, xe + 0.9 + w_lab + 0.7, yy, row.claim_id, fs=4.6, color=MUTED, ha="left")
                if clash:
                    _txt(ax, xe + 0.9 + w_lab + 3.7, yy, clash, fs=4.6, color=DRED, ha="left", style="italic")

    # the warning the banks had: from the public fixes to the first reported hit
    fix, hit, alert = (c[c.claim_id == k].start.iloc[0] for k in (FIX_CLAIM, FIRST_HIT_CLAIM, ALERT_CLAIM))
    nfix = len(rows["fixes"])
    yb = tops["fixes"] - (heights["fixes"] - (nfix + 1) * pitch) / 2 - pitch / 2 - nfix * pitch
    xa, xb = xpos(fix), xpos(hit)
    ax.plot([xa, xa, xb, xb], [yb + 0.5, yb - 0.1, yb - 0.1, yb + 0.5], color=DAMBER, lw=0.9, zorder=4)
    _txt(ax, xb + 0.9, yb, f"{(hit - fix).days} days from the public fixes to the first reported hit, "
         f"{(hit - alert).days} days after the national alert", fs=5.2, color=DAMBER, ha="left", weight="bold")

    # reported counts
    base, top = yc0 + 1.5, yc1 - 1.5
    peak = max(n for _, n in counts)
    for d, n in counts:
        x = xpos(d)
        hgt = (top - base) * n / peak
        _rbox(ax, (x - 1.15, base), 2.3, hgt, PURPLE, r=0.25, z=4)
        _txt(ax, x, base + hgt + 0.8, str(n), fs=5.4, color=DPURPLE, weight="bold")
    ax.plot([xpos(counts[0][0]) - 2.4, xpos(counts[-1][0]) + 2.4], [base, base], color=DPURPLE, lw=0.6, zorder=4)
    _txt(ax, xpos(counts[0][0]) - 3.2, (base + top) / 2, "at least this many banks, as counted\nby the press on each day ("
         + COUNT_CLAIM + ")", fs=5.2, color=DPURPLE, ha="right")

    # key
    yk = 2.3
    _rbox(ax, (0.5, yk - key_h / 2 + 0.2), 99, key_h - 0.4, "#f7f7f7", ec=LGREY, lw=0.6, r=0.5, z=0)
    present = [k for k in TYPE_STYLE if (c.claim_type == k).any()]
    xk = 2.2
    for j, k in enumerate(present):
        col, lab = TYPE_STYLE[k]
        ax.add_patch(Circle((xk + 0.5, yk + (0.85 if j < 3 else -0.85)), 0.48, fc=col, ec="none", zorder=6))
        t = _txt(ax, xk + 1.6, yk + (0.85 if j < 3 else -0.85), lab, fs=5.0, ha="left")
        fig.canvas.draw()
        xk += width(t) + 4.2
        if j == 2:
            xk = 2.2
    ax.plot([xk + 0.2, xk + 3.0], [yk - 0.85, yk - 0.85], color=GREY, lw=2.4, solid_capstyle="round", zorder=6)
    t = _txt(ax, xk + 4.0, yk - 0.85, "lasted over these days", fs=5.0, ha="left")
    fig.canvas.draw()
    xk += width(t) + 7.0
    _txt(ax, xk, yk - 0.85, "conflicts with", fs=4.6, color=DRED, ha="left", style="italic")
    _txt(ax, xk + 7.6, yk - 0.85, "a claim that disagrees", fs=5.0, ha="left")
    return _finish(fig, ax, out_dir, "fig1_timeline")


# ---------------------------------------------------------------- Fig. 2: the framework
PHASES = [("Getting in", [1, 2]), ("Holding on", [3, 4, 5]), ("Spreading and acting", [6, 7]), ("Customer money", [8])]
# number, title, what lives there, fill, edge, dark, icon, controls placed there
ZONES = [("2", "Internet", "untrusted", LBLUE, BLUE, DBLUE, "globe", ["D8"]),
         ("3", "Web tier", "web server, website\nfolder, PHP", LCYAN, CYAN, DCYAN, "server", ["D1", "D3", "D4"]),
         ("4", "Application tier", "app logic,\nadmin panels", LAMBER, AMBER, DAMBER, "window", ["D2"]),
         ("5", "Secrets and data", "database tier", LPURPLE, PURPLE, DPURPLE, "database", ["D5"]),
         ("6", "Internal network", "core banking,\ntransfers", LSLATE, SLATE, DSLATE, "bank", ["D6", "D7"])]
OWN = "D8"                                # the control designed in the paper
STATUS_COLOUR = {"required": DBLUE, "recommended": BLUE, "partly": MBLUE, "not_found": AMBER}
ICONS = {"globe": _globe, "server": _server, "window": _window, "database": _database, "bank": _bank}


def _stages_of(cell) -> list:
    return [int(x) for x in str(cell).split(";") if x.strip()]


def framework_facts(stages, controls, elements, ranking) -> dict:
    """The counts shown in the bottom band, worked out from the case tables."""
    acted = {int(s): [c.control_id for c in controls.itertuples() if int(s) in _stages_of(c.stages)] for s in stages.stage}
    first_low = []
    for r in ranking.sort_values("rank").itertuples():
        if r.cost != "low":
            break
        first_low.append(r.control_id)
    reach = set()
    for c in controls.itertuples():
        if c.control_id in first_low:
            reach |= set(_stages_of(c.stages))
    return {"stages": int(len(stages)), "stages_with_a_control": int(sum(1 for v in acted.values() if v)),
            "first_low_cost": first_low, "stages_by_first_low_cost": int(len(reach)),
            "elements": int(len(elements)), "elements_required": int((elements.status == "required").sum()),
            "acted": acted}


def fig_framework(stages, controls, elements, ranking, out_dir):
    placed = [c for z in ZONES for c in z[7]]
    if sorted(placed) != sorted(controls.control_id):
        raise ValueError("every control must be placed in exactly one zone")
    facts = framework_facts(stages, controls, elements, ranking)
    name = dict(zip(controls.control_id, controls.name))
    cost = dict(zip(controls.control_id, controls.cost))
    acts = {c.control_id: _stages_of(c.stages) for c in controls.itertuples()}
    rank = dict(zip(ranking.control_id, ranking["rank"]))
    fig, ax, ymax = _canvas(4.84)

    # ---- 1: the attack as reported
    A0, A1 = ymax - 20.4, ymax - 0.5
    _panel(ax, 0.5, 99.5, A0, A1, "1", f"The attack as reported: {facts['stages']} stages in two chains", LRED, RED, fs=6.2)
    tw, tg, tx0 = 10.0, 1.05, 10.2
    t_top, t_bot = A1 - 7.4, A1 - 15.0
    xs = {}
    for k in sorted(int(s) for s in stages.stage):
        xs[k] = tx0 + (k - 1) * (tw + tg) + (1.5 if k == max(int(s) for s in stages.stage) else 0.0)
    for label, ks in PHASES:
        a, b = xs[ks[0]], xs[ks[-1]] + tw
        ax.plot([a + 0.3, b - 0.3], [t_top + 1.75, t_top + 1.75], color=DRED, lw=1.0, zorder=3, solid_capstyle="butt")
        _txt(ax, (a + b) / 2, t_top + 2.9, label, fs=5.4, color=DRED, weight="bold")
    _person(ax, 4.6, (t_top + t_bot) / 2 + 0.2, s=1.05, color=RED)
    _txt(ax, 4.6, (t_top + t_bot) / 2 - 2.6, "attacker", fs=5.0, color=DRED)
    _arr(ax, (7.3, (t_top + t_bot) / 2), (tx0 - 0.2, (t_top + t_bot) / 2), color=RED, lw=1.0, ms=6)
    names = dict(zip(stages.stage.astype(int), stages.name))
    last = max(xs)
    for k, x in xs.items():
        _rbox(ax, (x, t_bot), tw, t_top - t_bot, WHITE, ec=RED, lw=0.9, r=0.5, z=3)
        _badge(ax, x + tw / 2, t_top, 1.05, str(k), RED, fs=5.2, z=5)
        _txt(ax, x + tw / 2, (t_top + t_bot) / 2 - 0.35, _wrap(names[k], 15), fs=5.0)
        if k < last - 1:
            _arr(ax, (x + tw + 0.05, (t_top + t_bot) / 2), (x + tw + tg - 0.05, (t_top + t_bot) / 2), color=RED, lw=0.8, ms=4)
        ids = facts["acted"][k]
        cw, cg = 2.8, 0.45
        start = x + tw / 2 - (len(ids) * cw + (len(ids) - 1) * cg) / 2
        for i, cid in enumerate(ids):
            own = cid == OWN
            _pill(ax, start + cw / 2 + i * (cw + cg), t_bot - 1.75, cid, w=cw, h=1.75, fc=BLUE if own else WHITE,
                  ec=BLUE if own else INK, fs=4.8, color=WHITE if own else INK, weight="bold", lw=0.7)
    _txt(ax, (xs[1] + xs[last - 1] + tw) / 2, A0 + 1.25, f"intrusion chain, stages 1 to {last - 1}; under each stage, the controls "
         "that act on it", fs=4.8, color=DRED, style="italic")
    _txt(ax, xs[last] + tw / 2, A0 + 1.25, "fraud chain", fs=4.8, color=DRED, style="italic")

    # ---- 2 to 6: the bank's systems and the controls placed on them
    Z1, Z0 = A0 - 0.9, A0 - 0.9 - 34.2
    zg = 1.5
    zw = (99 - (len(ZONES) - 1) * zg) / len(ZONES)
    for i, (num, title, sub, fc, ec, dk, icon, cids) in enumerate(ZONES):
        x0 = 0.5 + i * (zw + zg)
        _panel(ax, x0, x0 + zw, Z0, Z1, num, title, fc, ec, fs=5.8)
        ICONS[icon](ax, x0 + 2.7, Z1 - 6.5, 0.8, ec)
        _txt(ax, x0 + 5.5, Z1 - 6.5, sub, fs=4.9, color=dk, ha="left")
        if i:
            _arr(ax, (x0 - zg + 0.1, Z1 - 2.3), (x0 - 0.1, Z1 - 2.3), color=MUTED, lw=0.9, ms=5, z=9)
        ch, cgap = 7.4, 0.6
        for j, cid in enumerate(cids):
            top = Z1 - 9.2 - j * (ch + cgap)
            cx0, cw_ = x0 + 1.0, zw - 2.0
            own = cid == OWN
            _rbox(ax, (cx0, top - ch), cw_, ch, WHITE, ec=BLUE if own else ec, lw=1.3 if own else 0.8, r=0.5, z=3)
            _badge(ax, cx0 + 1.9, top - 1.95, 1.3, cid, BLUE if own else ec, fs=4.7, z=5)
            _txt(ax, cx0 + 3.7, top - 1.95, _wrap(name[cid], 16), fs=5.2, weight="bold", ha="left")
            tag = "designed here" if own else f"rank {int(rank[cid])}, {cost[cid]} cost"
            _txt(ax, cx0 + 0.9, top - 4.65, tag, fs=4.8, color=BLUE if own else MUTED, ha="left",
                 weight="bold" if own else "normal")
            for q, st in enumerate(reversed(acts[cid])):
                _badge(ax, cx0 + cw_ - 1.4 - q * 2.0, top - 4.65, 0.85, str(st), RED, fs=4.4, z=5)
            e = elements[elements.control_id == cid]
            for q, st in enumerate(e.status):
                ax.add_patch(Rectangle((cx0 + 0.9 + q * 1.13, top - 6.75), 0.95, 0.95, fc=STATUS_COLOUR[st], ec="none", zorder=5))
            _txt(ax, cx0 + cw_ - 0.7, top - 6.28, f"{int((e.status == 'required').sum())} of {len(e)} required", fs=4.8,
                 color=INK, ha="right")
    zx = {z[0]: 0.5 + i * (zw + zg) for i, z in enumerate(ZONES)}

    # what the controls do, in pictures, in the room the cards leave
    def free_mid(n_cards):
        return ((Z1 - 9.2 - n_cards * (ch + cgap)) + Z0 + 1.0) / 2

    x0, yb = zx["2"], free_mid(1)
    for dx in (3.4, 7.8, 12.2):
        _person(ax, x0 + dx, yb + 3.6, s=0.8, color=BLUE)
    _check(ax, x0 + 15.6, yb + 4.6, s=0.95, color=OK_G, lw=1.5)
    _txt(ax, x0 + zw / 2, yb + 1.7, "customers stay online", fs=4.9, color=DBLUE)
    _agent(ax, x0 + 4.4, yb - 2.9, s=0.8, color=AMBER)
    _agent(ax, x0 + 11.2, yb - 2.9, s=0.8, color=AMBER)
    ax.plot([x0 + 6.0, x0 + 9.6], [yb - 2.9, yb - 2.9], color=RED, lw=1.1, zorder=4)
    _cross(ax, x0 + 15.4, yb - 2.9, s=0.75, color=RED, lw=1.6)
    _txt(ax, x0 + zw / 2, yb - 5.9, "the linked group is blocked", fs=4.9, color=DRED)

    x0, yb = zx["4"], free_mid(1)
    _rbox(ax, (x0 + 3.6, yb - 2.3), zw - 7.2, 8.6, WHITE, ec=AMBER, lw=0.8, r=0.5, z=3)
    ax.add_patch(Rectangle((x0 + 3.6, yb + 5.2), zw - 7.2, 1.1, fc=AMBER, ec="none", zorder=4))
    for q in range(2):
        _rbox(ax, (x0 + 5.0, yb + 2.7 - q * 2.2), zw - 12.4, 1.5, "#f7f7f7", ec=DAMBER, lw=0.6, r=0.3, z=4)
    _lock(ax, x0 + zw - 5.6, yb + 2.2, s=0.85, color=DAMBER)
    _pill(ax, x0 + zw / 2, yb - 0.9, "+ second step", w=zw - 10.0, h=1.6, fc=LAMBER, ec=DAMBER, fs=4.8, color=DAMBER, lw=0.6)
    _txt(ax, x0 + zw / 2, yb - 5.0, "two-step login on every\nadministrator panel", fs=4.9, color=DAMBER)

    x0, yb = zx["5"], free_mid(1)
    _database(ax, x0 + 5.0, yb + 3.5, 1.5, PURPLE)
    _key(ax, x0 + 5.2, yb + 3.1, s=0.75, color=DPURPLE, z=9)
    _page(ax, x0 + 13.4, yb + 3.5, w=3.6, h=4.6, ec=SLATE, lines=4)
    _cross(ax, x0 + 13.4, yb + 3.3, s=1.0, color=RED, lw=1.6)
    _txt(ax, x0 + 5.0, yb - 0.7, "kept apart", fs=4.8, color=DPURPLE)
    _txt(ax, x0 + 13.4, yb - 0.7, "website file", fs=4.8, color=DSLATE)
    _txt(ax, x0 + zw / 2, yb - 5.0, "no database passwords or keys\nin files the website can read", fs=4.9, color=DPURPLE)

    x0, yc = zx["6"], free_mid(2)
    _server(ax, x0 + 3.4, yc + 1.2, 0.75, CYAN)
    _arr(ax, (x0 + 5.8, yc + 1.2), (x0 + 11.8, yc + 1.2), color=RED, lw=1.0, ms=5)
    _cross(ax, x0 + 8.6, yc + 1.2, s=0.75, color=RED, lw=1.6)
    _bank(ax, x0 + 14.6, yc + 1.1, s=1.0, color=SLATE)
    _txt(ax, x0 + zw / 2, yc - 2.2, "no direct path from the web tier", fs=4.8, color=DSLATE)

    # ---- 7: what it adds up to
    B1, B0 = Z0 - 0.9, Z0 - 0.9 - 6.4
    _panel(ax, 0.5, 99.5, B0, B1, "7", "Together", LGREEN, GREEN, fs=6.0)
    tiles = ((f"{facts['stages_with_a_control']} of {facts['stages']}", "reported stages have\nat least one control"),
             (f"{facts['stages_by_first_low_cost']} of {facts['stages']}", f"stages covered by the first\n"
              f"{len(facts['first_low_cost'])} controls, all low cost"),
             (f"{facts['elements_required']} of {facts['elements']}", "control elements already\nrequired by the rulebooks"))
    bx, bw = 17.0, 26.6
    for i, (big, small) in enumerate(tiles):
        x = bx + i * (bw + 1.0)
        _rbox(ax, (x, B0 + 0.8), bw, B1 - B0 - 1.6, WHITE, ec=GREEN, lw=0.7, r=0.5, z=3)
        _txt(ax, x + 5.2, (B0 + B1) / 2, big, fs=7.6, color=DGREEN, weight="bold")
        _txt(ax, x + 10.4, (B0 + B1) / 2, small, fs=4.9, color=INK, ha="left")

    _keyrow(ax, ((2.0, RED, "reported attack stage"), (22.0, BLUE, "control designed in this paper"),
                 (49.5, DBLUE, "element required by the rulebooks"), (78.0, MBLUE, "partly"),
                 (87.0, AMBER, "in neither")), y=2.0, fs=4.8)
    return _finish(fig, ax, out_dir, "fig2_framework")


# ---------------------------------------------------------------- Fig. 5: from a recorded log to a test of the rule
def fig_replay(report, out_dir, pairs=25, fives=8):
    """`report` is reports/06_robustness.json; `pairs` and `fives` are the cooperating groups added to each day."""
    rl = report["recorded_log"]
    days = len(rl["days_replayed"])
    per = rl["per_day"]
    fig, ax, ymax = _canvas(2.62)
    T0, T1 = 4.5, ymax - 0.5
    g = 1.5
    w = (99 - 4 * g) / 5
    X = [0.5 + i * (w + g) for i in range(5)]
    heads = (("1", "Recorded log", LSLATE, SLATE), ("2", "Sessions", LBLUE, BLUE), ("3", "Markers added", LCYAN, CYAN),
             ("4", "Groups added", LAMBER, AMBER), ("5", "Counted each day", LGREEN, GREEN))
    for x0, (num, title, fc, ec) in zip(X, heads):
        _panel(ax, x0, x0 + w, T0, T1, num, title, fc, ec, fs=5.8)
    for x0 in X[:-1]:
        _arr(ax, (x0 + w + 0.1, T1 - 2.3), (x0 + w + g - 0.1, T1 - 2.3), color=INK, lw=1.0, ms=5, z=9)
    top = T1 - 7.6

    def big(x, y, value, what, colour):
        _txt(ax, x, y, value, fs=6.6, color=colour, weight="bold")
        _txt(ax, x, y - 2.3, what, fs=4.8, color=INK)

    # 1: the log
    x0, cx = X[0], X[0] + w / 2
    _page(ax, cx, top - 0.3, w=4.4, h=5.2, ec=SLATE, lines=6)
    big(cx, top - 6.0, f"{rl['lines'] / 1e6:.1f} million", "requests", DSLATE)
    big(cx, top - 12.0, f"{days} days", "of a public online-store log", DSLATE)
    _txt(ax, cx, T0 + 3.0, "addresses are replaced by\ncounters as the log is read", fs=4.8, color=DSLATE, style="italic")

    # 2: sessions
    x0, cx = X[1], X[1] + w / 2
    for dx in (-4.6, 0.0, 4.6):
        _person(ax, cx + dx, top - 0.9, s=0.75, color=BLUE)
    big(cx, top - 6.0, f"{rl['sessions']:,}", "sessions", DBLUE)
    big(cx, top - 12.0, f"{round(per['share_of_browser_sessions_on_a_shared_address'] * 100):d} in 100",
        "browser sessions share\nan address with another device", DBLUE)
    _txt(ax, cx, T0 + 3.0, f"one device: address and browser\nstring; new session after "
         f"{rl['session_gap_seconds'] // 60} min", fs=4.8, color=DBLUE, style="italic")

    # 3: markers added under assumptions chosen against the rule
    x0 = X[2]
    _txt(ax, x0 + w / 2, top + 0.9, "assumed, against the rule:", fs=4.9, color=DCYAN, weight="bold")
    lines = (f"every session is served\n{rl['markers_per_session']} markers",
             f"every 'not found' request\ncounts as a guess ({rl['answered_404']:,})",
             "automated clients read\ntheir own markers",
             "search crawlers allowed\nby name")
    for i, t in enumerate(lines):
        yy = top - 2.6 - 4.55 * i
        _token(ax, x0 + 2.5, yy, "m", w=2.4, h=1.7, fs=4.6)
        _txt(ax, x0 + 4.4, yy, t, fs=4.8, color=INK, ha="left")

    # 4: cooperating groups added
    x0, cx = X[3], X[3] + w / 2
    _agent(ax, cx - 3.4, top - 0.6, s=0.8, color=AMBER)
    _agent(ax, cx + 3.4, top - 0.6, s=0.8, color=AMBER)
    ax.plot([cx - 1.8, cx + 1.8], [top - 0.6, top - 0.6], color=DAMBER, lw=1.1, zorder=4)
    big(cx, top - 6.0, f"{pairs} pairs", "of cooperating sessions", DAMBER)
    big(cx, top - 12.0, f"{fives} groups of five", "one reader, four that reuse", DAMBER)
    _txt(ax, cx, T0 + 3.0, "added to every day, each\nsession on a fresh address", fs=4.8, color=DAMBER, style="italic")

    # 5: what is counted
    x0 = X[4]
    outs = ("added groups found", "false links, against\nthe bound of (7)", "recorded sessions\nblocked")
    for i, t in enumerate(outs):
        yy = top - 0.4 - 4.5 * i
        _check(ax, x0 + 2.4, yy, s=0.9, color=OK_G, lw=1.4)
        _txt(ax, x0 + 4.4, yy, t, fs=4.9, color=INK, ha="left")
    _txt(ax, x0 + w / 2, T0 + 4.4, "for marked breadcrumbs,\nshared-address linking and\nsimilarity linking", fs=4.8,
         color=DGREEN, style="italic")

    _keyrow(ax, ((2.5, SLATE, "the recorded log"), (20.5, BLUE, "sessions built from it"), (42.0, CYAN, "assumed, against the rule"),
                 (66.0, AMBER, "added by the replay"), (86.5, GREEN, "measured")), y=2.0, fs=4.8)
    return _finish(fig, ax, out_dir, "fig5_replay")


def make_all(out_dir, claims, stages, controls, elements, ranking, report, pairs=25, fives=8) -> list:
    paths = (fig_timeline(claims, out_dir) + fig_framework(stages, controls, elements, ranking, out_dir)
             + fig_mechanism(out_dir) + fig_replay(report, out_dir, pairs=pairs, fives=fives))
    bad = {k: v for k, v in OVERLAPS.items() if v}
    if bad:
        raise AssertionError(f"overlapping labels: {bad}")
    return paths
