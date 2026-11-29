"""
Matplotlib
    - Latency (median request latency over time, by server)
    - Success (successful requests over time, by server)
    - Goodput (successful requests per second per server over time (5 second average))
    - Inbound (packets per second the switch deliverd to each server in log scale)
    - Overview (all four of the above on the same time axis)
"""

import csv
import math
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.transforms import blended_transform_factory  # noqa: E402

from sdndos_results.metrics import BIN_SECONDS, inbound_pps, server_bins  # noqa: E402
from sdndos_results.reader import RunData  # noqa: E402

SERIES = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2", "#ec4647"]
OTHER = "#9c9c9c"
INK = "#191919"
INK_2 = "#666666"
GRID = "#e7e7e7"
AXIS = "#c2c2c2"
SHADE = "#efefef"

plt.rcParams.update({
    "font.family": "sans-serif",
    "font.size": 9,
    "axes.edgecolor": AXIS,
    "axes.labelcolor": INK_2,
    "axes.titlecolor": INK,
    "axes.titlesize": 10,
    "axes.titleweight": "bold",
    "axes.titlelocation": "left",
    "axes.spines.top": False,
    "axes.spines.right": False,
    "axes.grid": True,
    "axes.grid.axis": "y",
    "grid.color": GRID,
    "grid.linewidth": 0.6,
    "xtick.color": INK_2,
    "ytick.color": INK_2,
    "legend.frameon": False,
    "legend.fontsize": 8,
    "savefig.dpi": 200,
    "savefig.facecolor": "white",
})

MITIGATION_WORDS = {"block": "blocked", "limit": "rate limited"}
GOODPUT_SMOOTHING = 5
LABEL_GAP = 0.07
ATTACK_ROW = 0.085


def _groups(data: RunData) -> list[tuple[str, list[str], str]]:
    servers = data.servers
    if len(servers) <= len(SERIES):
        return [(s, [s], SERIES[i]) for i, s in enumerate(servers)]
    attacked = sorted({a.target for a in data.attacks}, key=servers.index)[: len(SERIES) - 1]
    rest = [s for s in servers if s not in attacked]
    return [(s, [s], SERIES[i]) for i, s in enumerate(attacked)] + [("other servers", rest, OTHER)]


def _annotate(ax, data: RunData, metrics: dict, label: bool):
    rules = [e for e in data.events if e["event"] == "rule_installed"]
    started = [(a, r) for a, r in zip(data.attacks, metrics["attacks"]) if a.start is not None]
    for attack, _ in started:
        ax.axvspan(attack.start, attack.end or data.duration, color=SHADE, zorder=0, lw=0)
    if label and started:
        _make_headroom(ax, len(started) * ATTACK_ROW + 0.06)
    xy = blended_transform_factory(ax.transData, ax.transAxes)

    for row, (attack, result) in enumerate(started):
        y = 1 - 0.06 - row * ATTACK_ROW
        mitigated_at = result["start"] + result["time_to_mitigate"] if result["mitigated"] else None
        if mitigated_at is not None:
            ax.plot([mitigated_at, mitigated_at], [0, y if label else 1], transform=xy, color=INK_2, lw=0.8,
                    zorder=1)
        if not label:
            continue
        ax.plot([attack.start, attack.end or data.duration], [y, y], transform=xy, color=INK_2, lw=2.5,
                solid_capstyle="butt", zorder=3)
        who = attack.hosts[0] if len(attack.hosts) == 1 else f"{len(attack.hosts)} hosts"
        spoof = " spoofed" if attack.spoof else ""
        text = f"{attack.kind.upper()}{spoof} {who}→{attack.target}"
        if mitigated_at is not None:
            rule = next((e["rule"] for e in rules if abs(e["t"] - mitigated_at) < 1e-6), None)
            word = MITIGATION_WORDS.get(rule["kind"], rule["kind"]) if rule else "mitigated"
            text += f", {word} after {result['time_to_mitigate']:.1f}s"
            ax.plot(mitigated_at, y, "o", transform=xy, color=INK, ms=3.5, zorder=4)
        else:
            text += ", never mitigated"
        ax.text(attack.start, y + 0.012, text, transform=xy, va="bottom", ha="left", fontsize=7, color=INK,
                zorder=4)


def _make_headroom(ax, fraction: float):
    lo, hi = ax.get_ylim()
    if ax.get_yscale() == "log":
        lo_l, hi_l = math.log10(lo), math.log10(hi)
        ax.set_ylim(lo, 10 ** (hi_l + (hi_l - lo_l) * fraction / (1 - fraction)))
    else:
        ax.set_ylim(lo, hi + (hi - lo) * fraction / (1 - fraction))


def _series(data: RunData):
    bins = server_bins(data)
    inbound = inbound_pps(data)
    out = {}
    for label, members, color in _groups(data):
        t = [b.t + BIN_SECONDS / 2 for b in bins[members[0]]]
        sent = [sum(bins[s][i].sent for s in members) for i in range(len(t))]
        ok = [sum(bins[s][i].ok for s in members) for i in range(len(t))]
        lat = [_median_of([bins[s][i].p50_ms for s in members]) for i in range(len(t))]
        success = [100 * o / n if n else math.nan for o, n in zip(ok, sent)]
        goodput = _windowed_goodput(sent, ok, GOODPUT_SMOOTHING, len(members))
        pps_t, pps = _merge_rates([inbound[s] for s in members])
        out[label] = {"color": color, "members": members, "t": t, "sent": sent, "ok": ok,
                      "latency": lat, "success": success, "goodput": goodput, "pps_t": pps_t, "pps": pps}
    return out


def _windowed_goodput(sent: list[int], ok: list[int], window: int, servers: int) -> list[float]:
    busy = [i for i, n in enumerate(sent) if n > 0]
    out = [math.nan] * len(sent)
    if not busy:
        return out
    for i in range(busy[0], busy[-1] + 1):
        active = [j for j in range(max(0, i - window + 1), i + 1) if sent[j] > 0]
        if active:
            out[i] = sum(ok[j] for j in active) / (len(active) * BIN_SECONDS * servers)
    return out


def _median_of(values):
    values = sorted(v for v in values if v is not None)
    return values[len(values) // 2] if values else math.nan


def _merge_rates(series_list):
    buckets: dict[int, list[float]] = {}
    for series in series_list:
        for t, rate in series:
            buckets.setdefault(int(t), []).append(rate)
    keys = sorted(buckets)
    return [k + 0.5 for k in keys], [sum(buckets[k]) / len(buckets[k]) for k in keys]


def _direct_labels(ax, ends: list[tuple[str, str, float, float]]):
    if not ends:
        return
    to_axes = ax.transAxes.inverted()
    placed = []
    for label, color, x, y in ends:
        ax.plot(x, y, "o", color=color, ms=3, zorder=3)
        placed.append([label, to_axes.transform(ax.transData.transform((x, y)))[1]])
    placed.sort(key=lambda p: p[1])
    for i in range(1, len(placed)):
        placed[i][1] = max(placed[i][1], placed[i - 1][1] + LABEL_GAP)
    overflow = placed[-1][1] - 1.0
    if overflow > 0:
        for p in placed:
            p[1] -= overflow
    for label, y in placed:
        ax.text(1.005, y, label, transform=ax.transAxes, va="center", ha="left", fontsize=7, color=INK)


def _last_point(x, y):
    points = [(a, b) for a, b in zip(x, y) if b is not None and not (isinstance(b, float) and math.isnan(b))]
    return points[-1] if points else None


def _draw(ax, data, metrics, series, key, ylabel, log=False, ylim=None, label_events=True):
    ends = []
    for label, s in series.items():
        x, y = (s["pps_t"], s["pps"]) if key == "pps" else (s["t"], s[key])
        if log:
            y = [v if v and v > 0 else math.nan for v in y]
        ax.plot(x, y, color=s["color"], lw=1.6, label=label, solid_capstyle="round", zorder=2)
        last = _last_point(x, y)
        if last is not None:
            ends.append((label, s["color"], *last))
    if log:
        ax.set_yscale("log")
    if ylim:
        ax.set_ylim(*ylim)
    ax.set_xlim(0, data.duration)
    ax.set_ylabel(ylabel)
    if not ends:
        ax.text(0.5, 0.5, "no data recorded for this run", transform=ax.transAxes, ha="center", va="center",
                color=INK_2, fontsize=8)
    _annotate(ax, data, metrics, label_events)
    if len(series) > 1:
        ax.legend(loc="upper left", bbox_to_anchor=(1.04, 1.0), borderaxespad=0)
    if len(series) <= 4:
        _direct_labels(ax, ends)


PANELS = [
    ("latency", "latency", "Median latency (ms)", "Request latency", True, None),
    ("success", "success", "Successful requests (%)", "Request success rate", False, (-3, 103)),
    ("goodput", "goodput", "Successful requests/s", "Goodput (5 s average)", False, (0, None)),
    ("inbound", "pps", "Packets/s to server", "Traffic delivered to each server", True, None),
]


def _subtitle(data: RunData) -> str:
    controller = data.run.get("controller") or {}
    protection = f"{controller.get('detector', '?')} → {controller.get('mitigator', '?')}"
    return f"{data.scenario['name']} · {controller.get('switch', 'switch')} ({protection}) · {data.dir.name}"


def make_figures(data: RunData, metrics: dict) -> list[Path]:
    out_dir = data.dir / "figures"
    out_dir.mkdir(exist_ok=True)
    series = _series(data)
    written = []

    for name, key, ylabel, title, log, ylim in PANELS:
        fig, ax = plt.subplots(figsize=(9, 3.2), layout="constrained")
        _draw(ax, data, metrics, series, key, ylabel, log, ylim)
        ax.set_title(f"{title}\n", pad=6)
        ax.text(0, 1.01, _subtitle(data), transform=ax.transAxes, fontsize=7, color=INK_2, va="bottom")
        ax.set_xlabel("Seconds since scenario start")
        path = out_dir / f"{name}.png"
        fig.savefig(path)
        plt.close(fig)
        written.append(path)

    fig, axes = plt.subplots(len(PANELS), 1, figsize=(9, 10), sharex=True, layout="constrained")
    for i, (ax, (_, key, ylabel, title, log, ylim)) in enumerate(zip(axes, PANELS)):
        _draw(ax, data, metrics, series, key, ylabel, log, ylim, label_events=(i == 0))
        ax.set_title(title, pad=4)
    axes[-1].set_xlabel("Seconds since scenario start")
    fig.suptitle(_subtitle(data), fontsize=8, color=INK_2, x=0.01, ha="left")
    path = out_dir / "overview.png"
    fig.savefig(path)
    plt.close(fig)
    written.append(path)

    path = out_dir / "series.csv"
    with open(path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["t", "series", "requests", "successful", "success_pct", "p50_latency_ms",
                         "goodput_rps", "inbound_pps"])
        for label, s in series.items():
            pps = dict(zip((int(t) for t in s["pps_t"]), s["pps"]))
            for i, t in enumerate(s["t"]):
                writer.writerow([f"{t:.1f}", label, s["sent"][i], s["ok"][i], _fmt(s["success"][i]),
                                 _fmt(s["latency"][i]), _fmt(s["goodput"][i]), _fmt(pps.get(int(t)))])
    written.append(path)
    return written


def _fmt(v):
    return "" if v is None or (isinstance(v, float) and math.isnan(v)) else f"{v:.3f}"
