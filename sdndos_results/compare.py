"""
Compares runs of one scenario against different switches. To rebuild a comparison directory:
    python3 -m sdndos_results.compare runs/<timestamp>-<scenario>
"""

import argparse
import json
import math
from pathlib import Path

from matplotlib.ticker import MaxNLocator
from rich import box
from rich.console import Group
from rich.table import Table
from rich.text import Text

from sdndos_results.live import console, wait_for_key
from sdndos_results.metrics import BIN_SECONDS, inbound_pps, server_bins
from sdndos_results.plots import GRID, INK, INK_2, OTHER, SERIES, SHADE, plt
from sdndos_results.reader import load_run

SMOOTHING_BINS = 5
OVERLAY_MAX = 4
BACKDROP = "#d9d9d9"


def find_runs(group_dir: Path) -> list[Path]:
    """Run directories in a comparison, in the order they ran."""
    runs = [d for d in group_dir.iterdir() if (d / "metrics.json").exists() and (d / "run.json").exists()]
    return sorted(runs, key=lambda d: json.loads((d / "run.json").read_text()).get("start") or 0)


def _pooled(stats: list[dict | None], key: str) -> float | None:
    """Request-weighted average of key over several servers' span stats."""
    pairs = [(s[key], s["requests"]) for s in stats if s and s.get(key) is not None and s["requests"]]
    total = sum(n for _, n in pairs)
    return sum(v * n for v, n in pairs) / total if total else None


def _median(values: list[float]) -> float | None:
    values = sorted(values)
    if not values:
        return None
    mid = len(values) // 2
    return values[mid] if len(values) % 2 else (values[mid - 1] + values[mid]) / 2


def attack_label(r: dict) -> str:
    who = r["hosts"][0] if len(r["hosts"]) == 1 else f"{len(r['hosts'])} hosts"
    return f"{r['kind'].upper()}{' spoofed' if r['spoof'] else ''} {who} → {r['target']}"


def summarize(metrics: dict) -> dict:
    """The numbers a comparison looks at, from one run's metrics.json."""
    servers = metrics["servers"]
    attacked = [s for s in servers.values() if s["attacked"]]
    others = [s for s in servers.values() if not s["attacked"]]
    started = [a for a in metrics["attacks"] if a["start"] is not None]
    c = metrics["classification"]
    controller = metrics.get("controller") or {}
    return {
        "switch": controller.get("switch"),
        "detector": controller.get("detector"),
        "mitigator": controller.get("mitigator"),
        "run": metrics["run"],
        "interrupted": metrics.get("interrupted", False),
        "attacked_success_baseline": _pooled([s["baseline"] for s in attacked], "success_rate"),
        "attacked_success_during": _pooled([s["during_attack"] for s in attacked], "success_rate"),
        "attacked_p50_during_ms": _median([s["during_attack"]["p50_ms"] for s in attacked
                                           if s["during_attack"] and s["during_attack"]["p50_ms"] is not None]),
        "other_success_during": _pooled([s["during_attack"] for s in others], "success_rate"),
        "attacks": len(started),
        "detected": sum(a["detected"] for a in started),
        "mitigated": sum(a["mitigated"] for a in started),
        "median_time_to_detect": _median([a["time_to_detect"] for a in started if a["detected"]]),
        "median_time_to_mitigate": _median([a["time_to_mitigate"] for a in started if a["mitigated"]]),
        "never_degraded_or_recovered": sum(a["time_to_recover"] is not None for a in started),
        "benign_hosts": c["benign_hosts"],
        "benign_hosts_mitigated": len(c["benign_hosts_mitigated"]),
        "false_positive_rate": c["false_positive_rate"],
        "attacker_hosts": c["attacker_hosts"],
        "attackers_never_mitigated": len(c["attackers_never_mitigated"]),
        "false_negative_rate": c["false_negative_rate"],
        "false_alerts": c["false_alerts"],
    }


def build_comparison(group_dir: str | Path, run_dirs: list[Path] | None = None) -> tuple[dict, list[Path]]:
    """Write comparison.json and the comparison figures for the runs in group_dir."""
    group_dir = Path(group_dir)
    run_dirs = run_dirs if run_dirs is not None else find_runs(group_dir)
    run_dirs = [d for d in run_dirs if (d / "metrics.json").exists()]
    if not run_dirs:
        raise ValueError(f"No finished runs in {group_dir}")
    all_metrics = [json.loads((d / "metrics.json").read_text()) for d in run_dirs]
    names = [d.name for d in run_dirs]

    attacks = []
    for i, first in enumerate(all_metrics[0]["attacks"]):
        per_switch = {}
        for name, m in zip(names, all_metrics):
            r = m["attacks"][i] if i < len(m["attacks"]) else None
            if r is not None:
                per_switch[name] = {k: r[k] for k in ("detected", "time_to_detect", "mitigated", "time_to_mitigate",
                                                      "degraded", "time_to_recover", "packets_sent")}
        attacks.append({"attack": attack_label(first), "start": first["start"], "switches": per_switch})

    comparison = {
        "scenario": all_metrics[0]["scenario"],
        "switches": {name: summarize(m) for name, m in zip(names, all_metrics)},
        "attacks": attacks,
    }
    (group_dir / "comparison.json").write_text(json.dumps(comparison, indent=2))
    written = [group_dir / "comparison.json"]
    written += make_comparison_figures(group_dir, run_dirs, comparison)
    return comparison, written


def _colors(names: list[str]) -> dict[str, str]:
    """Fixed palette order by run order; past the palette, switches share the neutral gray."""
    return {name: SERIES[i] if i < len(SERIES) else OTHER for i, name in enumerate(names)}


def _attacked_series(run_dir: Path):
    """Pooled success rate (%) of, and packets/s delivered to, the attacked servers."""
    data = load_run(run_dir)
    bins = server_bins(data)
    targets = sorted({a.target for a in data.attacks}) or data.servers
    targets = [s for s in targets if s in bins]
    count = min(len(bins[s]) for s in targets) if targets else 0
    t, success = [], []
    for i in range(count):
        window = range(max(0, i - SMOOTHING_BINS + 1), i + 1)
        sent = sum(bins[s][j].sent for s in targets for j in window)
        ok = sum(bins[s][j].ok for s in targets for j in window)
        t.append((i + 1) * BIN_SECONDS)
        success.append(100 * ok / sent if sent else math.nan)
    delivered: dict[int, float] = {}
    rates = inbound_pps(data)
    for server in targets:
        for when, pps in rates.get(server, []):
            delivered[int(when)] = delivered.get(int(when), 0.0) + pps
    pps_t = sorted(delivered)
    spans = [(a.start, a.end or data.duration) for a in data.attacks if a.start is not None]
    return {"t": t, "success": success, "pps_t": [x + 0.5 for x in pps_t],
            "pps": [delivered[x] if delivered[x] > 0 else math.nan for x in pps_t],
            "spans": spans, "targets": targets, "duration": data.duration}


TIMELINE_PANELS = [
    ("success", "Successful requests (%)", "Request success rate on {who} ({window} s window)"),
    ("pps", "Packets/s", "Packets/s delivered to {who}"),
]


def _timeline_axes(ax, key: str, spans: list, duration: float):
    for lo, hi in spans:
        ax.axvspan(lo, hi, color=SHADE, zorder=0, lw=0)
    if key == "success":
        ax.set_ylim(-3, 103)
    else:
        ax.set_yscale("log")
    ax.set_xlim(0, duration)


def _xy(s: dict, key: str):
    return (s["t"], s["success"]) if key == "success" else (s["pps_t"], s["pps"])


def make_comparison_figures(group_dir: Path, run_dirs: list[Path], comparison: dict) -> list[Path]:
    names = [d.name for d in run_dirs]
    colors = _colors(names)
    scenario = comparison["scenario"]
    written = []

    series = {d.name: _attacked_series(d) for d in run_dirs}
    first = next(iter(series.values()))
    who = ", ".join(first["targets"])
    duration = max(s["duration"] for s in series.values())
    if len(names) <= OVERLAY_MAX:
        fig, axes = plt.subplots(2, 1, figsize=(9, 6), sharex=True, layout="constrained")
        for ax, (key, ylabel, title) in zip(axes, TIMELINE_PANELS):
            _timeline_axes(ax, key, first["spans"], duration)
            for name, s in series.items():
                ax.plot(*_xy(s, key), color=colors[name], lw=1.6, label=name, solid_capstyle="round", zorder=2)
            ax.set_ylabel(ylabel)
            ax.set_title(title.format(who=who, window=SMOOTHING_BINS), pad=4)
        axes[0].legend(loc="upper left", bbox_to_anchor=(1.02, 1.0), borderaxespad=0)
        axes[-1].set_xlabel("Seconds since scenario start (shaded: attacks)")
    else:
        fig, axes = plt.subplots(len(names), 2, figsize=(10, 1.5 * len(names) + 1), sharex=True, squeeze=False,
                                 layout="constrained")
        for row, name in enumerate(names):
            for col, (key, ylabel, title) in enumerate(TIMELINE_PANELS):
                ax = axes[row][col]
                _timeline_axes(ax, key, first["spans"], duration)
                for other, s in series.items():
                    if other != name:
                        ax.plot(*_xy(s, key), color=BACKDROP, lw=1.0, zorder=1)
                ax.plot(*_xy(series[name], key), color=colors[name] if colors[name] != OTHER else SERIES[0],
                        lw=1.6, solid_capstyle="round", zorder=2)
                if row == 0:
                    ax.set_title(title.format(who=who, window=SMOOTHING_BINS), pad=4)
                if col == 0:
                    ax.set_ylabel(name, rotation=0, ha="right", va="center", color=INK)
        for ax in axes[-1]:
            ax.set_xlabel("Seconds since scenario start (shaded: attacks)")
    fig.suptitle(f"{scenario} · {len(names)} switches · {group_dir.name}", fontsize=8, color=INK_2, x=0.01, ha="left")
    path = group_dir / "comparison_timeline.png"
    fig.savefig(path)
    plt.close(fig)
    written.append(path)

    summaries = comparison["switches"]
    panels = [
        ("Success on attacked servers\nduring attacks", "%", lambda s: _scale(s["attacked_success_during"], 100), 100),
        ("Time to mitigate\n(median over attacks)", "s", lambda s: s["median_time_to_mitigate"], None),
        ("Benign hosts blocked\nor rate limited", "", lambda s: s["benign_hosts_mitigated"], None),
    ]
    fig, axes = plt.subplots(1, len(panels), figsize=(10, 0.5 * len(names) + 1.6), sharey=True, layout="constrained")
    y = list(range(len(names)))[::-1]
    for ax, (title, unit, value, top) in zip(axes, panels):
        values = [value(summaries[n]) for n in names]
        known = [v for v in values if v is not None]
        span = top or (max(known) if known and max(known) > 0 else 1)
        for yi, name, v in zip(y, names, values):
            if v is None:
                ax.text(0, yi, " never" if "mitigate" in title else " –", va="center", ha="left", fontsize=8,
                        color=INK_2)
                continue
            ax.barh(yi, v, height=0.6, color=colors[name], zorder=2)
            ax.text(v + span * 0.02, yi, f"{v:.0f}{unit}" if unit == "%" else f"{v:.1f}{unit}" if unit else f"{v:g}",
                    va="center", ha="left", fontsize=8, color=INK)
        ax.set_xlim(0, span * 1.18)
        if not unit:
            ax.xaxis.set_major_locator(MaxNLocator(integer=True))
        ax.set_title(title, pad=4, fontsize=9)
        ax.grid(axis="x", color=GRID, lw=0.6)
        ax.grid(axis="y", visible=False)
        ax.tick_params(axis="y", length=0)
    axes[0].set_yticks(y, names)
    fig.suptitle(f"{scenario} · {group_dir.name}", fontsize=8, color=INK_2, x=0.01, ha="left")
    path = group_dir / "comparison_summary.png"
    fig.savefig(path)
    plt.close(fig)
    written.append(path)
    return written


def _scale(v, factor):
    return None if v is None else v * factor


def _pct(v, sign: bool = True):
    return "–" if v is None else f"{100 * v:.0f}{'%' if sign else ''}"


def _secs(v):
    return "–" if v is None else f"{v:.1f}s"


def comparison_table(comparison: dict, group_dir: Path | None, prompt: bool = True) -> Group:
    """Console view of comparison.json, one row per switch."""
    switches = comparison["switches"]
    title = Text.assemble((comparison["scenario"], "bold"), ("  ·  ", "dim"),
                          (f"{len(switches)} switches compared", ""))

    table = Table(title="switches", title_justify="left", title_style="bold", box=box.SIMPLE_HEAD, pad_edge=False)
    table.add_column("switch", min_width=10, overflow="fold")
    for col in ["attacked\nsuccess", "others", "detect", "mitigate", "benign\nhit", "missed", "false\nalerts"]:
        table.add_column(col, justify="right", no_wrap=True)
    for name, s in switches.items():
        n = s["attacks"]
        label = Text(name, style="bold")
        if s["interrupted"]:
            label.append(" (interrupted)", style="yellow")
        table.add_row(
            label,
            f"{_pct(s['attacked_success_baseline'], sign=False)}→{_pct(s['attacked_success_during'])}",
            _pct(s["other_success_during"]),
            _caught(s["detected"], n, s["median_time_to_detect"]),
            _caught(s["mitigated"], n, s["median_time_to_mitigate"]),
            _count(s["benign_hosts_mitigated"], s["benign_hosts"], bad_if_any=True),
            _count(s["attackers_never_mitigated"], s["attacker_hosts"], bad_if_any=True),
            Text(str(s["false_alerts"]), style="red" if s["false_alerts"] else ""),
        )
    notes = Text(style="dim")
    notes.append("attacked success: before → during attacks; others: unattacked servers during attacks.\n"
                 "detect/mitigate: attacks caught, median seconds after the attack started.\n"
                 "benign hit: benign hosts blocked or limited; missed: attackers never blocked or limited.\n")
    for name, s in switches.items():
        notes.append(f"{name}: ", style="bold dim")
        notes.append(f"{s['detector']} → {s['mitigator']}\n")
    parts: list = [title, table, notes]

    if len(comparison["attacks"]) > 1:
        per_attack = Table(title="time to mitigate each attack (seconds after it started)", title_justify="left",
                           title_style="bold", box=box.SIMPLE_HEAD)
        per_attack.add_column("switch", no_wrap=True)
        for a in comparison["attacks"]:
            per_attack.add_column(a["attack"].replace(" → ", "\n→ ", 1), justify="right")
        for name in switches:
            cells = []
            for a in comparison["attacks"]:
                r = a["switches"].get(name)
                if r is None or a["start"] is None:
                    cells.append("–")
                elif r["mitigated"]:
                    cells.append(_secs(r["time_to_mitigate"]))
                else:
                    cells.append(Text("✗ never", style="red"))
            per_attack.add_row(name, *cells)
        parts.append(per_attack)

    footer = Text()
    if group_dir is not None:
        footer.append(f"comparison.json and figures in {group_dir}\n", style="dim")
    if prompt:
        footer.append("press any key to continue", style="bold")
    parts.append(footer)
    return Group(*parts)


def _caught(n: int, total: int, median: float | None) -> Text:
    if not total:
        return Text("–")
    text = Text(f"{n}/{total}", style="red" if n < total else "")
    if n:
        text.append(f" {_secs(median)}")
    return text


def _count(n: int, total: int, bad_if_any: bool) -> Text:
    return Text(f"{n}/{total}", style="red" if bad_if_any and n else "")


def finish_comparison(group_dir: Path, run_dirs: list[Path], interactive: bool) -> None:
    """Build the comparison and show it, like finish_run does for one run."""
    out = console()
    try:
        with out.status("Comparing switches..."):
            comparison, _ = build_comparison(group_dir, run_dirs)
    except Exception as e:
        out.print(f"*** Couldn't build the comparison for {group_dir}: {e!r}")
        out.print(f"*** Retry with: python -m sdndos_results.compare {group_dir}")
        return
    out.print()
    out.print(comparison_table(comparison, group_dir, prompt=interactive))
    if interactive:
        wait_for_key()


def main():
    parser = argparse.ArgumentParser(description="Rebuild the switch comparison for a scenario's runs")
    parser.add_argument("group_dir", help="A runs/<timestamp>-<scenario> directory holding one run per switch")
    parser.add_argument("--no-wait", action="store_true", help="Don't wait for a key after the table")
    args = parser.parse_args()
    group_dir = Path(args.group_dir)
    comparison, written = build_comparison(group_dir)
    out = console()
    out.print(comparison_table(comparison, group_dir, prompt=not args.no_wait))
    for path in written:
        out.print(f"  wrote {path}", style="dim")
    if not args.no_wait:
        wait_for_key()


if __name__ == "__main__":
    main()
