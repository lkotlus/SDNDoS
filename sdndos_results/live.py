"""
TUI for scenario runs!
"""

import math
import os
import sys
import time
from collections import deque
from pathlib import Path

from rich import box
from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from sdndos_results.reader import JsonlTail

BLOCKS = "▁▂▃▄▅▆▇█"
HISTORY_SECONDS = 30
RECENT_SECONDS = 5
TIMELINE_WIDTH = 44
EVENT_LINES = 7


def sparkline(values: list[float | None], lo: float, hi: float, log: bool = False, good_high: bool = True) -> Text:
    """
    One block character per value, height = value. Also tinted green/yellow/red by how healthy
    the value is, but the height carries the value so it never relies on color alone.
    """
    text = Text()
    for v in values:
        if v is None or (isinstance(v, float) and math.isnan(v)):
            text.append("·", style="dim")
            continue
        if log:
            v, lo_, hi_ = math.log10(max(v, lo)), math.log10(lo), math.log10(hi)
        else:
            lo_, hi_ = lo, hi
        frac = min(max((v - lo_) / (hi_ - lo_), 0.0), 1.0) if hi_ > lo_ else 0.0
        health = frac if good_high else 1 - frac
        style = "green" if health >= 0.8 else "yellow" if health >= 0.4 else "red"
        text.append(BLOCKS[round(frac * (len(BLOCKS) - 1))], style=style)
    return text


class LiveView:
    def __init__(self, run_dir: Path, scenario, hosts: dict[str, str], servers: list[str], start_at: float,
                 end_at: float, events_path: Path | None, events_offset: int, controller: dict | None,
                 switch_file: str | None):
        self.run_dir = run_dir
        self.scenario = scenario
        self.hosts = hosts
        self.ip_to_host = {ip: h for h, ip in hosts.items()}
        self.servers = servers
        self.start_at = start_at
        self.end_at = end_at
        self.controller = controller or {}
        self.switch_file = switch_file

        self.traffic_tails: dict[Path, JsonlTail] = {}
        self.attack_tails: dict[Path, JsonlTail] = {}
        self.ports_tail = JsonlTail(run_dir / "switch" / "ports.jsonl")
        self.events_tail = JsonlTail(events_path, events_offset) if events_path else None

        self.bins: dict[str, dict[int, list]] = {s: {} for s in servers}
        self.port_last: dict[str, dict] = {}
        self.pps: dict[str, float] = {}
        self.events: deque = deque(maxlen=EVENT_LINES)
        self.attack_state: dict[str, dict] = {}

    def _discover(self, folder: str, tails: dict):
        for path in (self.run_dir / folder).glob("*.jsonl"):
            if path not in tails:
                tails[path] = JsonlTail(path)

    def update(self):
        """Pull in whatever the logs gained since the last update."""
        self._discover("traffic", self.traffic_tails)
        self._discover("attacks", self.attack_tails)
        for tail in self.traffic_tails.values():
            for r in tail.read():
                if "event" in r:
                    continue
                server = self.ip_to_host.get(r["target"])
                if server not in self.bins:
                    continue
                b = self.bins[server].setdefault(int(r["t"] - self.start_at), [0, 0, []])
                b[0] += 1
                if r["ok"]:
                    b[1] += 1
                    if r["total_ms"] is not None:
                        b[2].append(r["total_ms"])
        for tail in self.attack_tails.values():
            for r in tail.read():
                self.attack_state[r["host"]] = r
        for sample in self.ports_tail.read():
            host = sample.get("host")
            if host is None:
                continue
            prev = self.port_last.get(host)
            self.port_last[host] = sample
            if prev and sample["t"] > prev["t"] and sample["tx_packets"] >= prev["tx_packets"]:
                self.pps[host] = (sample["tx_packets"] - prev["tx_packets"]) / (sample["t"] - prev["t"])
        if self.events_tail is not None:
            for e in self.events_tail.read():
                self._add_event(e)

    def _add_event(self, e: dict):
        text = describe_event(e, self.ip_to_host)
        if text is None:
            return
        rel = e["t"] - self.start_at
        if self.events and self.events[-1]["text"] == text:
            self.events[-1]["count"] += 1
            self.events[-1]["last"] = rel
        else:
            self.events.append({"t": rel, "last": rel, "text": text, "count": 1, "kind": e["event"]})

    def render(self):
        now = time.time()
        elapsed = min(max(now - self.start_at, 0.0), self.end_at - self.start_at)
        total = self.end_at - self.start_at
        controller = self.controller
        header = Text.assemble(
            ("scenario ", "dim"), (self.scenario.name, "bold"),
            ("   switch ", "dim"), (Path(self.switch_file).name if self.switch_file else "?", "bold"),
            ("   ", ""), (f"{controller.get('detector', '?')} → {controller.get('mitigator', '?')}", ""),
            ("   t = ", "dim"), (f"{elapsed:5.1f}s / {total:.0f}s", "bold"),
            ("      ^C to stop", "dim"),
        )
        return Group(header, self._timeline(elapsed, total), self._server_table(now), self._event_panel())

    def _timeline(self, elapsed: float, total: float):
        table = Table(box=box.SIMPLE_HEAD, expand=False, pad_edge=False, title="traffic", title_justify="left",
                      title_style="bold")
        table.add_column("generator")
        table.add_column("timeline", no_wrap=True)
        table.add_column("status")
        cursor = min(int(elapsed / total * TIMELINE_WIDTH), TIMELINE_WIDTH - 1) if total else 0
        for gen in self.scenario.traffic:
            lo = int(gen.start / total * TIMELINE_WIDTH)
            hi = max(int((gen.start + gen.duration) / total * TIMELINE_WIDTH), lo + 1)
            bar = Text()
            for i in range(TIMELINE_WIDTH):
                active = lo <= i < hi
                char = "█" if active else "·"
                style = ("red" if gen.kind != "benign" else "blue") if active else "dim"
                if i == cursor:
                    style += " reverse"
                bar.append(char, style=style)
            if gen.kind == "benign":
                name = f"benign {_host_range(gen.hosts)} → {_host_range(gen.targets)}"
                status = f"{gen.rate:g} req/s per host"
            else:
                spoof = " spoofed" if gen.spoof else ""
                name = f"{gen.kind.upper()}{spoof} {_host_range(gen.hosts)} → {gen.target}"
                running = elapsed >= gen.start and elapsed < gen.start + gen.duration
                status = f"{'ATTACKING' if running else 'done' if elapsed >= gen.start + gen.duration else 'waiting'}"
                status += f", {gen.rate:g} pps per host"
            table.add_row(name, bar, status)
        return table

    def _server_table(self, now: float):
        table = Table(box=box.SIMPLE_HEAD, title=f"servers (sparklines: last {HISTORY_SECONDS}s, · = no requests)",
                      title_justify="left", title_style="bold")
        table.add_column("server", no_wrap=True)
        table.add_column("success", no_wrap=True, width=HISTORY_SECONDS)
        table.add_column("now", justify="right", no_wrap=True, min_width=4)
        table.add_column("latency (log)", no_wrap=True, width=HISTORY_SECONDS)
        table.add_column("p50", justify="right", no_wrap=True, min_width=8)
        table.add_column("pkts in/s", justify="right", no_wrap=True)
        table.add_column("state", no_wrap=True)
        current = int(now - self.start_at)
        seconds = range(current - HISTORY_SECONDS + 1, current + 1)
        for server in self.servers:
            bins = self.bins[server]
            success = [bins[s][1] / bins[s][0] if s in bins and bins[s][0] else None for s in seconds]
            latency = [_median(bins[s][2]) if s in bins else None for s in seconds]
            recent = [bins[s] for s in range(current - RECENT_SECONDS, current) if s in bins]
            sent = sum(b[0] for b in recent)
            ok = sum(b[1] for b in recent)
            rate = ok / sent if sent else None
            p50 = _median([v for b in recent for v in b[2]])
            state = Text("no traffic", style="dim") if rate is None else (
                Text("✓ healthy", style="green") if rate >= 0.9 else
                Text("▲ degraded", style="yellow") if rate >= 0.5 else Text("✗ failing", style="bold red"))
            table.add_row(
                server,
                sparkline(success, 0.0, 1.0),
                "–" if rate is None else f"{rate:.0%}",
                sparkline(latency, 1.0, 3000.0, log=True, good_high=False),
                "–" if p50 is None else f"{p50:,.0f} ms" if p50 >= 10 else f"{p50:.1f} ms",
                "–" if server not in self.pps else f"{self.pps[server]:,.0f}",
                state,
            )
        return table

    def _event_panel(self):
        lines = Text()
        if not self.events:
            lines.append("no controller events yet", style="dim")
        for i, e in enumerate(self.events):
            if i:
                lines.append("\n")
            span = f"+{e['t']:5.1f}s"
            repeat = f"  (×{e['count']}, until +{e['last']:.0f}s)" if e["count"] > 1 else ""
            style = "yellow" if e["kind"] == "alert" else "bold" if e["kind"] == "rule_installed" else ""
            lines.append(span + "  ", style="dim").append(e["text"], style=style).append(repeat, style="dim")
        return Panel(lines, title="controller", title_align="left", box=box.ROUNDED, border_style="dim")


def describe_event(e: dict, ip_to_host: dict[str, str]) -> str | None:
    """One readable line for a controller event, using host names where known."""
    def name(ip):
        return f"{ip_to_host[ip]}" if ip in ip_to_host else (ip or "*")

    if e["event"] == "alert":
        a = e["alert"]
        sources = ", ".join(name(s) for s in a.get("sources") or []) or "unknown sources"
        ports = f" on port {', '.join(map(str, a['ports']))}" if a.get("ports") else ""
        return f"ALERT {a['detector']}: {name(a.get('victim'))} from {sources}{ports} ({a.get('detail', '')})"
    if e["event"] == "rule_installed":
        r = e["rule"]
        what = {"block": "BLOCKED", "limit": "RATE LIMITED", "allow": "ALLOWED"}.get(r["kind"], r["kind"].upper())
        extra = f" to {e['pps']} pps" if e.get("pps") else ""
        length = f" for {r['seconds']}s" if r["seconds"] else ""
        return f"{what} {name(r['src']) if r['src'] else 'all'} → {name(r['dst'])}{extra}{length}"
    if e["event"] == "rule_removed":
        r = e["rule"]
        return f"removed {r['kind']} {name(r['src']) if r['src'] else 'all'} → {name(r['dst'])}"
    if e["event"] == "table_miss_limit":
        return f"controller traffic capped at {e['pps']} pps"
    return None


def summary(metrics: dict, figures_dir: Path | None, prompt: bool = True) -> Group:
    """The end-of-run report: per-server impact, per-attack timings, false positives/negatives."""
    controller = metrics.get("controller") or {}
    title = Text.assemble(
        (f"{metrics['scenario']}", "bold"), ("  ·  ", "dim"),
        (f"{controller.get('switch', '?')}: "
         f"{controller.get('detector', '?')} → {controller.get('mitigator', '?')}", ""),
        ("  ·  ", "dim"), (metrics["run"], "dim"),
        ("   (interrupted)", "bold yellow") if metrics.get("interrupted") else ("", ""),
    )

    servers = Table(title="servers: before → during attack  (* = attacked)", title_justify="left",
                    title_style="bold", box=box.SIMPLE_HEAD)
    servers.add_column("server", no_wrap=True)
    for col in ["success", "p50 ms", "p95 ms", "goodput req/s", "after attack"]:
        servers.add_column(col, justify="right", no_wrap=True)
    for name, s in metrics["servers"].items():
        b, d, a = s["baseline"] or {}, s["during_attack"] or {}, s["after_attack"] or {}
        servers.add_row(
            f"{name}*" if s["attacked"] else name,
            f"{_pct(b.get('success_rate'))}→{_pct(d.get('success_rate'))}",
            f"{_ms(b.get('p50_ms'), unit=False)}→{_ms(d.get('p50_ms'), unit=False)}",
            f"{_ms(b.get('p95_ms'), unit=False)}→{_ms(d.get('p95_ms'), unit=False)}",
            f"{_num(b.get('goodput_rps'))}→{_num(d.get('goodput_rps'))} ({_change(s.get('throughput_change'))})",
            f"{_pct(a.get('success_rate'))}, {_ms(a.get('p50_ms'), unit=False)} ms" if a else "–",
        )

    attacks = Table(title="attacks (seconds after the attack started)", title_justify="left", title_style="bold",
                    box=box.SIMPLE_HEAD)
    for col in ["attack", "detected", "mitigated", "service", "packets sent"]:
        attacks.add_column(col, justify="left" if col == "attack" else "right")
    for r in metrics["attacks"]:
        who = r["hosts"][0] if len(r["hosts"]) == 1 else f"{len(r['hosts'])} hosts"
        spoof = " spoofed" if r["spoof"] else ""
        if r["start"] is None:
            attacks.add_row(f"{r['kind'].upper()}{spoof} {who} → {r['target']}", "–", "–", "never started", "0")
            continue
        if r["degraded"] is False:
            service = Text("never degraded", style="green")
        elif r["time_to_recover"] is None:
            service = Text("✗ degraded until the attack ended", style="red")
        else:
            service = Text(f"recovered after {r['time_to_recover']:.0f}s", style="yellow")
        attacks.add_row(
            f"{r['kind'].upper()}{spoof} {who} → {r['target']}",
            f"{r['time_to_detect']:.1f}s" if r["detected"] else Text("✗ never", style="red"),
            f"{r['time_to_mitigate']:.1f}s" if r["mitigated"] else Text("✗ never", style="red"),
            service,
            f"{r['packets_sent']:,}",
        )

    c = metrics["classification"]
    verdicts = Text()
    verdicts.append("false positives  ", style="bold")
    verdicts.append(f"{len(c['benign_hosts_mitigated'])} of {c['benign_hosts']} benign hosts blocked or limited"
                    f" ({_pct(c['false_positive_rate'])})")
    if c["benign_hosts_mitigated"]:
        verdicts.append(f": {', '.join(c['benign_hosts_mitigated'])}", style="red")
    verdicts.append(f";  {c['false_alerts']} alerts with no attack on that server")
    if c["victim_wide_rules_without_attack"]:
        verdicts.append(f";  {c['victim_wide_rules_without_attack']} victim-wide limits with no attack")
    verdicts.append("\nfalse negatives  ", style="bold")
    verdicts.append(f"{c['attacks_undetected']} of {c['attacks']} attacks never detected;  "
                    f"{len(c['attackers_never_mitigated'])} of {c['attacker_hosts']} non-spoofed attackers never "
                    f"blocked or limited ({_pct(c['false_negative_rate'])})")
    if c["attackers_never_mitigated"]:
        verdicts.append(f": {', '.join(c['attackers_never_mitigated'])}", style="red")

    footer = Text()
    if figures_dir is not None:
        footer.append(f"figures and metrics.json in {figures_dir.parent}\n", style="dim")
    if prompt:
        footer.append("press any key to continue", style="bold")
    parts = [title, servers]
    if metrics["attacks"]:
        parts.append(attacks)
    parts += [verdicts, Text(""), footer]
    return Group(*parts)


def wait_for_key():
    """Block until a key is pressed (^C counts). Returns immediately without a terminal."""
    if not sys.stdin.isatty():
        return
    import termios
    import tty

    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    try:
        tty.setcbreak(fd)
        termios.tcflush(fd, termios.TCIFLUSH)
        os.read(fd, 1)
    except KeyboardInterrupt:
        pass
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)


def console() -> Console:
    return Console(highlight=False)


def _host_range(names: list[str]) -> str:
    """The "e0–e4" for consecutive hosts, otherwise a list (or a count, if long)."""
    if len(names) <= 2:
        return ", ".join(names)
    prefixes = {n.rstrip("0123456789") for n in names}
    numbers = [int(n[len(n.rstrip("0123456789")):] or -1) for n in names]
    if len(prefixes) == 1 and numbers == list(range(numbers[0], numbers[0] + len(numbers))):
        return f"{names[0]}–{names[-1]}"
    return ", ".join(names) if len(names) <= 4 else f"{len(names)} hosts"


def _median(values):
    values = sorted(values)
    return values[len(values) // 2] if values else None


def _pct(v):
    return "–" if v is None else f"{v:.0%}"


def _ms(v, unit: bool = True):
    if v is None:
        return "–"
    text = f"{v:.0f}" if v >= 10 else f"{v:.1f}"
    return f"{text} ms" if unit else text


def _num(v):
    return "–" if v is None else f"{v:.1f}"


def _change(v):
    if v is None:
        return "–"
    return f"{v:+.0%}" if abs(v) < 10 else f"{v + 1:.0f}×"
