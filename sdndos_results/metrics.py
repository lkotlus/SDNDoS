"""
Turns a run into metrics:
    - Per-server (time series): success arte, latency, goodput (throughput of
      application data), inbound packets
    - Per-server before/during/after comparisons: change in latency and throughput
    - Per-attack timings
        - Time to detect
        - Time to mitigate
        - Time to recover
    - False positives and negatives (scenario used as ground truth)
"""

import math
from dataclasses import dataclass

from sdndos_results.reader import RunData

BIN_SECONDS = 1.0
REACTION_GRACE = 5.0
RECOVERY_SHARE = 0.9
RECOVERY_BINS = 3


@dataclass
class Bin:
    t: float  # start of the bin, seconds from run start
    sent: int
    ok: int
    p50_ms: float | None
    p95_ms: float | None
    ok_bytes: int
    latencies: list[float]  # latency of every successful request in the bin

    @property
    def success(self) -> float | None:
        return self.ok / self.sent if self.sent else None

    @property
    def goodput(self) -> float:
        """Successful requests per second."""
        return self.ok / BIN_SECONDS


def percentile(values: list[float], q: float) -> float | None:
    if not values:
        return None
    values = sorted(values)
    k = (len(values) - 1) * q
    lo, hi = math.floor(k), math.ceil(k)
    return values[lo] + (values[hi] - values[lo]) * (k - lo)


def server_bins(data: RunData, end: float | None = None) -> dict[str, list[Bin]]:
    """
    Requests to each server grouped by the second they were sent in. Latency is only
    taken from successful requests; failures show up in the success rate instead.
    """
    end = data.duration if end is None else end
    count = max(int(math.ceil(end / BIN_SECONDS)), 1)
    grouped: dict[str, list[list[dict]]] = {s: [[] for _ in range(count)] for s in data.servers}
    ip_to_host = data.ip_to_host
    for r in data.requests:
        server = ip_to_host.get(r["target"])
        i = int(r["t"] // BIN_SECONDS)
        if server in grouped and 0 <= i < count:
            grouped[server][i].append(r)

    series = {}
    for server, bins in grouped.items():
        series[server] = []
        for i, reqs in enumerate(bins):
            ok = [r for r in reqs if r["ok"]]
            lat = [r["total_ms"] for r in ok if r["total_ms"] is not None]
            series[server].append(Bin(
                t=i * BIN_SECONDS, sent=len(reqs), ok=len(ok),
                p50_ms=percentile(lat, 0.5), p95_ms=percentile(lat, 0.95),
                ok_bytes=sum(r["bytes"] for r in ok), latencies=lat,
            ))
    return series


def inbound_pps(data: RunData) -> dict[str, list[tuple[float, float]]]:
    """
    Packets per second the switch delivered to each server (its port's transmit
    counter). Blocked or rate limited traffic never reaches the port, so this shows the flood
    arriving and the mitigation taking effect.
    """
    return _port_rates(data, data.servers, "tx_packets")


def outbound_pps(data: RunData, hosts: list[str]) -> dict[str, list[tuple[float, float]]]:
    """Packets per second each host sent into the switch (its port's receive counter)."""
    return _port_rates(data, hosts, "rx_packets")


def _port_rates(data: RunData, hosts: list[str], counter: str) -> dict[str, list[tuple[float, float]]]:
    rates: dict[str, list[tuple[float, float]]] = {h: [] for h in hosts}
    last: dict[str, dict] = {}
    for sample in data.ports:
        host = sample.get("host")
        if host not in rates:
            continue
        prev = last.get(host)
        last[host] = sample
        if prev is None or sample["t"] <= prev["t"] or sample[counter] < prev[counter]:
            continue
        rates[host].append((sample["t"], (sample[counter] - prev[counter]) / (sample["t"] - prev["t"])))
    return rates


def _span_stats(bins: list[Bin], spans: list[tuple[float, float]]) -> dict | None:
    """Success, latency and throughput over the bins that fall inside any of the spans."""
    chosen = [b for b in bins if any(lo <= b.t and b.t + BIN_SECONDS <= hi for lo, hi in spans)]
    if not chosen:
        return None
    sent = sum(b.sent for b in chosen)
    ok = sum(b.ok for b in chosen)
    seconds = len(chosen) * BIN_SECONDS
    latencies = [v for b in chosen for v in b.latencies]
    return {
        "seconds": seconds,
        "requests": sent,
        "success_rate": ok / sent if sent else None,
        "goodput_rps": ok / seconds,
        "goodput_bytes_per_s": sum(b.ok_bytes for b in chosen) / seconds,
        "p50_ms": percentile(latencies, 0.5),
        "p95_ms": percentile(latencies, 0.95),
    }


def _change(before: float | None, after: float | None) -> float | None:
    """Relative change, e.g. 1.5 means 150% higher than before."""
    if before is None or after is None or before == 0:
        return None
    return (after - before) / before


def compute_metrics(data: RunData) -> dict:
    bins = server_bins(data)
    end = data.duration
    attacks = data.attacks
    windows = [(a.target, a.start, a.end or end) for a in attacks if a.start is not None]
    first_attack = min((lo for _, lo, _ in windows), default=None)
    benign_ips = {data.hosts[h] for g in data.scenario["traffic"] if g.get("kind") == "benign"
                  for h in g["hosts"]} - data.attacker_ips()

    servers = {}
    for server in data.servers:
        mine = [(lo, hi) for target, lo, hi in windows if target == server]
        during = mine or [(lo, hi) for _, lo, hi in windows]
        before = [(0.0, first_attack)] if first_attack is not None else [(0.0, end)]
        last_end = max((hi for _, hi in during), default=None)
        after = [(last_end, end)] if last_end is not None and last_end < end else []
        stats = {
            "ip": data.hosts[server],
            "attacked": bool(mine),
            "baseline": _span_stats(bins[server], before),
            "during_attack": _span_stats(bins[server], during) if first_attack is not None else None,
            "after_attack": _span_stats(bins[server], after) if after else None,
        }
        base, mid = stats["baseline"] or {}, stats["during_attack"] or {}
        stats["latency_change"] = _change(base.get("p50_ms"), mid.get("p50_ms"))
        stats["p95_latency_change"] = _change(base.get("p95_ms"), mid.get("p95_ms"))
        stats["throughput_change"] = _change(base.get("goodput_rps"), mid.get("goodput_rps"))
        servers[server] = stats

    alerts = [e for e in data.events if e["event"] == "alert"]
    rules = [e for e in data.events if e["event"] == "rule_installed"]

    attack_results = []
    for a in attacks:
        attack_results.append(_attack_result(data, a, alerts, rules, bins, servers, end))

    return {
        "run": data.dir.name,
        "scenario": data.scenario["name"],
        "controller": data.run.get("controller"),
        "switch_file": data.run.get("switch_file"),
        "duration": end,
        "interrupted": data.run.get("interrupted", False),
        "servers": servers,
        "attacks": attack_results,
        "classification": _classify(data, attacks, alerts, rules, benign_ips),
    }


def _attack_result(data: RunData, a, alerts, rules, bins, servers, end) -> dict:
    attackers = {data.hosts[h] for h in a.hosts}
    result = {
        "hosts": a.hosts, "target": a.target, "kind": a.kind, "spoof": a.spoof, "rate_pps": a.rate,
        "start": a.start, "end": a.end, "packets_sent": a.sent,
        "detected": False, "time_to_detect": None,
        "mitigated": False, "time_to_mitigate": None,
        "degraded": None, "time_to_recover": None,
    }
    if a.start is None:
        return result
    window_end = (a.end or end) + REACTION_GRACE

    for e in alerts:
        alert = e["alert"]
        if a.start <= e["t"] <= window_end and (
                alert.get("victim") == a.target_ip or attackers & set(alert.get("sources") or [])):
            result["detected"], result["time_to_detect"] = True, e["t"] - a.start
            break

    for e in rules:
        rule = e["rule"]
        if rule["kind"] == "allow" or not a.start <= e["t"] <= window_end or rule["dst"] != a.target_ip:
            continue
        if rule["src"] is None or rule["src"] in attackers:
            result["mitigated"], result["time_to_mitigate"] = True, e["t"] - a.start
            break

    baseline = (servers[a.target]["baseline"] or {}).get("success_rate") or 1.0
    healthy = RECOVERY_SHARE * baseline
    window = [b for b in bins[a.target] if a.start <= b.t < (a.end or end)]
    degraded_at = next((b.t for b in window if b.success is not None and b.success < healthy), None)
    result["degraded"] = degraded_at is not None
    if degraded_at is None:
        result["time_to_recover"] = 0.0
        return result
    run_length = 0
    for b in window:
        if b.t <= degraded_at or b.success is None:
            continue
        run_length = run_length + 1 if b.success >= healthy else 0
        if run_length >= RECOVERY_BINS:
            result["time_to_recover"] = b.t - (RECOVERY_BINS - 1) * BIN_SECONDS - a.start
            break
    return result


def _classify(data: RunData, attacks, alerts, rules, benign_ips) -> dict:
    """False positives and negatives against the scenario's ground truth."""
    spans = [(a.target_ip, a.start, (a.end or data.duration) + REACTION_GRACE)
             for a in attacks if a.start is not None]
    attacker_ips = data.attacker_ips()

    def under_attack(ip, t):
        return any(ip == target and lo <= t <= hi for target, lo, hi in spans)

    false_alerts = [e for e in alerts if not under_attack(e["alert"].get("victim"), e["t"])
                    and not attacker_ips & set(e["alert"].get("sources") or [])]
    benign_named = sorted({src for e in alerts for src in e["alert"].get("sources") or [] if src in benign_ips})

    mitigated_benign, mitigated_attackers, false_victim_rules = set(), set(), 0
    for e in rules:
        rule = e["rule"]
        if rule["kind"] == "allow":
            continue
        if rule["src"] is None:
            false_victim_rules += not under_attack(rule["dst"], e["t"])
        elif rule["src"] in benign_ips:
            mitigated_benign.add(rule["src"])
        elif rule["src"] in attacker_ips:
            mitigated_attackers.add(rule["src"])

    real_attackers = data.attacker_ips(spoofed=False)
    missed = real_attackers - mitigated_attackers
    ip_to_host = data.ip_to_host
    started = [a for a in attacks if a.start is not None]
    undetected = [a for a in started if not any(
        a.start <= e["t"] <= (a.end or data.duration) + REACTION_GRACE
        and (e["alert"].get("victim") == a.target_ip
             or {data.hosts[h] for h in a.hosts} & set(e["alert"].get("sources") or []))
        for e in alerts)]

    return {
        "benign_hosts": len(benign_ips),
        "benign_hosts_mitigated": sorted(str(ip_to_host.get(ip, ip)) for ip in mitigated_benign),
        "false_positive_rate": len(mitigated_benign) / len(benign_ips) if benign_ips else None,
        "attacker_hosts": len(real_attackers),
        "attackers_never_mitigated": sorted(str(ip_to_host.get(ip, ip)) for ip in missed),
        "false_negative_rate": len(missed) / len(real_attackers) if real_attackers else None,
        "attacks": len(started),
        "attacks_undetected": len(undetected),
        "false_alerts": len(false_alerts),
        "false_alert_seconds": len({int(e["t"]) for e in false_alerts}),
        "benign_hosts_named_in_alerts": sorted(str(ip_to_host.get(ip, ip)) for ip in benign_named),
        "victim_wide_rules_without_attack": false_victim_rules,
    }
