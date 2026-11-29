"""
Turns a run directory into Python data. Used by live view and plots.
"""

import json
from dataclasses import dataclass, field
from pathlib import Path


class JsonlTail:
    """All JSON lines appended to a file since last call."""

    def __init__(self, path: Path, offset: int = 0):
        self.path = path
        self.offset = offset
        self._partial = b""

    def read(self) -> list[dict]:
        try:
            with open(self.path, "rb") as f:
                f.seek(self.offset)
                chunk = f.read()
        except FileNotFoundError:
            return []
        self.offset += len(chunk)
        lines = (self._partial + chunk).split(b"\n")
        self._partial = lines.pop()
        records = []
        for line in lines:
            if line.strip():
                try:
                    records.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
        return records


@dataclass
class Attack:
    """One attack generator as it ran."""
    index: int
    hosts: list[str]
    target: str
    target_ip: str
    kind: str
    spoof: bool
    rate: float
    planned_start: float
    planned_end: float
    start: float | None = None
    end: float | None = None
    sent: int = 0


@dataclass
class RunData:
    dir: Path
    scenario: dict
    run: dict
    hosts: dict[str, str]
    requests: list[dict] = field(default_factory=list)
    attacks: list[Attack] = field(default_factory=list)
    events: list[dict] = field(default_factory=list)
    ports: list[dict] = field(default_factory=list)

    @property
    def t0(self) -> float:
        return self.run["start"]

    @property
    def duration(self) -> float:
        return (self.run.get("end") or self.t0) - self.t0

    @property
    def servers(self) -> list[str]:
        return sorted((h for h in self.hosts if h.startswith("i")), key=_host_order)

    @property
    def ip_to_host(self) -> dict[str, str]:
        return {ip: name for name, ip in self.hosts.items()}

    def attacker_ips(self, spoofed: bool | None = None) -> set[str]:
        """IPs of attacking hosts"""
        return {self.hosts[h] for a in self.attacks for h in a.hosts
                if spoofed is None or a.spoof == spoofed}


def _host_order(name: str):
    digits = "".join(c for c in name if c.isdigit())
    return (name.rstrip("0123456789"), int(digits) if digits else 0)


def attacks_from_logs(scenario: dict, hosts: dict[str, str], t0: float, records: list[dict]) -> list[Attack]:
    """
    Pairs the attack log start/stop records with the scenario attack generators.
    """
    attacks = []
    for index, gen in enumerate(scenario["traffic"]):
        if gen.get("kind") == "benign" or "target" not in gen:
            continue
        attacks.append(Attack(
            index=index, hosts=list(gen["hosts"]), target=gen["target"], target_ip=hosts.get(gen["target"], ""),
            kind=gen["kind"], spoof=gen["spoof"], rate=gen["rate"],
            planned_start=gen["start"], planned_end=gen["start"] + gen["duration"],
        ))

    starts = sorted((r for r in records if r.get("event") == "start"), key=lambda r: r["t"])
    stops = sorted((r for r in records if r.get("event") == "stop"), key=lambda r: r["t"])
    for rec in starts:
        rel = rec["t"] - t0
        candidates = [a for a in attacks if rec["host"] in a.hosts and a.target_ip == rec.get("target")]
        if not candidates:
            continue
        attack = min(candidates, key=lambda a: abs(a.planned_start - rel))
        attack.start = rel if attack.start is None else min(attack.start, rel)
        stop = next((s for s in stops if s["host"] == rec["host"] and s["t"] >= rec["t"]), None)
        if stop is not None:
            stops.remove(stop)
            attack.end = max(attack.end or 0.0, stop["t"] - t0)
            attack.sent += stop.get("sent") or 0
    return attacks


def load_run(run_dir: str | Path) -> RunData:
    """Read a run directory."""
    run_dir = Path(run_dir)
    scenario = json.loads((run_dir / "scenario.json").read_text())
    run = json.loads((run_dir / "run.json").read_text())
    hosts = json.loads((run_dir / "hosts.json").read_text())
    t0 = run["start"]

    def relative(records):
        for r in records:
            r["t"] = r["t"] - t0
        return records

    requests = []
    for path in sorted((run_dir / "traffic").glob("*.jsonl")):
        requests += [r for r in JsonlTail(path).read() if "event" not in r]
    attack_records = []
    for path in sorted((run_dir / "attacks").glob("*.jsonl")):
        attack_records += JsonlTail(path).read()

    return RunData(
        dir=run_dir, scenario=scenario, run=run, hosts=hosts,
        requests=sorted(relative(requests), key=lambda r: r["t"]),
        attacks=attacks_from_logs(scenario, hosts, t0, attack_records),
        events=relative(JsonlTail(run_dir / "controller" / "events.jsonl").read()),
        ports=relative(JsonlTail(run_dir / "switch" / "ports.jsonl").read()),
    )
