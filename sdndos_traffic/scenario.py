"""
Scenario definitions. Scenarios are timelines of traffic generators, each with a set of 
external hosts. Different scenarios can by applied to different subsets of external hosts, such
as benign traffic on e0-e5, a DoS from e6, and a DDoS from e7-e9. 

All time is measured in seconds from the start of the scenario.
"""

import importlib.util
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Literal


def hosts(prefix: str, start: int, stop: int) -> list[str]:
    """Parses host names as prefix+start to prefix+(stop-1). hosts("e", 0, 3) is e0-e2"""
    return [f"{prefix}{i}" for i in range(start, stop)]


@dataclass
class Burst:
    """Period where a benign generator bursts a little bit"""
    start: float  # seconds after the generator starts
    duration: float
    rate: float  # requests per second per host during the burst


@dataclass
class Benign:
    """Normal HTTP client behavior."""
    hosts: list[str]
    targets: list[str]  # server names, e.g. ["i0", "i1"]
    rate: float = 2.0  # average requests per second per host
    start: float = 0.0
    duration: float = 60.0
    bursts: list[Burst] = field(default_factory=list)
    timeout: float = 3.0  # seconds before a request counts as failed
    port: int = 80
    kind: Literal["benign"] = "benign"


@dataclass
class Attack:
    """hping3 flood from listed hosts to the target. One host for DoS, several for DDoS."""
    hosts: list[str]
    target: str  # server name ("i1", for example)
    rate: float = 1000.0  # packets per second per host, 0 is just as fast as possible
    start: float = 10.0
    duration: float = 20.0
    kind: Literal["syn", "udp", "icmp"] = "syn"
    spoof: bool = False  # random source addresses if True
    port: int = 80
    # The attacker's kernel shouldn't answer SYN-ACKs with an RST. If they do, then the RST will
    # free the server's half-open slot immediately, which results in little to no effect on the
    # server.
    drop_rsts: bool = True


Generator = Benign | Attack


@dataclass
class Scenario:
    name: str
    traffic: list[Generator]
    tail: float = 5.0  # seconds to keep running after the last generator ends
    syncookies: bool = False # SYN cookies prevent SYN floods, they ought to be disabled

    @property
    def duration(self) -> float:
        return max((g.start + g.duration for g in self.traffic), default=0.0) + self.tail

    def attackers(self) -> set[str]:
        """Every host that attacks at any point."""
        return {h for g in self.traffic if isinstance(g, Attack) for h in g.hosts}

    def validate(self, host_names: set[str], server_names: set[str]):
        """ValueError if the scenario doesn't fit the running topology."""
        problems = []
        for i, g in enumerate(self.traffic):
            where = f"traffic[{i}] ({type(g).__name__})"
            if not g.hosts:
                problems.append(f"{where}: no hosts")
            missing = [h for h in g.hosts if h not in host_names]
            if missing:
                problems.append(f"{where}: unknown hosts {missing}")
            targets = g.targets if isinstance(g, Benign) else [g.target]
            bad = [t for t in targets if t not in server_names]
            if bad or not targets:
                problems.append(f"{where}: targets must be servers, got {bad or 'none'}")
            if g.start < 0 or g.duration <= 0:
                problems.append(f"{where}: needs start >= 0 and duration > 0")
            if isinstance(g, Benign):
                if g.rate <= 0 or any(b.rate <= 0 for b in g.bursts):
                    problems.append(f"{where}: rates must be > 0")
            elif g.rate < 0:
                problems.append(f"{where}: rate must be >= 0")
        if problems:
            raise ValueError(f"Scenario {self.name!r} doesn't fit this network:\n  " + "\n  ".join(problems))

    def to_dict(self) -> dict:
        return {"name": self.name, "tail": self.tail, "duration": self.duration,
                "syncookies": self.syncookies, "attackers": sorted(self.attackers()),
                "traffic": [asdict(g) for g in self.traffic]}


def load_scenario(path: str | Path) -> Scenario:
    "Load the scenario object defined in the respective file."
    path = Path(path).resolve()
    spec = importlib.util.spec_from_file_location(f"scenario_{path.stem}", path)
    if spec is None or spec.loader is None:
        raise ValueError(f"Can't load scenario file {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    scenario = getattr(module, "SCENARIO", None)
    if not isinstance(scenario, Scenario):
        raise ValueError(f"{path} must define SCENARIO = Scenario(...)")
    return scenario
