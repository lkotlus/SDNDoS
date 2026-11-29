"""
Scenario definitions. Scenarios are timelines of traffic generators, each with a set of 
external hosts. Different scenarios can by applied to different subsets of external hosts, such
as benign traffic on e0-e5, a DoS from e6, and a DDoS from e7-e9. 

All time is measured in seconds from the start of the scenario.

Scenarios are written as JSON files in scenarios/. See scenarios/scenario.schema.json for details.
"""

import difflib
import json
import re
from dataclasses import MISSING, asdict, dataclass, field, fields, is_dataclass
from pathlib import Path
from typing import Any, Literal, get_args, get_origin, get_type_hints

HOST_RANGE = re.compile(r"^([A-Za-z]+)(\d+)-(?:\1)?(\d+)$")
SERVER_PREFIX = "i"
EXTERNAL_PREFIX = "e"
MAX_HOSTS = 254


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
    servers: int
    external: int
    tail: float = 5.0  # seconds to keep running after the last generator ends
    syncookies: bool = False # SYN cookies prevent SYN floods, they ought to be disabled
    description: str = ""

    @property
    def duration(self) -> float:
        return max((g.start + g.duration for g in self.traffic), default=0.0) + self.tail

    def attackers(self) -> set[str]:
        """Every host that attacks at any point."""
        return {h for g in self.traffic if isinstance(g, Attack) for h in g.hosts}

    def server_names(self) -> list[str]:
        """Servers in the network this scenario builds."""
        return [f"{SERVER_PREFIX}{i}" for i in range(self.servers)]

    def external_names(self) -> list[str]:
        """External hosts in the network this scenario builds."""
        return [f"{EXTERNAL_PREFIX}{i}" for i in range(self.external)]

    def check(self) -> list[str]:
        """Problems with the scenario's own values, independent of any network."""
        problems = []
        for key in ("servers", "external"):
            if not 1 <= getattr(self, key) <= MAX_HOSTS:
                problems.append(f"{key}: must be 1-{MAX_HOSTS}")
        # Hosts and targets have to exist in the network built from servers/external
        externals, servers = set(self.external_names()), set(self.server_names())
        if not self.traffic:
            problems.append("traffic: needs at least one generator")
        if self.tail < 0:
            problems.append("tail: must be >= 0")
        for i, g in enumerate(self.traffic):
            where = f"traffic[{i}] ({type(g).__name__.lower()})"
            if not g.hosts:
                problems.append(f"{where}: no hosts")
            outside = [h for h in g.hosts if h not in externals]
            if outside:
                problems.append(f"{where}: hosts must be external hosts "
                                f"({_span(EXTERNAL_PREFIX, self.external)}), got {outside}")
            targets = g.targets if isinstance(g, Benign) else [g.target]
            outside = [t for t in targets if t not in servers]
            if outside:
                problems.append(f"{where}: targets must be servers "
                                f"({_span(SERVER_PREFIX, self.servers)}), got {outside}")
            if isinstance(g, Benign) and not g.targets:
                problems.append(f"{where}: no targets")
            if g.start < 0 or g.duration <= 0:
                problems.append(f"{where}: needs start >= 0 and duration > 0")
            if not 0 < g.port < 65536:
                problems.append(f"{where}: port must be 1-65535")
            if isinstance(g, Benign):
                if g.rate <= 0 or any(b.rate <= 0 for b in g.bursts):
                    problems.append(f"{where}: rates must be > 0")
                if g.timeout <= 0:
                    problems.append(f"{where}: timeout must be > 0")
                for j, b in enumerate(g.bursts):
                    if b.start < 0 or b.duration <= 0:
                        problems.append(f"{where}.bursts[{j}]: needs start >= 0 and duration > 0")
            elif g.rate < 0:
                problems.append(f"{where}: rate must be >= 0")
        return problems

    def validate(self, host_names: set[str], server_names: set[str]):
        """ValueError if the scenario doesn't fit the running topology."""
        problems = self.check()
        if len(server_names) < self.servers or len(host_names) < self.external:
            problems.append(f"built for {self.servers} servers and {self.external} external hosts, "
                            f"this network has {len(server_names)} and {len(host_names)}")
        for i, g in enumerate(self.traffic):
            where = f"traffic[{i}] ({type(g).__name__.lower()})"
            missing = [h for h in g.hosts if h not in host_names]
            if missing:
                problems.append(f"{where}: unknown hosts {missing}")
            targets = g.targets if isinstance(g, Benign) else [g.target]
            bad = [t for t in targets if t not in server_names]
            if bad:
                problems.append(f"{where}: targets must be servers, got {bad}")
        if problems:
            raise ValueError(f"Scenario {self.name!r} doesn't fit this network:\n  " + "\n  ".join(problems))

    def to_dict(self) -> dict:
        return {"name": self.name, "description": self.description, "servers": self.servers,
                "external": self.external, "tail": self.tail, "duration": self.duration,
                "syncookies": self.syncookies, "attackers": sorted(self.attackers()),
                "traffic": [asdict(g) for g in self.traffic]}


GENERATOR_TYPES: dict[str, type] = {"benign": Benign, "attack": Attack}
INTERNAL_FIELDS = {Benign: {"kind"}, Scenario: {"name", "traffic", "description"}}
HOST_FIELDS = {"hosts", "targets"}


def _span(prefix: str, count: int) -> str:
    """"e0-e9" style description of a host group."""
    return f"{prefix}0" if count == 1 else f"{prefix}0-{prefix}{count - 1}"


def expand_hosts(value: Any, where: str, errors: list[str]) -> list[str]:
    """"e9", "e0-e4", or a list of either, as a flat list of host names."""
    items = [value] if isinstance(value, str) else value
    if not isinstance(items, list):
        errors.append(f"{where}: expected a host name, a range like \"e0-e4\", or a list of them")
        return []
    names: list[str] = []
    for item in items:
        if not isinstance(item, str) or not item:
            errors.append(f"{where}: expected host names as strings, got {item!r}")
            continue
        m = HOST_RANGE.match(item)
        if m is None:
            names.append(item)
            continue
        prefix, lo, hi = m.group(1), int(m.group(2)), int(m.group(3))
        if hi < lo:
            errors.append(f"{where}: range {item!r} runs backwards")
            continue
        names += [f"{prefix}{i}" for i in range(lo, hi + 1)]
    duplicates = sorted({n for n in names if names.count(n) > 1})
    if duplicates:
        errors.append(f"{where}: listed more than once: {duplicates}")
    return names


def _convert(value: Any, hint: Any, where: str, errors: list[str]) -> Any:
    """Check one JSON value against a dataclass field's type and convert it."""
    origin = get_origin(hint)
    if hint is float:
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return float(value)
        errors.append(f"{where}: expected a number, got {value!r}")
    elif hint is int:
        if isinstance(value, int) and not isinstance(value, bool):
            return value
        errors.append(f"{where}: expected a whole number, got {value!r}")
    elif hint is bool:
        if isinstance(value, bool):
            return value
        errors.append(f"{where}: expected true or false, got {value!r}")
    elif hint is str:
        if isinstance(value, str):
            return value
        errors.append(f"{where}: expected a string, got {value!r}")
    elif origin is Literal:
        if value in get_args(hint):
            return value
        errors.append(f"{where}: expected one of {list(get_args(hint))}, got {value!r}")
    elif origin is list:
        (item_hint,) = get_args(hint)
        if not isinstance(value, list):
            errors.append(f"{where}: expected a list, got {value!r}")
            return []
        return [_convert(v, item_hint, f"{where}[{i}]", errors) for i, v in enumerate(value)]
    elif isinstance(hint, type) and is_dataclass(hint):
        return _build(hint, value, where, errors)
    else:
        raise TypeError(f"No JSON conversion for {hint!r}")
    return None


def _build(cls: type, data: Any, where: str, errors: list[str], skip: frozenset = frozenset(),
           extra: dict | None = None) -> Any:
    """Build a dataclass from a JSOn object."""
    if not isinstance(data, dict):
        errors.append(f"{where}: expected an object, got {data!r}")
        return None
    hints = get_type_hints(cls)
    settable = {f.name: f for f in fields(cls) if f.name not in INTERNAL_FIELDS.get(cls, set())}
    for key in data:
        if key.startswith("_") or key in skip:
            continue
        if key not in settable:
            close = difflib.get_close_matches(key, settable, n=1)
            hint = f", did you mean {close[0]!r}?" if close else f" (allowed: {', '.join(settable)})"
            errors.append(f"{where}: unknown key {key!r}{hint}")

    kwargs = dict(extra or {})
    for name, f in settable.items():
        if name not in data:
            if f.default is MISSING and f.default_factory is MISSING:
                errors.append(f"{where}: missing required key {name!r}")
            continue
        if name in HOST_FIELDS:
            kwargs[name] = expand_hosts(data[name], f"{where}.{name}", errors)
        else:
            kwargs[name] = _convert(data[name], hints[name], f"{where}.{name}", errors)
    try:
        return cls(**kwargs)
    except TypeError:
        return None


def scenario_from_dict(data: Any, default_name: str = "scenario") -> Scenario:
    """Build a Scenario from parsed JSON."""
    errors: list[str] = []
    if not isinstance(data, dict):
        raise ValueError(f"A scenario must be a JSON object, got {type(data).__name__}")

    name = data.get("name", default_name)
    if not isinstance(name, str) or not name:
        errors.append(f"name: expected a non-empty string, got {name!r}")
        name = default_name
    description = data.get("_description", "")
    if not isinstance(description, str):
        errors.append(f"_description: expected a string, got {description!r}")
        description = ""

    traffic: list[Generator] = []
    raw_traffic = data.get("traffic")
    if not isinstance(raw_traffic, list):
        errors.append("traffic: expected a list of generators")
        raw_traffic = []
    for i, entry in enumerate(raw_traffic):
        where = f"traffic[{i}]"
        kind = entry.get("type") if isinstance(entry, dict) else None
        if kind not in GENERATOR_TYPES:
            errors.append(f"{where}.type: expected one of {list(GENERATOR_TYPES)}, got {kind!r}")
            continue
        gen = _build(GENERATOR_TYPES[kind], entry, f"{where} ({kind})", errors, skip=frozenset({"type"}))
        if gen is not None:
            traffic.append(gen)

    if "description" in data:
        errors.append('description: use "_description" for the scenario\'s description')
    scenario = _build(Scenario, data, "scenario", errors, skip=frozenset({"$schema", "name", "traffic", "description"}),
                      extra={"name": name, "traffic": traffic, "description": description})
    if scenario is None or errors:
        raise ValueError("Invalid scenario:\n  " + "\n  ".join(errors))

    problems = scenario.check()
    if problems:
        raise ValueError(f"Invalid scenario {name!r}:\n  " + "\n  ".join(problems))
    return scenario


def load_scenario(path: str | Path) -> Scenario:
    """Load the scenario object."""
    path = Path(path)
    if path.suffix != ".json":
        raise ValueError(f"{path}: scenarios are JSON files now (e.g. scenarios/dos.json)")
    try:
        data = json.loads(path.read_text())
    except json.JSONDecodeError as e:
        raise ValueError(f"{path}: invalid JSON at line {e.lineno}, column {e.colno}: {e.msg}") from None
    try:
        return scenario_from_dict(data, default_name=path.stem)
    except ValueError as e:
        raise ValueError(f"{path}: {e}") from None
