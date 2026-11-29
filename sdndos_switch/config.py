"""
Switch configs. Switches are JSON files that pick detectors and mitigators by name and set
their parameters. For example:

    {
        "name": "threshold-block",
        "detectors": [
            {"type": "threshold", "threshold_pps": 200}
        ],
        "mitigators": [
            {"type": "block_source"}
        ]
    }

Several detectors and mitigators can be used simulatenously using CombinedDetector and 
CombinedMitigator. Empty lists make a plain learning switch, which is used for baseline statistics.
"""

import argparse
import difflib
import inspect
import ipaddress
import json
import types
import typing
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, get_args, get_origin, get_type_hints

from sdndos_switch import detection, mitigation
from sdndos_switch.detection import CombinedDetector, Detector
from sdndos_switch.mitigation import CombinedMitigator, Mitigator

ENV_VAR = "SDNDOS_SWITCH_CONFIG"
DEFAULT_PROTECTED_NET = "10.0.0.0/24"

DETECTORS: dict[str, type[Detector]] = {cls.name: cls for cls in [
    detection.ThresholdDetector,
    detection.AggregateDetector,
    detection.AdaptiveDetector,
    detection.EntropyDetector,
    detection.PacketInRateDetector,
]}
MITIGATORS: dict[str, type[Mitigator]] = {cls.name: cls for cls in [
    mitigation.BlockSource,
    mitigation.EscalatingBlock,
    mitigation.RateLimitSource,
    mitigation.ProtectVictim,
    mitigation.ProtectController,
]}
NETWORK_TYPES = (ipaddress.IPv4Network, ipaddress.IPv6Network)
TOP_LEVEL_KEYS = {"$schema", "name", "protected_net", "detectors", "mitigators"}


@dataclass
class Part:
    """One detector or mitigator: its type name and the constructor arguments."""
    type: str
    params: dict[str, Any] = field(default_factory=dict)


@dataclass
class SwitchConfig:
    name: str
    detectors: list[Part]
    mitigators: list[Part]
    protected_net: str = DEFAULT_PROTECTED_NET
    description: str = ""
    path: str | None = None

    def build_detector(self) -> Detector:
        parts = [DETECTORS[p.type](**p.params) for p in self.detectors]
        return parts[0] if len(parts) == 1 else CombinedDetector(*parts) if parts else Detector()

    def build_mitigator(self) -> Mitigator:
        parts = [MITIGATORS[p.type](**p.params) for p in self.mitigators]
        return parts[0] if len(parts) == 1 else CombinedMitigator(*parts) if parts else Mitigator()

    def to_dict(self) -> dict:
        """Fully resolved config (defaults filled in), saved with each run."""
        def resolved(registry, parts):
            out = []
            for p in parts:
                params = {name: param.default for name, param in _parameters(registry[p.type]).items()
                          if param.default is not inspect.Parameter.empty}
                params.update(p.params)
                out.append({"type": p.type, **params})
            return out
        return {"name": self.name, "description": self.description, "path": self.path,
                "protected_net": self.protected_net,
                "detectors": resolved(DETECTORS, self.detectors),
                "mitigators": resolved(MITIGATORS, self.mitigators)}


def _parameters(cls: type) -> dict[str, inspect.Parameter]:
    """Constructor parameters, without self/*args/**kwargs."""
    return {name: p for name, p in inspect.signature(cls.__init__).parameters.items()
            if name != "self" and p.kind not in (p.VAR_POSITIONAL, p.VAR_KEYWORD)}


def _options(hint: Any) -> tuple:
    """The members of a union type hint, or just the hint itself."""
    if get_origin(hint) in (typing.Union, types.UnionType):
        return get_args(hint)
    return (hint,)


def _convert(value: Any, hint: Any, where: str, errors: list[str]) -> Any:
    """Check one JSON value against a constructor parameter's type hint."""
    options = _options(hint)
    if value is None:
        if type(None) in options:
            return None
        errors.append(f"{where}: can't be null")
        return None
    if isinstance(value, bool):
        if bool in options:
            return value
    elif isinstance(value, int) and int in options:
        return value
    elif isinstance(value, (int, float)) and float in options:
        return float(value)
    elif isinstance(value, str) and any(t in options for t in NETWORK_TYPES):
        try:
            ipaddress.ip_network(value)
            return value
        except ValueError as e:
            errors.append(f"{where}: {e}")
            return None
    elif isinstance(value, str) and str in options:
        return value
    errors.append(f"{where}: expected {_describe(hint)}, got {value!r}")
    return None


def _describe(hint: Any) -> str:
    names = {bool: "true or false", int: "a whole number", float: "a number", str: "a string",
             type(None): "null", ipaddress.IPv4Network: "a network like \"10.0.0.0/24\""}
    words = [names[t] for t in _options(hint) if t in names]
    return " or ".join(dict.fromkeys(words)) or str(hint)


def _unknown_key(key: str, allowed, where: str) -> str:
    close = difflib.get_close_matches(key, allowed, n=1)
    hint = f", did you mean {close[0]!r}?" if close else f" (allowed: {', '.join(allowed) or 'none'})"
    return f"{where}: unknown key {key!r}{hint}"


def _part(entry: Any, registry: dict, kind: str, where: str, protected_net: str, errors: list[str]) -> Part | None:
    """Check one detector/mitigator entry and try to construct it."""
    if not isinstance(entry, dict):
        errors.append(f"{where}: expected an object with a \"type\", got {entry!r}")
        return None
    name = entry.get("type")
    if name not in registry:
        close = difflib.get_close_matches(str(name), registry, n=1)
        hint = f", did you mean {close[0]!r}?" if close else ""
        errors.append(f"{where}.type: expected one of {list(registry)}, got {name!r}{hint}")
        return None
    cls = registry[name]
    where = f"{where} ({name})"
    params = _parameters(cls)
    hints = get_type_hints(cls.__init__)
    before = len(errors)

    kwargs = {}
    for key, value in entry.items():
        if key == "type" or key.startswith("_"):
            continue
        if key not in params:
            errors.append(_unknown_key(key, list(params), where))
            continue
        kwargs[key] = _convert(value, hints.get(key, Any), f"{where}.{key}", errors)
    if "protected_net" in params and "protected_net" not in kwargs:
        kwargs["protected_net"] = protected_net
    for key, p in params.items():
        if p.default is inspect.Parameter.empty and key not in kwargs:
            errors.append(f"{where}: missing required key {key!r}")
    if len(errors) > before:
        return None

    try:
        cls(**kwargs)
    except (ValueError, TypeError) as e:
        errors.append(f"{where}: {e}")
        return None
    return Part(cls.name, kwargs)


def switch_from_dict(data: Any, default_name: str = "switch") -> SwitchConfig:
    """Build a SwitchConfig from parsed JSON, raising ValueError with every problem found."""
    if not isinstance(data, dict):
        raise ValueError(f"A switch must be a JSON object, got {type(data).__name__}")
    errors: list[str] = []
    for key in data:
        if not key.startswith("_") and key not in TOP_LEVEL_KEYS:
            errors.append(_unknown_key(key, sorted(TOP_LEVEL_KEYS - {"$schema"}), "switch"))

    name = data.get("name", default_name)
    if not isinstance(name, str) or not name or "/" in name:
        errors.append(f"name: expected a non-empty string without '/', got {name!r}")
        name = default_name
    description = data.get("_description", "")
    if not isinstance(description, str):
        errors.append(f"_description: expected a string, got {description!r}")
        description = ""
    protected_net = data.get("protected_net", DEFAULT_PROTECTED_NET)
    if _convert(protected_net, ipaddress.IPv4Network, "protected_net", errors) is None:
        protected_net = DEFAULT_PROTECTED_NET

    parts: dict[str, list[Part]] = {}
    for key, registry, kind in (("detectors", DETECTORS, "detector"), ("mitigators", MITIGATORS, "mitigator")):
        raw = data.get(key)
        if raw is None:
            errors.append(f"missing required key {key!r} (use [] for none)")
            raw = []
        elif not isinstance(raw, list):
            errors.append(f"{key}: expected a list of {kind}s")
            raw = []
        built = [_part(entry, registry, kind, f"{key}[{i}]", protected_net, errors) for i, entry in enumerate(raw)]
        parts[key] = [p for p in built if p is not None]

    if errors:
        raise ValueError("Invalid switch:\n  " + "\n  ".join(errors))
    return SwitchConfig(name, parts["detectors"], parts["mitigators"], protected_net, description)


def load_switch(path: str | Path) -> SwitchConfig:
    """Load and check a switch JSON file."""
    path = Path(path)
    if path.suffix != ".json":
        raise ValueError(f"{path}: switches are JSON files now (e.g. switches/threshold_block.json)")
    try:
        data = json.loads(path.read_text())
    except json.JSONDecodeError as e:
        raise ValueError(f"{path}: invalid JSON at line {e.lineno}, column {e.colno}: {e.msg}") from None
    try:
        config = switch_from_dict(data, default_name=path.stem)
    except ValueError as e:
        raise ValueError(f"{path}: {e}") from None
    config.path = str(path)
    return config


def _schema_type(hint: Any) -> dict:
    """JSON Schema for one constructor parameter."""
    kinds = []
    for t in _options(hint):
        if t is bool:
            kinds.append({"type": "boolean"})
        elif t is int:
            kinds.append({"type": "integer"})
        elif t is float:
            kinds.append({"type": "number"})
        elif t is type(None):
            kinds.append({"type": "null"})
        elif t in NETWORK_TYPES or t is str:
            kinds.append({"type": "string"})
    unique = [dict(s) for s in {json.dumps(k, sort_keys=True): k for k in kinds}.values()]
    if {"type": "integer"} in unique and {"type": "number"} in unique:
        unique.remove({"type": "integer"})
    return unique[0] if len(unique) == 1 else {"anyOf": unique}


def schema() -> dict:
    """Editor schema for switch files, generated from DETECTORS and MITIGATORS."""
    defs = {}
    for registry in (DETECTORS, MITIGATORS):
        for name, cls in registry.items():
            hints = get_type_hints(cls.__init__)
            props: dict[str, Any] = {"type": {"const": name}}
            required = ["type"]
            for key, p in _parameters(cls).items():
                prop = _schema_type(hints.get(key, Any))
                if p.default is not inspect.Parameter.empty:
                    prop["default"] = p.default
                elif key != "protected_net":
                    required.append(key)
                props[key] = prop
            doc = " ".join((inspect.getdoc(cls) or "").split())
            defs[name] = {"type": "object", "description": doc, "required": required, "properties": props,
                          "patternProperties": {"^_": {}}, "additionalProperties": False}
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "switch.schema.json",
        "title": "SDN DoS testbed switch",
        "description": "Detectors and mitigators for the controller. Keys starting with _ are comments. "
                       "Generated by `python3 -m sdndos_switch.config --schema`; the loader in "
                       "sdndos_switch/config.py is the authority.",
        "type": "object",
        "required": ["detectors", "mitigators"],
        "properties": {
            "$schema": {"type": "string"},
            "_description": {"type": "string", "description": "What this switch does. Saved with each run."},
            "name": {"type": "string", "minLength": 1, "pattern": "^[^/]+$",
                     "description": "Used in run directory names and comparisons. Defaults to the file name."},
            "protected_net": {"type": "string", "default": DEFAULT_PROTECTED_NET,
                              "description": "Server network, given to every detector that takes protected_net."},
            "detectors": {"type": "array", "description": "Every alert from any of these goes to every mitigator.",
                          "items": {"oneOf": [{"$ref": f"#/$defs/{n}"} for n in DETECTORS]}},
            "mitigators": {"type": "array", "description": "Empty for detection only.",
                           "items": {"oneOf": [{"$ref": f"#/$defs/{n}"} for n in MITIGATORS]}},
        },
        "patternProperties": {"^_": {}},
        "additionalProperties": False,
        "$defs": defs,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Check switch files or print the switch JSON schema")
    parser.add_argument("files", nargs="*", help="Switch files to check")
    parser.add_argument("--schema", action="store_true", help="Print the JSON schema for switch files")
    args = parser.parse_args()
    if args.schema:
        print(json.dumps(schema(), indent=2))
    for f in args.files:
        if f.endswith(".schema.json"):
            continue
        try:
            c = load_switch(f)
            print(f"{f}: ok ({c.build_detector().name} → {c.build_mitigator().name})")
        except (OSError, ValueError) as e:
            print(e)
