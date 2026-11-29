"""
Controller event log, one line per event. This makes controller events line up with traffic
generator logs. Writes to the file named by the environment varialbe, does nothing if unset.
"""

import json
import os
import time
from dataclasses import asdict, is_dataclass

ENV_VAR = "SDNDOS_EVENT_LOG"


class EventLog:
    def __init__(self, path: str | None = None):
        path = path if path is not None else os.environ.get(ENV_VAR)
        self._file = open(path, "a", buffering=1) if path else None

    def write(self, event: str, **fields):
        if self._file is None:
            return
        record = {"t": time.time(), "event": event}
        for key, value in fields.items():
            record[key] = asdict(value) if is_dataclass(value) and not isinstance(value, type) else value
        self._file.write(json.dumps(record, default=str) + "\n")
