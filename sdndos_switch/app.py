"""
Controller app that osken-manager runs. Builds the detector and mitigator from the given switch config
provided in the SDNDOS_SWITCH_CONFIG env variable set by main.py.
"""

import os

from sdndos_switch.base import BaseSwitch
from sdndos_switch.config import ENV_VAR, load_switch


class ConfiguredSwitch(BaseSwitch):
    def __init__(self, *args, **kwargs):
        path = os.environ.get(ENV_VAR)
        if not path:
            raise RuntimeError(f"{ENV_VAR} isn't set, it should name a switch JSON file")
        self.config = load_switch(path)
        super().__init__(*args, **kwargs)

    def make_detector(self):
        return self.config.build_detector()

    def make_mitigator(self):
        return self.config.build_mitigator()

    def startup_info(self) -> dict:
        return {"switch": self.config.name, "config": self.config.to_dict()}
