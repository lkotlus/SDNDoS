import argparse
import json
import os
import subprocess
import sys
import threading
import time
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from mininet.cli import CLI

from sdndos_network.hosts import Topology, create_network, start_servers
from sdndos_results.compare import finish_comparison
from sdndos_switch.config import ENV_VAR as SWITCH_CONFIG_ENV
from sdndos_switch.config import SwitchConfig, load_switch
from sdndos_switch.events import ENV_VAR as EVENT_LOG_ENV
from sdndos_traffic.runner import give_back, run_scenario
from sdndos_traffic.scenario import Scenario, load_scenario

ROOT = Path(__file__).resolve().parent
CONTROLLER_LOG = ROOT / "controller.log"
CONTROLLER_EVENTS = ROOT / "controller_events.jsonl"
OPENFLOW_PORT = 6653
RUNS_DIR = ROOT / "runs"
CONTROLLER_APP = ROOT / "sdndos_switch" / "app.py"


def elevate_privileges():
    if os.geteuid() != 0:
        try:
            os.execvp(
                "sudo",
                [
                    "sudo",
                    sys.executable,
                    os.path.abspath(__file__),
                    *sys.argv[1:]
                ]
            )
        except OSError as e:
            print(f"Something went wrong while elevating privileges: {e}")
            sys.exit(1)


def start_controller(switch: SwitchConfig) -> subprocess.Popen:
    manager = Path(sys.executable).parent / "osken-manager"
    # Add the repo root to the osken-manager path
    env = os.environ.copy()
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(ROOT), env.get("PYTHONPATH")]))
    CONTROLLER_EVENTS.write_text("")
    env[EVENT_LOG_ENV] = str(CONTROLLER_EVENTS)
    assert switch.path is not None
    env[SWITCH_CONFIG_ENV] = str(Path(switch.path).resolve())
    with open(CONTROLLER_LOG, "w") as log:
        return subprocess.Popen(
            [str(manager), str(CONTROLLER_APP)],
            stdout=log,
            stderr=subprocess.STDOUT,
            env=env,
            start_new_session=True,
        )


def is_listening(port: int) -> bool:
    """Check the kernel's socket tables for a TCP listener on the given port."""
    for table in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(table) as f:
                next(f)
                for line in f:
                    fields = line.split()
                    local_addr, state = fields[1], fields[3]
                    if state == "0A" and int(local_addr.rsplit(":", 1)[1], 16) == port:
                        return True
        except FileNotFoundError:
            continue
    return False


def wait_for_controller(proc: subprocess.Popen, port: int = OPENFLOW_PORT, timeout: float = 15):
    """
    Wait until the controller is listening, without opening a connection to it.
    Fails fast if the controller process dies.
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(
                f"Controller exited with code {proc.returncode}, check {CONTROLLER_LOG}"
            )
        if is_listening(port):
            return
        time.sleep(0.25)
    raise RuntimeError(f"Controller wasn't listening within {timeout}s, check {CONTROLLER_LOG}")


def ensure_port_free(port: int = OPENFLOW_PORT):
    """
    Refuse to start if something is already listening on the OpenFlow port,
    usually an osken-manager left over from an earlier run. Otherwise the new controller
    fails to bind and the switch silently connects to (or loses) the old one.
    """
    if is_listening(port):
        raise RuntimeError(
            f"Port {port} is already in use, likely a leftover controller. "
            f"Check with `sudo ss -ltnp | grep {port}`, or clear it with "
            "`sudo pkill -f osken-manager` and `sudo mn -c`."
        )


def watch_controller(proc: subprocess.Popen, stopping: threading.Event, interval: float = 0.5):
    """
    Warn as soon as the controller exits on its own. With the switch in secure
    fail mode, every packet without an existing flow is dropped from that point on.
    """
    def watch():
        while not stopping.is_set():
            if proc.poll() is not None:
                if not stopping.is_set():
                    sys.stderr.write(
                        f"\n*** WARNING: controller exited with code {proc.returncode}, "
                        f"new flows will be dropped. Check {CONTROLLER_LOG}\n"
                    )
                    sys.stderr.flush()
                return
            stopping.wait(interval)

    thread = threading.Thread(target=watch, name="controller-watch", daemon=True)
    thread.start()
    return thread


@dataclass
class RunOptions:
    switch: SwitchConfig
    ui: bool


def new_group_dir(scenario: Scenario) -> Path:
    """runs/<timestamp>-<scenario>/, which holds one run directory per switch."""
    base = RUNS_DIR / f"{datetime.now().strftime('%Y%m%d-%H%M%S')}-{scenario.name}"
    path, n = base, 1
    while path.exists():
        n += 1
        path = base.with_name(f"{base.name}-{n}")
    return path


def scenario_command(topo: Topology, scenario: Scenario | str, options: RunOptions,
                     group_dir: Path | None = None, wait: bool | None = None) -> Path | None:
    """
    Returns the run directory, or None if the scenario couldn't run.
    """
    try:
        if isinstance(scenario, str):
            scenario = load_scenario(scenario)
        return run_scenario(topo.net, scenario, group_dir or new_group_dir(scenario), topo.servers, topo.external,
                            switch_file=options.switch.path, event_log=CONTROLLER_EVENTS, ui=options.ui,
                            run_name=options.switch.name, wait=wait)
    except (OSError, ValueError) as e:
        print(f"*** Couldn't run scenario: {e}")
        return None


class TestbedCLI(CLI):
    """Mininet shell with an added scenario command."""

    def __init__(self, topo: Topology, options: RunOptions, scenario: Scenario, *args, **kwargs):
        self.topo = topo
        self.options = options
        self.scenario = scenario
        super().__init__(topo.net, *args, **kwargs)

    def do_scenario(self, line):
        path = line.strip()
        scenario_command(self.topo, path or self.scenario, self.options)

    def help_scenario(self):
        print("Run a scenario file on this network, then come back to this prompt.\n"
              "Usage: scenario scenarios/dos.json    (^C stops the scenario early)")
        print(f"       scenario                      (reruns {self.scenario.name})")


def stop_controller(proc: subprocess.Popen, timeout: float = 5):
    proc.terminate()
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


@contextmanager
def testbed(scenario: Scenario, switch: SwitchConfig):
    """
    Controller running the switch, plus the scenario's network with its servers started.
    Everything is torn down on exit, so the next switch starts from a clean network.
    """
    osken = None
    topo = None
    procs = []
    stopping = threading.Event()

    try:
        ensure_port_free()
        osken = start_controller(switch)
        wait_for_controller(osken)
        watch_controller(osken, stopping)

        topo = create_network(scenario.servers, scenario.external)
        topo.net.start()

        procs = start_servers(topo.servers)
        yield topo
    finally:
        stopping.set()

        for p in procs:
            p.terminate()

        if topo is not None:
            topo.net.stop()

        if osken is not None:
            stop_controller(osken)


def _interrupted(run_dir: Path) -> bool:
    try:
        return json.loads((run_dir / "run.json").read_text()).get("interrupted", False)
    except (OSError, ValueError):
        return True


def compare_switches(scenario: Scenario, switches: list[SwitchConfig], ui: bool):
    """
    Run the scenario once per switch, one after another, each on a fresh controller and
    network, then compare the runs. ^C during a run stops that run and skips the remaining switches.
    """
    group_dir = new_group_dir(scenario)
    run_dirs = []
    try:
        for i, switch in enumerate(switches, 1):
            print(f"*** Switch {i}/{len(switches)}: {switch.name} ({switch.path})")
            with testbed(scenario, switch) as topo:
                run_dir = scenario_command(topo, scenario, RunOptions(switch, ui), group_dir, wait=False)
            if run_dir is None:
                break
            run_dirs.append(run_dir)
            if _interrupted(run_dir) and i < len(switches):
                skipped = ", ".join(s.name for s in switches[i:])
                print(f"*** Interrupted, skipping the remaining switches: {skipped}")
                break
        if run_dirs:
            finish_comparison(group_dir, run_dirs, interactive=ui)
    finally:
        if group_dir.exists():
            give_back(group_dir)


def load_switches(paths: list[str]) -> list[SwitchConfig]:
    """
    Load every switch file, reporting all problems at once. Schema files are skipped so
    `-S switches/*.json` works, and repeated names get a suffix so every run has its own directory.
    """
    switches, errors = [], []
    for path in paths:
        if path.endswith(".schema.json"):
            print(f"*** Skipping {path}, it's a schema, not a switch")
            continue
        try:
            switches.append(load_switch(path))
        except (OSError, ValueError) as e:
            errors.append(str(e))
    if errors:
        raise ValueError("\n".join(errors))
    seen = Counter()
    for switch in switches:
        seen[switch.name] += 1
        if seen[switch.name] > 1:
            switch.name = f"{switch.name}-{seen[switch.name]}"
    return switches


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="DoS-responding SDN testbed")
    parser.add_argument(
        "scenario", type=str,
        help="Scenario file (e.g. scenarios/dos.json). Sets the network size and the traffic to run."
    )
    parser.add_argument(
        "-S", "--switch", type=str, nargs="+", default=["switches/threshold_block.json"],
        help="Switch file(s) (e.g. switches/threshold_block.json). With several, the scenario runs once per "
             "switch and the runs are compared. Put the scenario before -S."
    )
    parser.add_argument(
        "--shell", action="store_true",
        help="Open the Mininet shell once the scenario finishes (one switch only)."
    )
    parser.add_argument(
        "--no-run", action="store_true",
        help="Only build the scenario's network and open the Mininet shell (`scenario` runs it from there)."
    )
    parser.add_argument(
        "--no-tui", action="store_true",
        help="Print plain progress lines instead of the live view (automatic when output isn't a terminal)."
    )
    args = parser.parse_args()
    if args.shell and args.no_run:
        parser.error("--no-run already opens the shell, drop --shell")
    try:
        scenario = load_scenario(args.scenario)
    except (OSError, ValueError) as e:
        parser.error(f"couldn't load scenario: {e}")
    try:
        switches = load_switches(args.switch)
    except ValueError as e:
        parser.error(f"couldn't load switch:\n{e}")
    if not switches:
        parser.error("no switch files given")
    if (args.shell or args.no_run) and len(switches) > 1:
        parser.error(f"--shell and --no-run work with one switch, got {len(switches)}")

    elevate_privileges()

    ui = not args.no_tui and sys.stdout.isatty()
    try:
        if len(switches) > 1:
            compare_switches(scenario, switches, ui)
        else:
            options = RunOptions(switch=switches[0], ui=ui)
            with testbed(scenario, switches[0]) as topo:
                if not args.no_run:
                    scenario_command(topo, scenario, options)
                if args.no_run or args.shell:
                    TestbedCLI(topo, options, scenario)
    except KeyboardInterrupt:
        print("\n*** Stopped")
