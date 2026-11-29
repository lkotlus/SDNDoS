import argparse
import os
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from mininet.cli import CLI

from sdndos_network.hosts import Topology, create_network, start_servers
from sdndos_switch.events import ENV_VAR as EVENT_LOG_ENV
from sdndos_traffic.runner import run_scenario
from sdndos_traffic.scenario import Scenario, load_scenario

ROOT = Path(__file__).resolve().parent
CONTROLLER_LOG = ROOT / "controller.log"
CONTROLLER_EVENTS = ROOT / "controller_events.jsonl"
OPENFLOW_PORT = 6653
RUNS_DIR = ROOT / "runs"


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


def start_controller(switch_path: str) -> subprocess.Popen:
    manager = Path(sys.executable).parent / "osken-manager"
    # Add the repo root to the osken-manager path
    env = os.environ.copy()
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(ROOT), env.get("PYTHONPATH")]))
    CONTROLLER_EVENTS.write_text("")
    env[EVENT_LOG_ENV] = str(CONTROLLER_EVENTS)
    with open(CONTROLLER_LOG, "w") as log:
        return subprocess.Popen(
            [str(manager), str(Path(switch_path).resolve())],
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
    switch_file: str
    ui: bool


def scenario_command(topo: Topology, scenario: Scenario | str, options: RunOptions):
    """Run a given scenario."""
    try:
        if isinstance(scenario, str):
            scenario = load_scenario(scenario)
        run_scenario(topo.net, scenario, RUNS_DIR, topo.servers, topo.external,
                     switch_file=options.switch_file, event_log=CONTROLLER_EVENTS, ui=options.ui)
    except (OSError, ValueError, SyntaxError) as e:
        print(f"*** Couldn't run scenario: {e}")


class TestbedCLI(CLI):
    """Mininet shell with an added scenario command."""

    def __init__(self, topo: Topology, options: RunOptions, *args, **kwargs):
        self.topo = topo
        self.options = options
        super().__init__(topo.net, *args, **kwargs)

    def do_scenario(self, line):
        path = line.strip()
        if not path:
            print("Usage: scenario <path to scenario file>")
            return
        scenario_command(self.topo, path, self.options)

    def help_scenario(self):
        print("Run a scenario file on this network, then come back to this prompt.\n"
              "Usage: scenario scenarios/dos.py    (^C stops the scenario early)")


def stop_controller(proc: subprocess.Popen, timeout: float = 5):
    proc.terminate()
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="DoS-responding SDN testbed")
    parser.add_argument(
        "-s", "--num-servers", type=int, required=True,
        help="The number of internal servers running applications."
    )
    parser.add_argument(
        "-e", "--num-external", type=int, required=True,
        help="The number of external hosts to send traffic to the internal hosts."
    )
    parser.add_argument(
        "-S", "--switch", type=str, required=False,
        default="switches/dumb_switch_block.py",
        help="Path to the switch file you want to use."
    )
    parser.add_argument(
        "--scenario", type=str, required=False,
        help="Run this scenario file automatically instead of opening the Mininet shell."
    )
    parser.add_argument(
        "--shell", action="store_true",
        help="With --scenario, open the Mininet shell once the scenario finishes."
    )
    parser.add_argument(
        "--no-tui", action="store_true",
        help="Print plain progress lines instead of the live view (automatic when output isn't a terminal)."
    )
    args = parser.parse_args()
    if args.shell and not args.scenario:
        parser.error("--shell only makes sense with --scenario (the shell opens by default)")
    scenario = None
    if args.scenario:
        try:
            scenario = load_scenario(args.scenario)
        except (OSError, ValueError, SyntaxError) as e:
            parser.error(f"couldn't load scenario: {e}")

    elevate_privileges()

    osken = None
    topo = None
    procs = []
    stopping = threading.Event()

    try:
        ensure_port_free()
        osken = start_controller(args.switch)
        wait_for_controller(osken)
        watch_controller(osken, stopping)

        topo = create_network(args.num_servers, args.num_external)
        topo.net.start()

        procs = start_servers(topo.servers)
        options = RunOptions(switch_file=args.switch, ui=not args.no_tui and sys.stdout.isatty())

        if scenario is not None:
            scenario_command(topo, scenario, options)
        if scenario is None or args.shell:
            TestbedCLI(topo, options)
    finally:
        stopping.set()

        for p in procs:
            p.terminate()

        if topo is not None:
            topo.net.stop()

        if osken is not None:
            stop_controller(osken)
