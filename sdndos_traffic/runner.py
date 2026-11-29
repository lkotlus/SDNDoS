"""
Runs a scenario on the Mininet network. Starts every generator inside the respective host,
allows the scenario to finish, stops everything, and leaves all logs in the run directory:
    - Location: runs/[timestamp]-[name]/
    - Scenario information: scenario.json
    - Start/end and if the run was itnerrupted: run.json
    - All benign packets sent: traffic/<host>.jsonl
    - Attack start/stop and packets sent: attacks/<host>.jsonl
    - Config and stdout/stderr (for debug): configs/, output/
    - Host names to IPs: hosts.json
    - Controller events during the run (alerts, mitigations): controller/events.jsonl
    - Switch port counters, once a second: switch/ports.jsonl
    - Metrics and figures, built when the run ends: metrics.json, figures/
"""

import json
import os
import re
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

from sdndos_results.live import LiveView
from sdndos_results.report import finish_run
from sdndos_traffic.scenario import Attack, Benign, Scenario

SCRIPTS = Path(__file__).resolve().parent
# Time between processes and scenario start
LEAD_SECONDS = 2.0
# Extra time for the processes to finish after the scenario
GRACE_SECONDS = 10.0
PORT_POLL_SECONDS = 1.0
PORT_STATS = re.compile(
    r"port\s+(\S+?):\s+rx pkts=(\d+), bytes=(\d+), drop=(\d+).*?"
    r"tx pkts=(\d+), bytes=(\d+), drop=(\d+)", re.S)

# Methods of dropping a host's outgoing TCP RST
RST_DROP_RULES = [
    ("iptables -I OUTPUT -p tcp --tcp-flags RST RST -j DROP",
     "iptables -D OUTPUT -p tcp --tcp-flags RST RST -j DROP"),
    ("nft add table inet sdndos && nft 'add chain inet sdndos out { type filter hook output priority 0; }'"
     " && nft add rule inet sdndos out 'tcp flags & rst == rst drop'",
     "nft delete table inet sdndos"),
]


def _succeeds(host, cmd: str) -> bool:
    """Run a shell command inside a host and report if it exited with 0."""
    return host.cmd(f"{{ {cmd} ; }} >/dev/null 2>&1; echo $?").strip().endswith("0")


def _drop_rsts(host) -> str:
    """Install the RST dropping rule in the host."""
    for add, remove in RST_DROP_RULES:
        if _succeeds(host, add):
            return remove
    raise RuntimeError(f"Couldn't drop RSTs on {host.name}: neither iptables nor nft worked")


class PortPoller(threading.Thread):
    """Samples each switch port packet and byte counters."""

    def __init__(self, switch, out_path: Path):
        super().__init__(name="port-poller", daemon=True)
        self.switch_name = switch.name
        self.out_path = out_path
        self.stop_event = threading.Event()
        self.port_hosts = {}
        for intf, port in switch.ports.items():
            link = getattr(intf, "link", None)
            if link is not None:
                other = link.intf1 if link.intf2 is intf else link.intf2
                self.port_hosts[str(port)] = other.node.name

    def run(self):
        with open(self.out_path, "a", buffering=1) as out:
            while not self.stop_event.is_set():
                t = time.time()
                try:
                    result = subprocess.run(["ovs-ofctl", "-O", "OpenFlow13", "dump-ports", self.switch_name],
                                            capture_output=True, text=True, timeout=5)
                except (OSError, subprocess.TimeoutExpired):
                    result = None
                for m in PORT_STATS.finditer(result.stdout if result else ""):
                    port = m.group(1)
                    out.write(json.dumps({
                        "t": t, "port": port, "host": self.port_hosts.get(port),
                        "rx_packets": int(m.group(2)), "rx_bytes": int(m.group(3)), "rx_dropped": int(m.group(4)),
                        "tx_packets": int(m.group(5)), "tx_bytes": int(m.group(6)), "tx_dropped": int(m.group(7)),
                    }) + "\n")
                self.stop_event.wait(max(PORT_POLL_SECONDS - (time.time() - t), 0.05))

    def stop(self):
        self.stop_event.set()
        self.join(timeout=5)


def _controller_info(event_log: Path | None) -> dict | None:
    """Detector and mitigator the controller reported when started."""
    if event_log is None or not event_log.exists():
        return None
    info = None
    for line in event_log.read_text().splitlines():
        if '"startup"' in line:
            try:
                info = json.loads(line)
            except json.JSONDecodeError:
                pass
    return {k: info[k] for k in ("switch", "detector", "mitigator", "config") if k in info} if info else None


def _copy_events(event_log: Path | None, offset: int, since: float, out_path: Path):
    """Copy the controller events written during this run into the run directory"""
    out_path.parent.mkdir(exist_ok=True)
    with open(out_path, "w") as out:
        if event_log is None or not event_log.exists():
            return
        with open(event_log) as f:
            f.seek(offset)
            for line in f:
                try:
                    if json.loads(line)["t"] >= since:
                        out.write(line)
                except (json.JSONDecodeError, KeyError):
                    pass


def run_scenario(net, scenario: Scenario, runs_dir: str | Path, servers: list, external: list,
                 switch_file: str | None = None, event_log: Path | None = None, ui: bool = True,
                 run_name: str | None = None, wait: bool | None = None) -> Path:
    """
    Run a scenario to completion and return the run directory. The run goes into 
    runs_dir/run_name. Wait determines if the summary waits for a key and defaults to UI.
    """
    by_name = {h.name: h for h in [*servers, *external]}
    scenario.validate({h.name for h in external}, {h.name for h in servers})

    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    run_dir = Path(runs_dir) / (run_name or f"{stamp}-{scenario.name}")
    for sub in ("configs", "output", "traffic", "attacks", "controller", "switch"):
        (run_dir / sub).mkdir(parents=True, exist_ok=True)
    (run_dir / "scenario.json").write_text(json.dumps(scenario.to_dict(), indent=2))
    (run_dir / "hosts.json").write_text(json.dumps({h: node.IP() for h, node in by_name.items()}, indent=2))
    controller = _controller_info(event_log)
    events_offset = event_log.stat().st_size if event_log is not None and event_log.exists() else 0

    procs = []
    cleanups = []  # (host, command) pairs that undo per-run host settings
    interrupted = False
    failed = []
    start_at = end_at = None
    poller = PortPoller(net.switches[0], run_dir / "switch" / "ports.jsonl")
    try:
        _prepare_hosts(scenario, servers, by_name, cleanups)
        start_at = time.time() + LEAD_SECONDS
        end_at = start_at + scenario.duration
        _launch(scenario, run_dir, by_name, stamp, start_at, procs)
        poller.start()
        view = LiveView(run_dir, scenario, {h: n.IP() for h, n in by_name.items()}, [s.name for s in servers],
                        start_at, end_at, event_log, events_offset, controller, switch_file) if ui else None
        interrupted = _wait(scenario, run_dir, procs, end_at, view)
    finally:
        for p in procs:
            if p.poll() is None:
                p.terminate()
        for p in procs:
            try:
                p.wait(timeout=5)
            except Exception:
                p.kill()
        for host, cmd in cleanups:
            host.cmd(cmd)

        if poller.is_alive():
            poller.stop()

        failed = [i for i, p in enumerate(procs) if p.returncode not in (0, -15)]
        _copy_events(event_log, events_offset, (start_at or time.time()) - LEAD_SECONDS,
                     run_dir / "controller" / "events.jsonl")
        (run_dir / "run.json").write_text(json.dumps({
            "start": start_at, "end": time.time(), "planned_end": end_at,
            "interrupted": interrupted, "failed_processes": len(failed),
            "switch_file": switch_file, "controller": controller,
        }, indent=2))
        _give_back(run_dir)

    if failed and not interrupted:
        print(f"*** WARNING: {len(failed)} traffic process(es) failed, see {run_dir / 'output'}")
    print(f"*** Scenario {'interrupted' if interrupted else 'finished'}, logs in {run_dir}")
    if start_at is not None:
        finish_run(run_dir, interactive=ui if wait is None else wait)
        _give_back(run_dir)
    return run_dir


def _prepare_hosts(scenario: Scenario, servers: list, by_name: dict, cleanups: list):
    """Apply the scenario server and attacker settings prior to traffic."""
    for server in servers:
        if not _succeeds(server, f"sysctl -qw net.ipv4.tcp_syncookies={int(scenario.syncookies)}"):
            raise RuntimeError(f"Couldn't set SYN cookies on {server.name}")
    rst_hosts = {h for g in scenario.traffic
                 if isinstance(g, Attack) and g.kind == "syn" and g.drop_rsts for h in g.hosts}
    for name in sorted(rst_hosts):
        cleanups.append((by_name[name], _drop_rsts(by_name[name])))


def _launch(scenario: Scenario, run_dir: Path, by_name: dict, stamp: str, start_at: float, procs: list):
    """Start a traffic process per pair, all waiting for the start time."""
    for index, gen in enumerate(scenario.traffic):
        for host_name in gen.hosts:
            host = by_name[host_name]
            if isinstance(gen, Benign):
                script = SCRIPTS / "benign_client.py"
                log = run_dir / "traffic" / f"{host_name}.jsonl"
                cfg = {
                    "host": host_name, "log": str(log), "start_at": start_at + gen.start,
                    "duration": gen.duration, "rate": gen.rate, "port": gen.port, "timeout": gen.timeout,
                    "targets": [by_name[t].IP() for t in gen.targets],
                    "bursts": [vars(b) for b in gen.bursts],
                    "seed": f"{stamp}-{index}-{host_name}",
                }
            else:
                assert isinstance(gen, Attack)
                script = SCRIPTS / "attack.py"
                log = run_dir / "attacks" / f"{host_name}.jsonl"
                cfg = {
                    "host": host_name, "log": str(log), "start_at": start_at + gen.start,
                    "duration": gen.duration, "rate": gen.rate, "kind": gen.kind,
                    "spoof": gen.spoof, "port": gen.port, "target": by_name[gen.target].IP(),
                }
            cfg_path = run_dir / "configs" / f"{index}-{host_name}.json"
            cfg_path.write_text(json.dumps(cfg, indent=2))
            out = open(run_dir / "output" / f"{index}-{host_name}.txt", "w")
            procs.append(host.popen([sys.executable, "-I", str(script), str(cfg_path)],
                                    stdout=out, stderr=out))
            out.close()


def _wait(scenario: Scenario, run_dir: Path, procs: list, end_at: float, view: LiveView | None = None) -> bool:
    """
    Wait for the scenario to finish and return True if it was stopped with CTRL+C.
    """
    print(f"*** Running scenario {scenario.name!r} for {scenario.duration:.0f}s, logging to {run_dir}")
    print("*** Press ^C to stop it early")

    def finished():
        return time.time() >= end_at + GRACE_SECONDS or (
            time.time() >= end_at and all(p.poll() is not None for p in procs))

    try:
        if view is not None:
            from rich.live import Live

            with Live(view.render(), refresh_per_second=4, screen=True, redirect_stderr=False) as live:
                while not finished():
                    view.update()
                    live.update(view.render())
                    time.sleep(0.5)
            return False
        last_report = None
        while not finished():
            remaining = int(end_at - time.time())
            if remaining > 0 and remaining % 10 == 0 and remaining != last_report:
                print(f"*** {remaining}s left", flush=True)
                last_report = remaining
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\n*** Scenario interrupted, stopping traffic")
        return True
    return False


def give_back(path: Path):
    """Return file ownership to the original user."""
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if uid is None or gid is None:
        return
    for p in [path.parent, path, *path.rglob("*")]:
        try:
            os.chown(p, int(uid), int(gid))
        except OSError:
            pass
