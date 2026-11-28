"""
Runs a scenario on the Mininet network. Starts every generator inside the respective host,
allows the scenario to finish, stops everything, and leaves all logs in the run directory:
    - Location: runs/[timestamp]-[name]/
    - Scenario information: scenario.json
    - Start/end and if the run was itnerrupted: run.json
    - All benign packets sent: traffic/<host>.jsonl
    - Attack start/stop and packets sent: attacks/<host>.jsonl
    - Config and stdout/stderr (for debug): configs/, output/
"""

import json
import os
import sys
import time
from datetime import datetime
from pathlib import Path

from sdndos_traffic.scenario import Attack, Benign, Scenario

SCRIPTS = Path(__file__).resolve().parent
# Time between processes and scenario start
LEAD_SECONDS = 2.0
# Extra time for the processes to finish after the scenario
GRACE_SECONDS = 10.0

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


def run_scenario(net, scenario: Scenario, runs_dir: str | Path, servers: list, external: list) -> Path:
    """Run a scenario to completion and return the run directory."""
    by_name = {h.name: h for h in [*servers, *external]}
    scenario.validate({h.name for h in external}, {h.name for h in servers})

    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    run_dir = Path(runs_dir) / f"{stamp}-{scenario.name}"
    for sub in ("configs", "output", "traffic", "attacks"):
        (run_dir / sub).mkdir(parents=True, exist_ok=True)
    (run_dir / "scenario.json").write_text(json.dumps(scenario.to_dict(), indent=2))

    procs = []
    cleanups = []  # (host, command) pairs that undo per-run host settings
    interrupted = False
    failed = []
    start_at = end_at = None
    try:
        _prepare_hosts(scenario, servers, by_name, cleanups)
        start_at = time.time() + LEAD_SECONDS
        end_at = start_at + scenario.duration
        _launch(scenario, run_dir, by_name, stamp, start_at, procs)
        interrupted = _wait(scenario, run_dir, procs, end_at)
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

        failed = [i for i, p in enumerate(procs) if p.returncode not in (0, -15)]
        (run_dir / "run.json").write_text(json.dumps({
            "start": start_at, "end": time.time(), "planned_end": end_at,
            "interrupted": interrupted, "failed_processes": len(failed),
        }, indent=2))
        _give_back(run_dir)

    if failed and not interrupted:
        print(f"*** WARNING: {len(failed)} traffic process(es) failed, see {run_dir / 'output'}")
    print(f"*** Scenario {'interrupted' if interrupted else 'finished'}, logs in {run_dir}")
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


def _wait(scenario: Scenario, run_dir: Path, procs: list, end_at: float) -> bool:
    """Wait for the scenario to finish and return True if it was stopped with CTRL+C."""
    print(f"*** Running scenario {scenario.name!r} for {scenario.duration:.0f}s, logging to {run_dir}")
    print("*** Press ^C to stop it early")
    last_report = None
    try:
        while time.time() < end_at + GRACE_SECONDS:
            if all(p.poll() is not None for p in procs) and time.time() >= end_at:
                break
            remaining = int(end_at - time.time())
            if remaining > 0 and remaining % 10 == 0 and remaining != last_report:
                print(f"*** {remaining}s left", flush=True)
                last_report = remaining
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\n*** Scenario interrupted, stopping traffic")
        return True
    return False


def _give_back(path: Path):
    """Return file ownership to the original user."""
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if uid is None or gid is None:
        return
    for p in [path.parent, path, *path.rglob("*")]:
        try:
            os.chown(p, int(uid), int(gid))
        except OSError:
            pass
