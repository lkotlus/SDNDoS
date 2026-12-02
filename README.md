# SDNDoS

**CYSE 610 Project:** using software-defined networking to automatically detect and respond to DoS attacks.

SDNDoS is a testbed for DoS detection and mitigation in an SDN. A Mininet network of servers and external hosts
connects through a single Open vSwitch, controlled by an OS-Ken (OpenFlow 1.3) controller. The controller polls
traffic statistics, runs pluggable **detectors** over them, and reacts to their alerts with pluggable
**mitigators** that install drop or rate-limit rules in the switch.

Experiments are defined in JSON:
- a **scenario** describes the network size and the traffic: benign HTTP clients plus SYN/UDP/ICMP floods,
  optionally spoofed, stacked on one timeline;
- a **switch** picks which detectors and mitigators the controller runs.

Each run is recorded and scored automatically: time to detect, mitigate and recover, service quality before,
during and after attacks, and false positives/negatives against the scenario's ground truth. Running a scenario
against several switches produces a side-by-side comparison.

![Architecture of the testbed](figures/architecture.png)

## Contents
- [Requirements](#requirements)
- [Installation](#installation)
- [Quick start](#quick-start)
- [How it works](#how-it-works)
- [Command line](#command-line)
- [Scenarios](#scenarios)
- [Switches](#switches)
- [Comparing switches](#comparing-switches)
- [The Mininet shell](#the-mininet-shell)
- [Results](#results)
- [Project layout](#project-layout)
- [Development](#development)
- [Troubleshooting](#troubleshooting)

## Requirements
- A Debian-based Linux distribution. Mininet needs root and Linux network namespaces.
- System packages, installed by `install.sh`: `mininet`, `openvswitch-switch`, `hping3`, `iptables`, `curl`, `git`.
- Python 3.12, managed by [`uv`](https://docs.astral.sh/uv/). `install.sh` installs `uv` if it isn't already present.

Python dependencies are pinned in `requirements.txt`. The main ones are Mininet 2.3.0, OS-Ken (the OpenFlow
controller), Rich (the live terminal view) and Matplotlib (figures).

## Installation
```
$ ./install.sh
$ source venv/bin/activate
```

`install.sh` installs the system packages, creates the virtual environment in `venv/` and installs the
Python dependencies into it.

## Quick start
Run a single-source SYN flood against the default switch, which blocks any host sending a server more than
200 packets per second:
```
$ python3 main.py scenarios/dos.json
```

`main.py` re-runs itself with `sudo` when needed, so expect a password prompt. It then:
1. starts the controller with the chosen switch,
2. builds the network the scenario describes and starts an HTTP server on every server host,
3. runs the scenario while a live view shows traffic, service health and controller events,
4. computes metrics and figures, then shows a summary until you press a key.

Results are saved in `runs/<timestamp>-<scenario>/<switch>/`.

To compare protections on the same attack:
```
$ python3 main.py scenarios/ddos.json -S switches/none.json switches/threshold_block.json switches/layered.json
```

## How it works

### Network
Every scenario gets the same topology, sized by the scenario file:

| Hosts | Names | Addresses | Role |
|---|---|---|---|
| Servers | `i0`, `i1`, ... | `10.0.0.1`, `10.0.0.2`, ... | Run `python3 -m http.server 80` |
| External hosts | `e0`, `e1`, ... | `10.1.0.1`, `10.1.0.2`, ... | Run the scenario's benign clients and attacks |
| Switch | `s1` | | Open vSwitch, OpenFlow 1.3 |
| Controller | `c0` | `127.0.0.1:6653` | OS-Ken, outside Mininet |

Every host connects to `s1` over a 10 Mbit/s link. Each group can have at most 254 hosts.

### Controller
The controller (`sdndos_switch/`) splits the switch into two flow tables:
- **Table 0 (mitigation):** drop and rate-limit rules installed by mitigators. Anything that isn't dropped or
  limited moves on to table 1.
- **Table 1 (forwarding):** an L2 learning switch. Unknown traffic is sent to the controller, which learns where
  hosts are and installs forwarding flows.

Every second the controller collects flow statistics from the switch and turns them into per-flow packet
rates. Each poll window goes to the **detector**, which can raise **alerts**. An alert names a victim, the
suspected sources (if any) and the measured rate. Every alert goes to the **mitigator**, which decides which
rules to install: block a source, rate-limit it, or cap everything to the victim. Rules can expire, and the
controller removes them when they do.

The controller writes everything it does (startup, alerts, rules installed and removed) to a structured event
log, which the live view and the metrics read.

### Ground truth
Because the scenario says exactly which hosts attack, when, and whom, every run can be scored without manual
labeling. See [Metrics](#metrics).

## Command line
```
$ python3 main.py -h
usage: main.py [-h] [-S SWITCH [SWITCH ...]] [--shell] [--no-run] [--no-tui]
               scenario

DoS-responding SDN testbed

positional arguments:
  scenario              Scenario file (e.g. scenarios/dos.json). Sets the
                        network size and the traffic to run.

options:
  -h, --help            show this help message and exit
  -S SWITCH [SWITCH ...], --switch SWITCH [SWITCH ...]
                        Switch file(s) (e.g. switches/threshold_block.json).
                        With several, the scenario runs once per switch and
                        the runs are compared. Put the scenario before -S.
  --shell               Open the Mininet shell once the scenario finishes (one
                        switch only).
  --no-run              Only build the scenario's network and open the Mininet
                        shell (`scenario` runs it from there).
  --no-tui              Print plain progress lines instead of the live view
                        (automatic when output isn't a terminal).
```

- **Put the scenario before `-S`.** `-S` takes every path after it, so a scenario placed after `-S` is read as
  a switch.
- **Default switch:** `switches/threshold_block.json`.
- **Stopping early:** `Ctrl+C` stops a running scenario early. The partial run is still scored, and marked as
  interrupted.

## Scenarios
A scenario is a JSON file in `scenarios/`. It sets the size of the network and lists traffic generators on a
shared timeline. All times are in seconds from the start of the scenario.

```json
{
  "$schema": "./scenario.schema.json",
  "_description": "Normal traffic with one host performing a SYN flood on i1 from 20s to 40s.",
  "name": "dos",
  "servers": 3,
  "external": 10,
  "traffic": [
    {"type": "benign", "hosts": "e0-e4", "targets": "i0-i2", "rate": 2, "duration": 60},
    {"type": "attack", "kind": "syn", "hosts": "e9", "target": "i1", "rate": 1000, "start": 20, "duration": 20}
  ]
}
```

### Included scenarios
| File | What happens |
|---|---|
| `scenarios/benign.json` | Benign traffic only. Measures the baseline and false positives. |
| `scenarios/dos.json` | One host SYN-floods `i1` at 1,000 pps from 30 s to 60 s. |
| `scenarios/ddos.json` | Five hosts SYN-flood `i1` at 100 pps each from 30 s to 60 s. Each stays under a 200 pps per-source threshold, but together they send 500 pps. |
| `scenarios/spoofed.json` | A SYN flood on `i1` from random spoofed addresses, so there is no real source to block. Two new clients first contact `i1` during the attack. |
| `scenarios/flash_crowd.json` | No attack: a proxy sends heavy legitimate traffic to `i0`, then a flash crowd converges on `i1`. Any mitigation is a false positive. |
| `scenarios/uneven_load.json` | A busy server and a quiet one; a low-rate flood on the quiet one stays under thresholds that suit the busy one. |
| `scenarios/stacked.json` | Benign traffic with a flash crowd, plus a DoS, a spoofed DoS and a DDoS against different servers, overlapping in time. |
| `demo/scenario.json` | 30-second `stacked` for live demos: a DoS, a spoofed DoS and a DDoS, 5 s apart, then a flash crowd. Pair with the `demo/switch_*` switches. |

### Top-level keys
| Key | Required | Default | Meaning |
|---|---|---|---|
| `servers` | yes | | Number of servers (`i0`...), 1–254 |
| `external` | yes | | Number of external hosts (`e0`...), 1–254 |
| `traffic` | yes | | List of generators, see below |
| `name` | no | file name | Used in run directory names |
| `tail` | no | `5` | Seconds to keep recording after the last generator ends |
| `syncookies` | no | `false` | SYN cookies on the servers. They defeat SYN floods on their own, so they're off by default. |
| `_description` | no | | Free text, saved with each run |

Any key starting with `_` is a comment and is ignored, at any level.

### Host lists
`hosts` and `targets` take a single name (`"e9"`), an inclusive range (`"e0-e4"`), or a list of either
(`["e0-e2", "e7"]`). Generators run on external hosts and target servers, and both must exist in the network
the scenario declares.

### Benign generator (`"type": "benign"`)
Simulated HTTP clients. Each host opens a new TCP connection per request to a random target, at random
intervals averaging `rate` requests per second. Every request is logged with its outcome and timings.

| Key | Default | Meaning |
|---|---|---|
| `hosts` | required | Hosts running the client |
| `targets` | required | Servers to send requests to |
| `rate` | `2.0` | Average requests per second, per host |
| `start` | `0.0` | When the clients start |
| `duration` | `60.0` | How long they run |
| `bursts` | `[]` | Periods of higher load, each `{"start", "duration", "rate"}`, with `start` relative to the generator's start |
| `timeout` | `3.0` | Seconds before a request counts as failed |
| `port` | `80` | Server port |

### Attack generator (`"type": "attack"`)
A flood from each listed host to one server, sent with `hping3`. One host is a DoS, several hosts are a DDoS.

| Key | Default | Meaning |
|---|---|---|
| `hosts` | required | Attacking hosts |
| `target` | required | The victim server |
| `kind` | `"syn"` | `"syn"`, `"udp"` or `"icmp"` |
| `rate` | `1000.0` | Packets per second, per host. `0` floods as fast as possible. |
| `start` | `10.0` | When the attack starts |
| `duration` | `20.0` | How long it lasts |
| `spoof` | `false` | Random source addresses for every packet |
| `port` | `80` | Target port |
| `drop_rsts` | `true` | Stops the attacker's kernel from answering the server's SYN-ACKs with resets, which would otherwise free the server's half-open connections and blunt a SYN flood |

### Checking a scenario
Scenarios are checked before anything starts: unknown keys (with "did you mean" suggestions), wrong types, bad
host ranges, and hosts that don't exist in the declared network. Editors that support JSON Schema also give
completion and inline errors through `scenarios/scenario.schema.json`.

## Switches
A switch is a JSON file in `switches/` that lists detectors and mitigators by `"type"`, with that class's
parameters as keys:

```json
{
  "$schema": "./switch.schema.json",
  "_description": "Block any host sending a server more than 200 pps.",
  "name": "threshold-block",
  "detectors": [{"type": "threshold", "threshold_pps": 200}],
  "mitigators": [{"type": "block_source", "block_seconds": 0}]
}
```

- **Combining:** with several detectors, every alert from any of them goes to every mitigator.
- **Empty lists:** they make a plain learning switch with no protection, the baseline for comparisons.
- **`protected_net`:** the top-level `protected_net` (default `10.0.0.0/24`, the servers) is given to every
  detector that takes it, unless the detector sets its own.

### Included switches
| File | Detectors → mitigators |
|---|---|
| `switches/none.json` | No protection (baseline) |
| `switches/threshold_block.json` | `threshold` (200 pps) → `block_source` (permanent) |
| `switches/threshold_rate_limit.json` | `threshold` (200 pps) → `rate_limit_source` (100 pps) |
| `switches/aggregate_block.json` | `aggregate` (400 pps) → `block_source` (permanent) |
| `switches/adaptive_escalating_block.json` | `adaptive` → `escalating_block` |
| `switches/entropy_protect_victim.json` | `entropy` → `protect_victim` (1 pps for 30 s) |
| `switches/spoof_defense.json` | `packet_in_rate` → `protect_victim` (1 pps for 30 s, unattributed only) + `protect_controller` |
| `switches/layered.json` | `threshold` + `aggregate` + `packet_in_rate` → `block_source` + `protect_victim` (unattributed only) + `protect_controller` |
| `demo/switch_1_threshold.json` | `threshold` → `block_source`. Stops 1 of the 3 attacks in `demo/scenario.json`. |
| `demo/switch_2_aggregate.json` | `threshold` + `aggregate` → `block_source`. Stops 2 of 3. |
| `demo/switch_3_full.json` | `threshold` + `aggregate` + `packet_in_rate` → `block_source` + `protect_victim` (unattributed only) + `protect_controller`. Stops all 3. |

`spoof_defense` targets spoofed floods. Its detector can't name real sources, so its alerts carry only the
victim, and `protect_victim` is the one mitigator that acts on those. With `unattributed_only` it leaves alerts
that do name sources to `block_source`, which is how `layered` blocks the attackers it can name and protects
the victim when it can't. `protect_victim` caps at 1 pps because a spoofed SYN flood fills the server's
half-open connection queue even at much lower rates than it sends.

### Detectors
| Type | Alerts when | Parameters (defaults) |
|---|---|---|
| `threshold` | One external host sends a server more than `threshold_pps` | `threshold_pps` (required) |
| `aggregate` | The total external rate to one server exceeds `threshold_pps`, however many sources it's spread over. Sources sending at least `min_share` of the total are named as suspects (`null` names none). | `threshold_pps` (required), `min_share` (`0.05`) |
| `adaptive` | A server's inbound rate stays above its learned mean + `k` × deviation for `sustain` polls in a row. It doesn't alert until it has learned from `warmup` polls, never learns from attack traffic, and uses `min_pps` as the floor for quiet servers. | `k` (`4.0`), `alpha` (`0.1`), `min_pps` (`50`), `warmup` (`10`), `sustain` (`2`), `min_share` (`0.05`) |
| `entropy` | Traffic concentrates on few servers: normalized entropy stays at or below `max_entropy` for `sustain` polls while the total rate is at least `min_pps`. It also counts traffic sent to the controller, so spoofed floods are seen. Needs at least two servers. | `max_entropy` (`0.5`), `min_pps` (`100`), `sustain` (`2`), `min_share` (`0.05`) |
| `packet_in_rate` | A switch port sends unmatched packets to the controller faster than `threshold_pps` for `sustain` polls. This is typical of spoofed floods, where every packet looks like a new flow. It reports the port, since spoofed addresses are useless. | `threshold_pps` (`100`), `sustain` (`2`) |

Every detector except `packet_in_rate` requires `protected_net`, which the switch file fills in by default.

### Mitigators
| Type | Response | Parameters (defaults) |
|---|---|---|
| `block_source` | Drops all traffic from each suspect to the victim. `0` seconds means permanent. | `block_seconds` (`0`) |
| `escalating_block` | Temporary blocks that get longer for repeat offenders: `base_seconds` for the first offense, multiplied by `factor` for each repeat, up to `max_seconds`. A source's record is cleared after `forgive_seconds` without an incident. | `base_seconds` (`10`), `factor` (`3`), `max_seconds` (`3600`), `forgive_seconds` (`600`) |
| `rate_limit_source` | Caps each suspect's traffic to the victim at `pps` instead of blocking it. `0` seconds means permanent. Set the detector's threshold above this cap. | `pps` (`50`), `seconds` (`0`), `burst` (`null`) |
| `protect_victim` | Caps *all* traffic to the victim at `pps` for `seconds`. Sources that had already been sending to the victim for `trust_after` seconds are let through; suspects never are. With `unattributed_only`, it only acts on alerts that name no sources, such as spoofed floods, and leaves the rest to source-level mitigators. | `pps` (`100`), `seconds` (`30`), `trust_after` (`30.0`), `burst` (`null`), `unattributed_only` (`false`) |
| `protect_controller` | Permanently caps the packets the switch sends to the controller at `pps`, so a flood of new flows can't overwhelm it | `pps` (`500`), `burst` (`null`) |

### Checking switches
Switch files are checked before anything starts, the same way scenarios are. Every detector and mitigator is
also constructed once, so invalid parameter combinations are caught up front. To check files without running
anything:
```
$ python3 -m sdndos_switch.config switches/*.json
switches/layered.json: ok (threshold+aggregate+packet_in_rate → escalating_block+protect_controller)
...
```

### Adding a detector or mitigator
1. Subclass `Detector` in `sdndos_switch/detection.py` or `Mitigator` in `sdndos_switch/mitigation.py`, with a
   unique `name`.
2. Register the class in `DETECTORS` or `MITIGATORS` in `sdndos_switch/config.py`.
3. Regenerate the editor schema:
   ```
   $ python3 -m sdndos_switch.config --schema > switches/switch.schema.json
   ```

The JSON keys are read from the constructor's parameters and type hints, so nothing else needs changing.

## Comparing switches
List several switch files to run the same scenario against each one:
```
$ python3 main.py scenarios/stacked.json -S switches/none.json switches/threshold_block.json switches/layered.json
$ python3 main.py scenarios/stacked.json -S switches/*.json
```

- **One after another:** the switches run sequentially, not at the same time. Each one gets a fresh
  controller and network, so every switch faces the same conditions. Running them simultaneously would put
  several copies of the floods on one machine and skew the results. The total time is the scenario's length
  times the number of switches.
- **Schema file skipped:** `switches/*.json` works, because `switch.schema.json` is ignored.
- **Repeated names:** they get a suffix (`threshold-block-2`), so listing the same file twice gives repeat runs.
- **`Ctrl+C`** stops the current run and skips the remaining switches. The comparison is still built from the
  runs that finished.

When all runs finish, a comparison table is shown and saved, together with two figures, next to the per-switch
runs:

![Comparison timeline](figures/comparison_timeline.png)

![Comparison summary](figures/comparison_summary.png)

- **`comparison_timeline.png`:** request success rate on the attacked servers, and the packets per second
  actually delivered to them. With up to four switches the lines share one chart; with more, each switch gets
  its own row over the others in gray.
- **`comparison_summary.png`:** success on the attacked servers during attacks, median time to mitigate, and
  benign hosts blocked or limited, per switch.

To rebuild the comparison from existing runs:
```
$ python3 -m sdndos_results.compare runs/<timestamp>-<scenario>
```

## The Mininet shell
To explore the network by hand, build it from a scenario without running the scenario:
```
$ python3 main.py scenarios/dos.json --no-run
```
`--shell` opens the same shell after a scenario finishes instead. Both work with one switch only.

The shell has one extra command, `scenario`:
```
mininet> scenario                        # runs the scenario the network was built from
mininet> scenario scenarios/ddos.json    # runs another scenario on this network
```

Another scenario works as long as its hosts exist in the running network. Scenario runs from the shell are
recorded and scored like any other.

Manual testing works as in any Mininet shell:
```
mininet> pingall
mininet> e0 ping -c 3 i1
mininet> e4 hping3 -S -p 80 -i u1000 -c 5000 i1
```
The `hping3` command sends 5,000 SYN packets (`-S`) to port 80 (`-p 80`), one every 1,000 µs (`-i u1000`),
which is 1,000 packets per second. With the default switch, `e4 ping i1` fails afterwards while `e4 ping i0`
still works, because the block only covers the attacked server.

## Results

### Live view
While a scenario runs, the terminal shows a live view:

![Live view during a run](figures/live_view.png)

- **Traffic generators:** a timeline of every generator and whether it's active.
- **Servers:** for each server, sparklines of request success and latency over the last 30 seconds, plus the
  current success rate, median latency, inbound packets per second, and a health state.
  - Each character is one second.
  - A `·` means there's no data for that second yet. Either no requests were sent then, or they haven't
    finished: a request is only logged once it completes, which can take up to its timeout during an attack.
- **Controller:** alerts and rules as they happen.

When the run ends, a summary replaces the live view and stays up until you press a key:

![End-of-run summary](figures/summary.png)

The live view turns itself off when output isn't a terminal, and can be turned off with `--no-tui`.

### Run directory
```
runs/<timestamp>-<scenario>/
├── comparison.json             # only with several switches
├── comparison_timeline.png
├── comparison_summary.png
└── <switch>/
    ├── run.json                # timing, switch file, resolved switch config, interrupted flag
    ├── scenario.json           # the scenario as it ran, defaults filled in
    ├── hosts.json              # host name → IP address
    ├── metrics.json            # everything described under Metrics
    ├── traffic/<host>.jsonl    # every benign request and its outcome
    ├── attacks/<host>.jsonl    # attack start/stop and packets sent
    ├── controller/events.jsonl # controller events during the run
    ├── switch/ports.jsonl      # switch port counters, polled every second
    ├── configs/, output/       # per-process configs and stdout/stderr
    └── figures/
        ├── overview.png        # all four panels below, stacked
        ├── latency.png
        ├── success.png
        ├── goodput.png
        ├── inbound.png
        └── series.csv          # the plotted time series
```

![Example run overview](figures/overview.png)

Every panel shades the attack periods and draws a vertical line where each attack was mitigated. The top panel
also labels each attack with how it was mitigated and how long that took.

- **Latency** is the median time of *successful* requests in each second, by the time they were sent. A gap
  in the line means no request sent in that second succeeded. When the line comes back, the first points are
  often around 1–3 s: those requests got through only after the client's TCP stack resent a lost SYN.
- **Goodput** is successful requests per second, averaged over 5 seconds.
- **Inbound** is packets per second the switch actually delivered to each server, after any mitigation.

To recompute metrics and figures for a run (for example after changing the metrics code):
```
$ python3 -m sdndos_results.report runs/<timestamp>-<scenario>/<switch>
```

### Metrics
Per attack:

| Metric | Definition |
|---|---|
| Time to detect | Seconds from the attack's start to the first alert that names its victim or one of its hosts |
| Time to mitigate | Seconds from the attack's start to the first drop/limit rule covering its traffic to the victim |
| Time to recover | Seconds from the attack's start until the victim's success rate is back to 90% of its baseline for 3 seconds in a row. `0` if service never dropped below that. |

Alerts and rules count toward an attack from its start until 5 seconds after it ends.

Per server, for the periods **before**, **during** and **after** attacks: request success rate, median and
95th-percentile latency, and goodput. For the period during attacks, the change in latency and goodput
relative to before is included.

Against the scenario's ground truth:

| Metric | Definition |
|---|---|
| Benign hosts hit (false positives) | Benign hosts that had a block or rate limit placed on them |
| Attackers missed (false negatives) | Attacking hosts (not spoofed) that were never blocked or limited |
| False alerts | Alerts that name neither an attacked server (during its attack) nor an attacker |

## Project layout
```
main.py                 Entry point: controller, network, scenario runs, comparisons, shell
install.sh              System packages and virtual environment
scenarios/              Scenario files and their JSON schema
switches/               Switch files and their JSON schema
sdndos_network/         Mininet topology and HTTP servers
sdndos_switch/          The controller
  app.py                  The OS-Ken app, built from a switch file
  base.py                 Flow tables, statistics polling, rule bookkeeping
  config.py               Switch file loading and schema generation
  detection.py            Detectors
  mitigation.py           Mitigators
  actions.py              What mitigators can do to the switch
  events.py, models.py    Event log and shared data types
sdndos_traffic/         Scenario loading and running
  scenario.py             Scenario file loading and checks
  runner.py               Starts generators, records the run
  benign_client.py        HTTP client run on each benign host
  attack.py               hping3 wrapper run on each attacking host
sdndos_results/         Metrics, live view, figures, comparisons
```

## Development
Install the development tools and lint:
```
$ ./venv/bin/python3 -m pip install -r requirements-dev.txt
$ ruff check .
```

The two JSON schemas exist only for editor support; the loaders are the authority.
`switches/switch.schema.json` is generated from the detector and mitigator classes, so regenerate it whenever
they change (see [Adding a detector or mitigator](#adding-a-detector-or-mitigator)).
`scenarios/scenario.schema.json` is written by hand, so keep it in step with `sdndos_traffic/scenario.py`.

## Troubleshooting
- **A run was interrupted and left Mininet state behind:**
  ```
  $ sudo mn -c
  ```
- **"Port 6653 is already in use":** a controller from an earlier run is still running. Find it with
  `sudo ss -ltnp | grep 6653`, or clear it with `sudo pkill -f osken-manager` followed by `sudo mn -c`.
- **The controller exits or misbehaves:** its output is in `controller.log` in the repository root, and its
  latest events in `controller_events.jsonl`. Both are overwritten every time a controller starts.
- **A SYN flood has no effect:** make sure the scenario doesn't set `"syncookies": true` or
  `"drop_rsts": false`. Either one lets the server shrug off the flood.
