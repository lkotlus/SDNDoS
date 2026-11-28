"""
Normal traffic with five hosts performing a SYN flood on i1 together from 20s to 40s. Each sends
150 pps, under a 200 pps threshold, but 750 pps combined. Requires at least 3 servers and 10 
external hosts.
"""

from sdndos_traffic.scenario import Attack, Benign, Scenario, hosts

SCENARIO = Scenario(
    name="ddos",
    traffic=[
        Benign(hosts=hosts("e", 0, 5), targets=hosts("i", 0, 3), rate=2, duration=60),
        Attack(hosts=hosts("e", 5, 10), target="i1", rate=150, start=20, duration=20),
    ],
)
