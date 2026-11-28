"""
Normal traffic with one host performing a SYN flood on i1 from 20s to 40s. Requires
at least 3 servers and 10 external hsots.
"""

from sdndos_traffic.scenario import Attack, Benign, Scenario, hosts

SCENARIO = Scenario(
    name="dos",
    traffic=[
        Benign(hosts=hosts("e", 0, 5), targets=hosts("i", 0, 3), rate=2, duration=60),
        Attack(hosts=["e9"], target="i1", rate=1000, start=20, duration=20),
    ],
)
