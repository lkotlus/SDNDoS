"""
Everything at once. Requires at least 3 servers and 10 external hosts.
"""

from sdndos_traffic.scenario import Attack, Benign, Burst, Scenario, hosts

SCENARIO = Scenario(
    name="stacked",
    traffic=[
        Benign(hosts=hosts("e", 0, 4), targets=hosts("i", 0, 3), rate=2, duration=80,
               bursts=[Burst(start=60, duration=10, rate=20)]),
        Attack(hosts=["e4"], target="i1", rate=1000, start=15, duration=20),
        Attack(hosts=["e5"], target="i2", rate=1000, start=25, duration=20, spoof=True),
        Attack(hosts=hosts("e", 6, 10), target="i0", rate=150, start=35, duration=20),
    ],
)
