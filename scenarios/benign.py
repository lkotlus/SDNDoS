"""
Normal traffic. Measures baseline latency and false positive, requires
a minimum of 3 servers and 5 external hosts.
"""

from sdndos_traffic.scenario import Benign, Scenario, hosts

SCENARIO = Scenario(
    name="benign",
    traffic=[
        Benign(hosts=hosts("e", 0, 5), targets=hosts("i", 0, 3), rate=2, duration=60),
    ],
)
