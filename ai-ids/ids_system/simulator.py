"""
Traffic simulator ("replay mode").

It replays real CIC-IDS2017 flows from the TEST set (flows the AI never saw
during training) as if they were arriving live. The original CSV files do not
contain IP addresses, so each flow gets a source IP:
  - normal users:   10.10.x.x (a local network)
  - attackers:      documentation-only ranges 198.51.100.x and 203.0.113.x,
                    which never belong to real computers, so even "enforce"
                    mode cannot block a real address by accident
  - Bot:            infected computers inside the local network (10.10.66.x)

Every tick = 1 simulated second. Normal traffic flows all the time and
attack campaigns start randomly (or when you press a button in the dashboard).
"""
import numpy as np
import pandas as pd

from common import NORMAL, load_split

ATTACKERS = {
    "DDoS": [f"198.51.100.{i}" for i in range(10, 40)],     # many sources
    "DoS": ["203.0.113.10", "203.0.113.11"],
    "PortScan": ["203.0.113.20"],
    "BruteForce": ["203.0.113.30"],
    "WebAttack": ["203.0.113.40"],
    "Infiltration": ["203.0.113.50"],
    "Bot": ["10.10.66.1", "10.10.66.2", "10.10.66.3"],
}
FLOWS_PER_TICK = {"DDoS": 30, "DoS": 15, "PortScan": 20, "BruteForce": 8,
                  "WebAttack": 6, "Bot": 4, "Infiltration": 1}


class TrafficSimulator:
    def __init__(self, normal_per_tick=40, auto_attacks=True, attack_chance=0.06, seed=7,
                 data_path="data/clean.parquet"):
        _, X_test, _, y_test = load_split(data_path)
        self.X = X_test.reset_index(drop=True)
        self.y = y_test
        self.rng = np.random.default_rng(seed)
        self.pools = {c: np.where(self.y == c)[0] for c in set(self.y)}
        self.normal_ips = [f"10.10.{a}.{b}" for a in range(1, 4) for b in range(2, 102)]
        self.normal_per_tick = normal_per_tick
        self.auto_attacks = auto_attacks
        self.attack_chance = attack_chance
        self.campaigns = {}          # attack -> ticks left
        self.tick = 0

    @property
    def attack_types(self):
        return [a for a in ATTACKERS if a in self.pools]

    def launch(self, attack, duration=None):
        self.campaigns[attack] = duration or int(self.rng.integers(10, 20))

    def next_batch(self):
        self.tick += 1
        if self.auto_attacks and not self.campaigns and self.rng.random() < self.attack_chance:
            self.launch(str(self.rng.choice(self.attack_types)))

        idx, ips = [], []
        n = self.rng.poisson(self.normal_per_tick)
        idx.append(self.rng.choice(self.pools[NORMAL], n))
        ips += list(self.rng.choice(self.normal_ips, n))
        for attack in list(self.campaigns):
            k = max(1, self.rng.poisson(FLOWS_PER_TICK[attack]))
            idx.append(self.rng.choice(self.pools[attack], k))
            ips += list(self.rng.choice(ATTACKERS[attack], k))
            self.campaigns[attack] -= 1
            if self.campaigns[attack] <= 0:
                del self.campaigns[attack]

        idx = np.concatenate(idx)
        batch = self.X.iloc[idx].reset_index(drop=True)
        batch.insert(0, "true_label", self.y[idx])
        batch.insert(0, "src_ip", ips)
        batch.insert(0, "time", float(self.tick))
        return batch.sample(frac=1, random_state=int(self.rng.integers(1e9))).reset_index(drop=True)
