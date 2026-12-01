"""
Engine: connects the parts.  traffic -> firewall check -> AI detector -> responder
"""
import os

import pandas as pd

from .detector import HybridDetector
from .responder import Firewall, Policy, Responder
from .simulator import TrafficSimulator

EVENT_COLUMNS = ["time", "src_ip", "true_label", "predicted", "confidence",
                 "anomaly_score", "action", "reason", "why"]


class IDSEngine:
    def __init__(self, mode="simulate", policy=None, simulator=None, log_path="logs/events.csv"):
        self.detector = HybridDetector()
        self.responder = Responder(Firewall(mode), policy or Policy())
        self.sim = simulator or TrafficSimulator()
        self.log_path = log_path
        if log_path:
            os.makedirs(os.path.dirname(log_path), exist_ok=True)
            pd.DataFrame(columns=EVENT_COLUMNS).to_csv(log_path, index=False)

    def step(self) -> pd.DataFrame:
        """Process one tick of traffic. Returns one row per flow."""
        batch = self.sim.next_batch()
        now = float(batch["time"].iloc[0])
        self.responder.expire(now)

        dropped = batch["src_ip"].map(lambda ip: self.responder.is_blocked(ip, now))
        ev = batch[["time", "src_ip", "true_label"]].copy()
        for c in ["predicted", "reason", "why"]:
            ev[c] = ""
        ev["confidence"] = 0.0
        ev["anomaly_score"] = 0.0
        ev["action"] = "DROPPED"
        ev.loc[dropped, "reason"] = "IP is already blocked"

        live = batch[~dropped]
        if len(live):
            res = self.detector.analyze(live)
            ev.loc[live.index, ["predicted", "confidence", "anomaly_score", "why"]] = \
                res[["predicted", "confidence", "anomaly_score", "why"]].values
            for i in live.index:
                action, reason = self.responder.decide(
                    ev.at[i, "src_ip"], ev.at[i, "predicted"], float(ev.at[i, "confidence"]),
                    float(ev.at[i, "anomaly_score"]), now)
                ev.at[i, "action"] = action
                ev.at[i, "reason"] = reason
        ev = ev[EVENT_COLUMNS]
        ev["confidence"] = ev["confidence"].astype(float)
        ev["anomaly_score"] = ev["anomaly_score"].astype(float)

        if self.log_path:
            ev[ev["action"] != "ALLOW"].to_csv(self.log_path, mode="a", header=False,
                                               index=False)
        return ev

    def shutdown(self):
        self.responder.unblock_all()
