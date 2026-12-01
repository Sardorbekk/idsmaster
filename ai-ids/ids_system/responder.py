"""
Responder: decides what to do with each flow and blocks attackers (IPS part).

Decision policy:
  BLOCK  the classifier says "attack" with confidence >= 90% for the 2nd time
         within 60 seconds (the 1st time is an ALERT: one odd flow from a normal
         user must not get them blocked; real attackers send many flows)
  ALERT  the classifier says "attack" with confidence 60-90%
  ALERT  the classifier says "normal" but the Autoencoder says "unusual"
         (possible unknown / zero-day attack)
  ALLOW  everything else
  An IP that gets 3 alerts within 60 seconds is also blocked.
  Blocks are temporary (default 10 minutes). Whitelisted IPs are never blocked.

Firewall modes:
  "simulate"  (default, safe) nothing on the computer changes; blocks are only recorded
  "enforce"   really blocks the IP in Windows Firewall (netsh) or Linux iptables.
              Needs administrator rights. Use only in a test lab.
"""
import ctypes
import os
import platform
import subprocess
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field

RULE_PREFIX = "AI-IDS block"


@dataclass
class Policy:
    block_confidence: float = 0.90
    alert_confidence: float = 0.60
    detections_before_block: int = 2
    alerts_before_block: int = 3
    alert_window_s: float = 60.0
    block_minutes: float = 10.0
    whitelist: set = field(default_factory=lambda: {"127.0.0.1"})


def is_admin() -> bool:
    try:
        if platform.system() == "Windows":
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


class Firewall:
    def __init__(self, mode="simulate"):
        if mode == "enforce" and not is_admin():
            raise PermissionError("Enforce mode needs administrator rights. "
                                  "Run PowerShell as administrator, or use simulate mode.")
        self.mode = mode
        self.system = platform.system()

    def _run(self, cmd):
        if self.mode != "enforce":
            return True
        return subprocess.run(cmd, capture_output=True, text=True).returncode == 0

    def block(self, ip):
        if self.system == "Windows":
            return self._run(["netsh", "advfirewall", "firewall", "add", "rule",
                              f"name={RULE_PREFIX} {ip}", "dir=in", "action=block",
                              f"remoteip={ip}"])
        return self._run(["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"])

    def unblock(self, ip):
        if self.system == "Windows":
            return self._run(["netsh", "advfirewall", "firewall", "delete", "rule",
                              f"name={RULE_PREFIX} {ip}"])
        return self._run(["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"])


class Responder:
    def __init__(self, firewall: Firewall, policy: Policy = None):
        self.fw = firewall
        self.policy = policy or Policy()
        self.blocked = {}                       # ip -> {"until", "reason", "since"}
        self.recent_alerts = defaultdict(deque)  # ip -> alert times
        self.recent_detections = defaultdict(deque)  # ip -> high-confidence detection times

    def _count(self, store, ip, now):
        q = store[ip]
        q.append(now)
        while q and now - q[0] > self.policy.alert_window_s:
            q.popleft()
        return len(q)

    def is_blocked(self, ip, now=None):
        now = now or time.time()
        return ip in self.blocked and self.blocked[ip]["until"] > now

    def _block(self, ip, reason, now):
        if ip in self.policy.whitelist or self.is_blocked(ip, now):
            return False
        self.fw.block(ip)
        self.blocked[ip] = {"since": now, "until": now + self.policy.block_minutes * 60,
                            "reason": reason}
        return True

    def expire(self, now=None):
        """Remove blocks whose time is over. Returns the list of unblocked IPs."""
        now = now or time.time()
        done = [ip for ip, b in self.blocked.items() if b["until"] <= now]
        for ip in done:
            self.fw.unblock(ip)
            del self.blocked[ip]
        return done

    def unblock_all(self):
        for ip in list(self.blocked):
            self.fw.unblock(ip)
        self.blocked.clear()

    def decide(self, ip, predicted, confidence, anomaly_score, now=None):
        """Returns (action, reason). action is BLOCK, ALERT, ALLOW or DROPPED."""
        now = now or time.time()
        p = self.policy
        if self.is_blocked(ip, now):
            return "DROPPED", "IP is already blocked"

        if predicted != "Normal" and confidence >= p.block_confidence:
            reason = f"{predicted} ({confidence * 100:.1f}% confidence)"
            if self._count(self.recent_detections, ip, now) < p.detections_before_block:
                return "ALERT", reason + ", first detection"
            self.recent_detections[ip].clear()
            if self._block(ip, reason, now):
                return "BLOCK", reason
            return "ALERT", reason + ", IP is whitelisted"

        if predicted != "Normal" and confidence >= p.alert_confidence:
            action, reason = "ALERT", f"possible {predicted} ({confidence * 100:.1f}%)"
        elif anomaly_score > 1.0:
            action, reason = "ALERT", f"unknown anomaly (score {anomaly_score:.1f}x threshold)"
        else:
            return "ALLOW", ""

        if self._count(self.recent_alerts, ip, now) >= p.alerts_before_block:
            self.recent_alerts[ip].clear()
            reason = f"repeated alerts: {reason}"
            if self._block(ip, reason, now):
                return "BLOCK", reason
        return action, reason
