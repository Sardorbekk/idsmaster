"""Javob siyosati va tarmoqlararo ekran buyruqlari (3.5-bo'lim)."""
from __future__ import annotations

import ipaddress
import platform
import subprocess
from collections import defaultdict, deque
from dataclasses import dataclass, field

from .detector import Verdict

CLASS_WEIGHT = {"DoS": 1.0, "Probe": 1.0, "R2L": 1.0, "U2R": 2.0, "Anomaly": 0.5,
                # veb-trafik (Cloudflare rejimi) sinflari
                "Flood": 1.5, "Scan": 1.0, "BruteForce": 1.5, "Injection": 2.0}


@dataclass
class ResponsePolicy:
    window_seconds: float = 600.0      # signallar jamlanadigan vaqt oynasi
    limit_score: float = 1.0           # trafikni cheklash chegarasi
    block_score: float = 3.0           # bloklash chegarasi
    anomaly_weight: float = 0.5        # faqat avtoenkoder bergan signal og'irligi
    min_confidence: float = 0.5        # bundan past ishonchda og'irlik ikki baravar kamayadi
    block_ttl: float = 600.0           # birinchi blok muddati, soniya
    max_block_ttl: float = 86400.0     # takroriy bloklarda eng katta muddat
    rate_limit: str = "20/second"      # cheklangan manba uchun paketlar tezligi
    source_check: bool = True          # manba javobgarligini tekshirish
    context_weight: float = 0.0        # "kontekstli" signal og'irligi
    burst_conns: int = 20              # 2 soniyadagi jadal ulanishlar chegarasi
    whitelist: list = field(default_factory=lambda: ["127.0.0.0/8"])


@dataclass
class Action:
    action: str                        # pass, alert, rate_limit, block, dropped, whitelisted
    src_ip: str
    score: float = 0.0
    ttl: float = 0.0
    commands: list = field(default_factory=list)


def _check_ip(ip: str) -> str:
    """Buyruqqa faqat haqiqiy IPv4 manzil kiritiladi (buyruq in'eksiyasidan himoya)."""
    return str(ipaddress.IPv4Address(ip))


class Firewall:
    """nftables, iptables yoki Windows Firewall (netsh) buyruqlarini shakllantiradi.

    dry_run=True (sukut): buyruqlar bajarilmaydi, faqat qaytariladi va jurnalga yoziladi.
    """

    def __init__(self, backend: str = "auto", dry_run: bool = True, rate: str = "20/second",
                 log_path: str | None = None):
        if backend == "auto":
            backend = "netsh" if platform.system() == "Windows" else "nftables"
        if backend not in ("nftables", "iptables", "netsh"):
            raise ValueError(f"Noma'lum backend: {backend}")
        self.backend, self.dry_run, self.rate, self.log_path = backend, dry_run, rate, log_path

    def setup_commands(self) -> list[str]:
        if self.backend == "nftables":
            return [
                "nft add table inet aiqalqon",
                "nft add set inet aiqalqon blocklist { type ipv4_addr; flags timeout; }",
                "nft add set inet aiqalqon ratelimit { type ipv4_addr; flags timeout; }",
                "nft add chain inet aiqalqon guard { type filter hook prerouting priority -300; "
                "policy accept; }",
                "nft add rule inet aiqalqon guard ip saddr @blocklist drop",
                f"nft add rule inet aiqalqon guard ip saddr @ratelimit limit rate over {self.rate} drop",
            ]
        if self.backend == "iptables":
            return ["ipset create aiqalqon_block hash:ip timeout 0",
                    "ipset create aiqalqon_limit hash:ip timeout 0",
                    "iptables -t raw -I PREROUTING -m set --match-set aiqalqon_block src -j DROP"]
        return []

    def _run(self, cmds: list[str]) -> list[str]:
        if self.log_path:
            with open(self.log_path, "a", encoding="utf-8") as fh:
                fh.writelines(("# " if self.dry_run else "") + c + "\n" for c in cmds)
        if not self.dry_run:
            for c in cmds:
                subprocess.run(c, shell=True, check=False, capture_output=True)
        return cmds

    def block(self, ip: str, ttl: float) -> list[str]:
        ip = _check_ip(ip)
        t = int(ttl)
        if self.backend == "nftables":
            cmd = [f"nft add element inet aiqalqon blocklist {{ {ip} timeout {t}s }}"]
        elif self.backend == "iptables":
            cmd = [f"ipset add aiqalqon_block {ip} timeout {t} -exist"]
        else:  # Windows: muddat tugagach qoidani dastur o'zi o'chiradi
            cmd = [f'netsh advfirewall firewall add rule name="AI-Qalqon block {ip}" dir=in '
                   f"action=block remoteip={ip}"]
        return self._run(cmd)

    def unblock(self, ip: str) -> list[str]:
        ip = _check_ip(ip)
        if self.backend == "netsh":
            return self._run([f'netsh advfirewall firewall delete rule name="AI-Qalqon block {ip}"'])
        return []  # nftables/ipset: element muddati tugaganda yadro o'zi o'chiradi

    def limit(self, ip: str, ttl: float) -> list[str]:
        ip = _check_ip(ip)
        t = int(ttl)
        if self.backend == "nftables":
            return self._run([f"nft add element inet aiqalqon ratelimit {{ {ip} timeout {t}s }}"])
        if self.backend == "iptables":
            return self._run([f"ipset add aiqalqon_limit {ip} timeout {t} -exist"])
        return []  # Windows Firewall tezlikni cheklashni qo'llab-quvvatlamaydi: faqat ogohlantirish


class ResponseEngine:
    """Har bir manba uchun signallarni jamlaydi va javob chorasini tanlaydi."""

    def __init__(self, policy: ResponsePolicy | None = None, firewall: Firewall | None = None):
        self.policy = policy or ResponsePolicy()
        self.firewall = firewall or Firewall(dry_run=True)
        self._nets = [ipaddress.ip_network(n) for n in self.policy.whitelist]
        self._events = defaultdict(deque)          # manba -> (vaqt, og'irlik)
        self._offences = defaultdict(int)          # manba -> avvalgi bloklar soni
        self._blocked_until: dict[str, float] = {}
        self._limited_until: dict[str, float] = {}

    def _is_whitelisted(self, ip: str) -> bool:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(a in n for n in self._nets)

    def is_blocked(self, ip: str, ts: float) -> bool:
        return self._blocked_until.get(ip, -1.0) > ts

    def blocked(self, ts: float) -> dict[str, float]:
        return {ip: t for ip, t in self._blocked_until.items() if t > ts}

    def expire(self, ts: float) -> list[str]:
        done = [ip for ip, t in self._blocked_until.items() if t <= ts]
        for ip in done:
            self.firewall.unblock(ip)
            del self._blocked_until[ip]
        return done

    def _is_contextual(self, v: Verdict, flow: dict | None) -> bool:
        """Signal manbaning o'z xatti-harakati bilan emas, nishon atrofidagi holat bilan
        bog'liqmi?"""
        p = self.policy
        if not p.source_check or flow is None or "src_bad_rate" not in flow:
            return False  # manba statistikasi yo'q (masalan, NSL-KDD yozuvi)
        if v.label not in ("DoS", "Probe", "Anomaly"):
            return False
        return (flow.get("flag") == "SF" and flow["src_bad_rate"] == 0.0
                and flow.get("src_count_2s", 0) < p.burst_conns)

    def _weight(self, v: Verdict, flow: dict | None = None) -> float:
        if v.detector in ("autoencoder", "anomaly"):
            w = self.policy.anomaly_weight
        else:
            w = CLASS_WEIGHT.get(v.label, 1.0)
            if v.confidence < self.policy.min_confidence:
                w *= 0.5
        return w * self.policy.context_weight if self._is_contextual(v, flow) else w

    def handle(self, ts: float, src_ip: str, verdict: Verdict, flow: dict | None = None) -> Action:
        p = self.policy
        if self.is_blocked(src_ip, ts):
            return Action("dropped", src_ip)  # ekran paketni allaqachon tashlab yuborgan
        if not verdict.is_attack:
            return Action("pass", src_ip)
        if self._is_whitelisted(src_ip):
            return Action("whitelisted", src_ip)  # faqat ogohlantirish
        events = self._events[src_ip]
        events.append((ts, self._weight(verdict, flow)))
        while events and events[0][0] < ts - p.window_seconds:
            events.popleft()
        score = sum(w for _, w in events)
        if score >= p.block_score:
            ttl = min(p.block_ttl * (2 ** self._offences[src_ip]), p.max_block_ttl)
            self._offences[src_ip] += 1
            self._blocked_until[src_ip] = ts + ttl
            events.clear()
            return Action("block", src_ip, score, ttl, self.firewall.block(src_ip, ttl))
        if score >= p.limit_score and self._limited_until.get(src_ip, 0.0) <= ts:
            self._limited_until[src_ip] = ts + p.window_seconds
            return Action("rate_limit", src_ip, score, p.window_seconds,
                          self.firewall.limit(src_ip, p.window_seconds))
        return Action("alert", src_ip, score)
