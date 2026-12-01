"""Cloudflare rejimidagi asosiy sikl: o'qish -> aniqlash -> javob -> muddati tugaganlarni tozalash."""
from __future__ import annotations

import time
from collections import Counter

from .alerts import AlertManager
from .cloudflare import CloudflareFirewall, iso
from .http_detector import HttpDetector
from .responder import ResponseEngine, ResponsePolicy


def web_policy(whitelist: list[str] | None = None, block_ttl: float = 600.0) -> ResponsePolicy:
    """Veb-trafik uchun javob siyosati.

    Har bir oyna (sukut: 60 s) har bir IP uchun bitta qaror beradi. Ball:
      >= 1.0  -> Cloudflare tekshiruvi (managed challenge): odam o'tadi, bot o'tolmaydi;
      >= 3.0  -> blok (birinchi marta block_ttl, takrorlansa ikki baravar uzayadi).
    Faqat anomaliya modeli bergan signal og'irligi 0.25: 10 daqiqada 4 marta takrorlansagina
    tekshiruv qo'yiladi va o'zi yolg'iz hech qachon blokga olib kelmaydi (10 oynada eng ko'pi 2.5).
    """
    return ResponsePolicy(window_seconds=600.0, limit_score=1.0, block_score=3.0,
                          anomaly_weight=0.25, block_ttl=block_ttl, max_block_ttl=86400.0,
                          source_check=False,
                          whitelist=["127.0.0.0/8", "::1/128"] + list(whitelist or []))


class Guard:
    def __init__(self, source, detector: HttpDetector, engine: ResponseEngine,
                 firewall: CloudflareFirewall, alerts: AlertManager, window: float = 60.0,
                 lag: float = 120.0, verbose: bool = True):
        self.source, self.det, self.engine, self.fw = source, detector, engine, firewall
        self.alerts, self.window, self.lag, self.verbose = alerts, window, lag, verbose
        self.totals = Counter()

    def step(self, start: float, end: float, now: float) -> dict:
        records = self.source.fetch(start, end)
        results = self.det.analyze(records, end - start)
        actions = Counter()
        for ip, v, f in results:
            a = self.engine.handle(now, ip, v, f)
            actions[a.action] += 1
            if a.action in ("pass", "dropped"):
                continue
            flow = {"dst_ip": "", "dst_port": 443, "protocol_type": "http", "service": "http"}
            self.alerts.record(flow, v, a, now)
            if self.verbose:
                print(f"  [{v.severity.upper():8}] {a.action:10} {ip:<16} {v.label:<10} "
                      f"so'rov={f['requests']:<5} {f['rps']:.1f}/s ball={a.score:.1f}")
        expired = self.engine.expire(now) + self.fw.sweep(now)
        self.totals.update(actions)
        return {"window": (iso(start), iso(end)), "groups": len(records), "ips": len(results),
                "actions": dict(actions), "expired": len(expired)}

    def run_forever(self):
        print(f"Kuzatuv boshlandi: har {int(self.window)} s, ma'lumot kechikishi {int(self.lag)} s. "
              "To'xtatish: Ctrl+C")
        end = (time.time() - self.lag) // self.window * self.window
        try:
            while True:
                target = end + self.window
                wait = target + self.lag - time.time()
                if wait > 0:
                    time.sleep(wait)
                start, end = end, target
                try:
                    s = self.step(start, end, time.time())
                    print(f"{s['window'][0]}..{s['window'][1][11:]}  IP: {s['ips']:<5} "
                          f"choralar: {s['actions']}")
                except Exception as e:     # tarmoq xatosi siklni to'xtatmasligi kerak
                    print(f"Xato ({iso(start)}): {e}")
        except KeyboardInterrupt:
            print("To'xtatildi. Jami:", dict(self.totals))
