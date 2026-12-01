"""Elektron kutubxona sayti uchun HTTP trafik simulyatori (sinov va namoyish uchun).

Cloudflare GraphQL javobi bilan bir xil ko'rinishdagi yozuvlarni hosil qiladi:
{ts, ip, path, query, method, status, ua, country, count, bytes}.
Hujumchilar faqat hujjatlashtirish uchun ajratilgan manzillardan (RFC 5737, RFC 3849).
"""
from __future__ import annotations

import random

BROWSERS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
    "Mozilla/5.0 (Linux; Android 14; SM-A546E) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Mobile Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
]
ATTACKERS = {
    "flood": "203.0.113.10",
    "scan": "198.51.100.20",
    "brute": "192.0.2.30",
    "inject": "203.0.113.44",
}
# daqiqa raqamlari (0 dan boshlab): qaysi hujum qachon faol
DEFAULT_PLAN = {"flood": range(3, 9), "scan": range(4, 7), "brute": range(5, 10), "inject": range(6, 8)}


class SimSource:
    def __init__(self, t0: float, seed: int = 7, users: int = 40, plan: dict | None = None,
                 firewall=None, window: float = 60.0):
        self.t0, self.rng, self.window = t0, random.Random(seed), window
        self.plan = DEFAULT_PLAN if plan is None else plan
        self.firewall = firewall
        self.users = [f"10.20.{i // 200}.{i % 200 + 10}" for i in range(users)]
        self.users.append("2001:db8::42")      # IPv6 foydalanuvchi
        self.heavy_reader = "10.30.0.5"          # ko'p sahifa o'qiydigan qonuniy foydalanuvchi

    def _edge(self, ip: str, status: int) -> int:
        """Cloudflare'da qoida bo'lsa: blok - 403; tekshiruv - bot o'tolmaydi (403),
        odam tekshiruvdan o'tib, odatdagidek davom etadi."""
        rule = self.firewall.rules.get(ip) if self.firewall is not None else None
        if rule and (rule["mode"] == "block" or ip in ATTACKERS.values()):
            return 403
        return status

    def _rec(self, ts, ip, path, status=200, method="GET", ua=None, count=1, query="", size=None):
        return {"ts": ts, "ip": ip, "path": path, "query": query, "method": method,
                "status": self._edge(ip, status), "ua": ua if ua is not None else BROWSERS[0],
                "country": "Uzbekistan", "count": count,
                "bytes": (size if size is not None else self.rng.randint(2_000, 60_000)) * count}

    def _normal(self, ts, ip, ua, n):
        r, out = self.rng, []
        for _ in range(n):
            x = r.random()
            if x < 0.25:
                out.append(self._rec(ts, ip, "/", ua=ua))
            elif x < 0.55:
                out.append(self._rec(ts, ip, f"/books/{r.randint(1, 4000)}", ua=ua))
            elif x < 0.70:
                q = r.choice(["navoiy", "fizika", "algebra", "tarix", "ingliz tili", "python"])
                out.append(self._rec(ts, ip, "/search", ua=ua, query=f"q={q}"))
            elif x < 0.90:
                out.append(self._rec(ts, ip, r.choice(["/static/app.css", "/static/app.js",
                                                       "/static/logo.png"]), ua=ua, size=8_000))
            elif x < 0.97:
                out.append(self._rec(ts, ip, f"/reader/{r.randint(1, 4000)}/page/{r.randint(1, 300)}",
                                     ua=ua))
            elif x < 0.985:
                out.append(self._rec(ts, ip, "/login", method="POST", ua=ua,
                                     status=r.choice([200, 302, 401])))
            else:
                out.append(self._rec(ts, ip, f"/books/{r.randint(5000, 9000)}", status=404, ua=ua))
        return out

    def fetch(self, start: float, end: float) -> list[dict]:
        r = self.rng
        minute = int((start - self.t0) // self.window)
        ts = (start + end) / 2
        out = []
        for i, ip in enumerate(self.users):
            if r.random() < 0.6:
                out += self._normal(ts, ip, BROWSERS[i % len(BROWSERS)], max(1, int(r.gauss(8, 4))))
        out += self._normal(ts, self.heavy_reader, BROWSERS[1], 70)   # ~1.2 so'rov/s
        # qidiruv tizimi roboti: ko'p turli sahifa, lekin 404 kam
        out += [self._rec(ts, "66.249.66.1", f"/books/{r.randint(1, 4000)}",
                          ua="Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)")
                for _ in range(30)]

        if minute in self.plan.get("flood", ()):
            ip = ATTACKERS["flood"]
            out.append(self._rec(ts, ip, "/", count=1800, ua=BROWSERS[0], size=500))
            out.append(self._rec(ts, ip, "/search", query="q=a", count=600, ua=BROWSERS[0], size=500))
        if minute in self.plan.get("scan", ()):
            ip = ATTACKERS["scan"]
            for p in ["/.env", "/.git/config", "/wp-login.php", "/phpmyadmin/", "/backup.sql",
                      "/config.php", "/server-status"]:
                out.append(self._rec(ts, ip, p, status=404, ua=BROWSERS[3], size=300))
            for k in range(60):
                out.append(self._rec(ts, ip, f"/{r.choice(['old', 'test', 'dev', 'tmp'])}{k}/",
                                     status=404, ua=BROWSERS[3], size=300))
        if minute in self.plan.get("brute", ()):
            ip = ATTACKERS["brute"]
            out.append(self._rec(ts, ip, "/login", method="POST", status=401, count=45,
                                 ua=BROWSERS[0], size=900))
        if minute in self.plan.get("inject", ()):
            ip = ATTACKERS["inject"]
            for q in ["q=1' OR '1'='1", "q=1 UNION SELECT username,password FROM users--",
                      "q=<script>alert(1)</script>", "id=1;sleep(5)"]:
                out.append(self._rec(ts, ip, "/search", query=q, status=200, ua=BROWSERS[0]))
            out.append(self._rec(ts, ip, "/download", query="file=../../../../etc/passwd",
                                 status=400, ua=BROWSERS[0]))
        return out
