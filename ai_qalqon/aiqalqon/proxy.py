"""AI-Qalqon qalqoni: veb-sayt oldida turadigan teskari proksi (himoya darvozasi).

    Hujumchi/foydalanuvchi ──► AI-Qalqon qalqoni (bu modul) ──► haqiqiy sayt (backend)

Har bir so'rov avval shu yerdan o'tadi:
  1. manba IP bloklangan bo'lsa - so'rov saytga yetmaydi (403);
  2. aks holda so'rov backendga uzatiladi, javob qaytariladi;
  3. so'rovlar yozib boriladi va har `window` soniyada gibrid HTTP detektori ularni
     IP bo'yicha tahlil qiladi; javob siyosati cheklash yoki bloklash qaroriga keladi.

Cloudflare kerak emas, administrator huquqi kerak emas - bloklash proksining o'zida bo'ladi.
Bu Cloudflare rejimi bilan bir xil "miya"ni (http_detector + responder) ishlatadi,
faqat ma'lumot manbai va ijro etuvchi boshqacha: real so'rovlar va proksining o'zi.

Xavfsizlik:
  * --enforce bo'lmasa: aniqlanadi va jurnalga yoziladi, lekin hech kim bloklanmaydi
    (hamma so'rov saytga o'tadi);
  * oq ro'yxatdagi IP hech qachon bloklanmaydi;
  * avariya to'xtatgichi (CloudflareFirewall'dagidek) ortiqcha qoidalarni to'xtatadi;
  * bloklar muddatli: vaqti o'tgach o'zi olib tashlanadi.

DIQQAT: faqat o'zingiz egasi bo'lgan sayt oldida ishlating.
"""
from __future__ import annotations

import threading
import time
import urllib.error
import urllib.request
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from .alerts import AlertManager
from .cloudflare import iso
from .http_detector import HttpDetector
from .responder import Action, ResponseEngine

# backendga uzatilmaydigan yoki qaytarilmaydigan sarlavhalar (hop-by-hop)
HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te",
       "trailers", "transfer-encoding", "upgrade", "content-length", "host"}
BLOCK_PAGE = b"<h1>403 - Access blocked</h1><p>AI-Qalqon qalqoni so'rovni to'xtatdi.</p>"
LIMIT_PAGE = b"<h1>429 - Too many requests</h1><p>AI-Qalqon qalqoni: so'rovlar vaqtincha cheklandi.</p>"


class LocalFirewall:
    """ResponseEngine uchun 'firewall' interfeysi; ijro proksida bo'lgani uchun faqat jurnalga yozadi."""

    def __init__(self, dry_run: bool = True, log_path: str | None = None, max_actions: int = 50,
                 per_seconds: float = 600.0, clock=time.time):
        self.dry_run, self.log_path, self.clock = dry_run, log_path, clock
        self.max_actions, self.per_seconds = max_actions, per_seconds
        self._recent: list[float] = []
        self.tripped = False
        self.applied: dict[str, str] = {}      # ip -> mode (joriy holat, status uchun)

    def _log(self, line: str) -> str:
        line = ("# " if self.dry_run else "") + line
        if self.log_path:
            with open(self.log_path, "a", encoding="utf-8") as fh:
                fh.write(f"{iso(self.clock())} {line}\n")
        return line

    def _guard(self) -> bool:
        now = self.clock()
        self._recent = [t for t in self._recent if t > now - self.per_seconds]
        if self.tripped:
            return False
        if len(self._recent) >= self.max_actions:
            self.tripped = True
            self._log(f"AVARIYA TO'XTATGICHI: {int(self.per_seconds)} s ichida {self.max_actions} "
                      "tadan ortiq chora. Avtomatik bloklash to'xtatildi.")
            print("\n!!! AVARIYA TO'XTATGICHI ishga tushdi. Jurnalni tekshiring.\n")
            return False
        self._recent.append(now)
        return True

    def block(self, ip: str, ttl: float) -> list[str]:
        if self.applied.get(ip) == "block":
            return []
        if not self._guard():
            return [self._log(f"block {ip}: O'TKAZIB YUBORILDI (avariya to'xtatgichi)")]
        self.applied[ip] = "block"
        return [self._log(f"block {ip} {int(ttl)}s")]

    def limit(self, ip: str, ttl: float) -> list[str]:
        if self.applied.get(ip):
            return []
        if not self._guard():
            return [self._log(f"limit {ip}: O'TKAZIB YUBORILDI (avariya to'xtatgichi)")]
        self.applied[ip] = "limit"
        return [self._log(f"limit {ip} {int(ttl)}s")]

    def unblock(self, ip: str) -> list[str]:
        if self.applied.pop(ip, None) is None:
            return []
        return [self._log(f"remove {ip}")]


class Shield:
    """Proksining holati: detektor, javob siyosati, so'rovlar oynasi."""

    def __init__(self, backend: str, detector: HttpDetector, engine: ResponseEngine,
                 firewall: LocalFirewall, alerts: AlertManager, window: float = 10.0,
                 enforce: bool = False, ip_header: str | None = None, verbose: bool = True):
        self.backend = backend.rstrip("/")
        self.det, self.engine, self.fw, self.alerts = detector, engine, firewall, alerts
        self.window, self.enforce, self.ip_header = window, enforce, ip_header
        self.verbose = verbose
        self._pending: list[dict] = []
        self._lock = threading.Lock()
        self.totals = Counter()
        self._stop = threading.Event()

    def client_ip(self, handler) -> str:
        if self.ip_header:
            v = handler.headers.get(self.ip_header)
            if v:
                return v.split(",")[0].strip()
        return handler.client_address[0]

    def state(self, ip: str, now: float) -> str:
        if self.engine.is_blocked(ip, now):
            return "block"
        if self.engine._limited_until.get(ip, 0.0) > now:
            return "limit"
        return "pass"

    def record(self, rec: dict):
        with self._lock:
            self._pending.append(rec)

    # --- davriy tahlil ---------------------------------------------------------------
    def analyze_once(self, now: float | None = None):
        now = time.time() if now is None else now
        with self._lock:
            batch, self._pending = self._pending, []
        if batch:
            for ip, v, f in self.det.analyze(batch, self.window):
                a = self.engine.handle(now, ip, v, f)
                self.totals[a.action] += 1
                if a.action in ("pass", "dropped"):
                    continue
                flow = {"dst_ip": "", "dst_port": 0, "protocol_type": "http", "service": "http"}
                self.alerts.record(flow, v, a, now)
                if self.verbose:
                    tag = a.action if self.enforce else f"{a.action} (sinov)"
                    print(f"  [{v.severity.upper():8}] {tag:16} {ip:<20} {v.label:<10} "
                          f"so'rov={f['requests']:<4} {f['rps']:.1f}/s ball={a.score:.1f}")
        for ip in self.engine.expire(now):
            if self.verbose:
                print(f"  [info] blok muddati tugadi: {ip}")

    def run_analyzer(self):
        while not self._stop.wait(self.window):
            try:
                self.analyze_once()
            except Exception as e:
                print(f"Tahlil xatosi: {e}")

    def stop(self):
        self._stop.set()


def _make_handler(shield: Shield):
    class ProxyHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "AI-Qalqon-Shield"

        def log_message(self, *a):
            pass

        def _blocked_response(self, code: int, body: bytes):
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def _forward(self):
            now = time.time()
            ip = shield.client_ip(self)
            state = shield.state(ip, now)
            length = int(self.headers.get("Content-Length", 0) or 0)
            body = self.rfile.read(length) if length else None  # tanani har doim o'qiymiz
            split = urlsplit(self.path)

            if shield.enforce and state == "block":
                # Bloklangan: so'rov saytga umuman yetmaydi. Qayta tahlil shart emas.
                shield.totals["dropped"] += 1
                return self._blocked_response(403, BLOCK_PAGE)
            if shield.enforce and state == "limit":
                # Cheklangan: saytga yetkazmaymiz (sayt himoyalanadi), lekin so'rovni baribir
                # yozamiz - shunda hujum davom etsa, ball oshib, to'liq blokgacha ko'tariladi.
                shield.totals["limited"] += 1
                shield.record({"ts": now, "ip": ip, "path": split.path or "/",
                               "query": split.query, "method": self.command, "status": 429,
                               "ua": self.headers.get("User-Agent", ""), "country": "",
                               "count": 1, "bytes": 0})
                return self._blocked_response(429, LIMIT_PAGE)

            url = shield.backend + self.path
            fwd = {k: v for k, v in self.headers.items() if k.lower() not in HOP}
            fwd["X-Forwarded-For"] = ip
            req = urllib.request.Request(url, data=body, method=self.command, headers=fwd)
            status, payload, resp_headers = 502, b"", {}
            try:
                with urllib.request.urlopen(req, timeout=30) as r:
                    status, payload = r.status, r.read()
                    resp_headers = {k: v for k, v in r.getheaders() if k.lower() not in HOP}
            except urllib.error.HTTPError as e:
                status, payload = e.code, e.read()
                resp_headers = {k: v for k, v in e.headers.items() if k.lower() not in HOP}
            except Exception:
                status, payload = 502, b"502 - backend unavailable (AI-Qalqon)"

            shield.record({"ts": now, "ip": ip, "path": split.path or "/", "query": split.query,
                           "method": self.command, "status": status,
                           "ua": self.headers.get("User-Agent", ""), "country": "",
                           "count": 1, "bytes": len(payload)})
            if not shield.enforce and state != "pass":
                shield.totals["would_" + state] += 1

            self.send_response(status)
            for k, v in resp_headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(payload)

        do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = do_PATCH = do_OPTIONS = _forward

    return ProxyHandler


def serve(shield: Shield, host: str, port: int):
    httpd = ThreadingHTTPServer((host, port), _make_handler(shield))
    analyzer = threading.Thread(target=shield.run_analyzer, daemon=True)
    analyzer.start()
    mode = "QO'LLASH (haqiqiy bloklash)" if shield.enforce else "SINOV (faqat aniqlash, bloklamaydi)"
    print(f"AI-Qalqon qalqoni: http://{host}:{port}  ->  {shield.backend}")
    print(f"Rejim: {mode}. Oyna: {int(shield.window)} s. To'xtatish: Ctrl+C")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        shield.stop()
        httpd.shutdown()
        print("To'xtatildi. Jami:", dict(shield.totals))
    return httpd
