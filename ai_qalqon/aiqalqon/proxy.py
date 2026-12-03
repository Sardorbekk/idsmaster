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

import json
import threading
import time
import urllib.error
import urllib.request
from collections import Counter, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

STATUS_PREFIX = "/__aiqalqon"      # himoya panelining manzili (saytga uzatilmaydi)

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
        self.started = time.time()
        self.seen = 0              # jami kelgan so'rovlar
        self.blocked_reqs = 0      # bloklangan (403) so'rovlar
        self.limited_reqs = 0      # cheklangan (429) so'rovlar
        self.attacks = 0           # aniqlangan hujum hodisalari (signallar)
        self.recent: deque = deque(maxlen=15)   # oxirgi hodisalar (panel uchun)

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
                self.attacks += 1
                self.recent.appendleft({"t": now, "ip": ip, "label": v.label, "action": a.action,
                                        "severity": v.severity, "score": round(a.score, 1),
                                        "requests": f["requests"]})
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

    # --- himoya paneli uchun holat ---------------------------------------------------
    def status(self, now: float | None = None) -> dict:
        now = time.time() if now is None else now
        blocked = {ip: round(t - now) for ip, t in self.engine.blocked(now).items()}
        limited = [ip for ip, t in self.engine._limited_until.items() if t > now]
        passed = max(0, self.seen - self.blocked_reqs - self.limited_reqs)
        return {
            "backend": self.backend,
            "enforce": self.enforce,
            "mode": "QO'LLASH (bloklash yoniq)" if self.enforce else "SINOV (faqat aniqlash)",
            "uptime": round(now - self.started),
            "seen": self.seen, "passed": passed,
            "blocked_reqs": self.blocked_reqs, "limited_reqs": self.limited_reqs,
            "attacks": self.attacks,
            "blocked_ips": blocked, "limited_ips": limited,
            "recent": [{**r, "ago": round(now - r["t"])} for r in list(self.recent)],
        }

    def dashboard_html(self) -> str:
        return _DASHBOARD.replace("__PREFIX__", STATUS_PREFIX)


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

        def _status_page(self):
            """Himoya paneli: saytga uzatilmaydi, trafik sifatida hisoblanmaydi."""
            path = urlsplit(self.path).path
            if path in (STATUS_PREFIX + "/status", STATUS_PREFIX + "/status/"):
                payload = json.dumps(shield.status()).encode()
                ctype = "application/json; charset=utf-8"
            else:
                payload, ctype = shield.dashboard_html().encode(), "text/html; charset=utf-8"
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(payload)

        def _forward(self):
            now = time.time()
            if urlsplit(self.path).path.startswith(STATUS_PREFIX):
                return self._status_page()
            ip = shield.client_ip(self)
            state = shield.state(ip, now)
            shield.seen += 1
            length = int(self.headers.get("Content-Length", 0) or 0)
            body = self.rfile.read(length) if length else None  # tanani har doim o'qiymiz
            split = urlsplit(self.path)

            if shield.enforce and state == "block":
                # Bloklangan: so'rov saytga umuman yetmaydi. Qayta tahlil shart emas.
                shield.totals["dropped"] += 1
                shield.blocked_reqs += 1
                return self._blocked_response(403, BLOCK_PAGE)
            if shield.enforce and state == "limit":
                # Cheklangan: saytga yetkazmaymiz (sayt himoyalanadi), lekin so'rovni baribir
                # yozamiz - shunda hujum davom etsa, ball oshib, to'liq blokgacha ko'tariladi.
                shield.totals["limited"] += 1
                shield.limited_reqs += 1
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


_DASHBOARD = r"""<!doctype html><html lang="uz"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AI-Qalqon - jonli himoya</title><style>
:root{--bg:#0e1726;--panel:#152238;--line:#2e4262;--text:#e8eef7;--muted:#9fb0c8;
--amber:#f2a93b;--green:#5fc48f;--red:#e8664f;--cyan:#5cc8d6}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);
font-family:Segoe UI,system-ui,sans-serif;padding:20px}
h1{font-size:1.5rem;margin:0 0 2px;display:flex;align-items:center;gap:10px}
.sub{color:var(--muted);margin:0 0 18px;font-size:.9rem}
.dot{width:12px;height:12px;border-radius:50%;background:var(--green);box-shadow:0 0 0 0 rgba(95,196,143,.6);
animation:p 1.6s infinite}@keyframes p{0%{box-shadow:0 0 0 0 rgba(95,196,143,.6)}70%{box-shadow:0 0 0 12px rgba(95,196,143,0)}}
.badge{font-size:.8rem;padding:3px 10px;border-radius:999px;border:1px solid var(--line);color:var(--amber)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:18px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px 18px}
.card .n{font-size:2rem;font-weight:700;font-variant-numeric:tabular-nums}
.card .l{color:var(--muted);font-size:.78rem;text-transform:uppercase;letter-spacing:.06em}
.card.red .n{color:var(--red)}.card.amber .n{color:var(--amber)}.card.green .n{color:var(--green)}
.cols{display:grid;grid-template-columns:1fr 1.4fr;gap:16px}@media(max-width:760px){.cols{grid-template-columns:1fr}}
.box{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px 18px}
.box h2{font-size:1rem;margin:0 0 12px}
table{width:100%;border-collapse:collapse;font-size:.86rem}th,td{text-align:left;padding:7px 6px;border-bottom:1px solid var(--line)}
th{color:var(--muted);font-weight:600}.pill{padding:2px 8px;border-radius:999px;font-size:.75rem;font-weight:600}
.s-critical{background:#4a1410;color:#ff9c87}.s-high{background:#4a2a10;color:#f2a93b}
.s-medium{background:#13324a;color:#5cc8d6}.s-low,.s-info{background:#1d2d47;color:#9fb0c8}
.act-block{color:var(--red);font-weight:600}.act-rate_limit{color:var(--amber);font-weight:600}.act-alert{color:var(--cyan)}
.ip{font-family:ui-monospace,Consolas,monospace}.empty{color:var(--muted);padding:10px 0}
.foot{color:var(--muted);font-size:.75rem;margin-top:16px}</style></head><body>
<h1><span class="dot"></span>AI-Qalqon <span class="badge" id="mode">...</span></h1>
<p class="sub">Jonli himoya darvozasi &middot; himoyadagi sayt: <span class="ip" id="backend">...</span>
&middot; ishlash vaqti: <span id="uptime">0</span></p>
<div class="grid">
<div class="card"><div class="n" id="seen">0</div><div class="l">Jami so'rov</div></div>
<div class="card green"><div class="n" id="passed">0</div><div class="l">Saytga o'tkazildi</div></div>
<div class="card amber"><div class="n" id="attacks">0</div><div class="l">Aniqlangan hujum</div></div>
<div class="card red"><div class="n" id="blockedips">0</div><div class="l">Bloklangan IP</div></div>
<div class="card red"><div class="n" id="blockedreqs">0</div><div class="l">To'xtatilgan so'rov</div></div>
</div>
<div class="cols">
<div class="box"><h2>Hozir bloklangan manzillar</h2><table><thead><tr><th>IP</th><th>Qolgan vaqt</th></tr></thead>
<tbody id="blocklist"></tbody></table><div class="empty" id="noblock">Hozircha bloklangan IP yo'q.</div></div>
<div class="box"><h2>So'nggi hodisalar</h2><table><thead><tr><th>IP</th><th>Hujum</th><th>Chora</th><th>Qachon</th></tr></thead>
<tbody id="events"></tbody></table><div class="empty" id="noevents">Hali hodisa yo'q. Sayt tinch.</div></div>
</div>
<p class="foot">Har 2 soniyada yangilanadi. Manba: AI-Qalqon qalqoni (<span class="ip">__PREFIX__/status</span>).</p>
<script>
const $=id=>document.getElementById(id);
const ACT={block:'Bloklandi',rate_limit:'Cheklandi',alert:'Ogohlantirish'};
const LAB={Flood:'Flood (toshqin)',Scan:'Skanerlash',BruteForce:'Parol tanlash',Injection:'Injection',Anomaly:'Anomaliya'};
function fmtT(s){if(s<60)return s+' s oldin';if(s<3600)return Math.floor(s/60)+' daq oldin';return Math.floor(s/3600)+' soat oldin'}
function fmtU(s){const h=Math.floor(s/3600),m=Math.floor(s%3600/60),x=s%60;return (h?h+'s ':'')+(m||h?m+'d ':'')+x+'s'}
async function tick(){
 let d;try{d=await (await fetch('__PREFIX__/status',{cache:'no-store'})).json()}catch(e){return}
 $('mode').textContent=d.mode;$('backend').textContent=d.backend;$('uptime').textContent=fmtU(d.uptime);
 $('seen').textContent=d.seen;$('passed').textContent=d.passed;$('attacks').textContent=d.attacks;
 $('blockedips').textContent=Object.keys(d.blocked_ips).length;$('blockedreqs').textContent=d.blocked_reqs;
 const bl=Object.entries(d.blocked_ips);$('noblock').style.display=bl.length?'none':'block';
 $('blocklist').innerHTML=bl.map(([ip,s])=>`<tr><td class="ip">${ip}</td><td>${s} s</td></tr>`).join('');
 const ev=d.recent;$('noevents').style.display=ev.length?'none':'block';
 $('events').innerHTML=ev.map(e=>`<tr><td class="ip">${e.ip}</td>
  <td><span class="pill s-${e.severity}">${LAB[e.label]||e.label}</span></td>
  <td class="act-${e.action}">${ACT[e.action]||e.action}</td><td>${fmtT(e.ago)}</td></tr>`).join('');
}
tick();setInterval(tick,2000);
</script></body></html>"""


def serve(shield: Shield, host: str, port: int):
    httpd = ThreadingHTTPServer((host, port), _make_handler(shield))
    analyzer = threading.Thread(target=shield.run_analyzer, daemon=True)
    analyzer.start()
    mode = "QO'LLASH (haqiqiy bloklash)" if shield.enforce else "SINOV (faqat aniqlash, bloklamaydi)"
    show = "localhost" if host in ("0.0.0.0", "") else host
    print(f"AI-Qalqon qalqoni: http://{host}:{port}  ->  {shield.backend}")
    print(f"Rejim: {mode}. Oyna: {int(shield.window)} s. To'xtatish: Ctrl+C")
    print(f"Jonli himoya paneli: http://{show}:{port}{STATUS_PREFIX}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        shield.stop()
        httpd.shutdown()
        print("To'xtatildi. Jami:", dict(shield.totals))
    return httpd
