"""Himoya darvozasining (proxy) uchidan-uchigacha sinovi.

Soxta "sayt" (backend) ishga tushiriladi, uning oldiga AI-Qalqon qalqoni qo'yiladi.
Har xil mijozlar (IP X-Forwarded-For orqali taqlid qilinadi) qalqonga so'rov yuboradi:
  - oddiy foydalanuvchilar;
  - flood, skaner, parol tanlash va in'eksiya "mijozlari";
  - oq ro'yxatdagi mijoz.
Tekshiriladi: hujumchilar bloklanadi (403), oddiy va oq ro'yxatdagilar o'tadi,
sinov rejimida (--enforce yo'q) hech kim bloklanmaydi.

    python experiments/proxy_e2e_test.py
"""
from __future__ import annotations

import os
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aiqalqon.alerts import AlertManager  # noqa: E402
from aiqalqon.guard import web_policy  # noqa: E402
from aiqalqon.http_detector import HttpDetector, Thresholds  # noqa: E402
from aiqalqon.proxy import LocalFirewall, Shield, _make_handler  # noqa: E402
from aiqalqon.responder import ResponseEngine  # noqa: E402


class Backend(BaseHTTPRequestHandler):
    """Soxta sayt: oddiy sahifalar, aks ettiruvchi qidiruv, soxta login, noma'lum yo'llarga 404."""

    def log_message(self, *a):
        pass

    def _reply(self):
        path = self.path.split("?")[0]
        length = int(self.headers.get("Content-Length", 0) or 0)
        if length:
            self.rfile.read(length)
        if path in ("/", "/api/ping", "/api/stats", "/search"):
            body, code = b"ok " + path.encode(), 200
        elif path in ("/login",):
            body, code = b"nope", 401
        else:
            body, code = b"not found", 404
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = do_POST = _reply


def start(server):
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server.server_address[1]


def main():
    ok = True

    def check(name, cond, detail=""):
        nonlocal ok
        ok &= bool(cond)
        print(f"  [{'OK ' if cond else 'XATO'}] {name}" + (f" - {detail}" if detail and not cond else ""))

    backend = ThreadingHTTPServer(("127.0.0.1", 0), Backend)
    bport = start(backend)
    clock = {"now": 1_800_000_000.0}
    out = os.path.join("out", "proxy_e2e")
    os.makedirs(out, exist_ok=True)

    def build(enforce):
        fw = LocalFirewall(dry_run=not enforce, log_path=os.path.join(out, "actions.log"),
                           clock=lambda: clock["now"])
        det = HttpDetector(Thresholds(flood_rps=6.0),
                           baseline_path="models/http_baseline.pkl")
        engine = ResponseEngine(web_policy(["10.0.0.0/8"]), fw)  # 10.* oq ro'yxat
        alerts = AlertManager(os.path.join(out, "alerts.jsonl"))
        sh = Shield(f"http://127.0.0.1:{bport}", det, engine, fw, alerts, window=2.0,
                    enforce=enforce, ip_header="X-Forwarded-For", verbose=False)
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(sh))
        return sh, srv, start(srv)

    def req(port, ip, method, path):
        if "?" in path:                       # so'rov qatorini brauzerdek kodlaymiz
            base, q = path.split("?", 1)
            path = base + "?" + urllib.parse.quote(q, safe="=&")
        r = urllib.request.Request(f"http://127.0.0.1:{port}{path}", method=method,
                                   data=b"x" if method == "POST" else None,
                                   headers={"X-Forwarded-For": ip, "User-Agent": "test"})
        try:
            with urllib.request.urlopen(r, timeout=5) as resp:
                return resp.status
        except urllib.error.HTTPError as e:
            return e.code

    def traffic(port):
        for i in range(6):
            req(port, "203.0.50.1", "GET", f"/api/ping?{i}")        # flood (6 ta / 2 s = 3/s... kam)
        for i in range(14):
            req(port, "203.0.50.1", "GET", f"/api/ping?x{i}")       # jami 20 -> 10/s -> Flood
        for p in ["/.env", "/.git/config", "/wp-login.php", "/phpmyadmin/", "/backup.sql"]:
            req(port, "198.51.77.2", "GET", p)                      # Scan (sezgir yo'llar, 404)
        for q in ["q=<script>alert(1)</script>", "q=1 UNION SELECT pass FROM users--"]:
            req(port, "203.0.80.3", "GET", "/search?" + q)          # Injection
        for i in range(12):
            req(port, "192.0.2.4", "POST", "/login")                # BruteForce
        req(port, "8.8.1.1", "GET", "/")                            # oddiy foydalanuvchi
        req(port, "8.8.1.1", "GET", "/search?q=kitob")
        for i in range(20):
            req(port, "10.0.0.9", "GET", f"/api/ping?w{i}")         # oq ro'yxatdagi "flooder"

    # --- 1) QO'LLASH rejimi ---
    print("QO'LLASH rejimi (--enforce):")
    sh, srv, port = build(enforce=True)
    attackers = {"203.0.50.1": "Flood", "198.51.77.2": "Scan",
                 "203.0.80.3": "Injection", "192.0.2.4": "BruteForce"}
    for rnd in range(3):
        traffic(port)
        clock["now"] += 2
        sh.analyze_once(clock["now"])
    blocked = {ip for ip in attackers if req(port, ip, "GET", "/") == 403}
    check("barcha hujumchilar bloklandi (403)", blocked == set(attackers), str(blocked))
    check("oddiy foydalanuvchi o'tdi (200)", req(port, "8.8.1.1", "GET", "/") == 200)
    check("oq ro'yxatdagi mijoz bloklanmadi (200)", req(port, "10.0.0.9", "GET", "/") == 200)
    check("bloklangan hujumchiga backend yetmadi",
          sh.totals.get("dropped", 0) > 0 and "203.0.50.1" in sh.fw.applied)
    labels_ok = {attackers[ip] for ip in attackers}
    seen_labels = {r["label"] for r in _read(os.path.join(out, "alerts.jsonl"))}
    check("to'rt turdagi hujum aniqlandi", labels_ok <= seen_labels, str(seen_labels))
    srv.shutdown()

    # --- 2) SINOV rejimi (bloklamaydi) ---
    print("SINOV rejimi (--enforce yo'q):")
    sh2, srv2, port2 = build(enforce=False)
    for rnd in range(3):
        traffic(port2)
        clock["now"] += 2
        sh2.analyze_once(clock["now"])
    codes = {ip: req(port2, ip, "GET", "/") for ip in attackers}
    check("sinov rejimida hech kim bloklanmadi (hammasi 200/404)",
          all(c != 403 for c in codes.values()), str(codes))
    check("lekin hujum baribir aniqlandi (jurnalga yozildi)", sh2.totals.get("block", 0) > 0)
    srv2.shutdown()

    backend.shutdown()
    print("Natija:", "HAMMASI O'TDI" if ok else "XATOLAR BOR")
    sys.exit(0 if ok else 1)


def _read(path):
    import json
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as fh:
        return [json.loads(x) for x in fh if x.strip()]


if __name__ == "__main__":
    main()
