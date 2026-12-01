"""Cloudflare integratsiyasining uchidan-uchigacha sinovi (haqiqiy Cloudflare'siz).

Kompyuterda soxta Cloudflare API serveri ishga tushiriladi (GraphQL + IP Access Rules).
AI-Qalqon unga haqiqiy HTTP so'rovlar yuboradi (--enforce rejimi). Tekshiriladi:
  1. hujumchilar aniqlanadi -> avval tekshiruv, keyin blok qoidalari yaratiladi;
  2. qonuniy foydalanuvchilar va oq ro'yxatdagi IP bloklanmaydi;
  3. muddati tugagan qoidalar o'chiriladi;
  4. tarif ruxsat bermagan GraphQL maydoni bo'lsa, dastur usiz ishlaydi;
  5. avariya to'xtatgichi ortiqcha qoidalarni to'xtatadi;
  6. unblock-all barcha AI-Qalqon qoidalarini olib tashlaydi, boshqa qoidalarga tegmaydi;
  7. IPv6 manzil "ip6" maqsadi bilan bloklanadi.

    python experiments/cloudflare_e2e_test.py
"""
from __future__ import annotations

import json
import os
import re
import sys
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aiqalqon.alerts import AlertManager  # noqa: E402
from aiqalqon.cloudflare import CloudflareAPI, CloudflareFirewall, CloudflareSource, parse_iso  # noqa: E402
from aiqalqon.guard import Guard, web_policy  # noqa: E402
from aiqalqon.http_detector import HttpDetector  # noqa: E402
from aiqalqon.http_sim import ATTACKERS, SimSource  # noqa: E402
from aiqalqon.responder import ResponseEngine  # noqa: E402

ZONE = "zone123"
TOKEN = "test-token"
STATE = {"rules": {}, "sim": None, "fw": None, "deny_dims": {"clientRequestQuery"}, "calls": []}


class FakeCF(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def _auth(self):
        if self.headers.get("Authorization") != f"Bearer {TOKEN}":
            self._send(403, {"success": False, "errors": [{"code": 10000, "message": "auth"}]})
            return False
        return True

    def do_GET(self):
        if not self._auth():
            return
        STATE["calls"].append(("GET", self.path))
        if self.path.startswith("/user/tokens/verify"):
            return self._send(200, {"success": True, "result": {"status": "active"}})
        if self.path.startswith(f"/zones/{ZONE}/firewall/access_rules/rules"):
            return self._send(200, {"success": True, "result": list(STATE["rules"].values()),
                                    "result_info": {"page": 1, "total_pages": 1}})
        if self.path.startswith("/zones?name="):
            return self._send(200, {"success": True, "result": [{"id": ZONE, "name": "gglibrary.uz"}]})
        if self.path == f"/zones/{ZONE}":
            return self._send(200, {"success": True, "result": {
                "id": ZONE, "name": "gglibrary.uz", "status": "active", "plan": {"name": "Free Website"}}})
        self._send(404, {"success": False, "errors": [{"message": "not found"}]})

    def do_POST(self):
        if not self._auth():
            return
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        STATE["calls"].append(("POST", self.path))
        if self.path == "/graphql":
            q = body["query"]
            for d in STATE["deny_dims"]:
                if d in q:
                    return self._send(200, {"data": None, "errors": [
                        {"message": f"unknown field \"{d}\" for this plan"}]})
            assert "zoneTag: $zone" in q and "httpRequestsAdaptiveGroups" in q
            v = body["variables"]
            recs = STATE["sim"].fetch(parse_iso(v["start"]), parse_iso(v["end"]))
            groups = [{"count": r["count"], "sum": {"edgeResponseBytes": r["bytes"]}, "dimensions": {
                "clientIP": r["ip"], "clientRequestPath": r["path"], "clientRequestQuery": r["query"],
                "clientRequestHTTPMethodName": r["method"], "edgeResponseStatus": r["status"],
                "userAgent": r["ua"], "clientCountryName": r["country"]}} for r in recs]
            return self._send(200, {"data": {"viewer": {"zones": [
                {"httpRequestsAdaptiveGroups": groups}]}}, "errors": None})
        m = re.fullmatch(rf"/zones/{ZONE}/firewall/access_rules/rules", self.path)
        if m:
            cfg = body["configuration"]
            assert body["mode"] in ("block", "managed_challenge"), body
            assert cfg["target"] in ("ip", "ip6"), body
            if any(r["configuration"]["value"] == cfg["value"] for r in STATE["rules"].values()):
                return self._send(400, {"success": False, "errors": [
                    {"code": 10009, "message": "firewallaccessrules.api.duplicate_of_existing"}]})
            rid = uuid.uuid4().hex
            STATE["rules"][rid] = {"id": rid, "mode": body["mode"], "configuration": cfg,
                                   "notes": body.get("notes", "")}
            return self._send(200, {"success": True, "result": STATE["rules"][rid]})
        self._send(404, {"success": False, "errors": [{"message": "not found"}]})

    def do_DELETE(self):
        if not self._auth():
            return
        STATE["calls"].append(("DELETE", self.path))
        m = re.fullmatch(rf"/zones/{ZONE}/firewall/access_rules/rules/(\w+)", self.path)
        if m and m.group(1) in STATE["rules"]:
            del STATE["rules"][m.group(1)]
            return self._send(200, {"success": True, "result": {"id": m.group(1)}})
        self._send(404, {"success": False, "errors": [{"message": "not found"}]})


def ips_by_mode():
    out = {}
    for r in STATE["rules"].values():
        out[r["configuration"]["value"]] = r["mode"]
    return out


def main():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeCF)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    api = CloudflareAPI(TOKEN, base)
    out_dir = os.path.join("out", "cf_e2e")
    os.makedirs(out_dir, exist_ok=True)
    ok = True

    def check(name, cond, detail=""):
        nonlocal ok
        ok &= bool(cond)
        print(f"  [{'OK ' if cond else 'XATO'}] {name}" + (f" - {detail}" if detail and not cond else ""))

    print("Soxta Cloudflare API:", base)
    # boshqa (foydalanuvchi qo'lda qo'ygan) qoida - unga tegilmasligi kerak
    STATE["rules"]["manual1"] = {"id": "manual1", "mode": "block",
                                 "configuration": {"target": "ip", "value": "45.9.9.9"},
                                 "notes": "Qo'lda qo'yilgan qoida"}
    t0 = 1_800_000_000.0
    clock = {"now": t0}
    fw = CloudflareFirewall(api, ZONE, dry_run=False, log_path=os.path.join(out_dir, "actions.log"),
                            max_actions=20, clock=lambda: clock["now"])
    sim = SimSource(t0, seed=11, firewall=fw)
    STATE["sim"] = sim
    whitelist = ["10.20.0.0/16", ATTACKERS["inject"] + "/32"]  # injeksiyachi "admin" deb faraz
    det = HttpDetector(baseline_path="models/http_baseline.pkl")
    engine = ResponseEngine(web_policy(whitelist), fw)
    alerts = AlertManager(os.path.join(out_dir, "alerts.jsonl"))
    guard = Guard(CloudflareSource(api, ZONE), det, engine, fw, alerts, verbose=False)

    print("1-3. To'liq sikl (20 daqiqa, vaqt tezlashtirilgan):")
    seen = {}
    for m in range(20):
        s, e = t0 + m * 60, t0 + (m + 1) * 60
        clock["now"] = e + 120
        guard.step(s, e, clock["now"])
        for ip, mode in ips_by_mode().items():
            seen.setdefault(ip, set()).add(mode)
    for k in ("flood", "scan", "brute"):
        ip = ATTACKERS[k]
        check(f"{k} ({ip}) avval tekshiruv, keyin blok", seen.get(ip) == {"managed_challenge", "block"},
              str(seen.get(ip)))
    check("oq ro'yxatdagi IP (injeksiya) bloklanmadi", ATTACKERS["inject"] not in seen)
    legit = [ip for ip in seen if ip not in ATTACKERS.values() and ip != "45.9.9.9"]
    check("qonuniy foydalanuvchilarga chora qo'llanmadi", not legit, str(legit))
    check("muddati tugagan qoidalar o'chirildi (faqat qo'lda qo'yilgan qoldi)",
          ips_by_mode() == {"45.9.9.9": "block"}, str(ips_by_mode()))
    check("4. clientRequestQuery maydoni yo'q bo'lsa ham ishladi",
          "clientRequestQuery" not in guard.source.dims)

    print("5. Avariya to'xtatgichi:")
    fw2 = CloudflareFirewall(api, ZONE, dry_run=False, max_actions=3, clock=lambda: clock["now"])
    for i in range(6):
        fw2.block(f"198.18.0.{i + 1}", 600)
    made = [ip for ip in ips_by_mode() if ip.startswith("198.18.")]
    check("6 ta so'rovdan faqat 3 tasi bajarildi, keyin to'xtadi", len(made) == 3 and fw2.tripped,
          str(made))

    print("7. IPv6:")
    fw2.tripped, fw2._recent = False, []
    fw2.block("2001:db8::bad", 600)
    r6 = [r for r in STATE["rules"].values() if r["configuration"]["value"] == "2001:db8::bad"]
    check("IPv6 manzil 'ip6' maqsadi bilan bloklandi", r6 and r6[0]["configuration"]["target"] == "ip6")

    print("6. Avariya tugmasi (unblock-all):")
    n = CloudflareFirewall(api, ZONE, dry_run=False).unblock_all()
    check(f"{n} ta AI-Qalqon qoidasi o'chirildi, qo'lda qo'yilgan qoida qoldi",
          ips_by_mode() == {"45.9.9.9": "block"}, str(ips_by_mode()))

    print("Noto'g'ri token rad etiladi:")
    try:
        CloudflareAPI("wrong", base).verify_token()
        check("noto'g'ri token", False)
    except Exception as e:
        check("noto'g'ri token xato bilan to'xtadi", "403" in str(e))

    calls = len(STATE["calls"])
    srv.shutdown()
    print(f"API so'rovlari: {calls}. Natija: {'HAMMASI O`TDI' if ok else 'XATOLAR BOR'}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
