"""Cloudflare bilan API orqali integratsiya.

AI-Qalqon - "miya": trafik ma'lumotlarini o'qiydi, hujumni aniqlaydi va chora tanlaydi.
Cloudflare - "qo'l": tanlangan chorani (tekshiruv yoki blok) o'z chegarasida qo'llaydi.

Ma'lumot manbai: GraphQL Analytics API, httpRequestsAdaptiveGroups to'plami
(Free tarifida mavjud, adaptiv tanlanma asosida, kamida 31 kun saqlanadi).
Javob: IP Access Rules API (barcha tariflarda, 50 000 tagacha qoida).

Kalit va zona identifikatori faqat muhit o'zgaruvchilaridan olinadi:
    CF_API_TOKEN   - API token (Zone Analytics: Read, Account/Zone Firewall Access Rules: Edit)
    CF_ZONE_ID     - zona identifikatori (yoki --domain orqali aniqlanadi)
    CF_API_BASE    - (ixtiyoriy) API manzili; sinov serveri uchun
"""
from __future__ import annotations

import ipaddress
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

API_BASE = "https://api.cloudflare.com/client/v4"
NOTE_PREFIX = "AI-Qalqon"
OPTIONAL_DIMS = ["userAgent", "clientRequestQuery", "clientCountryName"]
BASE_DIMS = ["clientIP", "clientRequestPath", "clientRequestHTTPMethodName", "edgeResponseStatus"]


class CloudflareError(RuntimeError):
    pass


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(s: str) -> float:
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()


class CloudflareAPI:
    """Kichik REST/GraphQL mijoz (faqat standart kutubxona)."""

    def __init__(self, token: str | None = None, base: str | None = None, timeout: float = 20.0):
        self.token = token or os.environ.get("CF_API_TOKEN", "")
        self.base = (base or os.environ.get("CF_API_BASE") or API_BASE).rstrip("/")
        self.timeout = timeout
        if not self.token:
            raise CloudflareError("CF_API_TOKEN muhit o'zgaruvchisi o'rnatilmagan.")

    def request(self, method: str, path: str, body=None, query: dict | None = None) -> dict:
        url = self.base + path
        if query:
            url += "?" + urllib.parse.urlencode(query)
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method, headers={
            "Authorization": f"Bearer {self.token}", "Content-Type": "application/json",
            "User-Agent": "AI-Qalqon/1.1"})
        for attempt in range(4):
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as r:
                    return json.loads(r.read() or b"{}")
            except urllib.error.HTTPError as e:
                text = e.read().decode("utf-8", "replace")
                if e.code == 429 and attempt < 3:      # so'rovlar chegarasi: kutib qayta urinish
                    time.sleep(2 ** attempt)
                    continue
                try:
                    errs = json.loads(text).get("errors") or text
                except ValueError:
                    errs = text
                raise CloudflareError(f"{method} {path}: HTTP {e.code}: {errs}") from None
            except urllib.error.URLError as e:
                if attempt < 3:
                    time.sleep(2 ** attempt)
                    continue
                raise CloudflareError(f"{method} {path}: ulanib bo'lmadi: {e.reason}") from None
        raise CloudflareError(f"{method} {path}: javob olinmadi")

    # --- zona -----------------------------------------------------------------------------
    def verify_token(self) -> dict:
        return self.request("GET", "/user/tokens/verify").get("result", {})

    def zone(self, zone_id: str) -> dict:
        return self.request("GET", f"/zones/{zone_id}").get("result", {})

    def zone_id_for(self, domain: str) -> str:
        res = self.request("GET", "/zones", query={"name": domain}).get("result") or []
        if not res:
            raise CloudflareError(f"{domain} domeni bu token bilan ko'rinadigan zonalarda yo'q.")
        return res[0]["id"]

    # --- GraphQL --------------------------------------------------------------------------
    def graphql(self, query: str, variables: dict) -> dict:
        out = self.request("POST", "/graphql", {"query": query, "variables": variables})
        if out.get("errors"):
            raise CloudflareError("GraphQL: " + "; ".join(
                str(e.get("message", e)) for e in out["errors"]))
        return out.get("data") or {}

    # --- IP Access Rules ------------------------------------------------------------------
    def create_rule(self, zone_id: str, ip: str, mode: str, notes: str) -> str:
        target = "ip6" if ipaddress.ip_address(ip).version == 6 else "ip"
        res = self.request("POST", f"/zones/{zone_id}/firewall/access_rules/rules", {
            "mode": mode, "configuration": {"target": target, "value": ip}, "notes": notes})
        return res["result"]["id"]

    def delete_rule(self, zone_id: str, rule_id: str) -> None:
        self.request("DELETE", f"/zones/{zone_id}/firewall/access_rules/rules/{rule_id}")

    def list_rules(self, zone_id: str) -> list[dict]:
        out, page = [], 1
        while True:
            r = self.request("GET", f"/zones/{zone_id}/firewall/access_rules/rules",
                             query={"page": page, "per_page": 100})
            out += r.get("result") or []
            info = r.get("result_info") or {}
            if page >= int(info.get("total_pages", 1) or 1):
                return out
            page += 1


# ---------------------------------------------------------------------------------------
# Ma'lumot manbai
# ---------------------------------------------------------------------------------------
def _query(dims: list[str], limit: int) -> str:
    # Cloudflare sxemasida skalyar turlar: string, Time (rasmiy misollardagidek)
    return ("query($zone: string!, $start: Time!, $end: Time!) { viewer { "
            f"zones(filter: {{zoneTag: $zone}}) {{ httpRequestsAdaptiveGroups(limit: {int(limit)}, "
            "filter: {datetime_geq: $start, datetime_lt: $end, requestSource: \"eyeball\"}, "
            "orderBy: [count_DESC]) { count sum { edgeResponseBytes } dimensions { "
            + " ".join(dims) + " } } } } }")


class CloudflareSource:
    """Berilgan vaqt oralig'idagi so'rovlarni (IP, yo'l, usul, holat, ...) guruhlab o'qiydi."""

    def __init__(self, api: CloudflareAPI, zone_id: str, limit: int = 10000):
        self.api, self.zone_id, self.limit = api, zone_id, limit
        self.dims = BASE_DIMS + OPTIONAL_DIMS

    def fetch(self, start: float, end: float) -> list[dict]:
        while True:
            try:
                data = self.api.graphql(_query(self.dims, self.limit), {
                    "zone": self.zone_id, "start": iso(start), "end": iso(end)})
                break
            except CloudflareError as e:
                # tarif ruxsat bermagan ixtiyoriy maydonni olib tashlab, qayta urinamiz
                bad = [d for d in self.dims if d in OPTIONAL_DIMS and d in str(e)]
                if not bad:
                    raise
                for d in bad:
                    self.dims.remove(d)
                print(f"Ogohlantirish: {', '.join(bad)} maydoni mavjud emas, usiz davom etiladi.")
        zones = (data.get("viewer") or {}).get("zones") or []
        groups = zones[0].get("httpRequestsAdaptiveGroups", []) if zones else []
        mid = (start + end) / 2
        out = []
        for g in groups:
            d = g.get("dimensions") or {}
            if not d.get("clientIP"):
                continue
            out.append({
                "ts": mid, "ip": d["clientIP"], "path": d.get("clientRequestPath") or "/",
                "query": d.get("clientRequestQuery") or "",
                "method": d.get("clientRequestHTTPMethodName") or "GET",
                "status": int(d.get("edgeResponseStatus") or 0),
                "ua": d.get("userAgent") or "", "country": d.get("clientCountryName") or "",
                "count": int(g.get("count") or 0),
                "bytes": int((g.get("sum") or {}).get("edgeResponseBytes") or 0),
            })
        return out


# ---------------------------------------------------------------------------------------
# Javob: Cloudflare "ekrani"
# ---------------------------------------------------------------------------------------
class CloudflareFirewall:
    """ResponseEngine uchun Firewall interfeysi (block / limit / unblock).

    limit  -> managed_challenge: odam tekshiruvdan o'tadi, bot o'ta olmaydi;
    block  -> block.
    Har bir qoida izohida (notes) muddati yoziladi, shuning uchun dastur qayta ishga
    tushganda ham muddati o'tgan qoidalar o'chiriladi.

    Xavfsizlik:
      * dry_run=True (sukut): API ga yozilmaydi, faqat jurnalga;
      * avariya to'xtatgichi: `per_seconds` ichida `max_actions` dan ortiq yangi qoida
        so'ralsa, avtomatik javob o'chadi (model xato qilayotgan bo'lishi ehtimoli katta);
      * unblock_all(): AI-Qalqon qo'ygan barcha qoidalarni olib tashlaydi.
    """

    def __init__(self, api: CloudflareAPI | None, zone_id: str, dry_run: bool = True,
                 log_path: str | None = None, max_actions: int = 20, per_seconds: float = 600.0,
                 limit_mode: str = "managed_challenge", clock=time.time):
        self.api, self.zone_id, self.dry_run = api, zone_id, dry_run
        self.log_path, self.max_actions, self.per_seconds = log_path, max_actions, per_seconds
        self.limit_mode, self.clock = limit_mode, clock
        self.rules: dict[str, dict] = {}      # ip -> {id, mode, until}
        self._recent: list[float] = []
        self.tripped = False

    # --- yordamchi ------------------------------------------------------------------------
    def _log(self, line: str) -> str:
        line = ("# " if self.dry_run else "") + line
        if self.log_path:
            with open(self.log_path, "a", encoding="utf-8") as fh:
                fh.write(f"{iso(self.clock())} {line}\n")
        return line

    def _allow_new(self) -> bool:
        now = self.clock()
        self._recent = [t for t in self._recent if t > now - self.per_seconds]
        if self.tripped:
            return False
        if len(self._recent) >= self.max_actions:
            self.tripped = True
            self._log(f"AVARIYA TO'XTATGICHI: {int(self.per_seconds)} s ichida "
                      f"{self.max_actions} tadan ortiq qoida so'raldi. Avtomatik javob o'chirildi.")
            print("\n!!! AVARIYA TO'XTATGICHI ishga tushdi: avtomatik bloklash to'xtatildi. "
                  "Jurnalni tekshiring va dasturni qayta ishga tushiring.\n")
            return False
        self._recent.append(now)
        return True

    def load_existing(self) -> int:
        """Cloudflare'dagi avvalgi AI-Qalqon qoidalarini xotiraga yuklaydi."""
        if self.api is None:
            return 0
        n = 0
        for r in self.api.list_rules(self.zone_id):
            notes = r.get("notes") or ""
            if not notes.startswith(NOTE_PREFIX):
                continue
            ip = (r.get("configuration") or {}).get("value", "")
            until = 0.0
            if "until " in notes:
                try:
                    until = parse_iso(notes.split("until ", 1)[1].split(" ")[0])
                except ValueError:
                    pass
            self.rules[ip] = {"id": r["id"], "mode": r.get("mode"), "until": until}
            n += 1
        return n

    def _apply(self, ip: str, mode: str, ttl: float, reason: str = "") -> list[str]:
        ip = str(ipaddress.ip_address(ip))   # faqat haqiqiy IP manzil
        cur = self.rules.get(ip)
        until = self.clock() + ttl
        if cur and cur["mode"] == mode:
            cur["until"] = max(cur["until"], until)  # mavjud qoida: muddatni uzaytiramiz
            return [self._log(f"cloudflare {mode} {ip}: muddat uzaytirildi ({int(ttl)} s)")]
        if not self._allow_new():
            return [self._log(f"cloudflare {mode} {ip}: O'TKAZIB YUBORILDI (avariya to'xtatgichi)")]
        out = []
        if cur:
            out += self.unblock(ip)
        notes = f"{NOTE_PREFIX} {mode} until {iso(until)} {reason}".strip()[:500]
        rule_id = "dry-run"
        if not self.dry_run:
            rule_id = self.api.create_rule(self.zone_id, ip, mode, notes)
        self.rules[ip] = {"id": rule_id, "mode": mode, "until": until}
        out.append(self._log(f"cloudflare {mode} {ip} {int(ttl)}s rule={rule_id}"))
        return out

    # --- Firewall interfeysi --------------------------------------------------------------
    def block(self, ip: str, ttl: float, reason: str = "") -> list[str]:
        return self._apply(ip, "block", ttl, reason)

    def limit(self, ip: str, ttl: float, reason: str = "") -> list[str]:
        return self._apply(ip, self.limit_mode, ttl, reason)

    def unblock(self, ip: str) -> list[str]:
        cur = self.rules.pop(ip, None)
        if not cur:
            return []
        if not self.dry_run and cur["id"] != "dry-run":
            try:
                self.api.delete_rule(self.zone_id, cur["id"])
            except CloudflareError as e:
                if "404" not in str(e):        # qoida qo'lda o'chirilgan bo'lsa - muammo emas
                    raise
        return [self._log(f"cloudflare remove {cur['mode']} {ip} rule={cur['id']}")]

    def sweep(self, now: float | None = None) -> list[str]:
        """Muddati tugagan qoidalarni o'chiradi."""
        now = self.clock() if now is None else now
        out = []
        for ip in [i for i, r in self.rules.items() if r["until"] and r["until"] <= now]:
            out += self.unblock(ip)
        return out

    def unblock_all(self) -> int:
        """Avariya tugmasi: AI-Qalqon qo'ygan barcha qoidalarni olib tashlaydi."""
        self.load_existing()
        n = 0
        for ip in list(self.rules):
            self.unblock(ip)
            n += 1
        return n
