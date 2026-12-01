"""Veb-sayt (HTTP) trafigi uchun gibrid detektor.

Cloudflare'dan kelgan so'rovlar har bir mijoz IP manzili bo'yicha vaqt oynasida
jamlanadi va 16 ta xulq-atvor belgisi hisoblanadi. Qaror ikki qismdan iborat:

1. Xulq-atvor klassifikatori (aniq qoidalar): Flood, Scan, BruteForce, Injection.
2. Anomaliya modeli (Isolation Forest): saytning o'z normal trafigida o'qitiladi
   (`learn` buyrug'i) va oddiy qoidalarga tushmaydigan g'ayrioddiy xulqni topadi.

Natija mavjud `Verdict` ko'rinishida qaytadi, shuning uchun javob siyosati
(ResponseEngine) o'zgarishsiz qayta ishlatiladi.
"""
from __future__ import annotations

import math
import pickle
import re
import urllib.parse
from collections import defaultdict

import numpy as np

from .detector import Verdict

FEATURES = [
    "requests", "rps", "uniq_paths", "uniq_ratio", "r4xx", "r404", "r403", "r5xx",
    "post_ratio", "login_posts", "sig_hits", "sensitive_hits", "uniq_ua", "scanner_ua",
    "empty_ua", "avg_bytes",
]
LOG_FEATURES = {"requests", "rps", "uniq_paths", "login_posts", "sig_hits", "sensitive_hits",
                "uniq_ua", "avg_bytes"}

# hujum imzolari (yo'l va so'rov qatorida, URL-dekodlangan holda)
SIGNATURES = re.compile(
    r"(union(\s|\+|/\*.*?\*/)+select|'\s*or\s*'?\d+'?\s*=\s*'?\d|\bor\s+1\s*=\s*1|sleep\s*\(\d|"
    r"benchmark\s*\(|information_schema|<\s*script|javascript:|onerror\s*=|\.\./|\.\.%2f|"
    r"/etc/passwd|cmd\.exe|;\s*(ls|cat|wget|curl)\s|\$\{jndi:)", re.I)
SENSITIVE = re.compile(
    r"(/\.env|/\.git|/wp-admin|/wp-login|/xmlrpc\.php|/phpmyadmin|/admin\.php|/config\.php|"
    r"/backup|\.sql$|\.bak$|/server-status|/vendor/phpunit|/cgi-bin)", re.I)
LOGIN = re.compile(r"(login|signin|sign-in|auth|wp-login|admin)", re.I)
SCANNER_UA = re.compile(
    r"(sqlmap|nikto|nmap|masscan|zgrab|nuclei|acunetix|wpscan|dirbuster|gobuster|ffuf|"
    r"hydra|python-requests|go-http-client|curl/|wget/|libwww|httpclient)", re.I)

SEVERITY = {"Normal": "info", "Anomaly": "low", "Scan": "medium", "Flood": "high",
            "BruteForce": "high", "Injection": "critical"}


def _decode(s: str) -> str:
    try:
        return urllib.parse.unquote_plus(urllib.parse.unquote_plus(s))
    except Exception:
        return s


def features(records: list[dict], window_seconds: float) -> dict[str, dict]:
    """So'rov guruhlarini IP manzil bo'yicha belgilar lug'atiga aylantiradi."""
    agg = defaultdict(lambda: {"n": 0, "paths": set(), "c4": 0, "c404": 0, "c403": 0, "c5": 0,
                               "post": 0, "login": 0, "sig": 0, "sens": 0, "uas": set(),
                               "scan_ua": 0, "empty_ua": 0, "bytes": 0, "countries": set()})
    for r in records:
        n = max(int(r.get("count", 1)), 1)
        a = agg[r["ip"]]
        a["n"] += n
        path = r.get("path") or "/"
        a["paths"].add(path)
        st = int(r.get("status") or 0)
        a["c4"] += n if 400 <= st < 500 else 0
        a["c404"] += n if st == 404 else 0
        a["c403"] += n if st == 403 else 0
        a["c5"] += n if st >= 500 else 0
        method = (r.get("method") or "GET").upper()
        a["post"] += n if method == "POST" else 0
        a["login"] += n if method == "POST" and LOGIN.search(path) else 0
        text = _decode(path + "?" + (r.get("query") or ""))
        a["sig"] += n if SIGNATURES.search(text) else 0
        a["sens"] += n if SENSITIVE.search(path) else 0
        ua = r.get("ua") or ""
        a["uas"].add(ua)
        a["scan_ua"] += n if SCANNER_UA.search(ua) else 0
        a["empty_ua"] += n if not ua.strip() else 0
        a["bytes"] += int(r.get("bytes") or 0)
        if r.get("country"):
            a["countries"].add(r["country"])
    out = {}
    for ip, a in agg.items():
        n = a["n"]
        out[ip] = {
            "requests": n, "rps": n / window_seconds, "uniq_paths": len(a["paths"]),
            "uniq_ratio": len(a["paths"]) / n, "r4xx": a["c4"] / n, "r404": a["c404"] / n,
            "r403": a["c403"] / n, "r5xx": a["c5"] / n, "post_ratio": a["post"] / n,
            "login_posts": a["login"], "sig_hits": a["sig"], "sensitive_hits": a["sens"],
            "uniq_ua": len(a["uas"]), "scanner_ua": a["scan_ua"] / n, "empty_ua": a["empty_ua"] / n,
            "avg_bytes": a["bytes"] / n,
            "country": ",".join(sorted(a["countries"])),
        }
    return out


def vectorize(feats: list[dict]) -> np.ndarray:
    X = np.array([[f[k] for k in FEATURES] for f in feats], dtype=float)
    for j, k in enumerate(FEATURES):
        if k in LOG_FEATURES:
            X[:, j] = np.log1p(X[:, j])
    return X


class Thresholds:
    """Xulq-atvor klassifikatori chegaralari (vaqt oynasi uchun)."""

    def __init__(self, flood_rps: float = 8.0, scan_paths: int = 25, scan_404: float = 0.5,
                 brute_posts: int = 10, sensitive: int = 3, min_requests: int = 20):
        self.flood_rps, self.scan_paths, self.scan_404 = flood_rps, scan_paths, scan_404
        self.brute_posts, self.sensitive, self.min_requests = brute_posts, sensitive, min_requests


def _conf(x: float) -> float:
    """Chegaradan necha baravar oshganiga qarab ishonch (0.5 .. 0.99)."""
    return float(min(0.99, 0.5 + 0.49 * (1 - math.exp(-(max(x, 1.0) - 1.0)))))


class HttpDetector:
    def __init__(self, thresholds: Thresholds | None = None, baseline_path: str | None = None):
        self.t = thresholds or Thresholds()
        self.model, self.cut = None, None
        if baseline_path:
            try:
                with open(baseline_path, "rb") as fh:
                    b = pickle.load(fh)
                self.model, self.cut = b["model"], b["threshold"]
            except FileNotFoundError:
                print(f"Ogohlantirish: {baseline_path} topilmadi - anomaliya modeli o'chiq, "
                      "faqat xulq-atvor klassifikatori ishlaydi. Avval `learn` buyrug'ini bajaring.")

    # --- o'qitish -------------------------------------------------------------------------
    @staticmethod
    def train_baseline(feats: list[dict], out_path: str, margin: float = 0.02,
                       seed: int = 42) -> dict:
        """Bo'sag'a: normal trafikda uchragan eng g'ayrioddiy namunadan ham `margin` pastroq.

        Ya'ni model faqat saytda hech qachon ko'rilmagan xulqqa signal beradi. Foizli bo'sag'a
        (masalan, 1-persentil) qonuniy, lekin faol foydalanuvchilarni muntazam belgilab qo'yardi.
        """
        from sklearn.ensemble import IsolationForest

        if len(feats) < 50:
            raise ValueError(f"O'qitish uchun kamida 50 ta (IP, oyna) namunasi kerak, bor: {len(feats)}")
        X = vectorize(feats)
        model = IsolationForest(n_estimators=200, random_state=seed).fit(X)
        scores = model.decision_function(X)
        cut = float(scores.min() - margin)
        with open(out_path, "wb") as fh:
            pickle.dump({"model": model, "threshold": cut, "features": FEATURES,
                         "samples": len(feats)}, fh)
        return {"samples": len(feats), "threshold": cut}

    # --- qaror ----------------------------------------------------------------------------
    def classify(self, f: dict) -> tuple[str, float]:
        t = self.t
        if f["sig_hits"] >= 1:
            return "Injection", _conf(1 + f["sig_hits"] / 2)
        if f["login_posts"] >= t.brute_posts:
            return "BruteForce", _conf(f["login_posts"] / t.brute_posts)
        if f["rps"] >= t.flood_rps:
            return "Flood", _conf(f["rps"] / t.flood_rps)
        if f["scanner_ua"] >= 0.5 and f["requests"] >= 5:
            return "Scan", _conf(1 + f["requests"] / 20)
        if f["sensitive_hits"] >= t.sensitive:
            return "Scan", _conf(f["sensitive_hits"] / t.sensitive)
        if f["uniq_paths"] >= t.scan_paths and f["r404"] >= t.scan_404:
            return "Scan", _conf(f["uniq_paths"] / t.scan_paths)
        return "Normal", 0.0

    def analyze(self, records: list[dict], window_seconds: float):
        """[(ip, Verdict, belgilar)] ro'yxatini qaytaradi."""
        feats = features(records, window_seconds)
        if not feats:
            return []
        ips = list(feats)
        scores = np.zeros(len(ips))
        if self.model is not None:
            scores = self.model.decision_function(vectorize([feats[i] for i in ips]))
        out = []
        for ip, s in zip(ips, scores):
            f = feats[ip]
            label, conf = self.classify(f)
            anomalous = (self.model is not None and s < self.cut
                         and f["requests"] >= self.t.min_requests)
            # anomaliya darajasi: chegaradan qancha pastda (1.0 = chegarada)
            ratio = float(1.0 + max(0.0, self.cut - s) * 10) if self.model is not None else 0.0
            if label != "Normal":
                det = "both" if anomalous else "classifier"
            elif anomalous:
                label, conf, det = "Anomaly", _conf(ratio), "anomaly"
            else:
                det = "none"
            sev = SEVERITY[label]
            out.append((ip, Verdict(label, label != "Normal", float(conf), float(conf),
                                    float(-s), ratio, det, sev), f))
        return out
