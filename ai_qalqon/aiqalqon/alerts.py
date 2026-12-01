"""Ogohlantirish va jurnal tizimi: JSON Lines formati (3.5.3-bo'lim)."""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from typing import Callable

MAX_BYTES = 50 * 1024 * 1024   # 50 MB dan keyin jurnal aylantiriladi
BACKUPS = 5                    # saqlanadigan eski nusxalar soni
NOTIFY_ACTIONS = {"block", "rate_limit"}
NOTIFY_SEVERITY = {"high", "critical"}


class AlertManager:
    def __init__(self, path: str, channels: list[Callable[[dict], None]] | None = None):
        self.path = path
        self.channels = channels or []
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        self.count = 0

    def _rotate(self):
        if not os.path.exists(self.path) or os.path.getsize(self.path) < MAX_BYTES:
            return
        for i in range(BACKUPS - 1, 0, -1):
            src = f"{self.path}.{i}"
            if os.path.exists(src):
                os.replace(src, f"{self.path}.{i + 1}")
        os.replace(self.path, f"{self.path}.1")

    def record(self, flow: dict, verdict, action, ts: float | None = None) -> dict:
        """Hujum signali va qo'llangan chorani jurnalga yozadi."""
        when = datetime.fromtimestamp(ts, timezone.utc) if ts and ts > 1e9 else \
            datetime.now(timezone.utc)
        rec = {
            "ts": when.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "src_ip": action.src_ip,
            "dst_ip": flow.get("dst_ip", ""),
            "dst_port": int(flow.get("dst_port", 0) or 0),
            "protocol": flow.get("protocol_type", ""),
            "service": flow.get("service", ""),
            "label": verdict.label,
            "severity": verdict.severity,
            "detector": verdict.detector,
            "confidence": round(verdict.confidence, 4),
            "p_attack": round(verdict.p_attack, 4),
            "anomaly_ratio": round(verdict.anomaly_ratio, 3),
            "action": action.action,
            "score": round(action.score, 2),
            "ttl": int(action.ttl),
            "commands": action.commands,
        }
        self._rotate()
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        self.count += 1
        if action.action in NOTIFY_ACTIONS or verdict.severity in NOTIFY_SEVERITY:
            for ch in self.channels:
                try:
                    ch(rec)
                except Exception as e:  # xabarnoma kanali xatosi tizimni to'xtatmasligi kerak
                    print(f"Xabarnoma kanali xatosi: {e}")
        return rec


def console_channel(rec: dict) -> None:
    """Oddiy xabarnoma kanali: muhim hodisalarni ekranga chiqaradi."""
    print(f"[{rec['severity'].upper()}] {rec['action']}: {rec['src_ip']} -> {rec['label']} "
          f"(ishonch {rec['confidence']:.2f})")
