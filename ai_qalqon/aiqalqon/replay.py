"""Trafikni qayta ijro etish simulyatsiyasi (4.4-bo'lim, F3 faraz).

NSL-KDD yozuvlarida manba manzillari va vaqt belgilari yo'q, shuning uchun ular
quyidagi farazlar asosida sun'iy ravishda beriladi:
  - normal yozuvlar 500 ta qonuniy xostga tasodifiy taqsimlanadi;
  - hujum yozuvlari hujumchi xostlarga taqsimlanadi: DoS - 15, Probe - 25, R2L - 250, U2R - 20;
  - kuzatuv davri 2 254 soniya; normal oqimlar butun davr bo'ylab bir tekis taqsimlanadi;
  - "jadal" ssenariy: hujumchi oqimlarini ketma-ket, qisqa oraliq bilan yuboradi;
    "sust" ssenariy: hujum oqimlari ham butun davr bo'ylab sochiladi.
Hujumchilarga 198.18.0.0/15 (sinov uchun ajratilgan, real kompyuterlarga tegishli bo'lmagan)
oraliqdan manzillar beriladi.
"""
from __future__ import annotations

import ipaddress
import time

import numpy as np
import pandas as pd

from .detector import Verdict, decide
from .responder import ResponseEngine, ResponsePolicy

N_LEGIT = 500
ATTACKERS = {"DoS": 15, "Probe": 25, "R2L": 250, "U2R": 20}
PERIOD = 2254.0
MEAN_GAP = 0.2             # "jadal" ssenariyda hujum oqimlari orasidagi o'rtacha oraliq, s
LEGIT_NET = ipaddress.ip_network("10.20.0.0/16")
ATTACK_NET = ipaddress.ip_network("198.18.0.0/15")
SERVERS = [f"10.20.0.{i}" for i in range(10, 30)]


def assign_sources(labels: np.ndarray, seed: int, scenario: str = "intensive") -> pd.DataFrame:
    """Har bir yozuvga manba manzili, qabul qiluvchi manzil va vaqt beradi."""
    rng = np.random.default_rng(seed)
    n = len(labels)
    src = np.empty(n, dtype=object)
    ts = np.empty(n)
    legit_hosts = [str(LEGIT_NET[100 + i]) for i in range(N_LEGIT)]
    normal = np.where(labels == "Normal")[0]
    src[normal] = rng.choice(legit_hosts, len(normal))
    ts[normal] = rng.uniform(0, PERIOD, len(normal))
    k = 0
    for cls, n_hosts in ATTACKERS.items():
        idx = np.where(labels == cls)[0]
        if not len(idx):
            continue
        hosts = [str(ATTACK_NET[1000 + k + i]) for i in range(n_hosts)]
        k += n_hosts
        owner = rng.integers(0, n_hosts, len(idx))
        for h in range(n_hosts):
            mine = idx[owner == h]
            src[mine] = hosts[h]
            if scenario == "intensive":
                gaps = rng.exponential(MEAN_GAP, len(mine))
                span = gaps.sum()
                start = rng.uniform(0, max(PERIOD - span, 1.0))
                ts[mine] = start + np.cumsum(gaps)
            else:
                ts[mine] = rng.uniform(0, PERIOD, len(mine))
    return pd.DataFrame({"ts": ts, "src_ip": src, "dst_ip": rng.choice(SERVERS, n),
                         "label_true": labels})


def simulate(verdicts: list[Verdict], sources: pd.DataFrame,
             policy: ResponsePolicy | None = None, alerts=None, flows: pd.DataFrame | None = None,
             firewall=None):
    """Javob siyosatini vaqt tartibida qo'llaydi. Har bir oqim uchun chorani qaytaradi."""
    engine = ResponseEngine(policy or ResponsePolicy(), firewall)
    order = np.argsort(sources["ts"].to_numpy(), kind="stable")
    ts = sources["ts"].to_numpy()
    ips = sources["src_ip"].to_numpy()
    actions = np.empty(len(order), dtype=object)
    for i in order:
        a = engine.handle(float(ts[i]), ips[i], verdicts[i])
        actions[i] = a.action
        if alerts is not None and a.action not in ("pass", "dropped"):
            row = flows.iloc[i].to_dict() if flows is not None else {}
            row["dst_ip"] = sources["dst_ip"].iat[i]
            alerts.record(row, verdicts[i], a)
    return actions


def protection_metrics(actions: np.ndarray, sources: pd.DataFrame) -> dict:
    """Himoya ko'rsatkichlari, %."""
    lab = sources["label_true"].to_numpy()
    stopped = np.isin(actions, ["block", "dropped"])
    attack = lab != "Normal"
    out = {"stopped_attack": 100 * float(stopped[attack].mean())}
    for cls in ATTACKERS:
        m = lab == cls
        if m.any():
            out[f"stopped_{cls}"] = 100 * float(stopped[m].mean())
    legit = ~attack
    hosts = sources.loc[legit, "src_ip"]
    blocked_hosts = set(hosts[actions[legit] == "block"])
    out["wrongly_blocked_hosts"] = 100 * len(blocked_hosts) / N_LEGIT
    out["dropped_legit_flows"] = 100 * float(stopped[legit].mean())
    return out


def run_replay(detector, data_path: str, out_dir: str, seed: int = 1,
               scenario: str = "intensive", batch: int = 256, policy=None,
               backend: str = "auto") -> dict:
    """Buyruq satridagi `replay` rejimi: test to'plamini qayta ijro etadi."""
    import os

    from .alerts import AlertManager
    from .data import load_nsl

    os.makedirs(out_dir, exist_ok=True)
    df = load_nsl(data_path)
    sources = assign_sources(df["label"].to_numpy(), seed, scenario)
    t0 = time.perf_counter()
    order = np.argsort(sources["ts"].to_numpy(), kind="stable")
    verdicts: list = [None] * len(df)
    for s in range(0, len(order), batch):
        idx = order[s:s + batch]
        v, _, _ = detector.analyze(df.iloc[idx])
        for j, i in enumerate(idx):
            verdicts[i] = v[j]
    alerts = AlertManager(os.path.join(out_dir, "alerts.jsonl"))
    for f in ("alerts.jsonl", "firewall_commands.log"):
        p = os.path.join(out_dir, f)
        if os.path.exists(p):
            os.remove(p)
    from .responder import Firewall

    engine_policy = policy or ResponsePolicy()
    fw = Firewall(backend, dry_run=True, log_path=os.path.join(out_dir, "firewall_commands.log"))
    actions = simulate(verdicts, sources, engine_policy, alerts, df, fw)
    elapsed = time.perf_counter() - t0
    logged = [verdicts[i].label for i in range(len(df))
              if actions[i] not in ("pass", "dropped")]
    return {
        "flows": len(df), "seconds": elapsed, "rate": len(df) / elapsed,
        "actions": pd.Series(actions).value_counts().sort_index().to_dict(),
        "labels": pd.Series(logged).value_counts().sort_index().to_dict(),
        "log": alerts.path, "metrics": protection_metrics(actions, sources),
    }
