"""Funksional sinov (4.15-jadval): sensor, detektor va javob mexanizmi birgalikda.

Sun'iy trafik fayli yaratiladi:
  - sakkizta mijozning 60 soniya davomidagi 40 ta me'yoriy HTTP sessiyasi;
  - bitta manbadan 3 soniya ichida 600 ta javobsiz SYN (SYN flood), 20-soniyadan;
  - bitta manbadan serverning 200 ta portini skanerlash, 30-soniyadan.
Fayl sensor orqali oqim yozuvlariga aylantiriladi va sarlavha belgilarida o'qitilgan
model bilan baholanadi; javob siyosati manba tekshiruvisiz va tekshiruv bilan solishtiriladi.

    python experiments/functional_test.py
"""
import json
import os
import sys
from collections import Counter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.chdir(ROOT)
os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")

import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

SERVER = "10.20.0.10"
CLIENTS = [f"10.20.1.{i}" for i in range(1, 9)]
FLOODER = "203.0.113.66"
SCANNER = "203.0.113.77"
ATTACK_START = 20.0
EMPTY = {"n": 0, "block_at": None, "blocked": set(), "alerts": 0, "limited": set()}
T0 = 1_800_000_000.0


def build_pcap(path):
    from scapy.layers.inet import IP, TCP
    from scapy.packet import Raw
    from scapy.utils import wrpcap

    rng = np.random.default_rng(7)
    pkts = []

    def add(t, p):
        p.time = T0 + t
        pkts.append(p)

    # 40 ta me'yoriy HTTP sessiyasi, 60 soniya davomida
    starts = np.sort(rng.uniform(0, 58, 40))
    for k, t in enumerate(starts):
        c = CLIENTS[k % len(CLIENTS)]
        sp = 40000 + k
        seq, ack = 1000, 5000
        req = b"GET /index.html HTTP/1.1\r\nHost: intranet\r\nUser-Agent: Mozilla/5.0\r\n\r\n"
        resp = b"HTTP/1.1 200 OK\r\nContent-Length: 1200\r\n\r\n" + b"x" * 1200
        o, r = IP(src=c, dst=SERVER), IP(src=SERVER, dst=c)
        add(t, o / TCP(sport=sp, dport=80, flags="S", seq=seq))
        add(t + 0.001, r / TCP(sport=80, dport=sp, flags="SA", seq=ack, ack=seq + 1))
        add(t + 0.002, o / TCP(sport=sp, dport=80, flags="A", seq=seq + 1, ack=ack + 1))
        add(t + 0.003, o / TCP(sport=sp, dport=80, flags="PA", seq=seq + 1, ack=ack + 1) / Raw(req))
        add(t + 0.010, r / TCP(sport=80, dport=sp, flags="PA", seq=ack + 1,
                               ack=seq + 1 + len(req)) / Raw(resp))
        add(t + 0.011, o / TCP(sport=sp, dport=80, flags="FA"))
        add(t + 0.012, r / TCP(sport=80, dport=sp, flags="FA"))
        add(t + 0.013, o / TCP(sport=sp, dport=80, flags="A"))
    # SYN flood: 3 soniyada 600 ta javobsiz SYN
    for i, t in enumerate(np.sort(rng.uniform(ATTACK_START, ATTACK_START + 3, 600))):
        add(t, IP(src=FLOODER, dst=SERVER) / TCP(sport=int(rng.integers(1024, 65535)), dport=80,
                                                 flags="S"))
    # 200 ta portni skanerlash: yopiq portlar RST bilan javob beradi
    for i, port in enumerate(range(1, 201)):
        t = ATTACK_START + 10 + i * 0.02
        if port == 80:
            port = 201
        add(t, IP(src=SCANNER, dst=SERVER) / TCP(sport=55555, dport=port, flags="S"))
        add(t + 0.0005, IP(src=SERVER, dst=SCANNER) / TCP(sport=port, dport=55555, flags="RA"))
    pkts.sort(key=lambda p: p.time)
    wrpcap(path, pkts)
    return len(pkts)


def group(rec):
    if rec["src_ip"] == FLOODER:
        return "SYN flood manbasi"
    if rec["src_ip"] == SCANNER:
        return "Skanerlovchi manba"
    if rec["ts"] - T0 < ATTACK_START:
        return "Qonuniy mijozlar, hujumgacha"
    return "Qonuniy mijozlar, hujum paytida va undan keyin"


def respond(records, verdicts, source_check):
    from aiqalqon.responder import ResponseEngine, ResponsePolicy

    eng = ResponseEngine(ResponsePolicy(source_check=source_check))
    res = {}
    for rec, v in zip(records, verdicts):
        a = eng.handle(rec["ts"], rec["src_ip"], v, rec)
        g = res.setdefault(group(rec), {"n": 0, "block_at": None, "blocked": set(), "alerts": 0,
                                        "limited": set()})
        g["n"] += 1
        if a.action == "rate_limit":
            g["limited"].add(rec["src_ip"])
        if a.action == "block":
            g["blocked"].add(rec["src_ip"])
            if g["block_at"] is None:
                g["block_at"] = g["n"]
        if a.action in ("alert", "rate_limit", "block"):
            g["alerts"] += 1
    return res


def describe(g, name):
    if name.startswith("Qonuniy"):
        n_cl = len(CLIENTS)
        lim = g.get("limited", set())
        lim_txt = f"; {len(lim)} tasi cheklangan" if lim else ""
        if g["blocked"]:
            return f"{n_cl} mijozdan {len(g['blocked'])} tasi bloklangan{lim_txt}"
        return "Chora yo'q" if g["alerts"] == 0 else \
            f"Hech biri bloklanmagan{lim_txt}; {g['alerts']} ta signal"
    return f"{g['block_at']} ta oqimdan so'ng bloklangan" if g["block_at"] else \
        f"Bloklanmagan; {g['alerts']} ta signal"


def main():
    from aiqalqon.detector import HybridDetector
    from aiqalqon.sensor import read_pcap

    os.makedirs("out", exist_ok=True)
    path = "out/functional_test.pcap"
    n_pkts = build_pcap(path)
    records = read_pcap(path)
    flags = Counter(r["flag"] for r in records)
    det = HybridDetector("models", "header")
    verdicts, _, _ = det.analyze(pd.DataFrame(records))
    order = ["SYN flood manbasi", "Skanerlovchi manba", "Qonuniy mijozlar, hujumgacha",
             "Qonuniy mijozlar, hujum paytida va undan keyin"]
    by_group = {g: Counter() for g in order}
    for rec, v in zip(records, verdicts):
        by_group[group(rec)][v.label] += 1
    no_chk = respond(records, verdicts, False)
    chk = respond(records, verdicts, True)
    lines = [f"\nFayl: {n_pkts} paket. Sensor {len(records)} ta ulanish yozuvini hosil qildi; "
             f"holatlar: " + ", ".join(f"{k} — {v}" for k, v in flags.most_common()) + ".",
             "\n### 4.15-jadval. Funksional sinov natijalari\n",
             "| Trafik | Yozuvlar | Model qarori | Javob: manba tekshiruvisiz | "
             "Javob: manba tekshiruvi bilan |", "|---|---|---|---|---|"]
    for g in order:
        c = by_group[g]
        lines.append(f"| {g} | {sum(c.values())} | "
                     + ", ".join(f"{n} ta {k}" for k, n in c.most_common())
                     + f" | {describe(no_chk.get(g, EMPTY), g)} | {describe(chk.get(g, EMPTY), g)} |")
    with open("results/functional_test.md", "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    with open("results/functional_test.json", "w", encoding="utf-8") as fh:
        json.dump({"packets": n_pkts, "records": len(records), "flags": dict(flags),
                   "verdicts": {g: dict(c) for g, c in by_group.items()}}, fh, indent=1)
    print("\n".join(lines))


if __name__ == "__main__":
    main()
