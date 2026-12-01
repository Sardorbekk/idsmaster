"""Javob siyosati simulyatsiyasi (4.12-jadval va "sust" ssenariy).

Har bir variant besh model (seed 42-46) va o'nta tasodifiy joylashtirish bilan,
jami 50 marta takrorlanadi.

    python experiments/run_replay.py
"""
import json
import os
import sys

import numpy as np

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.chdir(ROOT)

import matplotlib  # noqa: E402

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from aiqalqon.data import CLASSES  # noqa: E402
from aiqalqon.detector import decide  # noqa: E402
from aiqalqon.replay import assign_sources, protection_metrics, simulate  # noqa: E402
from aiqalqon.responder import ResponsePolicy  # noqa: E402
from experiments.export_thresholds import PERCENTILES  # noqa: E402

SEEDS = [42, 43, 44, 45, 46]
PLACEMENTS = range(10)
VARIANTS = [
    ("Birinchi signalda bloklash", "p99", dict(block_score=1e-9)),
    ("Bloklash chegarasi 2", "p99", dict(block_score=2.0)),
    ("Bloklash chegarasi 3 (sukut)", "p99", dict(block_score=3.0)),
    ("Bloklash chegarasi 5", "p99", dict(block_score=5.0)),
    ("Chegara 3, avtoenkoder bo'sag'asi P90", "p90", dict(block_score=3.0)),
    ("Chegara 3, faqat DNN", None, dict(block_score=3.0)),
]
COLS = ["stopped_attack", "stopped_DoS", "stopped_Probe", "stopped_R2L", "stopped_U2R",
        "wrongly_blocked_hosts", "dropped_legit_flows"]


def uz(x, d=1):
    return f"{x:.{d}f}".replace(".", ",")


def verdicts_for(seed, thr_key, meta):
    yva = np.array(meta["val_y"])
    d = np.load(f"results/runs/full_dnn_{seed}.npz")
    a = np.load(f"results/runs/full_autoencoder_{seed}.npz")
    proba = d["test_proba"]
    if thr_key is None:
        return decide(proba, np.zeros(len(proba)), 1.0)   # avtoenkoder signal bermaydi
    thr = float(np.percentile(a["val_err"][yva == 0], PERCENTILES[thr_key]))
    return decide(proba, a["test_err"], thr)


def run(scenario, variants, meta, labels):
    cache, res = {}, {}
    for name, thr_key, kw in variants:
        rows = []
        for s in SEEDS:
            key = (s, thr_key)
            if key not in cache:
                cache[key] = verdicts_for(s, thr_key, meta)
            for p in PLACEMENTS:
                src = assign_sources(labels, seed=1000 * s + p, scenario=scenario)
                acts = simulate(cache[key], src, ResponsePolicy(**kw))
                rows.append(protection_metrics(acts, src))
        res[name] = {c: (float(np.mean([r[c] for r in rows])), float(np.std([r[c] for r in rows],
                                                                             ddof=1)))
                     for c in COLS}
        m = res[name]
        print(f"  {name:40s} to'xtatildi {m['stopped_attack'][0]:5.1f}%  "
              f"xato bloklangan xostlar {m['wrongly_blocked_hosts'][0]:5.2f}%", flush=True)
    return res


def main():
    meta = json.load(open("results/meta.json", encoding="utf-8"))
    labels = np.array([CLASSES[y] for y in meta["test_y"]])
    print("Jadal ssenariy:")
    intensive = run("intensive", VARIANTS, meta, labels)
    print("Sust ssenariy (sukut siyosati):")
    slow = run("slow", [VARIANTS[2]], meta, labels)

    lines = ["\n### 4.12-jadval. Javob siyosati variantlarining taqqoslanishi "
             "(\"jadal\" ssenariy, 50 ta simulyatsiya bo'yicha o'rtacha, %)\n",
             "| Variant | To'xtatilgan hujum oqimlari | DoS | Probe | R2L | U2R | "
             "Xato bloklangan qonuniy xostlar | Tashlab yuborilgan qonuniy oqimlar |",
             "|---|---|---|---|---|---|---|---|"]
    for name, m in intensive.items():
        lines.append(f"| {name} | {uz(m['stopped_attack'][0])} ± {uz(m['stopped_attack'][1])} | "
                     + " | ".join(uz(m[f'stopped_{c}'][0]) for c in ["DoS", "Probe", "R2L", "U2R"])
                     + f" | {uz(m['wrongly_blocked_hosts'][0], 2)} ± "
                       f"{uz(m['wrongly_blocked_hosts'][1], 2)} | "
                       f"{uz(m['dropped_legit_flows'][0], 2)} ± {uz(m['dropped_legit_flows'][1], 2)} |")
    s = list(slow.values())[0]
    lines.append(f"\n\"Sust\" ssenariy, sukut siyosati: to'xtatilgan hujum oqimlari "
                 f"{uz(s['stopped_attack'][0])} ± {uz(s['stopped_attack'][1])}%; DoS — "
                 f"{uz(s['stopped_DoS'][0])}, Probe — {uz(s['stopped_Probe'][0])}, R2L — "
                 f"{uz(s['stopped_R2L'][0])}, U2R — {uz(s['stopped_U2R'][0])}%; xato bloklangan "
                 f"xostlar {uz(s['wrongly_blocked_hosts'][0], 2)}%.")
    with open("results/replay_tables.md", "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    with open("results/replay.json", "w", encoding="utf-8") as fh:
        json.dump({"intensive": intensive, "slow": slow}, fh, indent=1)
    print("\n".join(lines))

    names = list(intensive)
    x = np.arange(len(names))
    fig, ax1 = plt.subplots(figsize=(11, 5))
    a = [intensive[n]["stopped_attack"][0] for n in names]
    b = [intensive[n]["wrongly_blocked_hosts"][0] for n in names]
    ax1.bar(x - 0.2, a, 0.4, color="#1D9E75", label="To'xtatilgan hujum oqimlari, %")
    ax1.bar(x + 0.2, b, 0.4, color="#E24B4A", label="Xato bloklangan qonuniy xostlar, %")
    for i, (u, v) in enumerate(zip(a, b)):
        ax1.text(i - 0.2, u + 1, uz(u), ha="center", fontsize=8)
        ax1.text(i + 0.2, v + 1, uz(v, 2), ha="center", fontsize=8)
    ax1.set_xticks(x, [n.replace(", ", ",\n") for n in names], fontsize=8)
    ax1.set_ylim(0, 105)
    ax1.set_title("Javob siyosati variantlari: himoya va xato bloklash (jadal ssenariy)")
    ax1.legend(loc="upper right")
    plt.tight_layout()
    os.makedirs("results/figures", exist_ok=True)
    plt.savefig("results/figures/4.3_javob_siyosati.png", dpi=200)
    plt.close()


if __name__ == "__main__":
    main()
