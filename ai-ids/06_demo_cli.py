"""
WEEK 3: Run the full system in the terminal (no dashboard).

Replays live traffic, every attack type is launched once, and the system
detects and blocks attackers. At the end it prints a report and saves
results/06_system_test.csv (use it in Chapter 4: "testing the system").

Run:
  python 06_demo_cli.py               (safe: simulate mode, nothing on the PC changes)
  python 06_demo_cli.py --enforce     (really blocks IPs in Windows Firewall; run as administrator)
"""
import argparse
import os
import time

import pandas as pd

from ids_system.engine import IDSEngine
from ids_system.responder import Policy
from ids_system.simulator import TrafficSimulator


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--enforce", action="store_true")
    ap.add_argument("--quiet-ticks", type=int, default=10, help="normal-only seconds between attacks")
    args = ap.parse_args()

    sim = TrafficSimulator(auto_attacks=False)
    engine = IDSEngine(mode="enforce" if args.enforce else "simulate",
                       policy=Policy(block_minutes=5), simulator=sim)
    print(f"Mode: {engine.responder.fw.mode}.  Replaying test traffic ...\n")

    all_events, t0 = [], time.perf_counter()
    plan = []
    for attack in sim.attack_types:
        plan += [None] * args.quiet_ticks + [attack]
    plan += [None] * 25
    try:
        for item in plan:
            if item:
                sim.launch(item, duration=15)
                print(f"--- t={sim.tick + 1:>3}s  attack campaign starts: {item}")
            ev = engine.step()
            all_events.append(ev)
            for _, e in ev[ev["action"].isin(["BLOCK", "ALERT"])].iterrows():
                if e["action"] == "BLOCK":
                    print(f"    t={e['time']:>3.0f}s  BLOCK  {e['src_ip']:<15} {e['reason']}"
                          f"   [real: {e['true_label']}]")
    finally:
        engine.shutdown()
    elapsed = time.perf_counter() - t0

    ev = pd.concat(all_events, ignore_index=True)
    analyzed = ev[ev["action"] != "DROPPED"]
    rows = []
    for cls in ["Normal"] + sim.attack_types:
        e = ev[ev["true_label"] == cls]
        a = analyzed[analyzed["true_label"] == cls]
        if not len(e):
            continue
        stopped = e["action"].isin(["BLOCK", "DROPPED", "ALERT"])
        ips = e["src_ip"].unique()
        blocked_ips = e.loc[e["action"] == "BLOCK", "src_ip"].unique()
        first = e[e["action"] == "BLOCK"]["time"].min()
        rows.append({
            "Traffic": cls,
            "Flows": len(e),
            "Source IPs": len(ips),
            "Correctly classified": (a["predicted"] == cls).mean() if len(a) else float("nan"),
            "Flagged or stopped": stopped.mean(),
            "IPs blocked": len(blocked_ips),
            "Seconds to first block": (first - e["time"].min()) if pd.notna(first) else None,
        })
    report = pd.DataFrame(rows)
    os.makedirs("results", exist_ok=True)
    report.to_csv("results/06_system_test.csv", index=False, float_format="%.4f")

    n = len(analyzed)
    print("\n================ SYSTEM TEST REPORT ================")
    print(report.to_string(index=False, float_format=lambda v: f"{v:.3f}"))
    print(f"\nFlows analyzed by the AI: {n:,} in {elapsed:.1f}s "
          f"-> {n / elapsed:,.0f} flows/second (including explanations)")
    print("Normal users wrongly blocked:",
          ev.loc[(ev["true_label"] == "Normal") & (ev["action"] == "BLOCK"), "src_ip"].nunique())
    print("Saved results/06_system_test.csv and logs/events.csv")


if __name__ == "__main__":
    main()
