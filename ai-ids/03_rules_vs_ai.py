"""
WEEK 2, EXPERIMENT 1: Fixed rules (no AI) vs AI

Traditional systems use fixed rules written by a person, for example
"too many packets per second = attack". Here we build such a rule-based
detector and compare it with the AI model trained in 02_train_models.py.

Rules (an alarm is raised if ANY rule fires):
  A feature is higher than P% of normal traffic
  (packets/s, bytes/s, forward packets, backward packets,
   max packet length, flow duration)

Thresholds are learned only from NORMAL training traffic, which is how an
administrator would tune them. To be fair to the rules, they are tested at
4 sensitivity levels: P = 90, 95, 99, 99.5 (lower P = more sensitive).

(A "probe flow" rule for port scans was also tried: it caught 0.2% of attacks
 but raised 4.9% false alarms, so it is not used.)

Run:
  python 03_rules_vs_ai.py
"""
import os

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

from common import NORMAL, load_split

RULE_FEATURES = ["Flow Packets/s", "Flow Bytes/s", "Total Fwd Packets",
                 "Total Backward Packets", "Fwd Packet Length Max", "Flow Duration"]
PERCENTILES = [90, 95, 99, 99.5]
BAR_PERCENTILE = 95          # rule set shown in the per-attack bar chart


def rule_alarm(X, thresholds):
    alarm = np.zeros(len(X), dtype=bool)
    for f, t in thresholds.items():
        alarm |= X[f].to_numpy() > t
    return alarm


def score(name, alarm, y):
    is_attack = y != NORMAL
    tp = np.sum(alarm & is_attack)
    fp = np.sum(alarm & ~is_attack)
    precision = tp / max(tp + fp, 1)
    recall = tp / max(np.sum(is_attack), 1)
    row = {"Method": name,
           "Detection rate (all attacks)": recall,
           "False alarm rate": fp / max(np.sum(~is_attack), 1),
           "Precision": precision,
           "F1": 2 * precision * recall / max(precision + recall, 1e-12)}
    for cls in sorted(set(y) - {NORMAL}):
        row[f"Detected: {cls}"] = float(np.mean(alarm[y == cls]))
    return row


def main():
    os.makedirs("results", exist_ok=True)
    X_train, X_test, y_train, y_test = load_split()
    normal_train = X_train[y_train == NORMAL]

    rows, thresholds_all = [], {}
    for p in PERCENTILES:
        th = {f: float(np.percentile(normal_train[f], p)) for f in RULE_FEATURES}
        thresholds_all[p] = th
        rows.append(score(f"Rules, P={p:g}", rule_alarm(X_test, th), y_test))

    bundle = joblib.load("models/best_model.joblib")
    Xb = X_test[bundle["features"]]
    if bundle["needs_scaling"]:
        Xb = bundle["scaler"].transform(Xb)
    pred = np.array(bundle["labels"])[bundle["model"].predict(Xb)]
    ai_name = f"AI ({bundle['model_name']})"
    rows.append(score(ai_name, pred != NORMAL, y_test))

    table = pd.DataFrame(rows)
    table.to_csv("results/03_rules_vs_ai.csv", index=False, float_format="%.5f")
    with open("results/03_rule_thresholds.txt", "w", encoding="utf-8") as fh:
        fh.write("Rule thresholds = P-th percentile of NORMAL training traffic\n")
        fh.write("Alarm if ANY feature is above its threshold\n")
        for p, th in thresholds_all.items():
            fh.write(f"\nP = {p:g}\n")
            for f, t in th.items():
                fh.write(f"  {f:28s} > {t:,.2f}\n")
    print(table.set_index("Method").T.to_string(float_format=lambda v: f"{v:.4f}"))

    # Chart 1: trade-off between catching attacks and false alarms
    rules = table[table["Method"].str.startswith("Rules")]
    ai = table[table["Method"] == ai_name].iloc[0]
    fig, ax = plt.subplots(figsize=(8, 5))
    ax.plot(rules["False alarm rate"] * 100, rules["Detection rate (all attacks)"] * 100,
            marker="o", color="#888780", label="Fixed rules (4 sensitivity levels)")
    for _, r in rules.iterrows():
        ax.annotate(r["Method"].replace("Rules, ", ""),
                    (r["False alarm rate"] * 100, r["Detection rate (all attacks)"] * 100),
                    textcoords="offset points", xytext=(6, 6), fontsize=8)
    ax.scatter([ai["False alarm rate"] * 100], [ai["Detection rate (all attacks)"] * 100],
               s=120, color="#1D9E75", zorder=3, label=ai_name)
    ax.set_xlabel("False alarm rate, % (lower is better)")
    ax.set_ylabel("Attacks detected, % (higher is better)")
    ax.set_ylim(-3, 105)
    ax.set_title("No rule setting comes close to the AI")
    ax.grid(alpha=0.3)
    ax.legend(loc="upper right")
    plt.tight_layout()
    plt.savefig("results/03_rules_vs_ai_tradeoff.png", dpi=200)
    plt.close()

    # Chart 2: detection per attack type
    bar_rows = [table[table["Method"] == f"Rules, P={BAR_PERCENTILE:g}"].iloc[0], ai]
    classes = [c.replace("Detected: ", "") for c in table.columns if c.startswith("Detected: ")]
    x = np.arange(len(classes))
    w = 0.38
    fig, ax = plt.subplots(figsize=(10, 5))
    for i, (row, color) in enumerate(zip(bar_rows, ["#888780", "#1D9E75"])):
        vals = [row[f"Detected: {c}"] * 100 for c in classes]
        bars = ax.bar(x + (i - 0.5) * w, vals, w, label=row["Method"], color=color)
        for b, v in zip(bars, vals):
            ax.text(b.get_x() + b.get_width() / 2, v + 1, f"{v:.0f}", ha="center", fontsize=8)
    ax.set_xticks(x, classes, rotation=15)
    ax.set_ylabel("Attacks detected, %")
    ax.set_ylim(0, 110)
    ax.set_title("Fixed rules vs AI: share of each attack type detected\n"
                 f"(false alarms: rules {bar_rows[0]['False alarm rate'] * 100:.1f}%, "
                 f"AI {ai['False alarm rate'] * 100:.2f}%)")
    ax.legend(loc="upper center", ncol=2, bbox_to_anchor=(0.5, -0.12), frameon=False)
    plt.tight_layout()
    plt.savefig("results/03_rules_vs_ai.png", dpi=200)
    plt.close()

    # Why rules fail: typical (median) values per class
    med = pd.concat([X_test, pd.Series(y_test, index=X_test.index, name="Class")], axis=1)
    med = med.groupby("Class")[RULE_FEATURES].median()
    med.to_csv("results/03_median_values_per_class.csv", float_format="%.2f")
    print("\nMedian values per class (attacks look normal on single features):")
    print(med.to_string(float_format=lambda v: f"{v:,.1f}"))
    print("\nSaved results/03_*.csv and .png")


if __name__ == "__main__":
    main()
