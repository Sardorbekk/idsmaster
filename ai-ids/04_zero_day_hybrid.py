"""
WEEK 2, EXPERIMENT 2: Can the AI catch an attack it has NEVER seen? (zero-day test)

The idea (your scientific contribution):
  - XGBoost learns known attack types. It is very accurate, but it can only
    recognize what it was shown.
  - An Autoencoder (a neural network) learns ONLY what normal traffic looks like.
    It tries to rebuild every flow; if it can't rebuild a flow well
    (high "reconstruction error"), the flow is unusual -> possible new attack.
  - HYBRID = alarm if XGBoost says "attack" OR the Autoencoder says "unusual".

The test (leave-one-attack-out):
  For each attack type A:
    1. Remove A completely from XGBoost's training data
    2. Train XGBoost on everything else
    3. Show it attack A and count how many it still catches
  Compare: XGBoost alone vs Autoencoder alone vs Hybrid.

At the end, the final hybrid (XGBoost on all attacks + Autoencoder) is saved
for the real-time system in Week 3.

Run:
  python 04_zero_day_hybrid.py
"""
import os
import time

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import torch
from sklearn.preprocessing import StandardScaler
from torch import nn
from xgboost import XGBClassifier

from common import (NORMAL, drop_correlated, load_split, log_transform, make_autoencoder,
                    soft_class_weights)

torch.manual_seed(42)
np.random.seed(42)
AE_PERCENTILE = 99.0          # threshold = error higher than 99% of normal traffic
HOLDOUT = ["DDoS", "DoS", "PortScan", "BruteForce", "WebAttack", "Bot"]
# (Infiltration is skipped: only 36 examples in the whole dataset)


def ae_prepare(scaler, X):
    return np.clip(scaler.transform(log_transform(X)), -10, 10).astype(np.float32)


def train_autoencoder(Xn, epochs=25, batch=2048):
    model = make_autoencoder(Xn.shape[1])
    opt = torch.optim.Adam(model.parameters(), lr=1e-3)
    data = torch.from_numpy(Xn)
    losses = []
    for ep in range(epochs):
        perm = torch.randperm(len(data))
        total = 0.0
        model.train()
        for i in range(0, len(data), batch):
            xb = data[perm[i:i + batch]]
            loss = nn.functional.mse_loss(model(xb), xb)
            opt.zero_grad()
            loss.backward()
            opt.step()
            total += loss.item() * len(xb)
        losses.append(total / len(data))
        print(f"    epoch {ep + 1:2d}/{epochs}  loss = {losses[-1]:.5f}")
    return model, losses


@torch.no_grad()
def ae_errors(model, X, batch=50_000):
    model.eval()
    out = []
    for i in range(0, len(X), batch):
        xb = torch.from_numpy(X[i:i + batch])
        out.append(((model(xb) - xb) ** 2).mean(dim=1).numpy())
    return np.concatenate(out)


def make_xgb():
    return XGBClassifier(n_estimators=300, max_depth=10, learning_rate=0.1, tree_method="hist",
                         subsample=0.9, colsample_bytree=0.8, n_jobs=-1, random_state=42,
                         eval_metric="mlogloss")


def main():
    os.makedirs("results", exist_ok=True)
    os.makedirs("models", exist_ok=True)
    X_train, X_test, y_train, y_test = load_split()
    removed = drop_correlated(X_train)
    X_train = X_train.drop(columns=removed)
    X_test = X_test.drop(columns=removed)
    features = list(X_train.columns)

    # ---------- 1. Autoencoder: learns normal traffic only ----------
    normal_tr = X_train[y_train == NORMAL]
    fit_part = normal_tr.sample(frac=0.8, random_state=42)
    calib_part = normal_tr.drop(fit_part.index)          # used only to pick the threshold
    scaler = StandardScaler().fit(log_transform(fit_part))
    print(f"Training Autoencoder on {len(fit_part):,} normal flows ...")
    t0 = time.perf_counter()
    ae, losses = train_autoencoder(ae_prepare(scaler, fit_part))
    ae_time = time.perf_counter() - t0
    threshold = float(np.percentile(ae_errors(ae, ae_prepare(scaler, calib_part)), AE_PERCENTILE))
    print(f"Autoencoder threshold (p{AE_PERCENTILE:g} of normal error): {threshold:.5f}")

    err_test = ae_errors(ae, ae_prepare(scaler, X_test))
    ae_alarm_test = err_test > threshold

    # ---------- 2. Leave-one-attack-out ----------
    rows = []
    for attack in HOLDOUT:
        print(f"\n[{attack}] training XGBoost WITHOUT {attack} ...")
        keep = y_train != attack
        classes = sorted(set(y_train[keep]))
        idx = {c: i for i, c in enumerate(classes)}
        xgb = make_xgb()
        xgb.fit(X_train[keep], np.array([idx[c] for c in y_train[keep]]),
                sample_weight=soft_class_weights(y_train[keep]))

        # the unseen attack: every example of it (train + test), none were used by XGBoost
        unseen = pd.concat([X_train[y_train == attack], X_test[y_test == attack]])
        xgb_hit = np.array(classes)[xgb.predict(unseen)] != NORMAL
        ae_hit = ae_errors(ae, ae_prepare(scaler, unseen)) > threshold
        hybrid_hit = xgb_hit | ae_hit

        normal_te = X_test[y_test == NORMAL]
        xgb_fa = np.array(classes)[xgb.predict(normal_te)] != NORMAL
        ae_fa = ae_alarm_test[y_test == NORMAL]
        rows.append({
            "Unseen attack": attack,
            "Examples": len(unseen),
            "XGBoost alone": xgb_hit.mean(),
            "Autoencoder alone": ae_hit.mean(),
            "Hybrid (ours)": hybrid_hit.mean(),
            "False alarms XGBoost": xgb_fa.mean(),
            "False alarms Hybrid": (xgb_fa | ae_fa).mean(),
        })
        r = rows[-1]
        print(f"  caught: XGBoost {r['XGBoost alone']*100:.1f}%  |  Autoencoder "
              f"{r['Autoencoder alone']*100:.1f}%  |  Hybrid {r['Hybrid (ours)']*100:.1f}%")

    table = pd.DataFrame(rows)
    avg = {"Unseen attack": "AVERAGE", "Examples": int(table["Examples"].sum())}
    avg.update({c: table[c].mean() for c in table.columns[2:]})
    table = pd.concat([table, pd.DataFrame([avg])], ignore_index=True)
    table.to_csv("results/04_zero_day.csv", index=False, float_format="%.5f")
    print("\n" + table.to_string(index=False, float_format=lambda v: f"{v:.4f}"))

    # ---------- 3. Charts ----------
    t = table[table["Unseen attack"] != "AVERAGE"]
    x = np.arange(len(t))
    w = 0.27
    fig, ax = plt.subplots(figsize=(11, 5))
    for i, (col, color) in enumerate([("XGBoost alone", "#888780"),
                                      ("Autoencoder alone", "#7F77DD"),
                                      ("Hybrid (ours)", "#1D9E75")]):
        vals = t[col].to_numpy() * 100
        bars = ax.bar(x + (i - 1) * w, vals, w, label=col, color=color)
        for b, v in zip(bars, vals):
            ax.text(b.get_x() + b.get_width() / 2, v + 1, f"{v:.0f}", ha="center", fontsize=7)
    ax.set_xticks(x, t["Unseen attack"])
    ax.set_ylim(0, 112)
    ax.set_ylabel("Unseen attack detected, %")
    ax.set_title("Zero-day test: detecting an attack type the classifier never saw")
    ax.legend(loc="upper center", ncol=3, bbox_to_anchor=(0.5, -0.08), frameon=False)
    plt.tight_layout()
    plt.savefig("results/04_zero_day.png", dpi=200)
    plt.close()

    plt.figure(figsize=(9, 5))
    bins = np.logspace(np.log10(max(err_test.min(), 1e-5)), np.log10(err_test.max()), 80)
    plt.hist(err_test[y_test == NORMAL], bins=bins, alpha=0.6, density=True, label="Normal",
             color="#378ADD")
    plt.hist(err_test[y_test != NORMAL], bins=bins, alpha=0.6, density=True, label="Attacks",
             color="#E24B4A")
    plt.axvline(threshold, color="black", ls="--", label="Threshold")
    plt.xscale("log")
    plt.xlabel("Autoencoder reconstruction error (log scale)")
    plt.ylabel("Density")
    plt.title("The Autoencoder rebuilds normal traffic well, attacks badly")
    plt.legend()
    plt.tight_layout()
    plt.savefig("results/04_autoencoder_error.png", dpi=200)
    plt.close()

    plt.figure(figsize=(7, 4))
    plt.plot(range(1, len(losses) + 1), losses, marker="o")
    plt.xlabel("Epoch")
    plt.ylabel("Reconstruction loss (MSE)")
    plt.title("Autoencoder learning curve")
    plt.grid(alpha=0.3)
    plt.tight_layout()
    plt.savefig("results/04_autoencoder_learning_curve.png", dpi=200)
    plt.close()

    # ---------- 4. Final hybrid model for Week 3 ----------
    print("\nTraining final XGBoost on ALL attack types ...")
    classes = sorted(set(y_train))
    idx = {c: i for i, c in enumerate(classes)}
    final_xgb = make_xgb()
    final_xgb.fit(X_train, np.array([idx[c] for c in y_train]),
                  sample_weight=soft_class_weights(y_train))
    pred = np.array(classes)[final_xgb.predict(X_test)]
    hybrid_alarm = (pred != NORMAL) | ae_alarm_test
    is_attack = y_test != NORMAL
    summary = {
        "XGBoost detection rate": float(np.mean(pred[is_attack] != NORMAL)),
        "XGBoost false alarm rate": float(np.mean(pred[~is_attack] != NORMAL)),
        "Hybrid detection rate": float(np.mean(hybrid_alarm[is_attack])),
        "Hybrid false alarm rate": float(np.mean(hybrid_alarm[~is_attack])),
        "Autoencoder training time (s)": ae_time,
    }
    pd.Series(summary).to_csv("results/04_final_hybrid_summary.csv", header=["value"])
    print(pd.Series(summary).to_string())

    torch.save(ae.state_dict(), "models/autoencoder.pt")
    joblib.dump({"xgb": final_xgb, "classes": classes, "features": features,
                 "ae_scaler": scaler, "ae_threshold": threshold, "ae_input": len(features)},
                "models/hybrid.joblib")
    print("\nSaved models/hybrid.joblib and models/autoencoder.pt")


if __name__ == "__main__":
    main()
