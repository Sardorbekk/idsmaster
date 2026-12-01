"""
WEEK 2, EXPERIMENT 3: Why does the AI decide "attack"? (Explainable AI, SHAP)

SHAP values show how much each feature pushed the AI's decision toward a class.
XGBoost can compute exact SHAP values itself (TreeSHAP), so no extra library is needed.

Charts:
  05_shap_global.png        which features matter most overall
  05_shap_per_attack.png    which features matter for each attack type
  05_shap_example_*.png     explanation of single flows, one per attack type

Run (after 04_zero_day_hybrid.py):
  python 05_explain_ai.py
"""
import os

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns
import xgboost as xgb

from common import NORMAL, load_split

SAMPLE = 4000
TOP = 15


def main():
    os.makedirs("results", exist_ok=True)
    bundle = joblib.load("models/hybrid.joblib")
    model, classes, features = bundle["xgb"], bundle["classes"], bundle["features"]
    _, X_test, _, y_test = load_split()
    X_test = X_test[features]

    # balanced sample: up to SAMPLE/len(classes) flows per class
    per = SAMPLE // len(classes)
    idx = np.concatenate([np.random.default_rng(42).permutation(np.where(y_test == c)[0])[:per]
                          for c in classes])
    Xs, ys = X_test.iloc[idx], y_test[idx]

    contrib = model.get_booster().predict(xgb.DMatrix(Xs), pred_contribs=True)
    shap = contrib[:, :, :-1]               # (flows, classes, features); last column = bias
    print(f"SHAP values computed for {len(Xs):,} flows")

    # 1. Global importance: mean |SHAP| over flows and classes
    glob = pd.Series(np.abs(shap).mean(axis=(0, 1)), index=features).sort_values(ascending=False)
    glob.to_csv("results/05_shap_global.csv", header=["mean |SHAP|"])
    plt.figure(figsize=(8, 7))
    sns.barplot(x=glob.values[:TOP], y=glob.index[:TOP], color="#378ADD")
    plt.xlabel("Mean |SHAP value| (impact on the decision)")
    plt.title(f"Top {TOP} features the AI relies on")
    plt.tight_layout()
    plt.savefig("results/05_shap_global.png", dpi=200)
    plt.close()

    # 2. Per attack type: for flows of class c, impact on class c's score
    attacks = [c for c in classes if c != NORMAL]
    per_class = pd.DataFrame({c: np.abs(shap[ys == c, classes.index(c), :]).mean(axis=0)
                              for c in attacks}, index=features)
    top_feats = per_class.max(axis=1).sort_values(ascending=False).index[:TOP]
    norm = per_class.loc[top_feats] / per_class.loc[top_feats].max(axis=0)
    plt.figure(figsize=(10, 7))
    sns.heatmap(norm, cmap="Blues", annot=True, fmt=".2f", cbar_kws={"label": "relative impact"})
    plt.title("Which features identify each attack type (1.00 = most important for that attack)")
    plt.tight_layout()
    plt.savefig("results/05_shap_per_attack.png", dpi=200)
    plt.close()

    # 3. Single-flow explanations (what an analyst would see for one alert)
    probs = model.predict_proba(Xs)
    for c in ["DDoS", "PortScan", "BruteForce", "WebAttack"]:
        if c not in classes:
            continue
        k = classes.index(c)
        cand = np.where((ys == c) & (probs[:, k] > 0.9))[0]
        if len(cand) == 0:
            continue
        i = cand[0]
        s = pd.Series(shap[i, k, :], index=features)
        s = s.reindex(s.abs().sort_values(ascending=False).index[:10])[::-1]
        colors = ["#E24B4A" if v > 0 else "#378ADD" for v in s.values]
        labels = [f"{f} = {Xs.iloc[i][f]:,.0f}" for f in s.index]
        plt.figure(figsize=(9, 5))
        plt.barh(labels, s.values, color=colors)
        plt.axvline(0, color="black", lw=0.8)
        plt.xlabel(f"SHAP value (red = pushes toward '{c}', blue = against)")
        plt.title(f"Why the AI called this flow '{c}' (confidence {probs[i, k] * 100:.1f}%)")
        plt.tight_layout()
        plt.savefig(f"results/05_shap_example_{c}.png", dpi=200)
        plt.close()

    print("\nTop 10 features overall:")
    print(glob.head(10).to_string(float_format=lambda v: f"{v:.4f}"))
    print("\nSaved SHAP charts to results/")


if __name__ == "__main__":
    main()
