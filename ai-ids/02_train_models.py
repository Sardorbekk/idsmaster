"""
STEP 2: Teach the AI (train and compare 3 models)

What this script does:
  1. Loads data/clean.parquet (made by 01_prepare_data.py)
  2. Splits it: 70% for learning, 30% for the exam (test)
  3. Trains 3 AI models: Random Forest, XGBoost, Neural network (MLP)
  4. Tests each model on data it has never seen
  5. Saves tables and charts to results/ and the best model to models/

Run:
  python 02_train_models.py
"""
import argparse
import os
import time

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (accuracy_score, classification_report, confusion_matrix,
                             f1_score, precision_score, recall_score)
from sklearn.model_selection import train_test_split
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import LabelEncoder, StandardScaler
from xgboost import XGBClassifier

NORMAL = "Normal"


def soft_class_weights(y):
    """Give rare attacks more importance, but not extreme (square root of 'balanced')."""
    classes, counts = np.unique(y, return_counts=True)
    w = np.sqrt(len(y) / (len(classes) * counts))
    lookup = dict(zip(classes, w))
    return np.array([lookup[v] for v in y], dtype=np.float32)


def drop_correlated(X: pd.DataFrame, threshold=0.98):
    """Remove features that are almost copies of another feature."""
    sample = X.sample(min(len(X), 200_000), random_state=42)
    corr = sample.corr().abs()
    upper = corr.where(np.triu(np.ones(corr.shape), k=1).astype(bool))
    return [c for c in upper.columns if (upper[c] > threshold).any()]


def evaluate(name, y_true, y_pred, labels, train_s, pred_s, n_test):
    normal_id = list(labels).index(NORMAL)
    is_normal = y_true == normal_id
    fpr = float(np.mean(y_pred[is_normal] != normal_id)) if is_normal.any() else 0.0
    detection = float(np.mean(y_pred[~is_normal] != normal_id)) if (~is_normal).any() else 0.0
    return {
        "Model": name,
        "Accuracy": accuracy_score(y_true, y_pred),
        "Precision (macro)": precision_score(y_true, y_pred, average="macro", zero_division=0),
        "Recall (macro)": recall_score(y_true, y_pred, average="macro", zero_division=0),
        "F1 (macro)": f1_score(y_true, y_pred, average="macro", zero_division=0),
        "Detection rate": detection,
        "False alarm rate (FPR)": fpr,
        "Train time (s)": train_s,
        "Predict time per 1000 flows (ms)": pred_s / n_test * 1000 * 1000,
    }


def plot_confusion(name, y_true, y_pred, labels, path):
    cm = confusion_matrix(y_true, y_pred, labels=range(len(labels)), normalize="true")
    plt.figure(figsize=(8, 6.5))
    sns.heatmap(cm * 100, annot=True, fmt=".1f", cmap="Blues", xticklabels=labels,
                yticklabels=labels, cbar_kws={"label": "%"})
    plt.xlabel("Predicted by AI")
    plt.ylabel("Real class")
    plt.title(f"Confusion matrix (%): {name}")
    plt.tight_layout()
    plt.savefig(path, dpi=200)
    plt.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data/clean.parquet")
    ap.add_argument("--test-size", type=float, default=0.3)
    ap.add_argument("--fast", action="store_true", help="use 10%% of data for a quick test run")
    args = ap.parse_args()
    os.makedirs("results", exist_ok=True)
    os.makedirs("models", exist_ok=True)

    df = pd.read_parquet(args.data)
    if args.fast:
        df = df.sample(frac=0.1, random_state=42)
    print(f"Loaded {len(df):,} rows")

    le = LabelEncoder()
    y = le.fit_transform(df.pop("Label"))
    labels = list(le.classes_)
    X = df

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=args.test_size, stratify=y, random_state=42)

    # Feature selection (decided on training data only)
    removed = drop_correlated(X_train)
    X_train = X_train.drop(columns=removed)
    X_test = X_test.drop(columns=removed)
    features = list(X_train.columns)
    print(f"Removed {len(removed)} almost-duplicate features, {len(features)} features left")

    # Neural networks need scaled numbers; tree models don't
    scaler = StandardScaler().fit(X_train)
    X_train_s = np.clip(scaler.transform(X_train), -10, 10).astype(np.float32)
    X_test_s = np.clip(scaler.transform(X_test), -10, 10).astype(np.float32)
    weights = soft_class_weights(y_train)

    models = {
        "Random Forest": (RandomForestClassifier(
            n_estimators=150, n_jobs=-1, random_state=42, min_samples_leaf=1), False),
        "XGBoost": (XGBClassifier(
            n_estimators=400, max_depth=10, learning_rate=0.1, tree_method="hist",
            subsample=0.9, colsample_bytree=0.8, n_jobs=-1, random_state=42,
            eval_metric="mlogloss"), False),
        "Neural network (MLP)": (MLPClassifier(
            hidden_layer_sizes=(128, 64), early_stopping=True, max_iter=60,
            batch_size=1024, random_state=42), True),
    }

    rows, trained = [], {}
    for name, (model, scaled) in models.items():
        print(f"\nTraining {name} ...")
        Xtr, Xte = (X_train_s, X_test_s) if scaled else (X_train, X_test)
        t0 = time.perf_counter()
        if scaled:
            model.fit(Xtr, y_train)
        else:
            model.fit(Xtr, y_train, sample_weight=weights)
        train_s = time.perf_counter() - t0
        t0 = time.perf_counter()
        y_pred = model.predict(Xte)
        pred_s = time.perf_counter() - t0

        r = evaluate(name, y_test, y_pred, labels, train_s, pred_s, len(y_test))
        rows.append(r)
        trained[name] = model
        print(f"  F1 (macro) = {r['F1 (macro)']:.4f}   Accuracy = {r['Accuracy']:.4f}   "
              f"False alarms = {r['False alarm rate (FPR)'] * 100:.3f}%   ({train_s:.0f}s)")

        key = name.split(" ")[0].lower()
        with open(f"results/02_report_{key}.txt", "w", encoding="utf-8") as fh:
            fh.write(f"{name}\n\n")
            fh.write(classification_report(y_test, y_pred, target_names=labels, digits=4,
                                           zero_division=0))
        plot_confusion(name, y_test, y_pred, labels, f"results/02_confusion_{key}.png")

    # Comparison table and chart
    table = pd.DataFrame(rows)
    table.to_csv("results/02_model_comparison.csv", index=False, float_format="%.5f")
    print("\n" + table.to_string(index=False, float_format=lambda v: f"{v:.4f}"))

    fig, axes = plt.subplots(1, 2, figsize=(12, 4.5))
    sns.barplot(data=table, x="Model", y="F1 (macro)", ax=axes[0], color="#1D9E75")
    axes[0].set_ylim(max(0, table["F1 (macro)"].min() - 0.1), 1)
    axes[0].set_title("F1 (macro): higher is better")
    table["FPR %"] = table["False alarm rate (FPR)"] * 100
    sns.barplot(data=table, x="Model", y="FPR %", ax=axes[1], color="#E24B4A")
    table = table.drop(columns="FPR %")
    axes[1].set_ylabel("False alarm rate, %")
    axes[1].set_title("False alarms: lower is better")
    for ax in axes:
        ax.set_xlabel("")
        ax.tick_params(axis="x", rotation=10)
    plt.tight_layout()
    plt.savefig("results/02_model_comparison.png", dpi=200)
    plt.close()

    # What did XGBoost pay attention to?
    imp = pd.Series(trained["XGBoost"].feature_importances_, index=features)
    imp = imp.sort_values(ascending=False).head(20)
    plt.figure(figsize=(8, 7))
    sns.barplot(x=imp.values, y=imp.index, color="#378ADD")
    plt.title("Top 20 features used by XGBoost")
    plt.xlabel("Importance")
    plt.tight_layout()
    plt.savefig("results/02_feature_importance.png", dpi=200)
    plt.close()

    # Neural network learning curve (proof that it learns)
    mlp = trained["Neural network (MLP)"]
    if getattr(mlp, "loss_curve_", None):
        plt.figure(figsize=(7, 4))
        plt.plot(range(1, len(mlp.loss_curve_) + 1), mlp.loss_curve_, marker="o")
        plt.xlabel("Epoch")
        plt.ylabel("Training loss")
        plt.title("Neural network learning curve")
        plt.grid(alpha=0.3)
        plt.tight_layout()
        plt.savefig("results/02_learning_curve.png", dpi=200)
        plt.close()

    best = table.sort_values("F1 (macro)", ascending=False).iloc[0]["Model"]
    joblib.dump({"model": trained[best], "model_name": best, "features": features,
                 "labels": labels, "scaler": scaler,
                 "needs_scaling": models[best][1]}, "models/best_model.joblib")
    print(f"\nBest model: {best}  ->  saved to models/best_model.joblib")
    print("All tables and charts are in the results/ folder.")


if __name__ == "__main__":
    main()
