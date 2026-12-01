"""
STEP 1: Prepare the data (CIC-IDS2017)

What this script does:
  1. Reads all CSV files from data/raw/
  2. Groups the 15 original labels into 8 simple classes
  3. Cleans the data (broken values, duplicates, useless columns)
  4. Saves the clean data to data/clean.parquet
  5. Saves charts and a summary to results/ (use them in your thesis)

Run:
  python 01_prepare_data.py
"""
import argparse
import glob
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns

# Columns that identify a specific computer or moment in time.
# The AI must NOT learn them, otherwise it memorizes "this IP is bad"
# instead of learning what an attack looks like (this is called data leakage).
LEAKAGE_COLUMNS = [
    "Flow ID", "Source IP", "Src IP", "Destination IP", "Dst IP",
    "Source Port", "Src Port", "Destination Port", "Dst Port", "Timestamp",
]
# CIC-IDS2017 contains this column twice by mistake.
DUPLICATE_COLUMNS = ["Fwd Header Length.1"]


def group_label(label: str) -> str:
    """Turn the 15 original labels into 8 easy-to-explain classes."""
    u = str(label).strip().upper()
    if u == "BENIGN":
        return "Normal"
    if "DDOS" in u:
        return "DDoS"
    if "DOS" in u or "HEARTBLEED" in u:
        return "DoS"
    if "PORTSCAN" in u:
        return "PortScan"
    if "PATATOR" in u:
        return "BruteForce"
    if "WEB ATTACK" in u:
        return "WebAttack"
    if "BOT" in u:
        return "Bot"
    if "INFILTRATION" in u:
        return "Infiltration"
    return "Other"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--raw", default="data/raw", help="folder with the CSV files")
    ap.add_argument("--out", default="data/clean.parquet")
    ap.add_argument("--max-per-class", type=int, default=500_000,
                    help="keep at most this many rows per class (0 = keep all)")
    ap.add_argument("--min-per-class", type=int, default=20,
                    help="drop classes with fewer rows than this")
    args = ap.parse_args()

    os.makedirs("results", exist_ok=True)
    files = sorted(glob.glob(os.path.join(args.raw, "*.csv")))
    if not files:
        raise SystemExit(f"No CSV files found in '{args.raw}'. "
                         "Put the CIC-IDS2017 CSV files there first.")

    # 1. Read
    parts = []
    for f in files:
        print(f"Reading {os.path.basename(f)} ...")
        df = pd.read_csv(f, encoding="latin-1", low_memory=False)
        df.columns = df.columns.str.strip()
        parts.append(df)
    df = pd.concat(parts, ignore_index=True)
    rows_raw = len(df)
    print(f"\nTotal rows read: {rows_raw:,}")

    # 2. Labels
    if "Label" not in df.columns:
        raise SystemExit("No 'Label' column found. Is this the CIC-IDS2017 dataset?")
    original_counts = df["Label"].astype(str).str.strip().value_counts()
    df["Label"] = df["Label"].map(group_label)

    # 3. Clean
    drop = [c for c in LEAKAGE_COLUMNS + DUPLICATE_COLUMNS if c in df.columns]
    df = df.drop(columns=drop)
    features = [c for c in df.columns if c != "Label"]
    df[features] = df[features].apply(pd.to_numeric, errors="coerce")
    df[features] = df[features].replace([np.inf, -np.inf], np.nan)
    rows_before = len(df)
    df = df.dropna()
    rows_bad = rows_before - len(df)

    rows_before = len(df)
    df = df.drop_duplicates()
    rows_dup = rows_before - len(df)

    constant = [c for c in features if df[c].nunique() <= 1]
    df = df.drop(columns=constant)
    features = [c for c in features if c not in constant]
    df[features] = df[features].astype(np.float32)

    counts_clean = df["Label"].value_counts()
    small = counts_clean[counts_clean < args.min_per_class].index.tolist()
    if small:
        df = df[~df["Label"].isin(small)]

    # 4. Limit very large classes (mostly "Normal") so training is faster
    if args.max_per_class > 0:
        df = pd.concat([g.sample(min(len(g), args.max_per_class), random_state=42)
                        for _, g in df.groupby("Label")])
    df = df.sample(frac=1, random_state=42).reset_index(drop=True)
    final_counts = df["Label"].value_counts()

    df.to_parquet(args.out, index=False)

    # 5. Charts for the thesis
    plt.figure(figsize=(9, 5))
    ax = sns.barplot(x=final_counts.index, y=final_counts.values, color="#378ADD")
    ax.set_yscale("log")
    ax.set_ylabel("Number of flows (log scale)")
    ax.set_xlabel("")
    ax.set_title("Class distribution after cleaning")
    for i, v in enumerate(final_counts.values):
        ax.text(i, v, f"{v:,}", ha="center", va="bottom", fontsize=8)
    plt.xticks(rotation=20)
    plt.tight_layout()
    plt.savefig("results/01_class_distribution.png", dpi=200)
    plt.close()

    top = df[features].var().sort_values(ascending=False).index[:20]
    corr = df[top].sample(min(len(df), 200_000), random_state=42).corr()
    plt.figure(figsize=(11, 9))
    sns.heatmap(corr, cmap="RdBu_r", center=0, vmin=-1, vmax=1, square=True,
                cbar_kws={"shrink": 0.7})
    plt.title("Correlation between 20 features")
    plt.tight_layout()
    plt.savefig("results/01_correlation.png", dpi=200)
    plt.close()

    # Summary text (copy numbers into Chapter 3/4)
    lines = [
        "DATA PREPARATION SUMMARY",
        "========================",
        f"CSV files read:              {len(files)}",
        f"Rows read:                   {rows_raw:,}",
        f"Rows with NaN/Infinity:      {rows_bad:,} (removed)",
        f"Duplicate rows:              {rows_dup:,} (removed)",
        f"Leakage columns removed:     {', '.join(drop) or '-'}",
        f"Constant columns removed:    {', '.join(constant) or '-'}",
        f"Classes removed (too small): {', '.join(small) or '-'}",
        f"Max rows per class:          {args.max_per_class or 'no limit'}",
        f"Final rows:                  {len(df):,}",
        f"Final features:              {len(features)}",
        "",
        "Original labels:",
        original_counts.to_string(),
        "",
        "Final classes:",
        final_counts.to_string(),
    ]
    with open("results/01_data_summary.txt", "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    print("\n" + "\n".join(lines))
    print(f"\nDone. Clean data saved to {args.out}; charts saved to results/")


if __name__ == "__main__":
    main()
