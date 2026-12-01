"""Barcha ishga tushirishlar natijalarini o'rtacha va standart og'ish ko'rinishida jamlash.

Natija: results/tables.md (dissertatsiya jadvallari), results/summary.json,
results/figures/*.png (o'zbekcha grafiklar).

    python experiments/summarize.py
"""
import glob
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
from sklearn.metrics import f1_score  # noqa: E402

from aiqalqon.data import CLASSES, load_nsl  # noqa: E402
from aiqalqon.metrics import binary_metrics, multiclass_metrics  # noqa: E402
from experiments.export_thresholds import PERCENTILES  # noqa: E402

META = json.load(open("results/meta.json", encoding="utf-8"))
YTE = np.array(META["test_y"])
YVA = np.array(META["val_y"])
ATK = np.array(META["test_attack"])
NOVEL = np.isin(ATK, META["novel_types"])
IS_ATT = YTE > 0
OUT, SUMMARY = [], {}
NAMES = {"lr": "Logistik regressiya", "dt": "Qarorlar daraxti", "rf": "Tasodifiy o'rmon",
         "dnn": "DNN", "cnn": "1D-CNN", "cnn_lstm": "CNN-LSTM"}
os.makedirs("results/figures", exist_ok=True)


def runs(fs, name):
    files = sorted(glob.glob(f"results/runs/{fs}_{name}_[0-9]*.npz"))   # dnn != dnn_nobal
    return {int(f.rsplit("_", 1)[1][:-4]): np.load(f) for f in files}


def uz(x, d=2):
    return f"{x:.{d}f}".replace(".", ",")


def ms(vals, d=2):
    vals = np.asarray(vals, float)
    if len(vals) == 1:
        return uz(vals[0], d)
    return f"{uz(vals.mean(), d)} ± {uz(vals.std(ddof=1), d)}"


def table(title, header, rows):
    OUT.append(f"\n### {title}\n")
    OUT.append("| " + " | ".join(header) + " |")
    OUT.append("|" + "---|" * len(header))
    for r in rows:
        OUT.append("| " + " | ".join(str(c) for c in r) + " |")


def ae_thr(fs, seed, key="p99"):
    r = np.load(f"results/runs/{fs}_autoencoder_{seed}.npz")
    q = PERCENTILES[key]
    return float(np.percentile(r["val_err"][YVA == 0], q)), r


def hybrid_pred(dnn_run, ae_run, thr, split="test"):
    p = dnn_run[f"{split}_proba"]
    e = ae_run[f"{split}_err"]
    return (p.argmax(1) > 0) | (e > thr)


def main():
    dnn = runs("full", "dnn")
    seeds = sorted(dnn)

    # ---------------- 4.5: binar natijalar ----------------
    rows, binres = [], {}
    for name in ["lr", "dt", "rf", "dnn", "cnn", "cnn_lstm"]:
        rr = runs("full", name)
        if not rr:
            continue
        ms_ = [binary_metrics(IS_ATT, r["test_proba"].argmax(1) > 0, 1 - r["test_proba"][:, 0])
               for r in rr.values()]
        binres[name] = ms_
        rows.append([f"{NAMES[name]} ({len(rr)})"] + [ms([m[k] for m in ms_]) for k in
                                                     ["accuracy", "precision", "recall", "f1", "fpr"]]
                    + [uz(np.mean([m["roc_auc"] for m in ms_]), 3)])
    ae = runs("full", "autoencoder")
    if ae:
        m_ae, m_h = [], []
        for s in seeds:
            if s not in ae:
                continue
            thr, a = ae_thr("full", s)
            m_ae.append(binary_metrics(IS_ATT, a["test_err"] > thr, a["test_err"]))
            m_h.append(binary_metrics(IS_ATT, hybrid_pred(dnn[s], a, thr)))
        binres["ae"], binres["hybrid"] = m_ae, m_h
        rows.append(["Avtoenkoder (P99)"] + [ms([m[k] for m in m_ae]) for k in
                                            ["accuracy", "precision", "recall", "f1", "fpr"]]
                    + [uz(np.mean([m["roc_auc"] for m in m_ae]), 3)])
        rows.append(["Gibrid: DNN va avtoenkoder (P99)"] + [ms([m[k] for m in m_h]) for k in
                    ["accuracy", "precision", "recall", "f1", "fpr"]] + ["—"])
    table("4.5-jadval. Modellarning binar baholash natijalari (KDDTest+, %)",
          ["Model (ishga tushirishlar)", "Aniqlik", "Precision", "Recall", "F1", "FPR", "ROC AUC"],
          rows)
    SUMMARY["binary"] = {k: {m: float(np.mean([x[m] for x in v])) for m in v[0]}
                         for k, v in binres.items()}

    # ---------------- 4.6: besh sinfli ----------------
    rows, mc = [], {}
    for name in ["lr", "dt", "rf", "dnn", "cnn", "cnn_lstm"]:
        rr = runs("full", name)
        if not rr:
            continue
        va = [multiclass_metrics(YVA, r["val_proba"].argmax(1)) for r in rr.values()]
        te = [multiclass_metrics(YTE, r["test_proba"].argmax(1)) for r in rr.values()]
        mc[name] = te
        rows.append([NAMES[name], ms([m["accuracy"] for m in va]), ms([m["macro_f1"] for m in va]),
                     ms([m["accuracy"] for m in te]), ms([m["macro_f1"] for m in te])])
        SUMMARY[f"mc_{name}"] = {"val_acc": np.mean([m["accuracy"] for m in va]),
                                 "val_f1": np.mean([m["macro_f1"] for m in va]),
                                 "test_acc": np.mean([m["accuracy"] for m in te]),
                                 "test_f1": np.mean([m["macro_f1"] for m in te])}
    table("4.6-jadval. Klassifikatorlarning besh sinfli natijalari: validatsiya va test (%)",
          ["Model", "Validatsiya, aniqlik", "Validatsiya, macro-F1", "Test, aniqlik",
           "Test, macro-F1"], rows)

    # ---------------- 4.7: chalkashlik matritsasi (DNN, seed 42) ----------------
    cm = np.array(multiclass_metrics(YTE, dnn[42]["test_proba"].argmax(1))["confusion"])
    rows = [[CLASSES[i]] + [f"{v:,}".replace(",", " ") for v in cm[i]]
            + [f"{cm[i].sum():,}".replace(",", " "), uz(100 * cm[i, i] / cm[i].sum(), 1)]
            for i in range(5)]
    table("4.7-jadval. DNN ning chalkashlik matritsasi (KDDTest+, seed 42, yozuvlar soni)",
          ["Haqiqiy sinf"] + CLASSES + ["Jami", "Recall, %"], rows)
    SUMMARY["confusion_dnn42"] = cm.tolist()
    per = mc["dnn"]
    OUT.append("\nDNN sinflar bo'yicha (o'rtacha ± og'ish): " + "; ".join(
        f"{c} — precision {ms([m[f'precision_{c}'] for m in per])}, "
        f"recall {ms([m[f'recall_{c}'] for m in per])}" for c in CLASSES[1:]))
    va42 = dnn[42]["val_proba"].argmax(1)
    OUT.append(f"\nDNN (seed 42) validatsiyada R2L: {int(((YVA == 3) & (va42 == 3)).sum())} / "
               f"{int((YVA == 3).sum())} to'g'ri aniqlangan.")

    # ---------------- ma'lum va yangi turlar (4.1-rasm) ----------------
    groups = {}

    def kn(pred_list):
        k = [100 * pred[IS_ATT & ~NOVEL].mean() for pred in pred_list]
        n = [100 * pred[IS_ATT & NOVEL].mean() for pred in pred_list]
        return k, n

    groups["DNN"] = kn([r["test_proba"].argmax(1) > 0 for r in dnn.values()])
    rf = runs("full", "rf")
    if rf:
        groups["Tasodifiy o'rmon"] = kn([r["test_proba"].argmax(1) > 0 for r in rf.values()])
    if ae:
        groups["Avtoenkoder (P99)"] = kn([ae[s]["test_err"] > ae_thr("full", s)[0]
                                          for s in seeds if s in ae])
        groups["Gibrid (P99)"] = kn([hybrid_pred(dnn[s], ae[s], ae_thr("full", s)[0])
                                     for s in seeds if s in ae])
        groups["Gibrid (P90)"] = kn([hybrid_pred(dnn[s], ae[s], ae_thr("full", s, "p90")[0])
                                     for s in seeds if s in ae])
    table(f"Ma'lum va yangi turdagi hujumlarni aniqlash darajasi, % (ma'lum: "
          f"{int((IS_ATT & ~NOVEL).sum())}, yangi: {int((IS_ATT & NOVEL).sum())} yozuv)",
          ["Detektor", "Ma'lum turlar", "Yangi turlar"],
          [[g, ms(v[0], 1), ms(v[1], 1)] for g, v in groups.items()])
    SUMMARY["known_novel"] = {g: [float(np.mean(v[0])), float(np.mean(v[1]))]
                              for g, v in groups.items()}
    fig, ax = plt.subplots(figsize=(9, 4.8))
    x = np.arange(len(groups))
    for j, (lbl, col) in enumerate([("Ma'lum turlar", "#378ADD"), ("Yangi turlar", "#E24B4A")]):
        vals = [np.mean(v[j]) for v in groups.values()]
        errs = [np.std(v[j], ddof=1) if len(v[j]) > 1 else 0 for v in groups.values()]
        b = ax.bar(x + (j - 0.5) * 0.38, vals, 0.38, yerr=errs, capsize=3, label=lbl, color=col)
        for bb, v, er in zip(b, vals, errs):
            ax.text(bb.get_x() + bb.get_width() / 2, v + er + 1.5, uz(v, 1), ha="center",
                    fontsize=8)
    ax.set_xticks(x, list(groups), rotation=10)
    ax.set_ylabel("Aniqlangan hujumlar, %")
    ax.set_ylim(0, 110)
    ax.set_title("Ma'lum va yangi turdagi hujumlarni aniqlash darajasi (KDDTest+)")
    ax.legend()
    plt.tight_layout()
    plt.savefig("results/figures/4.1_malum_va_yangi.png", dpi=200)
    plt.close()

    # ---------------- 4.8: qiyin hujum turlari ----------------
    if ae:
        train_counts = load_nsl("data/KDDTrain+.txt")["attack"].value_counts()
        dnn_det = np.mean([r["test_proba"].argmax(1) > 0 for r in dnn.values()], axis=0)
        h99 = np.mean([hybrid_pred(dnn[s], ae[s], ae_thr("full", s)[0]) for s in seeds
                       if s in ae], axis=0)
        h90 = np.mean([hybrid_pred(dnn[s], ae[s], ae_thr("full", s, "p90")[0]) for s in seeds
                       if s in ae], axis=0)
        types = [t for t in set(ATK) if t != "normal"]
        missed = {t: float(((1 - dnn_det) * (ATK == t)).sum()) for t in types}
        top = sorted(missed, key=missed.get, reverse=True)[:9]
        cls_of = dict(zip(ATK, [CLASSES[y] for y in YTE]))
        rows = []
        for t in top:
            m = ATK == t
            n_tr = int(train_counts.get(t, 0))
            rows.append([t, cls_of[t], int(m.sum()), f"Ha, {n_tr} ta" if n_tr else "Yo'q",
                         uz(100 * dnn_det[m].mean(), 1), uz(100 * h99[m].mean(), 1),
                         uz(100 * h90[m].mean(), 1)])
        table("4.8-jadval. Qiyin hujum turlari bo'yicha aniqlash darajasi, % (o'rtacha)",
              ["Hujum turi", "Sinf", "Testdagi yozuvlar", "O'quv qismida uchraydimi", "DNN",
               "Gibrid, P99", "Gibrid, P90"], rows)

    # ---------------- 4.9: bo'sag'aga sezgirlik ----------------
    if ae:
        rows = [["Avtoenkodersiz (faqat DNN)"] + [ms([m[k] for m in binres["dnn"]]) for k in
                                                ["accuracy", "precision", "recall", "f1", "fpr"]]]
        SUMMARY["thresholds"] = {}
        for key, label in [("p99_5", "P99,5"), ("p99", "P99 (asosiy)"), ("p97_5", "P97,5"),
                           ("p95", "P95"), ("p90", "P90")]:
            mm = [binary_metrics(IS_ATT, hybrid_pred(dnn[s], ae[s], ae_thr("full", s, key)[0]))
                  for s in seeds if s in ae]
            SUMMARY["thresholds"][key] = {k: float(np.mean([m[k] for m in mm])) for k in mm[0]}
            rows.append([label] + [ms([m[k] for m in mm]) for k in
                                   ["accuracy", "precision", "recall", "f1", "fpr"]])
        # validatsiyada F1 ni maksimallashtiruvchi bo'sag'a
        accs, fprs = [], []
        for s in seeds:
            if s not in ae:
                continue
            ev, et = ae[s]["val_err"], ae[s]["test_err"]
            cands = np.percentile(ev[YVA == 0], np.linspace(80, 99.9, 120))
            best = max(cands, key=lambda t: f1_score(YVA > 0, hybrid_pred(dnn[s], ae[s], t, "val")))
            m = binary_metrics(IS_ATT, hybrid_pred(dnn[s], ae[s], best))
            accs.append(m["accuracy"])
            fprs.append(m["fpr"])
        rows.append(["Validatsiyada F1 bo'yicha tanlangan", ms(accs), "", "", "", ms(fprs)])
        table("4.9-jadval. Gibrid detektor natijalarining avtoenkoder bo'sag'asiga bog'liqligi "
              "(KDDTest+, binar, %)", ["Bo'sag'a", "Aniqlik", "Precision", "Recall", "F1",
                                       "Yolg'on signallar (FPR)"], rows)

    # ---------------- 4.10: balanslash ----------------
    nb = runs("full", "dnn_nobal")
    if nb:
        def stats(rr):
            mcs = [multiclass_metrics(YTE, r["test_proba"].argmax(1)) for r in rr.values()]
            bns = [binary_metrics(IS_ATT, r["test_proba"].argmax(1) > 0) for r in rr.values()]
            return [ms([m["macro_f1"] for m in mcs]), ms([m["recall_R2L"] for m in mcs]),
                    ms([m["recall_U2R"] for m in mcs]), ms([m["precision_U2R"] for m in mcs]),
                    ms([m["accuracy"] for m in bns]), ms([m["fpr"] for m in bns])]
        a, b = stats(nb), stats(dnn)
        names = ["Macro-F1 (5 sinf)", "R2L sinfi bo'yicha recall", "U2R sinfi bo'yicha recall",
                 "U2R sinfi bo'yicha precision", "Binar aniqlik", "Yolg'on signallar (FPR)"]
        table("4.10-jadval. Sinflarni balanslashning DNN natijalariga ta'siri (KDDTest+, %)",
              ["Ko'rsatkich", "Balanslashsiz", "Balanslash bilan"],
              [[n, x, y] for n, x, y in zip(names, a, b)])

    # ---------------- 4.11: belgilar to'plami ----------------
    hd, ha = runs("header", "dnn"), runs("header", "autoencoder")
    if hd and ha:
        def fs_stats(fs, dd, aa):
            mcs = [multiclass_metrics(YTE, r["test_proba"].argmax(1)) for r in dd.values()]
            bns = [binary_metrics(IS_ATT, r["test_proba"].argmax(1) > 0) for r in dd.values()]
            hy = [binary_metrics(IS_ATT, hybrid_pred(dd[s], aa[s], ae_thr(fs, s)[0]))
                  for s in dd if s in aa]
            auc = [binary_metrics(IS_ATT, aa[s]["test_err"] > 0, aa[s]["test_err"])["roc_auc"]
                   for s in aa]
            return [ms([m["accuracy"] for m in bns]), ms([m["macro_f1"] for m in mcs]),
                    ms([m["recall_U2R"] for m in mcs]), ms([m["recall_R2L"] for m in mcs]),
                    ms([m["accuracy"] for m in hy]), ms([m["fpr"] for m in hy]), ms(auc, 3)]
        a, b = fs_stats("full", dnn, ae), fs_stats("header", hd, ha)
        names = ["DNN, binar aniqlik, %", "DNN, macro-F1, %", "DNN, U2R bo'yicha recall, %",
                 "DNN, R2L bo'yicha recall, %", "Gibrid (P99), binar aniqlik, %",
                 "Gibrid (P99), yolg'on signallar, %", "Avtoenkoder, ROC AUC"]
        table("4.11-jadval. To'liq va sarlavha belgilar to'plamlaridagi natijalar (KDDTest+)",
              ["Ko'rsatkich", "To'liq to'plam, 121 belgi", "Sarlavha to'plami, 109 belgi"],
              [[n, x, y] for n, x, y in zip(names, a, b)])

    # ---------------- 4.2-rasm: o'qitish egri chiziqlari ----------------
    r = dnn[42]
    loss, vloss = r["loss"], r["val_loss"]
    best = int(np.argmin(vloss)) + 1
    plt.figure(figsize=(8, 4.5))
    plt.plot(range(1, len(loss) + 1), loss, marker="o", label="O'quv xatosi")
    plt.plot(range(1, len(vloss) + 1), vloss, marker="s", label="Validatsiya xatosi")
    plt.axvline(best, ls="--", color="gray", label=f"Saqlangan vaznlar ({best}-epoxa)")
    plt.xlabel("Epoxa")
    plt.ylabel("Kross-entropiya")
    plt.title("DNN ni o'qitishda o'quv va validatsiya xatosining o'zgarishi")
    plt.legend()
    plt.grid(alpha=0.3)
    plt.tight_layout()
    plt.savefig("results/figures/4.2_dnn_oqitish.png", dpi=200)
    plt.close()
    val_acc = 100 * (r["val_proba"].argmax(1) == YVA).mean()
    te_acc = 100 * (r["test_proba"].argmax(1) == YTE).mean()
    ep = {s: len(v["loss"]) for s, v in dnn.items()}
    longest = max(ep, key=ep.get)
    long_acc = 100 * (dnn[longest]["test_proba"].argmax(1) == YTE).mean()
    OUT.append(f"\n4.2-rasm: DNN (seed 42) {len(loss)} epoxa o'qitildi, eng yaxshi validatsiya "
               f"xatosi {best}-epoxada. Validatsiya aniqligi {uz(val_acc)}%, test aniqligi "
               f"{uz(te_acc)}%. Eng uzoq o'qitish: seed {longest}, {ep[longest]} epoxa, test "
               f"aniqligi {uz(long_acc, 1)}%. Barcha seedlar epoxalari: {ep}.")
    times = {n: ms([v["train_seconds"] for v in runs("full", n).values()], 1)
             for n in ["dnn", "cnn", "cnn_lstm", "autoencoder", "rf"] if runs("full", n)}
    OUT.append(f"\nO'qitish vaqti, soniya: {times}")

    with open("results/tables.md", "w", encoding="utf-8") as fh:
        fh.write("# AI-Qalqon: tajriba natijalari (haqiqiy o'lchovlar)\n" + "\n".join(OUT) + "\n")
    with open("results/summary.json", "w", encoding="utf-8") as fh:
        json.dump(SUMMARY, fh, indent=1, default=float)
    print("\n".join(OUT))


if __name__ == "__main__":
    main()
