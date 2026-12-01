"""Barcha modellarni o'qitish va natijalarini saqlash (4.3-4.4-bo'limlar).

Har bir ishga tushirish natijasi results/runs/ ga .npz fayl sifatida yoziladi;
allaqachon mavjud natijalar qayta hisoblanmaydi (to'xtatib, davom ettirish mumkin).

    python experiments/run_experiments.py
"""
import json
import os
import pickle
import sys
import time

import numpy as np

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.chdir(ROOT)

import keras  # noqa: E402
from sklearn.ensemble import RandomForestClassifier  # noqa: E402
from sklearn.linear_model import LogisticRegression  # noqa: E402
from sklearn.tree import DecisionTreeClassifier  # noqa: E402

from aiqalqon.data import (CLASSES, Preprocessor, balance, class_weights, load_nsl,  # noqa: E402
                           split_train_val)
from aiqalqon.models import BUILDERS, TRAIN_CONFIG, build_autoencoder  # noqa: E402

RUNS = "results/runs"
SEEDS5 = [42, 43, 44, 45, 46]
SEEDS3 = [42, 43, 44]

# (belgilar to'plami, model, seedlar, balanslash)
PLAN = [
    ("full", "lr", [42], True),
    ("full", "dnn", SEEDS5, True),
    ("full", "autoencoder", SEEDS5, None),
    ("full", "dt", SEEDS5, True),
    ("full", "rf", SEEDS5, True),
    ("full", "dnn_nobal", SEEDS5, False),
    ("header", "dnn", SEEDS5, True),
    ("header", "autoencoder", SEEDS5, None),
    ("full", "cnn", SEEDS5, True),
    ("full", "cnn_lstm", SEEDS3, True),
]


def prepare(feature_set):
    train_all = load_nsl("data/KDDTrain+.txt")
    test = load_nsl("data/KDDTest+.txt")
    tr, va = split_train_val(train_all)
    prep = Preprocessor(feature_set).fit(tr)
    return train_all, tr, va, test, prep


def save_meta(train_all, tr, va, test):
    train_types = sorted(set(train_all["attack"]))
    novel = sorted(set(test["attack"]) - set(train_types))
    meta = {
        "train_types": train_types, "novel_types": novel,
        "n_train": len(tr), "n_val": len(va), "n_test": len(test),
        "test_y": test["y"].tolist(), "test_attack": test["attack"].tolist(),
        "val_y": va["y"].tolist(),
    }
    with open("results/meta.json", "w", encoding="utf-8") as fh:
        json.dump(meta, fh)


def keras_fit(model, X, y, Xv, yv, cfg, cw=None, loss="sparse_categorical_crossentropy"):
    model.compile(optimizer=keras.optimizers.Adam(1e-3), loss=loss)
    cb = [keras.callbacks.EarlyStopping(monitor="val_loss", patience=cfg["patience"],
                                        restore_best_weights=True),
          keras.callbacks.ReduceLROnPlateau(monitor="val_loss", factor=0.5,
                                            patience=cfg.get("lr_patience", 2))]
    h = model.fit(X, y, validation_data=(Xv, yv), epochs=cfg["epochs"], batch_size=cfg["batch"],
                  class_weight=cw, callbacks=cb, verbose=0)
    return h.history


def ae_errors(model, X):
    rec = model.predict(X, batch_size=4096, verbose=0)
    return np.mean((rec - X) ** 2, axis=1)


def main():
    os.makedirs(RUNS, exist_ok=True)
    os.makedirs("models", exist_ok=True)
    cache = {}
    for feature_set, name, seeds, balanced in PLAN:
        if feature_set not in cache:
            train_all, tr, va, test, prep = prepare(feature_set)
            if feature_set == "full":
                save_meta(train_all, tr, va, test)
            with open(f"models/preprocessor_{feature_set}.pkl", "wb") as fh:
                pickle.dump(prep, fh)
            bal = balance(tr)
            cache[feature_set] = {
                "Xtr": prep.transform(tr), "ytr": tr["y"].to_numpy(),
                "Xbal": prep.transform(bal), "ybal": bal["y"].to_numpy(),
                "Xva": prep.transform(va), "yva": va["y"].to_numpy(),
                "Xte": prep.transform(test), "yte": test["y"].to_numpy(),
            }
            d = cache[feature_set]
            print(f"[{feature_set}] belgilar: {prep.n_features}, o'quv: {len(d['ytr'])}, "
                  f"balanslangan: {len(d['ybal'])}, validatsiya: {len(d['yva'])}, "
                  f"test: {len(d['yte'])}", flush=True)
        d = cache[feature_set]
        for seed in seeds:
            out = f"{RUNS}/{feature_set}_{name}_{seed}.npz"
            if os.path.exists(out):
                continue
            keras.utils.set_random_seed(seed)
            t0 = time.perf_counter()
            res = {}
            X, y = (d["Xbal"], d["ybal"]) if balanced else (d["Xtr"], d["ytr"])
            if name == "autoencoder":
                Xn, Xvn = d["Xtr"][d["ytr"] == 0], d["Xva"][d["yva"] == 0]
                m = build_autoencoder(X.shape[1])
                hist = keras_fit(m, Xn, Xn, Xvn, Xvn, TRAIN_CONFIG["autoencoder"], loss="mse")
                res["val_err"] = ae_errors(m, d["Xva"])
                res["test_err"] = ae_errors(m, d["Xte"])
                res["n_params"] = m.count_params()
            elif name in ("lr", "dt", "rf"):
                clf = {"lr": LogisticRegression(max_iter=2000),
                       "dt": DecisionTreeClassifier(random_state=seed),
                       "rf": RandomForestClassifier(n_estimators=200, n_jobs=-1,
                                                    random_state=seed)}[name]
                clf.fit(X, y)
                res["val_proba"] = clf.predict_proba(d["Xva"])
                res["test_proba"] = clf.predict_proba(d["Xte"])
                hist = {}
                m = None
            else:
                arch = "dnn" if name == "dnn_nobal" else name
                m = BUILDERS[arch](X.shape[1], len(CLASSES))
                cw = class_weights(y) if balanced else None
                hist = keras_fit(m, X, y, d["Xva"], d["yva"], TRAIN_CONFIG[arch], cw=cw)
                res["val_proba"] = m.predict(d["Xva"], batch_size=4096, verbose=0)
                res["test_proba"] = m.predict(d["Xte"], batch_size=4096, verbose=0)
                res["train_proba_sample"] = m.predict(d["Xtr"][:20000], batch_size=4096,
                                                      verbose=0)
                res["n_params"] = m.count_params()
            res["train_seconds"] = time.perf_counter() - t0
            res["loss"] = np.array(hist.get("loss", []))
            res["val_loss"] = np.array(hist.get("val_loss", []))
            np.savez_compressed(out, **res)
            if m is not None and seed == 42 and name in ("dnn", "autoencoder", "cnn", "cnn_lstm"):
                m.save(f"models/{name}_{feature_set}.keras")
            if m is not None and name in ("dnn", "autoencoder") and feature_set == "full":
                os.makedirs("models/runs", exist_ok=True)
                m.save(f"models/runs/{name}_{feature_set}_{seed}.keras")
            ep = len(res["loss"])
            print(f"  {feature_set:6s} {name:11s} seed={seed}  {res['train_seconds']:7.1f} s"
                  + (f"  epoxa={ep}" if ep else ""), flush=True)
    print("Tayyor.")


if __name__ == "__main__":
    main()
