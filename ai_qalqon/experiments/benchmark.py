"""Ishlov berish tezligi (4.13 va 4.14-jadvallar), grafik protsessorsiz.

    python experiments/benchmark.py              # barcha protsessor yadrolari
    python experiments/benchmark.py --threads 2  # ikki yadroli serverni taqlid qilish
"""
import argparse
import json
import os
import platform
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.chdir(ROOT)
os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")


def median_time(fn, repeats, warmup=3):
    for _ in range(warmup):
        fn()
    ts = []
    for _ in range(repeats):
        t0 = time.perf_counter()
        fn()
        ts.append(time.perf_counter() - t0)
    ts.sort()
    return ts[len(ts) // 2]


def uz(x, d):
    return f"{x:,.{d}f}".replace(",", " ").replace(".", ",")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--threads", type=int, default=0)
    args = ap.parse_args()

    import numpy as np
    import tensorflow as tf
    if args.threads:
        tf.config.threading.set_intra_op_parallelism_threads(args.threads)
        tf.config.threading.set_inter_op_parallelism_threads(1)
    import keras

    from aiqalqon.data import load_nsl
    from aiqalqon.detector import HybridDetector, decide
    from aiqalqon.replay import assign_sources
    from aiqalqon.responder import ResponseEngine

    test = load_nsl("data/KDDTest+.txt")
    det = HybridDetector("models", "full")
    X = det.prep.transform(test)
    rows = []
    for name in ["dnn", "cnn", "cnn_lstm", "autoencoder"]:
        m = keras.models.load_model(f"models/{name}_full.keras")
        f = tf.function(lambda x, m=m: m(x, training=False),
                        input_signature=[tf.TensorSpec([None, X.shape[1]], tf.float32)])
        x1, x256 = X[:1], X[:256]
        single = median_time(lambda: f(x1).numpy(), 300) * 1000
        batch = median_time(lambda: f(x256).numpy(), 200) * 1000 / 256
        rows.append({"model": name, "params": m.count_params(), "single_ms": single,
                     "batch256_per_flow_ms": batch, "throughput": 1000 / batch})
        print(rows[-1], flush=True)

    # predict() bilan to'g'ridan-to'g'ri graf chaqiruvini solishtirish (256 talik to'plam)
    x256 = X[:256]
    t_predict = median_time(lambda: (det.clf.predict(x256, verbose=0),
                                     det.ae.predict(x256, verbose=0)), 30) * 1000
    t_graph = median_time(lambda: det.score(x256), 200) * 1000

    # to'liq konveyer: tayyorlash + ikki model + qaror + javob siyosati
    labels = test["label"].to_numpy()
    src = assign_sources(labels, seed=1)
    ips, ts = src["src_ip"].to_numpy(), src["ts"].to_numpy()
    pipe = []
    for bs in [1, 32, 256, 1024]:
        n = min(len(test), 2048 if bs > 1 else 400)
        engine = ResponseEngine()

        def run_pipeline():
            for s in range(0, n, bs):
                chunk = test.iloc[s:s + bs]
                p, e = det.score(det.prep.transform(chunk))
                v = decide(p, e, det.threshold)
                for j, vv in enumerate(v):
                    engine.handle(float(ts[s + j]), ips[s + j], vv)

        t = median_time(run_pipeline, 5, warmup=1)
        pipe.append({"batch": bs, "per_flow_ms": 1000 * t / n, "throughput": n / t})
        print(pipe[-1], flush=True)

    # 256 talik to'plam bosqichlari
    chunk = test.iloc[:256]
    t_prep = median_time(lambda: det.prep.transform(chunk), 100) * 1000
    Xc = det.prep.transform(chunk)
    t_models = median_time(lambda: det.score(Xc), 100) * 1000
    p, e = det.score(Xc)
    t_decide = median_time(lambda: decide(p, e, det.threshold), 100) * 1000

    # butun test to'plami: CLI replay bilan bir xil konveyer
    t0 = time.perf_counter()
    for s in range(0, len(test), 256):
        det.analyze(test.iloc[s:s + 256])
    full_s = time.perf_counter() - t0

    info = {"threads": args.threads or os.cpu_count(), "cpu": platform.processor(),
            "models": rows, "pipeline": pipe, "predict_ms_256": t_predict,
            "graph_ms_256": t_graph, "stage_ms_256": {"prep": t_prep, "models": t_models,
                                                       "decide": t_decide},
            "test_set_seconds": full_s}
    tag = f"{args.threads}t" if args.threads else "all"
    with open(f"results/benchmark_{tag}.json", "w", encoding="utf-8") as fh:
        json.dump(info, fh, indent=1)

    names = {"dnn": "DNN", "cnn": "1D-CNN", "cnn_lstm": "CNN-LSTM", "autoencoder": "Avtoenkoder"}
    lines = [f"\n### 4.13-jadval. Modellarning hisoblash tezligi (grafik protsessorsiz, "
             f"{info['threads']} ta oqim)\n",
             "| Model | Parametrlar | Bitta oqim alohida, ms | 256 talik to'plamda bitta oqimga, ms "
             "| O'tkazuvchanlik, oqim/s |", "|---|---|---|---|---|"]
    for r in rows:
        lines.append(f"| {names[r['model']]} | {uz(r['params'], 0)} | {uz(r['single_ms'], 2)} | "
                     f"{uz(r['batch256_per_flow_ms'], 4)} | {uz(r['throughput'], 0)} |")
    lines += [f"\n### 4.14-jadval. To'liq konveyer tezligining to'plam hajmiga bog'liqligi "
              f"({info['threads']} ta oqim)\n",
              "| To'plam hajmi, oqim | Bitta oqimga vaqt, ms | O'tkazuvchanlik, oqim/s |",
              "|---|---|---|"]
    for r in pipe:
        lines.append(f"| {r['batch']} | {uz(r['per_flow_ms'], 4)} | {uz(r['throughput'], 0)} |")
    lines.append(f"\n256 talik to'plam: tayyorlash {uz(t_prep, 2)} ms, ikki model "
                 f"{uz(t_models, 2)} ms, qaror {uz(t_decide, 2)} ms. predict() orqali ikki model "
                 f"{uz(t_predict, 1)} ms, graf chaqiruvi {uz(t_graph, 2)} ms "
                 f"({uz(t_predict / t_graph, 0)} baravar tez). Test to'plamining 22 544 oqimi "
                 f"(tayyorlash va ikki model) {uz(full_s, 2)} s da qayta ishlandi.")
    with open(f"results/benchmark_{tag}.md", "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
