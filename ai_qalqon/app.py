"""AI-Qalqon: jonli namoyish paneli (himoya uchun).

KDDTest+ to'plami qayta ijro rejimida "jonli" trafik sifatida o'ynatiladi:
gibrid detektor (DNN + avtoenkoder) har bir oqimga qaror chiqaradi, javob siyosati
signallarni manba bo'yicha jamlab, cheklash va bloklashni qo'llaydi (sinov rejimi).

    streamlit run app.py
"""
import os

os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")

import altair as alt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
import streamlit as st  # noqa: E402

from aiqalqon.data import load_nsl  # noqa: E402
from aiqalqon.detector import HybridDetector, decide  # noqa: E402
from aiqalqon.replay import PERIOD, assign_sources  # noqa: E402
from aiqalqon.responder import ResponseEngine, ResponsePolicy  # noqa: E402

st.set_page_config(page_title="AI-Qalqon", layout="wide")
ACTION_UZ = {"pass": "O'tkazildi", "alert": "Ogohlantirish", "rate_limit": "Cheklandi",
             "block": "Bloklandi", "dropped": "Tashlab yuborildi", "whitelisted": "Oq ro'yxat"}
CHART = {"O'tkazildi": "#1D9E75", "Ogohlantirish": "#EF9F27", "Cheklandi": "#7F77DD",
         "Bloklandi / tashlab yuborildi": "#E24B4A"}
LABEL_UZ = {"Normal": "Normal", "DoS": "DoS", "Probe": "Probe (razvedka)", "R2L": "R2L",
            "U2R": "U2R", "Anomaly": "Anomaliya"}


@st.cache_resource(show_spinner="Modellar yuklanmoqda ...")
def load_all():
    det = HybridDetector("models", "full")
    df = load_nsl("data/KDDTest+.txt")
    proba, err = [], []
    for s in range(0, len(df), 2048):
        p, e = det.score(det.prep.transform(df.iloc[s:s + 2048]))
        proba.append(p)
        err.append(e)
    import json
    thr = json.load(open("models/thresholds.json", encoding="utf-8"))["full"]
    return df, np.vstack(proba), np.concatenate(err), thr


def reset(scenario, block_score, thr_key):
    df, proba, err, thr = load_all()
    ss.verdicts = decide(proba, err, thr[thr_key])
    ss.src = assign_sources(df["label"].to_numpy(), seed=int(np.random.randint(1e6)),
                            scenario=scenario)
    ss.order = np.argsort(ss.src["ts"].to_numpy(), kind="stable")
    ss.pos, ss.t = 0, 0.0
    ss.engine = ResponseEngine(ResponsePolicy(block_score=block_score))
    ss.history, ss.events = [], pd.DataFrame()
    ss.counts = {"flows": 0, "attack": 0, "stopped": 0, "legit_blocked": set()}
    ss.running = False


ss = st.session_state
with st.sidebar:
    st.header("Boshqaruv paneli")
    scenario = st.radio("Hujum ssenariysi", ["intensive", "slow"],
                        format_func=lambda s: "Jadal hujumlar" if s == "intensive" else "Sust hujumlar")
    block_score = st.slider("Bloklash chegarasi", 1.0, 5.0, 3.0, 0.5)
    thr_key = st.selectbox("Avtoenkoder bo'sag'asi", ["p99", "p95", "p90"],
                           format_func=lambda k: {"p99": "P99 (asosiy)", "p95": "P95",
                                                  "p90": "P90 (sezgir)"}[k])
    speed = st.slider("Bir yangilanishdagi simulyatsiya soniyalari", 5, 60, 20)
    if "engine" not in ss or st.button("Sozlamalarni qo'llash va qayta boshlash",
                                       use_container_width=True):
        reset(scenario, block_score, thr_key)
    if st.button("To'xtatish" if ss.running else "Boshlash", type="primary",
                 use_container_width=True):
        ss.running = not ss.running
        st.rerun()
    st.caption("Rejim: sinov (dry-run). Ekran buyruqlari shakllantiriladi, lekin bajarilmaydi.")


def step():
    df, _, _, _ = load_all()
    ts = ss.src["ts"].to_numpy()
    ips = ss.src["src_ip"].to_numpy()
    lab = ss.src["label_true"].to_numpy()
    t_end = ss.t + speed
    acts, rows = [], []
    while ss.pos < len(ss.order) and ts[ss.order[ss.pos]] < t_end:
        i = ss.order[ss.pos]
        v = ss.verdicts[i]
        a = ss.engine.handle(float(ts[i]), ips[i], v)
        acts.append(a.action)
        c = ss.counts
        c["flows"] += 1
        if lab[i] != "Normal":
            c["attack"] += 1
            c["stopped"] += a.action in ("block", "dropped")
        elif a.action == "block":
            c["legit_blocked"].add(ips[i])
        if a.action not in ("pass", "dropped"):
            rows.append({"Vaqt, s": round(float(ts[i]), 1), "Manba": ips[i],
                         "Chora": ACTION_UZ[a.action], "Yorliq": LABEL_UZ[v.label],
                         "Xavflilik": v.severity, "Detektor": v.detector,
                         "Ishonch": round(v.confidence, 3),
                         "Anomaliya nisbati": round(v.anomaly_ratio, 2),
                         "Jamlangan ball": round(a.score, 1),
                         "Haqiqiy sinf": lab[i], "Xizmat": df["service"].iat[i]})
        ss.pos += 1
    ss.t = t_end
    s = pd.Series(acts, dtype=object)
    ss.history.append({"t": ss.t, "O'tkazildi": int((s == "pass").sum()),
                       "Ogohlantirish": int((s == "alert").sum()),
                       "Cheklandi": int((s == "rate_limit").sum()),
                       "Bloklandi / tashlab yuborildi": int(s.isin(["block", "dropped"]).sum())})
    if rows:
        ss.events = pd.concat([pd.DataFrame(rows[::-1]), ss.events]).head(300)
    if ss.pos >= len(ss.order) or ss.t > PERIOD + 5:
        ss.running = False


def view():
    if ss.running:
        step()
    st.title("AI-Qalqon: tarmoq hujumlarini aniqlash va bartaraf etish")
    st.caption(f"Simulyatsiya vaqti: {ss.t:.0f} / {PERIOD:.0f} s   |   "
               + ("ISHLAMOQDA" if ss.running else "TO'XTATILGAN"))
    c = ss.counts
    m = st.columns(5)
    m[0].metric("Qayta ishlangan oqimlar", f"{c['flows']:,}".replace(",", " "))
    m[1].metric("To'xtatilgan hujumlar",
                f"{100 * c['stopped'] / c['attack']:.1f}%" if c["attack"] else "-")
    m[2].metric("Bloklangan manzillar", len(ss.engine.blocked(ss.t)))
    m[3].metric("Signallar", f"{len(ss.events):,}")
    m[4].metric("Xato bloklangan xostlar", f"{len(c['legit_blocked'])} / 500")
    if ss.history:
        h = pd.DataFrame(ss.history).melt("t", var_name="Chora", value_name="Oqimlar")
        st.subheader("Oqimlar va choralar")
        st.altair_chart(alt.Chart(h).mark_area(opacity=0.85).encode(
            x=alt.X("t:Q", title="Simulyatsiya vaqti, s"),
            y=alt.Y("Oqimlar:Q", stack=True),
            color=alt.Color("Chora:N", scale=alt.Scale(domain=list(CHART),
                                                       range=list(CHART.values())),
                            legend=alt.Legend(orient="bottom", title=None))
        ).properties(height=250), use_container_width=True)
    left, right = st.columns([3, 2])
    with left:
        st.subheader("Bloklangan manzillar")
        b = ss.engine.blocked(ss.t)
        if b:
            st.dataframe(pd.DataFrame([{"Manzil": ip, "Blok tugashiga, s": int(u - ss.t)}
                                       for ip, u in b.items()]),
                         hide_index=True, use_container_width=True, height=240)
        else:
            st.info("Hozircha bloklangan manzil yo'q.")
    with right:
        st.subheader("Signallar turi bo'yicha")
        if len(ss.events):
            s = ss.events["Yorliq"].value_counts().reset_index()
            s.columns = ["Yorliq", "Soni"]
            st.altair_chart(alt.Chart(s).mark_bar(color="#E24B4A").encode(
                y=alt.Y("Yorliq:N", sort="-x", title=None), x="Soni:Q").properties(height=240),
                use_container_width=True)
        else:
            st.info("Signallar yo'q.")
    st.subheader("So'nggi hodisalar jurnali")
    if len(ss.events):
        st.dataframe(ss.events.head(60), hide_index=True, use_container_width=True)
    else:
        st.info("Boshlash tugmasini bosing.")


st.fragment(run_every=1.0 if ss.running else None)(view)()
