"""Tajriba natijalari: modellarni taqqoslash, yangi hujumlarni aniqlash, javob siyosati, tezlik."""
import altair as alt
import pandas as pd
import streamlit as st

from common import C, ROOT, cards, chart, color_scale, hero, load_results, note

MODEL_UZ = {"lr": "Logistik regressiya", "dt": "Qarorlar daraxti", "rf": "Tasodifiy o'rmon",
            "dnn": "DNN", "cnn": "1D-CNN", "cnn_lstm": "CNN-LSTM", "ae": "Avtoenkoder (P99)",
            "hybrid": "Gibrid: DNN + avtoenkoder", "autoencoder": "Avtoenkoder"}

hero("Tadqiqot natijalari", "Model natijalari",
     "NSL-KDD (KDDTest+) to'plamida o'lchangan haqiqiy natijalar: 5 xil seed bilan o'qitilgan modellar "
     "o'rtacha qiymatlari. Gibrid detektor alohida modellarning har biridan yuqori F1 ga erishadi.")

summary = load_results("summary.json")
replay = load_results("replay.json")
bench = load_results("benchmark_all.json")
if summary is None:
    st.warning("`results/summary.json` topilmadi. Avval `python experiments/run_experiments.py` ni bajaring.")
    st.stop()

hy = summary["binary"]["hybrid"]
dnn = summary["binary"]["dnn"]
kn = summary.get("known_novel", {})
cards([
    ("Gibrid F1", f"{hy['f1']:.1f}%", f"DNN dan <b>+{hy['f1'] - dnn['f1']:.1f}</b> punkt", C["teal"]),
    ("Precision", f"{hy['precision']:.1f}%", "signallarning to'g'ri ulushi", C["blue"]),
    ("Xato signal (FPR)", f"{hy['fpr']:.1f}%", "normal trafikda", C["pink"]),
    ("Yangi hujumlar", f"{kn.get('Gibrid (P90)', [0, 0])[1]:.0f}%",
     f"DNN yolg'iz: <b>{kn.get('DNN', [0, 0])[1]:.0f}%</b>", C["violet"]),
])

t1, t2, t3, t4 = st.tabs(["⚖️ Modellarni taqqoslash", "🆕 Yangi hujumlar", "🛡 Javob siyosati", "⚡ Tezlik"])

with t1:
    d = pd.DataFrame(summary["binary"]).T.reset_index(names="key")
    d["Model"] = d["key"].map(MODEL_UZ)
    d["Gibrid"] = d["key"] == "hybrid"
    left, right = st.columns(2, gap="medium")
    with left:
        with st.container(border=True):
            st.markdown("### F1-ball, %")
            b = alt.Chart(d).encode(y=alt.Y("Model:N", sort="-x", title=None),
                                    x=alt.X("f1:Q", title="F1, %", scale=alt.Scale(domain=[0, 108]), axis=alt.Axis(values=[0, 25, 50, 75, 100])))
            st.altair_chart(chart(b.mark_bar(cornerRadiusEnd=6, height=20).encode(
                color=alt.condition("datum.Gibrid", alt.value(C["teal"]), alt.value("#33406A")),
                tooltip=["Model:N", alt.Tooltip("f1:Q", format=".2f")])
                + b.mark_text(align="left", dx=6, color=C["text"], fontWeight=600).encode(
                    text=alt.Text("f1:Q", format=".1f")), 300), width="stretch")
    with right:
        with st.container(border=True):
            st.markdown("### Recall va xato signal (FPR)")
            st.caption("Yaxshi model - yuqori chap burchakda: ko'p hujumni topadi, kam xato beradi.")
            pts = alt.Chart(d).encode(
                x=alt.X("fpr:Q", title="Xato signal, %", scale=alt.Scale(zero=True)),
                y=alt.Y("recall:Q", title="Recall, %", scale=alt.Scale(domain=[50, 80])),
                tooltip=["Model:N", alt.Tooltip("recall:Q", format=".1f"), alt.Tooltip("fpr:Q", format=".2f")])
            st.altair_chart(chart(pts.mark_circle(size=180, opacity=.9).encode(
                color=alt.condition("datum.Gibrid", alt.value(C["teal"]), alt.value(C["violet"])))
                + pts.mark_text(dy=-14, color=C["muted"], fontSize=11).encode(text="Model:N"), 300),
                width="stretch")
    with st.container(border=True):
        st.markdown("### Barcha ko'rsatkichlar")
        tbl = d[["Model", "accuracy", "precision", "recall", "f1", "fpr", "roc_auc"]].rename(columns={
            "accuracy": "Aniqlik", "precision": "Precision", "recall": "Recall", "f1": "F1", "fpr": "FPR",
            "roc_auc": "ROC AUC"})
        st.dataframe(tbl, hide_index=True, width="stretch", column_config={
            c: st.column_config.NumberColumn(format="%.2f") for c in ["Aniqlik", "Precision", "Recall", "F1", "FPR"]
        } | {"ROC AUC": st.column_config.NumberColumn(format="%.3f")})

with t2:
    if kn:
        k = pd.DataFrame([{"Detektor": n, "Turi": t, "Foiz": v[i]} for n, v in kn.items()
                          for i, t in enumerate(["Ma'lum turlar", "Yangi turlar"])])
        with st.container(border=True):
            st.markdown("### Ma'lum va yangi turdagi hujumlarni aniqlash, %")
            st.caption("Yangi turlar - o'quv to'plamida umuman uchramagan hujumlar (3 750 yozuv).")
            st.altair_chart(chart(alt.Chart(k).mark_bar(cornerRadiusEnd=5, height=14).encode(
                y=alt.Y("Detektor:N", sort=list(kn), title=None), yOffset="Turi:N",
                x=alt.X("Foiz:Q", scale=alt.Scale(domain=[0, 100]), title="Aniqlangan, %"),
                color=alt.Color("Turi:N", scale=color_scale({"Ma'lum turlar": C["blue"], "Yangi turlar": C["amber"]}),
                                title=None),
                tooltip=["Detektor:N", "Turi:N", alt.Tooltip("Foiz:Q", format=".1f")]), 340), width="stretch")
        note("Avtoenkoder faqat normal trafikda o'qitilgani uchun avval ko'rilmagan hujumlarni ham "
             "\"g'ayrioddiy\" deb topadi. Shu sababli gibrid detektor yangi hujumlarda DNN dan ancha kuchli.")
    fig = ROOT / "results" / "figures" / "4.1_malum_va_yangi.png"
    if fig.exists():
        with st.expander("Dissertatsiyadagi 4.1-rasm"):
            st.image(str(fig), width="stretch")

with t3:
    if replay:
        rows = []
        for sc, pol in replay.items():
            for name, m in pol.items():
                rows.append({"Ssenariy": "Jadal" if sc == "intensive" else "Sust", "Siyosat": name,
                             "stopped": m["stopped_attack"][0], "fp_hosts": m["wrongly_blocked_hosts"][0],
                             "fp_flows": m["dropped_legit_flows"][0]})
        r = pd.DataFrame(rows)
        titles = {"stopped": "To'xtatilgan hujumlar, %", "fp_hosts": "Xato bloklangan xostlar, %",
                  "fp_flows": "Tashlangan qonuniy oqimlar, %"}
        with st.container(border=True):
            st.markdown("### Himoya va xato bloklar o'rtasidagi muvozanat")
            st.caption("Har bir nuqta - bitta javob siyosati (5 seed o'rtachasi). Ideal: o'ng pastki burchak.")
            p = alt.Chart(r).encode(
                x=alt.X("stopped:Q", title=titles["stopped"], scale=alt.Scale(domain=[60, 100])),
                y=alt.Y("fp_hosts:Q", title=titles["fp_hosts"]),
                tooltip=["Ssenariy:N", "Siyosat:N"] + [alt.Tooltip(f"{k}:Q", title=v, format=".2f")
                                                     for k, v in titles.items()])
            st.altair_chart(chart(p.mark_circle(size=200, opacity=.9).encode(
                color=alt.Color("Ssenariy:N", scale=color_scale({"Jadal": C["teal"], "Sust": C["amber"]}), title=None))
                + p.mark_text(dy=-15, color=C["muted"], fontSize=11).encode(text="Siyosat:N"), 340),
                width="stretch")
        st.dataframe(r.rename(columns=titles), hide_index=True, width="stretch", column_config={
            c: st.column_config.NumberColumn(format="%.2f") for c in titles.values()})
        note("\"Birinchi signalda bloklash\" ko'proq hujumni to'xtatadi, lekin qonuniy xostlarning yarmidan "
             "ko'pini ham bloklaydi. Ball to'plash (chegara 3) bu xatolarni keskin kamaytiradi.")

with t4:
    if bench:
        m = pd.DataFrame(bench["models"])
        m["Model"] = m["model"].map(MODEL_UZ)
        p = pd.DataFrame(bench["pipeline"])
        cards([
            ("Bitta oqim (to'liq zanjir)", f"{p.iloc[0]['per_flow_ms']:.2f} ms", "paket guruhi = 1", C["teal"]),
            ("O'tkazuvchanlik", f"{p['throughput'].max() / 1000:.0f} ming", "oqim / soniya (paket 1024)", C["blue"]),
            ("Protsessor", f"{bench['threads']} oqim", bench["cpu"][:28], C["violet"]),
        ])
        left, right = st.columns(2, gap="medium")
        with left:
            with st.container(border=True):
                st.markdown("### Modellar tezligi (oqim / soniya)")
                st.altair_chart(chart(alt.Chart(m).mark_bar(cornerRadiusEnd=6, height=22, color=C["violet"]).encode(
                    y=alt.Y("Model:N", sort="-x", title=None),
                    x=alt.X("throughput:Q", title="Oqim / soniya"),
                    tooltip=["Model:N", alt.Tooltip("throughput:Q", format=",.0f"), "params:Q"]), 220),
                    width="stretch")
        with right:
            with st.container(border=True):
                st.markdown("### Paket hajmi va o'tkazuvchanlik")
                st.altair_chart(chart(alt.Chart(p).mark_line(point=True, color=C["teal"], strokeWidth=2.5).encode(
                    x=alt.X("batch:O", title="Paket hajmi (oqimlar)", axis=alt.Axis(labelAngle=0)),
                    y=alt.Y("throughput:Q", title="Oqim / soniya"),
                    tooltip=["batch:O", alt.Tooltip("throughput:Q", format=",.0f")]), 220), width="stretch")
