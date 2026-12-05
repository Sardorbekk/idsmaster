"""Tarmoq himoyasi: KDDTest+ trafigini "jonli" o'ynatish, gibrid detektor va javob siyosati."""
import altair as alt
import numpy as np
import pandas as pd
import streamlit as st

from aiqalqon.replay import N_LEGIT, PERIOD, assign_sources
from aiqalqon.responder import ResponseEngine, ResponsePolicy
from common import (ACTION_COLOR, ACTION_UZ, C, DETECTOR_UZ, LABEL_COLOR, LABEL_UZ, SEVERITY_UZ,
                    cards, chart, color_scale, fmt, load_test_set, note, status_bar, verdicts_for)

ss = st.session_state
ATTACK_CLASSES = ["DoS", "Probe", "R2L", "U2R"]
GROUPS = {"O'tkazildi": ["pass", "whitelisted"], "Ogohlantirish": ["alert"],
          "Cheklandi": ["rate_limit"], "Bloklandi / tashlandi": ["block", "dropped"]}
GROUP_COLOR = {"O'tkazildi": C["green"], "Ogohlantirish": C["amber"], "Cheklandi": C["violet"],
               "Bloklandi / tashlandi": C["red"]}
PRESETS = {
    "Muvozanatli": (3.0, "p99", "Tavsiya etiladi: hujumlarning asosiy qismi to'xtatiladi, "
                                "qonuniy foydalanuvchilar deyarli bloklanmaydi."),
    "Qattiq": (2.0, "p95", "Hujumlarni ko'proq to'xtatadi, lekin oddiy foydalanuvchilarni "
                           "xato bloklash ehtimoli oshadi."),
    "Ehtiyotkor": (4.0, "p99", "Faqat juda aniq hujumchilar bloklanadi. Xato bloklar eng kam, "
                               "lekin ayrim hujumlar o'tib ketadi."),
    "Maxsus": None,
}
THR_UZ = {"p90": "P90 (juda sezgir)", "p95": "P95 (sezgir)", "p97_5": "P97.5",
          "p99": "P99 (asosiy)", "p99_5": "P99.5 (qattiq)"}


# --------------------------------------------------------------------------------------
# Holat
# --------------------------------------------------------------------------------------
def reset(cfg):
    scenario, block, thr, seed = cfg
    df = load_test_set()
    lab = df["label"].to_numpy()
    src = assign_sources(lab, seed=seed, scenario=scenario)
    ts = src["ts"].to_numpy()
    ss.net = {
        "cfg": cfg, "ts": ts, "ips": src["src_ip"].to_numpy(), "lab": lab,
        "order": np.argsort(ts, kind="stable"), "pos": 0, "t": 0.0,
        "engine": ResponseEngine(ResponsePolicy(block_score=block)),
        "act": np.full(len(lab), "", dtype=object), "score": np.zeros(len(lab)),
        "history": [], "running": False, "done": False,
    }


def step(dt: float):
    s = ss.net
    verdicts = verdicts_for(s["cfg"][2])[0]
    ts, ips, order, eng = s["ts"], s["ips"], s["order"], s["engine"]
    t_end, pos = s["t"] + dt, s["pos"]
    tick = dict.fromkeys(GROUPS, 0)
    rev = {a: g for g, acts in GROUPS.items() for a in acts}
    while pos < len(order) and ts[order[pos]] < t_end:
        i = order[pos]
        a = eng.handle(float(ts[i]), ips[i], verdicts[i])
        s["act"][i], s["score"][i] = a.action, a.score
        tick[rev[a.action]] += 1
        pos += 1
    s["pos"], s["t"] = pos, min(t_end, PERIOD)
    done_idx = order[:pos]
    act, lab = s["act"][done_idx], s["lab"][done_idx]
    att = lab != "Normal"
    stopped = np.isin(act, ["block", "dropped"])
    s["history"].append({"t": s["t"], **tick,
                         "stopped": 100 * stopped[att].mean() if att.any() else 0.0,
                         "blocked_now": len(eng.blocked(s["t"]))})
    if pos >= len(order):
        s["done"], s["running"] = True, False


# --------------------------------------------------------------------------------------
# Boshqaruv paneli
# --------------------------------------------------------------------------------------
with st.sidebar:
    st.markdown("#### Himoya sozlamalari")
    scenario = st.radio("Hujum ssenariysi", ["intensive", "slow"], horizontal=True,
                        format_func=lambda s: "⚡ Jadal" if s == "intensive" else "🐢 Sust",
                        help="Jadal: hujumchi oqimlarini qisqa vaqtda ketma-ket yuboradi. "
                             "Sust: hujum oqimlari butun kuzatuv davriga sochilgan, aniqlash qiyinroq.")
    preset = st.selectbox("Himoya darajasi", list(PRESETS), index=0)
    if PRESETS[preset] is None:
        block = st.slider("Bloklash chegarasi (ball)", 1.0, 5.0, 3.0, 0.5,
                          help="Bitta manzildan 10 daqiqada shuncha ball yig'ilsa, u bloklanadi.")
        thr = st.selectbox("Avtoenkoder bo'sag'asi", list(THR_UZ), index=3, format_func=THR_UZ.get,
                           help="Past persentil - sezgirroq anomaliya detektori.")
    else:
        block, thr, desc = PRESETS[preset]
        st.caption(f"{desc}  \nChegara: **{block}**, bo'sag'a: **{THR_UZ[thr]}**")
    speed = st.select_slider("Tezlik", options=[5, 10, 20, 30, 60, 120], value=30,
                             format_func=lambda v: f"{v} s / soniya",
                             help="Har soniyada qancha kuzatuv vaqti tahlil qilinadi.")
    with st.expander("Qo'shimcha"):
        seed = st.number_input("Tasodifiy urug' (seed)", 1, 9999, 1,
                               help="Manba manzillari va vaqtlarni taqsimlash uchun.")

cfg = (scenario, float(block), thr, int(seed))
if "net" not in ss or ss.net["cfg"] != cfg:
    changed = "net" in ss
    reset(cfg)
    if changed:
        st.toast("Sozlamalar qo'llandi - tahlil qaytadan boshlandi.", icon="🔄")
s = ss.net

with st.sidebar:
    c1, c2 = st.columns([3, 2])
    if s["done"]:
        label = "↻ Yana o'ynatish"
    else:
        label = "⏸ Pauza" if s["running"] else ("▶ Boshlash" if s["pos"] == 0 else "▶ Davom etish")
    if c1.button(label, type="primary", width="stretch"):
        if s["done"]:
            reset(cfg)
            ss.net["running"] = True
        else:
            s["running"] = not s["running"]
        st.rerun()
    if c2.button("↺ Qayta", width="stretch", help="Tahlilni boshidan boshlash"):
        reset(cfg)
        st.rerun()
    if st.button("⏭ Natijani darhol hisoblash", width="stretch", disabled=s["done"],
                 help="Butun trafikni kutmasdan tahlil qiladi"):
        with st.spinner("Hisoblanmoqda ..."):
            while not ss.net["done"]:
                step(60.0)
        st.rerun()
    st.caption("🔒 Rejim: sinov (dry-run). Ekran buyruqlari shakllantiriladi, lekin bajarilmaydi.")

# --------------------------------------------------------------------------------------
# Sahifa
# --------------------------------------------------------------------------------------
st.markdown("## Tarmoq hujumlarini aniqlash va bartaraf etish")
st.caption("Sun'iy intellekt har bir tarmoq oqimini tahlil qiladi: DNN klassifikator hujum turini aniqlaydi, "
           "avtoenkoder noma'lum (yangi) hujumlarni topadi, javob tizimi esa hujumchini avtomatik cheklaydi "
           "va bloklaydi. Namoyish uchun NSL-KDD test to'plamidagi 22 544 ta tarmoq oqimi ishlatiladi.")


def empty(msg="Boshqaruv panelidagi **▶ Boshlash** tugmasini bosing."):
    st.info(msg, icon="ℹ️")


def view():
    s = ss.net
    if s["running"]:
        step(float(speed))
        if s["done"]:
            st.rerun()
    vt = verdicts_for(s["cfg"][2])[1]
    df = load_test_set()
    idx = s["order"][:s["pos"]]
    act, lab, ips = s["act"][idx], s["lab"][idx], s["ips"][idx]
    att = lab != "Normal"
    stopped = np.isin(act, ["block", "dropped"])
    logged = ~np.isin(act, ["pass", "dropped"])
    fp_hosts = sorted(set(ips[(~att) & (act == "block")]))
    eng = s["engine"]
    blocked_now = eng.blocked(s["t"])

    state = "done" if s["done"] else ("run" if s["running"] else ("ready" if s["pos"] == 0 else "stop"))
    sc = "Jadal hujumlar" if s["cfg"][0] == "intensive" else "Sust hujumlar"
    status_bar(state, s["t"], PERIOD,
               extra=f"{sc} · chegara {s['cfg'][1]} · {THR_UZ[s['cfg'][2]]}")
    stopped_pct = f"{100 * stopped[att].mean():.1f}%" if att.any() else "—"
    cards([
        ("Qayta ishlangan oqimlar", fmt(len(idx)), f"jami {fmt(len(s['order']))} tadan", C["blue"]),
        ("Hujum oqimlari", fmt(att.sum()), f"<b>{100 * att.mean():.0f}%</b> trafik" if len(idx) else "—",
         C["amber"]),
        ("To'xtatilgan hujumlar", stopped_pct, "bloklangan yoki tashlab yuborilgan", C["teal"]),
        ("Hozir bloklangan IP", fmt(len(blocked_now)), f"jami bloklar: <b>{(act == 'block').sum()}</b>",
         C["red"]),
        ("Signallar", fmt(logged.sum()), "ogohlantirish, cheklash, blok", C["violet"]),
        ("Xato bloklangan xostlar", f"{len(fp_hosts)} / {N_LEGIT}",
         f"<b>{100 * len(fp_hosts) / N_LEGIT:.1f}%</b> qonuniy xostlar", C["pink"]),
    ])

    tabs = st.tabs(["📈 Jonli monitoring", "🎯 Hujumchilar", "🧠 Detektor sifati", "📜 Hodisalar jurnali"])

    # ---------------- Jonli monitoring
    with tabs[0]:
        if not s["history"]:
            empty()
        else:
            h = pd.DataFrame(s["history"])
            left, right = st.columns([3, 2], gap="medium")
            with left:
                with st.container(border=True):
                    st.markdown("### Oqimlar va qabul qilingan choralar")
                    m = h.melt("t", value_vars=list(GROUPS), var_name="Chora", value_name="Oqimlar")
                    st.altair_chart(chart(alt.Chart(m).mark_area(opacity=.85, interpolate="monotone").encode(
                        x=alt.X("t:Q", title="Kuzatuv vaqti, s", scale=alt.Scale(domain=[0, PERIOD])),
                        y=alt.Y("Oqimlar:Q", stack=True, title="Oqimlar / qadam"),
                        color=alt.Color("Chora:N", scale=color_scale(GROUP_COLOR), title=None),
                        tooltip=["t:Q", "Chora:N", "Oqimlar:Q"]), 270), width="stretch")
            with right:
                with st.container(border=True):
                    st.markdown("### Choralar ulushi")
                    share = pd.Series([next(g for g, a in GROUPS.items() if x in a) for x in act]
                                      ).value_counts().rename_axis("Chora").reset_index(name="Soni")
                    base = alt.Chart(share).encode(
                        theta=alt.Theta("Soni:Q", stack=True),
                        color=alt.Color("Chora:N", scale=color_scale(GROUP_COLOR), title=None),
                        tooltip=["Chora:N", "Soni:Q"])
                    st.altair_chart(chart(base.mark_arc(innerRadius=62, cornerRadius=4, padAngle=.015), 270),
                                    width="stretch")
            left, right = st.columns([3, 2], gap="medium")
            with left:
                with st.container(border=True):
                    st.markdown("### To'xtatilgan hujumlar ulushi va bloklar soni")
                    base = alt.Chart(h).encode(x=alt.X("t:Q", title="Kuzatuv vaqti, s",
                                                       scale=alt.Scale(domain=[0, PERIOD])))
                    line = base.mark_line(color=C["teal"], strokeWidth=2.5, interpolate="monotone").encode(
                        y=alt.Y("stopped:Q", title="To'xtatilgan, %", scale=alt.Scale(domain=[0, 100]),
                                axis=alt.Axis(titleColor=C["teal"])),
                        tooltip=[alt.Tooltip("t:Q", title="Vaqt"),
                                 alt.Tooltip("stopped:Q", title="To'xtatilgan, %", format=".1f")])
                    bars = base.mark_bar(color=C["red"], opacity=.35).encode(
                        y=alt.Y("blocked_now:Q", title="Bloklangan IP", axis=alt.Axis(titleColor=C["red"])),
                        tooltip=[alt.Tooltip("blocked_now:Q", title="Bloklangan IP")])
                    st.altair_chart(chart(alt.layer(bars, line).resolve_scale(y="independent"), 240),
                                    width="stretch")
            with right:
                with st.container(border=True):
                    st.markdown("### Hujum turlari bo'yicha to'xtatish")
                    rows = []
                    for c in ATTACK_CLASSES:
                        m = lab == c
                        if m.any():
                            rows.append({"Sinf": c, "Nomi": LABEL_UZ[c], "Foiz": 100 * stopped[m].mean(),
                                         "Oqimlar": int(m.sum())})
                    if rows:
                        d = pd.DataFrame(rows)
                        b = alt.Chart(d).encode(
                            y=alt.Y("Nomi:N", sort=None, title=None),
                            x=alt.X("Foiz:Q", scale=alt.Scale(domain=[0, 100]), title="To'xtatilgan, %"))
                        st.altair_chart(chart(
                            b.mark_bar(cornerRadiusEnd=6, height=22).encode(
                                color=alt.Color("Sinf:N", scale=color_scale({k: LABEL_COLOR[k] for k in ATTACK_CLASSES}),
                                                legend=None),
                                tooltip=["Nomi:N", alt.Tooltip("Foiz:Q", format=".1f"), "Oqimlar:Q"])
                            + b.mark_text(align="left", dx=6, color=C["text"], fontWeight=600).encode(
                                text=alt.Text("Foiz:Q", format=".0f")), 240), width="stretch")
                    else:
                        empty("Hali hujum oqimlari kelmadi.")

    # ---------------- Hujumchilar
    with tabs[1]:
        if not len(idx):
            empty()
        else:
            d = pd.DataFrame({"ip": ips, "lab": lab, "stopped": stopped, "act": act})
            attackers = d[d["lab"] != "Normal"]
            left, right = st.columns([3, 2], gap="medium")
            with left:
                with st.container(border=True):
                    st.markdown("### Eng faol hujumchilar")
                    if attackers.empty:
                        empty("Hali hujumchilar ko'rinmadi.")
                    else:
                        g = attackers.groupby("ip").agg(Sinf=("lab", "first"), Oqimlar=("lab", "size"),
                                                        Toxtatilgan=("stopped", "mean")).reset_index()
                        g["Toxtatilgan"] *= 100

                        def status(ip):
                            if ip in blocked_now:
                                return f"🔴 Bloklangan ({int(blocked_now[ip] - s['t'])} s)"
                            if eng._limited_until.get(ip, 0.0) > s["t"]:
                                return "🟣 Cheklangan"
                            return "🟡 Kuzatuvda" if eng._offences.get(ip) else "🟢 Faol"

                        g["Holat"] = g["ip"].map(status)
                        g["Bloklar"] = g["ip"].map(lambda ip: eng._offences.get(ip, 0))
                        g["Sinf"] = g["Sinf"].map(LABEL_UZ)
                        g = g.sort_values("Oqimlar", ascending=False).head(100)
                        st.dataframe(
                            g.rename(columns={"ip": "Manzil", "Toxtatilgan": "To'xtatilgan"}),
                            hide_index=True, width="stretch", height=420,
                            column_config={
                                "To'xtatilgan": st.column_config.ProgressColumn(
                                    "To'xtatilgan", format="%.0f%%", min_value=0, max_value=100),
                                "Oqimlar": st.column_config.NumberColumn(format="%d"),
                                "Bloklar": st.column_config.NumberColumn("Bloklar soni", format="%d"),
                            })
            with right:
                with st.container(border=True):
                    st.markdown("### Hozir bloklangan manzillar")
                    if blocked_now:
                        bt = pd.DataFrame([{"Manzil": ip, "Qolgan, s": int(u - s["t"]),
                                            "Turi": "Hujumchi" if ip.startswith("198.") else "⚠ Qonuniy xost"}
                                           for ip, u in sorted(blocked_now.items(), key=lambda x: -x[1])])
                        st.dataframe(bt, hide_index=True, width="stretch", height=200, column_config={
                            "Qolgan, s": st.column_config.ProgressColumn(
                                "Blok tugashiga", format="%d s", min_value=0,
                                max_value=int(max(bt["Qolgan, s"].max(), 600)))})
                    else:
                        st.success("Hozir bloklangan manzil yo'q.", icon="✅")
                with st.container(border=True):
                    st.markdown("### Xato bloklangan qonuniy xostlar")
                    if fp_hosts:
                        st.warning(f"{len(fp_hosts)} ta qonuniy xost kamida bir marta bloklangan. "
                                   "Bloklash chegarasini oshirish bu sonni kamaytiradi.", icon="⚠️")
                        st.dataframe(pd.DataFrame({"Manzil": fp_hosts}), hide_index=True,
                                     width="stretch", height=150)
                    else:
                        st.success("Birorta ham qonuniy foydalanuvchi bloklanmadi.", icon="✅")

    # ---------------- Detektor sifati
    with tabs[2]:
        if not len(idx):
            empty()
        else:
            pred = vt["pred"].to_numpy()[idx]
            pa = vt["is_attack"].to_numpy()[idx]
            tp, fp = int((pa & att).sum()), int((pa & ~att).sum())
            fn, tn = int((~pa & att).sum()), int((~pa & ~att).sum())
            prec = tp / (tp + fp) if tp + fp else 0
            rec = tp / (tp + fn) if tp + fn else 0
            f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0
            fpr = fp / (fp + tn) if fp + tn else 0
            cards([
                ("Aniqlash darajasi (recall)", f"{100 * rec:.1f}%", f"{fmt(tp)} / {fmt(tp + fn)} hujum oqimi", C["teal"]),
                ("Aniqlik (precision)", f"{100 * prec:.1f}%", "signallarning to'g'ri ulushi", C["blue"]),
                ("F1-ball", f"{100 * f1:.1f}%", "precision va recall muvozanati", C["violet"]),
                ("Xato signal (FPR)", f"{100 * fpr:.2f}%", f"{fmt(fp)} ta normal oqim", C["pink"]),
            ])
            left, right = st.columns([3, 2], gap="medium")
            with left:
                with st.container(border=True):
                    st.markdown("### Chalkashlik matritsasi")
                    st.caption("Qatorlar - haqiqiy sinf, ustunlar - detektor qarori. Rang qator bo'yicha foizni bildiradi.")
                    cm = pd.crosstab(pd.Series(lab, name="Haqiqiy"), pd.Series(pred, name="Qaror"))
                    rows_o = [c for c in ["Normal", *ATTACK_CLASSES] if c in cm.index]
                    cols_o = [c for c in ["Normal", *ATTACK_CLASSES, "Anomaly"]]
                    cm = cm.reindex(index=rows_o, columns=cols_o, fill_value=0)
                    long = cm.reset_index().melt("Haqiqiy", var_name="Qaror", value_name="Soni")
                    long["Foiz"] = long["Soni"] / long.groupby("Haqiqiy")["Soni"].transform("sum") * 100
                    long["Qaror"] = long["Qaror"].replace({"Anomaly": "Anomaliya"})
                    order_c = ["Normal", *ATTACK_CLASSES, "Anomaliya"]
                    base = alt.Chart(long).encode(
                        x=alt.X("Qaror:N", sort=order_c, title="Detektor qarori", axis=alt.Axis(labelAngle=0)),
                        y=alt.Y("Haqiqiy:N", sort=rows_o, title="Haqiqiy sinf"))
                    heat = base.mark_rect(cornerRadius=4).encode(
                        color=alt.Color("Foiz:Q", scale=alt.Scale(scheme="tealblues", domain=[0, 100]),
                                        legend=None),
                        tooltip=["Haqiqiy:N", "Qaror:N", "Soni:Q", alt.Tooltip("Foiz:Q", format=".1f")])
                    text = base.mark_text(fontWeight=600, fontSize=12).encode(
                        text=alt.Text("Soni:Q", format=","),
                        color=alt.condition("datum.Foiz > 55", alt.value("#0A0F1E"), alt.value(C["text"])))
                    st.altair_chart(chart(heat + text, 300), width="stretch")
            with right:
                with st.container(border=True):
                    st.markdown("### Qaysi model aniqladi?")
                    det = vt["detector"].to_numpy()[idx][pa]
                    dd = pd.Series(det).map(DETECTOR_UZ).value_counts().rename_axis("Detektor").reset_index(name="Soni")
                    dmap = {"Klassifikator (DNN)": C["violet"], "Avtoenkoder": C["blue"], "Ikkalasi": C["teal"]}
                    st.altair_chart(chart(alt.Chart(dd).mark_arc(innerRadius=58, cornerRadius=4).encode(
                        theta="Soni:Q", color=alt.Color("Detektor:N", scale=color_scale(dmap), title=None),
                        tooltip=["Detektor:N", "Soni:Q"]), 230), width="stretch")
                    ae_only = int((det == "autoencoder").sum())
                    note(f"Avtoenkoder yolg'iz <b>{fmt(ae_only)}</b> ta oqimni aniqladi - bular klassifikator "
                         "o'tkazib yuborgan, odatda <b>yangi turdagi</b> hujumlar.")

    # ---------------- Hodisalar jurnali
    with tabs[3]:
        if not logged.any():
            empty("Hali signallar yo'q.")
        else:
            li = idx[logged]
            ev = pd.DataFrame({
                "Vaqt, s": np.round(s["ts"][li], 1), "Manba": s["ips"][li],
                "Chora": [ACTION_UZ[a] for a in s["act"][li]],
                "Aniqlangan": vt["pred"].to_numpy()[li], "Haqiqiy sinf": s["lab"][li],
                "Xavflilik": [SEVERITY_UZ[x] for x in vt["severity"].to_numpy()[li]],
                "Detektor": [DETECTOR_UZ[x] for x in vt["detector"].to_numpy()[li]],
                "Ishonch": np.round(vt["confidence"].to_numpy()[li], 3),
                "Anomaliya nisbati": np.round(vt["ratio"].to_numpy()[li], 2),
                "Ball": np.round(s["score"][li], 1),
                "Xizmat": df["service"].to_numpy()[li], "Protokol": df["protocol_type"].to_numpy()[li],
            }).sort_values("Vaqt, s", ascending=False)
            ev["Aniqlangan"] = ev["Aniqlangan"].map(LABEL_UZ)
            f1c, f2c, f3c = st.columns([2, 2, 1])
            acts = f1c.multiselect("Chora", sorted(ev["Chora"].unique()), placeholder="Barcha choralar")
            sevs = f2c.multiselect("Xavflilik", [v for v in SEVERITY_UZ.values() if v in set(ev["Xavflilik"])],
                                   placeholder="Barcha darajalar")
            if acts:
                ev = ev[ev["Chora"].isin(acts)]
            if sevs:
                ev = ev[ev["Xavflilik"].isin(sevs)]
            f3c.download_button("⬇ CSV yuklab olish", ev.to_csv(index=False).encode("utf-8-sig"),
                                "ai_qalqon_hodisalar.csv", "text/csv", width="stretch")
            st.caption(f"{fmt(len(ev))} ta hodisa (oxirgi 500 tasi ko'rsatilgan)")
            st.dataframe(ev.head(500), hide_index=True, width="stretch", height=460, column_config={
                "Ishonch": st.column_config.ProgressColumn("Ishonch", format="%.2f", min_value=0, max_value=1),
                "Ball": st.column_config.NumberColumn(format="%.1f"),
            })


st.fragment(run_every=1.0 if s["running"] else None)(view)()
