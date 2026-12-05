"""Veb-sayt himoyasi: elektron kutubxona sayti trafigi, HTTP detektor va Cloudflare qoidalari (namoyish rejimi)."""
import altair as alt
import pandas as pd
import streamlit as st

from aiqalqon.cloudflare import CloudflareFirewall
from aiqalqon.guard import web_policy
from aiqalqon.http_detector import HttpDetector, Thresholds
from aiqalqon.http_sim import ATTACKERS, DEFAULT_PLAN, SimSource
from aiqalqon.responder import ResponseEngine
from common import (C, LABEL_UZ, SEVERITY_UZ, cards, chart, color_scale, fmt, note, status_bar,
                    web_baseline)

ss = st.session_state
KIND_UZ = {"flood": "Flood (so'rov toshqini)", "scan": "Skanerlash", "brute": "Parol tanlash",
           "inject": "In'eksiya (SQLi/XSS)"}
KIND_ICON = {"flood": "🌊", "scan": "🔍", "brute": "🔑", "inject": "💉"}
WEB_ACTION = {"alert": "Ogohlantirish", "rate_limit": "Tekshiruv (challenge)", "block": "Bloklandi",
              "whitelisted": "Oq ro'yxat"}
TRAFFIC_COLOR = {"Oddiy foydalanuvchilar": C["green"], "Saytga yetgan hujum": C["amber"],
                 "Cloudflare to'xtatdi": C["red"]}
LAG = 120.0


def reset(cfg):
    minutes, kinds, start, flood_rps, ttl, anomaly, seed = cfg
    shift = start - 3
    plan = {k: range(r.start + shift, r.stop + shift) for k, r in DEFAULT_PLAN.items() if k in kinds}
    clock = {"now": 0.0}
    fw = CloudflareFirewall(None, "sim", dry_run=True, clock=lambda: clock["now"])
    det = HttpDetector(Thresholds(flood_rps=flood_rps))
    if anomaly:
        det.model, det.cut, _ = web_baseline()
    ss.web = {
        "cfg": cfg, "plan": plan, "clock": clock, "fw": fw, "det": det,
        "src": SimSource(0.0, seed=seed, plan=plan, firewall=fw, window=60.0),
        "engine": ResponseEngine(web_policy([], ttl), fw), "minute": 0,
        "history": [], "events": [], "cf_log": [], "grid": [], "fp": set(),
        "first": {}, "blocked_at": {}, "running": False, "done": False,
    }


def step():
    w = ss.web
    m = w["minute"]
    start, end = m * 60.0, (m + 1) * 60.0
    now = end + LAG
    w["clock"]["now"] = now
    records = w["src"].fetch(start, end)
    bad = set(ATTACKERS.values())
    normal = sum(r["count"] for r in records if r["ip"] not in bad)
    att_ok = sum(r["count"] for r in records if r["ip"] in bad and r["status"] != 403)
    att_stop = sum(r["count"] for r in records if r["ip"] in bad and r["status"] == 403)
    for kind, ip in ATTACKERS.items():
        if m in w["plan"].get(kind, ()):
            ok = any(r["ip"] == ip and r["status"] != 403 for r in records)
            w["grid"].append({"Hujum": KIND_UZ[kind], "m": m, "m2": m + 1,
                              "Holat": "Saytga yetdi" if ok else "To'xtatildi (403)"})
    for ip, v, f in w["det"].analyze(records, 60.0):
        a = w["engine"].handle(now, ip, v, f)
        if a.action in ("pass", "dropped"):
            continue
        if ip not in bad and a.action in ("rate_limit", "block"):
            w["fp"].add(ip)
        w["first"].setdefault(ip, m)
        if a.action == "block":
            w["blocked_at"].setdefault(ip, m)
        w["cf_log"] += [{"Daqiqa": m, "Buyruq": c.lstrip("# ")} for c in a.commands]
        w["events"].append({
            "Daqiqa": m, "Manba": ip, "Chora": WEB_ACTION.get(a.action, a.action),
            "Aniqlangan": LABEL_UZ.get(v.label, v.label), "Xavflilik": SEVERITY_UZ[v.severity],
            "So'rovlar": f["requests"], "So'rov/s": round(f["rps"], 1),
            "404 ulushi": round(f["r404"], 2), "Login POST": f["login_posts"],
            "Imzo topildi": f["sig_hits"], "Ishonch": round(v.confidence, 2), "Ball": round(a.score, 1)})
    w["cf_log"] += [{"Daqiqa": m, "Buyruq": c.lstrip("# ")}
                    for c in w["fw"].sweep(now) if c]
    w["engine"].expire(now)
    w["history"].append({"m": m, "Oddiy foydalanuvchilar": normal, "Saytga yetgan hujum": att_ok,
                         "Cloudflare to'xtatdi": att_stop, "rules": len(w["fw"].rules)})
    w["minute"] += 1
    if w["minute"] >= w["cfg"][0]:
        w["done"], w["running"] = True, False


# --------------------------------------------------------------------------------------
with st.sidebar:
    st.markdown("#### Himoya sozlamalari")
    kinds = st.pills("Hujumlar", list(KIND_UZ), selection_mode="multi", default=list(KIND_UZ),
                     format_func=lambda k: f"{KIND_ICON[k]} {KIND_UZ[k].split(' (')[0]}")
    start = st.slider("Hujumlar boshlanadigan daqiqa", 1, 10, 3)
    minutes = st.slider("Davomiyligi, daqiqa", 12, 60, 20, 2)
    speed = st.select_slider("Tezlik", options=[1, 2, 3, 5], value=1,
                             format_func=lambda v: f"{v} daqiqa / soniya")
    with st.expander("Detektor va javob siyosati"):
        flood_rps = st.slider("Flood chegarasi, so'rov/s", 2.0, 20.0, 8.0, 1.0,
                              help="Bitta IP dan shundan ko'p so'rov kelsa - Flood.")
        ttl = st.select_slider("Birinchi blok muddati", [300.0, 600.0, 1800.0], 600.0,
                               format_func=lambda v: f"{int(v // 60)} daqiqa")
        anomaly = st.toggle("Anomaliya modeli (Isolation Forest)", True)
        seed = st.number_input("Seed", 1, 9999, 7)

cfg = (int(minutes), tuple(sorted(kinds or [])), int(start), float(flood_rps), float(ttl), bool(anomaly),
       int(seed))
if "web" not in ss or ss.web["cfg"] != cfg:
    changed = "web" in ss
    reset(cfg)
    if changed:
        st.toast("Sozlamalar qo'llandi - tahlil qaytadan boshlandi.", icon="🔄")
w = ss.web

with st.sidebar:
    c1, c2 = st.columns([3, 2])
    if w["done"]:
        label = "↻ Yana o'ynatish"
    else:
        label = "⏸ Pauza" if w["running"] else ("▶ Boshlash" if w["minute"] == 0 else "▶ Davom etish")
    if c1.button(label, type="primary", width="stretch", key="web_run"):
        if w["done"]:
            reset(cfg)
            ss.web["running"] = True
        else:
            w["running"] = not w["running"]
        st.rerun()
    if c2.button("↺ Qayta", width="stretch", key="web_reset"):
        reset(cfg)
        st.rerun()
    if st.button("⏭ Natijani darhol hisoblash", width="stretch", disabled=w["done"], key="web_all"):
        while not ss.web["done"]:
            step()
        st.rerun()
    st.caption("🔒 Sinov rejimi: Cloudflare API ga hech narsa yuborilmaydi.")

st.markdown("## Veb-saytni hujumlardan himoyalash")
st.caption("AI-Qalqon har daqiqada saytga kelgan so'rovlarni har bir IP manzil bo'yicha 16 ta belgi asosida "
           "tahlil qiladi: xulq-atvor klassifikatori ma'lum hujumlarni, sun'iy intellekt (Isolation Forest) "
           "esa g'ayrioddiy xulqni aniqlaydi. Hujumchiga Cloudflare'da tekshiruv yoki blok qoidasi qo'yiladi. "
           "Namoyishda elektron kutubxona sayti trafigi va 4 xil hujumchi ishlatiladi.")
note("Haqiqiy rejimda ma'lumot Cloudflare'dan ~2 daqiqa kechikib keladi, shuning uchun reaksiya "
     "vaqti 3-4 daqiqa. Namoyish ham shu kechikishni hisobga oladi.")


def view():
    w = ss.web
    if w["running"]:
        for _ in range(speed):
            if not w["done"]:
                step()
        if w["done"]:
            st.rerun()
    h = pd.DataFrame(w["history"])
    total = int(h[list(TRAFFIC_COLOR)].sum().sum()) if len(h) else 0
    att_total = int(h[["Saytga yetgan hujum", "Cloudflare to'xtatdi"]].sum().sum()) if len(h) else 0
    stopped = int(h["Cloudflare to'xtatdi"].sum()) if len(h) else 0
    active_kinds = [k for k in w["plan"] if any(m < w["minute"] for m in w["plan"][k])]
    blocked = [k for k in active_kinds if ATTACKERS[k] in w["blocked_at"]]

    state = "done" if w["done"] else ("run" if w["running"] else ("ready" if w["minute"] == 0 else "stop"))
    status_bar(state, w["minute"], w["cfg"][0], unit="daqiqa",
               extra=f"{len(w['plan'])} ta hujum · flood chegarasi {w['cfg'][3]:.0f} so'rov/s")
    cards([
        ("Jami so'rovlar", fmt(total), "kuzatuv davomida", C["blue"]),
        ("Hujum so'rovlari", fmt(att_total), f"<b>{100 * att_total / total:.0f}%</b> trafik" if total else "—",
         C["amber"]),
        ("Cloudflare to'xtatdi", f"{100 * stopped / att_total:.1f}%" if att_total else "—",
         f"{fmt(stopped)} ta hujum so'rovi", C["teal"]),
        ("Bloklangan hujumchilar", f"{len(blocked)} / {len(active_kinds)}", "faol hujumchilardan", C["red"]),
        ("Faol qoidalar", fmt(len(w["fw"].rules)), "Cloudflare IP qoidalari", C["violet"]),
        ("Xato tekshiruvlar", fmt(len(w["fp"])), "oddiy foydalanuvchilarga", C["pink"]),
    ])

    tabs = st.tabs(["📈 Trafik", "🎯 Hujumchilar", "☁️ Cloudflare qoidalari", "📜 Hodisalar jurnali"])
    with tabs[0]:
        if h.empty:
            st.info("Boshqaruv panelidagi **▶ Boshlash** tugmasini bosing.", icon="ℹ️")
        else:
            with st.container(border=True):
                st.markdown("### Daqiqalik so'rovlar")
                m = h.melt("m", value_vars=list(TRAFFIC_COLOR), var_name="Turi", value_name="n")
                st.altair_chart(chart(alt.Chart(m).mark_bar(cornerRadiusTopLeft=3, cornerRadiusTopRight=3).encode(
                    x=alt.X("m:O", title="Daqiqa", axis=alt.Axis(labelAngle=0)),
                    y=alt.Y("n:Q", stack=True, title="So'rovlar"),
                    color=alt.Color("Turi:N", scale=color_scale(TRAFFIC_COLOR), title=None),
                    order=alt.Order("Turi:N", sort="descending"),
                    tooltip=[alt.Tooltip("m:O", title="Daqiqa"), "Turi:N", alt.Tooltip("n:Q", title="So'rovlar")]), 300), width="stretch")
            with st.container(border=True):
                st.markdown("### Cloudflare'dagi faol qoidalar soni")
                st.altair_chart(chart(alt.Chart(h).mark_area(
                    line={"color": C["violet"]}, interpolate="step-after",
                    color=alt.Gradient(gradient="linear", stops=[
                        alt.GradientStop(color="rgba(139,92,246,0.05)", offset=0),
                        alt.GradientStop(color="rgba(139,92,246,0.45)", offset=1)], x1=1, x2=1, y1=1, y2=0)
                ).encode(x=alt.X("m:Q", title="Daqiqa"), y=alt.Y("rules:Q", title="Qoidalar")), 170),
                    width="stretch")

    with tabs[1]:
        rows = []
        for k, r in w["plan"].items():
            ip = ATTACKERS[k]
            seen = r.start < w["minute"]
            b = w["blocked_at"].get(ip)
            if not seen:
                st_ = "⏳ Hali boshlanmagan"
            elif b is not None:
                st_ = "🔴 Bloklangan" if ip in w["fw"].rules and w["fw"].rules[ip]["mode"] == "block" else "✅ To'xtatilgan"
            elif ip in w["first"]:
                st_ = "🟣 Tekshiruvda"
            else:
                st_ = "🟢 Aniqlanmagan"
            rows.append({"Hujum": f"{KIND_ICON[k]} {KIND_UZ[k]}", "Manzil": ip,
                         "Boshlandi": f"{r.start}-daq.", "Aniqlandi": f"{w['first'][ip]}-daq." if ip in w["first"] else "—",
                         "Bloklandi": f"{b}-daq." if b is not None else "—",
                         "Reaksiya": f"{b - r.start + 1} daq." if b is not None else "—", "Holat": st_})
        if not rows:
            st.info("Birorta hujum tanlanmagan - faqat oddiy foydalanuvchilar trafigi.", icon="ℹ️")
        else:
            with st.container(border=True):
                st.markdown("### Hujumchilar va reaksiya vaqti")
                st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")
            if w["grid"]:
                with st.container(border=True):
                    st.markdown("### Hujumlar vaqt jadvali")
                    st.caption("Har bir katak - bir daqiqa. Qizil: hujumchi so'rovlari Cloudflare'da to'xtatildi.")
                    g = pd.DataFrame(w["grid"])
                    st.altair_chart(chart(alt.Chart(g).mark_rect(cornerRadius=3, stroke=C["bg"], strokeWidth=2).encode(
                        x=alt.X("m:Q", title="Daqiqa", scale=alt.Scale(domain=[0, w["cfg"][0]])), x2="m2:Q",
                        y=alt.Y("Hujum:N", title=None),
                        color=alt.Color("Holat:N", scale=color_scale({"Saytga yetdi": C["amber"],
                                                                      "To'xtatildi (403)": C["red"]}), title=None),
                        tooltip=["Hujum:N", alt.Tooltip("m:Q", title="Daqiqa"), "Holat:N"]), 60 + 34 * len(w["plan"])), width="stretch")

    with tabs[2]:
        left, right = st.columns([2, 3], gap="medium")
        with left:
            with st.container(border=True):
                st.markdown("### Hozirgi qoidalar")
                now = w["clock"]["now"]
                if w["fw"].rules:
                    st.dataframe(pd.DataFrame([{
                        "Manzil": ip, "Rejim": "Blok" if r["mode"] == "block" else "Tekshiruv",
                        "Qolgan": max(0, int((r["until"] - now) // 60))} for ip, r in w["fw"].rules.items()]),
                        hide_index=True, width="stretch", column_config={
                            "Qolgan": st.column_config.NumberColumn("Qolgan, daqiqa", format="%d")})
                else:
                    st.success("Faol qoida yo'q.", icon="✅")
                if w["fw"].tripped:
                    st.error("Avariya to'xtatgichi ishga tushdi: 10 daqiqada juda ko'p qoida so'raldi.", icon="🚨")
        with right:
            with st.container(border=True):
                st.markdown("### Cloudflare buyruqlari jurnali")
                if w["cf_log"]:
                    st.dataframe(pd.DataFrame(w["cf_log"][::-1]), hide_index=True, width="stretch", height=300)
                else:
                    st.caption("Hali buyruqlar yo'q.")

    with tabs[3]:
        if not w["events"]:
            st.info("Hali signallar yo'q.", icon="ℹ️")
        else:
            ev = pd.DataFrame(w["events"][::-1])
            c1, c2 = st.columns([4, 1])
            c1.caption(f"{fmt(len(ev))} ta hodisa")
            c2.download_button("⬇ CSV", ev.to_csv(index=False).encode("utf-8-sig"), "ai_qalqon_veb.csv",
                               "text/csv", width="stretch")
            st.dataframe(ev, hide_index=True, width="stretch", height=420, column_config={
                "Ishonch": st.column_config.ProgressColumn("Ishonch", format="%.2f", min_value=0, max_value=1)})


st.fragment(run_every=1.0 if w["running"] else None)(view)()
