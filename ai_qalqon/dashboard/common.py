"""Panel uchun umumiy yordamchilar: yo'llar, ma'lumotlarni yuklash, dizayn va grafik uslubi."""
from __future__ import annotations

import json
import os
import pickle
import sys
import tempfile
from pathlib import Path

import altair as alt
import numpy as np
import pandas as pd
import streamlit as st

DASH = Path(__file__).resolve().parent
ROOT = DASH.parent                      # ai_qalqon/
for p in (str(ROOT), str(DASH)):
    if p not in sys.path:
        sys.path.insert(0, p)
os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")

from aiqalqon.data import load_nsl  # noqa: E402
from aiqalqon.detector import decide  # noqa: E402

# --------------------------------------------------------------------------------------
# Ranglar va matnlar
# --------------------------------------------------------------------------------------
C = {
    "bg": "#0A0F1E", "card": "#111830", "line": "#1F2A4A", "text": "#E6EAF5", "muted": "#8A94B3",
    "teal": "#2DD4BF", "green": "#22C55E", "amber": "#F59E0B", "violet": "#8B5CF6",
    "red": "#F43F5E", "blue": "#38BDF8", "pink": "#EC4899",
}
ACTION_UZ = {"pass": "O'tkazildi", "alert": "Ogohlantirish", "rate_limit": "Cheklandi",
             "block": "Bloklandi", "dropped": "Tashlab yuborildi", "whitelisted": "Oq ro'yxat"}
ACTION_COLOR = {"O'tkazildi": C["green"], "Ogohlantirish": C["amber"], "Cheklandi": C["violet"],
                "Bloklandi": C["red"], "Tashlab yuborildi": "#9F1239", "Oq ro'yxat": C["blue"]}
LABEL_UZ = {"Normal": "Normal", "DoS": "DoS", "Probe": "Probe (razvedka)", "R2L": "R2L (masofadan kirish)",
            "U2R": "U2R (huquq oshirish)", "Anomaly": "Anomaliya", "Flood": "Flood (so'rov toshqini)",
            "Scan": "Skanerlash", "BruteForce": "Parol tanlash", "Injection": "In'eksiya"}
LABEL_COLOR = {"Normal": C["green"], "DoS": C["red"], "Probe": C["amber"], "R2L": C["violet"],
               "U2R": C["pink"], "Anomaly": C["blue"], "Flood": C["red"], "Scan": C["amber"],
               "BruteForce": C["violet"], "Injection": C["pink"]}
SEVERITY_UZ = {"info": "Ma'lumot", "low": "Past", "medium": "O'rta", "high": "Yuqori",
               "critical": "Kritik"}
DETECTOR_UZ = {"classifier": "Klassifikator (DNN)", "autoencoder": "Avtoenkoder",
               "both": "Ikkalasi", "none": "-", "anomaly": "Anomaliya modeli"}


# --------------------------------------------------------------------------------------
# Dizayn
# --------------------------------------------------------------------------------------
CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@500&display=swap');
html, body, .stApp, .stApp p, .stApp h1, .stApp h2, .stApp h3, .stApp h4, .stApp li, .stApp label,
.stApp input, .stApp textarea, .stApp button p, [data-testid="stSidebarNavLink"] span:not([data-testid="stIconMaterial"]) {
  font-family: 'Inter', sans-serif; }
.stApp {
  background:
    radial-gradient(1200px 500px at 85% -10%, rgba(45,212,191,.10), transparent 60%),
    radial-gradient(900px 500px at -10% 10%, rgba(139,92,246,.10), transparent 60%),
    #0A0F1E;
}
.block-container { padding-top: 2.2rem; max-width: 1400px; }
[data-testid="stSidebar"] { background: #0D1328; border-right: 1px solid #1F2A4A; }
[data-testid="stHeader"] { background: transparent; }
h1, h2, h3 { letter-spacing: -.02em; }
h3 { font-size: 1.15rem !important; font-weight: 700 !important; }

/* kartalar */
.q-grid { display: grid; gap: 14px; margin: 6px 0 18px 0; }
.q-card {
  position: relative; overflow: hidden;
  background: linear-gradient(180deg, rgba(255,255,255,.035), rgba(255,255,255,.01));
  border: 1px solid #1F2A4A; border-radius: 16px; padding: 16px 18px 14px 18px;
}
.q-card::before {
  content: ""; position: absolute; inset: 0 0 auto 0; height: 3px; background: var(--accent);
  opacity: .9;
}
.q-card .lbl { color: #8A94B3; font-size: .78rem; font-weight: 600; text-transform: uppercase;
  letter-spacing: .06em; display: flex; gap: 8px; align-items: center; }
.q-card .val { color: #F1F4FB; font-size: 1.75rem; white-space: nowrap; font-weight: 800; line-height: 1.15; margin-top: 6px;
  font-variant-numeric: tabular-nums; }
.q-card .sub { color: #8A94B3; font-size: .8rem; margin-top: 4px; }
.q-card .sub b { color: var(--accent); font-weight: 700; }

/* sarlavha bloki */
.q-hero {
  border: 1px solid #1F2A4A; border-radius: 20px; padding: 26px 28px; margin-bottom: 18px;
  background: linear-gradient(120deg, rgba(45,212,191,.12), rgba(139,92,246,.10) 55%, rgba(244,63,94,.06));
}
.q-hero h1 { margin: 0 0 6px 0; font-size: 2.1rem; font-weight: 800; }
.q-hero p { color: #B7C0DA; margin: 0; font-size: 1rem; max-width: 900px; }
.q-eyebrow { color: #2DD4BF; font-weight: 700; font-size: .78rem; letter-spacing: .12em;
  text-transform: uppercase; margin-bottom: 8px; }

/* holat belgisi */
.q-pill { display: inline-flex; align-items: center; gap: 8px; padding: 5px 12px; border-radius: 999px;
  font-size: .8rem; font-weight: 700; border: 1px solid; }
.q-pill.run { color: #2DD4BF; border-color: rgba(45,212,191,.4); background: rgba(45,212,191,.08); }
.q-pill.stop { color: #F59E0B; border-color: rgba(245,158,11,.4); background: rgba(245,158,11,.08); }
.q-pill.ready { color: #8A94B3; border-color: rgba(138,148,179,.4); background: rgba(138,148,179,.08); }
.q-pill.done { color: #8B5CF6; border-color: rgba(139,92,246,.4); background: rgba(139,92,246,.08); }
.q-dot { width: 8px; height: 8px; border-radius: 50%; background: currentColor; }
.q-pill.run .q-dot { animation: qpulse 1.2s infinite; }
@keyframes qpulse { 0% { box-shadow: 0 0 0 0 rgba(45,212,191,.6);} 100% { box-shadow: 0 0 0 10px rgba(45,212,191,0);} }

/* progress */
.q-progress { height: 8px; border-radius: 99px; background: #1A2340; overflow: hidden; margin: 8px 0 4px 0; }
.q-progress > div { height: 100%; border-radius: 99px;
  background: linear-gradient(90deg, #2DD4BF, #8B5CF6); transition: width .6s ease; }
.q-meta { color: #8A94B3; font-size: .82rem; display: flex; justify-content: space-between; }
.q-meta code { font-family: 'JetBrains Mono', monospace; color: #C9D1E8; background: none; }

/* bosqichlar */
.q-step { border: 1px solid #1F2A4A; border-radius: 14px; padding: 14px 16px; height: 100%;
  background: rgba(255,255,255,.02); }
.q-step .n { color: #2DD4BF; font-weight: 800; font-size: .8rem; letter-spacing: .08em; }
.q-step .t { font-weight: 700; margin: 4px 0; color: #F1F4FB; }
.q-step .d { color: #9AA4C2; font-size: .88rem; }

.q-note { border-left: 3px solid #2DD4BF; background: rgba(45,212,191,.06); padding: 10px 14px;
  border-radius: 0 10px 10px 0; color: #C9D1E8; font-size: .9rem; margin: 6px 0 14px 0; }

[data-testid="stTabs"] button[role="tab"] { font-weight: 600; }
[data-testid="stDataFrame"] { border-radius: 12px; overflow: hidden; }
div[data-testid="stVerticalBlockBorderWrapper"] { border-radius: 16px; }
</style>
"""


def inject_css():
    st.markdown(CSS, unsafe_allow_html=True)


def hero(eyebrow: str, title: str, text: str):
    st.markdown(f'<div class="q-hero"><div class="q-eyebrow">{eyebrow}</div>'
                f"<h1>{title}</h1><p>{text}</p></div>", unsafe_allow_html=True)


def cards(items: list[tuple], cols: int | None = None):
    """items: (sarlavha, qiymat, izoh, rang) - bir qatorda chiroyli ko'rsatkich kartalari."""
    n = cols or len(items)
    html = [f'<div class="q-grid" style="grid-template-columns: repeat(auto-fit, minmax({max(130, 780 // n)}px, 1fr));">']
    for label, value, sub, color in items:
        html.append(f'<div class="q-card" style="--accent:{color}"><div class="lbl">{label}</div>'
                    f'<div class="val">{value}</div><div class="sub">{sub}</div></div>')
    html.append("</div>")
    st.markdown("".join(html), unsafe_allow_html=True)


def status_bar(state: str, t: float, total: float, unit: str = "s", extra: str = ""):
    cls, text = {"run": ("run", "ISHLAMOQDA"), "stop": ("stop", "PAUZA"),
                 "done": ("done", "YAKUNLANDI"), "ready": ("ready", "TAYYOR")}[state]
    pct = 0 if total <= 0 else min(100.0, 100 * t / total)
    st.markdown(
        f'<div style="display:flex;justify-content:space-between;align-items:center">'
        f'<span class="q-pill {cls}"><span class="q-dot"></span>{text}</span>'
        f'<span class="q-meta">{extra}</span></div>'
        f'<div class="q-progress"><div style="width:{pct:.1f}%"></div></div>'
        f'<div class="q-meta"><span>Simulyatsiya vaqti: <code>{t:,.0f} / {total:,.0f} {unit}</code></span>'
        f"<span>{pct:.0f}%</span></div>", unsafe_allow_html=True)


def note(text: str):
    st.markdown(f'<div class="q-note">{text}</div>', unsafe_allow_html=True)


def fmt(n) -> str:
    return f"{int(n):,}".replace(",", " ")


def chart(c: alt.Chart, height: int = 260) -> alt.Chart:
    """Altair grafiklari uchun yagona qorong'i uslub."""
    return (c.properties(height=height, background="transparent")
            .configure_view(strokeWidth=0)
            .configure_axis(labelColor=C["muted"], titleColor=C["muted"], gridColor="#1A2340",
                            domainColor="#243056", tickColor="#243056", labelFontSize=11,
                            titleFontSize=11, titleFontWeight=500)
            .configure_legend(labelColor=C["text"], titleColor=C["muted"], orient="bottom",
                              labelFontSize=11, symbolType="circle")
            .configure_title(color=C["text"]))


def color_scale(mapping: dict) -> alt.Scale:
    return alt.Scale(domain=list(mapping), range=list(mapping.values()))


# --------------------------------------------------------------------------------------
# Ma'lumotlar
# --------------------------------------------------------------------------------------
@st.cache_data(show_spinner="Test to'plami yuklanmoqda ...")
def load_test_set() -> pd.DataFrame:
    df = load_nsl(str(ROOT / "data" / "KDDTest+.txt"))
    return df[["protocol_type", "service", "flag", "src_bytes", "dst_bytes", "attack", "label"]]


@st.cache_resource(show_spinner="Model natijalari yuklanmoqda ...")
def load_scores():
    """DNN ehtimollari va avtoenkoder xatolari. Oldindan hisoblangan fayl bo'lsa TensorFlow kerak emas."""
    p = ROOT / "models" / "demo_scores_full.npz"
    if p.exists():
        z = np.load(p)
        return z["proba"], z["err"]
    from aiqalqon.detector import HybridDetector    # zaxira yo'l: TensorFlow bilan hisoblash

    det = HybridDetector(str(ROOT / "models"), "full")
    df = load_nsl(str(ROOT / "data" / "KDDTest+.txt"))
    proba, err = [], []
    for s in range(0, len(df), 2048):
        a, b = det.score(det.prep.transform(df.iloc[s:s + 2048]))
        proba.append(a)
        err.append(b)
    return np.vstack(proba), np.concatenate(err)


@st.cache_data(show_spinner=False)
def thresholds() -> dict:
    with open(ROOT / "models" / "thresholds.json", encoding="utf-8") as fh:
        return json.load(fh)["full"]


@st.cache_resource(show_spinner="Gibrid detektor qarorlari hisoblanmoqda ...")
def verdicts_for(thr_key: str):
    proba, err = load_scores()
    v = decide(proba, err, thresholds()[thr_key])
    table = pd.DataFrame({
        "pred": [x.label for x in v], "is_attack": [x.is_attack for x in v],
        "detector": [x.detector for x in v], "severity": [x.severity for x in v],
        "confidence": [x.confidence for x in v], "ratio": [x.anomaly_ratio for x in v],
    })
    return v, table


@st.cache_data(show_spinner=False)
def load_results(name: str):
    p = ROOT / "results" / name
    if not p.exists():
        return None
    with open(p, encoding="utf-8") as fh:
        return json.load(fh)


@st.cache_resource(show_spinner="Veb-sayt uchun anomaliya modeli o'qitilmoqda ...")
def web_baseline():
    """Simulyatsiya qilingan normal kutubxona trafigida Isolation Forest modelini o'qitadi."""
    from aiqalqon.http_detector import HttpDetector, features
    from aiqalqon.http_sim import SimSource

    src, det, feats = SimSource(0.0, seed=1, plan={}), HttpDetector(), []
    for i in range(120):
        for x in features(src.fetch(i * 60.0, (i + 1) * 60.0), 60.0).values():
            if det.classify(x)[0] == "Normal":
                feats.append(x)
    fd, path = tempfile.mkstemp(suffix=".pkl")
    os.close(fd)
    try:
        HttpDetector.train_baseline(feats, path)
        with open(path, "rb") as fh:
            b = pickle.load(fh)
    finally:
        os.remove(path)
    return b["model"], b["threshold"], len(feats)
