"""Tizim arxitekturasi va atamalar."""
import pandas as pd
import streamlit as st

from common import hero, note

hero("Tizim arxitekturasi", "Qanday ishlaydi",
     "AI-Qalqon - sun'iy intellekt yordamida tarmoqqa bo'ladigan hujumlarni aniqlovchi va bartaraf "
     "etuvchi dastur. U uch qismdan iborat: sensor (trafikdan belgilar), sun'iy intellekt asosidagi "
     "gibrid detektor (qaror) va javob tizimi (chora). Har bir qism alohida almashtirilishi mumkin.")

with st.container(border=True):
    st.markdown("### Ma'lumotlar oqimi")
    st.graphviz_chart("""
digraph {
  rankdir=LR; bgcolor="transparent"; pad=0.3; nodesep=0.35; ranksep=0.5;
  node [shape=box style="rounded,filled" fontname="Inter" fontsize=12 color="#2A3760"
        fillcolor="#111830" fontcolor="#E6EAF5" penwidth=1.4 margin="0.25,0.14"];
  edge [color="#5B6A99" fontname="Inter" fontsize=10 fontcolor="#8A94B3" arrowsize=0.7];
  traffic [label="Tarmoq trafigi\\n(paketlar / so'rovlar)" fillcolor="#0E2A33" color="#2DD4BF"];
  sensor  [label="Sensor\\n41 ta oqim belgisi"];
  dnn     [label="DNN klassifikator\\n5 sinf" fillcolor="#1E1640" color="#8B5CF6"];
  ae      [label="Avtoenkoder\\nnormal trafikda o'qitilgan" fillcolor="#0F2235" color="#38BDF8"];
  decide  [label="Gibrid qaror\\nsinf + anomaliya"];
  policy  [label="Javob siyosati\\nball to'plash (10 daq.)" fillcolor="#2A1E0C" color="#F59E0B"];
  fw      [label="Tarmoqlararo ekran\\nnftables / Windows / Cloudflare" fillcolor="#2E0F1A" color="#F43F5E"];
  log     [label="Jurnal va\\nogohlantirishlar"];
  traffic -> sensor -> dnn -> decide; sensor -> ae -> decide;
  decide -> policy -> fw; policy -> log;
}
""", width="stretch")

c1, c2 = st.columns(2, gap="medium")
with c1, st.container(border=True, height="stretch"):
    st.markdown("### Hujum sinflari")
    st.dataframe(pd.DataFrame([
        ("DoS", "Xizmatni ishdan chiqarish: SYN flood, smurf, teardrop", "Yuqori"),
        ("Probe", "Razvedka: portlarni va xostlarni skanerlash", "O'rta"),
        ("R2L", "Masofadan ruxsatsiz kirish: parol tanlash, FTP", "Yuqori"),
        ("U2R", "Oddiy foydalanuvchidan root huquqiga ko'tarilish", "Kritik"),
        ("Anomaliya", "Hech bir sinfga tushmaydi, lekin normal emas", "Past / o'rta"),
    ], columns=["Sinf", "Tavsif", "Xavflilik"]), hide_index=True, width="stretch")
with c2, st.container(border=True, height="stretch"):
    st.markdown("### Javob zinapoyasi")
    st.dataframe(pd.DataFrame([
        ("< 1.0", "Ogohlantirish", "Faqat jurnalga yoziladi"),
        ("≥ 1.0", "Cheklash", "Paketlar tezligi 20/s bilan cheklanadi (vebda: Cloudflare tekshiruvi)"),
        ("≥ 3.0", "Blok", "10 daqiqa; takrorlansa muddat 2 baravar, eng ko'pi 24 soat"),
    ], columns=["Ball", "Chora", "Tafsilot"]), hide_index=True, width="stretch")
    st.caption("Signal og'irligi: DoS/Probe/R2L - 1.0, U2R - 2.0, faqat avtoenkoder - 0.5. "
               "Ishonch 50% dan past bo'lsa og'irlik ikki baravar kamayadi.")

st.markdown("### Xavfsizlik choralari")
cols = st.columns(4, gap="small")
for col, (t, d) in zip(cols, [
    ("Sinov rejimi", "Sukut bo'yicha buyruqlar faqat jurnalga yoziladi. Haqiqiy blok uchun --enforce kerak."),
    ("Oq ro'yxat", "Ko'rsatilgan manzillar (masalan, administrator) hech qachon bloklanmaydi."),
    ("Muddatli bloklar", "Har bir blok vaqtinchalik va avtomatik olib tashlanadi."),
    ("Avariya to'xtatgichi", "Qisqa vaqtda juda ko'p blok so'ralsa, avtomatik javob o'chadi."),
]):
    col.markdown(f'<div class="q-step"><div class="t">{t}</div><div class="d">{d}</div></div>',
                 unsafe_allow_html=True)

st.markdown("### Ma'lumotlar to'plami")
note("Modellar <b>NSL-KDD</b> to'plamida o'qitilgan (KDDTrain+, 125 973 yozuv) va KDDTest+ da "
     "(22 544 yozuv) baholangan. Test to'plamida o'quv qismida umuman bo'lmagan yangi hujum "
     "turlari bor - bu modelning yangi hujumlarga bardoshliligini tekshirish imkonini beradi. "
     "Namoyish rejimida manba manzillari test trafigiga shartli beriladi: hujumchilarga 198.18.0.0/15 "
     "sinov oralig'idan, qonuniy foydalanuvchilarga 10.20.0.0/16 dan.")
