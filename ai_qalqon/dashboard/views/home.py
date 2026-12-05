"""Bosh sahifa."""
import streamlit as st

from common import C, cards, hero, load_results

hero("Sun'iy intellekt asosidagi tarmoq himoyasi", "AI-Qalqon",
     "Tarmoq hujumlarini real vaqtda aniqlaydigan va avtomatik bartaraf etadigan tizim. "
     "Gibrid detektor (DNN klassifikator + avtoenkoder) har bir tarmoq oqimini baholaydi, javob siyosati "
     "hujumchilarni cheklaydi va muddatli bloklaydi.")

s = load_results("summary.json")
if s:
    hy = s["binary"]["hybrid"]
    nov = s.get("known_novel", {}).get("Gibrid (P90)", [0, 0])
    b = load_results("benchmark_all.json")
    tp = max(x["throughput"] for x in b["pipeline"]) if b else 0
    cards([
        ("F1-ball", f"{hy['f1']:.1f}%", "gibrid detektor, KDDTest+", C["teal"]),
        ("Precision", f"{hy['precision']:.1f}%", "signallarning to'g'ri ulushi", C["blue"]),
        ("Yangi hujumlar", f"{nov[1]:.0f}%", "o'qitishda ko'rilmagan turlar", C["violet"]),
        ("Tezlik", f"{tp / 1000:.0f} ming", "oqim / soniya", C["amber"]),
    ])

st.markdown("### Nimani sinab ko'rish mumkin")
c1, c2, c3 = st.columns(3, gap="medium")
with c1, st.container(border=True, height="stretch"):
    st.markdown("#### 🖧 Tarmoq himoyasi")
    st.caption("22 544 ta haqiqiy tarmoq oqimi (DoS, razvedka, masofadan kirish, huquq oshirish) jonli "
               "o'ynatiladi. Hujumchilarni bloklanishini, detektor aniqligini va hodisalar jurnalini kuzating.")
    st.page_link("views/network.py", label="Simulyatsiyani ochish", icon=":material/arrow_forward:")
with c2, st.container(border=True, height="stretch"):
    st.markdown("#### 🌐 Veb-sayt himoyasi")
    st.caption("Elektron kutubxona sayti: so'rov toshqini, skanerlash, parol tanlash va SQL in'eksiya. "
               "AI-Qalqon Cloudflare orqali tekshiruv va blok qoidalarini qo'yadi.")
    st.page_link("views/web.py", label="Simulyatsiyani ochish", icon=":material/arrow_forward:")
with c3, st.container(border=True, height="stretch"):
    st.markdown("#### 📊 Model natijalari")
    st.caption("8 ta modelni taqqoslash, yangi hujumlarni aniqlash, javob siyosatlari va tezlik o'lchovlari "
               "- dissertatsiyadagi barcha asosiy natijalar.")
    st.page_link("views/models.py", label="Natijalarni ko'rish", icon=":material/arrow_forward:")

st.markdown("### Qanday ishlaydi")
steps = [
    ("01", "Trafikni yig'ish", "Paketlar tarmoq oqimlariga jamlanadi va 41 ta belgi hisoblanadi."),
    ("02", "Gibrid aniqlash", "DNN hujum turini aniqlaydi, avtoenkoder noodatiy xulqni topadi."),
    ("03", "Ball to'plash", "Har bir manba uchun signallar 10 daqiqalik oynada jamlanadi."),
    ("04", "Javob", "Ball oshsa - ogohlantirish, keyin cheklash, so'ng muddatli blok."),
]
cols = st.columns(4, gap="small")
for col, (n, t, d) in zip(cols, steps):
    col.markdown(f'<div class="q-step"><div class="n">{n}</div><div class="t">{t}</div>'
                 f'<div class="d">{d}</div></div>', unsafe_allow_html=True)
st.page_link("views/about.py", label="Batafsil: tizim arxitekturasi", icon=":material/menu_book:")
st.caption("Panel sinov rejimida ishlaydi: hech qanday haqiqiy tarmoq qoidasi o'zgartirilmaydi.")
