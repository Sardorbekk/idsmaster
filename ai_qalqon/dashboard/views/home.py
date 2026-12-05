"""Bosh sahifa."""
import streamlit as st

from common import C, cards, hero, load_results, note

hero("Sun'iy intellekt asosidagi tarmoq himoyasi", "AI-Qalqon",
     "Sun'iy intellekt yordamida tarmoqqa bo'ladigan hujumlarni aniqlovchi va bartaraf etuvchi dastur. "
     "Chuqur neyron tarmoq (DNN) hujum turini aniqlaydi, avtoenkoder avval ko'rilmagan hujumlarni topadi, "
     "javob tizimi esa hujumchini inson aralashuvisiz cheklaydi va bloklaydi.")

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

st.markdown("### Nega sun'iy intellekt?")
why = [
    ("Imzo asosidagi himoya yetarli emas",
     "An'anaviy tizimlar faqat oldindan ma'lum hujum imzolarini taniydi. Har kuni paydo bo'ladigan yangi "
     "hujumlar ularning ko'zidan chetda qoladi."),
    ("Model trafikdan o'zi o'rganadi",
     "DNN klassifikator 125 973 yozuvli NSL-KDD to'plamida o'qitilgan va hujumlarning yashirin belgilarini "
     "41 ta parametr bo'yicha o'zi topadi."),
    ("Noma'lum hujumlarni ham sezadi",
     "Avtoenkoder faqat normal trafikda o'qitilgan: normadan chetga chiqqan har qanday xulq - hatto yangi "
     "hujum ham - darhol ajralib turadi."),
    ("Soniyalarda javob beradi",
     "Inson tahlilchi soatlab sarflaydigan ishni dastur avtomatik bajaradi: aniqlash, ball to'plash va "
     "hujumchini bloklash bir zanjirda ishlaydi."),
]
cols = st.columns(4, gap="small")
for col, (t, d) in zip(cols, why):
    col.markdown(f'<div class="q-step"><div class="t">{t}</div><div class="d">{d}</div></div>',
                 unsafe_allow_html=True)

st.markdown("### Himoya modullari")
c1, c2, c3 = st.columns(3, gap="medium")
with c1, st.container(border=True, height="stretch"):
    st.markdown("#### 🖧 Tarmoq hujumlarini aniqlash")
    st.caption("Sun'iy intellekt har bir tarmoq oqimini tahlil qiladi va DoS, razvedka (Probe), masofadan "
               "kirish (R2L) va huquq oshirish (U2R) hujumlarini aniqlab, hujumchini avtomatik bloklaydi. "
               "Namoyishda NSL-KDD test to'plamidagi 22 544 ta oqim ishlatiladi.")
    st.page_link("views/network.py", label="Modulni ochish", icon=":material/arrow_forward:")
with c2, st.container(border=True, height="stretch"):
    st.markdown("#### 🌐 Veb-sayt himoyasi")
    st.caption("Veb-saytga qaratilgan hujumlar: so'rov toshqini, skanerlash, parol tanlash va SQL in'eksiya. "
               "AI-Qalqon ularni aniqlaydi va Cloudflare orqali tekshiruv yoki blok qoidasini qo'yadi.")
    st.page_link("views/web.py", label="Modulni ochish", icon=":material/arrow_forward:")
with c3, st.container(border=True, height="stretch"):
    st.markdown("#### 📊 Model natijalari")
    st.caption("8 ta modelni taqqoslash, yangi hujumlarni aniqlash, javob siyosatlari va tezlik o'lchovlari "
               "- dissertatsiyadagi barcha asosiy natijalar.")
    st.page_link("views/models.py", label="Natijalarni ko'rish", icon=":material/arrow_forward:")

st.markdown("### Dastur imkoniyatlari")
left, right = st.columns(2, gap="medium")
with left, st.container(border=True, height="stretch"):
    st.markdown("""
- 🧠 **Gibrid sun'iy intellekt detektori** - DNN klassifikator va avtoenkoder birgalikda qaror chiqaradi
- 🎯 **5 sinfli tasniflash** - Normal, DoS, Probe, R2L, U2R va alohida "anomaliya" signali
- 🆕 **Noma'lum hujumlarni aniqlash** - o'qitishda uchramagan hujum turlari ham topiladi
- ⚡ **Yuqori tezlik** - bitta protsessorda soniyasiga 100 mingdan ortiq oqim
""")
with right, st.container(border=True, height="stretch"):
    st.markdown("""
- 🛡 **Avtomatik bartaraf etish** - ogohlantirish, tezlikni cheklash va muddatli blok
- 🔥 **Tarmoqlararo ekranlar bilan ishlaydi** - nftables, iptables, Windows Firewall va Cloudflare
- ✅ **Xato bloklardan himoya** - ball to'plash, oq ro'yxat va avariya to'xtatgichi
- 📜 **To'liq jurnal** - har bir hodisa, qaror va buyruq yozib boriladi
""")

st.markdown("### Qanday ishlaydi")
steps = [
    ("01", "Trafikni yig'ish", "Paketlar tarmoq oqimlariga jamlanadi va 41 ta belgi hisoblanadi."),
    ("02", "Sun'iy intellekt tahlili", "DNN hujum turini aniqlaydi, avtoenkoder noodatiy xulqni topadi."),
    ("03", "Ball to'plash", "Har bir manba uchun signallar 10 daqiqalik oynada jamlanadi."),
    ("04", "Bartaraf etish", "Ball oshsa - ogohlantirish, keyin cheklash, so'ng muddatli blok."),
]
cols = st.columns(4, gap="small")
for col, (n, t, d) in zip(cols, steps):
    col.markdown(f'<div class="q-step"><div class="n">{n}</div><div class="t">{t}</div>'
                 f'<div class="d">{d}</div></div>', unsafe_allow_html=True)
st.page_link("views/about.py", label="Batafsil: tizim arxitekturasi", icon=":material/menu_book:")
note("Panel sinov rejimida ishlaydi: tarmoqlararo ekran buyruqlari tayyorlanadi va jurnalga yoziladi, "
     "lekin haqiqiy tarmoq qoidalari o'zgartirilmaydi.")
