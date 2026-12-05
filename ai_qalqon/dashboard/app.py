"""AI-Qalqon namoyish paneli.

Mahalliy ishga tushirish (repozitoriy ildizidan):
    streamlit run ai_qalqon/dashboard/app.py

Streamlit Community Cloud: "Main file path" sifatida `ai_qalqon/dashboard/app.py` ni ko'rsating.
"""
import streamlit as st

import common  # noqa: F401  (yo'llarni sozlaydi)

st.set_page_config(page_title="AI-Qalqon - sun'iy intellekt asosidagi tarmoq himoyasi", page_icon="🛡️", layout="wide",
                   initial_sidebar_state="expanded")
common.inject_css()

pages = {
    "AI-Qalqon": [
        st.Page("views/home.py", title="Bosh sahifa", icon=":material/shield:", default=True),
    ],
    "Himoya modullari": [
        st.Page("views/network.py", title="Tarmoq hujumlarini aniqlash", icon=":material/lan:"),
        st.Page("views/web.py", title="Veb-sayt himoyasi", icon=":material/language:"),
    ],
    "Tadqiqot": [
        st.Page("views/models.py", title="Model natijalari", icon=":material/insights:"),
        st.Page("views/about.py", title="Qanday ishlaydi", icon=":material/menu_book:"),
    ],
}
st.logo(str(common.DASH / "assets" / "logo.svg"), size="large",
        icon_image=str(common.DASH / "assets" / "icon.svg"))
nav = st.navigation(pages)
nav.run()
