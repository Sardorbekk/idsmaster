# AI-Qalqon

Sun'iy intellekt asosida tarmoq hujumlarini aniqlaydigan va avtomatik bartaraf etadigan tizim.
Gibrid detektor: besh sinfli DNN klassifikator va faqat normal trafikda o'qitilgan avtoenkoder.
Javob siyosati signallarni manba manzili bo'yicha jamlaydi, trafikni cheklaydi va manbani muddatli bloklaydi.

**Jonli namoyish: https://ai-himoya.streamlit.app**

## Loyiha tuzilishi

```
ai_qalqon/
├── aiqalqon/            # asosiy paket (9 ta fayl)
│   ├── data.py          # ma'lumotlarni yuklash va tayyorlash
│   ├── models.py        # neyron tarmoq arxitekturalari
│   ├── metrics.py       # baholash mezonlari
│   ├── detector.py      # gibrid qaror mexanizmi
│   ├── responder.py     # javob siyosati va ekran buyruqlari
│   ├── alerts.py        # ogohlantirish va jurnal
│   ├── sensor.py        # paketlardan oqim belgilarini hisoblash
│   ├── replay.py        # trafikni qayta ijro etish
│   └── __main__.py      # buyruq satri interfeysi
├── experiments/         # tajriba skriptlari
├── dashboard/           # namoyish paneli (Streamlit)
├── data/                # KDDTrain+.txt, KDDTest+.txt
├── models/              # o'qitilgan modellar va bo'sag'alar
└── results/             # tajriba natijalari, jadvallar va grafiklar
```

## O'rnatish

Windows'da papka yo'li juda uzun bo'lsa, TensorFlow ishlamaydi. Shuning uchun virtual muhit
qisqa yo'lda yaratiladi:

```powershell
python -m venv C:\Users\User\.venvs\aiqalqon
```
```powershell
C:\Users\User\.venvs\aiqalqon\Scripts\python.exe -m pip install -r requirements.txt
```

Quyidagi buyruqlarda `python` o'rniga `C:\Users\User\.venvs\aiqalqon\Scripts\python.exe` yoziladi.

## Tajribalarni takrorlash

| Buyruq | Vazifasi | Natija |
|---|---|---|
| `python experiments/run_experiments.py` | Barcha modellarni o'qitish (5 seed, CNN-LSTM 3 seed) | `results/runs/` |
| `python experiments/export_thresholds.py` | Avtoenkoder bo'sag'alarini saqlash | `models/thresholds.json` |
| `python experiments/summarize.py` | 4.5-4.11-jadvallar, 4.1 va 4.2-rasmlar | `results/tables.md` |
| `python experiments/run_replay.py` | Javob siyosati simulyatsiyasi (4.12-jadval) | `results/replay_tables.md` |
| `python experiments/benchmark.py` | Tezlik (4.13, 4.14-jadvallar) | `results/benchmark_all.md` |
| `python experiments/benchmark.py --threads 2` | Ikki yadroli serverni taqlid qilish | `results/benchmark_2t.md` |
| `python experiments/functional_test.py` | Funksional sinov (4.15-jadval) | `results/functional_test.md` |

## Dasturni ishlatish

```powershell
python -m aiqalqon replay --data data/KDDTest+.txt --out out/replay --seed 1
```
```powershell
python -m aiqalqon pcap --file out/functional_test.pcap --out out/pcap
```

Jonli rejim (Windows'da Npcap o'rnatilgan bo'lishi va administrator huquqi kerak):

```powershell
python -m aiqalqon live --iface "Ethernet"
```

Sukut bo'yicha dastur **sinov rejimida** ishlaydi: ekran buyruqlari `firewall_commands.log`
fayliga yoziladi, lekin bajarilmaydi. `--enforce` kaliti qoidalarni haqiqatan qo'llaydi.
Bu faqat sinov tarmog'ida ishlatilishi kerak.

## Namoyish paneli

Internetda: https://ai-himoya.streamlit.app

Mahalliy kompyuterda repozitoriy ildizidan (`idsmaster/`) ishga tushiriladi:

```powershell
C:\Users\User\.venvs\aiqalqon\Scripts\streamlit.exe run ai_qalqon/dashboard/app.py
```

Brauzerda http://localhost:8501 ochiladi. Panel sahifalari:

| Sahifa | Mazmuni |
|---|---|
| Bosh sahifa | Asosiy ko'rsatkichlar va tizim qanday ishlashi |
| Tarmoq hujumlarini aniqlash | KDDTest+ trafigi jonli o'ynatiladi: monitoring, hujumchilar, detektor sifati, hodisalar jurnali (CSV) |
| Veb-sayt himoyasi | Elektron kutubxona sayti, 4 xil hujum va Cloudflare qoidalari (sinov rejimi) |
| Model natijalari | Modellarni taqqoslash, yangi hujumlar, javob siyosatlari, tezlik |
| Qanday ishlaydi | Arxitektura, hujum sinflari, javob zinapoyasi, xavfsizlik choralari |

Sozlamalar o'zgarishi bilan kuzatuv avtomatik qayta boshlanadi. Panel TensorFlow'siz ishlaydi:
model chiqishlari `models/demo_scores_full.npz` faylida oldindan hisoblangan. Modellar qayta
o'qitilsa, faylni yangilang:

```powershell
python experiments/export_demo_scores.py
```

### Internetga joylash

**Streamlit Community Cloud (bepul):** share.streamlit.io -> **Create app** -> repozitoriy
`Sardorbekk/idsmaster`, branch `main`, **Main file path**: `ai_qalqon/dashboard/app.py`, Python 3.12.
Hozirgi manzil: https://ai-himoya.streamlit.app (`main` ga har bir push dan so'ng avtomatik yangilanadi).
Bog'liqliklar `ai_qalqon/dashboard/requirements.txt` dan, mavzu `.streamlit/config.toml` dan olinadi.

**Docker (istalgan server, Render, Railway, VPS):**

```powershell
docker build -t ai-qalqon .
```
```powershell
docker run -p 8501:8501 ai-qalqon
```

Konteyner `PORT` muhit o'zgaruvchisini hisobga oladi.
