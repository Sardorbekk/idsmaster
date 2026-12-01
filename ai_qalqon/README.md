# AI-Qalqon

Sun'iy intellekt asosida tarmoq hujumlarini aniqlaydigan va avtomatik bartaraf etadigan tizim.
Gibrid detektor: besh sinfli DNN klassifikator va faqat normal trafikda o'qitilgan avtoenkoder.
Javob siyosati signallarni manba manzili bo'yicha jamlaydi, trafikni cheklaydi va manbani muddatli bloklaydi.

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
├── app.py               # namoyish paneli (Streamlit)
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

```powershell
C:\Users\User\.venvs\aiqalqon\Scripts\streamlit.exe run app.py
```

Brauzerda http://localhost:8501 ochiladi. **Boshlash** tugmasini bosing. Test trafigi "jonli"
o'ynatiladi, hujumchilar bloklanadi, har bir hodisa jurnalda ko'rinadi.
