# Dissertatsiyaga kiritiladigan o'zgarishlar

“AI-Qalqon” dasturi dissertatsiyadagi tavsif bo'yicha yaratildi va barcha tajribalar haqiqatan o'tkazildi.
Quyida dissertatsiyadagi har bir raqam haqiqiy natija bilan solishtirilgan.

**Umumiy xulosa.** Dissertatsiyaning mantiqi, F1–F4 farazlar va asosiy xulosalar tasdiqlandi.
Ma'lumotlar to'plami haqidagi barcha faktlar (3.3, 3.6, 3.7-jadvallar) aniq to'g'ri.
Lekin tajriba natijalarining deyarli barcha raqamlari biroz boshqacha.
**To'rtta joyda esa matnning o'zi o'zgarishi kerak**, chunki haqiqiy natija boshqa narsani ko'rsatdi (pastda ⚠ belgisi bilan).

Belgilar:
- **Hozir** — dissertatsiyadagi matn;
- **Kerak** — haqiqiy natija;
- ✓ — o'zgartirish shart emas.

---

## ⚠ Matni o'zgarishi kerak bo'lgan to'rtta joy

1. **4.4-bo'lim, 4.9-jadvaldan keyingi gap (validatsiyada tanlangan bo'sag'a).**
   - Hozir: “Validatsiya qismida F1 ni maksimallashtirish orqali tanlangan bo'sag'a ham shu sohaga tushadi: testda aniqlik 89,31 ± 1,82 foiz, yolg'on signallar 9,72 ± 1,14 foiz.”
   - Haqiqatda: bunday bo'sag'a testda 81,87 ± 0,90 foiz aniqlik va 4,01 ± 1,02 foiz yolg'on signal beradi. Ya'ni avtoenkoder deyarli o'chib qoladi.
   - Kerak: “Validatsiya qismida F1 ni maksimallashtirish orqali tanlangan bo'sag'a esa juda yuqori bo'lib chiqadi: testda aniqlik 81,87 ± 0,90 foiz, yolg'on signallar 4,01 ± 1,02 foiz, ya'ni natija faqat DNN nikidan deyarli farq qilmaydi. Sababi — validatsiyadagi hujumlarning deyarli barchasini DNN o'zi aniqlaydi va avtoenkoder signallari u yerda faqat yolg'on signal qo'shadi. Bu validatsiya qismi yangi hujumlarga umumlashishni o'lchay olmasligining yana bir dalilidir.”
   - Izoh: yangi natija dissertatsiya g'oyasini (3.3.3-bo'lim) hatto kuchliroq tasdiqlaydi.

2. **4.4-bo'lim, 4.2-rasmdan keyingi gap (eng uzoq o'qitish).**
   - Hozir: “besh marta o'qitishdan eng uzoq davom etgani (40 epoxa) validatsiyada eng past xatoga erishgan, testda esa eng past aniqlikni (78,5 foiz) bergan.”
   - Haqiqatda: eng uzoq o'qitish (seed 43, 31 epoxa) testda eng **yuqori** aniqlikni berdi (80,1 foiz). Hech qaysi model 40 epoxagacha bormadi.
   - Kerak: bu gapni **o'chirish**. Undan oldingi xulosa (validatsiya 99,70 foiz, test 78,64 foiz) o'z kuchida qoladi.

3. **4.4-bo'lim, funksional sinov (4.15-jadval va undan keyingi matn).**
   - Hozir: “Manba tekshiruvisiz bu sakkizta qonuniy mijozdan beshtasining bloklanishiga olib keldi.”
   - Haqiqatda: manba tekshiruvisiz qonuniy mijozlarning **hech biri bloklanmadi, lekin 8 tasining hammasi trafik cheklash ostiga tushdi**. Manba tekshiruvi bilan birortasi ham cheklanmadi.
   - Kerak: “Manba tekshiruvisiz bu sakkizta qonuniy mijozning barchasi trafik cheklash ostiga tushdi. Aynan shu kuzatuv asosida javob siyosatiga manba javobgarligini tekshirish kiritildi (3.5.1-bo'lim); undan so'ng qonuniy mijozlarga hech qanday chora qo'llanmadi, faqat ikki hujum manbasi bloklandi.”
   - Xulosa o'zgarmaydi: manba tekshiruvi kerak.

4. **4.4-bo'lim, jonli rejim (“Jonli tutib olish rejimi mahalliy (loopback) interfeysda qo'shimcha tekshirildi ...”).**
   - Jonli rejim dasturda bor, lekin **sinovdan o'tkazilmadi**. Windows'da buning uchun Npcap drayveri kerak va u kompyuteringizda o'rnatilmagan.
   - Ikki yo'l bor:
     - (a) Npcap'ni o'rnatasiz (npcap.com, bepul) va men sinovni o'tkazaman;
     - (b) bu gapni o'chirasiz, 5.1-jadvaldagi “Sinov” qatoriga esa “jonli rejim sinalmagan” deb yozasiz.

---

## Kirish

**1.4-bo'lim (texnologiyalar).**
- Hozir: “Python 3.13” → Kerak: **Python 3.12**
- TensorFlow 2.21, Keras 3.15, scikit-learn 1.9, Scapy 2.8 ✓
- Hozir: “javob choralarini qo'llash uchun Linux yadrosining nftables tarmoqlararo ekrani”
  → Kerak: “javob choralarini qo'llash uchun Linux tizimida nftables (yoki iptables), Windows tizimida Windows Firewall (netsh) tarmoqlararo ekrani”
- Hozir: “grafik protsessorsiz ikki yadroli virtual serverda o'tkazildi”
  → Kerak: “grafik protsessordan foydalanmasdan, Intel Core i9-14900KF protsessorli shaxsiy kompyuterda o'tkazildi; tezlik o'lchovlari qo'shimcha ravishda ikki hisoblash oqimi bilan cheklangan holda takrorlandi”

**1.5-bo'lim (ilmiy yangilik).**
- 1-band: “40,0 foizdan 54,0 foizga” → **“39,0 foizdan 56,2 foizga”**; “4,43 foizdan 4,59 foizga” → **“3,99 foizdan 4,15 foizga”**
- 2-band: “58,5 foizdan 1,82 foizga” → **“54,9 foizdan 1,62 foizga”**
- 3-band ✓. Validatsiyada eng yaxshi Tasodifiy o'rmon (macro-F1 96,01) testda eng yomon natija berdi (50,82; yangi turlarni atigi 16,0 foiz aniqlaydi).
- 4-band ✓. Sarlavha belgilarida U2R recall 40,00 dan 26,87 foizga tushdi.

**1.6-bo'lim.** Rasmlar soni o'zgarsa yangilang. Yangi ixtiyoriy rasm ham tayyorlandi: “4.3-rasm. Javob siyosati variantlari” (`results/figures/4.3_javob_siyosati.png`).

**Annotatsiya (3 tilda).** “grafik protsessorsiz serverda” → “grafik protsessorsiz kompyuterda”. Qolgan sifat xulosalari ✓.

---

## III bob

- **3.3, 3.6, 3.7-jadvallar va 3.2.1–3.3.2-bo'limlardagi barcha raqamlar ✓.** Tekshirildi: sinflar taqsimoti, 17 ta yangi tur va 3 750 yozuv, 100 778 / 25 195 bo'linish, 105 940 balanslangan yozuv, 121 va 109 belgi, parametrlar soni 73 861 / 13 925 / 39 685 / 20 937.
- **3.5.2-bo'lim.** Oxiriga qo'shing: “Windows tizimida bloklash Windows Firewall qoidasi (netsh advfirewall) orqali qo'llanadi; u trafik tezligini cheklashni qo'llab-quvvatlamaydi, shu sababli Windows'da cheklash chorasi faqat ogohlantirish sifatida qayd etiladi.”
- **3.5.3-bo'lim, JSON jurnal yozuvi namunasi.** Quyidagi haqiqiy yozuv bilan almashtiring:

```
{"ts": "2026-11-27T10:11:39.536Z", "src_ip": "198.18.4.77", "dst_ip": "10.20.0.25", "dst_port": 0, "protocol": "tcp", "service": "ftp_data", "label": "R2L", "severity": "high", "detector": "classifier", "confidence": 1.0, "p_attack": 1.0, "anomaly_ratio": 0.102, "action": "rate_limit", "score": 1.0, "ttl": 600, "commands": ["nft add element inet aiqalqon ratelimit { 198.18.4.77 timeout 600s }"]}
```

  Simulyatsiyada hujumchilarga sinov uchun ajratilgan 198.18.0.0/15 oralig'idagi manzillar beriladi. Matnda 203.0.113.10 misol sifatida qolishi mumkin.

---

## IV bob

### 4.1-bo'lim
- “to'qqizta fayl, taxminan 1 160 satr kod va sakkizta skript (taxminan 950 satr)” → **“to'qqizta modul (taxminan 1 030 satr kod) va oltita tajriba skripti (taxminan 820 satr)”**. Qo'shimcha: namoyish paneli `app.py` (150 satr).
- Loyiha tuzilishi ✓. 4.1, 4.2, 4.3-jadvallar ✓.
- **Ishga tushirish namunasi** (haqiqiy chiqish):

```
$ python -m aiqalqon replay --data data/KDDTest+.txt --out out/replay --seed 1
Qayta ishlangan oqimlar: 22544; vaqt: 1.03 s; tezlik: 21839 oqim/s
  action:alert: 375
  action:block: 182
  action:dropped: 10309
  action:pass: 11062
  action:rate_limit: 616
  label:Anomaly: 126
  label:DoS: 142
  label:Probe: 346
  label:R2L: 527
  label:U2R: 32
Jurnal: out/replay/alerts.jsonl
```

- Undan keyingi paragraf: “22 544 ta oqimdan **11 062** tasi o'tkazilgan, **182** marta manba bloklangan, **616** marta trafik cheklangan, **375** ta holatda faqat ogohlantirish yozilgan. **10 309** ta oqim avvalroq bloklangan manbalardan kelgani uchun tashlab yuborilgan. Yorliqlar bo'yicha sonlar jurnalga yozilgan **1 173** ta hodisaga tegishli.”

### 4.2-bo'lim, 4.4-jadval (muhit)

| Komponent | Versiya yoki tavsif |
|---|---|
| Operatsion tizim | Windows 11 Pro |
| Python | 3.12 |
| TensorFlow, Keras | 2.21 (protsessor uchun), 3.15 |
| scikit-learn | 1.9 |
| NumPy, pandas | 2.5, 3.1 |
| Scapy | 2.8 |
| Protsessor | Intel Core i9-14900KF (24 yadro, 32 oqim) |
| Operativ xotira | 64 GB |
| Grafik protsessor | Ishlatilmagan |

- 4.4-jadvaldan keyingi paragraf: “ikki yadroli virtual serverda bajarildi” → “grafik protsessordan foydalanilmadi; tezlik o'lchovlari ikki hisoblash oqimi bilan cheklangan holda ham takrorlandi (4.13-jadval)”.

### 4.3-bo'lim

**4.5-jadval (binar, KDDTest+, %).**

| Model | Aniqlik | Precision | Recall | F1 | FPR | ROC AUC |
|---|---|---|---|---|---|---|
| Logistik regressiya | 78,34 | 92,41 | 67,48 | 78,00 | 7,32 | 0,930 |
| Qarorlar daraxti | 78,01 ± 0,74 | 95,29 ± 0,54 | 64,56 ± 1,14 | 76,97 ± 0,90 | 4,21 ± 0,48 | 0,802 |
| Tasodifiy o'rmon | 75,43 ± 0,26 | 96,70 ± 0,03 | 58,85 ± 0,47 | 73,17 ± 0,37 | 2,65 ± 0,03 | 0,960 |
| DNN | 81,17 ± 1,01 | 95,87 ± 1,02 | 69,94 ± 1,51 | 80,87 ± 1,13 | 3,99 ± 1,04 | 0,915 |
| 1D-CNN | 76,21 ± 0,33 | 94,63 ± 1,91 | 61,75 ± 1,61 | 74,70 ± 0,67 | 4,69 ± 1,82 | 0,943 |
| CNN-LSTM | 77,34 ± 1,17 | 93,50 ± 2,02 | 64,73 ± 2,59 | 76,46 ± 1,54 | 6,00 ± 2,06 | 0,942 |
| Avtoenkoder (P99) | 74,01 ± 4,19 | 98,94 ± 0,22 | 54,94 ± 7,53 | 70,40 ± 6,08 | 0,79 ± 0,25 | 0,954 |
| Gibrid: DNN va avtoenkoder (P99) | 84,14 ± 1,83 | 95,99 ± 0,99 | 75,27 ± 2,73 | 84,36 ± 1,99 | 4,15 ± 0,95 | — |

**4.6-jadval (besh sinf, %).**

| Model | Validatsiya, aniqlik | Validatsiya, macro-F1 | Test, aniqlik | Test, macro-F1 |
|---|---|---|---|---|
| Logistik regressiya | 98,84 | 80,70 | 75,48 | 54,63 |
| Qarorlar daraxti | 99,81 ± 0,01 | 91,10 ± 0,72 | 74,90 ± 0,66 | 53,25 ± 1,14 |
| Tasodifiy o'rmon | 99,87 ± 0,01 | 96,01 ± 0,36 | 74,43 ± 0,29 | 50,82 ± 0,89 |
| DNN | 99,72 ± 0,03 | 91,51 ± 0,49 | 79,30 ± 0,83 | 66,07 ± 1,18 |
| 1D-CNN | 99,45 ± 0,18 | 85,31 ± 2,92 | 74,37 ± 0,33 | 56,77 ± 2,14 |
| CNN-LSTM | 99,55 ± 0,02 | 89,48 ± 0,37 | 74,44 ± 1,90 | 56,04 ± 6,05 |

**4.6-jadvaldan keyingi matn:**
- “(91,59 foiz; CNN-LSTM — 88,21, 1D-CNN — 87,70 foiz)” → **“(91,51 foiz; CNN-LSTM — 89,48, 1D-CNN — 85,31 foiz)”**. DNN tanlovi ✓.
- “testda esa 75–81 foiz” → **“testda esa 74–79 foiz”**.
- “(macro-F1 95,73 foiz) ... (49,74 foiz)” → **“(96,01 foiz) ... (50,82 foiz)”**.
- ROC AUC: “Tasodifiy o'rmon va avtoenkoder ... (0,96)” → **“(0,960 va 0,954)”**.
- “aniqlikni 80,96 foizdan 83,44 foizga, F1 ni 80,69 foizdan 83,60 foizga” → **“aniqlikni 81,17 foizdan 84,14 foizga, F1 ni 80,87 foizdan 84,36 foizga”**.

**4.7-jadval (DNN, seed 42).**

| Haqiqiy sinf | Normal | DoS | Probe | R2L | U2R | Jami | Recall, % |
|---|---|---|---|---|---|---|---|
| Normal | 9 345 | 89 | 264 | 6 | 7 | 9 711 | 96,2 |
| DoS | 1 495 | 5 827 | 137 | 1 | 0 | 7 460 | 78,1 |
| Probe | 351 | 161 | 1 901 | 8 | 0 | 2 421 | 78,5 |
| R2L | 2 227 | 0 | 19 | 632 | 7 | 2 885 | 21,9 |
| U2R | 35 | 0 | 0 | 9 | 23 | 67 | 34,3 |

**4.7-jadvaldan keyingi matn:**
- O'tkazib yuborilgan hujumlar: “R2L 2 185 (75,7%), DoS 1 069 (14,3%), Probe 329 (13,6%), U2R 28 (41,8%)” → **“R2L 2 227 (77,2%), DoS 1 495 (20,0%), Probe 351 (14,5%), U2R 35 (52,2%)”**.
- “R2L yozuvlaridan birortasi ham DoS deb topilmagan” ✓.
- “normal oqimlarning Probe deb topilishi (440 ta, ... 4,5 foizi)” → **“(264 ta, ... 2,7 foizi)”**.
- Sinflar bo'yicha o'rtacha: **DoS** — precision 95,89 ± 0,21, recall 81,09 ± 1,87; **Probe** — 79,74 ± 4,19 va 74,77 ± 3,68; **R2L** — 91,46 ± 5,97 va 23,16 ± 2,33; **U2R** — 57,66 ± 3,52 va 40,00 ± 3,40.
- “199 ta R2L yozuvidan 193 tasini” → **“199 tadan 197 tasini”**.

### 4.4-bo'lim

**Ma'lum va yangi turlar (4.1-rasm; yangi rasm: `results/figures/4.1_malum_va_yangi.png`).**

| Detektor | Ma'lum turlar, % | Yangi turlar, % |
|---|---|---|
| DNN | 82,7 ± 0,6 | 39,0 ± 5,1 |
| Tasodifiy o'rmon | 76,5 ± 0,4 | 16,0 ± 1,1 |
| Avtoenkoder (P99) | 60,6 ± 4,1 | 41,2 ± 16,6 |
| Gibrid (P99) | 83,1 ± 1,1 | 56,2 ± 7,5 |
| Gibrid (P90) | 95,3 ± 2,9 | 79,2 ± 2,0 |

- Matn: “yangi turlarni aniqlashni 14 foiz punktga oshiradi” → **“17,2 foiz punktga (39,0 dan 56,2 foizga)”**.
- “4,43 foizdan 4,59 foizga — 0,16 foiz punktga” → **“3,99 foizdan 4,15 foizga — 0,16 foiz punktga”**.

**4.8-jadval.**

| Hujum turi | Sinf | Testdagi yozuvlar | O'quv qismida uchraydimi | DNN | Gibrid, P99 | Gibrid, P90 |
|---|---|---|---|---|---|---|
| guess_passwd | R2L | 1 231 | Ha, 53 ta | 5,2 | 6,2 | 77,1 |
| processtable | DoS | 685 | Yo'q | 21,1 | 33,3 | 98,7 |
| apache2 | DoS | 737 | Yo'q | 46,9 | 77,9 | 99,7 |
| mscan | Probe | 996 | Yo'q | 61,6 | 90,8 | 99,9 |
| warezmaster | R2L | 944 | Ha, 20 ta | 63,7 | 65,9 | 87,8 |
| snmpguess | R2L | 331 | Yo'q | 0,4 | 0,4 | 2,6 |
| mailbomb | DoS | 293 | Yo'q | 0,0 | 0,0 | 13,4 |
| snmpgetattack | R2L | 178 | Yo'q | 0,0 | 0,0 | 9,7 |
| httptunnel | R2L | 133 | Yo'q | 12,8 | 41,8 | 95,0 |

- Uch guruh haqidagi matn ✓. Faqat processtable endi P99 da ham qisman aniqlanadi (33,3%).

**4.9-jadval.**

| Bo'sag'a | Aniqlik | Precision | Recall | F1 | FPR |
|---|---|---|---|---|---|
| Avtoenkodersiz (faqat DNN) | 81,17 ± 1,01 | 95,87 ± 1,02 | 69,94 ± 1,51 | 80,87 ± 1,13 | 3,99 ± 1,04 |
| P99,5 | 83,22 ± 1,49 | 95,94 ± 1,01 | 73,63 ± 2,02 | 83,31 ± 1,60 | 4,11 ± 0,97 |
| P99 (asosiy) | 84,14 ± 1,83 | 95,99 ± 0,99 | 75,27 ± 2,73 | 84,36 ± 1,99 | 4,15 ± 0,95 |
| P97,5 | 84,57 ± 2,26 | 95,96 ± 0,95 | 76,09 ± 3,63 | 84,85 ± 2,46 | 4,22 ± 0,92 |
| P95 | 85,93 ± 0,74 | 95,29 ± 1,55 | 79,25 ± 2,58 | 86,49 ± 0,95 | 5,24 ± 2,00 |
| P90 | 90,24 ± 0,81 | 92,16 ± 0,34 | 90,56 ± 1,52 | 91,35 ± 0,79 | 10,19 ± 0,52 |

- Matn: “aniqlikni 2,5 foiz punktga, recall ni 4,5 foiz punktga” → **“3,0 ... 5,3 foiz punktga”**; “P90 ... 90,1 foizga” → **“90,2 foizga”**; validatsiya bo'sag'asi haqidagi gap → yuqoridagi ⚠1.

**4.10-jadval.**

| Ko'rsatkich | Balanslashsiz | Balanslash bilan |
|---|---|---|
| Macro-F1 (5 sinf) | 63,27 ± 1,71 | 66,07 ± 1,18 |
| R2L recall | 17,88 ± 1,35 | 23,16 ± 2,33 |
| U2R recall | 27,76 ± 3,59 | 40,00 ± 3,40 |
| U2R precision | 74,99 ± 1,73 | 57,66 ± 3,52 |
| Binar aniqlik | 80,20 ± 1,20 | 81,17 ± 1,01 |
| Yolg'on signallar (FPR) | 3,92 ± 0,59 | 3,99 ± 1,04 |

- Matn: “U2R ... 12,5 foiz punktga, R2L ... 3,5 foiz punktga” → **“12,2 ... 5,3 foiz punktga”**.
- “Buning bahosi — yolg'on signallarning ko'payishi va U2R precision ning pasayishi” → **“Buning bahosi — U2R precision ning pasayishi; yolg'on signallar deyarli o'zgarmaydi (3,92 dan 3,99 foizga)”**.

**4.11-jadval.**

| Ko'rsatkich | To'liq, 121 belgi | Sarlavha, 109 belgi |
|---|---|---|
| DNN, binar aniqlik, % | 81,17 ± 1,01 | 81,91 ± 0,98 |
| DNN, macro-F1, % | 66,07 ± 1,18 | 64,24 ± 1,10 |
| DNN, U2R recall, % | 40,00 ± 3,40 | 26,87 ± 2,36 |
| DNN, R2L recall, % | 23,16 ± 2,33 | 23,59 ± 1,09 |
| Gibrid (P99), binar aniqlik, % | 84,14 ± 1,83 | 85,01 ± 1,11 |
| Gibrid (P99), yolg'on signallar, % | 4,15 ± 0,95 | 6,17 ± 1,83 |
| Avtoenkoder, ROC AUC | 0,954 ± 0,002 | 0,943 ± 0,011 |

- Matn: “U2R ... 14,6 foiz punktga kamayadi” → **“13,1 foiz punktga”**. Qolgani ✓.

**4.2-rasm** (yangi rasm: `results/figures/4.2_dnn_oqitish.png`).
- “to'qqizinchi epoxadan keyin” → **“20-epoxadan keyin”**.
- “99,71 foiz ... 79,56 foiz” → **“99,70 foiz ... 78,64 foiz”**.
- Eng uzoq o'qitish haqidagi gap → ⚠2.

**4.12-jadval (javob siyosati, jadal ssenariy, 50 simulyatsiya).**

| Variant | To'xtatilgan hujum oqimlari | DoS | Probe | R2L | U2R | Xato bloklangan qonuniy xostlar | Tashlab yuborilgan qonuniy oqimlar |
|---|---|---|---|---|---|---|---|
| Birinchi signalda bloklash | 94,7 ± 0,7 | 100,0 | 99,9 | 77,1 | 83,4 | 54,94 ± 7,16 | 19,76 ± 3,74 |
| Bloklash chegarasi 2 | 87,3 ± 0,9 | 99,8 | 98,6 | 45,9 | 71,4 | 11,62 ± 4,18 | 3,36 ± 1,23 |
| Bloklash chegarasi 3 (sukut) | 82,2 ± 0,8 | 99,5 | 97,4 | 25,5 | 39,9 | 1,62 ± 0,96 | 0,43 ± 0,26 |
| Bloklash chegarasi 5 | 76,8 ± 0,4 | 99,0 | 95,1 | 5,4 | 14,9 | 0,02 ± 0,06 | 0,01 ± 0,02 |
| Chegara 3, avtoenkoder bo'sag'asi P90 | 88,0 ± 1,0 | 99,5 | 97,5 | 51,3 | 43,6 | 2,35 ± 0,86 | 0,63 ± 0,23 |
| Chegara 3, faqat DNN | 82,0 ± 0,8 | 99,5 | 97,4 | 24,9 | 39,6 | 1,62 ± 0,96 | 0,43 ± 0,26 |

**4.12-jadvaldan keyingi to'rt xulosa:**
- 1-xulosa: “58,5 ... 1,82 foizga, ya'ni 32 baravar” → **“54,9 ... 1,62 foizga, ya'ni 34 baravar”**; “92,1 foizdan 80,4 foizga” → **“94,7 foizdan 82,2 foizga”**; “o'rtacha 3,5 ta oqimdan so'ng” ✓ (haqiqiy: DoS — 3,4, Probe — 3,5).
- 2-xulosa: “19,4 va 24,6 foizi” → **“25,5 va 39,9 foizi”**.
- 3-xulosa: “19,4 foizdan 41,6 foizga ... 1,82 foizdan 2,52 foizgacha” → **“25,5 foizdan 51,3 foizga ... 1,62 foizdan 2,35 foizgacha”**; “2,5 foiz xato bloklashga” → **“2,4 foiz”**.
- 4-xulosa (sust ssenariy): “75,0 ± 0,4 ... DoS — 97,8, Probe — 89,2, R2L — 5,7” → **“76,6 ± 0,4 ... DoS — 98,4, Probe — 92,2, R2L — 8,5”**.

**4.13-jadval (ikki hisoblash oqimi bilan cheklangan holda).**

| Model | Parametrlar | Bitta oqim alohida, ms | 256 talik to'plamda bitta oqimga, ms | O'tkazuvchanlik, oqim/s |
|---|---|---|---|---|
| DNN | 73 861 | 0,20 | 0,0021 | 486 785 |
| 1D-CNN | 13 925 | 0,33 | 0,0083 | 119 996 |
| CNN-LSTM | 39 685 | 0,65 | 0,0313 | 31 971 |
| Avtoenkoder | 20 937 | 0,21 | 0,0013 | 782 635 |

- Matn: “1D-CNN dan 4,7 baravar, CNN-LSTM dan 12 baravar tez” → **“4,1 baravar ... 15 baravar tez”**.
- Barcha yadrolardagi natijalar: `results/benchmark_all.md` (DNN 418 369, 1D-CNN 192 106, CNN-LSTM 41 695 oqim/s).

**4.14-jadval.**

| To'plam hajmi, oqim | Bitta oqimga vaqt, ms | O'tkazuvchanlik, oqim/s |
|---|---|---|
| 1 | 1,548 | 646 |
| 32 | 0,053 | 18 750 |
| 256 | 0,0096 | 103 998 |
| 1 024 | 0,0053 | 188 301 |

**4.14-jadvaldan keyingi matn:**
- “taxminan 6 millisoniya: tayyorlash 1,4 ms, ikki model 1,9 ms, qaror 0,4 ms” → **“taxminan 2,5 millisoniya: tayyorlash 1,2 ms, ikki model 0,6 ms, qaror 0,1 ms”**.
- “22 544 ta oqimi 1,20 soniyada” → **“1,03 soniyada”**.
- “1 894 ta oqimni ... 143 ms ... 1,9 ms ga ... 23 baravar” → **“predict() orqali ikki model 256 talik to'plamga 72 ms sarflagan; graf ko'rinishida chaqirishga o'tish bu vaqtni 0,65 ms ga tushirdi, ya'ni 111 baravar tezlashtirdi”**.

**Funksional sinov (4.15-jadval).**
- Fayl **1 320** paketdan iborat (dissertatsiyada 1 413). Sensor **840** ta yozuv hosil qildi: **40 ta SF, 600 ta S0, 200 ta REJ**. “uchta SYN manba porti takrorlangani uchun” degan izohni o'chiring.

| Trafik | Yozuvlar | Model qarori | Javob: manba tekshiruvisiz | Javob: manba tekshiruvi bilan |
|---|---|---|---|---|
| SYN flood manbasi | 600 | 591 ta DoS, 6 ta Anomaliya, 3 ta Normal | 9 ta oqimdan so'ng bloklangan | 9 ta oqimdan so'ng bloklangan |
| Skanerlovchi manba | 200 | 200 ta Probe | 3 ta oqimdan so'ng bloklangan | 3 ta oqimdan so'ng bloklangan |
| Qonuniy mijozlar, hujumgacha | 16 | 16 ta Normal | Chora yo'q | Chora yo'q |
| Qonuniy mijozlar, hujum paytida va undan keyin | 24 | 16 ta Probe, 6 ta Normal, 2 ta Anomaliya | 8 mijozning barchasi cheklangan, hech biri bloklanmagan | Hech qanday chora yo'q; 18 ta ogohlantirish |

- Keyingi matn → ⚠3 va ⚠4.

### 4.5-bo'lim
- **4.16-jadval:**
  - “Ushbu ish: DNN 80,96 ± 1,40 / 78,88 ± 1,41” → **“81,17 ± 1,01 / 79,30 ± 0,83”**;
  - gibrid P99 → **84,14 ± 1,83**; gibrid P90 → **90,24 ± 0,81**;
  - jadvaldan keyingi xulosa ✓.
- **4.17-jadval:** “testdagi yangi turlarning 54 foizi” → **“56 foizi”**.
- **IV bob xulosasi:**
  - F1: “82,3 ... 40,0 ... 99,75 ... 78,88” → **“82,7 ... 39,0 ... 99,72 ... 79,30”**;
  - F2: “54,0 ... 80,96 → 83,44 ... 4,43 → 4,59 ... 90,11 ... 10,10” → **“56,2 ... 81,17 → 84,14 ... 3,99 → 4,15 ... 90,24 ... 10,19”**;
  - F3: “58,5 → 1,82 ... 80,4 ... 99,3 va 96,4 ... 19,4 va 24,6” → **“54,9 → 1,62 ... 82,2 ... 99,5 va 97,4 ... 25,5 va 39,9”**;
  - F4: “ikki yadroli serverda soniyasiga 43 mingdan ortiq” → **“ikki hisoblash oqimi bilan cheklanganda soniyasiga 100 mingdan ortiq”**.

---

## V bob

- **5.1-bo'lim:**
  - “80,96 ± 1,40 ... 65,28 ± 1,28” → **“81,17 ± 1,01 ... 66,07 ± 1,18”**;
  - “4,7 va 12 baravar sekin” → **“4,1 va 15 baravar sekin”**;
  - “82,3 ... 40,0 ... 54,0 ... 83,44” → **“82,7 ... 39,0 ... 56,2 ... 84,14”**;
  - “58,5 ... 1,82 ... 80,4” → **“54,9 ... 1,62 ... 82,2”**;
  - “43 mingdan ortiq” → **“100 mingdan ortiq”**.
- **5.1-jadval:**
  - “R2L hujumlarining 26 foizigina” ✓ (gibrid: 26,9%);
  - “xato bloklash 1,82 foiz” → **“1,62 foiz”**;
  - “Grafik protsessorsiz soniyasiga 43 ming oqim” → **“100 ming oqim”**;
  - “Sinov” qatori → ⚠4.
- **5.1 tavsiyalar** ✓ (bloklash chegarasini 3 dan past qo'ymaslik — natijalar tasdiqlaydi).

## Ilovalar
- **1–4-ilovalar:** kod dasturdagi bilan bir xil ✓.
- **5-ilova:** Windows uchun buyruqlar README.md da. Linux buyruqlari ham ✓ ishlaydi.

---

## Fayllar

| Nima | Qayerda |
|---|---|
| Barcha jadvallar | `results/tables.md`, `results/replay_tables.md`, `results/benchmark_2t.md`, `results/functional_test.md` |
| Rasmlar (o'zbekcha) | `results/figures/` (4.1, 4.2, 4.3) |
| Dastur kodi | `aiqalqon/`, `experiments/`, `app.py` |
| Ishga tushirish yo'riqnomasi | `README.md` |
