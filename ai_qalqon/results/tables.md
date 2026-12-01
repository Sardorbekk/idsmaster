# AI-Qalqon: tajriba natijalari (haqiqiy o'lchovlar)

### 4.5-jadval. Modellarning binar baholash natijalari (KDDTest+, %)

| Model (ishga tushirishlar) | Aniqlik | Precision | Recall | F1 | FPR | ROC AUC |
|---|---|---|---|---|---|---|
| Logistik regressiya (1) | 78,34 | 92,41 | 67,48 | 78,00 | 7,32 | 0,930 |
| Qarorlar daraxti (5) | 78,01 ± 0,74 | 95,29 ± 0,54 | 64,56 ± 1,14 | 76,97 ± 0,90 | 4,21 ± 0,48 | 0,802 |
| Tasodifiy o'rmon (5) | 75,43 ± 0,26 | 96,70 ± 0,03 | 58,85 ± 0,47 | 73,17 ± 0,37 | 2,65 ± 0,03 | 0,960 |
| DNN (5) | 81,17 ± 1,01 | 95,87 ± 1,02 | 69,94 ± 1,51 | 80,87 ± 1,13 | 3,99 ± 1,04 | 0,915 |
| 1D-CNN (5) | 76,21 ± 0,33 | 94,63 ± 1,91 | 61,75 ± 1,61 | 74,70 ± 0,67 | 4,69 ± 1,82 | 0,943 |
| CNN-LSTM (3) | 77,34 ± 1,17 | 93,50 ± 2,02 | 64,73 ± 2,59 | 76,46 ± 1,54 | 6,00 ± 2,06 | 0,942 |
| Avtoenkoder (P99) | 74,01 ± 4,19 | 98,94 ± 0,22 | 54,94 ± 7,53 | 70,40 ± 6,08 | 0,79 ± 0,25 | 0,954 |
| Gibrid: DNN va avtoenkoder (P99) | 84,14 ± 1,83 | 95,99 ± 0,99 | 75,27 ± 2,73 | 84,36 ± 1,99 | 4,15 ± 0,95 | — |

### 4.6-jadval. Klassifikatorlarning besh sinfli natijalari: validatsiya va test (%)

| Model | Validatsiya, aniqlik | Validatsiya, macro-F1 | Test, aniqlik | Test, macro-F1 |
|---|---|---|---|---|
| Logistik regressiya | 98,84 | 80,70 | 75,48 | 54,63 |
| Qarorlar daraxti | 99,81 ± 0,01 | 91,10 ± 0,72 | 74,90 ± 0,66 | 53,25 ± 1,14 |
| Tasodifiy o'rmon | 99,87 ± 0,01 | 96,01 ± 0,36 | 74,43 ± 0,29 | 50,82 ± 0,89 |
| DNN | 99,72 ± 0,03 | 91,51 ± 0,49 | 79,30 ± 0,83 | 66,07 ± 1,18 |
| 1D-CNN | 99,45 ± 0,18 | 85,31 ± 2,92 | 74,37 ± 0,33 | 56,77 ± 2,14 |
| CNN-LSTM | 99,55 ± 0,02 | 89,48 ± 0,37 | 74,44 ± 1,90 | 56,04 ± 6,05 |

### 4.7-jadval. DNN ning chalkashlik matritsasi (KDDTest+, seed 42, yozuvlar soni)

| Haqiqiy sinf | Normal | DoS | Probe | R2L | U2R | Jami | Recall, % |
|---|---|---|---|---|---|---|---|
| Normal | 9 345 | 89 | 264 | 6 | 7 | 9 711 | 96,2 |
| DoS | 1 495 | 5 827 | 137 | 1 | 0 | 7 460 | 78,1 |
| Probe | 351 | 161 | 1 901 | 8 | 0 | 2 421 | 78,5 |
| R2L | 2 227 | 0 | 19 | 632 | 7 | 2 885 | 21,9 |
| U2R | 35 | 0 | 0 | 9 | 23 | 67 | 34,3 |

DNN sinflar bo'yicha (o'rtacha ± og'ish): DoS — precision 95,89 ± 0,21, recall 81,09 ± 1,87; Probe — precision 79,74 ± 4,19, recall 74,77 ± 3,68; R2L — precision 91,46 ± 5,97, recall 23,16 ± 2,33; U2R — precision 57,66 ± 3,52, recall 40,00 ± 3,40

DNN (seed 42) validatsiyada R2L: 197 / 199 to'g'ri aniqlangan.

### Ma'lum va yangi turdagi hujumlarni aniqlash darajasi, % (ma'lum: 9083, yangi: 3750 yozuv)

| Detektor | Ma'lum turlar | Yangi turlar |
|---|---|---|
| DNN | 82,7 ± 0,6 | 39,0 ± 5,1 |
| Tasodifiy o'rmon | 76,5 ± 0,4 | 16,0 ± 1,1 |
| Avtoenkoder (P99) | 60,6 ± 4,1 | 41,2 ± 16,6 |
| Gibrid (P99) | 83,1 ± 1,1 | 56,2 ± 7,5 |
| Gibrid (P90) | 95,3 ± 2,9 | 79,2 ± 2,0 |

### 4.8-jadval. Qiyin hujum turlari bo'yicha aniqlash darajasi, % (o'rtacha)

| Hujum turi | Sinf | Testdagi yozuvlar | O'quv qismida uchraydimi | DNN | Gibrid, P99 | Gibrid, P90 |
|---|---|---|---|---|---|---|
| guess_passwd | R2L | 1231 | Ha, 53 ta | 5,2 | 6,2 | 77,1 |
| processtable | DoS | 685 | Yo'q | 21,1 | 33,3 | 98,7 |
| apache2 | DoS | 737 | Yo'q | 46,9 | 77,9 | 99,7 |
| mscan | Probe | 996 | Yo'q | 61,6 | 90,8 | 99,9 |
| warezmaster | R2L | 944 | Ha, 20 ta | 63,7 | 65,9 | 87,8 |
| snmpguess | R2L | 331 | Yo'q | 0,4 | 0,4 | 2,6 |
| mailbomb | DoS | 293 | Yo'q | 0,0 | 0,0 | 13,4 |
| snmpgetattack | R2L | 178 | Yo'q | 0,0 | 0,0 | 9,7 |
| httptunnel | R2L | 133 | Yo'q | 12,8 | 41,8 | 95,0 |

### 4.9-jadval. Gibrid detektor natijalarining avtoenkoder bo'sag'asiga bog'liqligi (KDDTest+, binar, %)

| Bo'sag'a | Aniqlik | Precision | Recall | F1 | Yolg'on signallar (FPR) |
|---|---|---|---|---|---|
| Avtoenkodersiz (faqat DNN) | 81,17 ± 1,01 | 95,87 ± 1,02 | 69,94 ± 1,51 | 80,87 ± 1,13 | 3,99 ± 1,04 |
| P99,5 | 83,22 ± 1,49 | 95,94 ± 1,01 | 73,63 ± 2,02 | 83,31 ± 1,60 | 4,11 ± 0,97 |
| P99 (asosiy) | 84,14 ± 1,83 | 95,99 ± 0,99 | 75,27 ± 2,73 | 84,36 ± 1,99 | 4,15 ± 0,95 |
| P97,5 | 84,57 ± 2,26 | 95,96 ± 0,95 | 76,09 ± 3,63 | 84,85 ± 2,46 | 4,22 ± 0,92 |
| P95 | 85,93 ± 0,74 | 95,29 ± 1,55 | 79,25 ± 2,58 | 86,49 ± 0,95 | 5,24 ± 2,00 |
| P90 | 90,24 ± 0,81 | 92,16 ± 0,34 | 90,56 ± 1,52 | 91,35 ± 0,79 | 10,19 ± 0,52 |
| Validatsiyada F1 bo'yicha tanlangan | 81,87 ± 0,90 |  |  |  | 4,01 ± 1,02 |

### 4.10-jadval. Sinflarni balanslashning DNN natijalariga ta'siri (KDDTest+, %)

| Ko'rsatkich | Balanslashsiz | Balanslash bilan |
|---|---|---|
| Macro-F1 (5 sinf) | 63,27 ± 1,71 | 66,07 ± 1,18 |
| R2L sinfi bo'yicha recall | 17,88 ± 1,35 | 23,16 ± 2,33 |
| U2R sinfi bo'yicha recall | 27,76 ± 3,59 | 40,00 ± 3,40 |
| U2R sinfi bo'yicha precision | 74,99 ± 1,73 | 57,66 ± 3,52 |
| Binar aniqlik | 80,20 ± 1,20 | 81,17 ± 1,01 |
| Yolg'on signallar (FPR) | 3,92 ± 0,59 | 3,99 ± 1,04 |

### 4.11-jadval. To'liq va sarlavha belgilar to'plamlaridagi natijalar (KDDTest+)

| Ko'rsatkich | To'liq to'plam, 121 belgi | Sarlavha to'plami, 109 belgi |
|---|---|---|
| DNN, binar aniqlik, % | 81,17 ± 1,01 | 81,91 ± 0,98 |
| DNN, macro-F1, % | 66,07 ± 1,18 | 64,24 ± 1,10 |
| DNN, U2R bo'yicha recall, % | 40,00 ± 3,40 | 26,87 ± 2,36 |
| DNN, R2L bo'yicha recall, % | 23,16 ± 2,33 | 23,59 ± 1,09 |
| Gibrid (P99), binar aniqlik, % | 84,14 ± 1,83 | 85,01 ± 1,11 |
| Gibrid (P99), yolg'on signallar, % | 4,15 ± 0,95 | 6,17 ± 1,83 |
| Avtoenkoder, ROC AUC | 0,954 ± 0,002 | 0,943 ± 0,011 |

4.2-rasm: DNN (seed 42) 25 epoxa o'qitildi, eng yaxshi validatsiya xatosi 20-epoxada. Validatsiya aniqligi 99,70%, test aniqligi 78,64%. Eng uzoq o'qitish: seed 43, 31 epoxa, test aniqligi 80,1%. Barcha seedlar epoxalari: {42: 25, 43: 31, 44: 21, 45: 27, 46: 15}.

O'qitish vaqti, soniya: {'dnn': '24,8 ± 6,3', 'cnn': '47,3 ± 16,6', 'cnn_lstm': '186,4 ± 26,0', 'autoencoder': '17,2 ± 0,7', 'rf': '1,8 ± 0,0'}
