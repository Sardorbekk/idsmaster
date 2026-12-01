
### 4.13-jadval. Modellarning hisoblash tezligi (grafik protsessorsiz, 32 ta oqim)

| Model | Parametrlar | Bitta oqim alohida, ms | 256 talik to'plamda bitta oqimga, ms | O'tkazuvchanlik, oqim/s |
|---|---|---|---|---|
| DNN | 73 861 | 0,24 | 0,0024 | 418 369 |
| 1D-CNN | 13 925 | 0,59 | 0,0052 | 192 106 |
| CNN-LSTM | 39 685 | 0,73 | 0,0240 | 41 695 |
| Avtoenkoder | 20 937 | 0,24 | 0,0013 | 771 549 |

### 4.14-jadval. To'liq konveyer tezligining to'plam hajmiga bog'liqligi (32 ta oqim)

| To'plam hajmi, oqim | Bitta oqimga vaqt, ms | O'tkazuvchanlik, oqim/s |
|---|---|---|
| 1 | 1,5039 | 665 |
| 32 | 0,0560 | 17 866 |
| 256 | 0,0095 | 105 020 |
| 1024 | 0,0055 | 182 205 |

256 talik to'plam: tayyorlash 1,12 ms, ikki model 0,62 ms, qaror 0,14 ms. predict() orqali ikki model 73,9 ms, graf chaqiruvi 0,61 ms (120 baravar tez). Test to'plamining 22 544 oqimi (tayyorlash va ikki model) 0,21 s da qayta ishlandi.
