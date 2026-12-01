
### 4.13-jadval. Modellarning hisoblash tezligi (grafik protsessorsiz, 2 ta oqim)

| Model | Parametrlar | Bitta oqim alohida, ms | 256 talik to'plamda bitta oqimga, ms | O'tkazuvchanlik, oqim/s |
|---|---|---|---|---|
| DNN | 73 861 | 0,20 | 0,0021 | 486 785 |
| 1D-CNN | 13 925 | 0,33 | 0,0083 | 119 996 |
| CNN-LSTM | 39 685 | 0,65 | 0,0313 | 31 971 |
| Avtoenkoder | 20 937 | 0,21 | 0,0013 | 782 635 |

### 4.14-jadval. To'liq konveyer tezligining to'plam hajmiga bog'liqligi (2 ta oqim)

| To'plam hajmi, oqim | Bitta oqimga vaqt, ms | O'tkazuvchanlik, oqim/s |
|---|---|---|
| 1 | 1,5475 | 646 |
| 32 | 0,0533 | 18 750 |
| 256 | 0,0096 | 103 998 |
| 1024 | 0,0053 | 188 301 |

256 talik to'plam: tayyorlash 1,16 ms, ikki model 0,61 ms, qaror 0,13 ms. predict() orqali ikki model 72,1 ms, graf chaqiruvi 0,65 ms (111 baravar tez). Test to'plamining 22 544 oqimi (tayyorlash va ikki model) 0,21 s da qayta ishlandi.
