# AI-Qalqon qalqoni: o'z saytingiz oldidagi himoya darvozasi

Sayt o'z kompyuteringizda yoki o'z serveringizda ishlasa (Cloudflare shart emas), AI-Qalqon
to'g'ridan-to'g'ri uning **oldiga** turadi va har bir so'rovni tekshiradi:

```
Hujumchi / foydalanuvchi ──► AI-Qalqon qalqoni (port 8000) ──► sizning saytingiz (port 8080)
```

- So'rov avval qalqondan o'tadi. Qalqon uni gibrid HTTP detektori bilan tahlil qiladi.
- Hujum aniqlansa, qalqon manbani o'zi to'xtatadi (403). Sayt hatto xabar ham topmaydi.
- Toza so'rovlar odatdagidek saytga o'tadi.

Cloudflare rejimi bilan bir xil "miya"ni ishlatadi (`http_detector` + javob siyosati), faqat
bu yerda ma'lumot ham, ijro ham mahalliy: Cloudflare, administrator huquqi va Npcap kerak emas.

## Nimani aniqlaydi

| Sinf | Belgisi |
|---|---|
| Flood | bitta IP dan juda ko'p so'rov (`--flood-rps`, sukut 8/s) |
| Scan | `.env`, `.git`, `wp-login` kabi yo'llar, ko'p 404, skaner User-Agent |
| BruteForce | login sahifasiga ko'p POST |
| Injection | SQL in'eksiya, XSS, `../`, `/etc/passwd`, `${jndi:` imzolari |
| Anomaly | saytning normal trafigida uchramagan xulq (model o'qitilgan bo'lsa) |

Javob ikki bosqichli: avval **cheklash** (429 - so'rovlar vaqtincha to'xtatiladi), hujum davom
etsa **blok** (403). Blok muddatli; takrorlansa muddat uzayadi.

## Ishga tushirish

Faraz: sizning saytingiz `http://172.20.28.44:8080` da ishlaydi.

### 1. Sinov rejimi (hech kimni bloklamaydi, faqat aniqlaydi va yozadi)
```powershell
cd ai_qalqon
python -m aiqalqon proxy --backend-url http://172.20.28.44:8080 --port 8000
```
Endi saytga `http://<kompyuteringiz-IP>:8000` orqali kiriladi. Jonli himoya paneli: **http://<kompyuteringiz-IP>:8000/__aiqalqon** — bu yerda real vaqtda so'rovlar soni, aniqlangan hujumlar, bloklangan IP manzillar va so'nggi hodisalar ko'rinadi (har 2 soniyada yangilanadi). Namoyish uchun aynan shu sahifani ko'rsating. Terminalda aniqlangan hujumlar
ko'rinadi; hammasi `out/shield/alerts.jsonl` ga yoziladi. Hech kim bloklanmaydi.

### 2. Haqiqiy himoya (bloklaydi)
```powershell
python -m aiqalqon proxy --backend-url http://172.20.28.44:8080 --port 8000 --whitelist 127.0.0.1 --enforce
```
`--whitelist` ga sinovni o'tkazayotgan kompyuteringiz IP manzilini qo'shing, aks holda o'zingizni
bloklab qo'yishingiz mumkin.

### 3. Anomaliya modeli (ixtiyoriy)
Model bo'lmasa, qalqon faqat xulq-atvor klassifikatori bilan ishlaydi (flood, scan, brute, injection -
bular baribir aniqlanadi). Saytning o'z normal trafigida anomaliya modelini qo'shish uchun:
```powershell
python -m aiqalqon cloudflare learn --simulate      # tez sinov modeli
```
(Haqiqiy sayt uchun uzoqroq, chinakam normal trafikda o'qitish yaxshiroq.)

## Namoyishni qanday ko'rsatish (hujum trafigini o'zingiz hosil qilasiz)

Qalqon himoya qiladi; hujumni esa **o'zingiz** o'z saytingizga yuborasiz. Men hujum/flood
skriptini yozmayman, lekin o'z sinov saytingizga quyidagilar bilan trafik berishingiz mumkin:

- **Injection va Scan (brauzerdayoq):** manzil qatoriga yozing (qalqon porti orqali):
  - `http://<IP>:8000/search?q=<script>alert(1)</script>`  → Injection
  - `http://<IP>:8000/search?q=1' OR '1'='1`              → Injection
  - `http://<IP>:8000/.env`, `/wp-login.php`, `/phpmyadmin/` → Scan
- **BruteForce:** login formasini ketma-ket bir necha marta yuboring.
- **Flood / yuklama:** standart yuklama sinovi vositalaridan foydalaning, masalan `ab`
  (ApacheBench) yoki `hey`, va ularni **faqat o'z sinov saytingizga** yo'naltiring:
  ```
  hey -n 2000 -c 50 http://<IP>:8000/api/ping
  ```

Birinchi oynadan keyin qalqon hujumchini **cheklaydi** (429), keyin **bloklaydi** (403), oddiy
foydalanuvchilarga esa tegmaydi.

> Faqat o'zingiz egasi bo'lgan sayt va serverlarga qarshi sinab ko'ring.

## Sinov (sayt kerak emas)
Soxta sayt + qalqon + har xil mijozlar (oddiy, flood, scan, brute, injection):
```powershell
python experiments/proxy_e2e_test.py
```

## Cheklovlar
- Reaksiya bir tahlil oynasidan keyin keladi (sukut 10 s).
- Cheklash bosqichida sayt himoyalanadi, lekin cheklangan IP 429 oladi (brauzerda interaktiv
  tekshiruv Cloudflare rejimidagidek emas).
- `--ip-header` faqat ishonchli old proksi ortida ishlating (aks holda IP soxtalashtirilishi mumkin).
