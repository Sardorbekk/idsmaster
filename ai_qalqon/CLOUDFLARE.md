# AI-Qalqon + Cloudflare: umumiy xostingdagi saytni himoyalash

Sayt (masalan, gglibrary.uz) umumiy xostingda bo'lsa, serverga dastur o'rnatib bo'lmaydi.
Shuning uchun AI-Qalqon Cloudflare bilan **API orqali** ishlaydi:

```
Foydalanuvchi / hujumchi ──► Cloudflare ──► xosting (Eskiz)
                               │    ▲
              trafik statistikasi   │  tekshiruv / blok qoidalari
                               ▼    │
                         AI-Qalqon (aniqlash + qaror)
```

- **AI-Qalqon (muallif ishi):** trafikni o'qiydi, har bir IP xulq-atvorini 16 ta belgi bo'yicha
  tahlil qiladi, gibrid detektor (xulq-atvor klassifikatori + Isolation Forest anomaliya modeli)
  qaror chiqaradi, javob siyosati chorani tanlaydi.
- **Cloudflare (ijro etuvchi):** AI-Qalqon tanlagan chorani o'z tarmog'ida qo'llaydi.
  Tekshiruv (managed challenge) - odam o'tadi, bot o'tolmaydi; blok - so'rov saytga yetmaydi.

Dissertatsiyada shunday yoziladi: "Aniqlash va qaror qabul qilish tizimi muallif tomonidan
ishlab chiqilgan; qarorlarni ijro etish uchun Cloudflare API bilan integratsiya qilingan,
chunki umumiy xosting tarmoqlararo ekranga kirish imkonini bermaydi."

## Nimalarni aniqlaydi

| Sinf | Belgisi | Og'irlik |
|---|---|---|
| Flood | bitta IP dan sekundiga 8 tadan ortiq so'rov (`--flood-rps`) | 1.5 |
| BruteForce | 1 daqiqada login sahifasiga 10 tadan ortiq POST | 1.5 |
| Injection | SQL in'eksiya, XSS, `../`, `/etc/passwd`, `${jndi:` imzolari | 2.0 |
| Scan | `.env`, `.git`, `wp-login` kabi yo'llar, ko'p 404, skaner User-Agent | 1.0 |
| Anomaly | saytning normal trafigida hech qachon uchramagan xulq (Isolation Forest) | 0.25 |

Ballar 10 daqiqalik oynada yig'iladi: **1.0 - tekshiruv**, **3.0 - blok** (10 daqiqa, takrorlansa
ikki baravar uzayadi, eng ko'pi 24 soat). Faqat anomaliya signali hech qachon blokga olib kelmaydi.

## Xavfsizlik choralari

1. **Sinov rejimi sukut bo'yicha:** `--enforce` bo'lmasa Cloudflare'ga hech narsa yozilmaydi.
2. **Oq ro'yxat:** `--whitelist` dagi manzillar hech qachon bloklanmaydi (o'z IP manzilingizni qo'shing).
3. **Avariya to'xtatgichi:** 10 daqiqada 20 tadan ortiq yangi qoida so'ralsa, avtomatik javob o'chadi
   (`--max-actions`). Bunday holat odatda modelning xatosini bildiradi.
4. **Muddatli qoidalar:** har bir qoida muddati o'tgach o'chiriladi; muddat qoida izohida saqlanadi,
   dastur qayta ishga tushsa ham tozalanadi.
5. **Avariya tugmasi:** `cloudflare unblock-all` - AI-Qalqon qo'ygan barcha qoidalarni olib tashlaydi,
   qo'lda qo'yilgan qoidalarga tegmaydi.

## O'rnatish

### 1. Saytni Cloudflare'ga ulash (bir marta)
1. https://dash.cloudflare.com da ro'yxatdan o'ting, **Add a site** -> `gglibrary.uz` -> **Free** tarif.
2. Cloudflare ikkita nom serverini beradi (masalan, `xxx.ns.cloudflare.com`).
3. Domen boshqaruv panelida (Eskiz) nom serverlarini `dns1.eskiz.uz`/`dns2.eskiz.uz` dan
   Cloudflare berganlariga almashtiring. Faollashish bir necha soatgacha davom etishi mumkin.
4. Saytning o'zi ishlayotganiga ishonch hosil qiling (xato 503 bo'lmasligi kerak).

### 2. API token yaratish
Cloudflare -> **My Profile -> API Tokens -> Create Token -> Custom token**. Ruxsatlar:
- Zone -> **Zone** -> Read
- Zone -> **Analytics** -> Read
- Zone -> **Firewall Services** -> Edit

Zone Resources: faqat `gglibrary.uz`. Tokenni hech kimga bermang va GitHub'ga yuklamang.
Agar `check` buyrug'i qoidalarni o'qishda ruxsat xatosini bersa, qo'shimcha ravishda
Account -> **Account Firewall Access Rules** -> Edit ruxsatini qo'shing.

### 3. Ishga tushirish (PowerShell)
Token faqat joriy oynada saqlanadi:
```powershell
$env:CF_API_TOKEN = "TOKEN_SHU_YERGA"
```
```powershell
cd ai_qalqon
python -m aiqalqon cloudflare check --domain gglibrary.uz
```
Saytning normal trafigida anomaliya modelini o'qitish (kamida 1 kunlik trafik bo'lgandan keyin):
```powershell
python -m aiqalqon cloudflare learn --domain gglibrary.uz --hours 24
```
Avval sinov rejimida bir necha soat ishlating va `out/cloudflare/alerts.jsonl` ni tekshiring:
```powershell
python -m aiqalqon cloudflare run --domain gglibrary.uz --whitelist O'Z_IP_MANZILINGIZ
```
So'ng haqiqiy himoya:
```powershell
python -m aiqalqon cloudflare run --domain gglibrary.uz --whitelist O'Z_IP_MANZILINGIZ --enforce
```
Avariya tugmasi:
```powershell
python -m aiqalqon cloudflare unblock-all --domain gglibrary.uz
```
Qo'yilgan qoidalarni Cloudflare panelida ham ko'rish mumkin: **Security -> WAF -> Tools ->
IP Access Rules** (izohi "AI-Qalqon" bilan boshlanadi).

Dastur faqat API bilan ishlaydi, shuning uchun uni istalgan kompyuterda ishga tushirish mumkin.
Lekin himoya **dastur ishlab turgan paytdagina** ishlaydi: doimiy himoya uchun u doim yoqiq
turadigan kompyuterda yoki kichik serverda ishlashi kerak.

## Cheklovlar (dissertatsiyada ko'rsatish kerak)

- **Reaksiya vaqti 3-4 daqiqa:** Cloudflare statistikasi ~2 daqiqa kechikadi, tahlil oynasi 1 daqiqa.
  Juda katta DDoS hujumlarini Cloudflare o'zi avtomatik to'xtatadi; AI-Qalqon dastur darajasidagi
  hujumlar (flood, skanerlash, parol tanlash, in'eksiya) uchun.
- **Tanlanma:** bepul tarifdagi statistika adaptiv tanlanma asosida, so'rovlar soni baholanadi.
- **Imzolar:** in'eksiya imzolari faqat so'rov qatori Cloudflare tarifida mavjud bo'lsa to'liq ishlaydi.

## Sinov

Haqiqiy Cloudflare'siz to'liq sinov (soxta API serveri, haqiqiy HTTP so'rovlar):
```powershell
python -m aiqalqon cloudflare learn --simulate
python experiments/cloudflare_e2e_test.py
```
Oflayn namoyish (simulyatsiya qilingan kutubxona trafigi + 4 xil hujum, vaqt tezlashtirilgan):
```powershell
python -m aiqalqon cloudflare simulate
```
Simulyatsiyada o'qitilgan model faqat sinov uchun; haqiqiy sayt uchun `learn` ni Cloudflare
ma'lumotlarida qayta bajaring.
