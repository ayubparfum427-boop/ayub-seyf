# AYUB SEYF — shaxsiy parollar seyfi

Telefon, planshet va kompyuterda ishlaydigan PWA. Hamma ma'lumot qurilmada AES-256-GCM bilan shifrlanadi.

- Kirish: 6 xonali PIN + maxfiy so'z (PBKDF2-SHA256, 600 000 marta), barmoq izi / Face ID (WebAuthn PRF), tiklash kaliti, soxta PIN.
- Yozuvlar: login/parol (2FA kodlari bilan), bank kartasi, Wi-Fi (QR), maxfiy zametka, hujjat + shifrlangan fayl/rasmlar (IndexedDB).
- Google/Chrome CSV import, sizib chiqqan parollarni tekshirish (HIBP k-anonymity), parol tarixi.
- Telegram bot (parol qabul qilish + haftalik shifrlangan zaxira) va qurilmalar sinxroni — `supabase/functions/seyf-bot`.

## Tuzilishi
- `index.html`, `app.js`, `style.css`, `sw.js`, `manifest.json` — ilova (build kerak emas, statik).
- `vendor/` — jsQR (Apache-2.0), qrcode-generator (MIT).
- `supabase/functions/seyf-bot/index.ts` — Edge Function (Telegram webhook, shifrlangan pochta qutisi, zaxira, sinxron).
- `supabase/migrations/` — jadvallar.

## Sozlash
1. Supabase → Edge Functions → Secrets: `TG_BOT_TOKEN` (BotFather tokeni).
2. Webhookni ulash: `https://<loyiha>.supabase.co/functions/v1/seyf-bot/setup` manzilini bir marta oching.
3. Vercel: statik loyiha sifatida joylang (framework: Other, build buyrug'i yo'q).
