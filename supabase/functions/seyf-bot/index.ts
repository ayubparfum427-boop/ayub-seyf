// AYUB SEYF — Telegram bot + shifrlangan pochta qutisi.
// Telegramdan kelgan parol darhol ilovaning OCHIQ kaliti (ECDH P-256) bilan shifrlanadi.
// Bazada faqat shifrlangan blok turadi; uni faqat telefondagi ilova (yopiq kalit egasi) ocha oladi.
// Parollar loglarga yozilmaydi.
import { createClient } from "npm:@supabase/supabase-js@2";

const TOKEN = Deno.env.get("TG_BOT_TOKEN") ?? "";
const SB_URL = Deno.env.get("SUPABASE_URL")!;
const db = createClient(SB_URL, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!, { auth: { persistSession: false } });
const enc = new TextEncoder();
const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "content-type, apikey, authorization, x-client-info",
};
const json = (b: unknown, s = 200) => new Response(JSON.stringify(b), { status: s, headers: { ...CORS, "content-type": "application/json" } });

const b64 = (u: Uint8Array) => btoa(String.fromCharCode(...u));
async function sha256b64(s: string) { return b64(new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(s)))); }
async function hookSecret() { return (await sha256b64("seyf-hook:" + TOKEN)).replace(/[^A-Za-z0-9]/g, "").slice(0, 48); }
function randCode(n = 8) {
  const A = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; const r = crypto.getRandomValues(new Uint8Array(n));
  return [...r].map((x) => A[x % 32]).join("");
}

// ---- shifrlash: ECDH(ephemeral, ilova ochiq kaliti) -> HKDF -> AES-GCM ----
async function sealFor(pubJwk: JsonWebKey, data: unknown) {
  const pub = await crypto.subtle.importKey("jwk", pubJwk, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const eph = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "ECDH", public: pub }, eph.privateKey, 256);
  const h = await crypto.subtle.importKey("raw", bits, "HKDF", false, ["deriveKey"]);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt, info: enc.encode("ayub-seyf-tg") }, h, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, enc.encode(JSON.stringify(data))));
  const epk = await crypto.subtle.exportKey("jwk", eph.publicKey);
  return { epk: { kty: epk.kty, crv: epk.crv, x: epk.x, y: epk.y }, salt: b64(salt), iv: b64(iv), ct: b64(ct) };
}

// ---- Telegram ----
async function tg(method: string, body: Record<string, unknown>) {
  const r = await fetch(`https://api.telegram.org/bot${TOKEN}/${method}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  return r.json();
}
const say = (chat: number, text: string, extra: Record<string, unknown> = {}) => tg("sendMessage", { chat_id: chat, text, parse_mode: "HTML", ...extra });
let botName = "";
async function botUser() { if (!botName && TOKEN) { const r = await tg("getMe", {}); botName = r?.result?.username ?? ""; } return botName; }
const escH = (s: string) => s.replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]!));

const HELP = `🔐 <b>AYUB SEYF bot</b>

Parolni saqlashning 2 yo'li:

<b>1) Bitta xabarda</b>
<code>Instagram | login | parol</code>
yoki sayt bilan:
<code>Gmail | ayub@gmail.com | parol | gmail.com</code>

Har birini alohida qatorda yozsangiz ham bo'ladi:
<code>Instagram
login
parol</code>

<b>2) Bosqichma-bosqich</b> — /yangi

/holat — ilovaga hali tushmagan parollar soni
/bekor — /yangi ni bekor qilish

Parol shifrlanadi va seyfni ochganingizda ilovaga tushadi. Bu chatdagi xabarni keyin o'chirsangiz ham, ilovada saqlanib qoladi.`;

function parseItem(text: string) {
  let parts = text.includes("|") ? text.split("|") : text.split(/\r?\n/);
  parts = parts.map((p) => p.trim()).filter((p) => p.length);
  // "Nomi: X" ko'rinishidagi yorliqlarni olib tashlash
  parts = parts.map((p) => p.replace(/^(nomi|nom|login|parol|password|sayt|url)\s*[:\-]\s*/i, ""));
  if (parts.length < 2 || parts.length > 4) return null;
  if (parts.length === 2) return { title: parts[0], user: "", pass: parts[1], url: "" };
  return { title: parts[0], user: parts[1], pass: parts[2], url: parts[3] ?? "" };
}

async function handleUpdate(u: any) {
  const m = u.message ?? u.edited_message;
  if (!m || !m.text || m.chat?.type !== "private") return;
  const chat = m.chat.id as number, text = String(m.text).trim();

  // /start KOD — ulash
  const st = text.match(/^\/start(?:\s+([A-Za-z0-9]{6,12}))?$/);
  if (st && st[1]) {
    const { data: link } = await db.from("seyf_links").select("id, code_expires, chat_id").eq("code", st[1].toUpperCase()).maybeSingle();
    if (!link || link.chat_id || new Date(link.code_expires) < new Date()) return say(chat, "❌ Kod noto'g'ri yoki eskirgan. Ilovada Sozlamalar → Telegram bo'limidan yangi kod oling.");
    await db.from("seyf_links").delete().eq("chat_id", chat); // bitta Telegram — bitta seyf
    await db.from("seyf_links").update({ chat_id: chat, code: null, code_expires: null, linked_at: new Date().toISOString() }).eq("id", link.id);
    return say(chat, "✅ <b>Seyfingiz ulandi!</b>\n\n" + HELP);
  }

  const { data: link } = await db.from("seyf_links").select("id, pub_jwk, wizard").eq("chat_id", chat).maybeSingle();
  if (!link) return say(chat, "🔒 Bu bot faqat AYUB SEYF egasiga xizmat qiladi.\n\nUlash uchun ilovada: <b>Sozlamalar → Telegram'ni ulash</b>.");

  if (/^\/(start|yordam|help)$/.test(text)) return say(chat, HELP);
  if (text === "/holat") {
    const { count } = await db.from("seyf_inbox").select("id", { count: "exact", head: true }).eq("link_id", link.id).in("field", ["item", "done"]);
    return say(chat, count ? `📥 Ilovaga hali tushmagan: <b>${count}</b> ta. Seyfni oching — avtomatik qo'shiladi.` : "✅ Hammasi ilovaga tushgan.");
  }
  if (text === "/bekor") {
    if (link.wizard?.draft) await db.from("seyf_inbox").delete().eq("link_id", link.id).eq("draft", link.wizard.draft);
    await db.from("seyf_links").update({ wizard: null }).eq("id", link.id);
    return say(chat, "Bekor qilindi.");
  }
  if (text === "/yangi") {
    const draft = randCode(12);
    await db.from("seyf_links").update({ wizard: { step: "title", draft } }).eq("id", link.id);
    return say(chat, "1/3 · Nomini yozing (masalan: <i>Instagram</i>)");
  }

  // /yangi bosqichlari: har bir javob darhol shifrlanib, alohida saqlanadi
  const w = link.wizard;
  if (w?.step) {
    if (text.startsWith("/")) return say(chat, "Avval joriy yozuvni tugating yoki /bekor ni bosing.");
    const val = w.step === "user" && text === "-" ? "" : text;
    await db.from("seyf_inbox").insert({ link_id: link.id, draft: w.draft, field: w.step, blob: await sealFor(link.pub_jwk, { v: val }) });
    if (w.step === "title") {
      await db.from("seyf_links").update({ wizard: { step: "user", draft: w.draft } }).eq("id", link.id);
      return say(chat, "2/3 · Login, email yoki telefon raqamini yozing (bo'lmasa <code>-</code> yuboring)");
    }
    if (w.step === "user") {
      await db.from("seyf_links").update({ wizard: { step: "pass", draft: w.draft } }).eq("id", link.id);
      return say(chat, "3/3 · Parolni yozing");
    }
    await db.from("seyf_inbox").insert({ link_id: link.id, draft: w.draft, field: "done", blob: await sealFor(link.pub_jwk, { v: 1 }) });
    await db.from("seyf_links").update({ wizard: null }).eq("id", link.id);
    return say(chat, "✅ <b>Saqlandi va shifrlandi.</b>\nSeyfni ochganingizda ilovaga tushadi.");
  }

  if (text.startsWith("/")) return say(chat, HELP);
  const item = parseItem(text);
  if (!item) return say(chat, "🤔 Tushunmadim. Shunday yozing:\n<code>Instagram | login | parol</code>\n\nyoki /yangi ni bosing.");
  if (item.title.length > 80 || item.pass.length > 500) return say(chat, "Juda uzun. Nomi 80, parol 500 belgidan oshmasin.");
  await db.from("seyf_inbox").insert({ link_id: link.id, field: "item", blob: await sealFor(link.pub_jwk, item) });
  return say(chat, `✅ <b>${escH(item.title)}</b> saqlandi va shifrlandi.\nSeyfni ochganingizda ilovaga tushadi.`);
}

// ---- ilova uchun API ----
async function authLink(id: string, token: string) {
  if (!id || !token) return null;
  const { data } = await db.from("seyf_links").select("id, token_hash, chat_id").eq("id", id).maybeSingle();
  if (!data || data.token_hash !== await sha256b64(token)) return null;
  return data;
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response(null, { headers: CORS });
  const path = new URL(req.url).pathname.replace(/^.*\/seyf-bot/, "") || "/";
  try {
    if (path === "/tg" && req.method === "POST") {
      if (!TOKEN || req.headers.get("x-telegram-bot-api-secret-token") !== await hookSecret()) return new Response("forbidden", { status: 403 });
      await handleUpdate(await req.json()).catch((e) => console.error("update error", e?.message));
      return new Response("ok");
    }
    if (path === "/setup") {
      if (!TOKEN) return json({ ok: false, error: "TG_BOT_TOKEN qo'yilmagan" }, 400);
      const r = await tg("setWebhook", { url: `${SB_URL}/functions/v1/seyf-bot/tg`, secret_token: await hookSecret(), allowed_updates: ["message", "edited_message"], drop_pending_updates: true });
      await tg("setMyCommands", { commands: [
        { command: "yangi", description: "Yangi parol qo'shish (bosqichma-bosqich)" },
        { command: "holat", description: "Ilovaga tushmagan parollar soni" },
        { command: "bekor", description: "Joriy /yangi ni bekor qilish" },
        { command: "yordam", description: "Qanday ishlatiladi" }] });
      return json({ ok: !!r.ok, bot: await botUser(), telegram: r.description });
    }
    if (req.method !== "POST") return json({ ok: true, app: "ayub-seyf", bot: await botUser() });
    const b = await req.json().catch(() => ({}));

    if (path === "/link") {
      if (!b.pub?.x || !b.pub?.y || typeof b.tokenHash !== "string") return json({ error: "bad" }, 400);
      if (b.id) { const old = await authLink(b.id, b.token); if (old) await db.from("seyf_links").delete().eq("id", old.id); }
      const code = randCode(8);
      const { data, error } = await db.from("seyf_links").insert({
        token_hash: b.tokenHash, pub_jwk: { kty: "EC", crv: "P-256", x: b.pub.x, y: b.pub.y }, code,
        code_expires: new Date(Date.now() + 15 * 60000).toISOString() }).select("id").single();
      if (error) throw error;
      return json({ id: data.id, code, bot: await botUser() });
    }
    // ---- qurilmalar sinxroni (blob ilovada shifrlangan) ----
    if (path === "/sync/create") {
      if (typeof b.tokenHash !== "string") return json({ error: "bad" }, 400);
      const { data, error } = await db.from("seyf_sync").insert({ token_hash: b.tokenHash }).select("id").single();
      if (error) throw error;
      return json({ id: data.id });
    }
    if (path.startsWith("/sync/")) {
      if (!b.id || !b.token) return json({ error: "auth" }, 401);
      const { data: sy } = await db.from("seyf_sync").select("id, token_hash, rev, blob").eq("id", b.id).maybeSingle();
      if (!sy || sy.token_hash !== await sha256b64(b.token)) return json({ error: "auth" }, 401);
      if (path === "/sync/pull") return json({ rev: sy.rev, blob: sy.blob });
      if (path === "/sync/push") {
        if (!b.blob?.iv || !b.blob?.ct || JSON.stringify(b.blob).length > 6_000_000) return json({ error: "bad" }, 400);
        const { data: up } = await db.from("seyf_sync").update({ blob: b.blob, rev: sy.rev + 1, updated_at: new Date().toISOString() })
          .eq("id", sy.id).eq("rev", Number(b.rev) || 0).select("rev");
        if (!up?.length) return json({ error: "conflict", rev: sy.rev }, 409);
        return json({ rev: up[0].rev });
      }
      if (path === "/sync/delete") { await db.from("seyf_sync").delete().eq("id", sy.id); return json({ ok: true }); }
      return json({ error: "not found" }, 404);
    }

    const link = await authLink(b.id, b.token);
    if (!link) return json({ error: "auth" }, 401);
    if (path === "/backup") {
      if (!link.chat_id || !TOKEN) return json({ error: "not linked" }, 400);
      if (typeof b.data !== "string" || b.data.length > 19_000_000) return json({ error: "too big" }, 413);
      const name = String(b.name || "ayub-seyf-zaxira.json").replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 80);
      const day = new Date().toLocaleDateString("ru-RU", { timeZone: "Asia/Tashkent" });
      const fd = new FormData();
      fd.append("chat_id", String(link.chat_id));
      fd.append("document", new Blob([b.data], { type: "application/json" }), name);
      fd.append("parse_mode", "HTML");
      fd.append("caption", `🔐 <b>AYUB SEYF zaxirasi</b> · ${day}\n${Number(b.items) || 0} ta yozuv${b.files ? " + fayllar" : ""}\n\nFayl shifrlangan: PIN va maxfiy so'z (yoki tiklash kaliti)siz ochilmaydi.\nTiklash: ilova → Sozlamalar → Zaxiradan tiklash.`);
      const r = await (await fetch(`https://api.telegram.org/bot${TOKEN}/sendDocument`, { method: "POST", body: fd })).json();
      return r.ok ? json({ ok: true }) : json({ error: "telegram", d: r.description }, 502);
    }
    if (path === "/status") return json({ linked: !!link.chat_id, bot: await botUser() });
    if (path === "/pull") {
      const { data } = await db.from("seyf_inbox").select("id, draft, field, blob, created_at").eq("link_id", link.id).order("id").limit(500);
      return json({ items: data ?? [], linked: !!link.chat_id });
    }
    if (path === "/ack") {
      const ids = (Array.isArray(b.ids) ? b.ids : []).map(Number).filter(Number.isFinite).slice(0, 500);
      if (ids.length) await db.from("seyf_inbox").delete().eq("link_id", link.id).in("id", ids);
      return json({ ok: true });
    }
    if (path === "/unlink") {
      if (link.chat_id && TOKEN) await say(link.chat_id, "🔌 Seyf bu Telegramdan uzildi.").catch(() => {});
      await db.from("seyf_links").delete().eq("id", link.id);
      return json({ ok: true });
    }
    return json({ error: "not found" }, 404);
  } catch (e) {
    console.error("seyf-bot", path, (e as Error)?.message);
    return json({ error: "server" }, 500);
  }
});
