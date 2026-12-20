/* AYUB SEYF — shaxsiy parollar seyfi.
 * Hamma ma’lumot faqat qurilmada saqlanadi va AES-256-GCM bilan shifrlanadi.
 * Ochish kaliti = PBKDF2-SHA256(bosh parol + PIN + maxfiy so'z, 600 000 marta).
 * Seyf ichidagi ma’lumot tasodifiy 256-bit kalit (DEK) bilan shifrlanadi; DEK esa
 * kirish kaliti (KEK) bilan "o'ralgan". Barmoq izi yoqilsa, DEK ikkinchi marta
 * bosh parol + WebAuthn PRF dan olingan kalit bilan ham o'raladi.
 */
'use strict';
(() => {
const STORE = 'ayub-seyf.v1';
const TG_API = 'https://vpzhlmpsxoxaumtsvroy.supabase.co/functions/v1/seyf-bot';
const ITER = 600000;
const enc = new TextEncoder(), dec = new TextDecoder();
const $ = (s, r = document) => r.querySelector(s);
const app = $('#app');

/* ================= helpers ================= */
const b64 = u8 => { let s = ''; u8.forEach(c => s += String.fromCharCode(c)); return btoa(s); };
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const rnd = n => crypto.getRandomValues(new Uint8Array(n));
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const uid = () => b64(rnd(12)).replace(/[+/=]/g, '');
const now = () => Date.now();
const wipe = u8 => { if (u8 && u8.fill) u8.fill(0); };

function toast(msg) {
  const t = $('#toast'); t.textContent = msg; t.classList.add('on');
  clearTimeout(toast._t); toast._t = setTimeout(() => t.classList.remove('on'), 2200);
}
function vibrate(p = 12) { try { navigator.vibrate && navigator.vibrate(p); } catch (_) {} }

function loadMeta() { try { return JSON.parse(localStorage.getItem(STORE)); } catch (_) { return null; } }
function saveMeta(m) { try { localStorage.setItem(STORE, JSON.stringify(m)); } catch (_) { toast('Diqqat: bu brauzer ma’lumotni saqlamayapti'); } }
/* brauzerning confirm/prompt oynalari o'rniga ilova ichidagi oyna */
function ask(text, { ok = 'Ha', danger = false, typeWord = '' } = {}) {
  return new Promise(res => {
    const o = document.createElement('div'); o.className = 'overlay'; o.style.zIndex = 30;
    const d = document.createElement('div'); d.className = 'sheet'; d.style.zIndex = 31;
    d.innerHTML = `<div class="grab"></div><h2>Tasdiqlang</h2><p class="sub" style="color:var(--m);white-space:pre-line">${esc(text)}</p>
      ${typeWord ? `<div class="inp"><input id="dq" autocomplete="off" placeholder="${esc(typeWord)}"></div>` : ''}
      <div class="row"><button class="btn ghost" data-r="0">Bekor qilish</button><button class="btn ${danger ? 'danger' : ''}" data-r="1">${esc(ok)}</button></div>`;
    const done = v => { o.remove(); d.remove(); res(v); };
    o.onclick = () => done(false);
    d.querySelector('[data-r="0"]').onclick = () => done(false);
    d.querySelector('[data-r="1"]').onclick = () => {
      if (typeWord && d.querySelector('#dq').value.trim().toUpperCase().replace(/[‘’'`]/g, '') !== typeWord.replace(/[‘’'`]/g, '')) { d.querySelector('#dq').style.borderColor = 'var(--err)'; return; }
      done(true); };
    document.body.append(o, d);
  });
}

/* ================= crypto ================= */
function secretBytes(master, pin, word) {
  const w = word.normalize('NFC').trim().toLowerCase();
  return enc.encode(master.normalize('NFC') + '\u0000' + pin + '\u0000' + w);
}
async function pbkdf2Bits(bytes, salt, iter = ITER) {
  const base = await crypto.subtle.importKey('raw', bytes, 'PBKDF2', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter }, base, 256));
}
async function aesKey(raw) { return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']); }
async function seal(key, data, aad) {
  const iv = rnd(12);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(aad) }, key, data));
  return { iv: b64(iv), ct: b64(ct) };
}
async function open(key, box, aad) {
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(box.iv), additionalData: enc.encode(aad) }, key, unb64(box.ct)));
}
async function kekFrom(master, pin, word, salt, iter) {
  const sb = secretBytes(master, pin, word);
  const bits = await pbkdf2Bits(sb, salt, iter); wipe(sb);
  const k = await aesKey(bits); wipe(bits); return k;
}
async function bioKek(salt2, prfOut) {
  const h = await crypto.subtle.importKey('raw', new Uint8Array(prfOut), 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: salt2, info: enc.encode('ayub-seyf-bio-v2') },
    h, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
/* eski (3 bosqichli) seyflar: bosh parol ham so'raladi */
const F3 = () => !!S.meta && S.meta.f !== 2;

/* ================= state ================= */
let S = {
  meta: (() => { const m = loadMeta(); if (m && m.bio && m.bio.v !== 2) delete m.bio; return m; })(),
  dekRaw: null, dek: null, vault: null,   // faqat ochiq holatda
  view: 'list', cat: 'Hammasi', q: '',
  setup: {}, unlock: {}, lastAct: now(), hiddenAt: 0,
};
const CATS = ['Ijtimoiy tarmoq', 'Pochta', 'Bank va to‘lov', 'Ilovalar', 'Ish', 'Wi-Fi', 'O‘yinlar', 'Boshqa'];
const CAT_COLORS = { 'Ijtimoiy tarmoq': '#78E6A5', 'Pochta': '#C8DED2', 'Bank va to‘lov': '#f3d58a', 'Ilovalar': '#9fd3ff',
  'Ish': '#FAF8F2', 'Wi-Fi': '#b8f0d0', 'O‘yinlar': '#ffc6b3', 'Boshqa': '#d9d9d9' };
const LOCK_OPTS = [1, 3, 5, 10];

/* ================= icons ================= */
/* Premium ikonkalar: ikki qatlamli (yumshoq to'ldirish + chiziq), har birining
 * animatsiya qismlari klass bilan belgilangan (style.css → "ikonka animatsiyalari"). */
const sv = (name, inner, size = 22) => `<svg class="ico ico-${name}" width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${inner}</svg>`;
const I = {
  shield: `<svg class="ico-logo" viewBox="0 0 48 48" fill="none" aria-hidden="true"><defs>
    <linearGradient id="lgS" x1="10" y1="4" x2="38" y2="44" gradientUnits="userSpaceOnUse"><stop stop-color="#FAF8F2"/><stop offset="1" stop-color="#C8DED2"/></linearGradient>
    <linearGradient id="lgF" x1="8" y1="4" x2="40" y2="44" gradientUnits="userSpaceOnUse"><stop stop-color="#FAF8F2" stop-opacity=".28"/><stop offset="1" stop-color="#78E6A5" stop-opacity=".06"/></linearGradient>
    <linearGradient id="lgK" x1="19" y1="16" x2="29" y2="34" gradientUnits="userSpaceOnUse"><stop stop-color="#b8ffd6"/><stop offset="1" stop-color="#3fcf85"/></linearGradient>
    <linearGradient id="lgShine" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#fff" stop-opacity="0"/><stop offset=".5" stop-color="#fff" stop-opacity=".55"/><stop offset="1" stop-color="#fff" stop-opacity="0"/></linearGradient>
    <clipPath id="cpS"><path d="M24 4 8 10v12c0 10.5 6.8 19.3 16 22 9.2-2.7 16-11.5 16-22V10L24 4Z"/></clipPath></defs>
    <path d="M24 4 8 10v12c0 10.5 6.8 19.3 16 22 9.2-2.7 16-11.5 16-22V10L24 4Z" fill="url(#lgF)" stroke="url(#lgS)" stroke-width="2.4" stroke-linejoin="round"/>
    <path d="M24 9.5 13 13.6v8.6c0 7.5 4.7 13.9 11 16" stroke="#FAF8F2" stroke-opacity=".28" stroke-width="1.4" stroke-linecap="round"/>
    <g clip-path="url(#cpS)"><rect class="shine" x="-30" y="0" width="18" height="48" fill="url(#lgShine)" transform="skewX(-18)"/></g>
    <g class="khole"><circle cx="24" cy="21" r="5" stroke="url(#lgK)" stroke-width="2.6"/><path d="M24 26v7" stroke="url(#lgK)" stroke-width="2.6" stroke-linecap="round"/></g></svg>`,
  eye: sv('eye', '<g class="lid"><path class="d" d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12Z"/><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12Z"/><circle class="pupil" cx="12" cy="12" r="3"/></g>', 20),
  eyeOff: sv('eyeoff', '<path class="d" d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12Z"/><path d="M10.6 5.1A10 10 0 0 1 12 5c6.4 0 10 7 10 7a17 17 0 0 1-3.2 4M6.6 6.6C3.8 8.4 2 12 2 12s3.6 7 10 7a9.6 9.6 0 0 0 5.4-1.6M9.9 9.9a3 3 0 0 0 4.2 4.2"/><path class="slash" d="M3 3l18 18"/>', 20),
  copy: sv('copy', '<rect class="back" x="3" y="3" width="12" height="12" rx="2.5"/><g class="front"><rect class="d" x="9" y="9" width="12" height="12" rx="2.5"/><rect x="9" y="9" width="12" height="12" rx="2.5"/></g>', 19),
  lock: sv('lock', '<path class="shackle" d="M8 11V7a4 4 0 0 1 8 0v4"/><rect class="d" x="4" y="11" width="16" height="10" rx="2.8"/><rect x="4" y="11" width="16" height="10" rx="2.8"/><path class="dot" d="M12 15v2"/>', 20),
  plus: sv('plus', '<path d="M12 5v14M5 12h14"/>', 28),
  search: sv('search', '<g class="lens"><circle class="d" cx="11" cy="11" r="7"/><circle cx="11" cy="11" r="7"/><path d="M8.5 8.8a3.2 3.2 0 0 1 2.4-1.3" stroke-opacity=".6"/></g><path d="m20 20-3.5-3.5"/>', 18),
  key: sv('key', '<g class="kbody"><circle class="d" cx="7.5" cy="15.5" r="4.5"/><circle cx="7.5" cy="15.5" r="4.5"/><circle cx="7.5" cy="15.5" r="1.3" fill="currentColor" stroke="none"/><path d="m10.7 12.3 9.3-9.3M17 6l3 3M14 9l2 2"/></g>'),
  dice: sv('dice', '<g class="cube"><rect class="d" x="3" y="3" width="18" height="18" rx="4.5"/><rect x="3" y="3" width="18" height="18" rx="4.5"/><circle cx="8.3" cy="8.3" r="1.25" fill="currentColor" stroke="none"/><circle cx="15.7" cy="15.7" r="1.25" fill="currentColor" stroke="none"/><circle cx="12" cy="12" r="1.25" fill="currentColor" stroke="none"/><circle cx="15.7" cy="8.3" r="1.25" fill="currentColor" stroke="none"/><circle cx="8.3" cy="15.7" r="1.25" fill="currentColor" stroke="none"/></g>'),
  health: sv('health', '<path class="d" d="M12 3 4 6v6c0 5 3.4 8.6 8 10 4.6-1.4 8-5 8-10V6l-8-3Z"/><path d="M12 3 4 6v6c0 5 3.4 8.6 8 10 4.6-1.4 8-5 8-10V6l-8-3Z"/><path class="check" d="m8.5 12 2.5 2.5 4.5-5"/>'),
  gear: sv('gear', '<g class="cog"><path class="d" d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1Z"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1Z"/><circle cx="12" cy="12" r="3"/></g>'),
  finger: sv('finger', '<path d="M12 11v3c0 2-.5 4-1.5 6M8.5 7.6A5 5 0 0 1 17 11v1.5c0 2-.3 4-.9 5.8M7 11c0 3-.6 5.2-1.7 6.9M19.8 14c.1-.9.2-1.9.2-3a8 8 0 0 0-13.6-5.7M4.3 15.2A11 11 0 0 0 4 11a8 8 0 0 1 .7-3.3M14 21c.6-1.3 1-2.7 1.3-4.2"/><path class="scan" d="M3 12h18" stroke-width="1.4" stroke-opacity=".9"/>'),
  star: sv('star', '<g class="st"><path class="d" d="m12 3 2.8 5.7 6.2.9-4.5 4.4 1 6.2L12 17.3 6.5 20.2l1-6.2L3 9.6l6.2-.9L12 3Z"/><path d="m12 3 2.8 5.7 6.2.9-4.5 4.4 1 6.2L12 17.3 6.5 20.2l1-6.2L3 9.6l6.2-.9L12 3Z"/></g>', 20),
  link: sv('link', '<g class="ch"><path d="M10 14a5 5 0 0 0 7 0l3-3a5 5 0 0 0-7-7l-1 1"/><path d="M14 10a5 5 0 0 0-7 0l-3 3a5 5 0 0 0 7 7l1-1"/></g>', 19),
  down: sv('down', '<g class="arr"><path d="M12 3v12m0 0 5-5m-5 5-5-5"/></g><path class="d" d="M4 18h16v3H4z" stroke="none"/><path d="M4 21h16"/>', 20),
  up: sv('up', '<g class="arr"><path d="M12 15V3m0 0 5 5m-5-5L7 8"/></g><path class="d" d="M4 18h16v3H4z" stroke="none"/><path d="M4 21h16"/>', 20),
  trash: sv('trash', '<g class="lidt"><path d="M4 7h16M9 7V4h6v3"/></g><path class="d" d="M5 7l1 13h12l1-13Z" stroke="none"/><path d="M5 7l1 13h12l1-13M10 11v6M14 11v6"/>', 20),
  timer: sv('timer', '<circle class="d" cx="12" cy="13" r="8"/><circle cx="12" cy="13" r="8"/><path class="hand" d="M12 13V9"/><path d="M9 2h6M12 2v3"/>', 20),
  face: sv('face', '<path d="M4 8V6a2 2 0 0 1 2-2h2M16 4h2a2 2 0 0 1 2 2v2M20 16v2a2 2 0 0 1-2 2h-2M8 20H6a2 2 0 0 1-2-2v-2"/><g class="fc"><path d="M9 9.5v1M15 9.5v1M12 9.5v3.5h-1"/><path class="smile" d="M9 15.5c1.7 1.3 4.3 1.3 6 0"/></g><path class="scan" d="M4 12h16" stroke-width="1.4"/>'),
  card: sv('card', '<rect class="d" x="2.5" y="5" width="19" height="14" rx="2.8"/><rect x="2.5" y="5" width="19" height="14" rx="2.8"/><path d="M2.5 10h19"/><path class="chipl" d="M6 15h4"/>'),
  wifi: sv('wifi', '<path class="w3" d="M2 9a15 15 0 0 1 20 0"/><path class="w2" d="M5 12.5a10 10 0 0 1 14 0"/><path class="w1" d="M8.5 16a5 5 0 0 1 7 0"/><circle cx="12" cy="19.5" r="1.2" fill="currentColor" stroke="none"/>'),
  note: sv('note', '<path class="d" d="M5 3h10l4 4v14H5z"/><path d="M15 3H5v18h14V7l-4-4Z"/><path d="M15 3v4h4"/><path class="ln" d="M8.5 12h7M8.5 16h5"/>'),
  doc: sv('doc', '<rect class="d" x="3" y="4" width="18" height="16" rx="2.5"/><rect x="3" y="4" width="18" height="16" rx="2.5"/><circle cx="8.5" cy="11" r="2.2"/><path d="M5.5 16.5c.6-1.6 1.7-2.3 3-2.3s2.4.7 3 2.3M14 9.5h4M14 13h4"/>'),
  clip: sv('clip', '<path d="m21 11-8.5 8.5a5 5 0 0 1-7-7L14 4a3.3 3.3 0 0 1 4.7 4.7l-8.5 8.5a1.7 1.7 0 0 1-2.4-2.4L15.5 7"/>', 16),
  image: sv('image', '<rect class="d" x="3" y="4" width="18" height="16" rx="2.5"/><rect x="3" y="4" width="18" height="16" rx="2.5"/><circle cx="9" cy="10" r="1.8"/><path d="m21 16-5-5-9 9"/>'),
  file: sv('file', '<path class="d" d="M6 2h8l5 5v15H6z"/><path d="M14 2H6v20h13V7l-5-5Z"/><path d="M14 2v5h5"/>'),
  qr: sv('qr', '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><path d="M14 14h3v3h-3zM20 14v.01M17 20h4M20 17v3"/>', 20),
  camera: sv('camera', '<path class="d" d="M3 8a2 2 0 0 1 2-2h2l1.5-2h7L17 6h2a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2Z"/><path d="M3 8a2 2 0 0 1 2-2h2l1.5-2h7L17 6h2a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2Z"/><circle class="lens2" cx="12" cy="13" r="3.5"/>', 16),
  alert: sv('alert', '<path class="d" d="M10.3 3.9 2 18a2 2 0 0 0 1.7 3h16.6A2 2 0 0 0 22 18L13.7 3.9a2 2 0 0 0-3.4 0Z"/><path d="M10.3 3.9 2 18a2 2 0 0 0 1.7 3h16.6A2 2 0 0 0 22 18L13.7 3.9a2 2 0 0 0-3.4 0Z"/><path class="bang" d="M12 9v4M12 17h.01"/>', 20),
  history: sv('history', '<path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5"/><path class="hand" d="M12 7v5l3 2"/>', 18),
  sync: sv('sync', '<g class="rf"><path d="M20 11a8 8 0 0 0-14.3-4.9L4 8M4 4v4h4M4 13a8 8 0 0 0 14.3 4.9L20 16M20 20v-4h-4"/></g><circle cx="12" cy="12" r="2" fill="currentColor" stroke="none"/>', 20),
  mask: sv('mask', '<path class="d" d="M3 7c3-1.5 6-1.5 9 0 3-1.5 6-1.5 9 0v4c0 4-3 7-6 7-1.5 0-2.4-1-3-2-.6 1-1.5 2-3 2-3 0-6-3-6-7Z"/><path d="M3 7c3-1.5 6-1.5 9 0 3-1.5 6-1.5 9 0v4c0 4-3 7-6 7-1.5 0-2.4-1-3-2-.6 1-1.5 2-3 2-3 0-6-3-6-7Z"/><path d="M7 11h2M15 11h2"/>'),
  cloud: sv('cloud', '<path class="d" d="M7 18a5 5 0 0 1-.6-10A6 6 0 0 1 18 9a4.5 4.5 0 0 1-.5 9Z"/><path d="M7 18a5 5 0 0 1-.6-10A6 6 0 0 1 18 9a4.5 4.5 0 0 1-.5 9Z"/><g class="arr"><path d="M12 11v5m0-5-2 2m2-2 2 2"/></g>'),
  csv: sv('csv', '<rect class="d" x="3" y="3" width="18" height="18" rx="2.5"/><rect x="3" y="3" width="18" height="18" rx="2.5"/><path d="M3 9h18M3 15h18M9 3v18"/>'),
  plane: sv('plane', '<g class="pl"><path class="d" d="M21.5 3.5 2.8 10.7c-1 .4-1 1.8 0 2.1l4.7 1.5 1.8 5.6c.3.9 1.4 1.1 2 .4l2.6-2.8 4.7 3.5c.8.6 1.9.1 2.1-.9l2.9-15c.2-1-.8-1.9-2.1-1.6Z"/><path d="M21.5 3.5 2.8 10.7c-1 .4-1 1.8 0 2.1l4.7 1.5 1.8 5.6c.3.9 1.4 1.1 2 .4l2.6-2.8 4.7 3.5c.8.6 1.9.1 2.1-.9l2.9-15c.2-1-.8-1.9-2.1-1.6ZM7.5 14.3 20 5.5l-9.6 10.6"/></g>', 20),
  refresh: sv('refresh', '<g class="rf"><path d="M20 11a8 8 0 0 0-14.3-4.9L4 8M4 4v4h4M4 13a8 8 0 0 0 14.3 4.9L20 16M20 20v-4h-4"/></g>', 20),
};
/* kategoriya ikonkalari (avatar burchagidagi nishon uchun) */
const CAT_ICON = {
  'Ijtimoiy tarmoq': '<path d="M17 20h4v-2a3 3 0 0 0-5.4-1.8M17 20H7m10 0v-2c0-.7-.1-1.3-.4-1.8M7 20H3v-2a3 3 0 0 1 5.4-1.8M7 20v-2c0-.7.1-1.3.4-1.8m0 0a5 5 0 0 1 9.2 0M15 7a3 3 0 1 1-6 0 3 3 0 0 1 6 0Z"/>',
  'Pochta': '<rect x="3" y="5" width="18" height="14" rx="2.5"/><path d="m3.5 6.5 8.5 6.5 8.5-6.5"/>',
  'Bank va to‘lov': '<rect x="2.5" y="5" width="19" height="14" rx="2.5"/><path d="M2.5 10h19M6.5 15h3"/>',
  'Ilovalar': '<rect x="4" y="4" width="7" height="7" rx="2"/><rect x="13" y="4" width="7" height="7" rx="2"/><rect x="4" y="13" width="7" height="7" rx="2"/><rect x="13" y="13" width="7" height="7" rx="2"/>',
  'Ish': '<rect x="3" y="7" width="18" height="13" rx="2.5"/><path d="M8 7V5a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2M3 13h18"/>',
  'Wi-Fi': '<path d="M2 9a15 15 0 0 1 20 0M5 12.5a10 10 0 0 1 14 0M8.5 16a5 5 0 0 1 7 0"/><circle cx="12" cy="19.5" r="1" fill="currentColor"/>',
  'O‘yinlar': '<path d="M6 11h4M8 9v4M15 12h.01M18 10h.01"/><path d="M17.3 5H6.7a4 4 0 0 0-4 3.6l-.6 5.6A3 3 0 0 0 5 17.5c1 0 1.9-.5 2.5-1.3L9 14h6l1.5 2.2c.6.8 1.5 1.3 2.5 1.3a3 3 0 0 0 3-3.3l-.6-5.6A4 4 0 0 0 17.3 5Z"/>',
  'Boshqa': '<circle cx="5" cy="12" r="1.3" fill="currentColor"/><circle cx="12" cy="12" r="1.3" fill="currentColor"/><circle cx="19" cy="12" r="1.3" fill="currentColor"/>',
};

const eyeBtn = id => `<button type="button" class="eye" data-eye="${id}" aria-label="Ko‘rsatish">${I.eye}</button>`;

/* ================= password tools ================= */
function strength(p) {
  if (!p) return { score: 0, label: '', color: 'transparent', bits: 0 };
  let pool = 0;
  if (/[a-z]/.test(p)) pool += 26; if (/[A-Z]/.test(p)) pool += 26;
  if (/\d/.test(p)) pool += 10; if (/[^A-Za-z0-9]/.test(p)) pool += 33;
  let bits = p.length * Math.log2(Math.max(pool, 1));
  if (/^(.)\1+$/.test(p)) bits = 4;
  if (/(1234|qwerty|parol|password|0000|1111|abcd)/i.test(p)) bits *= 0.55;
  const score = bits < 36 ? 1 : bits < 56 ? 2 : bits < 80 ? 3 : 4;
  return { bits, score, label: ['', 'Kuchsiz', 'O‘rtacha', 'Yaxshi', 'Juda kuchli'][score],
    color: ['transparent', '#ff9b8a', '#f3d58a', '#b8f0d0', '#78E6A5'][score] };
}
function randInt(max) { // rejection sampling, bir xil taqsimot
  const lim = Math.floor(0x100000000 / max) * max, b = new Uint32Array(1);
  do crypto.getRandomValues(b); while (b[0] >= lim);
  return b[0] % max;
}
function genPassword(o) {
  const sets = [];
  let L = 'abcdefghijkmnopqrstuvwxyz', U = 'ABCDEFGHJKLMNPQRSTUVWXYZ', D = '23456789', Y = '!@#$%^&*-_=+?.:';
  if (!o.amb) { L += 'l'; U += 'IO'; D += '01'; }
  if (o.lower) sets.push(L); if (o.upper) sets.push(U); if (o.digits) sets.push(D); if (o.sym) sets.push(Y);
  if (!sets.length) sets.push(L);
  const all = sets.join(''), out = sets.map(s => s[randInt(s.length)]);
  while (out.length < o.len) out.push(all[randInt(all.length)]);
  for (let i = out.length - 1; i > 0; i--) { const j = randInt(i + 1); [out[i], out[j]] = [out[j], out[i]]; }
  return out.join('');
}
const GEN_DEF = { len: 20, lower: true, upper: true, digits: true, sym: true, amb: false };

/* bosilganda ikonka animatsiyasini qayta ishga tushirish */
function pop(el) { if (!el) return; el.classList.remove('pop'); void el.offsetWidth; el.classList.add('pop'); }
document.addEventListener('click', e => { const b = e.target.closest('button,.cp,a.btn'); if (b && b.querySelector('.ico')) pop(b); }, true);
let clipTimer;
async function copyText(text, what = 'Nusxalandi') {
  try { await navigator.clipboard.writeText(text); }
  catch (_) { const t = document.createElement('textarea'); t.value = text; document.body.appendChild(t); t.select(); document.execCommand('copy'); t.remove(); }
  vibrate(); toast(what + ' — 30 soniyadan so‘ng o‘chadi');
  clearTimeout(clipTimer);
  clipTimer = setTimeout(() => { navigator.clipboard?.writeText(' ').catch(() => {}); }, 30000);
}

/* ================= vault persistence ================= */
async function persistVault(skipSync = false) {
  S.vault.updated = now();
  const box = await seal(S.dek, enc.encode(JSON.stringify(S.vault)), 'vault');
  if (S.isDecoy) S.meta.decoy.vault = box; else S.meta.vault = box;
  saveMeta(S.meta);
  if (!skipSync) syncSoon();
}
function lock(reason) {
  wipe(S.dekRaw); S.dekRaw = null; S.dek = null; S.vault = null; S.isDecoy = false;
  S.unlock = {}; closeSheet(); S.view = 'list'; S.q = ''; S.cat = 'Hammasi';
  render(); if (reason) toast(reason);
}

/* ================= brute-force delay ================= */
function lockoutLeft() {
  const f = S.meta.fails || 0; if (f < 3) return 0;
  const wait = Math.min(30000 * 2 ** (f - 3), 15 * 60000);
  return Math.max(0, (S.meta.lastFail || 0) + wait - now());
}

/* ================= render ================= */
function render() {
  applyBrand();
  app.className = S.meta && S.dek ? 'is-main' : 'is-auth';
  if (!S.meta) return renderSetup();
  if (!S.dek) return renderUnlock();
  return renderMain();
}
/* ---------- brending: ilova nomi va logosi (egasi o'zgartiradi) ---------- */
const DEF_NAME = 'AYUB SEYF';
const appName = () => (S.meta?.brand?.name || DEF_NAME);
const logoInner = () => S.meta?.brand?.logo ? `<img class="logo-img" src="${esc(S.meta.brand.logo)}" alt="">` : I.shield;
let lastBrand = '';
function applyBrand() {
  const key = appName() + '|' + (S.meta?.brand?.logo || '').length;
  if (key === lastBrand) return; lastBrand = key;
  document.title = appName() + ' — parollar seyfi';
  const ic = S.meta?.brand?.logo || 'icons/icon-192.png';
  document.querySelectorAll('link[rel="icon"],link[rel="apple-touch-icon"]').forEach(l => l.href = ic);
  const t = document.querySelector('meta[name="apple-mobile-web-app-title"]'); t && (t.content = appName());
}
const brand = (sub = 'Shaxsiy parollar seyfi') => `<div class="brand"><div class="logo ${S.meta?.brand?.logo ? 'has-img' : ''}">${logoInner()}</div><h1>${esc(appName())}</h1><p>${sub}</p></div>`;
async function makeLogo(file) {
  const img = await createImageBitmap(file); const n = 256, c = document.createElement('canvas'); c.width = c.height = n;
  const x = c.getContext('2d'), k = Math.max(n / img.width, n / img.height), w = img.width * k, h = img.height * k;
  x.drawImage(img, (n - w) / 2, (n - h) / 2, w, h);
  let u = c.toDataURL('image/webp', .9); if (!u.startsWith('data:image/webp')) u = c.toDataURL('image/png');
  return u;
}
function brandSheet() {
  const b = S.meta.brand || {}; let logo = b.logo || '';
  const s = openSheet(`<h2>${I.image} Ilova nomi va logosi</h2>
    <p class="sub" style="color:var(--m)">Kirish ekrani, sarlavha va brauzer belgisida shu nom va logo ko‘rinadi.</p>
    <div class="brand-prev"><div class="logo ${logo ? 'has-img' : ''}" id="bpl">${logo ? `<img class="logo-img" src="${esc(logo)}" alt="">` : I.shield}</div><b id="bpn">${esc(appName())}</b></div>
    <label class="f">Ilova nomi</label><div class="inp"><input id="bn" maxlength="24" value="${esc(b.name || '')}" placeholder="${DEF_NAME}"></div>
    <div class="row"><button class="btn ghost" id="bl">${I.camera} Logo tanlash</button><button class="btn ghost" id="br">Standart logo</button></div>
    <input type="file" id="blf" accept="image/*" class="hidden">
    <div class="hint">Kvadrat rasm eng yaxshi chiqadi. Logo 256×256 o‘lchamga keltiriladi. Telefon ekranidagi ilova belgisi o‘rnatilgan paytdagi holicha qoladi.</div>
    <div class="err" id="er"></div><button class="btn" id="bs">Saqlash</button>`);
  const prev = () => { s.querySelector('#bpl').className = 'logo ' + (logo ? 'has-img' : ''); s.querySelector('#bpl').innerHTML = logo ? `<img class="logo-img" src="${esc(logo)}" alt="">` : I.shield; s.querySelector('#bpn').textContent = s.querySelector('#bn').value.trim() || DEF_NAME; };
  s.querySelector('#bn').oninput = prev;
  s.querySelector('#bl').onclick = () => s.querySelector('#blf').click();
  s.querySelector('#blf').onchange = async e => { try { logo = await makeLogo(e.target.files[0]); prev(); } catch (_) { s.querySelector('#er').textContent = 'Rasmni o‘qib bo‘lmadi'; } };
  s.querySelector('#br').onclick = () => { logo = ''; prev(); };
  s.querySelector('#bs').onclick = () => {
    const name = s.querySelector('#bn').value.trim();
    S.meta.brand = { name: name && name !== DEF_NAME ? name : '', logo };
    if (!S.meta.brand.name && !S.meta.brand.logo) delete S.meta.brand;
    saveMeta(S.meta); closeSheet(); render(); toast('Nom va logo saqlandi');
  };
}
const steps = (n, of = 3) => `<div class="steps">${Array.from({ length: of }, (_, i) => `<i class="${i < n ? 'on' : ''}"></i>`).join('')}</div>`;

/* ---------- SETUP ---------- */
function renderSetup() {
  const st = S.setup.step || 0;
  if (st === 0) {
    app.innerHTML = `<div class="auth">${brand()}<div class="panel">
      <h2>Xush kelibsiz</h2>
      <p class="sub">Seyf ikki qavat himoya bilan ochiladi: <b>6 xonali PIN</b> va <b>maxfiy so‘z</b>. Keyin Sozlamalarda <b>barmoq izi yoki Face ID</b> bilan kirishni ham yoqishingiz mumkin. Barcha parollaringiz faqat shu qurilmada, AES-256 bilan shifrlanib saqlanadi.</p>
      <button class="btn" id="go">Seyfni yaratish</button>
      <button class="btn ghost" id="imp">Zaxira fayldan tiklash</button>
      <input type="file" id="impf" accept=".json,application/json" class="hidden">
    </div><p class="note">PIN yoki maxfiy so‘z esdan chiqsa, seyfni faqat tiklash kaliti bilan ochish mumkin.</p></div>`;
    $('#go').onclick = () => { S.setup = { step: 1 }; render(); };
    $('#imp').onclick = () => $('#impf').click();
    $('#impf').onchange = e => importBackup(e.target.files[0]);
    return;
  }
  if (st === 1) {
    const first = !S.setup.pinA;
    pinScreen({
      title: first ? '6 xonali PIN' : 'PIN ni takrorlang',
      sub: first ? 'Oson topiladigan raqamlardan (123456, tug‘ilgan sana) foydalanmang.' : 'Xuddi shu PIN ni yana bir bor tering.',
      brandSub: '1-qadam · PIN kod', step: 1, of: 3,
      onDone: pin => {
        if (first) {
          if (weakPin(pin)) return 'Bu PIN juda oson. Boshqasini tanlang';
          S.setup.pinA = pin; render(); return true;
        }
        if (pin !== S.setup.pinA) { S.setup.pinA = null; setTimeout(render, 450); return 'PIN mos kelmadi, qaytadan'; }
        S.setup.pin = pin; S.setup.step = 2; render(); return true;
      },
      back: () => { S.setup = {}; render(); },
    });
    return;
  }
  if (st === 2) {
    app.innerHTML = `<div class="auth">${brand('2-qadam · Maxfiy so‘z')}${steps(2, 3)}<div class="panel">
      <h2>Maxfiy so‘z</h2><p class="sub">Faqat siz biladigan so‘z yoki ibora, kamida 6 belgi. Bir nechta so‘zdan iborat ibora eng kuchlisi (masalan: <i>qizil olma tog‘da</i>). Katta-kichik harf farq qilmaydi.</p>
      <label class="f">Maxfiy so‘z</label><div class="inp"><input id="w1" type="password" autocomplete="off">${eyeBtn('w1')}</div>
      <div class="meter"><b id="mb"></b></div><div class="hint" id="mh"></div>
      <label class="f">Qayta kiriting</label><div class="inp"><input id="w2" type="password" autocomplete="off">${eyeBtn('w2')}</div>
      <div class="err" id="er"></div>
      <div class="row"><button class="btn ghost" id="bk">Orqaga</button><button class="btn" id="nx">Davom etish</button></div></div></div>`;
    const w1 = $('#w1');
    w1.oninput = () => { const t = strength(w1.value.trim().toLowerCase()); $('#mb').style.width = t.score * 25 + '%'; $('#mb').style.background = t.color; $('#mh').textContent = t.label; };
    $('#bk').onclick = () => { S.setup = { step: 1 }; render(); };
    $('#nx').onclick = () => {
      const a = w1.value.trim(), b = $('#w2').value.trim();
      const er = wordError(a); if (er) return $('#er').textContent = er;
      if (a.toLowerCase() !== b.toLowerCase()) return $('#er').textContent = 'Maxfiy so‘zlar mos kelmadi';
      S.setup.word = a; S.setup.code = genRecovery(); S.setup.step = 3; render();
    };
    return;
  }
  if (st === 3) {
    app.innerHTML = `<div class="auth">${brand('3-qadam · Tiklash kaliti')}${steps(3, 3)}<div class="panel">
      <h2>Tiklash kaliti</h2><p class="sub">PIN yoki maxfiy so‘z esingizdan chiqsa, seyfni <b>faqat shu kalit</b> bilan ochasiz. Uni qog‘ozga yozib, xavfsiz joyda saqlang.</p>
      ${recBox(S.setup.code)}
      <button class="btn ghost" id="cc">${I.copy} Nusxalash</button>
      <div class="warn">Kalitni skrinshot qilib telefonda saqlamang — telefon kimning qo‘liga tushsa, seyfingiz ham ochiq bo‘ladi. Kalit yo‘qolsa va PIN yoki maxfiy so‘z unutilsa, parollarni hech kim tiklay olmaydi.</div>
      <label class="check"><input type="checkbox" id="ok"> Tiklash kalitini qog‘ozga yozib oldim</label>
      <div class="err" id="er"></div><button class="btn" id="nx">Yozib oldim, davom etish</button></div></div>`;
    $('#cc').onclick = () => copyText(S.setup.code, 'Tiklash kaliti nusxalandi');
    $('#nx').onclick = () => { if (!$('#ok').checked) return $('#er').textContent = 'Avval kalitni yozib oling va belgilang';
      S.setup.ask = 1 + randInt(5); S.setup.step = 4; render(); };
    return;
  }
  if (st === 4) {
    const n = S.setup.ask, grp = S.setup.code.split('-')[n];
    app.innerHTML = `<div class="auth">${brand('Tekshiruv')}${steps(3, 3)}<div class="panel">
      <h2>Kalitni tekshiramiz</h2><p class="sub">Yozib olganingizga ishonch hosil qilish uchun tiklash kalitining <b>${n + 1}-guruhini</b> (4 ta belgi) kiriting.</p>
      <form id="fm"><div class="inp"><input id="gk" maxlength="4" autocapitalize="characters" autocomplete="off" style="text-transform:uppercase;letter-spacing:6px;font-size:22px;text-align:center;padding-right:14px"></div>
      <div class="err" id="er"></div>
      <div class="row"><button type="button" class="btn ghost" id="bk">Kalitni ko‘rish</button><button class="btn" type="submit">Seyfni yaratish</button></div></form></div></div>`;
    $('#bk').onclick = () => { S.setup.step = 3; render(); };
    $('#fm').onsubmit = async e => { e.preventDefault();
      if ($('#gk').value.trim().toUpperCase() !== grp) return $('#er').textContent = 'Mos kelmadi. Qog‘ozdagi yozuvni tekshiring';
      busy('Seyf yaratilmoqda…');
      await createVault(S.setup.pin, S.setup.word, S.setup.code);
      S.setup = {}; render(); toast('Seyf tayyor! Sozlamalarda barmoq izi / Face ID ni yoqishingiz mumkin'); };
  }
}
const weakPin = pin => /^(\d)\1{5}$/.test(pin) || '01234567890'.includes(pin) || '09876543210'.includes(pin) || /^(\d\d)\1\1$/.test(pin) || /^(\d{3})\1$/.test(pin);
function wordError(w) {
  if (w.length < 6) return 'Maxfiy so‘z kamida 6 belgi bo‘lsin';
  if (/^(.)\1+$/.test(w) || /^\d+$/.test(w)) return 'Bu juda oson. Harflardan iborat so‘z yoki ibora tanlang';
  if (strength(w.toLowerCase()).score < 2) return 'Juda kuchsiz — uzunroq qiling yoki ikkinchi so‘z qo‘shing';
  return '';
}
const REC_ABC = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
function genRecovery() { let c = ''; for (let i = 0; i < 24; i++) c += REC_ABC[randInt(32)]; return c.match(/.{4}/g).join('-'); }
const normRec = c => c.toUpperCase().replace(/[^A-Z0-9]/g, '');
const recBox = code => `<div class="gen-out" style="text-align:center;letter-spacing:2px;font-size:20px">${code.split('-').map((g, i) => `<span style="white-space:nowrap"><small style="color:var(--m);font-size:11px">${i + 1}</small> ${esc(g)}</span>`).join(' &nbsp;')}</div>`;
async function recWrap(code, dekRaw) {
  const salt = rnd(16), kek = await kekFromBytes(enc.encode(normRec(code)), salt);
  return { salt: b64(salt), wrap: await seal(kek, dekRaw, 'dek-rec'), created: now() };
}
async function kekFromBytes(bytes, salt) { const bits = await pbkdf2Bits(bytes, salt); const k = await aesKey(bits); wipe(bits); return k; }
async function createVault(pin, word, code) {
  const salt = rnd(16), dekRaw = rnd(32);
  const kek = await kekFrom('', pin, word, salt, ITER);
  const dek = await aesKey(dekRaw);
  S.meta = { v: 1, f: 2, app: 'ayub-seyf', created: now(), salt: b64(salt), iter: ITER,
    wrap: await seal(kek, dekRaw, 'dek'), rec: await recWrap(code, dekRaw), fails: 0, lockMin: 3 };
  S.dekRaw = dekRaw; S.dek = dek;
  S.vault = { items: [], gen: { ...GEN_DEF }, updated: now() };
  await persistVault();
  try { navigator.storage?.persist?.(); } catch (_) {}
}
function busy(msg) { app.innerHTML = `<div class="auth">${brand()}<div class="panel" style="text-align:center"><div class="spin"></div><p class="sub" style="margin:0">${esc(msg)}</p></div></div>`; }

/* ---------- PIN pad ---------- */
function pinScreen({ title, sub, brandSub, step, of = 2, onDone, back, extra = '', backLabel = 'Orqaga' }) {
  let pin = '';
  app.innerHTML = `<div class="auth">${brand(brandSub)}${steps(step, of)}<div class="panel" style="text-align:center">
    <h2>${esc(title)}</h2><p class="sub">${esc(sub)}</p>
    <div class="pin-dots" id="dots">${'<i></i>'.repeat(6)}</div>
    <div class="pad">${[1,2,3,4,5,6,7,8,9].map(n => `<button data-n="${n}">${n}</button>`).join('')}
      <button class="x" data-x="back">${backLabel}</button><button data-n="0">0</button><button class="x" data-x="del">O‘chirish</button></div>
    <div class="err" id="er">${esc(pinScreen.err || '')}</div>${extra}</div></div>`;
  pinScreen.err = '';
  const dots = $('#dots'), draw = () => [...dots.children].forEach((d, i) => d.classList.toggle('on', i < pin.length));
  const press = async n => {
    if (pin.length >= 6) return; pin += n; vibrate(8); draw();
    if (pin.length === 6) {
      const r = await onDone(pin);
      if (r !== true && $('#dots')) { $('#er').textContent = r || ''; dots.classList.add('shake'); vibrate([40, 40, 40]);
        setTimeout(() => { pin = ''; draw(); dots.classList.remove('shake'); }, 420); }
    }
  };
  app.querySelectorAll('[data-n]').forEach(b => b.onclick = () => press(b.dataset.n));
  app.querySelector('[data-x=del]').onclick = () => { pin = pin.slice(0, -1); draw(); };
  app.querySelector('[data-x=back]').onclick = back || (() => {});
  if (!back) app.querySelector('[data-x=back]').style.visibility = 'hidden';
  pinScreen.key = e => { if (/^\d$/.test(e.key)) press(e.key); else if (e.key === 'Backspace') { pin = pin.slice(0, -1); draw(); } };
}
document.addEventListener('keydown', e => { if ($('.pad') && !$('.sheet') && pinScreen.key) pinScreen.key(e); });

/* ---------- UNLOCK ---------- */
function renderUnlock() {
  const u = S.unlock, st = u.step || 1;
  const left = lockoutLeft();
  if (left > 0) {
    app.innerHTML = `<div class="auth">${brand('Vaqtincha bloklangan')}<div class="panel" style="text-align:center">
      <h2>Ko‘p xato urinish</h2><p class="sub">Xavfsizlik uchun seyf vaqtincha yopildi. Kuting:</p>
      <div class="lockcount" id="lc"></div><p class="sub" style="margin:0">Har bir keyingi xatodan so‘ng kutish vaqti ikki barobar oshadi.</p></div></div>`;
    const tick = () => { const l = lockoutLeft(); if (!$('#lc')) return; if (l <= 0) return render();
      const s = Math.ceil(l / 1000); $('#lc').textContent = `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`; setTimeout(tick, 500); };
    return tick();
  }
  const bio = !!S.meta.bio;
  // eski 3 bosqichli seyf: avval bosh parol
  if (F3() && st === 1) {
    app.innerHTML = `<div class="auth">${brand('Seyf qulflangan')}${steps(1, 3)}<div class="panel">
      <h2>Bosh parol</h2><p class="sub">Bu seyf eski usulda yaratilgan. Ochgach, Sozlamalarda 2 bosqichli kirishga o‘tishingiz mumkin.</p>
      <form id="fm"><div class="inp"><input id="mp" type="password" autocomplete="current-password" autofocus>${eyeBtn('mp')}</div>
      <div class="err" id="er">${esc(u.err || '')}</div><button class="btn" type="submit">Davom etish</button>
      <button class="btn ghost" type="button" id="fg" style="border:0;font-size:13.5px;color:var(--m)">Unutdim — tiklash kaliti bilan ochish</button></form></div></div>`;
    $('#fm').onsubmit = e => { e.preventDefault(); const v = $('#mp').value; if (!v) return; u.master = v; u.err = ''; u.step = 2; render(); };
    $('#fg').onclick = () => { u.step = 'rec'; u.err = ''; render(); };
    return;
  }
  const pinStep = F3() ? 2 : 1;
  if (st === pinStep) {
    pinScreen.err = u.err; u.err = '';
    pinScreen({ title: 'PIN kod', sub: '6 xonali PIN ni tering.', brandSub: 'Seyf qulflangan', step: F3() ? 2 : 1, of: F3() ? 3 : 2,
      backLabel: F3() ? 'Orqaga' : '', back: F3() ? () => { u.step = 1; render(); } : null,
      extra: `${bio ? `<button class="btn bio-btn" type="button" id="bio"><span class="bio-ic">${I.finger}${I.face}</span> Barmoq izi / Face ID</button>` : ''}
        <button class="btn ghost" type="button" id="fg" style="border:0;font-size:13.5px;color:var(--m);margin-top:6px">Unutdim — tiklash kaliti bilan ochish</button>
        <p class="note" style="margin-top:6px">${S.meta.fails ? `Xato urinishlar: ${S.meta.fails}` : 'Ma’lumotlaringiz faqat shu qurilmada'}</p>`,
      onDone: pin => { u.pin = pin; u.step = pinStep + 1; render(); return true; } });
    $('#fg').onclick = () => { u.step = 'rec'; u.err = ''; render(); };
    if (bio) {
      $('#bio').onclick = () => bioUnlock();
      if (!u.bioTried) { u.bioTried = true; setTimeout(() => { if ($('#bio') && !S.dek) bioUnlock(); }, 350); }
    }
    return;
  }
  if (st === 'rec') {
    app.innerHTML = `<div class="auth">${brand('Tiklash')}<div class="panel">
      <h2>Tiklash kaliti</h2><p class="sub">Seyf yaratilganda qog‘ozga yozib olgan 24 belgili kalitni kiriting. Ochilgach yangi PIN va maxfiy so‘z o‘rnatasiz.</p>
      <form id="fm"><textarea class="ta" id="rc" autocapitalize="characters" autocomplete="off" spellcheck="false" placeholder="XXXX-XXXX-XXXX-XXXX-XXXX-XXXX" style="text-transform:uppercase;font-family:ui-monospace,Menlo,monospace;letter-spacing:1px;min-height:70px"></textarea>
      <div class="err" id="er"></div>
      <div class="row"><button class="btn ghost" type="button" id="bk">Orqaga</button><button class="btn" type="submit">Ochish</button></div></form></div></div>`;
    $('#bk').onclick = () => { u.step = 1; u.bioTried = true; render(); };
    $('#fm').onsubmit = async e => { e.preventDefault(); const c = normRec($('#rc').value);
      if (c.length !== 24) return $('#er').textContent = 'Kalit 24 ta belgidan iborat bo‘lishi kerak';
      if (!S.meta.rec) return $('#er').textContent = 'Bu seyfda tiklash kaliti yo‘q';
      busy('Seyf ochilmoqda…');
      try { const kek = await kekFromBytes(enc.encode(c), unb64(S.meta.rec.salt));
        const dekRaw = await open(kek, S.meta.rec.wrap, 'dek-rec'); S.mustReset = true; await finishUnlock(dekRaw); }
      catch (_) { failUnlock(); } };
    return;
  }
  app.innerHTML = `<div class="auth">${brand('Seyf qulflangan')}${steps(F3() ? 3 : 2, F3() ? 3 : 2)}<div class="panel">
    <h2>Maxfiy so‘z</h2><p class="sub">Oxirgi himoya qavati.</p>
    <form id="fm"><div class="inp"><input id="wd" type="password" autocomplete="off" autofocus>${eyeBtn('wd')}</div>
    <div class="err" id="er"></div>
    <div class="row"><button class="btn ghost" type="button" id="bk">Orqaga</button><button class="btn" type="submit">${I.lock} Ochish</button></div></form></div></div>`;
  $('#bk').onclick = () => { u.step = pinStep; u.bioTried = true; render(); };
  $('#fm').onsubmit = async e => { e.preventDefault(); const w = $('#wd').value; if (!w.trim()) return; await tryUnlock(F3() ? u.master : '', u.pin, w); };
}
async function tryUnlock(master, pin, word) {
  busy('Seyf ochilmoqda…');
  let dekRaw = null;
  try { dekRaw = await open(await kekFrom(master, pin, word, unb64(S.meta.salt), S.meta.iter), S.meta.wrap, 'dek'); } catch (_) {}
  if (dekRaw) return finishUnlock(dekRaw).catch(() => failUnlock());
  const d = await tryDecoy(pin);
  if (d) return finishUnlock(d, true).catch(() => failUnlock());
  failUnlock();
}
async function finishUnlock(dekRaw, decoy = false) {
  const dek = await aesKey(dekRaw);
  const vault = JSON.parse(dec.decode(await open(dek, decoy ? S.meta.decoy.vault : S.meta.vault, 'vault')));
  S.dekRaw = dekRaw; S.dek = dek; S.vault = vault; S.isDecoy = decoy; S.vault.gen ||= { ...GEN_DEF };
  S.vault.items.forEach(i => { i.type ||= 'login'; i.files ||= []; });
  const fails = S.meta.fails || 0;
  S.meta.fails = 0; S.meta.lastOpen = now(); saveMeta(S.meta);
  S.unlock = {}; S.lastAct = now(); S.view = 'list'; S.cat = 'Hammasi'; render(); vibrate(20);
  if (decoy) return;
  if (S.mustReset) { S.mustReset = false; changeCreds(true); }
  if (fails) toast(`Diqqat: oxirgi ochilishdan beri ${fails} ta xato urinish bo‘lgan`);
  await tgSync(true); await syncNow(true); autoBackupCheck();
}
function failUnlock() {
  S.meta.fails = (S.meta.fails || 0) + 1; S.meta.lastFail = now(); saveMeta(S.meta);
  S.unlock = { step: 1, bioTried: true, err: 'PIN yoki maxfiy so‘z noto‘g‘ri. Qaytadan urinib ko‘ring.' };
  vibrate([60, 40, 60]); render();
}

/* ---------- biometrics (WebAuthn PRF) ---------- */
const bioSupported = () => !!(window.PublicKeyCredential && navigator.credentials && window.isSecureContext);
async function prfGet(credId, prfSalt) {
  const cred = await navigator.credentials.get({ publicKey: {
    challenge: rnd(32), timeout: 60000, userVerification: 'required',
    allowCredentials: [{ type: 'public-key', id: unb64(credId) }],
    extensions: { prf: { eval: { first: unb64(prfSalt) } } } } });
  const r = cred.getClientExtensionResults();
  if (!r.prf || !r.prf.results || !r.prf.results.first) throw new Error('noprf');
  return r.prf.results.first;
}
async function enableBio() {
  if (!bioSupported() || !(await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable?.().catch(() => false)))
    return toast('Bu telefonda barmoq izi / Face ID sozlanmagan yoki brauzer qo‘llamaydi');
  const ok = await askCreds('Barmoq izi / Face ID ni yoqish uchun PIN va maxfiy so‘zni tasdiqlang');
  if (ok == null) return;
  try {
    const cred = await navigator.credentials.create({ publicKey: {
      challenge: rnd(32), rp: { name: appName() },
      user: { id: rnd(16), name: 'seyf', displayName: appName() },
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
      authenticatorSelection: { authenticatorAttachment: 'platform', userVerification: 'required', residentKey: 'preferred' },
      timeout: 60000, extensions: { prf: {} } } });
    const ext = cred.getClientExtensionResults();
    if (!ext.prf || ext.prf.enabled === false) throw new Error('noprf');
    const credId = b64(new Uint8Array(cred.rawId)), prfSalt = b64(rnd(32)), salt2 = rnd(16);
    const out = await prfGet(credId, prfSalt);
    const kek = await bioKek(salt2, out);
    S.meta.bio = { v: 2, credId, prfSalt, salt2: b64(salt2), wrap: await seal(kek, S.dekRaw, 'dek-bio') };
    saveMeta(S.meta); toast('Barmoq izi / Face ID yoqildi ✅'); vibrate(30); render();
  } catch (e) {
    toast(e.message === 'noprf' ? 'Bu brauzer biometrik kalitni qo‘llamaydi — Chrome’ni yangilang' : 'Barmoq izi / Face ID yoqilmadi');
  }
}
let bioBusy = false;
async function bioUnlock() {
  if (bioBusy) return; bioBusy = true;
  const btn = $('#bio'); btn && btn.classList.add('scanning');
  try {
    const b = S.meta.bio, out = await prfGet(b.credId, b.prfSalt);
    const kek = await bioKek(unb64(b.salt2), out);
    const dekRaw = await open(kek, b.wrap, 'dek-bio');
    await finishUnlock(dekRaw);
  } catch (e) {
    btn && btn.classList.remove('scanning');
    // bekor qilish yoki tanimaslik — xato urinish hisoblanmaydi, PIN bilan davom etish mumkin
    if (e && e.name === 'OperationError') failUnlock();
    else { const er = $('#er'); if (er) er.textContent = e?.name === 'NotAllowedError' ? 'Bekor qilindi — PIN bilan kiring' : 'Barmoq izi / Face ID ishlamadi — PIN bilan kiring'; }
  } finally { bioBusy = false; }
}

/* ---------- MAIN ---------- */
function renderMain() {
  const v = S.view;
  let body = '';
  if (v === 'list') body = viewList();
  else if (v === 'gen') body = viewGen();
  else if (v === 'health') body = viewHealth();
  else body = viewSettings();
  const nav = [['list', I.key, 'Parollar'], ['gen', I.dice, 'Generator'], ['health', I.health, 'Xavfsizlik'], ['set', I.gear, 'Sozlamalar']];
  app.innerHTML = `${body}
    ${v === 'list' ? `<button class="fab" id="add" aria-label="Qo‘shish">${I.plus}</button>` : ''}
    <nav class="nav"><div class="nav-logo logo mini ${S.meta?.brand?.logo ? 'has-img' : ''}">${logoInner()}</div>${nav.map(([k, ic, t]) => `<button data-v="${k}" class="${v === k ? 'on' : ''}">${ic}<span>${t}</span></button>`).join('')}
      <button class="nav-lock" id="lk2">${I.lock}<span>Qulflash</span></button></nav>`;
  app.querySelectorAll('.nav [data-v]').forEach(b => b.onclick = () => { S.view = b.dataset.v; render(); window.scrollTo(0, 0); });
  $('#lk') && ($('#lk').onclick = () => lock('Seyf qulflandi'));
  $('#lk2') && ($('#lk2').onclick = () => lock('Seyf qulflandi'));
  if (v === 'list') bindList(); else if (v === 'gen') bindGen(); else if (v === 'health') bindHealth(); else bindSettings();
}
const topBar = (title, withSearch) => `<div class="top"><div class="bar"><div class="logo mini ${S.meta?.brand?.logo ? 'has-img' : ''}">${logoInner()}</div><h1>${esc(title)}</h1>
  <button class="icon-btn" id="lk" aria-label="Qulflash">${I.lock}</button></div>
  ${withSearch ? `<div class="search">${I.search}<input id="q" type="search" placeholder="Qidirish: nom, login, sayt…" value="${esc(S.q)}" autocomplete="off"></div>` : ''}</div>`;

/* ================= yozuv turlari ================= */
const TYPES = {
  login: { t: 'Login va parol', ic: 'key', cat: '' },
  card: { t: 'Bank kartasi', ic: 'card', cat: 'Bank va to‘lov' },
  wifi: { t: 'Wi-Fi tarmoq', ic: 'wifi', cat: 'Wi-Fi' },
  note: { t: 'Maxfiy zametka', ic: 'note', cat: 'Boshqa' },
  doc: { t: 'Hujjat va fayllar', ic: 'doc', cat: 'Boshqa' },
};
const typeOf = it => TYPES[it.type] ? it.type : 'login';
const hasPass = it => (typeOf(it) === 'login' || typeOf(it) === 'wifi') && !!it.pass;
const touch = it => { it.updated = now(); return it; };
const digitsOnly = s => String(s || '').replace(/\D/g, '');
const fmtCard = n => digitsOnly(n).replace(/(.{4})/g, '$1 ').trim();
function cardBrand(n) {
  const d = digitsOnly(n);
  if (/^(8600|5614)/.test(d)) return 'Uzcard'; if (/^9860/.test(d)) return 'Humo';
  if (/^4/.test(d)) return 'Visa'; if (/^(5[1-5]|2[2-7])/.test(d)) return 'Mastercard'; if (/^(62)/.test(d)) return 'UnionPay';
  return 'Karta';
}
const CHIPS = {
  'Hammasi': () => true, '★ Sevimli': it => it.fav, '2FA': it => !!it.totp,
  'Kartalar': it => typeOf(it) === 'card', 'Wi-Fi': it => typeOf(it) === 'wifi',
  'Zametkalar': it => typeOf(it) === 'note', 'Hujjatlar': it => typeOf(it) === 'doc' || (it.files || []).length,
};

function filtered() {
  const q = S.q.trim().toLowerCase(), chip = CHIPS[S.cat];
  return S.vault.items.filter(it => (chip ? chip(it) : typeOf(it) === 'login' && it.cat === S.cat) &&
    (!q || [it.title, it.user, it.url, it.notes, it.cat, it.ssid, it.holder, it.kind, it.docNum, ...(it.files || []).map(f => f.name)]
      .some(x => (x || '').toLowerCase().includes(q))))
    .sort((a, b) => (b.fav - a.fav) || a.title.localeCompare(b.title));
}
const TYPE_COLORS = { card: '#f3d58a', wifi: '#b8f0d0', note: '#e6d7ff', doc: '#ffd9b3' };
function avatar(it) {
  const ty = typeOf(it), c = ty === 'login' ? (CAT_COLORS[it.cat] || '#C8DED2') : TYPE_COLORS[ty];
  const badge = ty === 'login' ? `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${CAT_ICON[it.cat] || CAT_ICON['Boshqa']}</svg>` : I[TYPES[ty].ic];
  const face = ty === 'login' ? esc((it.title || '?').trim()[0]?.toUpperCase() || '?') : I[TYPES[ty].ic];
  return `<div class="av ${ty !== 'login' ? 'av-t' : ''}" style="--c:${c}"><span>${face}</span>${ty === 'login' ? `<i class="badge">${badge}</i>` : ''}</div>`;
}
function subtitle(it) {
  const ty = typeOf(it), nf = (it.files || []).length;
  const clip = nf ? ` · 📎 ${nf}` : '';
  if (ty === 'card') return `${cardBrand(it.cardNum)} •••• ${digitsOnly(it.cardNum).slice(-4) || '—'}${it.exp ? ' · ' + it.exp : ''}${clip}`;
  if (ty === 'wifi') return `${it.ssid || 'Tarmoq'}${clip}`;
  if (ty === 'note') return `Maxfiy zametka${clip}`;
  if (ty === 'doc') return `${it.kind || 'Hujjat'}${nf ? ` · ${nf} ta fayl` : ''}`;
  return (it.user || it.cat) + clip;
}
function copyVal(it) {
  const ty = typeOf(it);
  if (ty === 'card') return [digitsOnly(it.cardNum), 'Karta raqami'];
  if (ty === 'note') return [it.notes, 'Zametka'];
  if (ty === 'doc') return [it.docNum, 'Hujjat raqami'];
  return [it.pass, 'Parol'];
}
function reminderBanner() {
  if (S.isDecoy) return '';
  const a = analyze(), n = a.old.length + a.pwned.length;
  if (!n || (S.vault.remindLater || 0) > now()) return '';
  return `<div class="banner">${I.alert}<div><b>${a.pwned.length ? `${a.pwned.length} ta parol internetga sizib chiqqan` : `${a.old.length} ta parol 6 oydan beri o‘zgarmagan`}</b>
    <span>Xavfsizlik uchun ularni almashtirish tavsiya etiladi.</span>
    <div class="bn-row"><button id="bnGo">Ko‘rish</button><button id="bnLater" class="ghost">Keyinroq</button></div></div></div>`;
}
function itemRows() {
  const list = filtered();
  if (!S.vault.items.length) return `<div class="empty"><div class="big logo ${S.meta?.brand?.logo ? 'has-img' : ''}" style="border-radius:28px">${logoInner()}</div><b>Seyf hali bo‘sh</b><p>Pastdagi “+” tugmasi bilan parol, karta, Wi-Fi, zametka yoki hujjat qo‘shing. Sozlamalardan Google parollarini ham import qilsa bo‘ladi.</p></div>`;
  if (!list.length) return `<div class="empty"><div class="tile" style="width:64px;height:64px;border-radius:20px;margin:0 auto 12px;display:grid">${I.search}</div>Hech narsa topilmadi</div>`;
  return `<div class="sec">${list.length} ta yozuv</div>` + list.map((it, i) => `<button class="item" data-id="${it.id}" style="animation-delay:${Math.min(i, 12) * 25}ms">
    ${avatar(it)}<div class="t"><b>${it.fav ? '★ ' : ''}${esc(it.title)}${it.tg ? ' <small class="tag">Telegram</small>' : ''}${it.pwned ? ' <small class="tag bad">sizgan</small>' : ''}</b>
    <span>${esc(subtitle(it))}</span>${it.totp ? `<span class="otp-mini" data-totp="${it.id}">••• •••</span>` : ''}</div>
    ${copyVal(it)[0] ? `<span class="cp" data-cp="${it.id}" role="button" aria-label="Nusxalash">${I.copy}</span>` : ''}</button>`).join('');
}
function viewList() {
  const present = Object.keys(CHIPS).filter((c, i) => i < 2 || S.vault.items.some(CHIPS[c]));
  const cats = [...present, ...CATS.filter(c => S.vault.items.some(i => typeOf(i) === 'login' && i.cat === c))];
  return `${topBar(appName(), true)}
    ${reminderBanner()}
    <div class="chips">${cats.map(c => `<button class="chip ${S.cat === c ? 'on' : ''}" data-c="${esc(c)}">${esc(c)}</button>`).join('')}</div>
    <div class="list" id="lst">${itemRows()}</div>`;
}
function bindList() {
  const q = $('#q');
  q.oninput = () => { S.q = q.value; $('#lst').innerHTML = itemRows(); bindRows(); tickTotp(); };
  app.querySelectorAll('[data-c]').forEach(b => b.onclick = () => { S.cat = b.dataset.c; render(); });
  $('#add').onclick = typePicker;
  $('#bnGo') && ($('#bnGo').onclick = () => { S.view = 'health'; render(); });
  $('#bnLater') && ($('#bnLater').onclick = async () => { S.vault.remindLater = now() + 7 * 864e5; await persistVault(); render(); });
  bindRows(); tickTotp();
}
function bindRows() {
  app.querySelectorAll('.item').forEach(b => b.onclick = e => {
    const cp = e.target.closest('[data-cp]'); const it = S.vault.items.find(x => x.id === b.dataset.id);
    if (cp) { e.stopPropagation(); const [v, l] = copyVal(it); copyText(v, l + ' nusxalandi'); return; }
    viewSheet(it);
  });
}
function typePicker() {
  const s = openSheet(`<h2>Nima qo‘shamiz?</h2><div class="types">${Object.entries(TYPES).map(([k, v]) =>
    `<button class="type" data-t="${k}"><i class="tile">${I[v.ic]}</i><b>${v.t}</b></button>`).join('')}</div>`);
  s.querySelectorAll('[data-t]').forEach(b => b.onclick = () => editSheet(null, b.dataset.t));
}

/* ---------- sheets ---------- */
let sheetUrls = [];
function openSheet(html) {
  closeSheet();
  const o = document.createElement('div'); o.className = 'overlay'; o.id = 'ov';
  const s = document.createElement('div'); s.className = 'sheet'; s.id = 'sh'; s.innerHTML = '<div class="grab"></div>' + html;
  o.onclick = closeSheet; document.body.append(o, s); return s;
}
function closeSheet() { $('#ov')?.remove(); $('#sh')?.remove(); sheetUrls.forEach(u => URL.revokeObjectURL(u)); sheetUrls = []; }

const MASK = '••••••••••••';
function fld(label, value, { secret = false, mono = false, key = '', link = false, extraBtn = '' } = {}) {
  if (!value) return '';
  return `<div class="fld"><div class="v"><small>${label}</small><div class="${mono ? 'mono' : ''}" ${secret ? `data-secret="${key}"` : ''} style="white-space:pre-wrap">${secret ? MASK : esc(value)}</div></div>
    ${extraBtn}${link && /^https?:\/\//i.test(value) ? `<button data-open="${esc(value)}">${I.link}</button>` : ''}
    ${secret ? `<button data-reveal="${key}">${I.eye}</button>` : ''}<button data-copy="${key}">${I.copy}</button></div>`;
}
function viewSheet(it) {
  const ty = typeOf(it), st = hasPass(it) ? strength(it.pass) : null;
  const vals = {
    user: it.user, pass: it.pass, url: it.url, notes: it.notes, cardNum: fmtCard(it.cardNum), holder: it.holder, exp: it.exp, cvv: it.cvv,
    cardPin: it.cardPin, ssid: it.ssid, docNum: it.docNum, kind: it.kind, issued: it.issued, expires: it.expires,
  };
  const expired = ty === 'doc' && it.expires && new Date(it.expires) < new Date();
  let body = '';
  if (ty === 'login') body = fld('Login / email / telefon', it.user, { key: 'user' }) +
      fld(`Parol <span style="color:${st.color}">· ${st.label}</span>${it.pwned ? ` <span class="tag bad">${it.pwned.toLocaleString('ru-RU')} marta sizgan</span>` : ''}`, it.pass, { secret: true, mono: true, key: 'pass' }) +
      (it.totp ? `<div class="fld otp"><div class="v"><small>2FA kod</small><div class="mono otp-big" data-totp="${it.id}">••• •••</div></div><div class="otp-ring" data-ring="${it.id}"></div><button data-copy="totp">${I.copy}</button></div>` : '') +
      fld('Sayt / ilova', it.url, { key: 'url', link: true });
  if (ty === 'card') body = `<div class="cardface"><div class="cf-top"><b>${esc(it.bank || cardBrand(it.cardNum))}</b><span>${esc(cardBrand(it.cardNum))}</span></div>
      <div class="cf-num mono" data-secret="cardNum">•••• •••• •••• ${esc(digitsOnly(it.cardNum).slice(-4))}</div>
      <div class="cf-bot"><span>${esc(it.holder || '')}</span><span>${esc(it.exp || '')}</span></div></div>
      <div class="row" style="margin-top:0"><button class="btn ghost" data-reveal="cardNum">${I.eye} Raqamni ko‘rsatish</button><button class="btn ghost" data-copy="cardNum">${I.copy} Nusxalash</button></div>` +
      fld('Amal qilish muddati', it.exp, { key: 'exp' }) + fld('CVV / CVC', it.cvv, { secret: true, mono: true, key: 'cvv' }) + fld('Karta PIN kodi', it.cardPin, { secret: true, mono: true, key: 'cardPin' });
  if (ty === 'wifi') body = fld('Tarmoq nomi (SSID)', it.ssid, { key: 'ssid' }) + fld('Wi-Fi paroli', it.pass, { secret: true, mono: true, key: 'pass' }) +
      `<button class="btn" id="wq">${I.qr} Mehmonga QR kodni ko‘rsatish</button>`;
  if (ty === 'doc') body = fld('Hujjat turi', it.kind, { key: 'kind' }) + fld('Hujjat raqami', it.docNum, { mono: true, key: 'docNum' }) +
      fld('Berilgan sana', it.issued, { key: 'issued' }) +
      (it.expires ? `<div class="fld ${expired ? 'warnf' : ''}"><div class="v"><small>Amal qilish muddati${expired ? ' — <b>muddati o‘tgan!</b>' : ''}</small><div>${esc(it.expires)}</div></div></div>` : '');
  body += fld(ty === 'note' ? 'Zametka' : 'Izoh', it.notes, { key: 'notes', secret: ty === 'note' });
  const hist = (it.history || []);
  const s = openSheet(`<div style="display:flex;gap:12px;align-items:center">${avatar(it)}<div style="flex:1;min-width:0"><h2>${esc(it.title)}</h2>
      <div style="color:var(--m);font-size:13px">${esc(ty === 'login' ? it.cat : TYPES[ty].t)}</div></div>
      <button class="icon-btn ${it.fav ? 'faved' : ''}" id="fv" aria-label="Sevimli">${I.star}</button></div>
    ${body}
    <div class="files-h"><b>${I.clip} Fayllar va rasmlar</b><button class="mini-gen" id="af">+ Qo‘shish</button></div>
    <input type="file" id="aff" multiple class="hidden">
    <div class="files" id="fl">${filesHtml(it)}</div>
    ${hist.length ? `<details class="hist"><summary>${I.history} Eski parollar (${hist.length})</summary>${hist.map((h, i) => `<div class="fld"><div class="v"><small>${new Date(h.t).toLocaleDateString('uz-UZ')} gacha ishlatilgan</small><div class="mono" data-hist="${i}">${MASK}</div></div><button data-hrev="${i}">${I.eye}</button><button data-hcp="${i}">${I.copy}</button></div>`).join('')}</details>` : ''}
    <div class="row"><button class="btn ghost" id="ed">Tahrirlash</button><button class="btn danger" id="dl">O‘chirish</button></div>
    <div class="meta">Yaratilgan: ${new Date(it.created).toLocaleDateString('uz-UZ')}${hasPass(it) ? ` · Parol o‘zgargan: ${new Date(it.passChanged || it.created).toLocaleDateString('uz-UZ')}` : ''}</div>`);
  const shown = {};
  s.querySelectorAll('[data-reveal]').forEach(b => b.onclick = () => {
    const k = b.dataset.reveal; shown[k] = !shown[k];
    s.querySelectorAll(`[data-secret="${k}"]`).forEach(el => el.textContent = shown[k] ? vals[k] : (k === 'cardNum' ? `•••• •••• •••• ${digitsOnly(it.cardNum).slice(-4)}` : MASK));
    if (!b.classList.contains('btn')) b.innerHTML = shown[k] ? I.eyeOff : I.eye;
  });
  const labels = { user: 'Login', pass: 'Parol', url: 'Manzil', notes: 'Matn', cardNum: 'Karta raqami', exp: 'Muddat', cvv: 'CVV', cardPin: 'PIN', ssid: 'Tarmoq nomi', docNum: 'Raqam', kind: 'Turi', issued: 'Sana' };
  s.querySelectorAll('[data-copy]').forEach(b => b.onclick = async () => {
    const k = b.dataset.copy;
    if (k === 'totp') return copyText((await totpNow(it.totp)).code, '2FA kod');
    copyText(k === 'cardNum' ? digitsOnly(it.cardNum) : it[k], (labels[k] || 'Matn') + ' nusxalandi');
  });
  s.querySelectorAll('[data-open]').forEach(b => b.onclick = () => window.open(b.dataset.open, '_blank', 'noopener,noreferrer'));
  s.querySelectorAll('[data-hrev]').forEach(b => b.onclick = () => { const el = s.querySelector(`[data-hist="${b.dataset.hrev}"]`); el.textContent = el.textContent === MASK ? hist[b.dataset.hrev].p : MASK; });
  s.querySelectorAll('[data-hcp]').forEach(b => b.onclick = () => copyText(hist[b.dataset.hcp].p, 'Eski parol nusxalandi'));
  s.querySelector('#wq') && (s.querySelector('#wq').onclick = () => wifiQr(it));
  s.querySelector('#fv').onclick = async () => { it.fav = !it.fav; touch(it); await persistVault(); render(); viewSheet(it); };
  s.querySelector('#ed').onclick = () => editSheet(it);
  s.querySelector('#af').onclick = () => s.querySelector('#aff').click();
  s.querySelector('#aff').onchange = async e => { if (await attachFiles(it, e.target.files)) { touch(it); await persistVault(); render(); viewSheet(it); } };
  bindFiles(s, it);
  s.querySelector('#dl').onclick = async () => {
    if (!await ask(`“${it.title}” o‘chirilsinmi? Ichidagi fayllar ham o‘chadi. Buni qaytarib bo‘lmaydi.`, { ok: 'O‘chirish', danger: true })) return;
    for (const f of it.files || []) await fdel(f.id).catch(() => {});
    S.vault.items = S.vault.items.filter(x => x.id !== it.id); (S.vault.tomb ||= {})[it.id] = now();
    await persistVault(); closeSheet(); render(); toast('O‘chirildi');
  };
  tickTotp();
}

function editSheet(it, newType) {
  const isNew = !it; const ty = isNew ? (newType || 'login') : typeOf(it);
  it = it || { type: ty, cat: TYPES[ty].cat || (S.cat in CAT_COLORS ? S.cat : 'Ijtimoiy tarmoq') };
  const inp = (id, label, val, attrs = '') => `<label class="f">${label}</label><div class="inp"><input id="${id}" value="${esc(val)}" autocomplete="off" autocapitalize="off" ${attrs}></div>`;
  const pw = (id, label, val, gen = true) => `<label class="f" style="display:flex;justify-content:space-between;align-items:center">${label}${gen ? ` <button type="button" class="mini-gen" id="eg">⚡ Kuchli parol</button>` : ''}</label>
    <div class="inp"><input id="${id}" type="password" value="${esc(val)}" autocomplete="off" autocapitalize="off">${eyeBtn(id)}</div><div class="meter"><b id="mb"></b></div><div class="hint" id="mh"></div>`;
  let fields = '';
  if (ty === 'login') fields = `<label class="f">Kategoriya</label><div class="inp"><select id="ec">${CATS.map(c => `<option ${c === it.cat ? 'selected' : ''}>${esc(c)}</option>`).join('')}</select></div>` +
    inp('eu', 'Login / email / telefon', it.user) + pw('ep', 'Parol *', it.pass) + inp('el', 'Sayt yoki ilova manzili', it.url, 'placeholder="https://…" inputmode="url"') +
    `<label class="f" style="display:flex;justify-content:space-between;align-items:center">2FA kalit (ixtiyoriy) <button type="button" class="mini-gen" id="eq">${I.camera} QR dan olish</button></label>
     <div class="inp"><input id="eo" value="${esc(it.totp)}" autocomplete="off" autocapitalize="off" placeholder="JBSWY3DP… yoki otpauth://"></div><div class="hint" id="oh">Saytdagi “Authenticator ilova” QR kodini rasmga oling yoki kalitni kiriting</div>
     <input type="file" id="eqf" accept="image/*" capture="environment" class="hidden">`;
  if (ty === 'card') fields = inp('cn', 'Karta raqami *', fmtCard(it.cardNum), 'inputmode="numeric" maxlength="23" placeholder="8600 1234 5678 9012"') +
    `<div class="row" style="margin-top:0"><div>${inp('cx', 'Muddati', it.exp, 'placeholder="12/28" maxlength="5" inputmode="numeric"')}</div><div>${inp('cv', 'CVV', it.cvv, 'type="password" maxlength="4" inputmode="numeric"')}</div></div>` +
    inp('ch', 'Karta egasi', it.holder, 'autocapitalize="characters"') + inp('cb', 'Bank', it.bank, 'placeholder="Masalan: Kapitalbank"') + inp('cp', 'Karta PIN kodi', it.cardPin, 'type="password" maxlength="8" inputmode="numeric"');
  if (ty === 'wifi') fields = `<label class="f" style="display:flex;justify-content:space-between;align-items:center">Tarmoq nomi (SSID) * <button type="button" class="mini-gen" id="eq">${I.camera} QR dan olish</button></label>
     <div class="inp"><input id="ws" value="${esc(it.ssid)}" autocomplete="off"></div><input type="file" id="eqf" accept="image/*" capture="environment" class="hidden">` + pw('ep', 'Wi-Fi paroli', it.pass) +
    `<label class="f">Himoya turi</label><div class="inp"><select id="wt">${['WPA', 'WEP', 'nopass'].map(v => `<option value="${v}" ${(it.sec || 'WPA') === v ? 'selected' : ''}>${v === 'nopass' ? 'Parolsiz' : v + (v === 'WPA' ? '/WPA2/WPA3' : '')}</option>`).join('')}</select></div>`;
  if (ty === 'doc') fields = inp('dk', 'Hujjat turi', it.kind, 'placeholder="Pasport, ID karta, guvohnoma…" list="dkl"') +
    `<datalist id="dkl">${['Pasport', 'ID karta', 'Haydovchilik guvohnomasi', 'Tug‘ilganlik guvohnomasi', 'Diplom', 'Shartnoma', 'Sug‘urta', 'Texpasport'].map(v => `<option>${v}</option>`).join('')}</datalist>` +
    inp('dn', 'Hujjat raqami', it.docNum, 'autocapitalize="characters"') +
    `<div class="row" style="margin-top:0"><div>${inp('di', 'Berilgan sana', it.issued, 'type="date"')}</div><div>${inp('de', 'Amal qilish muddati', it.expires, 'type="date"')}</div></div>`;
  const s = openSheet(`<h2>${isNew ? 'Yangi: ' + TYPES[ty].t : 'Tahrirlash'}</h2>
    <form id="ef">
    ${inp('et', 'Nomi *', it.title, `maxlength="80" placeholder="${{ login: 'Masalan: Instagram', card: 'Masalan: Asosiy karta', wifi: 'Masalan: Uy Wi-Fi', note: 'Masalan: Seyf kodi', doc: 'Masalan: Mening pasportim' }[ty]}"`)}
    ${fields}
    <label class="f">${ty === 'note' ? 'Zametka *' : 'Izoh'}</label><textarea class="ta" id="en" maxlength="20000" ${ty === 'note' ? 'style="min-height:160px"' : ''}>${esc(it.notes)}</textarea>
    ${isNew ? `<label class="f">${I.clip} Fayl yoki rasm biriktirish</label><button type="button" class="btn ghost" id="pf" style="margin-top:0">${ty === 'doc' ? 'Hujjat rasmini tanlash / suratga olish' : 'Fayl tanlash'}</button>
      <input type="file" id="pff" multiple class="hidden" ${ty === 'doc' ? 'accept="image/*,application/pdf,*/*"' : ''}><div class="hint" id="pfl"></div>` : ''}
    <div class="err" id="er"></div>
    <div class="row"><button type="button" class="btn ghost" id="cn2">Bekor qilish</button><button class="btn" type="submit">Saqlash</button></div></form>`);
  const g = id => s.querySelector('#' + id);
  const ep = g('ep');
  if (ep) {
    const meter = () => { const st = strength(ep.value); g('mb').style.width = st.score * 25 + '%'; g('mb').style.background = st.color; g('mh').textContent = st.label; };
    ep.oninput = meter; meter();
    g('eg') && (g('eg').onclick = () => { ep.value = genPassword(S.vault.gen); ep.type = 'text'; meter(); vibrate(); });
  }
  bindEyes(s);
  if (isNew && ty === 'login') { let touched = false; g('ec').onchange = () => touched = true;
    g('et').oninput = () => { if (!touched) g('ec').value = guessCat(g('et').value, g('el')?.value || ''); }; }
  if (g('cn')) g('cn').oninput = e => { const p = e.target.selectionStart, v = fmtCard(e.target.value).slice(0, 23); e.target.value = v; };
  if (g('cx')) g('cx').oninput = e => { let v = digitsOnly(e.target.value).slice(0, 4); if (v.length > 2) v = v.slice(0, 2) + '/' + v.slice(2); e.target.value = v; };
  if (g('eo')) g('eo').oninput = async () => { const o = parseOtp(g('eo').value); g('oh').textContent = !g('eo').value ? 'Saytdagi “Authenticator ilova” QR kodini rasmga oling yoki kalitni kiriting' : o ? `✅ To‘g‘ri kalit · hozirgi kod: ${(await totpNow(g('eo').value)).code}` : '⚠️ Kalit noto‘g‘ri ko‘rinadi'; };
  if (g('eq')) { g('eq').onclick = () => g('eqf').click(); g('eqf').onchange = async e => {
    const txt = await readQrFromFile(e.target.files[0]); e.target.value = '';
    if (!txt) return toast('Rasmda QR kod topilmadi');
    if (ty === 'wifi') { const w = parseWifiQr(txt); if (!w) return toast('Bu Wi-Fi QR kodi emas'); g('ws').value = w.ssid; ep.value = w.pass; ep.oninput(); g('wt').value = w.sec; if (!g('et').value) g('et').value = w.ssid; return toast('Wi-Fi ma’lumotlari olindi'); }
    if (!parseOtp(txt)) return toast('Bu 2FA QR kodi emas');
    g('eo').value = txt; g('eo').oninput(); const o = parseOtp(txt); if (!g('et').value && o.issuer) g('et').value = o.issuer; if (!g('eu').value && o.account) g('eu').value = o.account; toast('2FA kalit olindi ✅');
  }; }
  let pending = [];
  if (g('pf')) { g('pf').onclick = () => g('pff').click(); g('pff').onchange = e => { pending = [...pending, ...e.target.files]; g('pfl').textContent = pending.map(f => `📎 ${f.name} (${fmtSize(f.size)})`).join('  '); }; }
  g('cn2').onclick = closeSheet;
  g('ef').onsubmit = async e => {
    e.preventDefault();
    const v = id => (g(id)?.value ?? '').trim(), er = g('er');
    const title = v('et'), t = now();
    if (!title) return er.textContent = 'Nomini kiriting';
    let data = { title, type: ty, notes: g('en').value };
    if (ty === 'login') { if (!ep.value) return er.textContent = 'Parolni kiriting';
      const otp = v('eo'); if (otp && !parseOtp(otp)) return er.textContent = '2FA kalit noto‘g‘ri';
      Object.assign(data, { cat: v('ec'), user: v('eu'), pass: ep.value, url: v('el'), totp: otp }); }
    if (ty === 'card') { const n = digitsOnly(v('cn')); if (n.length < 12) return er.textContent = 'Karta raqamini to‘liq kiriting';
      Object.assign(data, { cat: TYPES.card.cat, cardNum: n, exp: v('cx'), cvv: v('cv'), holder: v('ch').toUpperCase(), bank: v('cb'), cardPin: v('cp') }); }
    if (ty === 'wifi') { if (!v('ws')) return er.textContent = 'Tarmoq nomini kiriting';
      Object.assign(data, { cat: TYPES.wifi.cat, ssid: v('ws'), pass: ep.value, sec: v('wt') }); }
    if (ty === 'note') { if (!data.notes.trim()) return er.textContent = 'Zametka matnini yozing'; data.cat = 'Boshqa'; }
    if (ty === 'doc') Object.assign(data, { cat: 'Boshqa', kind: v('dk'), docNum: v('dn'), issued: v('di'), expires: v('de') });
    let rec;
    if (isNew) { rec = { id: uid(), created: t, updated: t, passChanged: t, fav: false, files: [], ...data }; S.vault.items.push(rec); }
    else { rec = it; if (data.pass !== undefined && rec.pass && rec.pass !== data.pass) { rec.passChanged = t; (rec.history ||= []).unshift({ p: rec.pass, t }); rec.history = rec.history.slice(0, 10); delete rec.pwned; }
      Object.assign(rec, data, { updated: t }); }
    if (pending.length) { er.textContent = 'Fayllar shifrlanmoqda…'; await attachFiles(rec, pending); }
    await persistVault(); closeSheet(); render(); toast(isNew ? 'Saqlandi va shifrlandi' : 'Yangilandi'); vibrate(20);
  };
}

/* ---------- generator ---------- */
function colorPw(p) { return [...p].map(c => /\d/.test(c) ? `<span class="d">${esc(c)}</span>` : /[^A-Za-z]/.test(c) ? `<span class="s">${esc(c)}</span>` : esc(c)).join(''); }
function viewGen() {
  const g = S.vault.gen;
  const tg = (k, t) => `<div class="tg"><span>${t}</span><label class="sw"><input type="checkbox" data-g="${k}" ${g[k] ? 'checked' : ''}><span></span></label></div>`;
  return `${topBar('Generator')}<div class="page">
    <div class="card"><div class="gen-out" id="go"></div><div class="hint" id="gs"></div>
      <div class="row"><button class="btn ghost" id="rg">${I.dice} Yangilash</button><button class="btn" id="cg">${I.copy} Nusxalash</button></div></div>
    <div class="card"><h3>Sozlash</h3>
      <div class="sl"><span>Uzunlik</span><input type="range" min="8" max="64" value="${g.len}" id="gl"><b id="gv">${g.len}</b></div>
      ${tg('upper', 'Katta harflar (A–Z)')}${tg('lower', 'Kichik harflar (a–z)')}${tg('digits', 'Raqamlar (0–9)')}${tg('sym', 'Belgilar (!@#$…)')}${tg('amb', 'Chalkash belgilarsiz (0/O, 1/l)')}</div></div>`;
}
function bindGen() {
  const g = S.vault.gen;
  const make = () => { const p = genPassword(g); make.p = p; $('#go').innerHTML = colorPw(p); const st = strength(p); $('#gs').innerHTML = `<span style="color:${st.color}">${st.label}</span> · ~${Math.round(st.bits)} bit`; };
  make();
  $('#rg').onclick = () => { make(); vibrate(); pop($('#rg')); $('#go').classList.remove('flip'); void $('#go').offsetWidth; $('#go').classList.add('flip'); };
  $('#cg').onclick = () => copyText(make.p, 'Parol nusxalandi');
  $('#gl').oninput = e => { g.len = +e.target.value; $('#gv').textContent = g.len; make(); };
  $('#gl').onchange = () => persistVault();
  app.querySelectorAll('[data-g]').forEach(c => c.onchange = () => { g[c.dataset.g] = c.checked; make(); persistVault(); });
}

/* ---------- health ---------- */
function analyze() {
  const items = S.vault.items.filter(hasPass), counts = {};
  items.forEach(i => counts[i.pass] = (counts[i.pass] || 0) + 1);
  const weak = items.filter(i => strength(i.pass).score <= 2);
  const reused = items.filter(i => counts[i.pass] > 1);
  const old = items.filter(i => now() - (i.passChanged || i.created) > 180 * 864e5);
  const pwned = items.filter(i => i.pwned > 0);
  const docsExp = S.vault.items.filter(i => typeOf(i) === 'doc' && i.expires && new Date(i.expires) < new Date(Date.now() + 30 * 864e5));
  const bad = new Set([...weak, ...reused, ...pwned].map(i => i.id));
  const score = items.length ? Math.round(100 * (items.length - bad.size) / items.length - old.length * 2) : 100;
  return { weak, reused, old, pwned, docsExp, total: items.length, score: Math.max(0, score) };
}
function viewHealth() {
  const a = analyze(), C = 2 * Math.PI * 42, col = a.score >= 80 ? '#78E6A5' : a.score >= 50 ? '#f3d58a' : '#ff9b8a';
  const lst = (arr, t) => arr.length ? `<div class="card"><h3>${t}</h3>${arr.map(it => `<button class="item" data-id="${it.id}">${avatar(it)}<div class="t"><b>${esc(it.title)}</b><span>${esc(it.pwned ? `${it.pwned.toLocaleString('ru-RU')} marta sizib chiqqan` : subtitle(it))}</span></div></button>`).join('')}</div>` : '';
  const last = S.vault.pwnedAt ? new Date(S.vault.pwnedAt).toLocaleDateString('uz-UZ') : 'hali tekshirilmagan';
  return `${topBar('Xavfsizlik')}<div class="page">
    <div class="card"><div class="score"><div class="ring"><svg width="96" height="96"><circle cx="48" cy="48" r="42" stroke="rgba(200,222,210,.15)" stroke-width="9" fill="none"/>
      <circle cx="48" cy="48" r="42" stroke="${col}" stroke-width="9" fill="none" stroke-linecap="round" stroke-dasharray="${C}" stroke-dashoffset="${C * (1 - a.score / 100)}"/></svg><b>${a.score}</b></div>
      <div><h3 style="margin:0 0 4px">${a.score >= 80 ? 'Ajoyib holat' : a.score >= 50 ? 'Yaxshilash mumkin' : 'Xavfli holat'}</h3>
      <div style="color:var(--m);font-size:13px;line-height:1.5">Kuchsiz, takroriy va sizib chiqqan parollarni almashtiring — bitta parol bir nechta joyda bo‘lsa, biri buzilganda hammasi xavf ostida.</div></div></div>
      <div style="margin-top:14px"><div class="stat"><span>Parolli yozuvlar</span><b>${a.total}</b></div>
      <div class="stat"><span>Internetga sizib chiqqan</span><b class="${a.pwned.length ? 'bad' : ''}">${a.pwned.length}</b></div>
      <div class="stat"><span>Kuchsiz parollar</span><b class="${a.weak.length ? 'bad' : ''}">${a.weak.length}</b></div>
      <div class="stat"><span>Takrorlangan parollar</span><b class="${a.reused.length ? 'bad' : ''}">${a.reused.length}</b></div>
      <div class="stat"><span>6 oydan beri o‘zgarmagan</span><b class="${a.old.length ? 'bad' : ''}">${a.old.length}</b></div></div></div>
    <div class="card"><h3>${I.alert} Sizib chiqqanmi?</h3>
      <div class="hint" style="margin-top:0">Parollaringiz xakerlar tarqatgan 900 milliondan ortiq o‘g‘irlangan parollar bazasida bor-yo‘qligini tekshiradi. Parolning o‘zi yuborilmaydi — faqat uning xeshidan 5 ta belgi.</div>
      <div class="hint" id="pwst">Oxirgi tekshiruv: ${last}</div>
      <button class="btn" id="pwc">${I.search} Hozir tekshirish</button></div>
    ${lst(a.pwned, 'Sizib chiqqan parollar — darhol almashtiring')}${lst(a.weak, 'Kuchsiz parollar')}${lst(a.reused, 'Takrorlangan parollar')}${lst(a.old, 'Eski parollar (6 oy+)')}${lst(a.docsExp, 'Muddati tugayotgan hujjatlar')}</div>`;
}
function bindHealth() {
  app.querySelectorAll('.item').forEach(b => b.onclick = () => viewSheet(S.vault.items.find(x => x.id === b.dataset.id)));
  $('#pwc').onclick = checkPwned;
}

/* ---------- Telegram ----------
 * Ilova ECDH P-256 kalit juftini yaratadi. Ochiq kalit serverga beriladi, yopiq kalit
 * faqat seyf ichida (shifrlangan) turadi. Bot kelgan parolni ochiq kalit bilan qulflaydi,
 * ilova uni ochib seyfga qo'shadi va serverdan o'chiradi. */
async function tgCall(path, body) {
  const r = await fetch(TG_API + path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw Object.assign(new Error(j.error || 'net'), { code: r.status });
  return j;
}
async function sha256b64(str) { return b64(new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(str)))); }
function guessCat(t, url) {
  const x = (t + ' ' + url).toLowerCase();
  if (/insta|telegram|facebook|tiktok|youtube|twitter|x\.com|vk|ok\.ru|whatsapp|threads|snap|linkedin/.test(x)) return 'Ijtimoiy tarmoq';
  if (/mail|pochta|outlook|yandex|icloud/.test(x)) return 'Pochta';
  if (/bank|click|payme|uzum|paynet|karta|visa|humo|uzcard|apelsin|anor|kapital|hamkor|ipak|tbc/.test(x)) return 'Bank va to‘lov';
  if (/wi-?fi|router|modem/.test(x)) return 'Wi-Fi';
  if (/pubg|steam|game|o'yin|o‘yin|free ?fire|playstation|xbox|epic/.test(x)) return 'O‘yinlar';
  if (/ish|work|crm|erp|vercel|github|supabase|admin/.test(x)) return 'Ish';
  return 'Ilovalar';
}
async function tgOpen(blob) {
  const t = S.vault.tg;
  const priv = await crypto.subtle.importKey('jwk', t.priv, { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
  const epk = await crypto.subtle.importKey('jwk', blob.epk, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const bits = await crypto.subtle.deriveBits({ name: 'ECDH', public: epk }, priv, 256);
  const h = await crypto.subtle.importKey('raw', bits, 'HKDF', false, ['deriveKey']);
  const key = await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: unb64(blob.salt), info: enc.encode('ayub-seyf-tg') }, h, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
  return JSON.parse(dec.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(blob.iv) }, key, unb64(blob.ct))));
}
let tgBusy = false;
async function tgSync(quiet = true) {
  const t = S.vault?.tg; if (!t || S.isDecoy || tgBusy || !navigator.onLine) return;
  tgBusy = true;
  try {
    const r = await tgCall('/pull', { id: t.id, token: t.token });
    if (r.linked && !t.linked) { t.linked = true; await persistVault(); if (S.view === 'set') render(); }
    const seen = new Set(S.vault.tgSeen || []), ack = [], added = [], drafts = {};
    for (const row of r.items) {
      if (seen.has(row.id)) { ack.push(row.id); continue; }
      let v; try { v = await tgOpen(row.blob); } catch (_) { ack.push(row.id); continue; } // eski kalit bilan qulflangan — tashlab yuboriladi
      if (row.field === 'item') { added.push(v); ack.push(row.id); }
      else (drafts[row.draft] ||= { ids: [], f: {}, at: row.created_at }), drafts[row.draft].ids.push(row.id), drafts[row.draft].f[row.field] = v.v;
    }
    for (const d of Object.values(drafts)) {
      if ('done' in d.f && d.f.title && d.f.pass) { added.push({ title: d.f.title, user: d.f.user || '', pass: d.f.pass, url: '' }); ack.push(...d.ids); }
      else if (Date.now() - new Date(d.at) > 864e5) ack.push(...d.ids); // 1 kundan ortiq chala qolgan /yangi
    }
    if (added.length) {
      const tm = now();
      for (const a of added) S.vault.items.push({ id: uid(), type: 'login', created: tm, updated: tm, passChanged: tm, fav: false, files: [], title: String(a.title).slice(0, 80),
        cat: guessCat(a.title, a.url || ''), user: a.user || '', pass: a.pass, url: a.url || '', notes: 'Telegram orqali qo‘shilgan', tg: true });
    }
    if (ack.length) {
      S.vault.tgSeen = [...seen, ...ack].slice(-500);
      await persistVault();
      await tgCall('/ack', { id: t.id, token: t.token, ids: ack }).catch(() => {});
    }
    if (added.length) { render(); vibrate(30); toast(`Telegramdan ${added.length} ta yangi parol qo‘shildi`); }
  } catch (e) {
    if (e.code === 401) { t.linked = false; t.broken = true; await persistVault(); if (!quiet) toast('Telegram ulanishi topilmadi — qayta ulang'); }
    else if (!quiet) toast('Telegram serveriga ulanib bo‘lmadi');
  } finally { tgBusy = false; }
}
async function tgConnect() {
  if (!navigator.onLine) return toast('Internet yo‘q');
  try {
    const kp = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    const priv = await crypto.subtle.exportKey('jwk', kp.privateKey), pub = await crypto.subtle.exportKey('jwk', kp.publicKey);
    const token = b64(rnd(32)), old = S.vault.tg;
    const r = await tgCall('/link', { pub: { x: pub.x, y: pub.y }, tokenHash: await sha256b64(token), id: old?.id, token: old?.token });
    if (!r.bot) { toast('Bot hali sozlanmagan (token qo‘yilmagan)'); await tgCall('/unlink', { id: r.id, token }).catch(() => {}); return; }
    S.vault.tg = { id: r.id, token, priv, pub: { kty: 'EC', crv: 'P-256', x: pub.x, y: pub.y }, bot: r.bot, linked: false, created: now() };
    S.vault.tgSeen = []; await persistVault();
    tgLinkSheet(r.bot, r.code);
  } catch (_) { toast('Telegram serveriga ulanib bo‘lmadi'); }
}
function tgLinkSheet(bot, code) {
  const url = `https://t.me/${encodeURIComponent(bot)}?start=${encodeURIComponent(code)}`;
  const s = openSheet(`<h2>Telegram'ni ulash</h2>
    <p class="sub" style="color:var(--m)">1) Pastdagi tugmani bosing — <b>@${esc(bot)}</b> ochiladi.<br>2) Telegramda <b>START</b> ni bosing.<br>3) Shu yerga qaytib, “Tekshirish”ni bosing.</p>
    <a class="btn" style="display:block;text-align:center;text-decoration:none" href="${esc(url)}" target="_blank" rel="noopener noreferrer">@${esc(bot)} ni ochish</a>
    <div class="fld"><div class="v"><small>Yoki botga shuni yuboring (15 daqiqa amal qiladi)</small><div class="mono">/start ${esc(code)}</div></div><button id="cc">${I.copy}</button></div>
    <div class="err" id="er"></div>
    <button class="btn ghost" id="ck">Tekshirish</button>`);
  s.querySelector('#cc').onclick = () => copyText('/start ' + code, 'Buyruq nusxalandi');
  const check = async () => {
    try { const r = await tgCall('/status', { id: S.vault.tg.id, token: S.vault.tg.token });
      if (r.linked) { S.vault.tg.linked = true; await persistVault(); closeSheet(); render(); toast('Telegram ulandi ✅'); vibrate(30); return true; }
      s.querySelector('#er').textContent = 'Hali ulanmadi. Telegramda START ni bosganingizga ishonch hosil qiling.';
    } catch (_) { s.querySelector('#er').textContent = 'Serverga ulanib bo‘lmadi'; }
  };
  s.querySelector('#ck').onclick = check;
  let n = 0; const poll = async () => { if (!$('#sh') || n++ > 60) return; if (await check() === true) return; setTimeout(poll, 4000); };
  setTimeout(poll, 5000);
}
async function tgDisconnect() {
  if (!await ask('Telegram uzilsinmi? Bot endi parol qabul qilmaydi. Seyfdagi parollar o‘chmaydi.', { ok: 'Uzish', danger: true })) return;
  const t = S.vault.tg;
  await tgSync(true);
  try { await tgCall('/unlink', { id: t.id, token: t.token }); } catch (_) {}
  delete S.vault.tg; S.vault.tgSeen = []; await persistVault(); render(); toast('Telegram uzildi');
}

/* ================= fayllar (IndexedDB, AES-GCM) =================
 * Har bir fayl seyf kaliti (DEK) bilan alohida shifrlanadi va qurilmadagi
 * IndexedDB'da saqlanadi. Yozuvda faqat fayl nomi, turi va hajmi turadi. */
const MAX_FILE = 25 * 1024 * 1024;
const fmtSize = n => n < 1024 ? n + ' B' : n < 1048576 ? (n / 1024).toFixed(0) + ' KB' : (n / 1048576).toFixed(1) + ' MB';
let _idb;
function idb() {
  return _idb ||= new Promise((res, rej) => {
    const r = indexedDB.open('ayub-seyf-files', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('f');
    r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error);
  });
}
async function idbDo(mode, fn) { const db = await idb(); return new Promise((res, rej) => { const tx = db.transaction('f', mode), st = tx.objectStore('f'); const r = fn(st); tx.oncomplete = () => res(r?.result); tx.onerror = () => rej(tx.error); }); }
const fput = (id, v) => idbDo('readwrite', s => s.put(v, id));
const fget = id => idbDo('readonly', s => s.get(id));
const fdel = id => idbDo('readwrite', s => s.delete(id));
async function fallEntries() { const db = await idb(); return new Promise((res, rej) => { const out = [], tx = db.transaction('f'), c = tx.objectStore('f').openCursor(); c.onsuccess = () => { const cur = c.result; if (cur) { out.push([cur.key, cur.value]); cur.continue(); } }; tx.oncomplete = () => res(out); tx.onerror = () => rej(tx.error); }); }

async function attachFiles(it, list) {
  let n = 0;
  for (const file of [...list]) {
    if (file.size > MAX_FILE) { toast(`${file.name} juda katta (25 MB gacha)`); continue; }
    try {
      const id = uid(), iv = rnd(12), buf = new Uint8Array(await file.arrayBuffer());
      const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode('file:' + id) }, S.dek, buf));
      wipe(buf);
      await fput(id, { iv, ct });
      (it.files ||= []).push({ id, name: file.name || 'fayl', mime: file.type || 'application/octet-stream', size: file.size, at: now() });
      n++;
    } catch (_) { toast('Faylni saqlab bo‘lmadi: ' + file.name); }
  }
  if (n) toast(`${n} ta fayl shifrlanib saqlandi`);
  return n;
}
async function fileBlob(f) {
  const rec = await fget(f.id); if (!rec) return null;
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: rec.iv, additionalData: enc.encode('file:' + f.id) }, S.dek, rec.ct);
  return new Blob([pt], { type: f.mime });
}
const isImg = f => /^image\//.test(f.mime);
function filesHtml(it) {
  const fs = it.files || [];
  if (!fs.length) return `<div class="hint" style="margin:4px 0 0">Hali fayl yo‘q. Pasport, ID karta rasmi, shartnoma PDF va h.k. qo‘shing — hammasi shifrlanadi.</div>`;
  return fs.map(f => `<button class="file" data-f="${f.id}">${isImg(f) ? `<span class="thumb" data-th="${f.id}">${I.image}</span>` : `<span class="thumb">${I.file}</span>`}
    <span class="fn">${esc(f.name)}</span><small>${fmtSize(f.size)}</small></button>`).join('');
}
async function bindFiles(s, it) {
  s.querySelectorAll('[data-f]').forEach(b => b.onclick = () => fileViewer(it, it.files.find(f => f.id === b.dataset.f)));
  for (const el of s.querySelectorAll('[data-th]')) {
    const f = it.files.find(x => x.id === el.dataset.th);
    try { const bl = await fileBlob(f); if (!bl) { el.innerHTML = I.alert; el.title = 'Bu fayl boshqa qurilmada'; continue; }
      const u = URL.createObjectURL(bl); sheetUrls.push(u); el.innerHTML = `<img src="${u}" alt="">`; } catch (_) {}
  }
}
async function fileViewer(it, f) {
  const bl = await fileBlob(f).catch(() => null);
  if (!bl) return toast('Bu fayl shu qurilmada yo‘q (boshqa qurilmada qo‘shilgan). Zaxira orqali ko‘chiring.');
  const u = URL.createObjectURL(bl);
  const s = openSheet(`<h2 style="word-break:break-all">${esc(f.name)}</h2><div class="hint" style="margin-top:0">${fmtSize(f.size)} · ${esc(f.mime)}</div>
    <div class="viewer">${isImg(f) ? `<img src="${u}" alt="">` : /pdf/.test(f.mime) ? `<div class="bigfile">${I.file}<b>PDF hujjat</b></div>` : `<div class="bigfile">${I.file}<b>${esc(f.name.split('.').pop().toUpperCase())} fayl</b></div>`}</div>
    <a class="btn" style="display:block;text-align:center;text-decoration:none" href="${u}" download="${esc(f.name)}">${I.down} Ochish / yuklab olish</a>
    <div class="row"><button class="btn ghost" id="fb">Orqaga</button><button class="btn danger" id="fd">${I.trash} O‘chirish</button></div>`);
  sheetUrls.push(u);
  s.querySelector('#fb').onclick = () => viewSheet(it);
  s.querySelector('#fd').onclick = async () => {
    if (!await ask(`“${f.name}” o‘chirilsinmi?`, { ok: 'O‘chirish', danger: true })) return;
    await fdel(f.id).catch(() => {}); it.files = it.files.filter(x => x.id !== f.id); touch(it); await persistVault(); render(); viewSheet(it); toast('Fayl o‘chirildi');
  };
}

/* ================= 2FA (TOTP, RFC 6238) ================= */
function b32dec(s) {
  const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; s = s.toUpperCase().replace(/[\s=-]/g, '');
  if (!s || /[^A-Z2-7]/.test(s)) return null;
  let bits = 0, val = 0; const out = [];
  for (const c of s) { val = (val << 5) | A.indexOf(c); bits += 5; if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; } }
  return out.length >= 5 ? new Uint8Array(out) : null;
}
function parseOtp(str) {
  str = String(str || '').trim(); if (!str) return null;
  let secret = str, digits = 6, period = 30, algo = 'SHA-1', issuer = '', account = '';
  if (/^otpauth:\/\//i.test(str)) {
    try { const u = new URL(str); if (u.host.toLowerCase() !== 'totp') return null;
      const lab = decodeURIComponent(u.pathname.slice(1)); [issuer, account] = lab.includes(':') ? lab.split(':') : ['', lab];
      secret = u.searchParams.get('secret') || ''; issuer = u.searchParams.get('issuer') || issuer;
      digits = +(u.searchParams.get('digits') || 6); period = +(u.searchParams.get('period') || 30);
      algo = { SHA1: 'SHA-1', SHA256: 'SHA-256', SHA512: 'SHA-512' }[(u.searchParams.get('algorithm') || 'SHA1').toUpperCase()] || 'SHA-1';
    } catch (_) { return null; }
  }
  const key = b32dec(secret); if (!key || ![6, 7, 8].includes(digits) || !(period > 0)) return null;
  return { key, digits, period, algo, issuer: issuer.trim(), account: account.trim() };
}
const otpCache = {};
async function totpNow(str) {
  const o = parseOtp(str); if (!o) return { code: '', left: 0 };
  const t = Math.floor(Date.now() / 1000), ctr = Math.floor(t / o.period), left = o.period - (t % o.period);
  const ck = str + ':' + ctr; if (otpCache[ck]) return { code: otpCache[ck], left, period: o.period };
  const msg = new Uint8Array(8); let c = ctr; for (let i = 7; i >= 0; i--) { msg[i] = c & 255; c = Math.floor(c / 256); }
  const k = await crypto.subtle.importKey('raw', o.key, { name: 'HMAC', hash: o.algo }, false, ['sign']);
  const h = new Uint8Array(await crypto.subtle.sign('HMAC', k, msg)), off = h[h.length - 1] & 15;
  const bin = ((h[off] & 127) << 24) | (h[off + 1] << 16) | (h[off + 2] << 8) | h[off + 3];
  const code = String(bin % 10 ** o.digits).padStart(o.digits, '0');
  otpCache[ck] = code; return { code, left, period: o.period };
}
const fmtOtp = c => c.length === 6 ? c.slice(0, 3) + ' ' + c.slice(3) : c;
async function tickTotp() {
  if (!S.vault) return;
  for (const el of document.querySelectorAll('[data-totp]')) {
    const it = S.vault.items.find(x => x.id === el.dataset.totp); if (!it?.totp) continue;
    const r = await totpNow(it.totp); el.textContent = fmtOtp(r.code); el.classList.toggle('ending', r.left <= 5);
    const ring = document.querySelector(`[data-ring="${it.id}"]`);
    if (ring) ring.style.setProperty('--p', (r.left / r.period * 100).toFixed(1)), ring.dataset.s = r.left;
  }
}
setInterval(tickTotp, 1000);

/* ================= QR: o'qish (jsQR) va yaratish (qrcode-generator) ================= */
const loaded = {};
function loadScript(src) { return loaded[src] ||= new Promise((res, rej) => { const s = document.createElement('script'); s.src = src; s.onload = res; s.onerror = rej; document.head.appendChild(s); }); }
async function readQrFromFile(file) {
  if (!file) return null;
  await loadScript('vendor/jsqr.js');
  const img = await createImageBitmap(file).catch(() => null); if (!img) return null;
  for (const max of [1400, 900, 2200]) {
    const k = Math.min(1, max / Math.max(img.width, img.height)), c = document.createElement('canvas');
    c.width = Math.round(img.width * k); c.height = Math.round(img.height * k);
    const x = c.getContext('2d', { willReadFrequently: true }); x.drawImage(img, 0, 0, c.width, c.height);
    const d = x.getImageData(0, 0, c.width, c.height), r = window.jsQR(d.data, c.width, c.height, { inversionAttempts: 'attemptBoth' });
    if (r?.data) return r.data;
  }
  return null;
}
async function qrSvg(text) {
  await loadScript('vendor/qrcode.js');
  const q = window.qrcode(0, 'M'); q.addData(unescape(encodeURIComponent(text))); q.make();
  const n = q.getModuleCount(); let d = '';
  for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) if (q.isDark(r, c)) d += `M${c} ${r}h1v1h-1z`;
  return `<svg viewBox="-2 -2 ${n + 4} ${n + 4}" class="qr" shape-rendering="crispEdges"><rect x="-2" y="-2" width="${n + 4}" height="${n + 4}" fill="#fff"/><path d="${d}" fill="#06281A"/></svg>`;
}
const wifiEsc = s => String(s).replace(/([\\;,:"])/g, '\\$1');
function parseWifiQr(t) {
  if (!/^WIFI:/i.test(t)) return null;
  const get = k => { const m = t.match(new RegExp('[:;]' + k + ':((?:\\\\.|[^;])*)', 'i')); return m ? m[1].replace(/\\(.)/g, '$1') : ''; };
  return { ssid: get('S'), pass: get('P'), sec: (get('T') || 'WPA').replace(/^WPA2?$/i, 'WPA').replace(/^$/, 'nopass') };
}
async function wifiQr(it) {
  const svg = await qrSvg(`WIFI:T:${it.sec || 'WPA'};S:${wifiEsc(it.ssid)};P:${wifiEsc(it.pass || '')};;`);
  const s = openSheet(`<h2>${esc(it.ssid)}</h2><p class="sub" style="color:var(--m)">Mehmon telefon kamerasini shu QR kodga qaratsa, Wi-Fi'ga parolsiz ulanadi.</p>
    <div class="qr-wrap">${svg}</div><button class="btn ghost" id="qb">Yopish</button>`);
  s.querySelector('#qb').onclick = () => viewSheet(it);
}

/* ================= CSV import (Google, Chrome, Bitwarden, LastPass…) ================= */
function parseCSV(text) {
  const rows = []; let row = [], f = '', q = false;
  text = text.replace(/^\uFEFF/, '');
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) { if (c === '"') { if (text[i + 1] === '"') { f += '"'; i++; } else q = false; } else f += c; }
    else if (c === '"') q = true; else if (c === ',') { row.push(f); f = ''; }
    else if (c === '\n' || c === '\r') { if (c === '\r' && text[i + 1] === '\n') i++; row.push(f); rows.push(row); row = []; f = ''; }
    else f += c;
  }
  if (f || row.length) { row.push(f); rows.push(row); }
  return rows.filter(r => r.some(x => x.trim()));
}
async function importCsv(file) {
  if (!file) return;
  const rows = parseCSV(await file.text()); if (rows.length < 2) return toast('Fayl bo‘sh yoki CSV emas');
  const h = rows[0].map(x => x.trim().toLowerCase());
  const col = (...names) => h.findIndex(x => names.includes(x));
  const ci = { title: col('name', 'title', 'nomi'), url: col('url', 'login_uri', 'website', 'sayt'), user: col('username', 'login_username', 'login', 'email', 'user'),
    pass: col('password', 'login_password', 'parol'), note: col('note', 'notes', 'extra', 'comment'), totp: col('totp', 'login_totp', 'otpauth') };
  if (ci.pass < 0) return toast('CSV’da “password” ustuni topilmadi');
  const seen = new Set(S.vault.items.filter(hasPass).map(i => [i.title, i.user, i.pass].join('\u0000').toLowerCase()));
  let added = 0, skipped = 0; const t = now();
  for (const r of rows.slice(1)) {
    const g = k => ci[k] >= 0 ? (r[ci[k]] || '').trim() : '';
    const pass = ci.pass >= 0 ? r[ci.pass] || '' : ''; if (!pass) { skipped++; continue; }
    let url = g('url'), title = g('title');
    if (!title) { try { title = new URL(/^https?:/.test(url) ? url : 'https://' + url).hostname.replace(/^www\./, ''); } catch (_) { title = url || 'Nomsiz'; } }
    if (/^android:\/\//.test(url)) { const pk = url.split('@').pop(); title ||= pk; }
    const user = g('user'), key = [title, user, pass].join('\u0000').toLowerCase();
    if (seen.has(key)) { skipped++; continue; } seen.add(key);
    const totp = parseOtp(g('totp')) ? g('totp') : '';
    S.vault.items.push({ id: uid(), type: 'login', created: t, updated: t, passChanged: t, fav: false, files: [], title: title.slice(0, 80),
      cat: guessCat(title, url), user, pass, url, notes: g('note'), totp });
    added++;
  }
  await persistVault(); render();
  toast(`${added} ta parol import qilindi${skipped ? `, ${skipped} tasi takror yoki bo‘sh` : ''}`);
  if (added) setTimeout(() => ask('Import tugadi. Yuklab olgan CSV faylda parollar ochiq matnda turibdi — uni telefoningizdan (Yuklanmalar papkasidan) o‘chirib tashlang.', { ok: 'Tushunarli' }), 2600);
}
function csvHelp() {
  const s = openSheet(`<h2>Google parollarini ko‘chirish</h2>
    <p class="sub" style="color:var(--m);line-height:1.6">
    <b>1.</b> Chrome’da <b>passwords.google.com</b> ni oching (yoki Chrome → Sozlamalar → Google Parol menejeri).<br>
    <b>2.</b> <b>Sozlamalar ⚙ → Parollarni eksport qilish</b> ni bosing va telefon qulfini kiriting.<br>
    <b>3.</b> Yuklangan <b>Google Passwords.csv</b> faylini pastdagi tugma orqali tanlang.<br>
    <b>4.</b> Import tugagach, CSV faylni telefondan o‘chiring — unda parollar ochiq turadi.</p>
    <div class="hint">Bitwarden, LastPass, Firefox va boshqa menejerlarning CSV fayllari ham qabul qilinadi. Takroriy yozuvlar o‘tkazib yuboriladi.</div>
    <button class="btn" id="ci">${I.up} CSV faylni tanlash</button><input type="file" id="cif" accept=".csv,text/csv,text/plain" class="hidden">`);
  s.querySelector('#ci').onclick = () => s.querySelector('#cif').click();
  s.querySelector('#cif').onchange = e => { closeSheet(); importCsv(e.target.files[0]); };
}

/* ================= sizib chiqqan parollar (HIBP, k-anonymity) ================= */
async function sha1hex(s) { return [...new Uint8Array(await crypto.subtle.digest('SHA-1', enc.encode(s)))].map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase(); }
async function checkPwned() {
  if (!navigator.onLine) return toast('Internet yo‘q');
  const items = S.vault.items.filter(hasPass), byPass = {};
  items.forEach(i => (byPass[i.pass] ||= []).push(i));
  const pw = Object.keys(byPass); let done = 0, bad = 0, fail = 0;
  const st = $('#pwst'), btn = $('#pwc'); btn && (btn.disabled = true);
  const work = async p => {
    try {
      const h = await sha1hex(p), pre = h.slice(0, 5), suf = h.slice(5);
      const r = await fetch('https://api.pwnedpasswords.com/range/' + pre, { headers: { 'Add-Padding': 'true' } });
      if (!r.ok) throw 0;
      const line = (await r.text()).split('\n').find(l => l.startsWith(suf));
      const n = line ? parseInt(line.split(':')[1], 10) || 0 : 0;
      byPass[p].forEach(i => { if (n) i.pwned = n; else delete i.pwned; });
      if (n) bad++;
    } catch (_) { fail++; }
    done++; st && (st.textContent = `Tekshirilmoqda… ${done}/${pw.length}`);
  };
  for (let i = 0; i < pw.length; i += 4) await Promise.all(pw.slice(i, i + 4).map(work));
  if (fail === pw.length && pw.length) { btn && (btn.disabled = false); return toast('Tekshirish serveriga ulanib bo‘lmadi'); }
  S.vault.pwnedAt = now(); await persistVault(); render();
  toast(bad ? `⚠️ ${bad} ta parol sizib chiqqan — ularni almashtiring` : '✅ Hech bir parolingiz sizib chiqmagan');
}

/* ================= soxta PIN (yolg'on seyf) =================
 * Soxta PIN terilsa (maxfiy so'z har qanday bo'lsa ham), alohida kalit bilan
 * qulflangan, ichida oddiy yozuvlar bo'lgan soxta seyf ochiladi. */
async function decoyKek(pin, salt) { return kekFrom('#decoy', pin, '', salt, ITER); }
async function tryDecoy(pin) {
  const d = S.meta.decoy; if (!d) return null;
  try { return await open(await decoyKek(pin, unb64(d.salt)), d.wrap, 'dek-decoy'); } catch (_) { return null; }
}
function decoySample() {
  const t = now() - 40 * 864e5, mk = (title, cat, user) => ({ id: uid(), type: 'login', created: t, updated: t, passChanged: t, fav: false, files: [], title, cat, user, pass: genPassword({ ...GEN_DEF, len: 12, sym: false }), url: '', notes: '' });
  return [mk('Instagram', 'Ijtimoiy tarmoq', 'ayub.uz'), mk('Gmail', 'Pochta', 'ayub.mail@gmail.com'), mk('Wi-Fi uy', 'Wi-Fi', ''), mk('Netflix', 'Ilovalar', 'ayub.mail@gmail.com')];
}
async function setupDecoy() {
  const s = openSheet(`<h2>${I.mask} Soxta PIN</h2><p class="sub" style="color:var(--m);line-height:1.55">Kimdir sizni majburlab seyfni ochtirsa, haqiqiy PIN o‘rniga <b>soxta PIN</b>ni tering — maxfiy so‘z har qanday bo‘lsa ham, oddiy yozuvlar turgan <b>soxta seyf</b> ochiladi. Haqiqiy parollaringiz ko‘rinmaydi.</p>
    <label class="f">Soxta PIN (6 raqam, haqiqiysidan boshqa)</label><div class="inp"><input id="dp" type="password" inputmode="numeric" maxlength="6" autocomplete="off"></div>
    <label class="check"><input type="checkbox" id="ds" checked> Soxta seyfga namunaviy yozuvlar qo‘shilsin</label>
    <div class="err" id="er"></div><button class="btn" id="dok">Soxta PIN ni o‘rnatish</button>`);
  s.querySelector('#dok').onclick = async () => {
    const pin = s.querySelector('#dp').value, er = s.querySelector('#er');
    if (!/^\d{6}$/.test(pin)) return er.textContent = '6 ta raqam kiriting';
    if (weakPin(pin)) return er.textContent = 'Juda oson PIN';
    er.textContent = 'Saqlanmoqda…';
    const salt = rnd(16), dekRaw = rnd(32), dek = await aesKey(dekRaw);
    const vault = { items: s.querySelector('#ds').checked ? decoySample() : [], gen: { ...GEN_DEF }, updated: now(), decoy: true };
    S.meta.decoy = { salt: b64(salt), wrap: await seal(await decoyKek(pin, salt), dekRaw, 'dek-decoy'), vault: await seal(dek, enc.encode(JSON.stringify(vault)), 'vault'), created: now() };
    wipe(dekRaw); saveMeta(S.meta); closeSheet(); render(); toast('Soxta PIN o‘rnatildi');
  };
}
async function removeDecoy() {
  if (!await ask('Soxta PIN va soxta seyf o‘chirilsinmi?', { ok: 'O‘chirish', danger: true })) return;
  delete S.meta.decoy; saveMeta(S.meta); render(); toast('Soxta PIN o‘chirildi');
}

/* ================= zaxira: fayl va Telegram ================= */
async function buildBackup(withFiles = true) {
  const m = { ...S.meta }; delete m.bio; delete m.fails; delete m.lastFail;
  if (withFiles) {
    try { m.files = (await fallEntries()).map(([id, v]) => ({ id, iv: b64(new Uint8Array(v.iv)), ct: b64(new Uint8Array(v.ct)) })); } catch (_) { m.files = []; }
  }
  m.backupAt = now();
  return JSON.stringify(m);
}
async function exportBackup() {
  toast('Zaxira tayyorlanmoqda…');
  const blob = new Blob([await buildBackup(true)], { type: 'application/json' });
  const a = document.createElement('a'); a.href = URL.createObjectURL(blob);
  a.download = `ayub-seyf-zaxira-${new Date().toISOString().slice(0, 10)}.json`; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 4000);
  S.meta.lastBackup = now(); saveMeta(S.meta); toast(`Zaxira yuklandi (${fmtSize(blob.size)}) — uni xavfsiz joyda saqlang`);
}
async function importBackup(file) {
  if (!file) return;
  try {
    const m = JSON.parse(await file.text());
    if (m.app !== 'ayub-seyf' || !m.salt || !m.wrap || !m.vault) throw 0;
    if (S.meta && !await ask('Joriy seyf zaxiradagi bilan almashtiriladi. Davom etilsinmi?', { ok: 'Almashtirish', danger: true })) return;
    const files = m.files || []; delete m.files; delete m.backupAt;
    for (const f of files) await fput(f.id, { iv: unb64(f.iv), ct: unb64(f.ct) }).catch(() => {});
    m.fails = 0; delete m.bio; m.lockMin ||= 3;
    saveMeta(m); S.meta = m; lock(); S.setup = {}; render(); toast(`Zaxira tiklandi${files.length ? ` (${files.length} ta fayl bilan)` : ''}. PIN va maxfiy so‘z bilan oching`);
  } catch (_) { toast('Bu fayl AYUB SEYF zaxirasi emas'); }
}
const TG_MAX = 18 * 1024 * 1024;
async function tgBackup(quiet = false) {
  const t = S.vault?.tg; if (!t?.linked || S.isDecoy) { if (!quiet) toast('Avval Telegram’ni ulang'); return; }
  try {
    let data = await buildBackup(true), withFiles = true;
    if (data.length > TG_MAX) { data = await buildBackup(false); withFiles = false; }
    const name = `ayub-seyf-zaxira-${new Date().toISOString().slice(0, 10)}.json`;
    await tgCall('/backup', { id: t.id, token: t.token, name, data, files: withFiles, items: S.vault.items.length });
    S.vault.lastTgBackup = now(); await persistVault();
    if (!quiet || !withFiles) toast(withFiles ? '✅ Zaxira Telegramga yuborildi' : 'Zaxira yuborildi (fayllarsiz — juda katta). To‘liq zaxirani yuklab oling');
    if (S.view === 'set') render();
  } catch (_) { if (!quiet) toast('Zaxirani yuborib bo‘lmadi'); }
}
async function autoBackupCheck() {
  const v = S.vault; if (!v || S.isDecoy || !v.tg?.linked || v.autoBackup === false) return;
  if (now() - (v.lastTgBackup || 0) > 7 * 864e5) tgBackup(true);
}

/* ================= qurilmalar sinxroni =================
 * Yozuvlar alohida sinxron kalit (faqat qurilmalaringizda) bilan shifrlanib
 * serverga qo'yiladi; har bir qurilma yuklab olib, birlashtiradi. Fayllar sinxronlanmaydi. */
async function syncKey() { return aesKey(unb64(S.vault.sync.key)); }
function mergeItems(local, remote, tomb) {
  const map = new Map();
  for (const it of [...local, ...remote]) {
    const prev = map.get(it.id), st = it.updated || it.created || 0;
    if (!prev || st > (prev.updated || prev.created || 0)) {
      map.set(it.id, it);
    }
  }
  return [...map.values()].filter(it => !(tomb[it.id] >= (it.updated || it.created || 0)));
}
let syncBusy = false, syncTimer;
function syncSoon() { if (!S.vault?.sync || S.isDecoy) return; clearTimeout(syncTimer); syncTimer = setTimeout(() => syncNow(true), 2500); }
async function syncNow(quiet = true, retry = true) {
  const sc = S.vault?.sync; if (!sc || S.isDecoy || syncBusy || !navigator.onLine) return;
  syncBusy = true;
  try {
    const k = await syncKey();
    const r = await tgCall('/sync/pull', { id: sc.id, token: sc.token });
    let remote = { items: [], tomb: {} };
    if (r.blob) remote = JSON.parse(dec.decode(await open(k, r.blob, 'sync')));
    const tomb = { ...(remote.tomb || {}), ...(S.vault.tomb || {}) };
    for (const [id, tt] of Object.entries(remote.tomb || {})) tomb[id] = Math.max(tt, (S.vault.tomb || {})[id] || 0);
    const before = JSON.stringify(S.vault.items.map(i => [i.id, i.updated]).sort());
    const merged = mergeItems(S.vault.items, remote.items || [], tomb);
    const changedLocal = JSON.stringify(merged.map(i => [i.id, i.updated]).sort()) !== before;
    S.vault.items = merged; S.vault.tomb = tomb;
    const payload = { items: merged, tomb };
    const remoteSame = r.blob && JSON.stringify((remote.items || []).map(i => [i.id, i.updated]).sort()) === JSON.stringify(merged.map(i => [i.id, i.updated]).sort())
      && Object.keys(remote.tomb || {}).length === Object.keys(tomb).length;
    if (!remoteSame) {
      try { const p = await tgCall('/sync/push', { id: sc.id, token: sc.token, rev: r.rev || 0, blob: await seal(k, enc.encode(JSON.stringify(payload)), 'sync') }); sc.rev = p.rev; }
      catch (e) { if (e.code === 409 && retry) { syncBusy = false; return syncNow(quiet, false); } throw e; }
    } else sc.rev = r.rev;
    sc.last = now();
    await persistVault(true);
    if (changedLocal) { render(); if (!quiet) toast('Boshqa qurilmadagi o‘zgarishlar qo‘shildi'); }
    else if (!quiet) toast('✅ Sinxronlandi');
  } catch (e) { if (!quiet) toast(e.code === 401 ? 'Sinxron topilmadi — qayta ulang' : 'Sinxronlab bo‘lmadi'); }
  finally { syncBusy = false; }
}
const syncCode = sc => `SEYF1.${sc.id}.${sc.token}.${sc.key}`;
async function syncCreate() {
  if (!navigator.onLine) return toast('Internet yo‘q');
  try {
    const token = b64(rnd(32)), key = b64(rnd(32));
    const r = await tgCall('/sync/create', { tokenHash: await sha256b64(token) });
    S.vault.sync = { id: r.id, token, key, rev: 0, created: now() };
    await persistVault(true); await syncNow(true); render(); syncShow();
  } catch (_) { toast('Sinxron serveriga ulanib bo‘lmadi'); }
}
async function syncShow() {
  const code = syncCode(S.vault.sync), svg = await qrSvg(code);
  const s = openSheet(`<h2>${I.sync} Boshqa qurilmani ulash</h2>
    <p class="sub" style="color:var(--m);line-height:1.55">Ikkinchi qurilmada (masalan, noutbukda) AYUB SEYF’ni oching, o‘z PIN va maxfiy so‘zingiz bilan seyf yarating, so‘ng <b>Sozlamalar → Sinxronga qo‘shilish</b> orqali shu QR kodni rasmga oling yoki kodni joylang.</p>
    <div class="qr-wrap">${svg}</div>
    <div class="warn">Bu kod — seyfingiz kaliti. Uni hech kimga ko‘rsatmang va yubormang.</div>
    <div class="row"><button class="btn ghost" id="sc">${I.copy} Kodni nusxalash</button><button class="btn" id="sx">Tayyor</button></div>`);
  s.querySelector('#sc').onclick = () => copyText(code, 'Sinxron kodi');
  s.querySelector('#sx').onclick = closeSheet;
}
function syncJoin() {
  const s = openSheet(`<h2>${I.sync} Sinxronga qo‘shilish</h2>
    <p class="sub" style="color:var(--m)">Birinchi qurilmadagi QR kodni rasmga oling yoki kodni joylang. Ikkala qurilmadagi yozuvlar birlashadi.</p>
    <button class="btn" id="jq">${I.camera} QR kodni rasmga olish</button><input type="file" id="jqf" accept="image/*" capture="environment" class="hidden">
    <label class="f">yoki kodni joylang</label><textarea class="ta" id="jc" spellcheck="false" placeholder="SEYF1.…" style="font-family:ui-monospace,Menlo,monospace;min-height:70px"></textarea>
    <div class="err" id="er"></div><button class="btn ghost" id="jok">Qo‘shilish</button>`);
  const go = async code => {
    const m = String(code || '').trim().match(/^SEYF1\.([0-9a-f-]{36})\.([A-Za-z0-9+/=]{40,})\.([A-Za-z0-9+/=]{40,})$/);
    if (!m) return s.querySelector('#er').textContent = 'Kod noto‘g‘ri';
    S.vault.sync = { id: m[1], token: m[2], key: m[3], rev: 0, created: now() };
    s.querySelector('#er').textContent = 'Ulanmoqda…';
    await syncNow(false);
    if (!S.vault.sync?.last) { delete S.vault.sync; await persistVault(true); return s.querySelector('#er').textContent = 'Ulanib bo‘lmadi — kodni tekshiring'; }
    closeSheet(); render(); toast('✅ Qurilmalar sinxronlandi');
  };
  s.querySelector('#jq').onclick = () => s.querySelector('#jqf').click();
  s.querySelector('#jqf').onchange = async e => { const t = await readQrFromFile(e.target.files[0]); if (!t) return toast('Rasmda QR kod topilmadi'); go(t); };
  s.querySelector('#jok').onclick = () => go(s.querySelector('#jc').value);
}
async function syncLeave() {
  if (!await ask('Bu qurilma sinxrondan uzilsinmi? Yozuvlar shu yerda qoladi.', { ok: 'Uzish', danger: true })) return;
  delete S.vault.sync; await persistVault(true); render(); toast('Sinxron uzildi');
}

/* ---------- settings ---------- */
function viewSettings() {
  const m = S.meta, v = S.vault, dt = x => x ? new Date(x).toLocaleString('uz-UZ', { dateStyle: 'short', timeStyle: 'short' }) : 'hali yo‘q';
  const tg = (ic, label, input) => `<div class="tg"><span class="lbl"><i class="tile">${ic}</i>${label}</span>${input}</div>`;
  const sw = (cls, on) => `<label class="sw"><input type="checkbox" class="${cls}" ${on ? 'checked' : ''}><span></span></label>`;
  const lockSel = `<select id="al" class="sel">${LOCK_OPTS.map(n => `<option value="${n}" ${m.lockMin === n ? 'selected' : ''}>${n} daqiqa</option>`).join('')}</select>`;
  const set = (id, ic, t, sub, red) => `<button class="set-btn ${red ? 'red' : ''}" id="${id}"><span class="ic">${ic}</span><span>${t}<small>${sub}</small></span></button>`;
  return `${topBar('Sozlamalar')}<div class="page">
    <div class="card"><h3>Himoya</h3>
      ${tg(I.timer, 'Avtomatik qulflash', lockSel)}
      ${tg(I.finger, 'Barmoq izi bilan kirish', sw('bi', m.bio))}
      ${tg(I.face, 'Face ID (yuz) bilan kirish', sw('bi', m.bio))}
      ${tg(I.mask, 'Soxta PIN', sw('dc', m.decoy && !S.isDecoy))}
      <div class="hint">Barmoq izi / Face ID: telefoningizda qaysi biri sozlangan bo‘lsa, o‘sha ishlaydi. Soxta PIN: majburlab ochtirishsa, soxta seyf ochiladi.${F3() ? '<br><b>Eski seyf:</b> “PIN va maxfiy so‘zni o‘zgartirish” orqali 2 bosqichli kirishga o‘ting.' : ''}</div></div>
    <div class="card"><h3>${I.plane} Telegram</h3>
      ${v.tg?.linked ? `<div class="tg"><span>✅ Ulangan: <b>@${esc(v.tg.bot)}</b></span></div>
        ${tg(I.cloud, 'Har hafta zaxira yuborish', sw('ab', v.autoBackup !== false))}
        <div class="hint">Oxirgi zaxira: ${dt(v.lastTgBackup)}. Botga <b>Instagram | login | parol</b> deb yozsangiz yoki /yangi ni bossangiz, parol shu seyfga tushadi.</div>
        <div class="row"><button class="btn" id="tb">${I.cloud} Zaxirani hozir yuborish</button></div>
        <div class="row"><button class="btn ghost" id="ts">${I.refresh} Tekshirish</button><button class="btn danger" id="tu">Uzish</button></div>`
      : `<div class="hint" style="margin-top:0">Ulang — botga yuborgan parollaringiz shu seyfga tushadi va har hafta shifrlangan zaxira o‘zingizga keladi. ${v.tg?.broken ? '<b style="color:var(--err)">Oldingi ulanish uzilgan.</b>' : ''}</div>
        <button class="btn" id="tc">${I.plane} Telegram'ni ulash</button>`}</div>
    <div class="card"><h3>${I.image} Ko‘rinish</h3>
      <button class="set-btn" id="bb"><span class="ic logo mini ${m.brand?.logo ? 'has-img' : ''}" style="width:40px;height:40px">${logoInner()}</span><span>Ilova nomi va logosi<small>Hozir: ${esc(appName())}</small></span></button></div>
    <div class="card"><h3>${I.sync} Qurilmalar sinxroni</h3>
      ${v.sync ? `<div class="tg"><span>✅ Sinxron yoqilgan</span><small style="color:var(--m)">${dt(v.sync.last)}</small></div>
        <div class="hint">Yozuvlar telefon va noutbuk o‘rtasida shifrlangan holda almashadi. Fayl va rasmlar sinxronlanmaydi — ularni zaxira orqali ko‘chiring.</div>
        <div class="row"><button class="btn" id="sv">${I.qr} Qurilma ulash</button><button class="btn ghost" id="sn">${I.refresh} Hozir</button></div>
        <button class="btn ghost" id="sl" style="border:0;color:var(--m);font-size:13.5px">Bu qurilmani uzish</button>`
      : `<div class="hint" style="margin-top:0">Telefonda qo‘shgan parolingiz noutbukda ham paydo bo‘ladi (va aksincha). Hammasi shifrlangan holda yuradi.</div>
        <div class="row"><button class="btn" id="sy">${I.sync} Yoqish</button><button class="btn ghost" id="sj">${I.camera} Qo‘shilish</button></div>`}</div>
    <div class="card"><h3>Ma’lumotlar</h3>
      ${set('ci', I.csv, 'Google’dan import (CSV)', 'Chrome, Google Parol menejeri, Bitwarden…')}
      ${set('ex', I.down, 'Zaxira nusxa yuklab olish', 'Shifrlangan fayl — fayl va rasmlar bilan birga')}
      ${set('im', I.up, 'Zaxiradan tiklash', 'Joriy seyf zaxiradagi bilan almashtiriladi')}
      <input type="file" id="imf" accept=".json,application/json" class="hidden">
      ${set('rk', I.health, 'Yangi tiklash kaliti olish', 'Eski kalit bekor bo‘ladi')}
      ${set('ch', I.key, 'PIN va maxfiy so‘zni o‘zgartirish', 'Kirish ma’lumotlari')}
      ${set('wp', I.trash, 'Seyfni butunlay o‘chirish', 'Barcha parollar va fayllar qurilmadan o‘chadi', true)}</div>
    <p class="note">${esc(appName())} · AES-256-GCM · PBKDF2 ${m.iter.toLocaleString('ru-RU')} marta<br>Oxirgi zaxira fayli: ${dt(m.lastBackup)}</p></div>`;
}
function bindSettings() {
  const on = (id, fn) => { const el = $('#' + id); if (el) el.onclick = fn; };
  $('#al').onchange = e => { S.meta.lockMin = +e.target.value; saveMeta(S.meta); toast('Saqlandi'); };
  on('ci', csvHelp);
  if (!S.isDecoy) on('bb', brandSheet);
  if (S.isDecoy) { // soxta seyf: tugmalar bor, lekin haqiqiy seyfga hech narsa qilmaydi
    app.querySelectorAll('.page button:not(#ci), .page input[type=checkbox]').forEach(el => {
      const f = e => { e.preventDefault(); if (el.type === 'checkbox') el.checked = !el.checked; toast('Serverga ulanib bo‘lmadi. Keyinroq urinib ko‘ring'); };
      el.onclick = f; el.onchange = null; });
    return;
  }
  app.querySelectorAll('.bi').forEach(c => c.onchange = async e => {
    if (e.target.checked) { e.target.checked = false; enableBio(); }
    else if (await ask('Barmoq izi / Face ID bilan kirish o‘chirilsinmi?', { ok: 'O‘chirish' })) { delete S.meta.bio; saveMeta(S.meta); render(); toast('O‘chirildi'); }
    else e.target.checked = true;
  });
  app.querySelectorAll('.dc').forEach(c => c.onchange = e => { e.target.checked = !e.target.checked; S.meta.decoy ? removeDecoy() : setupDecoy(); });
  app.querySelectorAll('.ab').forEach(c => c.onchange = async e => { S.vault.autoBackup = e.target.checked; await persistVault(); toast(e.target.checked ? 'Haftalik zaxira yoqildi' : 'Haftalik zaxira o‘chirildi'); });
  on('tc', tgConnect); on('ts', () => tgSync(false).then(() => toast('Tekshirildi'))); on('tu', tgDisconnect); on('tb', () => tgBackup(false));
  on('sy', syncCreate); on('sj', syncJoin); on('sv', syncShow); on('sn', () => syncNow(false)); on('sl', syncLeave);
  on('ex', exportBackup);
  on('im', () => $('#imf').click());
  $('#imf').onchange = e => importBackup(e.target.files[0]);
  on('ch', () => changeCreds(false));
  on('rk', newRecovery);
  on('wp', async () => {
    if (!await ask('Hamma parollar va fayllar qurilmadan o‘chadi va ularni qaytarib bo‘lmaydi.\nTasdiqlash uchun O‘CHIRISH deb yozing.', { ok: 'Butunlay o‘chirish', danger: true, typeWord: 'O‘CHIRISH' })) return;
    try { for (const [id] of await fallEntries()) await fdel(id); } catch (_) {}
    localStorage.removeItem(STORE); S.meta = null; lock(); S.setup = {}; render(); toast('Seyf o‘chirildi');
  });
}

async function newRecovery() {
  const ok = await askCreds('Yangi tiklash kaliti uchun kirish ma’lumotlarini tasdiqlang');
  if (ok == null) return;
  const code = genRecovery();
  S.meta.rec = await recWrap(code, S.dekRaw); saveMeta(S.meta);
  const s = openSheet(`<h2>Yangi tiklash kaliti</h2><p class="sub" style="color:var(--m)">Eski kalit endi ishlamaydi. Buni qog‘ozga yozib, xavfsiz joyda saqlang. Zaxira faylni ham qaytadan yuklab oling.</p>
    ${recBox(code)}<div class="row"><button class="btn ghost" id="c1">Nusxalash</button><button class="btn" id="c2">Yozib oldim</button></div>`);
  $('#ov').onclick = null;
  s.querySelector('#c1').onclick = () => copyText(code, 'Tiklash kaliti nusxalandi');
  s.querySelector('#c2').onclick = () => { closeSheet(); render(); };
}
/* hozirgi 3 ma'lumotni so'rab tekshiradi; to'g'ri bo'lsa bosh parolni qaytaradi */
function askCreds(text) {
  return new Promise(res => {
    const s = openSheet(`<h2>Tasdiqlash</h2><p class="sub" style="color:var(--m)">${esc(text)}</p>
      <form id="af">${F3() ? `<label class="f">Bosh parol</label><div class="inp"><input id="a1" type="password" autocomplete="current-password">${eyeBtn('a1')}</div>` : ''}
      <div class="row"><div><label class="f">PIN</label><div class="inp"><input id="a2" type="password" inputmode="numeric" maxlength="6"></div></div>
      <div><label class="f">Maxfiy so‘z</label><div class="inp"><input id="a3" type="password"></div></div></div>
      <div class="err" id="er"></div>
      <div class="row"><button type="button" class="btn ghost" id="ac">Bekor</button><button class="btn" type="submit">Tasdiqlash</button></div></form>`);
    bindEyes(s);
    s.querySelector('#ac').onclick = () => { closeSheet(); res(null); };
    s.querySelector('#af').onsubmit = async e => { e.preventDefault(); const g = id => s.querySelector('#' + id)?.value ?? '';
      s.querySelector('#er').textContent = 'Tekshirilmoqda…';
      try { const k = await kekFrom(g('a1'), g('a2'), g('a3'), unb64(S.meta.salt), S.meta.iter); await open(k, S.meta.wrap, 'dek'); }
      catch (_) { s.querySelector('#er').textContent = 'Ma’lumotlardan biri noto‘g‘ri'; return; }
      closeSheet(); res(true); };
  });
}
function askMaster(text) {
  return new Promise(res => {
    const s = openSheet(`<h2>Tasdiqlash</h2><p class="sub" style="color:var(--m)">${esc(text)}</p>
      <form id="af"><div class="inp"><input id="am" type="password" autocomplete="current-password" autofocus>${eyeBtn('am')}</div>
      <div class="row"><button type="button" class="btn ghost" id="ac">Bekor</button><button class="btn" type="submit">Tasdiqlash</button></div></form>`);
    bindEyes(s);
    s.querySelector('#ac').onclick = () => { closeSheet(); res(null); };
    s.querySelector('#af').onsubmit = e => { e.preventDefault(); const v = s.querySelector('#am').value; closeSheet(); res(v || null); };
  });
}
function changeCreds(fromRec = false) {
  const s = openSheet(`<h2>${fromRec ? 'Yangi kirish ma’lumotlari' : 'PIN va maxfiy so‘zni o‘zgartirish'}</h2><p class="sub" style="color:var(--m)">${fromRec ? 'Seyf tiklash kaliti bilan ochildi. Endi yangi PIN va maxfiy so‘z o‘rnating.' : 'Avval hozirgi ma’lumotlarni, keyin yangilarini kiriting.'}</p>
    <form id="cf">${fromRec ? '' : `${F3() ? `<label class="f">Hozirgi bosh parol</label><div class="inp"><input id="o1" type="password">${eyeBtn('o1')}</div>` : ''}
    <div class="row"><div><label class="f">Hozirgi PIN</label><div class="inp"><input id="o2" type="password" inputmode="numeric" maxlength="6"></div></div>
    <div><label class="f">Hozirgi maxfiy so‘z</label><div class="inp"><input id="o3" type="password"></div></div></div>`}
    <label class="f">Yangi PIN (6 raqam)</label><div class="inp"><input id="n2" type="password" inputmode="numeric" maxlength="6" autocomplete="off"></div>
    <label class="f">Yangi maxfiy so‘z (kamida 6 belgi)</label><div class="inp"><input id="n3" type="password" autocomplete="off">${eyeBtn('n3')}</div>
    <div class="err" id="er"></div><button class="btn" type="submit">${fromRec ? 'Saqlash' : 'O‘zgartirish'}</button></form>`);
  bindEyes(s);
  if (fromRec) { $('#ov').onclick = null; }
  s.querySelector('#cf').onsubmit = async e => {
    e.preventDefault(); const g = id => s.querySelector('#' + id)?.value ?? '', er = s.querySelector('#er');
    if (!/^\d{6}$/.test(g('n2'))) return er.textContent = 'Yangi PIN 6 ta raqam bo‘lsin';
    if (weakPin(g('n2'))) return er.textContent = 'Yangi PIN juda oson';
    const we = wordError(g('n3').trim()); if (we) return er.textContent = we;
    er.textContent = 'Tekshirilmoqda…';
    if (!fromRec) try { const k = await kekFrom(g('o1'), g('o2'), g('o3'), unb64(S.meta.salt), S.meta.iter); await open(k, S.meta.wrap, 'dek'); }
    catch (_) { return er.textContent = 'Hozirgi ma’lumotlardan biri noto‘g‘ri'; }
    const salt = rnd(16), kek = await kekFrom('', g('n2'), g('n3').trim(), salt, ITER);
    S.meta.salt = b64(salt); S.meta.iter = ITER; S.meta.wrap = await seal(kek, S.dekRaw, 'dek'); S.meta.f = 2;
    saveMeta(S.meta); closeSheet(); render(); toast('PIN va maxfiy so‘z yangilandi');
  };
}

/* ---------- eye toggles (global) ---------- */
function bindEyes(root = document) {
  root.querySelectorAll('[data-eye]').forEach(b => b.onclick = () => {
    const i = document.getElementById(b.dataset.eye); const show = i.type === 'password';
    i.type = show ? 'text' : 'password'; b.innerHTML = show ? I.eyeOff : I.eye; i.focus();
  });
}
new MutationObserver(() => bindEyes(app)).observe(app, { childList: true });

/* ---------- auto-lock ---------- */
['pointerdown', 'keydown', 'scroll', 'touchstart'].forEach(ev => addEventListener(ev, () => S.lastAct = now(), { passive: true }));
setInterval(() => { if (S.dek && !document.hidden) { tgSync(true); syncNow(true); } }, 45000);
setInterval(() => { if (S.dek && now() - S.lastAct > (S.meta.lockMin || 3) * 60000) lock('Faolsizlik tufayli qulflandi'); }, 5000);
document.addEventListener('visibilitychange', () => {
  if (document.hidden) S.hiddenAt = now();
  else if (S.dek && S.hiddenAt && now() - S.hiddenAt > 30000) lock('Seyf avtomatik qulflandi');
  else if (S.dek) { tgSync(true); syncNow(true); }
});

/* ---------- PWA ---------- */
if ('serviceWorker' in navigator && location.protocol === 'https:') navigator.serviceWorker.register('sw.js').catch(() => {});

render();
})();
