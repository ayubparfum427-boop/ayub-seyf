// AYUB SEYF service worker — ilova qobig'ini oflayn ishlashi uchun keshlaydi.
// Parollar keshga tushmaydi: ular faqat localStorage'da, shifrlangan holda.
const C = 'ayub-seyf-v6';
const SHELL = ['/', '/index.html', '/app.js', '/style.css', '/manifest.json', '/icons/icon-192.png', '/icons/icon-512.png', '/vendor/jsqr.js', '/vendor/qrcode.js',
  '/fonts/lora-latin-700-normal.woff2', '/fonts/poppins-latin-400-normal.woff2', '/fonts/poppins-latin-600-normal.woff2'];
self.addEventListener('install', e => { e.waitUntil(caches.open(C).then(c => c.addAll(SHELL))); self.skipWaiting(); });
self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k !== C).map(k => caches.delete(k)))).then(() => self.clients.claim()));
});
self.addEventListener('fetch', e => {
  const u = new URL(e.request.url);
  if (e.request.method !== 'GET') return;
  if (u.origin === location.origin) {
    // tarmoq birinchi (yangilanish tez yetib kelsin), bo'lmasa kesh
    e.respondWith(fetch(e.request).then(r => { const cp = r.clone(); caches.open(C).then(c => c.put(e.request, cp)); return r; })
      .catch(() => caches.match(e.request).then(r => r || caches.match('/index.html'))));
  }
});
