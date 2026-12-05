/* Tournois de badminton — service worker : la page reste disponible sans internet.
   La page est prise sur le réseau quand il répond (donc toujours à jour), sinon dans le cache.
   Les appels à l'API ne sont jamais mis en cache. */
const CACHE = 'badminton-v2';
const CORE = ['./', './index.html', './manifest.webmanifest', './icon.svg'];
self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE).then(c => Promise.all(CORE.map(u => c.add(u).catch(() => {})))).then(() => self.skipWaiting()));
});
self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(k => Promise.all(k.filter(x => x !== CACHE).map(x => caches.delete(x)))).then(() => self.clients.claim()));
});
self.addEventListener('fetch', e => {
  const r = e.request;
  if (r.method !== 'GET') return;
  const u = new URL(r.url);
  if (/api(-core)?\.php$/.test(u.pathname) || u.pathname.endsWith('/api/state') || u.pathname.endsWith('sw.js')) return;
  const sameOrigin = u.origin === self.location.origin;
  const fonts = /fonts\.(googleapis|gstatic)\.com$/.test(u.hostname);
  if (!sameOrigin && !fonts) return;
  if (fonts) {
    e.respondWith(caches.open(CACHE).then(c => c.match(r).then(hit => hit || fetch(r).then(res => { c.put(r, res.clone()); return res; }))));
    return;
  }
  e.respondWith(
    fetch(r).then(res => {
      if (res.ok) { const copy = res.clone(); caches.open(CACHE).then(c => c.put(r.mode === 'navigate' ? './' : r, copy)); }
      return res;
    }).catch(() => caches.open(CACHE).then(c =>
      c.match(r, { ignoreSearch: true }).then(hit => hit || (r.mode === 'navigate' ? c.match('./').then(x => x || c.match('./index.html')) : undefined))
    ).then(res => res || new Response('Hors connexion', { status: 503, headers: { 'Content-Type': 'text/plain; charset=utf-8' } })))
  );
});
