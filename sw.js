/* Tournois de badminton — service worker : la page reste disponible sans internet.
   La page est prise sur le réseau quand il répond (donc toujours à jour), sinon dans le cache.
   Les appels à l'API ne sont jamais mis en cache.
   Il affiche aussi les notifications push (défis), même quand l'appli est fermée. */
const CACHE = 'badminton-v4';
const FONTS = ['barlow-400', 'barlow-500', 'barlow-600', 'barlow-condensed-600', 'barlow-condensed-700', 'barlow-condensed-800'].map(f => './fonts/' + f + '.woff2');
const CORE = ['./', './index.html', './manifest.webmanifest', './icon.svg', './icon-192.png', ...FONTS];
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
  if (!sameOrigin) return;
  /* polices hébergées sur le site (plus rien n'est demandé à Google) : elles ne changent jamais */
  if (u.pathname.includes('/fonts/')) {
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

/* ---------- notifications push ---------- */
self.addEventListener('push', e => {
  let m = {};
  try { m = e.data ? e.data.json() : {}; } catch (err) { m = { body: e.data ? e.data.text() : '' }; }
  const title = m.title || 'Tournoi de badminton';
  e.waitUntil(self.registration.showNotification(title, {
    body: m.body || 'Du nouveau dans vos défis : ouvrez l\'appli.',
    icon: 'icon-192.png',
    badge: 'icon-192.png',
    tag: m.tag || 'tournoi',
    renotify: true,
    data: { url: new URL(m.url || './', self.registration.scope).href }
  }));
});
self.addEventListener('notificationclick', e => {
  e.notification.close();
  const url = (e.notification.data && e.notification.data.url) || self.registration.scope;
  e.waitUntil(self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then(list => {
    for (const c of list) if (c.url.startsWith(self.registration.scope) && 'focus' in c) return c.focus().then(w => (w && 'navigate' in w) ? w.navigate(url) : w);
    return self.clients.openWindow(url);
  }));
});
