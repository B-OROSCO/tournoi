/* Tournois de badminton — service worker : l'appli s'ouvre instantanément, même sans internet.
   La page est servie depuis le cache tout de suite, puis revérifiée sur le réseau en arrière-plan :
   si une nouvelle version a été déployée, elle remplace la copie en cache et la page ouverte
   le sait (message « maj? ») pour proposer de recharger. À l'ouverture suivante, c'est la nouvelle.
   Les appels à l'API ne sont jamais mis en cache.
   Il affiche aussi les notifications push (défis), même quand l'appli est fermée. */
const CACHE = 'badminton-v5';
const PAGE = './';
const FONTS = ['barlow-400', 'barlow-500', 'barlow-600', 'barlow-condensed-600', 'barlow-condensed-700', 'barlow-condensed-800'].map(f => './fonts/' + f + '.woff2');
const CORE = [PAGE, './manifest.webmanifest', './icon.svg', './icon-192.png', ...FONTS];
self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE).then(c => Promise.all(CORE.map(u => c.add(u).catch(() => {})))).then(() => self.skipWaiting()));
});
self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(k => Promise.all(k.filter(x => x !== CACHE).map(x => caches.delete(x)))).then(() => self.clients.claim()));
});

/* empreinte d'une version de la page, pour savoir si elle a changé */
async function hashOf(res) {
  const d = await crypto.subtle.digest('SHA-256', await res.clone().arrayBuffer());
  return Array.from(new Uint8Array(d), x => x.toString(16).padStart(2, '0')).join('');
}
const pageUrl = () => new URL(PAGE, self.registration.scope).href;
const isPage = u => { const s = new URL(PAGE, self.registration.scope).pathname; return u.pathname === s || u.pathname === s + 'index.html'; };
const goodPage = res => res && res.ok && !res.redirected && res.type === 'basic' && /text\/html/.test(res.headers.get('Content-Type') || '');
/* revérifie la page sur le réseau (une seule fois à la fois) ; rend l'empreinte de la version en ligne, ou null hors connexion */
let checking = null;
function revalidate() {
  if (!checking) checking = (async () => {
    try {
      const res = await fetch(pageUrl(), { cache: 'no-cache', credentials: 'same-origin' });
      if (!goodPage(res)) return null;
      await (await caches.open(CACHE)).put(PAGE, res.clone());
      return await hashOf(res);
    } catch (err) { return null; }
  })().finally(() => { checking = null; });
  return checking;
}
/* version servie à chaque page ouverte : { hash, fresh } (promesses) */
const served = new Map();

self.addEventListener('fetch', e => {
  const r = e.request;
  if (r.method !== 'GET') return;
  const u = new URL(r.url);
  if (/api(-core)?\.php$/.test(u.pathname) || u.pathname.endsWith('/api/state') || u.pathname.endsWith('sw.js')) return;
  if (u.origin !== self.location.origin) return;
  /* la page : depuis le cache tout de suite, mise à jour en arrière-plan */
  if (r.mode === 'navigate' && isPage(u)) {
    e.respondWith((async () => {
      const c = await caches.open(CACHE);
      const hit = await c.match(PAGE);
      if (hit) {
        const fresh = revalidate();
        e.waitUntil(fresh);
        if (e.resultingClientId) served.set(e.resultingClientId, { hash: hashOf(hit), fresh });
        return hit;
      }
      try {
        const res = await fetch(r);
        if (goodPage(res)) {
          await c.put(PAGE, res.clone());
          if (e.resultingClientId) { const h = hashOf(res); served.set(e.resultingClientId, { hash: h, fresh: h }); }
        }
        return res;
      } catch (err) {
        return new Response('Hors connexion', { status: 503, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
      }
    })());
    return;
  }
  /* polices, icônes, manifeste : depuis le cache, rafraîchis en arrière-plan */
  if (/\.(woff2|png|svg|webmanifest)$/.test(u.pathname)) {
    e.respondWith(caches.open(CACHE).then(c => c.match(r).then(hit => {
      const net = fetch(r).then(res => { if (res.ok) c.put(r, res.clone()); return res; });
      if (hit) { e.waitUntil(net.catch(() => {})); return hit; }
      return net;
    })));
    return;
  }
  /* le reste : réseau d'abord, cache si hors connexion */
  e.respondWith(
    fetch(r).then(res => {
      if (res.ok) { const copy = res.clone(); caches.open(CACHE).then(c => c.put(r, copy)); }
      return res;
    }).catch(() => caches.open(CACHE).then(c => c.match(r, { ignoreSearch: true }))
      .then(res => res || new Response('Hors connexion', { status: 503, headers: { 'Content-Type': 'text/plain; charset=utf-8' } })))
  );
});

/* la page demande « maj? » : à son ouverture, puis quand elle revient au premier plan.
   Elle envoie l'empreinte qu'on lui a donnée la première fois (le service worker peut avoir été arrêté entre-temps). */
self.addEventListener('message', e => {
  const m = e.data, port = e.ports && e.ports[0];
  if (!m || m.type !== 'maj?' || !port) return;
  e.waitUntil((async () => {
    const s = e.source && served.get(e.source.id);
    if (s) served.delete(e.source.id);
    const mine = m.hash || (s ? await s.hash : null);
    const latest = (!m.hash && s) ? await s.fresh : await revalidate();
    port.postMessage({ hash: mine || latest, update: !!(mine && latest && mine !== latest) });
  })());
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
