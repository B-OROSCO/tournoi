'use strict';
/*
 * Tournois de badminton — serveur Node.js sans dépendance.
 * Sert la page (dossier public/) et enregistre :
 *   data/tournois/<id>.json   un fichier par tournoi
 *   data/joueurs.json         le référentiel des joueurs (codes personnels hachés)
 *   data/corbeille/           les tournois supprimés
 *   data/photos/<joueur>-<clé>.jpg  les photos de profil (la clé aléatoire change à chaque nouvelle photo)
 *   data/push.json, data/push-vapid.json  notifications push : abonnements des appareils et clés du site (voir push.js)
 *   data/gymnases.json        les gymnases : nom, adresse, plages d'ouverture {d:0-6 (0 = dimanche), from:'HH:MM', to:'HH:MM'}
 * Rôles : admin (code organisateur), joueur (pseudo + code personnel), public (lecture seule, si autorisé).
 * Compatible « Setup Node.js App » (Passenger) de cPanel chez LWS : fichier de démarrage app.js.
 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const PUB = path.join(__dirname, 'public');
const DIR = path.join(__dirname, 'data');
const TDIR = path.join(DIR, 'tournois');
const TRASH = path.join(DIR, 'corbeille');
const REG = path.join(DIR, 'joueurs.json');
const FAILS = path.join(DIR, 'echecs.json');
const PDIR = path.join(DIR, 'photos');
const GYMS = path.join(DIR, 'gymnases.json');
const validKey = k => typeof k === 'string' && /^[a-f0-9]{12}$/.test(k);
const photoFile = (rid, k) => path.join(PDIR, rid + '-' + k + '.jpg');
const MAXF = 8, LOCK = 15 * 60 * 1000; /* 8 essais ratés = pseudo bloqué 15 minutes */

function readConfig() {
  let c = {};
  try { c = JSON.parse(fs.readFileSync(path.join(__dirname, 'config.json'), 'utf8')) || {}; } catch (e) {}
  const pin = process.env.ADMIN_PIN !== undefined ? process.env.ADMIN_PIN : (c.adminPin || '');
  const pub = process.env.PUBLIC_READ !== undefined ? /^(1|true|oui|yes)$/i.test(process.env.PUBLIC_READ) : !!c.publicRead;
  return { pin: String(pin).trim(), publicRead: pub };
}
const CFG = readConfig();
const PUSH = require('./push')(DIR, path.join(__dirname, 'config.json'));
const pushSubject = req => 'https://' + String(req.headers.host || 'localhost').replace(/:\d+$/, '');

fs.mkdirSync(TDIR, { recursive: true });
try {
  const legacy = path.join(DIR, 'tournoi.json');
  if (fs.existsSync(legacy) && !fs.readdirSync(TDIR).some(f => f.endsWith('.json'))) fs.renameSync(legacy, path.join(TDIR, 'principal.json'));
} catch (e) {}

const validId = id => typeof id === 'string' && /^[a-z0-9][a-z0-9-]{0,47}$/.test(id);
const fileOf = id => path.join(TDIR, id + '.json');
const lower = s => String(s || '').trim().toLowerCase();
const clip = (s, n) => String(s == null ? '' : s).trim().slice(0, n || 60);

/* ---------- fichiers (relus à chaque requête : justes même avec plusieurs processus) ---------- */
function readJson(file, def) {
  try { const s = JSON.parse(fs.readFileSync(file, 'utf8')); if (s && typeof s.version === 'number') return s; } catch (e) {}
  return def;
}
function writeJson(file, obj) {
  const tmp = file + '.' + process.pid + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(obj));
  fs.renameSync(tmp, file);
}
const loadT = id => readJson(fileOf(id), { version: 0, data: null });
const loadReg = () => readJson(REG, { version: 0, players: [] });

/* ---------- codes PIN ---------- */
const hash = (salt, code) => crypto.createHash('sha256').update(salt + ':' + lower(code)).digest('hex'); /* anciens codes */
const newPin = () => String(crypto.randomInt(0, 10000)).padStart(4, '0');
const validPin = v => typeof v === 'string' && /^\d{4}$/.test(v);
function loadFails() { try { return JSON.parse(fs.readFileSync(FAILS, 'utf8')) || {}; } catch (e) { return {}; } }
function saveFails(f) { try { writeJson2(FAILS, f); } catch (e) {} }
function writeJson2(file, obj) { const tmp = file + '.' + process.pid + '.tmp'; fs.writeFileSync(tmp, JSON.stringify(obj)); fs.renameSync(tmp, file); }
function safeEq(a, b) {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

/* ---------- identité ---------- */
function auth(req) {
  const pin = String(req.headers['x-pin'] || '');
  if (CFG.pin && pin && safeEq(pin, CFG.pin)) return { role: 'admin', me: null };
  let nick = '';
  try { nick = decodeURIComponent(String(req.headers['x-player'] || '')); } catch (e) {}
  const code = String(req.headers['x-code'] || '');
  if (nick && code) {
    const k = lower(nick), F = loadFails(), f = F[k], fallback = CFG.pin ? (CFG.publicRead ? 'public' : 'anon') : 'admin';
    if (f && f.n >= MAXF && Date.now() - f.t < LOCK) return { role: fallback, me: null, failed: true, locked: true };
    const p = loadReg().players.find(x => x.nick && lower(x.nick) === k);
    const ok = p && ((p.pin && safeEq(String(code).trim(), p.pin)) || (p.salt && p.hash && safeEq(hash(p.salt, code), p.hash)));
    if (ok) { if (f) { delete F[k]; saveFails(F); } return { role: 'player', me: p }; }
    if (p) { F[k] = { n: (f && Date.now() - f.t < LOCK ? f.n : 0) + 1, t: Date.now() }; saveFails(F); }
    return { role: fallback, me: null, failed: true };
  }
  if (!CFG.pin) return { role: 'admin', me: null };
  if (pin) return { role: CFG.publicRead ? 'public' : 'anon', me: null, failed: true };
  return { role: CFG.publicRead ? 'public' : 'anon', me: null };
}
const pubMe = p => p ? { id: p.id, nick: p.nick, first: p.first, last: p.last, gender: p.gender, category: p.category, photo: p.photo || '' } : null;
/* clés des photos des joueurs d'un tournoi : { idRéférentiel: clé } */
function photosOf(d) {
  const o = {};
  if (!d || !Array.isArray(d.players)) return o;
  const rids = new Set(d.players.filter(p => p && p.rid).map(p => p.rid));
  if (rids.size) loadReg().players.forEach(r => { if (rids.has(r.id) && r.photo) o[r.id] = r.photo; });
  return o;
}
const isIn = (d, me) => !!(d && me && Array.isArray(d.players) && d.players.some(p => p && p.rid === me.id));

function summary(id, d) {
  const r = d && Array.isArray(d.rounds) ? d.rounds : [], last = r[r.length - 1];
  const df = d && Array.isArray(d.defis) ? d.defis.filter(x => x && typeof x === 'object') : [];
  return {
    id, name: (d && d.settings && d.settings.name) || 'Tournoi',
    format: (d && d.settings && ['simple', 'paires', 'defi'].includes(d.settings.format)) ? d.settings.format : 'melee',
    players: d && Array.isArray(d.players) ? d.players.length : 0,
    rounds: r.filter(x => x && x.done).length + df.filter(x => x.done).length, live: !!(last && !last.done) || df.some(x => !x.done),
    updated: (d && d.updated) || 0,
    gym: (gymOf(d) || {}).name || ''
  };
}
/* ---------- gymnases (même logique que dans public/index.html et api-core.php) ---------- */
const loadGyms = () => readJson(GYMS, { version: 0, gyms: [] });
const gymById = gid => gid && typeof gid === 'string' ? loadGyms().gyms.find(g => g.id === gid) || null : null;
const gymOf = d => gymById(d && d.settings && d.settings.gym);
const hm = s => { const m = /^([01]\d|2[0-3]):([0-5]\d)$/.exec(typeof s === 'string' ? s : ''); return m ? +m[1] * 60 + +m[2] : -1; };
function sanitizeGyms(list) {
  const out = [], seen = new Set();
  for (const g of Array.isArray(list) ? list : []) {
    const id = g ? String(g.id || '') : '';
    if (!validId(id) || seen.has(id)) return 'identifiant de gymnase invalide';
    seen.add(id);
    const name = clip(g.name, 80);
    if (!name) return 'Chaque gymnase doit avoir un nom.';
    const h = [];
    for (const x of (Array.isArray(g.hours) ? g.hours.slice(0, 40) : [])) {
      const d = x && Number.isInteger(Number(x.d)) && x.d !== '' && x.d !== null ? Number(x.d) : -1, f = hm(x && x.from), t = hm(x && x.to);
      if (d < 0 || d > 6 || f < 0 || t < 0) return name + ' : plage d\'ouverture invalide.';
      if (t <= f) return name + ' : l\'heure de fermeture doit suivre l\'heure d\'ouverture.';
      h.push({ d, from: x.from, to: x.to });
    }
    h.sort((p, q) => ((p.d + 6) % 7) - ((q.d + 6) % 7) || (p.from < q.from ? -1 : p.from > q.from ? 1 : 0));
    out.push({ id, name, address: clip(g.address, 200), hours: h });
  }
  return out;
}
/* jour (0 = dimanche) et minute du jour, heure de Paris */
function parisDM(ms) {
  const p = {}; new Intl.DateTimeFormat('en-GB', { timeZone: 'Europe/Paris', weekday: 'short', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).formatToParts(new Date(ms)).forEach(x => { p[x.type] = x.value; });
  return { d: ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'].indexOf(p.weekday), m: +p.hour * 60 + +p.minute };
}
/* un créneau tombe-t-il pendant une plage d'ouverture ? Sans plage : toujours ouvert. */
function gymOpenAt(g, ms) {
  if (!g || !Array.isArray(g.hours) || !g.hours.length) return true;
  const { d, m } = parisDM(ms);
  return g.hours.some(x => x.d === d && hm(x.from) <= m && m < hm(x.to));
}
function frDate(ms) {
  const s = new Date(ms).toLocaleString('fr-FR', { timeZone: 'Europe/Paris', weekday: 'long', day: 'numeric', month: 'long', hour: '2-digit', minute: '2-digit' });
  return s.replace(/,? (?:à )?(\d\d:\d\d)$/, ' à $1');
}
const gymSlotErr = (g, slots) => { const v = slots.find(t => !gymOpenAt(g, t)); return v === undefined ? '' : 'Le créneau du ' + frDate(v) + ' tombe en dehors des horaires d\'ouverture de « ' + g.name + ' ».'; };
/* ---------- mode défi (même logique que applyDefi dans public/index.html et api-core.php) ---------- */
function ladderOf(d) {
  const ids = d.players.filter(p => p && p.id).map(p => p.id);
  const l = (Array.isArray(d.ladder) ? d.ladder : []).filter((x, i, a) => ids.includes(x) && a.indexOf(x) === i);
  ids.forEach(x => { if (!l.includes(x)) l.push(x); });
  return l;
}
const defiRange = d => { const n = Math.floor(Number(d.settings && d.settings.defiRange)); return n >= 1 ? Math.min(50, n) : 3; };
/* un joueur peut recevoir plusieurs défis à la fois, mais n'en lance qu'un à la fois, et deux joueurs n'ont qu'un défi en cours entre eux */
const defiLaunched = (d, id) => d.defis.some(x => !x.done && x.a === id);
const defiPair = (d, a, b) => d.defis.some(x => !x.done && ((x.a === a && x.b === b) || (x.a === b && x.b === a)));
/* créneau déjà retenu par ce joueur pour un autre de ses défis en cours */
const defiSlotTaken = (d, id, ts, not) => d.defis.some(x => !x.done && x.id !== not && (x.a === id || x.b === id) && Number(x.slot) === ts);
function defiErr(d, a, b) {
  const L = ladderOf(d), ra = L.indexOf(a), rb = L.indexOf(b);
  const pa = d.players.find(p => p && p.id === a), pb = d.players.find(p => p && p.id === b), n = defiRange(d);
  if (!pa || !pb || a === b) return 'Joueur inconnu.';
  if (!pa.active || !pb.active) return 'Un des deux joueurs est absent.';
  if (rb >= ra) return 'On ne peut défier qu\'un joueur mieux classé.';
  if (ra - rb > n) return 'On peut défier au plus ' + n + ' rang' + (n > 1 ? 's' : '') + ' au-dessus.';
  if (defiPair(d, a, b)) return 'Ces deux joueurs ont déjà un défi en cours l\'un contre l\'autre.';
  if (defiLaunched(d, a)) return 'Ce joueur a déjà lancé un défi : il doit le jouer (ou l\'annuler) avant d\'en lancer un autre.';
  return '';
}
/* score d'un défi set par set : 1, 3 ou 5 sets, le gagnant d'un set marque au moins defiPoints (21 par défaut) */
function defiSets(raw, d) {
  /* ou match en temps limité (defiMode 'duree', defiMin minutes, 15 par défaut) : un seul score, le plus de points à la fin gagne */
  if (d.settings && d.settings.defiMode === 'duree') {
    let M = Math.floor(Number(d.settings.defiMin)); M = M >= 1 ? Math.min(90, M) : 15;
    const v = n => (n === null || n === '' || n === undefined || isNaN(Number(n))) ? null : Math.max(0, Math.min(999, Math.round(Number(n))));
    const r = Array.isArray(raw) && Array.isArray(raw[0]) ? raw[0] : [], x = v(r[0]), y = v(r[1]);
    if (x === null && y === null) return 'Saisissez le score du match.';
    if (x === null || y === null) return 'Saisissez les deux scores.';
    if (x === y) return 'Égalité : il faut un vainqueur (jouez un point décisif).';
    return { sets: null, min: M, sa: x, sb: y };
  }
  let N = Number(d.settings && d.settings.defiSets); if (![1, 3, 5].includes(N)) N = 3;
  let P = Math.floor(Number(d.settings && d.settings.defiPoints)); P = P >= 1 ? Math.min(99, P) : 21;
  const need = (N >> 1) + 1, sets = []; let wa = 0, wb = 0;
  const v = n => (n === null || n === '' || n === undefined || isNaN(Number(n))) ? null : Math.max(0, Math.min(999, Math.round(Number(n))));
  for (let i = 0; i < N; i++) {
    const r = Array.isArray(raw) && Array.isArray(raw[i]) ? raw[i] : [], x = v(r[0]), y = v(r[1]), over = wa >= need || wb >= need, k = i + 1;
    if (x === null && y === null) { if (over) continue; return 'Saisissez le score du set ' + k + '.'; }
    if (over) return 'Le match est déjà gagné : le set ' + k + ' est en trop.';
    if (x === null || y === null) return 'Set ' + k + ' : saisissez les deux scores.';
    if (x === y) return 'Set ' + k + ' : il faut un vainqueur.';
    if (Math.max(x, y) < P) return 'Set ' + k + ' : le gagnant doit marquer au moins ' + P + ' points.';
    sets.push([x, y]); if (x > y) wa++; else wb++;
  }
  return { sets, sa: wa, sb: wb };
}
const okMail = m => m.length <= 120 && /^[^\s@<>,;]+@[^\s@<>,;]+\.[^\s@<>,;]+$/.test(m);
/* Les e-mails d'avis de défi ne sont envoyés que par la version PHP (fonction mail() de l'hébergement). */
/* créneaux proposés : 1 à 3 dates (ms), dans les 90 jours, à la minute */
const defiSlots = (raw, now) => [...new Set((Array.isArray(raw) ? raw : []).map(Number).filter(v => Number.isFinite(v)).map(v => Math.round(v / 60000) * 60000).filter(v => v > now - 3600e3 && v < now + 90 * 864e5))].sort((x, y) => x - y).slice(0, 3);
function sanitizeReg(players, withCode) {
  return players.map(p => {
    const o = { id: p.id, first: p.first, last: p.last, nick: p.nick, gender: p.gender, category: p.category, email: p.email || '', photo: p.photo || '' };
    if (withCode) { o.pin = p.pin || ''; o.hasCode = !!(p.pin || p.hash); }
    return o;
  });
}

/* ---------- réponses ---------- */
function send(res, code, obj, a) {
  if (a.locked) obj = Object.assign({}, obj, { locked: true, error: 'Trop d\'essais : ce pseudo est bloqué 15 minutes.' });
  const body = Object.assign({}, obj, { now: Date.now(), role: a.role, me: pubMe(a.me), adminCodeSet: !!CFG.pin, publicRead: CFG.publicRead });
  const go = () => {
    res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end(JSON.stringify(body));
  };
  if (a.failed) setTimeout(go, 400); else go(); /* ralentit les essais de code */
}
function readBody(req, res, a, cb) {
  let body = '', size = 0, aborted = false;
  req.on('data', c => {
    size += c.length;
    if (size > 2 * 1024 * 1024) { aborted = true; send(res, 413, { error: 'trop gros' }, a); req.destroy(); }
    else body += c;
  });
  req.on('end', () => {
    if (aborted) return;
    let j = null;
    try { j = body ? JSON.parse(body) : {}; } catch (e) { return send(res, 400, { error: 'json' }, a); }
    cb(j || {});
  });
}

/* ---------- API ---------- */
function api(req, res, url) {
  if (url.searchParams.has('diag')) {
    let w = false;
    try { fs.mkdirSync(TDIR, { recursive: true }); const f = path.join(TDIR, '.test-' + process.pid); fs.writeFileSync(f, 'ok'); fs.unlinkSync(f); w = true; } catch (e) {}
    const L = [
      ['Version de Node.js (14 ou plus)', parseInt(process.versions.node, 10) >= 14, process.versions.node],
      ['Dossier data accessible en écriture', w, DIR],
      ['Dossier public présent', fs.existsSync(path.join(PUB, 'index.html')), PUB],
      ['Code organisateur défini', true, CFG.pin ? 'oui' : 'non : tout le monde est administrateur']
    ];
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' });
    return res.end('Diagnostic du serveur — Tournois de badminton\n\n' + L.map(x => (x[1] ? 'OK      ' : 'PROBLÈME') + '  ' + x[0] + (x[2] ? ' — ' + x[2] : '')).join('\n') + '\n\n' + (L.every(x => x[1]) ? 'Tout est en ordre.' : 'Corrigez les lignes PROBLÈME.') + '\n');
  }
  fs.mkdirSync(TDIR, { recursive: true }); /* recrée le dossier s'il a été supprimé à la main */
  const q = url.searchParams;
  /* photo de profil : lecture (la clé aléatoire tient lieu d'autorisation, une balise <img> n'envoie pas le code) */
  if (req.method === 'GET' && q.has('photo')) {
    const rid = q.get('photo'), k = q.get('k') || '';
    const f = validId(rid) && validKey(k) ? photoFile(rid, k) : '';
    return fs.readFile(f || '/nonexistent', (err, buf) => {
      if (err) { res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' }); return res.end('photo introuvable'); }
      res.writeHead(200, { 'Content-Type': 'image/jpeg', 'Cache-Control': 'public, max-age=31536000, immutable', 'X-Content-Type-Options': 'nosniff' });
      res.end(buf);
    });
  }
  const a = auth(req);
  const admin = a.role === 'admin', player = a.role === 'player';
  const canRead = admin || player || a.role === 'public';

  /* notifications push : abonnement de cet appareil (voir push.js) */
  if (q.has('push')) {
    const reply = (c, o) => send(res, c, o, a);
    if (req.method === 'GET') return PUSH.route('GET', q, a, {}, pushSubject(req), reply);
    if (req.method !== 'POST') return send(res, 405, { error: 'méthode' }, a);
    return readBody(req, res, a, j => PUSH.route('POST', q, a, j, pushSubject(req), reply));
  }

  /* photo de profil : envoi ou retrait (admin, ou le joueur pour sa propre fiche) */
  if (q.has('photo')) {
    if (req.method !== 'POST') return send(res, 405, { error: 'méthode' }, a);
    const rid = q.get('photo');
    if (!validId(rid)) return send(res, 400, { error: 'joueur' }, a);
    if (!admin && !(player && a.me.id === rid)) return send(res, a.role === 'anon' || a.failed ? 401 : 403, { error: 'admin' }, a);
    return readBody(req, res, a, j => {
      let img = null;
      if (q.get('action') !== 'delete') {
        const b64 = String(j.img || '').replace(/^data:image\/jpeg;base64,/, '');
        if (!/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) return send(res, 400, { error: 'Image illisible.' }, a);
        img = Buffer.from(b64, 'base64');
        if (img.length < 100) return send(res, 400, { error: 'Image illisible.' }, a);
        if (img.length > 600 * 1024) return send(res, 413, { error: 'Photo trop lourde (600 Ko au plus).' }, a);
        if (img[0] !== 0xFF || img[1] !== 0xD8 || img[2] !== 0xFF) return send(res, 400, { error: 'Format non accepté : envoyez une photo JPEG.' }, a);
      }
      const r = loadReg(), p = r.players.find(x => x.id === rid);
      if (!p) return send(res, 404, { error: 'Joueur introuvable dans le référentiel.' }, a);
      const key = img ? crypto.randomBytes(6).toString('hex') : '', old = p.photo;
      try {
        if (img) { fs.mkdirSync(PDIR, { recursive: true }); fs.writeFileSync(photoFile(rid, key), img); }
        if (key) p.photo = key; else delete p.photo;
        r.version++;
        writeJson(REG, r);
      } catch (e) { return send(res, 500, { error: 'Enregistrement de la photo impossible' }, a); }
      if (validKey(old)) fs.unlink(photoFile(rid, old), () => {});
      send(res, 200, { version: r.version, photo: key }, a);
    });
  }

  /* gymnases */
  if (q.has('gyms')) {
    if (req.method === 'GET') {
      if (!canRead) return send(res, 401, { error: 'connexion' }, a);
      const g = loadGyms(); return send(res, 200, { version: g.version, gyms: g.gyms }, a);
    }
    if (req.method !== 'POST') return send(res, 405, { error: 'méthode' }, a);
    if (!admin) return send(res, a.role === 'anon' || a.failed ? 401 : 403, { error: 'admin' }, a);
    return readBody(req, res, a, j => {
      const g = loadGyms();
      if (Number(j.base) !== g.version) return send(res, 409, { version: g.version, gyms: g.gyms }, a);
      if (!Array.isArray(j.gyms)) return send(res, 400, { error: 'données' }, a);
      const clean = sanitizeGyms(j.gyms);
      if (typeof clean === 'string') return send(res, 400, { error: clean }, a);
      const next = { version: g.version + 1, gyms: clean };
      try { writeJson(GYMS, next); } catch (e) { return send(res, 500, { error: 'écriture impossible' }, a); }
      send(res, 200, next, a);
    });
  }

  /* référentiel des joueurs */
  if (q.has('reg')) {
    if (req.method === 'GET') {
      if (admin) { const r = loadReg(); return send(res, 200, { version: r.version, players: sanitizeReg(r.players, true) }, a); }
      if (player) return send(res, 200, { version: 0, players: sanitizeReg([a.me], false) }, a);
      return send(res, 401, { error: 'connexion' }, a);
    }
    if (req.method !== 'POST') return send(res, 405, { error: 'méthode' }, a);
    if (!admin) return send(res, a.role === 'anon' || a.failed ? 401 : 403, { error: 'admin' }, a);
    return readBody(req, res, a, j => {
      const r = loadReg();
      const action = q.get('action');
      if (action === 'code' || action === 'nocode') {
        const p = r.players.find(x => x.id === j.id);
        if (!p) return send(res, 404, { error: 'joueur' }, a);
        if (action === 'code' && !p.nick) return send(res, 400, { error: 'Un pseudo est nécessaire pour se connecter.' }, a);
        let code = null;
        if (action === 'code') { code = newPin(); p.pin = code; delete p.salt; delete p.hash; }
        else { delete p.pin; delete p.salt; delete p.hash; }
        r.version++;
        try { writeJson(REG, r); } catch (e) { return send(res, 500, { error: 'écriture impossible' }, a); }
        return send(res, 200, { version: r.version, code, players: sanitizeReg(r.players, true) }, a);
      }
      if (Number(j.base) !== r.version) return send(res, 409, { version: r.version, players: sanitizeReg(r.players, true) }, a);
      if (!Array.isArray(j.players)) return send(res, 400, { error: 'données' }, a);
      const old = new Map(r.players.map(p => [p.id, p]));
      const seen = new Set(), nicks = new Set(), out = [];
      for (const p of j.players) {
        if (!p || !validId(String(p.id || '')) || seen.has(p.id)) return send(res, 400, { error: 'identifiant de joueur invalide' }, a);
        seen.add(p.id);
        const o = { id: p.id, first: clip(p.first), last: clip(p.last), nick: clip(p.nick, 40).toLowerCase(), gender: clip(p.gender, 20), category: clip(p.category, 40) };
        const mail = String(p.email || '').trim();
        if (mail && !okMail(mail)) return send(res, 400, { error: 'Adresse e-mail invalide : ' + clip(mail, 60) }, a);
        if (mail) o.email = mail;
        if (p.pin !== undefined && p.pin !== '' && !validPin(String(p.pin))) return send(res, 400, { error: 'Le code PIN doit faire 4 chiffres.' }, a);
        if (validPin(String(p.pin || ''))) o.pin = String(p.pin);
        if (!o.first && !o.last && !o.nick) return send(res, 400, { error: 'joueur sans nom' }, a);
        if (o.nick) { const k = lower(o.nick); if (nicks.has(k)) return send(res, 400, { error: 'Pseudo en double : ' + o.nick }, a); nicks.add(k); }
        const prev = old.get(p.id);
        if (!o.pin && p.pin === undefined && prev && prev.pin) o.pin = prev.pin;
        if (!o.pin && prev && prev.hash && o.nick && lower(prev.nick) === lower(o.nick)) { o.salt = prev.salt; o.hash = prev.hash; }
        if (prev && prev.photo) o.photo = prev.photo; /* la photo s'envoie à part (?photo=) */
        out.push(o);
      }
      /* joueur retiré du référentiel : sa photo est supprimée */
      r.players.forEach(p => { if (!seen.has(p.id) && validKey(p.photo)) fs.unlink(photoFile(p.id, p.photo), () => {}); });
      const next = { version: r.version + 1, players: out };
      try { writeJson(REG, next); } catch (e) { return send(res, 500, { error: 'écriture impossible' }, a); }
      send(res, 200, { version: next.version, players: sanitizeReg(out, true) }, a);
    });
  }

  /* liste des tournois */
  if (req.method === 'GET' && q.has('list')) {
    if (!canRead) return send(res, 401, { error: 'connexion' }, a);
    const list = fs.readdirSync(TDIR).filter(f => /^[a-z0-9][a-z0-9-]{0,47}\.json$/.test(f))
      .map(f => { const id = f.slice(0, -5); return { id, d: loadT(id).data }; })
      .filter(x => !player || isIn(x.d, a.me))
      .map(x => summary(x.id, x.d))
      .sort((x, y) => y.updated - x.updated);
    return send(res, 200, { list }, a);
  }

  const id = q.get('t');
  if (!validId(id)) return send(res, 400, { error: 'tournoi' }, a);
  if (!canRead) return send(res, 401, { error: 'connexion' }, a);

  if (req.method === 'GET') {
    const s = loadT(id);
    if (player && s.data && !isIn(s.data, a.me)) return send(res, 403, { error: 'pas votre tournoi' }, a);
    const since = q.get('since');
    const same = since !== null && Number(since) === s.version;
    return send(res, 200, { version: s.version, data: same ? null : s.data, photos: photosOf(s.data), gym: gymOf(s.data) }, a);
  }
  if (req.method !== 'POST') return send(res, 405, { error: 'méthode' }, a);
  const action = q.get('action');

  /* saisie d'un score : joueur (sur son match) ou admin */
  if (action === 'score') {
    if (!admin && !player) return send(res, 401, { error: 'connexion' }, a);
    return readBody(req, res, a, j => {
      const s = loadT(id);
      const d = s.data;
      if (!d || !Array.isArray(d.rounds)) return send(res, 404, { error: 'tournoi' }, a);
      const ri = d.rounds.length - 1, r = d.rounds[ri];
      if (d.settings && d.settings.offline && d.settings.offline.since) return send(res, 409, { error: 'Le tournoi est géré hors connexion par l\'organisateur : saisie impossible pour l\'instant.', version: s.version, data: d }, a);
      if (!r || r.done || Number(j.round) !== ri) return send(res, 409, { error: 'Ce tour est terminé.', version: s.version, data: d }, a);
      const m = Array.isArray(r.matches) ? r.matches[Number(j.match)] : null;
      if (!m) return send(res, 400, { error: 'match' }, a);
      if (player) {
        const mine = d.players.filter(p => p && p.rid === a.me.id).map(p => p.id);
        if (![].concat(m.a || [], m.b || []).some(x => mine.includes(x))) return send(res, 403, { error: 'Ce n\'est pas votre match.' }, a);
      }
      const val = v => (v === null || v === '' || v === undefined) ? null : Math.max(0, Math.min(999, Math.round(Number(v)) || 0));
      if ('sa' in j) m.sa = val(j.sa);
      if ('sb' in j) m.sb = val(j.sb);
      if (player) m.by = a.me.nick;
      d.updated = Date.now();
      const next = { version: s.version + 1, data: d };
      try { writeJson(fileOf(id), next); } catch (e) { return send(res, 500, { error: 'écriture impossible' }, a); }
      send(res, 200, { version: next.version, data: d }, a);
    });
  }

  /* mode défi : lancer, saisir le résultat ou annuler un défi (admin, ou joueur concerné) */
  if (action === 'defi') {
    if (!admin && !player) return send(res, 401, { error: 'connexion' }, a);
    return readBody(req, res, a, j => {
      const s = loadT(id);
      const d = s.data;
      if (!d || !Array.isArray(d.players)) return send(res, 404, { error: 'tournoi' }, a);
      const before = JSON.parse(JSON.stringify(d));
      const fail = (c, msg) => send(res, c, { error: msg, version: s.version, data: d }, a);
      if (!d.settings || d.settings.format !== 'defi') return fail(409, 'Ce tournoi n\'est pas en mode défi.');
      if (d.settings.offline && d.settings.offline.since) return fail(409, 'Le tournoi est géré hors connexion par l\'organisateur : défis impossibles pour l\'instant.');
      d.defis = Array.isArray(d.defis) ? d.defis.filter(x => x && typeof x === 'object') : [];
      d.ladder = ladderOf(d);
      const mine = player ? d.players.filter(p => p && p.rid === a.me.id).map(p => p.id) : [];
      const t = Date.now();
      if (j.op === 'create') {
        const ca = String(j.a || ''), cb = String(j.b || '');
        if (player && !mine.includes(ca)) return fail(403, 'Vous ne pouvez lancer un défi que pour vous-même.');
        const e = defiErr(d, ca, cb); if (e) return fail(409, e);
        const sl = defiSlots(j.slots, t);
        if (player && !sl.length) return fail(400, 'Proposez au moins un créneau.');
        /* gymnase choisi par le challenger (sinon celui du tournoi) : les créneaux doivent tomber pendant ses horaires */
        const gid = typeof j.gym === 'string' ? j.gym : '';
        const g = gid ? gymById(gid) : gymOf(d);
        if (gid && !g) return fail(400, 'Ce gymnase n\'existe plus : choisissez-en un autre.');
        const ge = gymSlotErr(g, sl); if (ge) return fail(400, ge);
        d.defis.push({ id: crypto.randomBytes(5).toString('hex').slice(0, 9), a: ca, b: cb, sa: null, sb: null, at: t, done: false, by: player ? a.me.nick : '', slots: sl, slot: null, ...(g ? { gym: g.id } : {}) });
      } else {
        const x = d.defis.find(z => z.id === j.d && !z.done);
        if (!x) return fail(409, 'Ce défi n\'existe plus.');
        if (j.op === 'slot') {
          if (player && !mine.includes(x.b)) return fail(403, 'Seul le joueur défié choisit le créneau.');
          const ts = Number(j.t);
          if (!(x.slots || []).includes(ts)) return fail(400, 'Ce créneau n\'est pas proposé.');
          if (defiSlotTaken(d, x.b, ts, x.id) || defiSlotTaken(d, x.a, ts, x.id)) return fail(409, 'Un des deux joueurs joue déjà un autre défi à cette heure-là : choisissez un autre créneau.');
          x.slot = ts; x.slotAt = t;
        } else if (j.op === 'cancel') {
          if (player && !mine.includes(x.a)) return fail(403, 'Seul le joueur qui a lancé le défi peut l\'annuler.');
          d.defis = d.defis.filter(z => z !== x);
        } else if (j.op === 'result') {
          if (player && !mine.includes(x.a) && !mine.includes(x.b)) return fail(403, 'Ce n\'est pas votre défi.');
          const c = defiSets(j.sets, d);
          if (typeof c === 'string') return fail(400, c);
          const sa = c.sa, sb = c.sb, L = d.ladder, ra = L.indexOf(x.a), rb = L.indexOf(x.b);
          if (!c.sets) delete x.sets;
          Object.assign(x, { ...(c.sets ? { sets: c.sets } : { min: c.min }), sa, sb, done: true, doneAt: t, ra: ra + 1, rb: rb + 1, up: sa > sb && ra >= 0 && rb >= 0 && ra > rb });
          if (player) x.vby = a.me.nick;
          if (x.up) { L.splice(ra, 1); L.splice(rb, 0, x.a); }
        } else return fail(400, 'Action inconnue.');
      }
      d.updated = t;
      const next = { version: s.version + 1, data: d };
      try { writeJson(fileOf(id), next); } catch (e) { return send(res, 500, { error: 'écriture impossible' }, a); }
      send(res, 200, { version: next.version, data: d }, a);
      try { PUSH.defis(id, before, d, x => (x.gym && gymById(x.gym)) || gymOf(d), frDate, pushSubject(req)); } catch (e) {}
    });
  }

  if (!admin) return send(res, a.role === 'anon' || a.failed ? 401 : 403, { error: 'admin' }, a);

  if (action === 'delete') {
    req.resume();
    try {
      if (fs.existsSync(fileOf(id))) { fs.mkdirSync(TRASH, { recursive: true }); fs.renameSync(fileOf(id), path.join(TRASH, id + '-' + Date.now() + '.json')); }
    } catch (e) { return send(res, 500, { error: 'suppression impossible' }, a); }
    return send(res, 200, { ok: true }, a);
  }
  readBody(req, res, a, j => {
    if (typeof j.data !== 'object' || j.data === null || !Array.isArray(j.data.players)) return send(res, 400, { error: 'données' }, a);
    const s = loadT(id);
    if (Number(j.base) !== s.version) return send(res, 409, { version: s.version, data: s.data }, a);
    const next = { version: s.version + 1, data: j.data };
    try { writeJson(fileOf(id), next); } catch (e) { return send(res, 500, { error: 'écriture impossible' }, a); }
    send(res, 200, { version: next.version }, a);
    try { PUSH.defis(id, s.data, j.data, x => (x.gym && gymById(x.gym)) || gymOf(j.data), frDate, pushSubject(req)); } catch (e) {}
  });
}

/* ---------- fichiers statiques ---------- */
const TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.webmanifest': 'application/manifest+json',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon'
};
function staticFile(res, pathname) {
  let name = path.basename(pathname);
  if (!TYPES[path.extname(name)] || !fs.existsSync(path.join(PUB, name))) name = 'index.html';
  fs.readFile(path.join(PUB, name), (err, buf) => {
    if (err) { res.writeHead(500); return res.end('Fichier introuvable'); }
    res.writeHead(200, {
      'Content-Type': TYPES[path.extname(name)],
      'Cache-Control': (name === 'index.html' || name === 'sw.js') ? 'no-cache' : 'public, max-age=86400',
      'X-Content-Type-Options': 'nosniff'
    });
    res.end(buf);
  });
}

http.createServer((req, res) => {
  let url;
  try { url = new URL(req.url, 'http://localhost'); } catch (e) { res.writeHead(400); return res.end(); }
  let p = url.pathname;
  try { p = decodeURIComponent(p); } catch (e) {}
  /* Fonctionne à la racine du domaine comme dans un sous-dossier (ex. /tournoi/). */
  if (p.endsWith('/api/state')) {
    try { return api(req, res, url); }
    catch (e) { res.writeHead(500, { 'Content-Type': 'application/json' }); return res.end('{"error":"serveur"}'); }
  }
  return staticFile(res, p);
}).listen(PORT, () => console.log('Tournois de badminton prêts sur le port ' + PORT + (CFG.pin ? ' (code organisateur actif)' : ' (sans code organisateur : tout le monde est admin)')));
