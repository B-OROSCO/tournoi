/*
 * Tournois de badminton — notifications push (Web Push, sans service payant), version Node.js.
 * Même fonctionnement que push.php : clés VAPID créées dans data/push-vapid.json au premier usage
 * (ou vapidPublic / vapidPrivate dans config.json), abonnements dans data/push.json.
 */
const fs = require('fs');
const path = require('path');
const https = require('https');
const crypto = require('crypto');

module.exports = function (DIR, cfgFile) {
  const SUBS = path.join(DIR, 'push.json');
  const KEYS = path.join(DIR, 'push-vapid.json');
  const read = (f, def) => { try { const j = JSON.parse(fs.readFileSync(f, 'utf8')); if (j && typeof j === 'object') return j; } catch (e) {} return def; };
  const write = (f, o) => { const t = f + '.' + process.pid + '.tmp'; fs.writeFileSync(t, JSON.stringify(o)); fs.renameSync(t, f); };
  const loadSubs = () => { const j = read(SUBS, null); return j && Array.isArray(j.subs) ? j : { version: 0, subs: [] }; };

  let keys = null;
  function vapid() {
    if (keys) return keys;
    const c = read(cfgFile, {});
    let pub = c.vapidPublic || '', d = c.vapidPrivate || '';
    if (!pub || !d) {
      let j = read(KEYS, null);
      if (!j || !j.pub || !j.d) {
        const e = crypto.createECDH('prime256v1'); e.generateKeys();
        j = { pub: e.getPublicKey().toString('base64url'), d: e.getPrivateKey().toString('base64url'), created: Date.now() };
        fs.mkdirSync(DIR, { recursive: true }); write(KEYS, j);
      }
      pub = j.pub; d = j.d;
    }
    const P = Buffer.from(pub, 'base64url');
    const priv = crypto.createPrivateKey({ key: { kty: 'EC', crv: 'P-256', d, x: P.subarray(1, 33).toString('base64url'), y: P.subarray(33).toString('base64url') }, format: 'jwk' });
    return (keys = { pub, priv });
  }
  function authHeader(endpoint, sub) {
    const k = vapid(), u = new URL(endpoint);
    const data = Buffer.from('{"typ":"JWT","alg":"ES256"}').toString('base64url') + '.' + Buffer.from(JSON.stringify({ aud: u.origin, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub })).toString('base64url');
    const sig = crypto.sign('sha256', Buffer.from(data), { key: k.priv, dsaEncoding: 'ieee-p1363' });
    return 'vapid t=' + data + '.' + sig.toString('base64url') + ', k=' + k.pub;
  }
  function encrypt(payload, p256dh, auth) {
    const ua = Buffer.from(p256dh, 'base64url'), secret = Buffer.from(auth, 'base64url');
    const e = crypto.createECDH('prime256v1'); e.generateKeys();
    const as = e.getPublicKey(), shared = e.computeSecret(ua);
    const hm = (key, d) => crypto.createHmac('sha256', key).update(d).digest();
    const ikm = hm(hm(secret, shared), Buffer.concat([Buffer.from('WebPush: info\0'), ua, as, Buffer.from([1])]));
    const salt = crypto.randomBytes(16), prk = hm(salt, ikm);
    const cek = hm(prk, Buffer.from('Content-Encoding: aes128gcm\0\x01')).subarray(0, 16);
    const nonce = hm(prk, Buffer.from('Content-Encoding: nonce\0\x01')).subarray(0, 12);
    const c = crypto.createCipheriv('aes-128-gcm', cek, nonce);
    const ct = Buffer.concat([c.update(Buffer.concat([Buffer.from(payload), Buffer.from([2])])), c.final(), c.getAuthTag()]);
    const rs = Buffer.alloc(4); rs.writeUInt32BE(4096);
    return Buffer.concat([salt, rs, Buffer.from([65]), as, ct]);
  }
  /* envoie à une liste d'abonnements ; renvoie (promesse) les endpoints à oublier */
  function sendAll(subs, msg, subject) {
    const json = JSON.stringify(msg);
    return Promise.all(subs.map(s => new Promise(done => {
      let body;
      try { body = encrypt(json, s.p256dh, s.auth); } catch (e) { return done(null); }
      const r = https.request(s.endpoint, { method: 'POST', timeout: 8000, headers: {
        Authorization: authHeader(s.endpoint, subject), TTL: '172800', Urgency: 'high', Topic: String(msg.tag || 'tournoi').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 32),
        'Content-Encoding': 'aes128gcm', 'Content-Type': 'application/octet-stream', 'Content-Length': body.length } }, res => {
        res.resume(); done(res.statusCode === 404 || res.statusCode === 410 ? s.endpoint : null);
      });
      r.on('timeout', () => r.destroy()); r.on('error', () => done(null));
      r.end(body);
    }))).then(l => l.filter(Boolean));
  }
  function forget(eps) {
    if (!eps.length) return;
    const p = loadSubs(); p.subs = p.subs.filter(s => !eps.includes(s.endpoint)); p.version++;
    try { write(SUBS, p); } catch (e) {}
  }
  function to(rids, msg, subject) {
    rids = rids.filter(Boolean);
    const subs = loadSubs().subs.filter(s => rids.includes(s.rid));
    if (subs.length) sendAll(subs, msg, subject).then(forget).catch(() => {});
  }
  const b64len = s => { try { return Buffer.from(String(s), 'base64url').length; } catch (e) { return 0; } };

  /* requêtes ?push=1 ; reply(code, obj) */
  function route(method, q, a, j, subject, reply) {
    if (method === 'GET') {
      const ep = q.get('ep') || '';
      const on = !!ep && a.role === 'player' && loadSubs().subs.some(s => s.endpoint === ep && s.rid === a.me.id);
      let key = ''; try { key = vapid().pub; } catch (e) {}
      return reply(200, { push: { key, on } });
    }
    const sub = j.sub || {};
    const ep = String(sub.endpoint || j.endpoint || '');
    if (!/^https:\/\/[^\s/]+\/\S+$/.test(ep) || ep.length > 1000) return reply(400, { error: 'Abonnement invalide.' });
    const action = q.get('action');
    if (action === 'delete') { forget([ep]); return reply(200, { ok: true }); }
    if (a.role !== 'player') return reply(401, { error: 'Connectez-vous avec votre pseudo et votre code pour recevoir les notifications.' });
    const rid = a.me.id;
    if (action === 'test') {
      const subs = loadSubs().subs.filter(s => s.endpoint === ep && s.rid === rid);
      if (!subs.length) return reply(404, { error: 'Cet appareil n\'est pas abonné.' });
      return sendAll(subs, { title: 'Notifications activées', body: 'Vous serez prévenu ici quand on vous lance un défi.', url: './', tag: 'test' }, subject).then(g => {
        forget(g); reply(g.length ? 410 : 200, g.length ? { error: 'Cet appareil n\'accepte plus les notifications : réactivez-les.' } : { ok: true });
      });
    }
    const p256dh = String((sub.keys || {}).p256dh || ''), auth = String((sub.keys || {}).auth || '');
    if (b64len(p256dh) !== 65 || b64len(auth) < 16) return reply(400, { error: 'Abonnement invalide.' });
    const p = loadSubs();
    p.subs = p.subs.filter(s => s.endpoint !== ep);
    const mine = p.subs.filter(s => s.rid === rid);
    if (mine.length >= 10) p.subs = p.subs.filter(s => s !== mine[0]);
    p.subs.push({ rid, endpoint: ep, p256dh, auth, at: Date.now() });
    p.version++;
    try { write(SUBS, p); } catch (e) { return reply(500, { error: 'écriture impossible' }); }
    reply(200, { ok: true });
  }

  /* défis : nouveau défi -> joueur défié ; créneau choisi -> challenger */
  function defis(id, old, nw, gymFor, frDate, subject) {
    if (!nw || !nw.settings || nw.settings.format !== 'defi' || !Array.isArray(nw.defis)) return;
    const seen = {}; ((old && old.defis) || []).forEach(x => { if (x) seen[x.id] = x; });
    const pl = {}; (nw.players || []).forEach(p => { if (p) pl[p.id] = p; });
    const tname = (nw.settings.name || 'Tournoi'), url = '?t=' + encodeURIComponent(id) + '#tour';
    nw.defis.forEach(x => {
      if (!x || x.done) return;
      const A = pl[x.a], B = pl[x.b]; if (!A || !B) return;
      const prev = seen[x.id];
      const gym = gymFor(x), where = gym ? ' · ' + gym.name : '';
      if (!prev) {
        const n = (x.slots || []).length;
        to([B.rid], { title: 'Défi : ' + A.name + ' vous défie', body: A.name + ' vous lance un défi dans « ' + tname + ' »' + where + '. ' + (n ? (n === 1 ? 'Un créneau proposé : ouvrez l\'appli pour l\'accepter.' : n + ' créneaux proposés : choisissez le vôtre dans l\'appli.') : 'Convenez d\'un horaire ensemble.'), url, tag: 'defi-' + x.id }, subject);
      } else if (x.slot && x.slot !== prev.slot) {
        to([A.rid], { title: 'Défi : ' + B.name + ' a choisi le créneau', body: frDate(x.slot) + where + ' (« ' + tname + ' »).', url, tag: 'defi-' + x.id }, subject);
      }
    });
  }
  return { route, defis };
};
