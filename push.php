<?php
/*
 * Tournois de badminton — notifications push (Web Push, norme ouverte, sans service payant).
 * Chargé par api-core.php. Rien à installer : PHP envoie lui-même les notifications aux serveurs
 * de Google, Apple ou Mozilla, avec chiffrement du message (RFC 8291) et signature VAPID (RFC 8292).
 *   data/push-vapid.json   la paire de clés VAPID du site, créée automatiquement au premier usage
 *   data/push.json         les abonnements : un par appareil, rattaché à un joueur du référentiel
 * Une clé définie dans config.php ($VAPID_PUBLIC, $VAPID_PRIVATE) remplace la clé automatique.
 *
 * GET  ?push=1                  clé publique du site et état de l'abonnement de cet appareil (&ep=<endpoint>)
 * POST ?push=1 {sub}            enregistre l'abonnement de cet appareil pour le joueur connecté
 * POST ?push=1&action=delete {endpoint}   le retire (appareil désabonné ou joueur déconnecté)
 * POST ?push=1&action=test {endpoint}     envoie une notification d'essai à cet appareil
 */

function b64u($s) { return rtrim(strtr(base64_encode($s), '+/', '-_'), '='); }
function b64ud($s) { $s = strtr((string)$s, '-_', '+/'); $r = base64_decode($s . str_repeat('=', (4 - strlen($s) % 4) % 4), true); return $r === false ? '' : $r; }

/* Ce que l'hébergement permet : envoi chiffré (PHP 7.3 + openssl), envoi sans contenu (openssl seul), rien. */
function pushLevel() {
    if (!function_exists('openssl_pkey_new') || !function_exists('openssl_sign') || !defined('OPENSSL_KEYTYPE_EC')) return 0;
    if (!function_exists('curl_init') && !ini_get('allow_url_fopen')) return 0;
    return (function_exists('openssl_pkey_derive') && in_array('aes-128-gcm', openssl_get_cipher_methods(), true)) ? 2 : 1;
}

/* clé publique brute (65 octets) d'une clé EC P-256 */
function ecRawPub($key) {
    $d = openssl_pkey_get_details($key);
    if (!$d || empty($d['ec']['x']) || empty($d['ec']['y'])) return '';
    return "\x04" . str_pad($d['ec']['x'], 32, "\0", STR_PAD_LEFT) . str_pad($d['ec']['y'], 32, "\0", STR_PAD_LEFT);
}
/* clé publique brute -> clé OpenSSL (enveloppe SubjectPublicKeyInfo) */
function ecPubKey($raw) {
    if (strlen($raw) !== 65 || $raw[0] !== "\x04") return false;
    $der = hex2bin('3059301306072a8648ce3d020106082a8648ce3d030107034200') . $raw;
    return openssl_pkey_get_public("-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PUBLIC KEY-----\n");
}
function ecNew() { return openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']); }

/* clés VAPID : config.php, sinon data/push-vapid.json (créé une fois pour toutes) */
function vapidKeys() {
    global $dir, $VAPID_PUBLIC, $VAPID_PRIVATE;
    static $k = null;
    if ($k !== null) return $k;
    if (!empty($VAPID_PUBLIC) && !empty($VAPID_PRIVATE)) {
        $priv = openssl_pkey_get_private(strpos($VAPID_PRIVATE, 'BEGIN') !== false ? $VAPID_PRIVATE : vapidPemFromRaw($VAPID_PUBLIC, $VAPID_PRIVATE));
        return $k = $priv ? ['pub' => (string)$VAPID_PUBLIC, 'priv' => $priv] : false;
    }
    $f = $dir . '/push-vapid.json';
    $j = @json_decode((string)@file_get_contents($f), true);
    if (!is_array($j) || empty($j['pem'])) {
        $fp = @fopen($f, 'c+');
        if (!$fp) return $k = false;
        flock($fp, LOCK_EX);
        $j = @json_decode((string)stream_get_contents($fp), true);
        if (!is_array($j) || empty($j['pem'])) {
            $key = ecNew(); $pem = '';
            if (!$key || !openssl_pkey_export($key, $pem) || ecRawPub($key) === '') { flock($fp, LOCK_UN); fclose($fp); return $k = false; }
            $j = ['pub' => b64u(ecRawPub($key)), 'pem' => $pem, 'created' => nowMs()];
            ftruncate($fp, 0); rewind($fp); fwrite($fp, json_encode($j)); fflush($fp);
        }
        flock($fp, LOCK_UN); fclose($fp);
    }
    $priv = openssl_pkey_get_private($j['pem']);
    return $k = $priv ? ['pub' => $j['pub'], 'priv' => $priv] : false;
}
/* clé privée brute (format des générateurs en ligne : d en base64url) -> PEM (SEC 1) */
function vapidPemFromRaw($pub, $d) {
    $d = b64ud($d); $pub = b64ud($pub);
    if (strlen($d) !== 32 || strlen($pub) !== 65) return '';
    $der = hex2bin('30770201010420') . $d . hex2bin('a00a06082a8648ce3d030107a144034200') . $pub;
    return "-----BEGIN EC PRIVATE KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END EC PRIVATE KEY-----\n";
}

/* signature DER (ECDSA) -> r||s de 64 octets, format attendu par JWT ES256 */
function derToJose($der) {
    $off = 2; if (ord($der[1]) & 0x80) $off += ord($der[1]) & 0x7f;
    $out = '';
    for ($i = 0; $i < 2; $i++) {
        $len = ord($der[$off + 1]); $v = substr($der, $off + 2, $len); $off += 2 + $len;
        $out .= str_pad(ltrim($v, "\0"), 32, "\0", STR_PAD_LEFT);
    }
    return $out;
}
function vapidHeader($endpoint, $keys) {
    global $MAIL_FROM;
    $u = parse_url($endpoint);
    $aud = $u['scheme'] . '://' . $u['host'] . (isset($u['port']) ? ':' . $u['port'] : '');
    $host = preg_replace('/:\d+$/', '', (string)($_SERVER['HTTP_HOST'] ?? 'localhost'));
    $sub = okMail((string)$MAIL_FROM) ? 'mailto:' . $MAIL_FROM : 'https://' . $host;
    $data = b64u('{"typ":"JWT","alg":"ES256"}') . '.' . b64u(json_encode(['aud' => $aud, 'exp' => time() + 12 * 3600, 'sub' => $sub], JSON_UNESCAPED_SLASHES));
    $sig = '';
    if (!openssl_sign($data, $sig, $keys['priv'], OPENSSL_ALGO_SHA256)) return '';
    return 'vapid t=' . $data . '.' . b64u(derToJose($sig)) . ', k=' . $keys['pub'];
}

/* chiffrement du message pour un appareil (aes128gcm, RFC 8188 / 8291) */
function pushEncrypt($payload, $p256dh, $auth) {
    $ua = b64ud($p256dh); $secret = b64ud($auth);
    $uaKey = ecPubKey($ua);
    if (!$uaKey || strlen($secret) < 16) return false;
    $eph = ecNew(); if (!$eph) return false;
    $as = ecRawPub($eph);
    $shared = openssl_pkey_derive($uaKey, $eph, 32);
    if ($shared === false || strlen($shared) !== 32) return false;
    $prkKey = hash_hmac('sha256', $shared, $secret, true);
    $ikm = hash_hmac('sha256', "WebPush: info\0" . $ua . $as . "\x01", $prkKey, true);
    $salt = random_bytes(16);
    $prk = hash_hmac('sha256', $ikm, $salt, true);
    $cek = substr(hash_hmac('sha256', "Content-Encoding: aes128gcm\0\x01", $prk, true), 0, 16);
    $nonce = substr(hash_hmac('sha256', "Content-Encoding: nonce\0\x01", $prk, true), 0, 12);
    $tag = '';
    $ct = openssl_encrypt($payload . "\x02", 'aes-128-gcm', $cek, OPENSSL_RAW_DATA, $nonce, $tag);
    if ($ct === false) return false;
    return $salt . pack('N', 4096) . chr(65) . $as . $ct . $tag;
}

/* Envoie un message à une liste d'abonnements. Renvoie la liste des endpoints à oublier (appareil désabonné). */
function pushSend($subs, $msg) {
    $keys = vapidKeys(); $lvl = pushLevel();
    if (!$keys || !$lvl || !$subs) return [];
    $json = json_encode($msg, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    $reqs = [];
    foreach ($subs as $s) {
        $ep = (string)($s['endpoint'] ?? '');
        if (!pushHostOk($ep)) continue;
        $h = ['Authorization: ' . vapidHeader($ep, $keys), 'TTL: 172800', 'Urgency: high', 'Topic: ' . substr(preg_replace('/[^A-Za-z0-9_-]/', '', (string)($msg['tag'] ?? 'tournoi')), 0, 32)];
        $body = '';
        if ($lvl === 2) $body = pushEncrypt($json, $s['p256dh'] ?? '', $s['auth'] ?? '');
        if ($body === false) $body = '';
        if ($body !== '') { $h[] = 'Content-Encoding: aes128gcm'; $h[] = 'Content-Type: application/octet-stream'; }
        $h[] = 'Content-Length: ' . strlen($body);
        $reqs[] = [$ep, $h, $body];
    }
    $gone = [];
    if (function_exists('curl_multi_init')) {
        $mh = curl_multi_init(); $hs = [];
        foreach ($reqs as $i => $r) {
            $c = curl_init($r[0]);
            curl_setopt_array($c, [CURLOPT_POST => true, CURLOPT_POSTFIELDS => $r[2], CURLOPT_HTTPHEADER => $r[1], CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 8, CURLOPT_CONNECTTIMEOUT => 4, CURLOPT_FOLLOWLOCATION => false, CURLOPT_PROTOCOLS => CURLPROTO_HTTPS]);
            curl_multi_add_handle($mh, $c); $hs[$i] = $c;
        }
        do { $st = curl_multi_exec($mh, $run); if ($run) curl_multi_select($mh, 1.0); } while ($run && $st === CURLM_OK);
        foreach ($hs as $i => $c) {
            $code = (int)curl_getinfo($c, CURLINFO_HTTP_CODE);
            if ($code === 404 || $code === 410) $gone[] = $reqs[$i][0];
            curl_multi_remove_handle($mh, $c); curl_close($c);
        }
        curl_multi_close($mh);
    } else {
        foreach ($reqs as $r) {
            $ctx = stream_context_create(['http' => ['method' => 'POST', 'header' => implode("\r\n", $r[1]), 'content' => $r[2], 'timeout' => 8, 'ignore_errors' => true, 'follow_location' => 0]]);
            @file_get_contents($r[0], false, $ctx);
            $code = isset($http_response_header[0]) && preg_match('/\s(\d{3})\s?/', $http_response_header[0], $m) ? (int)$m[1] : 0;
            if ($code === 404 || $code === 410) $gone[] = $r[0];
        }
    }
    return $gone;
}

function pushFile() { global $dir; return $dir . '/push.json'; }
function pushDef() { return ['version' => 0, 'subs' => []]; }
function pushForget($eps) {
    if (!$eps) return;
    locked(pushFile(), pushDef(), function ($p) use ($eps) {
        $p['subs'] = array_values(array_filter($p['subs'], function ($s) use ($eps) { return !in_array($s['endpoint'], $eps, true); }));
        $p['version']++;
        return $p;
    });
}
/* Notifie les joueurs du référentiel (ids) sur tous leurs appareils. */
function pushTo($rids, $msg) {
    $rids = array_values(array_unique(array_filter($rids)));
    if (!$rids || !pushLevel()) return;
    $subs = array_values(array_filter(readJson(pushFile(), pushDef())['subs'], function ($s) use ($rids) { return in_array($s['rid'] ?? '', $rids, true); }));
    if ($subs) pushForget(pushSend($subs, $msg));
}

/* Envois différés : la réponse part d'abord au navigateur, les notifications ensuite. */
$PUSH_QUEUE = [];
function pushLater($rids, $msg) {
    global $PUSH_QUEUE;
    if (!$PUSH_QUEUE) register_shutdown_function('pushFlush');
    $PUSH_QUEUE[] = [$rids, $msg];
}
function pushFlush() {
    global $PUSH_QUEUE;
    if (!$PUSH_QUEUE) return;
    ignore_user_abort(true);
    while (ob_get_level() > 0) @ob_end_flush();
    @flush();
    if (function_exists('fastcgi_finish_request')) @fastcgi_finish_request();
    elseif (function_exists('litespeed_finish_request')) @litespeed_finish_request();
    @set_time_limit(30);
    foreach ($PUSH_QUEUE as $q) { try { pushTo($q[0], $q[1]); } catch (Throwable $e) {} }
    $PUSH_QUEUE = [];
}

/* Notifications des défis : nouveau défi (au joueur défié), créneau choisi (au challenger). */
function defiPush($id, $old, $new) {
    if (!pushLevel() || !is_array($new) || ($new['settings']['format'] ?? '') !== 'defi' || empty($new['defis']) || !is_array($new['defis'])) return;
    $seen = [];
    if (is_array($old) && isset($old['defis']) && is_array($old['defis'])) foreach ($old['defis'] as $x) if (is_array($x)) $seen[(string)($x['id'] ?? '')] = $x;
    $pl = []; foreach ($new['players'] as $p) if (is_array($p) && isset($p['id'])) $pl[$p['id']] = $p;
    $tname = (string)($new['settings']['name'] ?? 'Tournoi');
    $url = '?t=' . rawurlencode($id) . '#tour';
    foreach ($new['defis'] as $x) {
        if (!is_array($x) || !empty($x['done'])) continue;
        $g = defiGym($new, $x);
        $where = $g ? ' · ' . $g['name'] : '';
        $a = $pl[$x['a'] ?? ''] ?? null; $b = $pl[$x['b'] ?? ''] ?? null;
        if (!$a || !$b) continue;
        $an = (string)($a['name'] ?? '?'); $bn = (string)($b['name'] ?? '?');
        $prev = $seen[(string)($x['id'] ?? '')] ?? null;
        if ($prev === null) {
            $n = count(array_filter((array)($x['slots'] ?? []), 'is_numeric'));
            $txt = $an . ' vous lance un défi dans « ' . $tname . ' »' . $where . '. '
                . ($n ? ($n === 1 ? 'Un créneau proposé : ouvrez l\'appli pour l\'accepter.' : $n . ' créneaux proposés : choisissez le vôtre dans l\'appli.') : 'Convenez d\'un horaire ensemble.');
            pushLater([$b['rid'] ?? ''], ['title' => 'Défi : ' . $an . ' vous défie', 'body' => $txt, 'url' => $url, 'tag' => 'defi-' . ($x['id'] ?? '')]);
        } elseif (!empty($x['slot']) && (int)$x['slot'] !== (int)($prev['slot'] ?? 0)) {
            pushLater([$a['rid'] ?? ''], ['title' => 'Défi : ' . $bn . ' a choisi le créneau', 'body' => frDate($x['slot']) . $where . ' (« ' . $tname . ' »).', 'url' => $url, 'tag' => 'defi-' . ($x['id'] ?? '')]);
        }
    }
}

/* ---------- requêtes ?push=1 ---------- */
/* seuls les vrais services de notification des navigateurs sont acceptés : le serveur ne doit pas
   pouvoir être utilisé pour envoyer des requêtes vers d'autres adresses */
function pushHostOk($ep) {
    if (!preg_match('#^https://([a-z0-9.-]+)(:443)?/\S+$#i', (string)$ep, $m)) return false;
    $h = strtolower($m[1]);
    foreach (['fcm.googleapis.com', 'android.googleapis.com', 'web.push.apple.com', 'push.services.mozilla.com', 'notify.windows.com', 'push.apple.com'] as $ok)
        if ($h === $ok || substr($h, -strlen($ok) - 1) === '.' . $ok) return true;
    return false;
}
function pushRoute($method, $action, $body) {
    global $AUTH;
    $lvl = pushLevel();
    if ($method === 'GET') {
        $ep = (string)($_GET['ep'] ?? '');
        $on = false;
        if ($ep !== '' && $AUTH['role'] === 'player') foreach (readJson(pushFile(), pushDef())['subs'] as $s) if ($s['endpoint'] === $ep && $s['rid'] === $AUTH['me']['id']) $on = true;
        $k = $lvl ? vapidKeys() : false;
        out(200, ['push' => ['key' => $k ? $k['pub'] : '', 'on' => $on]]);
    }
    $ep = (string)($body['sub']['endpoint'] ?? $body['endpoint'] ?? '');
    if (!pushHostOk($ep) || strlen($ep) > 1000) out(400, ['error' => 'Abonnement invalide.']);
    if ($action === 'delete') {
        /* retrait : il suffit de connaître l'endpoint (adresse secrète propre à l'appareil) */
        pushForget([$ep]);
        out(200, ['ok' => true]);
    }
    if ($AUTH['role'] !== 'player') out(401, ['error' => 'Connectez-vous avec votre pseudo et votre code pour recevoir les notifications.']);
    if (!$lvl || !vapidKeys()) out(501, ['error' => 'L\'hébergement ne permet pas d\'envoyer des notifications (extension PHP openssl).']);
    $rid = $AUTH['me']['id'];
    if ($action === 'test') {
        $subs = array_values(array_filter(readJson(pushFile(), pushDef())['subs'], function ($s) use ($ep, $rid) { return $s['endpoint'] === $ep && $s['rid'] === $rid; }));
        if (!$subs) out(404, ['error' => 'Cet appareil n\'est pas abonné.']);
        $gone = pushSend($subs, ['title' => 'Notifications activées', 'body' => 'Vous serez prévenu ici quand on vous lance un défi.', 'url' => './', 'tag' => 'test']);
        pushForget($gone);
        if ($gone) out(410, ['error' => 'Cet appareil n\'accepte plus les notifications : réactivez-les.']);
        out(200, ['ok' => true]);
    }
    $p256 = (string)($body['sub']['keys']['p256dh'] ?? ''); $auth = (string)($body['sub']['keys']['auth'] ?? '');
    if (strlen(b64ud($p256)) !== 65 || strlen(b64ud($auth)) < 16) out(400, ['error' => 'Abonnement invalide.']);
    locked(pushFile(), pushDef(), function ($p) use ($ep, $p256, $auth, $rid) {
        /* un appareil = un joueur : celui qui s'y connecte en dernier */
        $p['subs'] = array_values(array_filter($p['subs'], function ($s) use ($ep) { return $s['endpoint'] !== $ep; }));
        $mine = array_values(array_filter($p['subs'], function ($s) use ($rid) { return $s['rid'] === $rid; }));
        if (count($mine) >= 10) { $drop = $mine[0]['endpoint']; $p['subs'] = array_values(array_filter($p['subs'], function ($s) use ($drop) { return $s['endpoint'] !== $drop; })); }
        $p['subs'][] = ['rid' => $rid, 'endpoint' => $ep, 'p256dh' => $p256, 'auth' => $auth, 'at' => nowMs()];
        $p['version']++;
        return $p;
    });
    out(200, ['ok' => true]);
}
