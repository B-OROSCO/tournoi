<?php
/*
 * Tournois de badminton — API PHP (chargée par api.php après vérification de l'hébergement).
 *   data/tournois/<id>.json   un fichier par tournoi
 *   data/joueurs.json         le référentiel des joueurs (codes personnels hachés)
 *   data/corbeille/           les tournois supprimés
 * Rôles : admin (code organisateur), arbitre (nom + code personnel), joueur (pseudo + code personnel),
 *         public (lecture seule, si autorisé).
 *   arbitre : co-organisateur qui gère les tours, les scores et les défis des tournois existants, sans toucher
 *             au référentiel, aux codes, aux gymnases, ni créer ou supprimer un tournoi.
 *   data/arbitres.json        les comptes arbitre (codes hachés comme ceux des joueurs)
 *
 * Connexion : POST ?login=1 {type:'admin',pin} | {type:'player',nick,code} | {type:'arbitre',arb,code} renvoie {token} ;
 *   le navigateur garde ce jeton (jamais le code) et l'envoie dans l'en-tête X-Session. Voir sesNew().
 * GET  ?session=1                   mes appareils connectés ; POST ?session=1&action=logout (cet appareil) | action=all (tous)
 * GET  ?list=1                      liste des tournois (un joueur ne voit que les siens)
 * GET  ?t=<id>[&since=N]            un tournoi
 * POST ?t=<id> {base,data}          enregistre un tournoi (admin)
 * POST ?t=<id>&action=score {round,match,sa,sb[,live]}   score d'un match du tour en cours (admin, ou joueur sur son match)
 * POST ?t=<id>&action=defi {op,...}  mode défi : op=create {a,b,slots} | slot {d,t} | result {d,sets:[[a,b],…]} (en temps limité, settings.defiMode="duree" : un seul [a,b]) | cancel {d} (admin, ou joueur concerné)
 * POST ?t=<id>&action=delete        met le tournoi à la corbeille (admin)
 * GET  ?reg=1                       référentiel (admin) ou sa propre fiche (joueur)
 * POST ?reg=1 {base,players}        enregistre le référentiel (admin)
 * POST ?reg=1&action=code {id}      crée un nouveau code personnel (admin) ; action=nocode le retire
 * GET  ?gyms=1                      les gymnases (tout compte qui peut lire)
 *   un défi peut porter son gymnase (defis[].gym, choisi au lancement) ; sinon celui du tournoi
 * POST ?gyms=1 {base,gyms}          enregistre les gymnases (admin)
 *   data/gymnases.json             les gymnases : nom, adresse, plages d'ouverture {d:0-6 (0 = dimanche), from:'HH:MM', to:'HH:MM'}
 * GET  ?photo=<joueur>&k=<clé>      photo de profil (JPEG) ; la clé, aléatoire, change à chaque nouvelle photo
 * POST ?photo=<joueur> {img}        enregistre la photo (admin, ou le joueur pour lui-même) ; action=delete la retire
 *   l'accord pour la photo (photoOk {at,by}) est demandé une fois ({consent:true}) puis gardé sur la fiche
 * POST ?photo=<joueur>&action=consent {ok:false}  retire l'accord et efface la photo ({ok:true} le donne)
 *   data/photos/<joueur>-<clé>.jpg   les photos (jamais écrasées par le déploiement)
 * GET  ?fiche=<joueur>              fiche d'un joueur (admin, le joueur lui-même, ou un joueur d'un même tournoi)
 * POST ?fiche=<joueur> {first,last,email,licence,…}  modifie la fiche (admin, ou le joueur pour lui-même)
 * GET|POST ?push=1                 notifications push : voir push.php
 * GET  ?arb=1                       liste des arbitres (admin)
 * POST ?arb=1&action=add {name}     crée un arbitre et renvoie son code provisoire (montré une seule fois)
 * POST ?arb=1&action=code {id}      nouveau code provisoire ; action=delete {id} supprime le compte
 */
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');

$ADMIN_PIN = '';
$PUBLIC_READ = false;
if (is_file(__DIR__ . '/config.php')) require __DIR__ . '/config.php';
$ADMIN_PIN = trim((string)$ADMIN_PIN);
$PUBLIC_READ = (bool)$PUBLIC_READ;
if (!isset($MAIL_FROM)) $MAIL_FROM = '';
if (!isset($VAPID_PUBLIC)) $VAPID_PUBLIC = '';
if (!isset($VAPID_PRIVATE)) $VAPID_PRIVATE = '';
if (!isset($EDITEUR)) $EDITEUR = '';
if (!isset($CONTACT)) $CONTACT = '';

$dir = __DIR__ . '/data';
$tdir = $dir . '/tournois';
$regFile = $dir . '/joueurs.json';
$failFile = $dir . '/echecs.json';
$pdir = $dir . '/photos';
$gymFile = $dir . '/gymnases.json';
$arbFile = $dir . '/arbitres.json';
$MAXF = 8; $LOCK = 15 * 60 * 1000; /* 8 essais ratés = pseudo bloqué 15 minutes */
$AUTH = ['role' => 'anon', 'me' => null, 'failed' => false];

function nowMs() { return (int)round(microtime(true) * 1000); }
/* mbstring est parfois absent sur les hébergements mutualisés : repli sans extension */
function lower($s) { $s = trim((string)$s); return function_exists('mb_strtolower') ? mb_strtolower($s, 'UTF-8') : strtolower($s); }
function clip($s, $n = 60) {
    $s = trim((string)$s);
    if (function_exists('mb_substr')) return mb_substr($s, 0, $n, 'UTF-8');
    return preg_match_all('/./us', $s, $m) ? implode('', array_slice($m[0], 0, $n)) : substr($s, 0, $n);
}
function validId($id) { return is_string($id) && preg_match('/^[a-z0-9][a-z0-9-]{0,47}$/', $id); }
function codeHash($salt, $code) { return hash('sha256', $salt . ':' . lower($code)); }
/*
 * Codes des joueurs : jamais conservés en clair. On garde une empreinte HMAC-SHA256 (sel propre au joueur
 * + clé secrète du site rangée dans data/secret.json). Rapide à vérifier (l'appli interroge le serveur toutes
 * les 3 secondes), inutilisable sans la clé secrète, et les essais en ligne sont limités (voir authTx).
 *   salt, h2        empreinte du code
 *   temp = true     code provisoire donné par l'organisateur : le joueur doit le remplacer à la connexion
 *   hash            ancienne empreinte (sha256, versions précédentes) : remplacée à la prochaine connexion
 */
function siteSecret() {
    global $dir;
    static $k = null;
    if ($k !== null) return $k;
    $f = $dir . '/secret.json';
    $j = @json_decode((string)@file_get_contents($f), true);
    if (!is_array($j) || empty($j['k'])) {
        $lp = lockOpen($f);
        $j = @json_decode((string)@file_get_contents($f), true);
        if (!is_array($j) || empty($j['k'])) {
            $j = ['k' => bin2hex(random_bytes(32)), 'created' => nowMs()];
            if (!writeAtomic($f, json_encode($j))) { lockClose($lp); out(500, ['error' => 'Le dossier data n\'est pas accessible en écriture']); }
        }
        lockClose($lp);
    }
    return $k = (string)$j['k'];
}
function codeMac($salt, $code) { return hash_hmac('sha256', $salt . ':' . lower($code), siteSecret()); }
/* fixe le code d'une fiche (provisoire ou choisi par le joueur) */
function setCode(&$p, $code, $temp) {
    unset($p['pin'], $p['hash'], $p['salt'], $p['h2'], $p['temp']);
    $p['salt'] = bin2hex(random_bytes(8));
    $p['h2'] = codeMac($p['salt'], $code);
    if ($temp) $p['temp'] = true;
}
function hasCode($p) { return !empty($p['h2']) || !empty($p['hash']) || !empty($p['pin']); }
function checkCode($p, $code) {
    $code = trim((string)$code);
    if ($code === '') return false;
    if (!empty($p['h2'])) return hash_equals((string)$p['h2'], codeMac((string)($p['salt'] ?? ''), $code));
    if (!empty($p['hash'])) return hash_equals((string)$p['hash'], codeHash($p['salt'] ?? '', $code));
    if (!empty($p['pin'])) return hash_equals((string)$p['pin'], $code);
    return false;
}
/* code provisoire : 6 chiffres tirés au hasard */
function tempCode() { return str_pad((string)random_int(0, 999999), 6, '0', STR_PAD_LEFT); }
/* code choisi par le joueur : 6 caractères ou plus, pas trop évident */
function weakCode($c) {
    $c = lower($c);
    if (strlen($c) < 6) return 'Votre code doit faire au moins 6 caractères (chiffres ou lettres).';
    if (strlen($c) > 40) return 'Votre code est trop long (40 caractères au plus).';
    if (preg_match('/^(.)\1+$/', $c)) return 'Code trop facile : évitez de répéter le même caractère.';
    if (strpos('0123456789012345678909876543210', $c) !== false || strpos('abcdefghijklmnopqrstuvwxyz', $c) !== false || in_array($c, ['azerty', 'qwerty', 'badminton', 'password', 'motdepasse'], true)) return 'Code trop facile à deviner : choisissez-en un autre.';
    return '';
}
/*
 * Sessions : le code n'est envoyé qu'une fois, à la connexion (POST ?login=1). Le serveur rend un jeton
 * aléatoire (256 bits) que le navigateur garde à la place du code et renvoie dans l'en-tête X-Session.
 *   data/sessions.json   une entrée par appareil connecté, rangée sous l'empreinte HMAC du jeton
 *                        (le jeton lui-même n'est jamais écrit sur le serveur)
 *     r, u   rôle (admin, player, arbitre) et identifiant du compte ('admin' pour l'organisateur)
 *     k      empreinte du code au moment de la connexion : si le code change (changé par la personne,
 *            réinitialisé ou retiré par l'organisateur, code organisateur modifié dans config.php),
 *            toutes les sessions ouvertes avec l'ancien code tombent d'elles-mêmes
 *     at, seen, ua   création, dernière utilisation (à l'heure près), appareil (« iPhone · Safari »)
 * Une session sans usage pendant 90 jours expire. 20 appareils au plus par compte.
 */
$SES_TTL = 90 * 86400000; $SES_MAX = 20;
function sesFile() { global $dir; return $dir . '/sessions.json'; }
function sesDef() { return ['version' => 0, 'list' => []]; }
function sesKey($tok) { return hash_hmac('sha256', 'session:' . $tok, siteSecret()); }
function sesFp($role, $rec) {
    global $ADMIN_PIN;
    if ($role === 'admin') return substr(hash_hmac('sha256', 'admin:' . $ADMIN_PIN, siteSecret()), 0, 20);
    $h = is_array($rec) ? (string)($rec['h2'] ?? $rec['hash'] ?? $rec['pin'] ?? '') : '';
    return $h === '' ? '' : substr(hash_hmac('sha256', 'code:' . $h, siteSecret()), 0, 20);
}
function uaLabel() {
    $u = (string)($_SERVER['HTTP_USER_AGENT'] ?? '');
    $dev = preg_match('/iPhone/', $u) ? 'iPhone' : (preg_match('/iPad/', $u) ? 'iPad' : (preg_match('/Android/', $u) ? 'Android' : (preg_match('/Windows/', $u) ? 'Windows' : (preg_match('/Macintosh|Mac OS/', $u) ? 'Mac' : (preg_match('/Linux|CrOS/', $u) ? 'Linux' : 'Appareil')))));
    $nav = preg_match('/Edg\//', $u) ? 'Edge' : (preg_match('/Firefox|FxiOS/', $u) ? 'Firefox' : (preg_match('/SamsungBrowser/', $u) ? 'Samsung Internet' : (preg_match('/Chrome|CriOS/', $u) ? 'Chrome' : (preg_match('/Safari/', $u) ? 'Safari' : ''))));
    return $nav !== '' ? $dev . ' · ' . $nav : $dev;
}
/* fiche à jour d'un compte (joueur ou arbitre), ou null s'il n'existe plus */
function accountOf($role, $id) {
    global $regFile, $arbFile;
    if ($role === 'player') { foreach (readJson($regFile, ['version' => 0, 'players' => []])['players'] as $p) if (($p['id'] ?? null) === $id) return $p; }
    elseif ($role === 'arbitre') { foreach (readJson($arbFile, ['version' => 0, 'arbitres' => []])['arbitres'] as $a) if (($a['id'] ?? null) === $id) return $a; }
    return null;
}
/* ouvre une session pour ce compte et renvoie le jeton (montré une seule fois au navigateur) */
function sesNew($role, $uid) {
    global $SES_TTL, $SES_MAX;
    $k = sesFp($role, $role === 'admin' ? null : accountOf($role, $uid));
    $tok = bin2hex(random_bytes(32));
    $key = sesKey($tok);
    $t = nowMs();
    locked(sesFile(), sesDef(), function ($s) use ($role, $uid, $k, $key, $t, $SES_TTL, $SES_MAX) {
        $l = is_array($s['list']) ? $s['list'] : [];
        /* ménage : sessions expirées, et celles de ce compte ouvertes avec un ancien code */
        foreach ($l as $kk => $e) if (!is_array($e) || $t - (int)($e['seen'] ?? 0) >= $SES_TTL || (($e['r'] ?? '') === $role && ($e['u'] ?? '') === $uid && ($e['k'] ?? '') !== $k)) unset($l[$kk]);
        $mine = array_filter($l, function ($e) use ($role, $uid) { return $e['r'] === $role && $e['u'] === $uid; });
        if (count($mine) >= $SES_MAX) { uasort($mine, function ($a, $b) { return (int)$a['seen'] <=> (int)$b['seen']; }); foreach (array_slice(array_keys($mine), 0, count($mine) - $SES_MAX + 1) as $kk) unset($l[$kk]); }
        $l[$key] = ['r' => $role, 'u' => $uid, 'k' => $k, 'at' => $t, 'seen' => $t, 'ua' => uaLabel()];
        $s['list'] = $l;
        $s['version']++;
        return $s;
    });
    return $tok;
}
/* ferme des sessions : $fn(entrée, clé) renvoie true pour celles à fermer ; renvoie le nombre fermé */
function sesDrop($fn) {
    $n = 0;
    locked(sesFile(), sesDef(), function ($s) use ($fn, &$n) {
        foreach ($s['list'] as $kk => $e) if ($fn($e, $kk)) { unset($s['list'][$kk]); $n++; }
        if (!$n) return null;
        $s['version']++;
        return $s;
    });
    return $n;
}
function sesDropUser($role, $uids) { $uids = array_flip((array)$uids); return sesDrop(function ($e) use ($role, $uids) { return ($e['r'] ?? '') === $role && isset($uids[$e['u'] ?? '']); }); }
function sesOf($role, $uid) { return array_filter(readJson(sesFile(), sesDef())['list'], function ($e) use ($role, $uid) { return is_array($e) && ($e['r'] ?? '') === $role && ($e['u'] ?? '') === $uid; }); }

/* numéro de licence FFBaD : chiffres seulement (8 en général) ; '' si vide, null si invalide */
function licence($s) {
    $s = preg_replace('/[\s.\-]/', '', (string)$s);
    if ($s === '') return '';
    return preg_match('/^\d{6,10}$/', $s) ? $s : null;
}
/* deux joueurs du référentiel inscrits dans un même tournoi */
function sameTournament($a, $b) {
    global $tdir;
    foreach (glob($tdir . '/*.json') ?: [] as $f) {
        $d = readJson($f, ['version' => 0, 'data' => null])['data'];
        if (!is_array($d) || !isset($d['players']) || !is_array($d['players'])) continue;
        $ina = false; $inb = false;
        foreach ($d['players'] as $p) { if (!is_array($p)) continue; $r = $p['rid'] ?? null; if ($r === $a) $ina = true; if ($r === $b) $inb = true; }
        if ($ina && $inb) return true;
    }
    return false;
}
/* fiche montrée : l'e-mail seulement au joueur lui-même et à l'organisateur */
function pubFiche($p, $full) {
    $o = ['id' => $p['id'], 'first' => $p['first'] ?? '', 'last' => $p['last'] ?? '', 'nick' => $p['nick'] ?? '', 'gender' => $p['gender'] ?? '', 'category' => $p['category'] ?? '', 'photo' => $p['photo'] ?? '', 'licence' => $p['licence'] ?? ''];
    if ($full) $o['email'] = $p['email'] ?? '';
    return $o;
}
function pubArb($a) { return ['id' => $a['id'], 'nick' => $a['nick'] ?? '', 'name' => $a['name'] ?? '', 'arbitre' => true, 'mustChange' => !empty($a['temp'])]; }
function pubMe($p) { return $p ? ['id' => $p['id'], 'nick' => $p['nick'] ?? '', 'first' => $p['first'] ?? '', 'last' => $p['last'] ?? '', 'gender' => $p['gender'] ?? '', 'category' => $p['category'] ?? '', 'photo' => $p['photo'] ?? '', 'photoOk' => photoOkOf($p), 'mustChange' => !empty($p['temp'])] : null; }
/* accord donné pour publier la photo : { at: horodatage ms, by: 'joueur' | 'organisateur' }, ou null */
function photoOkOf($p) { $c = $p['photoOk'] ?? null; return (is_array($c) && isset($c['at'])) ? ['at' => (int)$c['at'], 'by' => (string)($c['by'] ?? '')] : null; }
function validKey($k) { return is_string($k) && preg_match('/^[a-f0-9]{12}$/', $k); }
function photoFile($rid, $k) { global $pdir; return $pdir . '/' . $rid . '-' . $k . '.jpg'; }
/* clés des photos des joueurs d'un tournoi : { idRéférentiel: clé } */
function photosOf($d) {
    global $regFile;
    if (!is_array($d) || !isset($d['players']) || !is_array($d['players'])) return new stdClass();
    $rids = []; foreach ($d['players'] as $p) if (is_array($p) && !empty($p['rid'])) $rids[(string)$p['rid']] = 1;
    $o = [];
    if ($rids) foreach (readJson($regFile, ['version' => 0, 'players' => []])['players'] as $r) if (isset($rids[$r['id']]) && !empty($r['photo'])) $o[$r['id']] = $r['photo'];
    return $o ?: new stdClass();
}

function out($code, $obj) {
    global $ADMIN_PIN, $PUBLIC_READ, $AUTH;
    if (!empty($AUTH['failed'])) usleep(400000); /* ralentit les essais de code */
    if (!empty($AUTH['locked'])) $obj = ['locked' => true, 'error' => $AUTH['locked'] === 'admin' ? 'Trop d\'essais : la connexion organisateur est bloquée 15 minutes.' : ($AUTH['locked'] === 'arbitre' ? 'Trop d\'essais : connexion bloquée 15 minutes pour cet arbitre.' : 'Trop d\'essais : connexion bloquée 15 minutes pour ce pseudo.')] + $obj;
    if (!empty($AUTH['expired'])) $obj += ['expired' => true]; /* session fermée ou expirée : le navigateur oublie son jeton */
    $obj += ['now' => nowMs(), 'role' => $AUTH['role'], 'me' => $AUTH['role'] === 'arbitre' ? pubArb($AUTH['me']) : pubMe($AUTH['me']), 'adminCodeSet' => $ADMIN_PIN !== '', 'publicRead' => $PUBLIC_READ];
    http_response_code($code);
    echo json_encode($obj, JSON_UNESCAPED_UNICODE);
    exit;
}
/*
 * Enregistrement des fichiers de data/ :
 *   - écriture dans un fichier temporaire, puis rename() qui remplace l'ancien d'un coup :
 *     un lecteur voit toujours l'ancienne version complète ou la nouvelle, jamais un fichier vide ou à moitié écrit,
 *     et une coupure pendant l'écriture laisse l'ancienne version intacte ;
 *   - le verrou est pris sur un fichier à côté (<fichier>.lock), qui ne change pas quand les données sont remplacées.
 */
function lockOpen($file) {
    $lp = @fopen($file . '.lock', 'c');
    if (!$lp || !flock($lp, LOCK_EX)) out(500, ['error' => 'Le dossier data n\'est pas accessible en écriture']);
    return $lp;
}
function lockClose($lp) { flock($lp, LOCK_UN); fclose($lp); }
function writeAtomic($file, $data) {
    $tmp = $file . '.tmp-' . bin2hex(random_bytes(6));
    $fp = @fopen($tmp, 'x');
    $ok = $fp && fwrite($fp, $data) === strlen($data) && fflush($fp);
    if ($ok && function_exists('fsync')) @fsync($fp);
    if ($fp) fclose($fp);
    if (!$ok || !@rename($tmp, $file)) { @unlink($tmp); return false; }
    return true;
}
/* contenu brut -> tableau ; null si fichier absent ou vide ; false si illisible */
function parseState($raw) {
    if ($raw === false || $raw === '') return null;
    $j = json_decode($raw, true);
    return (is_array($j) && isset($j['version'])) ? $j : false;
}
function unreadable() { out(503, ['error' => 'Données momentanément illisibles : réessayez dans un instant.', 'retry' => true]); }
function readJson($file, $def) {
    for ($i = 0; ; $i++) {
        $j = parseState(@file_get_contents($file));
        if ($j === null) return $def;
        if ($j !== false) return $j;
        /* illisible : on réessaie, puis on refuse plutôt que de faire comme si le fichier était vide */
        if ($i >= 3) unreadable();
        usleep(50000);
    }
}
/* Lecture-modification-écriture sous verrou exclusif. $fn reçoit le contenu et renvoie le nouveau (ou null pour ne rien écrire). */
function locked($file, $def, $fn) {
    $lp = lockOpen($file);
    $cur = parseState(@file_get_contents($file));
    /* fichier illisible : surtout ne pas l'écraser avec un contenu vide */
    if ($cur === false) { lockClose($lp); unreadable(); }
    if ($cur === null) $cur = $def;
    try { $next = $fn($cur); }
    catch (Exception $e) { lockClose($lp); throw $e; }
    if ($next !== null) {
        $json = json_encode($next, JSON_UNESCAPED_UNICODE);
        if ($json === false) { lockClose($lp); out(400, ['error' => 'encodage']); }
        if (!writeAtomic($file, $json)) { lockClose($lp); out(500, ['error' => 'Enregistrement impossible : réessayez.']); }
    }
    lockClose($lp);
    return $next;
}
class Reply extends Exception { public $c; public $o; function __construct($c, $o) { parent::__construct(''); $this->c = $c; $this->o = $o; } }
function sanitizeReg($players, $withCode) {
    $o = [];
    foreach ($players as $p) {
        $x = ['id' => $p['id'], 'first' => $p['first'] ?? '', 'last' => $p['last'] ?? '', 'nick' => $p['nick'] ?? '', 'gender' => $p['gender'] ?? '', 'category' => $p['category'] ?? '', 'email' => $p['email'] ?? '', 'licence' => $p['licence'] ?? '', 'photo' => $p['photo'] ?? ''];
        if ($withCode) $x['photoOk'] = photoOkOf($p);
        if ($withCode) { $x['hasCode'] = hasCode($p); $x['temp'] = hasCode($p) && (!empty($p['temp']) || !empty($p['pin'])); }
        $o[] = $x;
    }
    return $o;
}
function isIn($d, $me) {
    if (!$me || !is_array($d) || !isset($d['players']) || !is_array($d['players'])) return false;
    foreach ($d['players'] as $p) if (is_array($p) && ($p['rid'] ?? null) === $me['id']) return true;
    return false;
}
/* un arbitre gère les présences et les invités, mais ne retire ni ne relie aucun joueur du référentiel */
function arbPlayersErr($old, $new) {
    $o = [];
    if (is_array($old) && isset($old['players']) && is_array($old['players'])) foreach ($old['players'] as $p) if (is_array($p) && isset($p['id'])) $o[(string)$p['id']] = (string)($p['rid'] ?? '');
    $n = [];
    foreach ($new['players'] as $p) if (is_array($p) && isset($p['id'])) $n[(string)$p['id']] = (string)($p['rid'] ?? '');
    foreach ($o as $id => $rid) if ($rid !== '' && (!isset($n[$id]) || $n[$id] !== $rid)) return 'Seul l\'organisateur peut retirer un joueur du référentiel d\'un tournoi.';
    foreach ($n as $id => $rid) if ($rid !== '' && ($o[$id] ?? '') !== $rid) return 'Seul l\'organisateur peut inscrire un joueur du référentiel.';
    return '';
}
function summary($id, $d) {
    $r = (is_array($d) && isset($d['rounds']) && is_array($d['rounds'])) ? $d['rounds'] : [];
    $last = $r ? $r[count($r) - 1] : null;
    $done = 0; foreach ($r as $x) if (!empty($x['done'])) $done++;
    $dDone = 0; $dOpen = false;
    if (is_array($d) && isset($d['defis']) && is_array($d['defis'])) foreach ($d['defis'] as $x) { if (!is_array($x)) continue; if (!empty($x['done'])) $dDone++; else $dOpen = true; }
    return [
        'id' => $id,
        'name' => isset($d['settings']['name']) ? (string)$d['settings']['name'] : 'Tournoi',
        'format' => (isset($d['settings']['format']) && in_array($d['settings']['format'], ['simple', 'paires', 'defi'], true)) ? $d['settings']['format'] : 'melee',
        'players' => (is_array($d) && isset($d['players']) && is_array($d['players'])) ? count($d['players']) : 0,
        'rounds' => $done + $dDone,
        'live' => ($last !== null && empty($last['done'])) || $dOpen,
        'updated' => isset($d['updated']) ? (int)$d['updated'] : 0,
        'gym' => (string)(gymOf($d)['name'] ?? ''),
    ];
}

/* ---------- gymnases (même logique que dans index.html) ---------- */
function loadGyms() { global $gymFile; static $g = null; if ($g === null) $g = readJson($gymFile, ['version' => 0, 'gyms' => []]); return $g; }
/* le gymnase d'un tournoi (settings.gym), ou null */
function gymById($gid) {
    $gid = is_string($gid) ? $gid : '';
    if ($gid === '') return null;
    foreach (loadGyms()['gyms'] as $g) if (($g['id'] ?? null) === $gid) return $g;
    return null;
}
function gymOf($d) { return gymById(is_array($d) ? (string)($d['settings']['gym'] ?? '') : ''); }
/* le gymnase d'un défi : celui choisi au lancement, sinon celui du tournoi */
function defiGym($d, $x) { return !empty($x['gym']) ? gymById((string)$x['gym']) : gymOf($d); }
function hm($s) { return (is_string($s) && preg_match('/^([01]\d|2[0-3]):([0-5]\d)$/', $s, $m)) ? (int)$m[1] * 60 + (int)$m[2] : -1; }
function sanitizeGyms($list) {
    $o = []; $seen = [];
    foreach (is_array($list) ? $list : [] as $g) {
        $id = is_array($g) ? (string)($g['id'] ?? '') : '';
        if (!validId($id) || isset($seen[$id])) throw new Reply(400, ['error' => 'identifiant de gymnase invalide']);
        $seen[$id] = 1;
        $name = clip($g['name'] ?? '', 80);
        if ($name === '') throw new Reply(400, ['error' => 'Chaque gymnase doit avoir un nom.']);
        $h = [];
        foreach ((isset($g['hours']) && is_array($g['hours'])) ? array_slice($g['hours'], 0, 40) : [] as $x) {
            $d = is_array($x) && is_numeric($x['d'] ?? null) ? (int)$x['d'] : -1; $f = hm($x['from'] ?? ''); $t = hm($x['to'] ?? '');
            if ($d < 0 || $d > 6 || $f < 0 || $t < 0) throw new Reply(400, ['error' => $name . ' : plage d\'ouverture invalide.']);
            if ($t <= $f) throw new Reply(400, ['error' => $name . ' : l\'heure de fermeture doit suivre l\'heure d\'ouverture.']);
            $h[] = ['d' => $d, 'from' => $x['from'], 'to' => $x['to']];
        }
        usort($h, function ($a, $b) { return [($a['d'] + 6) % 7, $a['from']] <=> [($b['d'] + 6) % 7, $b['from']]; });
        $o[] = ['id' => $id, 'name' => $name, 'address' => clip($g['address'] ?? '', 200), 'hours' => $h];
    }
    return $o;
}
/* un créneau (ms) tombe-t-il pendant une plage d'ouverture (heure de Paris) ? Sans plage : toujours ouvert. */
function gymOpenAt($g, $ms) {
    if (!$g || empty($g['hours'])) return true;
    $dt = new DateTime('@' . intdiv((int)$ms, 1000)); $dt->setTimezone(new DateTimeZone('Europe/Paris'));
    $d = (int)$dt->format('w'); $m = (int)$dt->format('G') * 60 + (int)$dt->format('i');
    foreach ($g['hours'] as $x) if ((int)$x['d'] === $d && hm($x['from']) <= $m && $m < hm($x['to'])) return true;
    return false;
}
function gymSlotErr($g, $slots) {
    foreach ($slots as $v) if (!gymOpenAt($g, $v)) return 'Le créneau du ' . frDate($v) . ' tombe en dehors des horaires d\'ouverture de « ' . $g['name'] . ' ».';
    return '';
}

/* ---------- mode défi (même logique que applyDefi dans index.html) ---------- */
function ladderOf($d) {
    $ids = []; foreach ($d['players'] as $p) if (is_array($p) && isset($p['id'])) $ids[] = $p['id'];
    $l = [];
    foreach ((isset($d['ladder']) && is_array($d['ladder'])) ? $d['ladder'] : [] as $x) if (in_array($x, $ids, true) && !in_array($x, $l, true)) $l[] = $x;
    foreach ($ids as $x) if (!in_array($x, $l, true)) $l[] = $x;
    return $l;
}
function defiRange($d) { $n = (int)floor((float)($d['settings']['defiRange'] ?? 3)); return $n < 1 ? 3 : min(50, $n); }
/* un joueur peut recevoir plusieurs défis à la fois, mais n'en lance qu'un à la fois, et deux joueurs n'ont qu'un défi en cours entre eux */
function defiLaunched($d, $id) { foreach ($d['defis'] as $x) if (empty($x['done']) && ($x['a'] ?? null) === $id) return true; return false; }
function defiPair($d, $a, $b) { foreach ($d['defis'] as $x) if (empty($x['done']) && ((($x['a'] ?? null) === $a && ($x['b'] ?? null) === $b) || (($x['a'] ?? null) === $b && ($x['b'] ?? null) === $a))) return true; return false; }
/* créneau déjà retenu par ce joueur pour un autre de ses défis en cours */
function defiSlotTaken($d, $id, $ts, $not) { foreach ($d['defis'] as $x) if (empty($x['done']) && ($x['id'] ?? null) !== $not && (($x['a'] ?? null) === $id || ($x['b'] ?? null) === $id) && (int)($x['slot'] ?? 0) === $ts) return true; return false; }
function defiErr($d, $a, $b) {
    $L = ladderOf($d); $ra = array_search($a, $L, true); $rb = array_search($b, $L, true);
    $pa = null; $pb = null;
    foreach ($d['players'] as $p) { if (!is_array($p)) continue; if (($p['id'] ?? null) === $a) $pa = $p; if (($p['id'] ?? null) === $b) $pb = $p; }
    if (!$pa || !$pb || $a === $b || $ra === false || $rb === false) return 'Joueur inconnu.';
    if (empty($pa['active']) || empty($pb['active'])) return 'Un des deux joueurs est absent.';
    if ($rb >= $ra) return 'On ne peut défier qu\'un joueur mieux classé.';
    $n = defiRange($d);
    if ($ra - $rb > $n) return 'On peut défier au plus ' . $n . ' rang' . ($n > 1 ? 's' : '') . ' au-dessus.';
    if (defiPair($d, $a, $b)) return 'Ces deux joueurs ont déjà un défi en cours l\'un contre l\'autre.';
    if (defiLaunched($d, $a)) return 'Ce joueur a déjà lancé un défi : il doit le jouer (ou l\'annuler) avant d\'en lancer un autre.';
    return '';
}
/* score d'un défi set par set : 1, 3 ou 5 sets, le gagnant d'un set marque au moins defiPoints (21 par défaut) */
function defiSets($raw, $d) {
    /* ou match en temps limité (defiMode 'duree', defiMin minutes, 15 par défaut) : un seul score, le plus de points à la fin gagne */
    if (($d['settings']['defiMode'] ?? '') === 'duree') {
        $M = (int)floor((float)($d['settings']['defiMin'] ?? 15)); $M = $M < 1 ? 15 : min(90, $M);
        $r = (is_array($raw) && isset($raw[0]) && is_array($raw[0])) ? array_values($raw[0]) : [];
        $v = function ($n) { return ($n === null || $n === '' || !is_numeric($n)) ? null : max(0, min(999, (int)round((float)$n))); };
        $x = $v($r[0] ?? null); $y = $v($r[1] ?? null);
        if ($x === null && $y === null) return 'Saisissez le score du match.';
        if ($x === null || $y === null) return 'Saisissez les deux scores.';
        if ($x === $y) return 'Égalité : il faut un vainqueur (jouez un point décisif).';
        return ['sets' => null, 'min' => $M, 'sa' => $x, 'sb' => $y];
    }
    $N = (int)($d['settings']['defiSets'] ?? 3); if (!in_array($N, [1, 3, 5], true)) $N = 3;
    $P = (int)floor((float)($d['settings']['defiPoints'] ?? 21)); $P = $P < 1 ? 21 : min(99, $P);
    $need = intdiv($N, 2) + 1; $sets = []; $wa = 0; $wb = 0;
    $v = function ($n) { return ($n === null || $n === '' || !is_numeric($n)) ? null : max(0, min(999, (int)round((float)$n))); };
    for ($i = 0; $i < $N; $i++) {
        $r = (is_array($raw) && isset($raw[$i]) && is_array($raw[$i])) ? array_values($raw[$i]) : [];
        $x = $v($r[0] ?? null); $y = $v($r[1] ?? null); $over = $wa >= $need || $wb >= $need; $k = $i + 1;
        if ($x === null && $y === null) { if ($over) continue; return 'Saisissez le score du set ' . $k . '.'; }
        if ($over) return 'Le match est déjà gagné : le set ' . $k . ' est en trop.';
        if ($x === null || $y === null) return 'Set ' . $k . ' : saisissez les deux scores.';
        if ($x === $y) return 'Set ' . $k . ' : il faut un vainqueur.';
        if (max($x, $y) < $P) return 'Set ' . $k . ' : le gagnant doit marquer au moins ' . $P . ' points.';
        $sets[] = [$x, $y]; if ($x > $y) $wa++; else $wb++;
    }
    return ['sets' => $sets, 'sa' => $wa, 'sb' => $wb];
}
/* chronographie d'une saisie en direct : par set, la liste des points [équipe gagnante 0|1, temps de jeu en ms depuis le début du set] */
function liveOf($raw) {
    if (!is_array($raw) || !isset($raw['sets']) || !is_array($raw['sets'])) return null;
    $sets = [];
    foreach (array_slice(array_values($raw['sets']), 0, 5) as $st) {
        if (!is_array($st)) continue;
        $pts = []; $prev = 0;
        foreach (array_slice(array_values($st), 0, 300) as $p) {
            if (!is_array($p) || count($p) < 2 || !is_numeric($p[1])) continue;
            $t = max($prev, min(86400000, (int)round((float)$p[1])));
            $pts[] = [(int)$p[0] === 1 ? 1 : 0, $t]; $prev = $t;
        }
        if ($pts) $sets[] = $pts;
    }
    if (!$sets) return null;
    $srv = [];
    foreach (array_slice(is_array($raw['srv'] ?? null) ? array_values($raw['srv']) : [], 0, 5) as $v) $srv[] = (int)$v === 1 ? 1 : 0;
    return ['at' => max(0, (int)($raw['at'] ?? 0)), 'dur' => max(0, min(86400000, (int)($raw['dur'] ?? 0))), 'srv' => $srv, 'sets' => $sets];
}
function okMail($m) { return strlen($m) <= 120 && filter_var($m, FILTER_VALIDATE_EMAIL) !== false && !preg_match('/[\r\n,;<>]/', $m); }
/* Prévient par e-mail le joueur défié de chaque nouveau défi (si sa fiche a une adresse). Envoi par la fonction mail() de l'hébergement. */
/* créneaux proposés : 1 à 3 dates (ms), dans les 90 jours, à la minute */
function defiSlots($raw, $now) {
    $o = [];
    foreach (is_array($raw) ? $raw : [] as $v) {
        if (!is_numeric($v)) continue;
        $v = (int)(round((float)$v / 60000) * 60000);
        if ($v > $now - 3600000 && $v < $now + 90 * 86400000 && !in_array($v, $o, true)) $o[] = $v;
    }
    sort($o);
    return array_slice($o, 0, 3);
}
/* date en français, heure de Paris : « samedi 13 décembre à 18:00 » */
function frDate($ms) {
    $d = new DateTime('@' . intdiv((int)$ms, 1000)); $d->setTimezone(new DateTimeZone('Europe/Paris'));
    $j = ['dimanche', 'lundi', 'mardi', 'mercredi', 'jeudi', 'vendredi', 'samedi'];
    $m = ['janvier', 'février', 'mars', 'avril', 'mai', 'juin', 'juillet', 'août', 'septembre', 'octobre', 'novembre', 'décembre'];
    return $j[(int)$d->format('w')] . ' ' . $d->format('j') . ' ' . $m[(int)$d->format('n') - 1] . ' à ' . $d->format('H:i');
}
function defiMails($id, $old, $new) {
    global $regFile, $MAIL_FROM;
    if (!function_exists('mail') || !is_array($new) || ($new['settings']['format'] ?? '') !== 'defi' || empty($new['defis']) || !is_array($new['defis'])) return;
    $seen = [];
    if (is_array($old) && isset($old['defis']) && is_array($old['defis'])) foreach ($old['defis'] as $x) if (is_array($x)) $seen[(string)($x['id'] ?? '')] = $x;
    $pl = []; foreach ($new['players'] as $p) if (is_array($p) && isset($p['id'])) $pl[$p['id']] = $p;
    $reg = null;
    $host = preg_replace('/:\d+$/', '', (string)($_SERVER['HTTP_HOST'] ?? 'localhost'));
    $https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https');
    $base = ($https ? 'https' : 'http') . '://' . (string)($_SERVER['HTTP_HOST'] ?? $host) . rtrim(str_replace('\\', '/', dirname((string)($_SERVER['SCRIPT_NAME'] ?? '/'))), '/') . '/';
    $from = okMail((string)$MAIL_FROM) ? $MAIL_FROM : 'noreply@' . preg_replace('/^www\./', '', $host);
    $N = (int)($new['settings']['defiSets'] ?? 3); if (!in_array($N, [1, 3, 5], true)) $N = 3;
    $P = (int)($new['settings']['defiPoints'] ?? 21); if ($P < 1 || $P > 99) $P = 21;
    $fmt = $N === 1 ? '1 set de ' . $P . ' points' : (intdiv($N, 2) + 1) . ' sets gagnants de ' . $P . ' points';
    if (($new['settings']['defiMode'] ?? '') === 'duree') { $M = (int)($new['settings']['defiMin'] ?? 15); if ($M < 1 || $M > 90) $M = 15; $fmt = 'temps limité (' . $M . ' minutes, le plus de points à la fin du temps gagne)'; }
    $tname = (string)($new['settings']['name'] ?? 'Tournoi');
    $link = $base . '?t=' . rawurlencode($id) . '#tour';
    $headers = "From: Tournois de badminton <$from>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit";
    $mailOf = function ($p) use (&$reg, $regFile) {
        if (!$p || empty($p['rid'])) return '';
        if ($reg === null) $reg = readJson($regFile, ['version' => 0, 'players' => []])['players'];
        foreach ($reg as $r) if (($r['id'] ?? null) === $p['rid']) { $m = (string)($r['email'] ?? ''); return okMail($m) ? $m : ''; }
        return '';
    };
    $send = function ($to, $subj, $body) use ($headers) { if ($to !== '') @mail($to, '=?UTF-8?B?' . base64_encode($subj) . '?=', $body, $headers); };
    foreach ($new['defis'] as $x) {
        if (!is_array($x) || !empty($x['done'])) continue;
        $a = $pl[$x['a'] ?? ''] ?? null; $b = $pl[$x['b'] ?? ''] ?? null;
        if (!$a || !$b) continue;
        $an = (string)($a['name'] ?? '?'); $bn = (string)($b['name'] ?? '?');
        $prev = $seen[(string)($x['id'] ?? '')] ?? null;
        $g = defiGym($new, $x);
        $where = $g ? "Lieu : " . $g['name'] . ($g['address'] !== '' ? ', ' . $g['address'] : '') . "\n" : '';
        if ($prev === null) {
            /* nouveau défi : on écrit au joueur défié, avec les créneaux proposés */
            $sl = array_map('frDate', array_filter((array)($x['slots'] ?? []), 'is_numeric'));
            $slTxt = $sl ? "\nCréneaux proposés par $an :\n- " . implode("\n- ", $sl) . "\nChoisissez celui qui vous convient dans l'appli.\n" : "\nConvenez d'un horaire avec $an.\n";
            $send($mailOf($b), 'Défi : ' . $an . ' vous défie', "Bonjour $bn,\n\n$an vous lance un défi dans « $tname ».\nLe match se joue en $fmt. En cas de victoire, $an prend votre place au classement.\n$where$slTxt\n"
                . "Voir le défi, choisir le créneau et saisir le score après le match :\n$link\n\nÀ bientôt sur les terrains !\n");
        } elseif (!empty($x['slot']) && (int)$x['slot'] !== (int)($prev['slot'] ?? 0)) {
            /* créneau choisi par le joueur défié : on prévient le challenger */
            $send($mailOf($a), 'Défi : ' . $bn . ' a choisi le créneau', "Bonjour $an,\n\n$bn a choisi le créneau de votre défi dans « $tname » :\n" . frDate($x['slot']) . "\n$where\nLe match se joue en $fmt.\nVoir le défi :\n$link\n\nÀ bientôt sur les terrains !\n");
        }
    }
}

/* droit à l'effacement (RGPD) : un joueur retiré du référentiel disparaît des notifications et des tournois.
   Dans les tournois, son nom devient « Ancien joueur » : les scores des autres joueurs restent justes. */
function forgetPlayers($gone) {
    global $tdir;
    $rids = $gone; $nicks = array_flip(array_filter(array_values($gone), 'strlen'));
    sesDropUser('player', array_keys($gone));
    locked(pushFile(), pushDef(), function ($p) use ($rids) {
        $n = count($p['subs']);
        $p['subs'] = array_values(array_filter($p['subs'], function ($s) use ($rids) { return !isset($rids[$s['rid'] ?? '']); }));
        if (count($p['subs']) === $n) return null;
        $p['version']++;
        return $p;
    });
    foreach (glob($tdir . '/*.json') ?: [] as $f) {
        locked($f, ['version' => 0, 'data' => null], function ($s) use ($rids, $nicks) {
            $d = $s['data'];
            if (!is_array($d) || !isset($d['players']) || !is_array($d['players'])) return null;
            $ch = false;
            foreach ($d['players'] as &$p) if (is_array($p) && isset($rids[$p['rid'] ?? ''])) {
                $p = ['id' => $p['id'] ?? '', 'name' => 'Ancien joueur'] + array_diff_key($p, array_flip(['id', 'name', 'rid', 'gender', 'category', 'first', 'last', 'nick', 'email']));
                $ch = true;
            }
            unset($p);
            /* son pseudo, noté sur les scores qu'il a saisis, est retiré aussi */
            $scrub = function (&$x) use ($nicks, &$ch) { if (!is_array($x)) return; foreach (['by', 'vby'] as $kk) if (isset($x[$kk]) && is_string($x[$kk]) && isset($nicks[lower($x[$kk])])) { unset($x[$kk]); $ch = true; } };
            if (isset($d['rounds']) && is_array($d['rounds'])) foreach ($d['rounds'] as &$r) if (is_array($r) && isset($r['matches']) && is_array($r['matches'])) foreach ($r['matches'] as &$m) $scrub($m);
            unset($r, $m);
            if (isset($d['defis']) && is_array($d['defis'])) foreach ($d['defis'] as &$x) $scrub($x);
            unset($x);
            if (!$ch) return null;
            $d['updated'] = nowMs();
            return ['version' => $s['version'] + 1, 'data' => $d];
        });
    }
}

/* droit d'accès (RGPD) : tout ce que le site garde sur un joueur */
function myData($me) {
    global $tdir;
    $fiche = sanitizeReg([$me], false)[0];
    unset($fiche['photo']);
    $fiche['photo'] = !empty($me['photo']) ? 'oui (visible par les joueurs de vos tournois)' : 'non';
    $ok = photoOkOf($me);
    $fiche['accord photo'] = $ok ? 'donné le ' . (new DateTime('@' . intdiv($ok['at'], 1000)))->setTimezone(new DateTimeZone('Europe/Paris'))->format('d/m/Y à H:i') . ' (par ' . ($ok['by'] === 'organisateur' ? 'l\'organisateur, avec votre accord' : 'vous') . ')' : 'non donné';
    $fiche['code'] = 'enregistré sous forme d\'empreinte : personne ne peut le lire, pas même l\'organisateur';
    $ts = [];
    foreach (glob($tdir . '/*.json') ?: [] as $f) {
        $d = readJson($f, ['version' => 0, 'data' => null])['data'];
        if (!isIn($d, $me)) continue;
        $ids = []; foreach ($d['players'] as $p) if (is_array($p) && ($p['rid'] ?? null) === $me['id']) $ids[] = $p['id'];
        $insc = array_values(array_filter($d['players'], function ($p) use ($ids) { return is_array($p) && in_array($p['id'] ?? null, $ids, true); }));
        $m = [];
        foreach ((isset($d['rounds']) && is_array($d['rounds'])) ? $d['rounds'] : [] as $ri => $r) foreach ((isset($r['matches']) && is_array($r['matches'])) ? $r['matches'] : [] as $x)
            if (is_array($x) && array_intersect(array_merge((array)($x['a'] ?? []), (array)($x['b'] ?? [])), $ids)) $m[] = ['tour' => $ri + 1] + $x;
        $df = [];
        foreach ((isset($d['defis']) && is_array($d['defis'])) ? $d['defis'] : [] as $x) if (is_array($x) && (in_array($x['a'] ?? null, $ids, true) || in_array($x['b'] ?? null, $ids, true))) $df[] = $x;
        $ts[] = ['tournoi' => (string)($d['settings']['name'] ?? basename($f, '.json')), 'inscription' => $insc, 'matchs' => $m, 'defis' => $df];
    }
    $subs = 0;
    foreach (readJson(pushFile(), pushDef())['subs'] as $s) if (($s['rid'] ?? null) === $me['id']) $subs++;
    $dev = array_values(array_map(function ($e) { return ['appareil' => (string)($e['ua'] ?? ''), 'connecté le' => date('c', intdiv((int)($e['at'] ?? 0), 1000)), 'dernière utilisation' => date('c', intdiv((int)($e['seen'] ?? 0), 1000))]; }, sesOf('player', $me['id'])));
    return ['date' => date('c'), 'fiche' => $fiche, 'tournois' => $ts, 'appareils abonnés aux notifications' => $subs, 'appareils connectés' => $dev];
}

require __DIR__ . '/push.php';

if (!is_dir($tdir) && !@mkdir($tdir, 0755, true)) out(500, ['error' => 'Le dossier data n\'est pas accessible en écriture']);
if (is_file($dir . '/tournoi.json') && !glob($tdir . '/*.json')) @rename($dir . '/tournoi.json', $tdir . '/principal.json');

/* ---------- ménage quotidien (RGPD : durée de conservation limitée) ----------
 *   corbeille : tournois supprimés effacés définitivement après 30 jours
 *   notifications : abonnements des joueurs qui ne sont plus dans le référentiel
 *   photos : fichiers qui ne correspondent plus à aucune fiche
 */
function dailyPurge() {
    global $dir, $pdir, $regFile;
    $mark = $dir . '/menage.json';
    $last = (int)(@json_decode((string)@file_get_contents($mark), true)['t'] ?? 0);
    if (nowMs() - $last < 86400000) return;
    @file_put_contents($mark, json_encode(['t' => nowMs()]), LOCK_EX);
    /* le nom du fichier porte la date de mise à la corbeille : <id>-<ms>.json */
    foreach (glob($dir . '/corbeille/*.json') ?: [] as $f) if (preg_match('/-(\d{13})\.json$/', $f, $m) && (int)$m[1] < nowMs() - 30 * 86400000) @unlink($f);
    /* fichiers temporaires laissés par une écriture interrompue (coupure, délai dépassé) */
    foreach (array_merge(glob($dir . '/*.tmp-*') ?: [], glob($dir . '/*/*.tmp-*') ?: []) as $f) if (@filemtime($f) < time() - 3600) @unlink($f);
    $reg = readJson($regFile, ['version' => 0, 'players' => []])['players'];
    $keep = []; foreach ($reg as $p) if (isset($p['id'])) $keep[$p['id']] = (string)($p['photo'] ?? '');
    locked(pushFile(), pushDef(), function ($p) use ($keep) {
        $n = count($p['subs']);
        $p['subs'] = array_values(array_filter($p['subs'], function ($s) use ($keep) { return isset($keep[$s['rid'] ?? '']); }));
        if (count($p['subs']) === $n) return null;
        $p['version']++;
        return $p;
    });
    /* sessions sans usage depuis 90 jours */
    global $SES_TTL;
    sesDrop(function ($e) use ($SES_TTL) { return !is_array($e) || nowMs() - (int)($e['seen'] ?? 0) >= $SES_TTL; });
    foreach (glob($pdir . '/*.jpg') ?: [] as $f) {
        if (!preg_match('/^(.+)-([a-f0-9]{12})\.jpg$/', basename($f), $m)) continue;
        if (($keep[$m[1]] ?? '') !== $m[2] && filemtime($f) < time() - 3600) @unlink($f);
    }
}
dailyPurge();

/* ---------- mentions légales : éditeur et contact (config.php), lisibles par tous ---------- */
if (($_SERVER['REQUEST_METHOD'] ?? '') === 'GET' && isset($_GET['info'])) {
    out(200, ['site' => ['editeur' => (string)$EDITEUR, 'contact' => okMail((string)$CONTACT) ? (string)$CONTACT : '']]);
}

/* ---------- photo de profil : lecture (la clé aléatoire tient lieu d'autorisation, une balise <img> n'envoie pas le code) ---------- */
if (($_SERVER['REQUEST_METHOD'] ?? '') === 'GET' && isset($_GET['photo'])) {
    $rid = (string)$_GET['photo']; $k = (string)($_GET['k'] ?? '');
    $f = (validId($rid) && validKey($k)) ? photoFile($rid, $k) : '';
    if ($f === '' || !is_file($f)) { http_response_code(404); header('Content-Type: text/plain; charset=utf-8'); echo 'photo introuvable'; exit; }
    header('Content-Type: image/jpeg');
    header('Cache-Control: public, max-age=31536000, immutable');
    header('Content-Length: ' . filesize($f));
    readfile($f);
    exit;
}

/* ---------- anciens codes en clair (versions précédentes) : remplacés par une empreinte, et deviennent provisoires ---------- */
if (strpos((string)@file_get_contents($regFile), '"pin":') !== false) {
    locked($regFile, ['version' => 0, 'players' => []], function ($r) {
        $ch = false;
        foreach ($r['players'] as &$p) {
            if (!empty($p['pin'])) { setCode($p, (string)$p['pin'], true); $ch = true; }
            elseif (array_key_exists('pin', $p)) { unset($p['pin']); $ch = true; }
        }
        unset($p);
        if (!$ch) return null;
        $r['version']++;
        return $r;
    });
}

/* ---------- identité ---------- */
/*
 * Essais de code : le compteur est lu, vérifié et mis à jour sous verrou exclusif, avec la vérification du code.
 * Des essais envoyés en même temps ne peuvent donc pas dépasser la limite.
 *   organisateur : 5 essais ratés par adresse IP, et 50 au total, puis blocage 15 minutes
 *   joueur       : 8 essais ratés par pseudo, et 30 par adresse IP, puis blocage 15 minutes
 *   arbitre      : 8 essais ratés par identifiant, et 30 par adresse IP, puis blocage 15 minutes
 */
function authTx($fn) {
    global $failFile, $LOCK;
    $lp = lockOpen($failFile);
    $f = @json_decode((string)@file_get_contents($failFile), true);
    if (!is_array($f)) $f = [];
    $before = json_encode($f);
    $t = nowMs();
    foreach ($f as $k => $e) if (!is_array($e) || !isset($e['n'], $e['t']) || $t - (int)$e['t'] >= $LOCK) unset($f[$k]);
    $res = $fn($f, $t);
    $after = json_encode($f);
    if ($after !== $before) writeAtomic($failFile, $after);
    lockClose($lp);
    return $res;
}
function failHit(&$f, $keys, $t) { foreach ($keys as $k) $f[$k] = ['n' => (int)($f[$k]['n'] ?? 0) + 1, 't' => $t]; }
$method = $_SERVER['REQUEST_METHOD'];
if ($method !== 'GET' && $method !== 'POST') out(405, ['error' => 'méthode']);
$body = null;
if ($method === 'POST') {
    $raw = file_get_contents('php://input');
    if (strlen($raw) > 2 * 1024 * 1024) out(413, ['error' => 'trop gros']);
    $body = $raw === '' ? [] : json_decode($raw, true);
    if (!is_array($body)) out(400, ['error' => 'json']);
}
$action = (string)($_GET['action'] ?? '');
/* le code n'est lu qu'à la connexion (POST ?login=1 {type, pin | nick + code | arb + code}) ; ensuite le jeton de session suffit */
$login = $method === 'POST' && isset($_GET['login']);
$lt = $login ? (string)($body['type'] ?? '') : '';
$pin = $lt === 'admin' ? (string)($body['pin'] ?? '') : '';
$nick = $lt === 'player' ? (string)($body['nick'] ?? '') : '';
$arbNick = $lt === 'arbitre' ? (string)($body['arb'] ?? '') : '';
$code = ($lt === 'player' || $lt === 'arbitre') ? (string)($body['code'] ?? '') : '';
$tok = $login ? '' : (string)($_SERVER['HTTP_X_SESSION'] ?? '');
if (!preg_match('/^[a-f0-9]{64}$/', $tok)) $tok = '';
$ip = (string)($_SERVER['REMOTE_ADDR'] ?? '');
$fallback = $PUBLIC_READ ? 'public' : 'anon';
$adm = '';
if ($ADMIN_PIN !== '' && $pin !== '') {
    $adm = authTx(function (&$f, $t) use ($pin, $ADMIN_PIN, $ip) {
        $ki = 'admin@' . $ip;
        if ((int)($f[$ki]['n'] ?? 0) >= 5 || (int)($f['admin']['n'] ?? 0) >= 50) return 'locked';
        if (hash_equals($ADMIN_PIN, $pin)) { unset($f[$ki]); return 'ok'; }
        failHit($f, [$ki, 'admin'], $t);
        return 'bad';
    });
}
if ($adm === 'ok') {
    $AUTH = ['role' => 'admin', 'me' => null, 'failed' => false];
} elseif ($adm !== '') {
    $AUTH = ['role' => $fallback, 'me' => null, 'failed' => true] + ($adm === 'locked' ? ['locked' => 'admin'] : []);
} elseif ($arbNick !== '' && $code !== '') {
    $k = lower($arbNick);
    $found = authTx(function (&$f, $t) use ($k, $code, $ip, $arbFile, $MAXF) {
        $kn = 'arbitre:' . $k; $ki = 'arbitre@' . $ip;
        if ((int)($f[$kn]['n'] ?? 0) >= $MAXF || (int)($f[$ki]['n'] ?? 0) >= 30) return 'locked';
        $found = null;
        foreach (readJson($arbFile, ['version' => 0, 'arbitres' => []])['arbitres'] as $a) if (lower($a['nick'] ?? '') === $k) { $found = $a; break; }
        if ($found && checkCode($found, $code)) { unset($f[$kn]); return $found; }
        failHit($f, $found ? [$kn, $ki] : [$ki], $t);
        return 'bad';
    });
    if (is_array($found)) $AUTH = ['role' => 'arbitre', 'me' => $found, 'failed' => false];
    else $AUTH = ['role' => $ADMIN_PIN === '' ? 'admin' : $fallback, 'me' => null, 'failed' => true] + ($found === 'locked' ? ['locked' => 'arbitre'] : []);
} elseif ($nick !== '' && $code !== '') {
    $k = lower($nick);
    $deny2 = ['role' => $ADMIN_PIN === '' ? 'admin' : $fallback, 'me' => null, 'failed' => true];
    $found = authTx(function (&$f, $t) use ($k, $code, $ip, $regFile, $MAXF) {
        $kn = 'joueur:' . $k; $ki = 'joueur@' . $ip;
        if ((int)($f[$kn]['n'] ?? 0) >= $MAXF || (int)($f[$ki]['n'] ?? 0) >= 30) return 'locked';
        $found = null;
        foreach (readJson($regFile, ['version' => 0, 'players' => []])['players'] as $p) {
            if (($p['nick'] ?? '') !== '' && lower($p['nick']) === $k) { $found = $p; break; }
        }
        if ($found && checkCode($found, $code)) { unset($f[$kn]); return $found; }
        failHit($f, $found ? [$kn, $ki] : [$ki], $t);
        return 'bad';
    });
    if (is_array($found)) {
        $AUTH = ['role' => 'player', 'me' => $found, 'failed' => false];
        /* ancienne empreinte : remplacée par la nouvelle, sans rien demander au joueur */
        if (empty($found['h2'])) locked($regFile, ['version' => 0, 'players' => []], function ($r) use ($found, $code) {
            foreach ($r['players'] as &$p) if ($p['id'] === $found['id'] && empty($p['h2'])) { $temp = !empty($p['temp']); setCode($p, $code, $temp); }
            unset($p);
            return $r;
        });
    } else {
        $AUTH = $deny2 + ($found === 'locked' ? ['locked' => 'joueur'] : []);
    }
} elseif ($tok !== '') {
    /* session : jeton connu, pas expiré, compte toujours là et code inchangé depuis la connexion */
    $sk = sesKey($tok);
    $e = readJson(sesFile(), sesDef())['list'][$sk] ?? null;
    $rec = null; $ok = false;
    if (is_array($e) && nowMs() - (int)($e['seen'] ?? 0) < $SES_TTL) {
        $r = (string)($e['r'] ?? '');
        if ($r === 'admin') $ok = $ADMIN_PIN !== '' && hash_equals(sesFp('admin', null), (string)($e['k'] ?? ''));
        elseif ($r === 'player' || $r === 'arbitre') { $rec = accountOf($r, (string)($e['u'] ?? '')); $ok = $rec && hasCode($rec) && hash_equals(sesFp($r, $rec), (string)($e['k'] ?? '')); }
    }
    if ($ok) {
        $AUTH = ['role' => $e['r'], 'me' => $rec, 'failed' => false, 'sid' => $sk];
        /* dernière utilisation, notée à l'heure près pour ne pas réécrire le fichier à chaque appel */
        if (nowMs() - (int)$e['seen'] > 3600000) { $ua = uaLabel(); locked(sesFile(), sesDef(), function ($s) use ($sk, $ua) { if (!isset($s['list'][$sk])) return null; $s['list'][$sk]['seen'] = nowMs(); $s['list'][$sk]['ua'] = $ua; return $s; }); }
    } else {
        if (is_array($e)) sesDrop(function ($x, $kk) use ($sk) { return $kk === $sk; });
        $AUTH = ['role' => $ADMIN_PIN === '' ? 'admin' : $fallback, 'me' => null, 'failed' => false, 'expired' => true];
    }
} elseif ($ADMIN_PIN === '') {
    $AUTH = ['role' => 'admin', 'me' => null, 'failed' => false];
} else {
    $AUTH = ['role' => $fallback, 'me' => null, 'failed' => false];
}
$admin = $AUTH['role'] === 'admin';
$player = $AUTH['role'] === 'player';
$arb = $AUTH['role'] === 'arbitre';
$canRead = $admin || $arb || $player || $AUTH['role'] === 'public';
$deny = function () use ($AUTH) { out(($AUTH['role'] === 'anon' || $AUTH['failed']) ? 401 : 403, ['error' => 'admin']); };

try {
/* ---------- connexion : le code est vérifié une seule fois, puis une session est ouverte sur cet appareil ---------- */
if ($login) {
    if ($lt === 'admin' && $ADMIN_PIN === '') out(400, ['error' => 'Aucun code organisateur n\'est défini dans config.php.']);
    if (!empty($AUTH['failed']) || $AUTH['role'] !== $lt) out(401, ['error' => $lt === 'admin' ? 'Code organisateur incorrect.' : ($lt === 'arbitre' ? 'Identifiant ou code d\'arbitre incorrect.' : 'Pseudo ou code incorrect.')]);
    out(200, ['token' => sesNew($lt, $lt === 'admin' ? 'admin' : $AUTH['me']['id'])]);
}

/* ---------- mes appareils connectés : liste, déconnexion de cet appareil, ou de tous ---------- */
if (isset($_GET['session'])) {
    if (empty($AUTH['sid'])) out(401, ['error' => 'connexion']);
    $sr = $AUTH['role']; $su = $sr === 'admin' ? 'admin' : $AUTH['me']['id']; $sid = $AUTH['sid'];
    if ($method === 'GET') {
        $l = [];
        foreach (sesOf($sr, $su) as $kk => $e) $l[] = ['ua' => (string)($e['ua'] ?? ''), 'at' => (int)($e['at'] ?? 0), 'seen' => (int)($e['seen'] ?? 0), 'cur' => $kk === $sid];
        usort($l, function ($a, $b) { return [$b['cur'], $b['seen']] <=> [$a['cur'], $a['seen']]; });
        out(200, ['devices' => $l]);
    }
    if ($action === 'logout') { sesDrop(function ($e, $kk) use ($sid) { return $kk === $sid; }); out(200, ['ok' => true]); }
    if ($action === 'all') {
        $n = sesDropUser($sr, $su);
        /* un appareil perdu ne doit plus recevoir les avis de défi de ce joueur */
        if ($sr === 'player') locked(pushFile(), pushDef(), function ($p) use ($su) {
            $c = count($p['subs']);
            $p['subs'] = array_values(array_filter($p['subs'], function ($x) use ($su) { return ($x['rid'] ?? '') !== $su; }));
            if (count($p['subs']) === $c) return null;
            $p['version']++;
            return $p;
        });
        out(200, ['ok' => true, 'n' => $n]);
    }
    out(400, ['error' => 'Action inconnue.']);
}

/* ---------- code provisoire : tant que le joueur n'a pas choisi son code, il ne peut rien faire d'autre ---------- */
if (($player || $arb) && !empty($AUTH['me']['temp']) && !isset($_GET['me']) && !isset($_GET['session']) && !(isset($_GET['push']) && $action === 'delete'))
    out(403, ['error' => 'Choisissez d\'abord votre code personnel.', 'mustChange' => true]);

/* ---------- mon compte (joueur) : changer de code, télécharger mes données ---------- */
if (isset($_GET['me']) && $arb) {
    $aid = $AUTH['me']['id'];
    if ($method === 'POST' && $action === 'code') {
        $new = trim((string)($body['code'] ?? ''));
        $e = weakCode($new);
        if ($e !== '') out(400, ['error' => $e]);
        if (checkCode($AUTH['me'], $new)) out(400, ['error' => 'Choisissez un code différent du code actuel.']);
        locked($arbFile, ['version' => 0, 'arbitres' => []], function ($r) use ($aid, $new) {
            $hit = false;
            foreach ($r['arbitres'] as &$a) if ($a['id'] === $aid) { setCode($a, $new, false); $hit = true; }
            unset($a);
            if (!$hit) throw new Reply(404, ['error' => 'Compte arbitre introuvable.']);
            $r['version']++;
            return $r;
        });
        unset($AUTH['me']['temp']);
        /* le nouveau code ferme les sessions ouvertes avec l'ancien : cet appareil reçoit un nouveau jeton */
        out(200, ['ok' => true, 'token' => sesNew('arbitre', $aid)]);
    }
    if ($method === 'GET') out(200, ['export' => ['compte' => 'arbitre', 'nom' => $AUTH['me']['name'] ?? '', 'identifiant' => $AUTH['me']['nick'] ?? '', 'créé le' => (new DateTime('@' . intdiv((int)($AUTH['me']['created'] ?? 0), 1000)))->setTimezone(new DateTimeZone('Europe/Paris'))->format('d/m/Y'), 'code' => 'enregistré sous forme d\'empreinte : personne ne peut le lire, pas même l\'organisateur']]);
    out(400, ['error' => 'Action inconnue.']);
}
if (isset($_GET['me'])) {
    if (!$player) out(401, ['error' => 'connexion']);
    $rid = $AUTH['me']['id'];
    if ($method === 'POST' && $action === 'code') {
        $new = trim((string)($body['code'] ?? ''));
        $e = weakCode($new);
        if ($e !== '') out(400, ['error' => $e]);
        if (checkCode($AUTH['me'], $new)) out(400, ['error' => 'Choisissez un code différent du code actuel.']);
        locked($regFile, ['version' => 0, 'players' => []], function ($r) use ($rid, $new) {
            $hit = false;
            foreach ($r['players'] as &$p) if ($p['id'] === $rid) { setCode($p, $new, false); $hit = true; }
            unset($p);
            if (!$hit) throw new Reply(404, ['error' => 'Joueur introuvable dans le référentiel.']);
            $r['version']++;
            return $r;
        });
        unset($AUTH['me']['temp']);
        out(200, ['ok' => true, 'token' => sesNew('player', $rid)]);
    }
    if ($method === 'GET') out(200, ['export' => myData($AUTH['me'])]);
    out(400, ['error' => 'Action inconnue.']);
}

/* ---------- notifications push : abonnement de l'appareil ---------- */
if (isset($_GET['push'])) pushRoute($method, $action, $body);

/* ---------- photo de profil : envoi ou retrait (admin, ou le joueur pour sa propre fiche) ---------- */
if (isset($_GET['photo'])) {
    $rid = (string)$_GET['photo'];
    if (!validId($rid)) out(400, ['error' => 'joueur']);
    if (!$admin && !($player && $AUTH['me']['id'] === $rid)) $deny();
    $by = $admin ? 'organisateur' : 'joueur';
    /* accord pour la photo : donné une fois, gardé sur la fiche ; le retirer efface aussi la photo */
    if ($action === 'consent') {
        $give = !empty($body['ok']); $old = ''; $ok = null;
        $r = locked($regFile, ['version' => 0, 'players' => []], function ($r) use ($rid, $give, $by, &$old, &$ok, &$rec) {
            $i = null;
            foreach ($r['players'] as $n => $p) if ($p['id'] === $rid) $i = $n;
            if ($i === null) throw new Reply(404, ['error' => 'Joueur introuvable dans le référentiel.']);
            if ($give) { if (!photoOkOf($r['players'][$i])) $r['players'][$i]['photoOk'] = ['at' => nowMs(), 'by' => $by]; }
            else { $old = (string)($r['players'][$i]['photo'] ?? ''); unset($r['players'][$i]['photo'], $r['players'][$i]['photoOk']); }
            $ok = photoOkOf($r['players'][$i]); $rec = $r['players'][$i];
            $r['version']++;
            return $r;
        });
        if ($old !== '' && validKey($old)) @unlink(photoFile($rid, $old));
        if (!$admin) $AUTH['me'] = $rec;
        out(200, ['version' => $r['version'], 'photo' => $give ? null : '', 'photoOk' => $ok]);
    }
    $img = null;
    if ($action !== 'delete') {
        /* RGPD : une photo n'est publiée qu'avec l'accord de la personne (ou de ses parents si elle a moins de 15 ans),
           demandé une seule fois puis gardé sur la fiche */
        $known = false;
        foreach (readJson($regFile, ['version' => 0, 'players' => []])['players'] as $p) if ($p['id'] === $rid && photoOkOf($p)) $known = true;
        if (empty($body['consent']) && !$known) out(400, ['error' => 'Cochez la case d\'accord pour la photo.']);
        $b64 = (string)($body['img'] ?? '');
        $b64 = preg_replace('/^data:image\/jpeg;base64,/', '', $b64);
        $img = base64_decode($b64, true);
        if ($img === false || strlen($img) < 100) out(400, ['error' => 'Image illisible.']);
        if (strlen($img) > 600 * 1024) out(413, ['error' => 'Photo trop lourde (600 Ko au plus).']);
        $info = @getimagesizefromstring($img);
        if (substr($img, 0, 3) !== "\xFF\xD8\xFF" || !$info || $info[2] !== IMAGETYPE_JPEG || $info[0] > 2000 || $info[1] > 2000) out(400, ['error' => 'Format non accepté : envoyez une photo JPEG.']);
        /* si GD est présent, on réencode : l'image est nettoyée (métadonnées, contenu caché) */
        if (function_exists('imagecreatefromstring') && function_exists('imagejpeg')) {
            $im = @imagecreatefromstring($img);
            if ($im) { ob_start(); imagejpeg($im, null, 85); $re = ob_get_clean(); imagedestroy($im); if ($re) $img = $re; }
        }
        if (!is_dir($pdir) && !@mkdir($pdir, 0755, true)) out(500, ['error' => 'Le dossier data n\'est pas accessible en écriture']);
    }
    $key = $img === null ? '' : bin2hex(random_bytes(6));
    if ($img !== null && @file_put_contents(photoFile($rid, $key), $img, LOCK_EX) === false) out(500, ['error' => 'Enregistrement de la photo impossible']);
    $old = ''; $ok = null; $rec = null;
    $r = locked($regFile, ['version' => 0, 'players' => []], function ($r) use ($rid, $key, &$old, $by, &$ok, &$rec) {
        $i = null;
        foreach ($r['players'] as $n => $p) if ($p['id'] === $rid) $i = $n;
        if ($i === null) throw new Reply(404, ['error' => 'Joueur introuvable dans le référentiel.']);
        $old = (string)($r['players'][$i]['photo'] ?? '');
        /* retirer la photo garde l'accord (on peut en remettre une sans le redonner) ; « retirer mon accord » passe par action=consent */
        if ($key === '') unset($r['players'][$i]['photo']);
        else { $r['players'][$i]['photo'] = $key; if (!photoOkOf($r['players'][$i])) $r['players'][$i]['photoOk'] = ['at' => nowMs(), 'by' => $by]; }
        $ok = photoOkOf($r['players'][$i]); $rec = $r['players'][$i];
        $r['version']++;
        return $r;
    });
    if ($old !== '' && validKey($old)) @unlink(photoFile($rid, $old));
    if (!$admin) $AUTH['me'] = $rec;
    out(200, ['version' => $r['version'], 'photo' => $key, 'photoOk' => $ok]);
}

/* ---------- fiche joueur : consultation et modification ---------- */
if (isset($_GET['fiche'])) {
    $rid = (string)$_GET['fiche'];
    if (!validId($rid)) out(400, ['error' => 'joueur']);
    if (!$admin && !$player) out(401, ['error' => 'connexion']);
    $self = $player && $AUTH['me']['id'] === $rid;
    $find = function ($players) use ($rid) { foreach ($players as $p) if (($p['id'] ?? null) === $rid) return $p; return null; };
    if ($method === 'GET') {
        $p = $find(readJson($regFile, ['version' => 0, 'players' => []])['players']);
        /* un joueur ne voit que les fiches des joueurs de ses tournois */
        if (!$p || (!$admin && !$self && !sameTournament($AUTH['me']['id'], $rid))) out(404, ['error' => 'Fiche introuvable.']);
        out(200, ['fiche' => pubFiche($p, $admin || $self), 'canEdit' => $admin || $self]);
    }
    if (!$admin && !$self) $deny();
    $f = is_array($body['fiche'] ?? null) ? $body['fiche'] : [];
    $set = [];
    foreach (['first', 'last'] as $k) if (array_key_exists($k, $f)) $set[$k] = clip($f[$k]);
    if ($admin) { if (array_key_exists('gender', $f)) $set['gender'] = clip($f['gender'], 20); if (array_key_exists('category', $f)) $set['category'] = clip($f['category'], 40); }
    if (array_key_exists('email', $f)) { $m = trim((string)$f['email']); if ($m !== '' && !okMail($m)) out(400, ['error' => 'Adresse e-mail invalide.']); $set['email'] = $m; }
    if (array_key_exists('licence', $f)) { $l = licence($f['licence']); if ($l === null) out(400, ['error' => 'Numéro de licence invalide : 6 à 10 chiffres (8 pour une licence FFBaD).']); $set['licence'] = $l; }
    $res = null;
    $r = locked($regFile, ['version' => 0, 'players' => []], function ($r) use ($rid, $set, &$res) {
        $i = null;
        foreach ($r['players'] as $n => $p) if ($p['id'] === $rid) $i = $n;
        if ($i === null) throw new Reply(404, ['error' => 'Joueur introuvable dans le référentiel.']);
        $p = $r['players'][$i];
        foreach ($set as $k => $v) { if ($v === '' && in_array($k, ['email', 'licence', 'gender', 'category'], true)) unset($p[$k]); else $p[$k] = $v; }
        if (($p['first'] ?? '') === '' && ($p['last'] ?? '') === '' && ($p['nick'] ?? '') === '') throw new Reply(400, ['error' => 'Indiquez au moins un prénom ou un nom.']);
        $r['players'][$i] = $p; $res = $p;
        $r['version']++;
        return $r;
    });
    if ($self) $AUTH['me'] = $res;
    out(200, ['version' => $r['version'], 'fiche' => pubFiche($res, true), 'canEdit' => true]);
}

/* ---------- comptes arbitre (organisateur seulement) ---------- */
if (isset($_GET['arb'])) {
    if (!$admin) $deny();
    $def = ['version' => 0, 'arbitres' => []];
    $pub = function ($r) { return array_map(function ($a) { return ['id' => $a['id'], 'name' => $a['name'] ?? '', 'nick' => $a['nick'] ?? '', 'temp' => !empty($a['temp']), 'created' => (int)($a['created'] ?? 0)]; }, $r['arbitres']); };
    if ($method === 'GET') { $r = readJson($arbFile, $def); out(200, ['version' => $r['version'], 'arbitres' => $pub($r)]); }
    $newCode = null;
    $r = locked($arbFile, $def, function ($r) use ($action, $body, &$newCode) {
        if ($action === 'add') {
            $name = trim(clip($body['name'] ?? '', 40));
            if ($name === '') throw new Reply(400, ['error' => 'Indiquez le nom de l\'arbitre.']);
            /* identifiant de connexion : le nom sans accents ni espaces, rendu unique */
            $base = strtolower(trim(preg_replace('/[^a-z0-9]+/i', '-', function_exists('iconv') ? (string)@iconv('UTF-8', 'ASCII//TRANSLIT', $name) : $name), '-'));
            if ($base === '') $base = 'arbitre';
            $base = substr($base, 0, 30);
            $taken = []; foreach ($r['arbitres'] as $a) $taken[lower($a['nick'] ?? '')] = 1;
            $nick = $base; $n = 2; while (isset($taken[$nick])) $nick = $base . '-' . $n++;
            if (count($r['arbitres']) >= 50) throw new Reply(400, ['error' => '50 arbitres au plus.']);
            $a = ['id' => 'a' . bin2hex(random_bytes(5)), 'name' => $name, 'nick' => $nick, 'created' => nowMs()];
            $newCode = tempCode(); setCode($a, $newCode, true);
            $r['arbitres'][] = $a;
        } elseif ($action === 'code' || $action === 'delete') {
            $i = null;
            foreach ($r['arbitres'] as $k => $a) if ($a['id'] === ($body['id'] ?? null)) $i = $k;
            if ($i === null) throw new Reply(404, ['error' => 'Arbitre introuvable.']);
            if ($action === 'code') { $newCode = tempCode(); setCode($r['arbitres'][$i], $newCode, true); }
            else { sesDropUser('arbitre', $r['arbitres'][$i]['id']); array_splice($r['arbitres'], $i, 1); }
        } else throw new Reply(400, ['error' => 'Action inconnue.']);
        $r['version']++;
        return $r;
    });
    out(200, ['version' => $r['version'], 'arbitres' => $pub($r), 'code' => $newCode]);
}

/* ---------- gymnases ---------- */
if (isset($_GET['gyms'])) {
    $def = ['version' => 0, 'gyms' => []];
    if ($method === 'GET') {
        if (!$canRead) out(401, ['error' => 'connexion']);
        $g = readJson($gymFile, $def); out(200, ['version' => (int)$g['version'], 'gyms' => $g['gyms']]);
    }
    if (!$admin) $deny();
    if (!isset($body['gyms']) || !is_array($body['gyms'])) out(400, ['error' => 'données']);
    $clean = sanitizeGyms($body['gyms']);
    $g = locked($gymFile, $def, function ($g) use ($body, $clean) {
        if ((int)($body['base'] ?? -1) !== (int)$g['version']) throw new Reply(409, ['version' => $g['version'], 'gyms' => $g['gyms']]);
        return ['version' => $g['version'] + 1, 'gyms' => $clean];
    });
    out(200, ['version' => $g['version'], 'gyms' => $g['gyms']]);
}

/* ---------- référentiel ---------- */
if (isset($_GET['reg'])) {
    $def = ['version' => 0, 'players' => []];
    if ($method === 'GET') {
        if ($admin) { $r = readJson($regFile, $def); out(200, ['version' => $r['version'], 'players' => sanitizeReg($r['players'], true)]); }
        if ($player) out(200, ['version' => 0, 'players' => sanitizeReg([$AUTH['me']], false)]);
        out(401, ['error' => 'connexion']);
    }
    if (!$admin) $deny();
    if ($action === 'code' || $action === 'nocode') {
        $newCode = null;
        $r = locked($regFile, $def, function ($r) use ($action, $body, &$newCode) {
            $i = null;
            foreach ($r['players'] as $k => $p) if ($p['id'] === ($body['id'] ?? null)) $i = $k;
            if ($i === null) throw new Reply(404, ['error' => 'joueur']);
            if ($action === 'code') {
                if (($r['players'][$i]['nick'] ?? '') === '') throw new Reply(400, ['error' => 'Un pseudo est nécessaire pour se connecter.']);
                /* code provisoire : montré une seule fois à l'organisateur, le joueur le remplace à sa connexion */
                $newCode = tempCode();
                setCode($r['players'][$i], $newCode, true);
            } else { unset($r['players'][$i]['pin'], $r['players'][$i]['salt'], $r['players'][$i]['hash'], $r['players'][$i]['h2'], $r['players'][$i]['temp']); }
            $r['version']++;
            return $r;
        });
        out(200, ['version' => $r['version'], 'code' => $newCode, 'players' => sanitizeReg($r['players'], true)]);
    }
    if (!isset($body['players']) || !is_array($body['players'])) out(400, ['error' => 'données']);
    $codes = []; $gone = [];
    $r = locked($regFile, $def, function ($r) use ($body, &$codes, &$gone) {
        if ((int)($body['base'] ?? -1) !== (int)$r['version']) throw new Reply(409, ['version' => $r['version'], 'players' => sanitizeReg($r['players'], true)]);
        $old = []; foreach ($r['players'] as $p) $old[$p['id']] = $p;
        $seen = []; $nicks = []; $outp = [];
        foreach ($body['players'] as $p) {
            $id = is_array($p) ? (string)($p['id'] ?? '') : '';
            if (!validId($id) || isset($seen[$id])) throw new Reply(400, ['error' => 'identifiant de joueur invalide']);
            $seen[$id] = 1;
            $o = ['id' => $id, 'first' => clip($p['first'] ?? ''), 'last' => clip($p['last'] ?? ''), 'nick' => lower(clip($p['nick'] ?? '', 40)), 'gender' => clip($p['gender'] ?? '', 20), 'category' => clip($p['category'] ?? '', 40)];
            $mail = trim((string)($p['email'] ?? ''));
            if ($mail !== '' && !okMail($mail)) throw new Reply(400, ['error' => 'Adresse e-mail invalide : ' . clip($mail, 60)]);
            if ($mail !== '') $o['email'] = $mail;
            $lic = licence($p['licence'] ?? '');
            if ($lic === null) throw new Reply(400, ['error' => 'Numéro de licence invalide : ' . clip((string)$p['licence'], 20)]);
            if ($lic !== '') $o['licence'] = $lic;
            if ($o['first'] === '' && $o['last'] === '' && $o['nick'] === '') throw new Reply(400, ['error' => 'joueur sans nom']);
            if ($o['nick'] !== '') { $k = lower($o['nick']); if (isset($nicks[$k])) throw new Reply(400, ['error' => 'Pseudo en double : ' . $o['nick']]); $nicks[$k] = 1; }
            $prev = $old[$id] ?? null;
            /* le code ne transite jamais par ici : on garde l'empreinte existante, ou on crée un code provisoire si demandé (newCode) */
            if ($prev) foreach (['salt', 'h2', 'temp', 'hash'] as $kk) if (isset($prev[$kk])) $o[$kk] = $prev[$kk];
            if (!empty($p['newCode']) && $o['nick'] !== '') { $c = tempCode(); setCode($o, $c, true); $codes[$id] = $c; }
            /* la photo et l'accord pour la publier s'enregistrent à part (?photo=) */
            if ($prev && !empty($prev['photo'])) $o['photo'] = $prev['photo'];
            if ($prev && isset($prev['photoOk'])) $o['photoOk'] = $prev['photoOk'];
            $outp[] = $o;
        }
        /* joueur retiré du référentiel : sa photo est supprimée */
        foreach ($old as $oid => $p) if (!isset($seen[$oid])) { $gone[$oid] = lower($p['nick'] ?? ''); if (!empty($p['photo']) && validKey($p['photo'])) @unlink(photoFile($oid, $p['photo'])); }
        return ['version' => $r['version'] + 1, 'players' => $outp];
    });
    /* joueur retiré : on efface aussi ses abonnements aux notifications et son nom dans les tournois (droit à l'effacement) */
    if ($gone) forgetPlayers($gone);
    out(200, ['version' => $r['version'], 'players' => sanitizeReg($r['players'], true)] + ($codes ? ['codes' => $codes] : []));
}

/* ---------- liste ---------- */
if ($method === 'GET' && isset($_GET['list'])) {
    if (!$canRead) out(401, ['error' => 'connexion']);
    $list = [];
    foreach (glob($tdir . '/*.json') ?: [] as $f) {
        $id = basename($f, '.json');
        if (!validId($id)) continue;
        /* un fichier illisible ne doit pas empêcher d'afficher les autres tournois */
        $j = parseState(@file_get_contents($f));
        if (!is_array($j)) continue;
        $d = $j['data'];
        if ($player && !isIn($d, $AUTH['me'])) continue;
        $list[] = summary($id, $d);
    }
    usort($list, function ($a, $b) { return $b['updated'] <=> $a['updated']; });
    out(200, ['list' => $list]);
}

/* ---------- un tournoi ---------- */
$id = (string)($_GET['t'] ?? '');
if (!validId($id)) out(400, ['error' => 'tournoi']);
if (!$canRead) out(401, ['error' => 'connexion']);
$file = $tdir . '/' . $id . '.json';
$defT = ['version' => 0, 'data' => null];

if ($method === 'GET') {
    $cur = readJson($file, $defT);
    if ($player && $cur['data'] && !isIn($cur['data'], $AUTH['me'])) out(403, ['error' => 'pas votre tournoi']);
    $same = isset($_GET['since']) && (int)$_GET['since'] === (int)$cur['version'];
    /* deleted : le fichier n'existe pas (tournoi mis à la corbeille), seul cas où l'appareil doit fermer le tournoi */
    out(200, ['version' => (int)$cur['version'], 'data' => $same ? null : $cur['data'], 'deleted' => !$cur['version'] && !is_file($file), 'photos' => photosOf($cur['data']), 'gym' => gymOf($cur['data'])]);
}

if ($action === 'score') {
    if (!$admin && !$arb && !$player) out(401, ['error' => 'connexion']);
    if (!is_file($file)) out(404, ['error' => 'tournoi']);
    $me = $AUTH['me'];
    $next = locked($file, $defT, function ($s) use ($body, $player, $me) {
        $d = $s['data'];
        if (!is_array($d) || !isset($d['rounds']) || !is_array($d['rounds'])) throw new Reply(404, ['error' => 'tournoi']);
        if (!empty($d['settings']['offline']['since'])) throw new Reply(409, ['error' => 'Le tournoi est géré hors connexion par l\'organisateur : saisie impossible pour l\'instant.', 'version' => $s['version'], 'data' => $d]);
        $ri = count($d['rounds']) - 1;
        if ($ri < 0 || !empty($d['rounds'][$ri]['done']) || (int)($body['round'] ?? -1) !== $ri) throw new Reply(409, ['error' => 'Ce tour est terminé.', 'version' => $s['version'], 'data' => $d]);
        $mi = (int)($body['match'] ?? -1);
        if (!isset($d['rounds'][$ri]['matches'][$mi])) throw new Reply(400, ['error' => 'match']);
        $m = &$d['rounds'][$ri]['matches'][$mi];
        /* score gardé sur l'appareil puis renvoyé au retour du réseau : on vérifie que c'est toujours le même match
           (tour non retiré au sort) et qu'aucun score plus récent n'a été saisi ailleurs entre-temps */
        $ids = function ($v) { return is_array($v) ? array_values(array_map('strval', $v)) : null; };
        if (isset($body['a']) && ($ids($body['a']) !== $ids($m['a'] ?? null) || $ids($body['b'] ?? null) !== $ids($m['b'] ?? null)))
            throw new Reply(409, ['error' => 'Ce match a changé (tour retiré au sort) : score non repris.', 'version' => $s['version'], 'data' => $d]);
        $at = (isset($body['at']) && is_numeric($body['at'])) ? min((int)$body['at'], nowMs()) : nowMs();
        if (isset($m['at']) && $at < (int)$m['at'])
            throw new Reply(409, ['error' => 'Un score plus récent a été saisi sur un autre appareil : celui-ci n\'a pas été repris.', 'stale' => true, 'version' => $s['version'], 'data' => $d]);
        $m['at'] = $at;
        if ($player) {
            $mine = [];
            foreach ($d['players'] as $p) if (is_array($p) && ($p['rid'] ?? null) === $me['id']) $mine[] = $p['id'];
            if (!array_intersect(array_merge($m['a'] ?? [], $m['b'] ?? []), $mine)) throw new Reply(403, ['error' => 'Ce n\'est pas votre match.']);
            $m['by'] = $me['nick'];
        }
        $val = function ($v) { return ($v === null || $v === '') ? null : max(0, min(999, (int)round((float)$v))); };
        if (array_key_exists('sa', $body)) $m['sa'] = $val($body['sa']);
        if (array_key_exists('sb', $body)) $m['sb'] = $val($body['sb']);
        if (array_key_exists('live', $body)) { $lv = liveOf($body['live']); if ($lv) $m['live'] = $lv; else unset($m['live']); }
        unset($m);
        $d['updated'] = nowMs();
        return ['version' => $s['version'] + 1, 'data' => $d];
    });
    out(200, ['version' => $next['version'], 'data' => $next['data']]);
}

if ($action === 'defi') {
    if (!$admin && !$arb && !$player) out(401, ['error' => 'connexion']);
    if (!is_file($file)) out(404, ['error' => 'tournoi']);
    $me = $AUTH['me'];
    $prev = null;
    $next = locked($file, $defT, function ($s) use ($body, $player, $me, &$prev) {
        $d = $s['data'];
        $prev = $d;
        $fail = function ($c, $msg) use ($s, $d) { throw new Reply($c, ['error' => $msg, 'version' => $s['version'], 'data' => $d]); };
        if (!is_array($d) || !isset($d['players']) || !is_array($d['players'])) throw new Reply(404, ['error' => 'tournoi']);
        if (($d['settings']['format'] ?? '') !== 'defi') $fail(409, 'Ce tournoi n\'est pas en mode défi.');
        if (!empty($d['settings']['offline']['since'])) $fail(409, 'Le tournoi est géré hors connexion par l\'organisateur : défis impossibles pour l\'instant.');
        $d['defis'] = (isset($d['defis']) && is_array($d['defis'])) ? array_values(array_filter($d['defis'], 'is_array')) : [];
        $d['ladder'] = ladderOf($d);
        $mine = [];
        if ($player) foreach ($d['players'] as $p) if (is_array($p) && ($p['rid'] ?? null) === $me['id']) $mine[] = $p['id'];
        $op = (string)($body['op'] ?? '');
        $t = nowMs();
        if ($op === 'create') {
            $a = (string)($body['a'] ?? ''); $b = (string)($body['b'] ?? '');
            if ($player && !in_array($a, $mine, true)) $fail(403, 'Vous ne pouvez lancer un défi que pour vous-même.');
            $e = defiErr($d, $a, $b); if ($e !== '') $fail(409, $e);
            $sl = defiSlots($body['slots'] ?? null, $t);
            if ($player && !$sl) $fail(400, 'Proposez au moins un créneau.');
            /* gymnase choisi par le challenger (sinon celui du tournoi) : les créneaux doivent tomber pendant ses horaires */
            $gid = is_string($body['gym'] ?? null) ? $body['gym'] : '';
            $g = $gid !== '' ? gymById($gid) : gymOf($d);
            if ($gid !== '' && !$g) $fail(400, 'Ce gymnase n\'existe plus : choisissez-en un autre.');
            $ge = gymSlotErr($g, $sl); if ($ge !== '') $fail(400, $ge);
            $d['defis'][] = ['id' => substr(bin2hex(random_bytes(6)), 0, 9), 'a' => $a, 'b' => $b, 'sa' => null, 'sb' => null, 'at' => $t, 'done' => false, 'by' => $player ? $me['nick'] : '', 'slots' => $sl, 'slot' => null] + ($g ? ['gym' => $g['id']] : []);
        } else {
            $k = null;
            foreach ($d['defis'] as $i => $x) if (($x['id'] ?? null) === ($body['d'] ?? '') && empty($x['done'])) $k = $i;
            if ($k === null) $fail(409, 'Ce défi n\'existe plus.');
            $x = &$d['defis'][$k];
            if ($op === 'slot') {
                if ($player && !in_array($x['b'], $mine, true)) $fail(403, 'Seul le joueur défié choisit le créneau.');
                $ts = (int)($body['t'] ?? 0);
                if (!in_array($ts, array_map('intval', (array)($x['slots'] ?? [])), true)) $fail(400, 'Ce créneau n\'est pas proposé.');
                if (defiSlotTaken($d, $x['b'], $ts, $x['id']) || defiSlotTaken($d, $x['a'], $ts, $x['id'])) $fail(409, 'Un des deux joueurs joue déjà un autre défi à cette heure-là : choisissez un autre créneau.');
                $x['slot'] = $ts; $x['slotAt'] = $t;
                unset($x);
            } elseif ($op === 'cancel') {
                if ($player && !in_array($x['a'], $mine, true)) $fail(403, 'Seul le joueur qui a lancé le défi peut l\'annuler.');
                unset($x); array_splice($d['defis'], $k, 1);
            } elseif ($op === 'result') {
                if ($player && !in_array($x['a'], $mine, true) && !in_array($x['b'], $mine, true)) $fail(403, 'Ce n\'est pas votre défi.');
                $c = defiSets($body['sets'] ?? null, $d);
                if (is_string($c)) $fail(400, $c);
                $sa = $c['sa']; $sb = $c['sb'];
                if ($c['sets'] === null) { unset($x['sets']); $x['min'] = $c['min']; } else $x['sets'] = $c['sets'];
                $L = $d['ladder']; $ra = array_search($x['a'], $L, true); $rb = array_search($x['b'], $L, true);
                $up = $ra !== false && $rb !== false && $sa > $sb && $ra > $rb;
                $x['sa'] = $sa; $x['sb'] = $sb; $x['done'] = true; $x['doneAt'] = $t; $x['ra'] = $ra + 1; $x['rb'] = $rb + 1; $x['up'] = $up;
                if ($player) $x['vby'] = $me['nick'];
                $lv = liveOf($body['live'] ?? null); if ($lv) $x['live'] = $lv; else unset($x['live']);
                if ($up) { array_splice($L, $ra, 1); array_splice($L, $rb, 0, [$x['a']]); $d['ladder'] = $L; }
                unset($x);
            } else $fail(400, 'Action inconnue.');
        }
        $d['updated'] = $t;
        return ['version' => $s['version'] + 1, 'data' => $d];
    });
    defiMails($id, $prev, $next['data']);
    defiPush($id, $prev, $next['data']);
    out(200, ['version' => $next['version'], 'data' => $next['data']]);
}

if (!$admin && !$arb) $deny();

if ($action === 'delete') {
    if (!$admin) $deny();
    $lp = lockOpen($file);
    if (is_file($file)) {
        $trash = $dir . '/corbeille';
        if (!is_dir($trash)) @mkdir($trash, 0755, true);
        if (!@rename($file, $trash . '/' . $id . '-' . nowMs() . '.json')) { lockClose($lp); out(500, ['error' => 'suppression impossible']); }
    }
    lockClose($lp);
    out(200, ['ok' => true]);
}

if (!isset($body['data']) || !is_array($body['data']) || !isset($body['data']['players']) || !is_array($body['data']['players'])) out(400, ['error' => 'données']);
$prev = null;
/* un arbitre n'enregistre que des tournois existants */
if ($arb && !is_file($file)) out(403, ['error' => 'Seul l\'organisateur peut créer un tournoi.']);
$next = locked($file, $defT, function ($s) use ($body, &$prev, $arb) {
    if ((int)($body['base'] ?? -1) !== (int)$s['version']) throw new Reply(409, ['version' => $s['version'], 'data' => $s['data']]);
    if ($arb && ($e = arbPlayersErr($s['data'], $body['data'])) !== '') throw new Reply(403, ['error' => $e, 'version' => $s['version'], 'data' => $s['data']]);
    $prev = $s['data'];
    return ['version' => $s['version'] + 1, 'data' => $body['data']];
});
defiMails($id, $prev, $next['data']);
defiPush($id, $prev, $next['data']);
out(200, ['version' => $next['version']]);

} catch (Reply $r) { out($r->c, $r->o); }
