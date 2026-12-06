<?php
/*
 * Tournois de badminton — API PHP (chargée par api.php après vérification de l'hébergement).
 *   data/tournois/<id>.json   un fichier par tournoi
 *   data/joueurs.json         le référentiel des joueurs (codes personnels hachés)
 *   data/corbeille/           les tournois supprimés
 * Rôles : admin (code organisateur), joueur (pseudo + code personnel), public (lecture seule, si autorisé).
 *
 * GET  ?list=1                      liste des tournois (un joueur ne voit que les siens)
 * GET  ?t=<id>[&since=N]            un tournoi
 * POST ?t=<id> {base,data}          enregistre un tournoi (admin)
 * POST ?t=<id>&action=score {round,match,sa,sb}   score d'un match du tour en cours (admin, ou joueur sur son match)
 * POST ?t=<id>&action=defi {op,...}  mode défi : op=create {a,b,slots} | slot {d,t} | result {d,sets:[[a,b],…]} | cancel {d} (admin, ou joueur concerné)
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
 *   data/photos/<joueur>-<clé>.jpg   les photos (jamais écrasées par le déploiement)
 * GET|POST ?push=1                 notifications push : voir push.php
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

$dir = __DIR__ . '/data';
$tdir = $dir . '/tournois';
$regFile = $dir . '/joueurs.json';
$failFile = $dir . '/echecs.json';
$pdir = $dir . '/photos';
$gymFile = $dir . '/gymnases.json';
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
function pubMe($p) { return $p ? ['id' => $p['id'], 'nick' => $p['nick'] ?? '', 'first' => $p['first'] ?? '', 'last' => $p['last'] ?? '', 'gender' => $p['gender'] ?? '', 'category' => $p['category'] ?? '', 'photo' => $p['photo'] ?? ''] : null; }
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
    if (!empty($AUTH['locked'])) $obj = ['locked' => true, 'error' => 'Trop d\'essais : ce pseudo est bloqué 15 minutes.'] + $obj;
    $obj += ['now' => nowMs(), 'role' => $AUTH['role'], 'me' => pubMe($AUTH['me']), 'adminCodeSet' => $ADMIN_PIN !== '', 'publicRead' => $PUBLIC_READ];
    http_response_code($code);
    echo json_encode($obj, JSON_UNESCAPED_UNICODE);
    exit;
}
function readJson($file, $def) {
    $raw = @file_get_contents($file);
    $j = $raw ? json_decode($raw, true) : null;
    return (is_array($j) && isset($j['version'])) ? $j : $def;
}
/* Lecture-modification-écriture sous verrou exclusif. $fn reçoit le contenu et renvoie le nouveau (ou null pour ne rien écrire). */
function locked($file, $def, $fn) {
    $fp = @fopen($file, 'c+');
    if (!$fp) out(500, ['error' => 'Le dossier data n\'est pas accessible en écriture']);
    flock($fp, LOCK_EX);
    $raw = stream_get_contents($fp);
    $cur = $raw ? json_decode($raw, true) : null;
    if (!is_array($cur) || !isset($cur['version'])) $cur = $def;
    try { $next = $fn($cur); }
    catch (Exception $e) { flock($fp, LOCK_UN); fclose($fp); throw $e; }
    if ($next !== null) {
        $json = json_encode($next, JSON_UNESCAPED_UNICODE);
        if ($json === false) { flock($fp, LOCK_UN); fclose($fp); out(400, ['error' => 'encodage']); }
        ftruncate($fp, 0); rewind($fp); fwrite($fp, $json); fflush($fp);
    }
    flock($fp, LOCK_UN); fclose($fp);
    return $next;
}
class Reply extends Exception { public $c; public $o; function __construct($c, $o) { parent::__construct(''); $this->c = $c; $this->o = $o; } }
function sanitizeReg($players, $withCode) {
    $o = [];
    foreach ($players as $p) {
        $x = ['id' => $p['id'], 'first' => $p['first'] ?? '', 'last' => $p['last'] ?? '', 'nick' => $p['nick'] ?? '', 'gender' => $p['gender'] ?? '', 'category' => $p['category'] ?? '', 'email' => $p['email'] ?? '', 'photo' => $p['photo'] ?? ''];
        if ($withCode) { $x['pin'] = $p['pin'] ?? ''; $x['hasCode'] = !empty($p['pin']) || !empty($p['hash']); }
        $o[] = $x;
    }
    return $o;
}
function isIn($d, $me) {
    if (!$me || !is_array($d) || !isset($d['players']) || !is_array($d['players'])) return false;
    foreach ($d['players'] as $p) if (is_array($p) && ($p['rid'] ?? null) === $me['id']) return true;
    return false;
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

/* ---------- gymnases (même logique que dans index.html et node/app.js) ---------- */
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

/* ---------- mode défi (même logique que applyDefi dans index.html et node/app.js) ---------- */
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

require __DIR__ . '/push.php';

if (!is_dir($tdir) && !@mkdir($tdir, 0755, true)) out(500, ['error' => 'Le dossier data n\'est pas accessible en écriture']);
if (is_file($dir . '/tournoi.json') && !glob($tdir . '/*.json')) @rename($dir . '/tournoi.json', $tdir . '/principal.json');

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

/* ---------- identité ---------- */
$pin = (string)($_SERVER['HTTP_X_PIN'] ?? '');
$nick = rawurldecode((string)($_SERVER['HTTP_X_PLAYER'] ?? ''));
$code = (string)($_SERVER['HTTP_X_CODE'] ?? '');
$fallback = $PUBLIC_READ ? 'public' : 'anon';
if ($ADMIN_PIN !== '' && $pin !== '' && hash_equals($ADMIN_PIN, $pin)) {
    $AUTH = ['role' => 'admin', 'me' => null, 'failed' => false];
} elseif ($nick !== '' && $code !== '') {
    $k = lower($nick);
    $fails = @json_decode((string)@file_get_contents($failFile), true); if (!is_array($fails)) $fails = [];
    $f = $fails[$k] ?? null; $t = nowMs();
    $deny2 = ['role' => $ADMIN_PIN === '' ? 'admin' : $fallback, 'me' => null, 'failed' => true];
    if ($f && $f['n'] >= $MAXF && $t - $f['t'] < $LOCK) {
        $AUTH = $deny2 + ['locked' => true];
    } else {
        $found = null;
        foreach (readJson($regFile, ['version' => 0, 'players' => []])['players'] as $p) {
            if (($p['nick'] ?? '') !== '' && lower($p['nick']) === $k) { $found = $p; break; }
        }
        $ok = $found && ((!empty($found['pin']) && hash_equals((string)$found['pin'], trim($code)))
            || (!empty($found['hash']) && hash_equals($found['hash'], codeHash($found['salt'] ?? '', $code))));
        if ($ok) {
            $AUTH = ['role' => 'player', 'me' => $found, 'failed' => false];
            if ($f) { unset($fails[$k]); @file_put_contents($failFile, json_encode($fails), LOCK_EX); }
        } else {
            if ($found) { $fails[$k] = ['n' => (($f && $t - $f['t'] < $LOCK) ? $f['n'] : 0) + 1, 't' => $t]; @file_put_contents($failFile, json_encode($fails), LOCK_EX); }
            $AUTH = $deny2;
        }
    }
} elseif ($ADMIN_PIN === '') {
    $AUTH = ['role' => 'admin', 'me' => null, 'failed' => false];
} else {
    $AUTH = ['role' => $fallback, 'me' => null, 'failed' => $pin !== ''];
}
$admin = $AUTH['role'] === 'admin';
$player = $AUTH['role'] === 'player';
$canRead = $admin || $player || $AUTH['role'] === 'public';
$deny = function () use ($AUTH) { out(($AUTH['role'] === 'anon' || $AUTH['failed']) ? 401 : 403, ['error' => 'admin']); };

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

try {
/* ---------- notifications push : abonnement de l'appareil ---------- */
if (isset($_GET['push'])) pushRoute($method, $action, $body);

/* ---------- photo de profil : envoi ou retrait (admin, ou le joueur pour sa propre fiche) ---------- */
if (isset($_GET['photo'])) {
    $rid = (string)$_GET['photo'];
    if (!validId($rid)) out(400, ['error' => 'joueur']);
    if (!$admin && !($player && $AUTH['me']['id'] === $rid)) $deny();
    $img = null;
    if ($action !== 'delete') {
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
    $old = '';
    $r = locked($regFile, ['version' => 0, 'players' => []], function ($r) use ($rid, $key, &$old) {
        $i = null;
        foreach ($r['players'] as $n => $p) if ($p['id'] === $rid) $i = $n;
        if ($i === null) throw new Reply(404, ['error' => 'Joueur introuvable dans le référentiel.']);
        $old = (string)($r['players'][$i]['photo'] ?? '');
        if ($key === '') unset($r['players'][$i]['photo']); else $r['players'][$i]['photo'] = $key;
        $r['version']++;
        return $r;
    });
    if ($old !== '' && validKey($old)) @unlink(photoFile($rid, $old));
    out(200, ['version' => $r['version'], 'photo' => $key]);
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
                $newCode = str_pad((string)random_int(0, 9999), 4, '0', STR_PAD_LEFT);
                $r['players'][$i]['pin'] = $newCode;
                unset($r['players'][$i]['salt'], $r['players'][$i]['hash']);
            } else { unset($r['players'][$i]['pin'], $r['players'][$i]['salt'], $r['players'][$i]['hash']); }
            $r['version']++;
            return $r;
        });
        out(200, ['version' => $r['version'], 'code' => $newCode, 'players' => sanitizeReg($r['players'], true)]);
    }
    if (!isset($body['players']) || !is_array($body['players'])) out(400, ['error' => 'données']);
    $r = locked($regFile, $def, function ($r) use ($body) {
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
            $pin = isset($p['pin']) ? (string)$p['pin'] : null;
            if ($pin !== null && $pin !== '' && !preg_match('/^\d{4}$/', $pin)) throw new Reply(400, ['error' => 'Le code PIN doit faire 4 chiffres.']);
            if ($pin !== null && $pin !== '') $o['pin'] = $pin;
            if ($o['first'] === '' && $o['last'] === '' && $o['nick'] === '') throw new Reply(400, ['error' => 'joueur sans nom']);
            if ($o['nick'] !== '') { $k = lower($o['nick']); if (isset($nicks[$k])) throw new Reply(400, ['error' => 'Pseudo en double : ' . $o['nick']]); $nicks[$k] = 1; }
            $prev = $old[$id] ?? null;
            if (empty($o['pin']) && $pin === null && $prev && !empty($prev['pin'])) $o['pin'] = $prev['pin'];
            if (empty($o['pin']) && $prev && !empty($prev['hash']) && $o['nick'] !== '' && lower($prev['nick'] ?? '') === lower($o['nick'])) { $o['salt'] = $prev['salt']; $o['hash'] = $prev['hash']; }
            if ($prev && !empty($prev['photo'])) $o['photo'] = $prev['photo']; /* la photo s'envoie à part (?photo=) */
            $outp[] = $o;
        }
        /* joueur retiré du référentiel : sa photo est supprimée */
        foreach ($old as $oid => $p) if (!isset($seen[$oid]) && !empty($p['photo']) && validKey($p['photo'])) @unlink(photoFile($oid, $p['photo']));
        return ['version' => $r['version'] + 1, 'players' => $outp];
    });
    out(200, ['version' => $r['version'], 'players' => sanitizeReg($r['players'], true)]);
}

/* ---------- liste ---------- */
if ($method === 'GET' && isset($_GET['list'])) {
    if (!$canRead) out(401, ['error' => 'connexion']);
    $list = [];
    foreach (glob($tdir . '/*.json') ?: [] as $f) {
        $id = basename($f, '.json');
        if (!validId($id)) continue;
        $d = readJson($f, ['version' => 0, 'data' => null])['data'];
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
    out(200, ['version' => (int)$cur['version'], 'data' => $same ? null : $cur['data'], 'photos' => photosOf($cur['data']), 'gym' => gymOf($cur['data'])]);
}

if ($action === 'score') {
    if (!$admin && !$player) out(401, ['error' => 'connexion']);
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
        if ($player) {
            $mine = [];
            foreach ($d['players'] as $p) if (is_array($p) && ($p['rid'] ?? null) === $me['id']) $mine[] = $p['id'];
            if (!array_intersect(array_merge($m['a'] ?? [], $m['b'] ?? []), $mine)) throw new Reply(403, ['error' => 'Ce n\'est pas votre match.']);
            $m['by'] = $me['nick'];
        }
        $val = function ($v) { return ($v === null || $v === '') ? null : max(0, min(999, (int)round((float)$v))); };
        if (array_key_exists('sa', $body)) $m['sa'] = $val($body['sa']);
        if (array_key_exists('sb', $body)) $m['sb'] = $val($body['sb']);
        unset($m);
        $d['updated'] = nowMs();
        return ['version' => $s['version'] + 1, 'data' => $d];
    });
    out(200, ['version' => $next['version'], 'data' => $next['data']]);
}

if ($action === 'defi') {
    if (!$admin && !$player) out(401, ['error' => 'connexion']);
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
                $sa = $c['sa']; $sb = $c['sb']; $x['sets'] = $c['sets'];
                $L = $d['ladder']; $ra = array_search($x['a'], $L, true); $rb = array_search($x['b'], $L, true);
                $up = $ra !== false && $rb !== false && $sa > $sb && $ra > $rb;
                $x['sa'] = $sa; $x['sb'] = $sb; $x['done'] = true; $x['doneAt'] = $t; $x['ra'] = $ra + 1; $x['rb'] = $rb + 1; $x['up'] = $up;
                if ($player) $x['vby'] = $me['nick'];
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

if (!$admin) $deny();

if ($action === 'delete') {
    if (is_file($file)) {
        $trash = $dir . '/corbeille';
        if (!is_dir($trash)) @mkdir($trash, 0755, true);
        if (!@rename($file, $trash . '/' . $id . '-' . nowMs() . '.json')) out(500, ['error' => 'suppression impossible']);
    }
    out(200, ['ok' => true]);
}

if (!isset($body['data']) || !is_array($body['data']) || !isset($body['data']['players']) || !is_array($body['data']['players'])) out(400, ['error' => 'données']);
$prev = null;
$next = locked($file, $defT, function ($s) use ($body, &$prev) {
    if ((int)($body['base'] ?? -1) !== (int)$s['version']) throw new Reply(409, ['version' => $s['version'], 'data' => $s['data']]);
    $prev = $s['data'];
    return ['version' => $s['version'] + 1, 'data' => $body['data']];
});
defiMails($id, $prev, $next['data']);
defiPush($id, $prev, $next['data']);
out(200, ['version' => $next['version']]);

} catch (Reply $r) { out($r->c, $r->o); }
