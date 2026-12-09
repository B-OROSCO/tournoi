<?php
/*
 * Test rapide de l'API, lancé par GitHub Actions avant chaque mise en ligne (voir tests/verifier.sh).
 * Il parle à un serveur PHP local (php -S) qui sert une copie de l'appli avec un config.php de test,
 * et vérifie les parcours essentiels : connexion, sessions, référentiel, score d'un match, défi.
 * Usage : php tests/api-test.php http://127.0.0.1:8099 <code organisateur de test>
 * Sortie : une ligne par vérification ; code de retour 1 si l'une échoue.
 */
$base = rtrim($argv[1] ?? 'http://127.0.0.1:8099', '/');
$pin = $argv[2] ?? '';
$fails = 0; $n = 0;

function call($method, $query, $body = null, $tok = '') {
    global $base;
    $h = ['Content-Type: application/json', 'User-Agent: test-deploiement'];
    if ($tok !== '') $h[] = 'X-Session: ' . $tok;
    $ctx = stream_context_create(['http' => ['method' => $method, 'header' => implode("\r\n", $h), 'content' => $body === null ? '' : json_encode($body), 'ignore_errors' => true, 'timeout' => 20]]);
    $raw = @file_get_contents($base . '/' . $query, false, $ctx);
    $code = 0;
    foreach ($http_response_header ?? [] as $l) if (preg_match('#^HTTP/\S+ (\d{3})#', $l, $m)) $code = (int)$m[1];
    $j = json_decode((string)$raw, true);
    return ['code' => $code, 'raw' => (string)$raw, 'json' => is_array($j) ? $j : null];
}
function check($label, $ok, $r = null) {
    global $fails, $n;
    $n++;
    if ($ok) { echo "OK       $label\n"; return; }
    $fails++;
    echo "ÉCHEC    $label" . ($r ? ' — HTTP ' . $r['code'] . ' : ' . substr($r['raw'], 0, 300) : '') . "\n";
}
/* arrête tout si une étape indispensable à la suite échoue */
function need($label, $ok, $r = null) { check($label, $ok, $r); if (!$ok) finish(); }
function finish() {
    global $fails, $n;
    echo "\n" . ($fails ? "$fails vérification(s) en échec sur $n : rien ne sera mis en ligne." : "Les $n vérifications sont passées.") . "\n";
    exit($fails ? 1 : 0);
}

/* ---------- installation ---------- */
$r = call('GET', 'api.php?diag=1');
check('Diagnostic du serveur (api.php?diag=1) sans problème', $r['code'] === 200 && strpos($r['raw'], 'Tout est en ordre') !== false, $r);
$r = call('GET', 'index.html');
check('La page index.html est servie', $r['code'] === 200 && stripos($r['raw'], '<html') !== false, $r);
$r = call('GET', 'api.php?info=1');
check('Mentions légales lisibles (?info=1)', $r['code'] === 200 && isset($r['json']['site']), $r);

/* ---------- connexion organisateur ---------- */
$r = call('GET', 'api.php?list=1');
check('Liste des tournois refusée sans connexion (401)', $r['code'] === 401, $r);
$r = call('POST', 'api.php?login=1', ['type' => 'admin', 'pin' => $pin . 'x']);
check('Mauvais code organisateur refusé (401)', $r['code'] === 401 && empty($r['json']['token']), $r);
$r = call('POST', 'api.php?login=1', ['type' => 'admin', 'pin' => $pin]);
$adm = (string)($r['json']['token'] ?? '');
need('Connexion organisateur : un jeton de session est rendu', $r['code'] === 200 && preg_match('/^[a-f0-9]{64}$/', $adm), $r);
$r = call('GET', 'api.php?list=1', null, $adm);
check('Liste des tournois avec le jeton organisateur', $r['code'] === 200 && ($r['json']['role'] ?? '') === 'admin' && isset($r['json']['list']), $r);
$r = call('GET', 'api.php?list=1', null, str_repeat('ab', 32));
check('Jeton inconnu refusé (401)', $r['code'] === 401, $r);

/* ---------- référentiel : deux joueurs avec un code provisoire ---------- */
$r = call('POST', 'api.php?reg=1', ['base' => 0, 'players' => [
    ['id' => 'j-alice', 'first' => 'Alice', 'last' => 'Test', 'nick' => 'alice', 'gender' => 'F', 'newCode' => true],
    ['id' => 'j-bruno', 'first' => 'Bruno', 'last' => 'Test', 'nick' => 'bruno', 'gender' => 'H', 'newCode' => true],
]], $adm);
$codes = $r['json']['codes'] ?? [];
need('Référentiel enregistré, codes provisoires créés', $r['code'] === 200 && isset($codes['j-alice'], $codes['j-bruno']), $r);
$r = call('POST', 'api.php?reg=1', ['base' => 0, 'players' => []], $adm);
check('Enregistrement sur une version périmée refusé (409)', $r['code'] === 409, $r);

/* ---------- connexion joueur, code provisoire à remplacer ---------- */
$tok = [];
foreach (['alice' => 'j-alice', 'bruno' => 'j-bruno'] as $nick => $rid) {
    $r = call('POST', 'api.php?login=1', ['type' => 'player', 'nick' => $nick, 'code' => '000000' === $codes[$rid] ? '111111' : '000000']);
    check("Mauvais code refusé pour $nick (401)", $r['code'] === 401, $r);
    $r = call('POST', 'api.php?login=1', ['type' => 'player', 'nick' => strtoupper($nick), 'code' => $codes[$rid]]);
    $t = (string)($r['json']['token'] ?? '');
    need("Connexion de $nick avec son code provisoire", $r['code'] === 200 && $t !== '', $r);
    $r = call('GET', 'api.php?list=1', null, $t);
    check("$nick doit d'abord choisir son code (403)", $r['code'] === 403 && !empty($r['json']['mustChange']), $r);
    $r = call('POST', 'api.php?me=1&action=code', ['code' => 'k7' . $nick . '42'], $t);
    $tok[$nick] = (string)($r['json']['token'] ?? '');
    need("$nick choisit son code personnel", $r['code'] === 200 && $tok[$nick] !== '', $r);
}
$r = call('POST', 'api.php?login=1', ['type' => 'player', 'nick' => 'alice', 'code' => 'k7alice42']);
check('Connexion d\'alice avec son nouveau code', $r['code'] === 200 && !empty($r['json']['token']), $r);

/* ---------- tournoi par tours : score saisi par un joueur ---------- */
$players = [
    ['id' => 'p1', 'rid' => 'j-alice', 'name' => 'Alice', 'active' => true],
    ['id' => 'p2', 'rid' => 'j-bruno', 'name' => 'Bruno', 'active' => true],
];
$r = call('POST', 'api.php?t=test-tours', ['base' => 0, 'data' => ['name' => 'Test tours', 'players' => $players, 'settings' => [], 'rounds' => [['matches' => [['a' => ['p1'], 'b' => ['p2'], 'sa' => null, 'sb' => null]]]]]], $adm);
need('Tournoi par tours créé par l\'organisateur', $r['code'] === 200 && (int)($r['json']['version'] ?? 0) === 1, $r);
$r = call('POST', 'api.php?t=test-tours', ['base' => 0, 'data' => ['players' => []]], $tok['alice']);
check('Un joueur ne peut pas réécrire le tournoi (403)', $r['code'] === 403, $r);
$r = call('POST', 'api.php?t=test-tours&action=score', ['round' => 0, 'match' => 0, 'sa' => 21, 'sb' => 15]);
check('Score refusé sans connexion (401)', $r['code'] === 401, $r);
$r = call('POST', 'api.php?t=test-tours&action=score', ['round' => 0, 'match' => 0, 'sa' => 21, 'sb' => 15], $tok['bruno']);
$m = $r['json']['data']['rounds'][0]['matches'][0] ?? [];
check('Score saisi par un joueur du match', $r['code'] === 200 && ($m['sa'] ?? null) === 21 && ($m['sb'] ?? null) === 15 && ($m['by'] ?? '') === 'bruno', $r);
$r = call('GET', 'api.php?t=test-tours', null, $tok['alice']);
check('Le tournoi relu porte le score (version 2)', $r['code'] === 200 && (int)($r['json']['version'] ?? 0) === 2 && ($r['json']['data']['rounds'][0]['matches'][0]['sa'] ?? null) === 21, $r);
$r = call('GET', 'api.php?list=1', null, $tok['alice']);
check('Le joueur voit son tournoi dans la liste', $r['code'] === 200 && count($r['json']['list'] ?? []) === 1, $r);

/* ---------- tournoi en mode défi : lancer, choisir le créneau, saisir le résultat ---------- */
$r = call('POST', 'api.php?t=test-defi', ['base' => 0, 'data' => ['name' => 'Test défi', 'players' => $players, 'settings' => ['format' => 'defi', 'defiSets' => 3, 'defiPoints' => 21], 'rounds' => [], 'ladder' => ['p1', 'p2'], 'defis' => []]], $adm);
need('Tournoi en mode défi créé', $r['code'] === 200, $r);
$r = call('POST', 'api.php?t=test-defi&action=defi', ['op' => 'create', 'a' => 'p1', 'b' => 'p2', 'slots' => [(time() + 86400) * 1000]], $tok['alice']);
check('Défier un joueur moins bien classé est refusé (409)', $r['code'] === 409, $r);
$slot = (int)(round((time() + 86400) / 60) * 60000);
$r = call('POST', 'api.php?t=test-defi&action=defi', ['op' => 'create', 'a' => 'p2', 'b' => 'p1', 'slots' => [$slot]], $tok['bruno']);
$defi = $r['json']['data']['defis'][0] ?? [];
need('Bruno (2e) défie Alice (1re)', $r['code'] === 200 && !empty($defi['id']) && ($defi['by'] ?? '') === 'bruno', $r);
$r = call('POST', 'api.php?t=test-defi&action=defi', ['op' => 'slot', 'd' => $defi['id'], 't' => $slot], $tok['bruno']);
check('Seul le joueur défié choisit le créneau (403)', $r['code'] === 403, $r);
$r = call('POST', 'api.php?t=test-defi&action=defi', ['op' => 'slot', 'd' => $defi['id'], 't' => $slot], $tok['alice']);
check('Alice choisit le créneau', $r['code'] === 200 && (int)($r['json']['data']['defis'][0]['slot'] ?? 0) === $slot, $r);
$r = call('POST', 'api.php?t=test-defi&action=defi', ['op' => 'result', 'd' => $defi['id'], 'sets' => [[21, 25], [21, 18]]], $tok['alice']);
check('Score de défi incomplet refusé (400)', $r['code'] === 400, $r);
$r = call('POST', 'api.php?t=test-defi&action=defi', ['op' => 'result', 'd' => $defi['id'], 'sets' => [[21, 15], [23, 21]]], $tok['alice']);
$d = $r['json']['data'] ?? [];
check('Résultat du défi enregistré, Bruno passe 1er', $r['code'] === 200 && !empty($d['defis'][0]['done']) && ($d['ladder'] ?? []) === ['p2', 'p1'], $r);

/* ---------- sessions : appareils connectés, déconnexion ---------- */
$r = call('GET', 'api.php?session=1', null, $tok['bruno']);
check('Liste des appareils connectés de bruno', $r['code'] === 200 && count($r['json']['devices'] ?? []) >= 1, $r);
$r = call('POST', 'api.php?session=1&action=logout', [], $tok['bruno']);
check('Déconnexion de cet appareil', $r['code'] === 200, $r);
$r = call('GET', 'api.php?list=1', null, $tok['bruno']);
check('Le jeton déconnecté ne marche plus (401)', $r['code'] === 401 && !empty($r['json']['expired']), $r);

/* ---------- corbeille ---------- */
$r = call('POST', 'api.php?t=test-tours&action=delete', [], $tok['alice']);
check('Un joueur ne peut pas supprimer un tournoi (403)', $r['code'] === 403, $r);
$r = call('POST', 'api.php?t=test-tours&action=delete', [], $adm);
check('L\'organisateur met le tournoi à la corbeille', $r['code'] === 200, $r);

finish();
