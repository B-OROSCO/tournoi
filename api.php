<?php
/*
 * Point d'entrée de l'API. Écrit en PHP compatible avec les très anciennes versions, pour pouvoir
 * expliquer le problème au lieu de planter si l'hébergement n'est pas adapté.
 * Diagnostic : ouvrez  api.php?diag=1  dans le navigateur.
 */
function badminton_fail($msg) {
    if (!headers_sent()) { header('Content-Type: application/json; charset=utf-8'); header('Cache-Control: no-store'); }
    if (function_exists('http_response_code')) http_response_code(500); else header('HTTP/1.1 500 Internal Server Error');
    echo function_exists('json_encode') ? json_encode(array('error' => $msg)) : '{"error":"' . addslashes($msg) . '"}';
    exit;
}
function badminton_writable($d) {
    if (!is_dir($d) && !@mkdir($d, 0755, true)) return false;
    $f = $d . '/.test-' . mt_rand();
    $ok = @file_put_contents($f, 'ok') !== false;
    if ($ok) @unlink($f);
    return $ok;
}
$dir = dirname(__FILE__);

if (isset($_GET['diag'])) {
    $c = array();
    $c['Version de PHP (7.0 ou plus)'] = array(version_compare(PHP_VERSION, '7.0.0', '>='), PHP_VERSION);
    $c['Extension json'] = array(function_exists('json_encode'), '');
    $c['Extension mbstring (facultative)'] = array(true, extension_loaded('mbstring') ? 'présente' : 'absente, remplacée');
    $c['Fichier api-core.php présent'] = array(is_file($dir . '/api-core.php'), '');
    $c['Fichier push.php présent'] = array(is_file($dir . '/push.php'), '');
    $okSsl = function_exists('openssl_pkey_new') && defined('OPENSSL_KEYTYPE_EC');
    $okNet = function_exists('curl_init') || ini_get('allow_url_fopen');
    $c['Notifications push (facultatives)'] = array(true, !$okSsl ? 'impossibles : extension openssl absente' : (!$okNet ? 'impossibles : ni curl ni allow_url_fopen' : (function_exists('openssl_pkey_derive') ? 'possibles, avec le texte du message' : 'possibles, sans texte (PHP 7.3 ou plus pour le texte)')));
    $c['Fichier config.php présent'] = array(is_file($dir . '/config.php'), '');
    $c['Dossier data accessible en écriture'] = array(badminton_writable($dir . '/data'), $dir . '/data');
    $c['Dossier data/tournois accessible en écriture'] = array(badminton_writable($dir . '/data/tournois'), '');
    $ADMIN_PIN = ''; $PUBLIC_READ = false;
    if (is_file($dir . '/config.php')) @include $dir . '/config.php';
    $c['Code organisateur défini'] = array(true, trim((string)$ADMIN_PIN) !== '' ? 'oui' : 'non : tout le monde est administrateur');
    $all = true; $lines = array();
    foreach ($c as $k => $v) { if (!$v[0]) $all = false; $lines[] = ($v[0] ? 'OK      ' : 'PROBLÈME') . '  ' . $k . ($v[1] !== '' ? ' — ' . $v[1] : ''); }
    header('Content-Type: text/plain; charset=utf-8');
    header('Cache-Control: no-store');
    echo "Diagnostic du serveur — Tournois de badminton\n\n" . implode("\n", $lines) . "\n\n" . ($all ? "Tout est en ordre." : "Corrigez les lignes PROBLÈME (version de PHP dans le panneau LWS, droits 755 sur le dossier data).") . "\n";
    exit;
}

if (version_compare(PHP_VERSION, '7.0.0', '<')) badminton_fail('PHP ' . PHP_VERSION . ' est trop ancien : choisissez PHP 7.4 ou plus récent dans le panneau LWS (Gestion PHP).');
if (!function_exists('json_encode')) badminton_fail('L\'extension PHP json est désactivée sur ce serveur.');
if (!is_file($dir . '/api-core.php')) badminton_fail('Le fichier api-core.php est manquant : déposez-le à côté de api.php.');
/* Une erreur fatale de PHP renverrait une page vide : on la transforme en message lisible. */
@ini_set('display_errors', '0');
function badminton_shutdown() {
    $e = error_get_last();
    if ($e && in_array($e['type'], array(E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR), true)) {
        @ob_end_clean();
        badminton_fail('Erreur PHP : ' . $e['message'] . ' (' . basename($e['file']) . ', ligne ' . $e['line'] . ')');
    }
}
register_shutdown_function('badminton_shutdown');
ob_start();
require $dir . '/api-core.php';
