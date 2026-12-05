<?php
/* Modèle : copiez ce fichier en config.php et choisissez votre code. */
/*
 * Code organisateur (rôle administrateur). Exemple : $ADMIN_PIN = '4821';
 * Laissé vide, tout le monde est administrateur (pratique pour un essai, à éviter en ligne).
 */
$ADMIN_PIN = '';

/*
 * Lecture publique : true = toute personne qui a l'adresse voit les tournois en lecture seule,
 * sans se connecter. false = il faut se connecter (organisateur ou joueur avec son code).
 */
$PUBLIC_READ = false;

/*
 * Adresse d'expédition des e-mails d'avis de défi (facultatif).
 * Laissée vide : noreply@<votre domaine>. Chez LWS, utilisez une adresse de votre propre domaine.
 */
$MAIL_FROM = '';
