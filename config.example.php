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

/*
 * Notifications push (facultatif) : rien à faire, les clés VAPID sont créées automatiquement
 * dans data/push-vapid.json. Pour imposer vos propres clés (par exemple générées sur un autre
 * serveur), renseignez les deux lignes ci-dessous (format base64url des générateurs Web Push).
 * Changer de clés oblige chaque joueur à réactiver les notifications.
 */
$VAPID_PUBLIC = '';
$VAPID_PRIVATE = '';

/*
 * Mentions légales et RGPD : affichés dans « Confidentialité et mentions légales ».
 * $EDITEUR : qui publie le site et répond des données (votre nom, ou celui du club).
 * $CONTACT : adresse e-mail où les joueurs demandent à consulter, corriger ou effacer leurs données.
 */
$EDITEUR = '';
$CONTACT = '';
