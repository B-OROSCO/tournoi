# Tournois de badminton

Gestion de tournois de badminton : double en mêlée, double à paires fixes, simple ou classement par défis (échelle), matchs chronométrés, classement par les points de la paire avec prime aux gagnants, référentiel des joueurs, rôles organisateur et joueur, Hall of Fame, gestion sans connexion internet.

Application PHP : tout hébergement PHP 7.4+ (LWS, formule domaine incluse), mise en ligne par le workflow « Déploiement LWS (PHP) » (variable `FTP_SERVER_DIR`).

- Contrôles avant mise en ligne : à chaque PR et avant chaque envoi FTP, GitHub Actions vérifie la syntaxe PHP et teste l'API sur un serveur local (`tests/verifier.sh`, lançable à la main : `bash tests/verifier.sh`). Si un contrôle échoue, rien n'est mis en ligne.
- Installation et configuration : [`LISEZMOI.txt`](LISEZMOI.txt) (copier `config.example.php` en `config.php`).

Une ancienne version Node.js (dossier `node/`) a été mise de côté : elle n'est plus maintenue et n'a pas reçu les évolutions récentes (sécurité, RGPD, etc.). Elle reste consultable sur la branche [`node-archive`](https://github.com/B-OROSCO/tournoi/tree/node-archive/node).

Les fichiers de configuration (codes) et les données des tournois ne sont jamais versionnés ni écrasés par les déploiements.
