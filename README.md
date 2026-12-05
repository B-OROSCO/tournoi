# Tournois de badminton

Gestion de tournois de badminton : double en mêlée, double à paires fixes, simple ou classement par défis (échelle), matchs chronométrés, classement par les points de la paire avec prime aux gagnants, référentiel des joueurs, rôles organisateur et joueur, Hall of Fame, gestion sans connexion internet.

| Version | Dossier | Hébergement | Déploiement |
|---|---|---|---|
| PHP | racine du dépôt | tout hébergement PHP 7.4+ (LWS, formule domaine incluse) | workflow « Déploiement LWS (PHP) », variable `FTP_SERVER_DIR` |
| Node.js | `node/` | LWS cPanel L et plus (« Setup Node.js App ») | workflow « Déploiement LWS (Node.js) », variable `FTP_NODE_DIR` |

Les deux versions partagent la même page et le même format de données (un tournoi exporté en `.json` passe de l'une à l'autre).

- Installation et configuration PHP : [`LISEZMOI.txt`](LISEZMOI.txt) (copier `config.example.php` en `config.php`).
- Installation et configuration Node.js : [`node/LISEZMOI.txt`](node/LISEZMOI.txt) (copier `node/config.example.json` en `node/config.json`).

Les fichiers de configuration (codes) et les données des tournois ne sont jamais versionnés ni écrasés par les déploiements.
