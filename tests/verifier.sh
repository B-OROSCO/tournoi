#!/usr/bin/env bash
# Contrôles avant mise en ligne : syntaxe de tous les fichiers PHP, puis test de l'API
# sur un serveur PHP local. Utilisé par GitHub Actions ; se lance aussi à la main : bash tests/verifier.sh
# Le config.php de test est créé dans un dossier temporaire : rien n'est écrit dans le dépôt.
set -u
racine="$(cd "$(dirname "$0")/.." && pwd)"
cd "$racine"

echo "== Syntaxe PHP =="
err=0
while IFS= read -r f; do
  if ! sortie=$(php -l "$f" 2>&1); then echo "$sortie"; err=1; else echo "OK       $f"; fi
done < <(find . -name '*.php' -not -path './.git/*' -not -name 'config.php' | sort)
[ "$err" = 0 ] || { echo "Erreur de syntaxe PHP : rien ne sera mis en ligne."; exit 1; }

echo
echo "== Test de l'API sur un serveur local =="
site="$(mktemp -d)"
serveur=""
trap 'kill "$serveur" 2>/dev/null; rm -rf "$site"' EXIT
cp -R . "$site/"
rm -rf "$site/.git" "$site/data"/{tournois,corbeille,photos} "$site/data"/*.json "$site/config.php"
code="test-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
cat > "$site/config.php" <<PHP
<?php
\$ADMIN_PIN = '$code';
\$PUBLIC_READ = false;
PHP
port="${PORT:-8099}"
php -S "127.0.0.1:$port" -t "$site" > "$site.log" 2>&1 &
serveur=$!
for i in $(seq 1 50); do
  php -r "exit(@fsockopen('127.0.0.1', $port) ? 0 : 1);" && break
  sleep 0.1
done
php tests/api-test.php "http://127.0.0.1:$port" "$code"
res=$?
if [ "$res" != 0 ]; then echo; echo "== Journal du serveur PHP (hors connexions) =="; grep -vE "(Accepted|Closing)$|\]: (GET|POST) " "$site.log"; fi
rm -f "$site.log"
exit "$res"
