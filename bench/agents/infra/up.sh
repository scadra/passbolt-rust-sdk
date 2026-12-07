#!/usr/bin/env bash
# Démarre le Passbolt de test. Au premier lancement (pas de snapshot), initialise tout :
# utilisateurs, jeu de données, snapshot. Ensuite, se contente de démarrer et d'attendre.
set -euo pipefail
cd "$(dirname "$0")"
# Clés de test absentes (jamais commitées) : les générer. Elles doivent correspondre au snapshot.
if ! compgen -G "keys/*_private.asc" >/dev/null; then
  if [[ -f snapshot/db.sql.gz || -f env.json ]]; then
    echo "keys/ vide mais un snapshot existe : lancer down.sh --purge puis up.sh" >&2
    exit 1
  fi
  ./gen_keys.sh
fi
docker compose up -d --wait db
docker compose up -d passbolt
./wait.sh
if [[ ! -f snapshot/db.sql.gz || ! -f env.json ]]; then
  echo "Premier lancement : initialisation"
  python3 bootstrap_users.py
  python3 seed_data.py
  ./snapshot.sh
fi
echo "Passbolt prêt sur https://127.0.0.1:9443"
