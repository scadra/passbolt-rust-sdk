#!/usr/bin/env bash
# Arrête le Passbolt de test. Les volumes (base, clé GPG serveur) sont conservés.
# --purge supprime aussi les volumes et le snapshot (repartir de zéro avec up.sh).
set -euo pipefail
cd "$(dirname "$0")"
if [[ "${1:-}" == "--purge" ]]; then
  docker compose down -v
  rm -f snapshot/db.sql.gz snapshot/users.json snapshot/server_gpg.tar env.json
else
  docker compose down
fi
