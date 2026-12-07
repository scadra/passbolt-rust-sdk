#!/usr/bin/env bash
# Fige l'état actuel : dump SQL complet de la base + archive de la clé GPG du serveur.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p snapshot
docker exec sdk-bench-db mariadb-dump -upassbolt -ppassbolt-bench --single-transaction \
  --skip-dump-date --add-drop-table passbolt | gzip -1 > snapshot/db.sql.gz.tmp
mv snapshot/db.sql.gz.tmp snapshot/db.sql.gz
docker exec sdk-bench-passbolt tar -C /etc/passbolt -cf - gpg jwt > snapshot/server_gpg.tar
echo "snapshot: $(du -h snapshot/db.sql.gz | cut -f1)"
