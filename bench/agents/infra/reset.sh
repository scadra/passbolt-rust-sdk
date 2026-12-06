#!/usr/bin/env bash
# Remet le serveur dans l'état du snapshot : la base est rechargée depuis snapshot/db.sql.gz
# (DROP + recréation de toutes les tables), le cache applicatif est vidé.
# La clé GPG serveur vit dans un volume que les tâches ne touchent pas : elle n'est
# restaurée que si son empreinte a changé (--full force la restauration).
set -euo pipefail
cd "$(dirname "$0")"
start=$(date +%s.%N)
[[ -f snapshot/db.sql.gz ]] || { echo "pas de snapshot : lancer up.sh" >&2; exit 1; }
if [[ "$(docker inspect -f '{{.State.Running}}' sdk-bench-db sdk-bench-passbolt 2>/dev/null | sort -u)" != "true" ]]; then
  docker compose up -d --wait db >/dev/null 2>&1
  docker compose up -d passbolt >/dev/null 2>&1
fi
{
  echo "SET FOREIGN_KEY_CHECKS=0;"
  docker exec sdk-bench-db mariadb -N -upassbolt -ppassbolt-bench passbolt \
    -e "SELECT CONCAT('DROP TABLE IF EXISTS \`', table_name, '\`;') FROM information_schema.tables WHERE table_schema='passbolt';"
  gunzip -c snapshot/db.sql.gz
  echo "SET FOREIGN_KEY_CHECKS=1;"
} | docker exec -i sdk-bench-db mariadb -upassbolt -ppassbolt-bench passbolt
if [[ "${1:-}" == "--full" ]] || ! tar -xOf snapshot/server_gpg.tar gpg/serverkey.asc \
    | cmp -s - <(docker exec sdk-bench-passbolt cat /etc/passbolt/gpg/serverkey.asc); then
  docker exec -i sdk-bench-passbolt tar -C /etc/passbolt -xf - < snapshot/server_gpg.tar
  docker restart sdk-bench-passbolt >/dev/null
fi
docker exec sdk-bench-passbolt su -s /bin/bash -c "/usr/share/php/passbolt/bin/cake cache clear_all" www-data >/dev/null
./wait.sh
printf 'reset en %.1f s\n' "$(echo "$(date +%s.%N) - $start" | bc)"
