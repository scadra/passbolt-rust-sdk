#!/usr/bin/env bash
# Attend que Passbolt réponde (healthcheck HTTP), 180 s maximum.
set -euo pipefail
for _ in $(seq 1 180); do
  if [[ "$(curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:9443/healthcheck/status.json)" == 200 ]]; then
    exit 0
  fi
  sleep 1
done
echo "Passbolt ne répond pas" >&2
docker logs --tail 30 sdk-bench-passbolt >&2
exit 1
