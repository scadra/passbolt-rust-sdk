#!/usr/bin/env bash
# Start the local LLM runtime (ollama, CPU only) and make sure the benchmark models exist.
# Idempotent: re-running only pulls/creates what is missing.
#   ./up.sh            start + pull + create bench-* models listed in models.json
#   ./up.sh --no-pull  start only
# Stop: docker compose -f models/docker-compose.yml stop   (models stay in the named volume)
set -euo pipefail
cd "$(dirname "$0")"

docker compose up -d
echo -n "waiting for ollama"
until curl -sf http://127.0.0.1:11434/api/version >/dev/null; do echo -n .; sleep 1; done
echo " $(curl -s http://127.0.0.1:11434/api/version)"

[[ "${1:-}" == "--no-pull" ]] && exit 0

# name|base pairs read from models.json (single source of truth)
python3 -I -c '
import json,sys
for m in json.load(open(sys.argv[1]))["models"]:
    print(m["name"] + "|" + m["base"] + "|" + m["digest"])
' models.json | while IFS='|' read -r name base digest; do
  if ! docker exec sdk-bench-ollama ollama show "$base" >/dev/null 2>&1; then
    echo "pull $base"; docker exec sdk-bench-ollama ollama pull "$base"
  fi
  # the registry tag may have moved since models.json was written: refuse silently different weights
  have=$(curl -s http://127.0.0.1:11434/api/tags | python3 -I -c 'import json,sys
b=sys.argv[1]; print(next((t["digest"] for t in json.load(sys.stdin)["models"] if t["name"] in (b, b+":latest")), ""))' "$base")
  if [[ "$have" != "$digest" ]]; then
    echo "ERROR: $base digest $have != models.json $digest" >&2; exit 1
  fi
  # always (re)create the derived model: cheap, and guarantees num_ctx from the Modelfile
  docker cp "modelfiles/$name.Modelfile" "sdk-bench-ollama:/tmp/$name.Modelfile"
  docker exec sdk-bench-ollama ollama create "$name" -f "/tmp/$name.Modelfile" >/dev/null 2>&1
  echo "ok $name ($(docker exec sdk-bench-ollama ollama show "$name" --parameters | grep num_ctx | tr -s ' '))"
done
