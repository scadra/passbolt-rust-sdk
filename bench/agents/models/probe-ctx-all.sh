#!/usr/bin/env bash
# Run probe_ctx.py for each (sdk version, model) when no harness run is active, and count the chat
# requests seen by the server during the window (4 expected; more = foreign client, measurement invalid).
#   ./probe-ctx-all.sh "after before" "bench-qwen2.5-coder-3b bench-llama3.2-3b bench-gemma3-4b"
set -uo pipefail
cd "$(dirname "$0")"
for v in $1; do for m in $2; do
  while pgrep -f 'python run.py' >/dev/null; do sleep 15; done
  s=$(date -u +%H:%M:%S); l=$(cut -d' ' -f1-3 /proc/loadavg)
  python3 -I probe_ctx.py "$m" "$v" --out "probe-results/ctx-$v-$m.json" >/dev/null 2>"probe-results/ctx-$v-$m.err"
  e=$(date -u +%H:%M:%S)
  n=$(docker logs sdk-bench-ollama 2>&1 | grep GIN | grep -E 'chat/completions|/api/chat' | awk -v s="$s" -v e="$e" '$4>s && $4<=e' | wc -l)
  echo "$v $m requests=$n (expect 4) load=$l"
done; done
