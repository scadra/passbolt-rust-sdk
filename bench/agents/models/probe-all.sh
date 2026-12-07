#!/usr/bin/env bash
# Run probe.py on each model, only when the server is otherwise idle, and flag any run during which
# a foreign client hit the server (the measurement is then invalid: single slot, model swaps).
#   ./probe-all.sh bench-llama3.2-3b bench-phi4-mini ...
set -uo pipefail
cd "$(dirname "$0")"
mkdir -p probe-results
for m in "$@"; do
  while pgrep -f 'run.py --model' >/dev/null; do sleep 15; done  # harness smoke tests
  start=$(date -u +%H:%M:%S)
  load=$(cut -d' ' -f1-3 /proc/loadavg)
  python3 -I probe.py "$m" --blocks 57 --out "probe-results/$m.json" >/dev/null 2>"probe-results/$m.err"
  rc=$?
  end=$(date -u +%H:%M:%S)
  # probe.py issues exactly 5 /v1/chat/completions + 1 /api/chat
  n=$(docker logs sdk-bench-ollama 2>&1 | grep GIN | grep -E 'chat/completions|/api/chat' \
      | awk -v s="$start" -v e="$end" '$4>s && $4<=e' | wc -l)
  clean=$([ "$n" = 6 ] && echo true || echo false)
  python3 -I - "$m" "$start" "$end" "$load" "$n" "$clean" <<'EOF'
import json,sys
m,s,e,load,n,clean=sys.argv[1:]
p=f"probe-results/{m}.json"
try: d=json.load(open(p))
except Exception: d={"model":m,"error":"probe failed"}
d.update({"window_utc":[s,e],"host_loadavg_at_start":load,"chat_requests_in_window":int(n),"exclusive_use":clean=="true"})
json.dump(d,open(p,"w"),indent=2); open(p,"a").write("\n")
EOF
  echo "$m rc=$rc requests=$n clean=$clean load=$load"
done
