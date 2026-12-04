#!/usr/bin/env bash
# Full run: 3 models x 10 tasks x 3 reps for each SDK version, models strictly sequential.
# VERSIONS="after-6" bash run_all.sh runs only the seventh version.
set -u
cd "$(dirname "$0")"
mkdir -p results/full-v2
for m in bench-qwen2.5-coder-3b bench-llama3.2-3b bench-gemma3-4b; do
  for v in ${VERSIONS:-before after after-2 after-3 after-4 after-5 after-6}; do
    uv --directory harness run python run.py --model "$m" --sdk "$v" --tasks all --reps 3 \
      --max-attempts 3 --temperature 0.6 --num-ctx 20480 --max-tokens 2048 \
      --out "../results/full-v2/$m.$v.jsonl" 2>>"results/full-v2/$m.$v.log"
    echo "$(date -Is) done $m $v rc=$?" >> results/full-v2/progress.log
  done
done
uv --directory harness run python report.py ../results/full-v2/*.jsonl --out-dir ../results/full-v2/report
echo "$(date -Is) ALL DONE" >> results/full-v2/progress.log
