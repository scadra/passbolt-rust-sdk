#!/usr/bin/env bash
# Python runs through OpenRouter: 3 hosted models x 10 tasks x 3 reps for each SDK version, each
# model pinned to one provider, without fallback. Needs OPENROUTER_API_KEY in the environment.
#   VERSIONS="after-2" MODELS="meta-llama/llama-3.2-3b-instruct:Parasail" bash run_openrouter.sh
# The 8B models: MODELS="meta-llama/llama-3.1-8b-instruct:DeepInfra mistralai/ministral-8b-2512:Mistral
#   ibm-granite/granite-4.2-8b:CoreWeave" OUT=openrouter-8b bash run_openrouter.sh
set -u
cd "$(dirname "$0")"
: "${OPENROUTER_API_KEY:?set OPENROUTER_API_KEY}"
export SAB_LLM_API_KEY="$OPENROUTER_API_KEY"
out="$PWD/results/${OUT:-openrouter-v1}"
mkdir -p "$out"
for entry in ${MODELS:-google/gemma-3-4b-it:DeepInfra meta-llama/llama-3.2-3b-instruct:Parasail mistralai/ministral-3b-2512:Mistral}; do
  model="${entry%%:*}"; provider="${entry#*:}"; name="${model#*/}"
  for v in ${VERSIONS:-before after after-2 after-3 after-4 after-5}; do
    uv --directory harness run python run.py --model "$model" --provider "$provider" --sdk "$v" \
      --tasks all --reps 3 --max-attempts 3 --temperature 0.6 --num-ctx 20480 --max-tokens 2048 \
      --base-url https://openrouter.ai/api/v1 --llm-timeout 300 \
      --out "$out/$name.$v.jsonl" 2>>"$out/$name.$v.log"
    echo "$(date -Is) done $name $v rc=$?" >> "$out/progress.log"
  done
done
uv --directory harness run python report.py "$out"/*.jsonl --out-dir "$out/report"
echo "$(date -Is) ALL DONE" >> "$out/progress.log"
