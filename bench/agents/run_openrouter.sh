#!/usr/bin/env bash
# Python runs through OpenRouter: 3 hosted models x 10 tasks x 3 reps for each SDK version, each
# model pinned to one provider, without fallback. Needs OPENROUTER_API_KEY in the environment.
#   VERSIONS="after-2" MODELS="meta-llama/llama-3.2-3b-instruct:Parasail" bash run_openrouter.sh
# The 8B models: MODELS="meta-llama/llama-3.1-8b-instruct:DeepInfra mistralai/ministral-8b-2512:Mistral
#   ibm-granite/granite-4.2-8b:CoreWeave" OUT=openrouter-8b bash run_openrouter.sh
# An entry may end with a reasoning setting (default, off, low, medium, high), and a reasoning
# model needs room to think before it answers: MAX_TOKENS=16384 MODELS="z-ai/glm-5.3:Z.AI:low"
# TASK_SET=hard runs tasks/hard.yaml into <model>.<version>.hard.jsonl.
set -u
cd "$(dirname "$0")"
: "${OPENROUTER_API_KEY:?set OPENROUTER_API_KEY}"
export SAB_LLM_API_KEY="$OPENROUTER_API_KEY"
out="$PWD/results/${OUT:-openrouter-v1}"
suffix=""; [ "${TASK_SET:-core}" = hard ] && suffix=".hard"
mkdir -p "$out"
for entry in ${MODELS:-google/gemma-3-4b-it:DeepInfra meta-llama/llama-3.2-3b-instruct:Parasail mistralai/ministral-3b-2512:Mistral}; do
  model="${entry%%:*}"; rest="${entry#*:}"; provider="${rest%%:*}"; name="${model#*/}"
  reasoning=default; [ "$rest" != "$provider" ] && reasoning="${rest#*:}"
  for v in ${VERSIONS:-before after after-2 after-3 after-4 after-5 after-6}; do
    uv --directory harness run python run.py --model "$model" --provider "$provider" --sdk "$v" \
      --tasks all --task-set "${TASK_SET:-core}" --reps 3 --max-attempts 3 --temperature 0.6 --num-ctx 20480 --max-tokens "${MAX_TOKENS:-2048}" \
      --reasoning "$reasoning" \
      --base-url https://openrouter.ai/api/v1 --llm-timeout 300 \
      --out "$out/$name.$v${suffix}.jsonl" 2>>"$out/$name.$v${suffix}.log"
    echo "$(date -Is) done $name $v rc=$?" >> "$out/progress.log"
  done
done
uv --directory harness run python report.py "$out"/*.jsonl --out-dir "$out/report"
echo "$(date -Is) ALL DONE" >> "$out/progress.log"
