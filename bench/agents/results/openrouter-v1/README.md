# openrouter-v1: Python, three hosted models, six SDK versions

`run_openrouter.sh`, on 2026-12-07: 3 models x 10 tasks x 3 reps for each of `before`, `after`,
`after-2`, `after-3` (2026-12-07), `after-4` and `after-5` (2026-12-08), 3 attempts at most, temperature 0.6, 2048 output tokens. Same tasks,
server, prompt and graders as `full-v2`; the model runs on OpenRouter instead of the local CPU.

| Model | Provider (pinned, no fallback) |
|---|---|
| `google/gemma-3-4b-it` | DeepInfra (bf16) |
| `meta-llama/llama-3.2-3b-instruct` | Parasail |
| `mistralai/ministral-3b-2512` | Mistral |

Every attempt records the provider that answered. Qwen2.5-Coder 3B has no small dense version on
OpenRouter: it ran locally, as in `full-v2`, and its `after-2` to `after-5` runs are in
`../full-v2`.

Final success, 3 attempts at most:

| Model | before | after | after-2 | after-3 | after-4 | after-5 |
|---|---|---|---|---|---|---|
| Gemma 3 4B | 0/30 | 9/30 | 12/30 | 12/30 | 15/30 | 15/30 |
| Llama 3.2 3B | 0/30 | 0/30 | 0/30 | 7/30 | 4/30 | 7/30 |
| Ministral 3B | 21/30 | 19/30 | 22/30 | 27/30 | 30/30 | 30/30 |
| Qwen2.5-Coder 3B (local) | 1/30 | 13/30 | 11/30 | 14/30 | 15/30 | 17/30 |

The 8B models are in `../openrouter-8b`. Details, intervals and tests: `report/report.md`.

Not comparable as such with `full-v2`: the hosted Gemma is bf16, the local one quantized. A 429 of
Parasail stopped some Llama runs; `run.py` resumed them, and since then replays a 429.
