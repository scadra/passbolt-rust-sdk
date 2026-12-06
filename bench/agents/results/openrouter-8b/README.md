# openrouter-8b: Python, two 8B models, six SDK versions

`run_openrouter.sh` with `OUT=openrouter-8b`, on 2026-12-08: 2 models x 10 tasks x 3 reps for each
of `before` to `after-5`, 3 attempts at most, temperature 0.6, 2048 output tokens. Same tasks,
server, prompt and graders as `openrouter-v1`: only the size of the models changes.

| Model | Provider (pinned, no fallback) |
|---|---|
| `meta-llama/llama-3.1-8b-instruct` | DeepInfra |
| `mistralai/ministral-8b-2512` | Mistral |

Final success, 3 attempts at most:

| Model | before | after | after-2 | after-3 | after-4 | after-5 |
|---|---|---|---|---|---|---|
| Llama 3.1 8B | 5/30 | 8/30 | 8/30 | 10/30 | 14/30 | 17/30 |
| Ministral 8B | 19/30 | 27/30 | 27/30 | 30/30 | 30/30 | 28/30 |

Details, intervals and tests: `report/report.md`.

Granite 4.2 8B (CoreWeave) was the third model. It reasons before it answers, and its 2048 output
tokens went to the reasoning: an empty reply on every attempt of its first 21 runs, a limit of
the harness and not a result. Those runs are not kept. Its run with 16k output tokens (#28) did
not happen: the account ran out of credit (HTTP 402) before Granite's first answer.
