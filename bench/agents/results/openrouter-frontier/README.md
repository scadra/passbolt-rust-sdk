# openrouter-frontier: Python, six frontier models, six SDK versions

`run_openrouter.sh` with `OUT=openrouter-frontier` and `MAX_TOKENS=16384`, on 2026-12-08, harness
version 3 (#28): 10 tasks x 3 reps for each of `before` to `after-5`, 3 attempts at most,
temperature 0.6, each provider's default reasoning effort. Same tasks, server, prompt and graders
as `openrouter-v1` and `openrouter-8b`. These models reason before they answer, hence 16,384
output tokens instead of 2,048.

| Model | Provider (pinned, no fallback) |
|---|---|
| `anthropic/claude-sonnet-5.5` | Anthropic |
| `anthropic/claude-haiku-5.5` | Anthropic |
| `openai/gpt-6.1-terra` | OpenAI |
| `openai/gpt-6-luna` | OpenAI |
| `moonshotai/kimi-k3.1-pro` | `moonshotai/mxfp4` |
| `deepseek/deepseek-v4.1-flash` | DeepInfra |

Every run of the six models passes, on every version. First-try success out of 30:

| Model | before | after | after-2 | after-3 | after-4 | after-5 |
|---|---|---|---|---|---|---|
| Claude Sonnet 5.5 | 28 | 30 | 30 | 30 | 30 | 30 |
| Claude Haiku 5.5 | 23 | 27 | 27 | 30 | 30 | 30 |
| GPT-6.1 Terra | 27 | 27 | 30 | 30 | 30 | 30 |
| GPT-6 Luna | 24 | 23 | 24 | 28 | 30 | 30 |
| Kimi K3.1 Pro | 27 | 29 | 30 | 30 | 30 | 30 |
| DeepSeek V4.1 Flash | 25 | 28 | 28 | 30 | 30 | 29 |
| Total out of 180 | 154 | 164 | 169 | 178 | 180 | 179 |

Details, intervals and tokens: `report/report.md`, built from the six models above. The `cost`
field of each record is OpenRouter's `usage.cost`: 12.23 USD for the 1,080 runs, 6.95 of it for
Sonnet. Provider caching and prices make it a poor comparison across versions; tokens are the
comparable measure.

`glm-5.3` (Z.AI) and `qwen3.8-flash` (Alibaba) were part of the run and stopped when the
account ran out of credit (HTTP 402): GLM has `before` and 17 runs of `after`, Qwen `before` to
`after-2` and 24 runs of `after-3`. Their files are kept as they are, and left out of the report.
