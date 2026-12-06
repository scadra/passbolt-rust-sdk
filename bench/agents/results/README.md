# Benchmark results

Raw results of the agent ergonomics benchmark, as the harness wrote them. Nothing here is edited by
hand: error classes are recomputed each time `classify.py` or `report.py` reads the files.

## What is committed

`full-v2/` is a **partial run**, copied on December 5, 2026 while `run_all.sh` was still going
(harness v2, a seed per attempt):

| File | Runs |
|---|---|
| `bench-qwen2.5-coder-3b.before.jsonl.gz` | 30 of 30 |
| `bench-qwen2.5-coder-3b.after.jsonl.gz` | 30 of 30 |
| `bench-llama3.2-3b.before.jsonl.gz` | 27 of 30 |
| `bench-llama3.2-3b.after`, `bench-gemma3-4b.*` | not run yet |

Each `.log` is the progress the harness printed on stderr, and `progress.log` the end of each
(model, version) block.

The JSONL files are gzip-compressed. They hold the full transcripts: the code of every attempt,
its stdout and stderr, and the passwords of the test data set. Compression keeps secret scanners
such as gitleaks from flagging these test values. The transcripts also contain the paths of the
machine they ran on, kept as recorded.

## Regenerate the report

`classify.load_runs` reads `.jsonl` and `.jsonl.gz` files alike, so the report needs no
decompression. From `bench/agents/harness`:

```bash
uv run python report.py ../results/full-v2/*.jsonl.gz --out-dir ../results/full-v2/report
```

It writes `report.md`, `report.csv`, `diff.csv` and `chart.json`. Count the error classes, or
review one of them:

```bash
uv run python classify.py ../results/full-v2/*.jsonl.gz --coarse
uv run python classify.py ../results/full-v2/*.jsonl.gz --dump signature
```

To read a transcript, use `zcat full-v2/<file>.jsonl.gz | jq`.

## What is not committed

- `full/`: the first full run (harness v1), abandoned after 21 runs of `qwen2.5-coder:3b` before. It used the
  same seed for the three attempts of a run, which biased the retries; `full-v2` draws a new seed
  for each attempt.
- `smoke/`: the smoke tests of the harness, before the full run.

## Related

- [`../README.md`](../README.md): how to run the benchmark.
- [Agent ergonomics benchmark](../../../docs/contributing/agent-benchmark.md): method and analysis.
