# Agent ergonomics benchmark

Measure whether small local LLMs can use the Python SDK, before and after the November 2026
ergonomics changes, by running the scripts they write against a real Passbolt server.

On the run committed here, `qwen2.5-coder:3b` solves **0 of 30** runs on the first try with
the old binding (`e747c12`) and **11 of 30** with the current one (`ac394b7`); `llama3.2:3b` and
`gemma3:4b` solve none on either side. Method, full results
and the API defects they point at: [Agent ergonomics benchmark](../../docs/contributing/agent-benchmark.md).

## What it does

- Each run gives a model the Python docs of one SDK version (`sdk/<v>/context.md`) and one task
  (`tasks/tasks.yaml`), runs the script it writes, and grades the server state.
- A failed script gets its stderr back, for up to 3 attempts.
- 10 tasks, 2 SDK versions, 3 models, 3 repetitions: 180 runs.
- Everything runs on CPU, with models served by ollama in Docker. No API key, no GPU.

## Prerequisites

- Docker with Compose v2.
- [uv](https://docs.astral.sh/uv/), Python 3.10 or later, `git`, `gpg`.
- Rust (`cargo`), to build the two Python wheels and the `passbolt` CLI that seeds the server.
- About 5 GB of free RAM: the ollama container is capped at 4.5 GB, Passbolt and MariaDB at 1 GB.
- About 15 GB of disk: 6.5 GB of model weights, 7 GB of Cargo build directories.

## 1. Build the two SDK versions

```bash
cd bench/agents
sdk/scripts/build.sh before
sdk/scripts/build.sh after
```

Each build checks out its commit of `sdk/versions.json` as a git worktree in `sdk/<v>/src`, builds
the wheel with maturin and installs it in `sdk/<v>/venv`. It takes about 5 minutes for `before`
and 10 for `after`.

## 2. Start the test server

```bash
infra/up.sh
```

The first start generates the test keys of ada, betty and carol in `infra/keys/`, builds the
`passbolt` CLI of this repository into `.target/`, registers the users, seeds the data and saves
a snapshot. Later starts only start the containers. The server listens on
`https://127.0.0.1:9443`.

`infra/keys/`, `infra/snapshot/` and `infra/env.json` hold the test keys, their passphrases and the
seeded secrets. Git ignores them: never commit them. Set `BENCH_PASSPHRASE_ADA`,
`BENCH_PASSPHRASE_BETTY` or `BENCH_PASSPHRASE_CAROL` before the first start to choose a passphrase;
otherwise it is random, and `infra/keys/passphrases.json` keeps it.

## 3. Start the models

```bash
models/up.sh
```

This pulls the three models (about 6.5 GB) and creates the `bench-*` variants with a 20,480-token
context. Nothing else should call ollama (`127.0.0.1:11434`) during a run.

## 4. Check the tasks and the harness

```bash
python3 tasks/run_references.py --out /tmp/references.jsonl
(cd harness && uv run pytest -q)
```

The reference solutions should pass 20 of 20. The harness tests need neither the server nor ollama.

## 5. Run the benchmark

```bash
./run_all.sh
```

It runs every model on both versions, one after the other, and writes one JSONL file per
(model, version) in `results/full-v2/`, then the report in `results/full-v2/report/`. Running it
again resumes where it stopped. To regenerate the report alone, see
[`results/README.md`](results/README.md).

The run is long. On a 32-thread CPU shared with other work, `qwen2.5-coder:3b` took 1 h 20 for
`before` and 1 h for `after`, and `llama3.2:3b` about 2 h 40 for `before`. Plan a full day for the
three models.

## 6. Stop everything

```bash
infra/down.sh
docker compose -f models/docker-compose.yml stop
```

`infra/down.sh --purge` also deletes the volumes, the snapshot and `env.json`. To start over with
new keys, empty `infra/keys/` after the purge.

## Structure

| Path | Content |
|---|---|
| `infra/` | Passbolt CE in Docker, test keys (`gen_keys.sh`), seed data, snapshot and 4-second reset. |
| `models/` | ollama in Docker, Modelfiles, retained models (`models.json`) and their measurements (`probe-results/`). |
| `sdk/` | Build scripts of the two bindings, their `context.md` (what the model reads), `api.md`, the API diff and the commits (`versions.json`). |
| `tasks/` | The 10 tasks, their graders (`check.py`), reference solutions and unit tests. |
| `harness/` | Agent loop (`run.py`), error classes (`classify.py`), statistics and report (`report.py`), tests. |
| `results/` | Raw results of the runs, compressed. |
| `run_all.sh` | The full run. |

The component READMEs (`infra/`, `models/`, `harness/`) are in French, the language the benchmark
was written in.

## Related

- [Agent ergonomics benchmark](../../docs/contributing/agent-benchmark.md): method, results, findings.
- [Python SDK](../../docs/sdk/python.md): the documentation the models read, at `ac394b7`.
- [`results/README.md`](results/README.md): what the committed results contain.
