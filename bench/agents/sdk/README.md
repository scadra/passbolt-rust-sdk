# sdk/ : the Python bindings under test

| | before | after | after-2 | after-3 | after-4 | after-5 |
|---|---|---|---|---|---|---|
| commit | `e747c12` (2026-11-03, parent of `3bb99cd`, first Python ergonomics commit) | `ac394b7` | `d5de9f9` (after + the fixes of the benchmark, #1 to #7) | `c19fb9e` (after-2 + #9 to #14) | `142b568` (after-3 + #17 to #21) | `552bd55` (after-4 + #24, #25: mistakes to avoid) |
| import | `import passbolt_ffi` (the `passbolt` package does not exist yet: intended) | `import passbolt` | `import passbolt` | `import passbolt` | `import passbolt` | `import passbolt` |
| python | `sdk/before/venv/bin/python` | `sdk/after/venv/bin/python` | `sdk/after-2/venv/bin/python` | `sdk/after-3/venv/bin/python` | `sdk/after-4/venv/bin/python` | `sdk/after-5/venv/bin/python` |
| LLM doc | `sdk/before/context.md` (~5.1k tokens) | `sdk/after/context.md` (~9.7k tokens) | `sdk/after-2/context.md` (~10.0k tokens) | `sdk/after-3/context.md` (~10.7k tokens) | `sdk/after-4/context.md` (~10.7k tokens) | `sdk/after-5/context.md` (~11.2k tokens) |

Details, justification and the API differences: `versions.json` (diff extracted by
`scripts/api_diff.py`, raw output `api-diff.json`). `api.json`, `dist/`, `venv/`, `target/` and
`src/` are not committed: `build.sh` and `introspect.py` regenerate them.

## Rebuild

`build.sh` checks out the commit of `versions.json` as a git worktree of this repository in
`sdk/<v>/src` (ignored) on its first run, then builds the wheel and the venv. Run from `bench/agents/`:

```bash
sdk/scripts/build.sh before   # ~5 min, CARGO_BUILD_JOBS=8 by default
sdk/scripts/build.sh after    # ~10 min
sdk/scripts/build.sh after-2  # ~10 min
sdk/scripts/build.sh after-3  # ~10 min
sdk/scripts/build.sh after-4  # ~10 min
sdk/scripts/build.sh after-5  # ~10 min
for v in before:passbolt_ffi after:passbolt after-2:passbolt after-3:passbolt after-4:passbolt after-5:passbolt; do
  sdk/${v%%:*}/venv/bin/python -I sdk/scripts/introspect.py ${v#*:} \
    --markdown sdk/${v%%:*}/api.md --json sdk/${v%%:*}/api.json
  python3 sdk/scripts/make_context.py ${v%%:*}
done
python3 sdk/scripts/api_diff.py > sdk/api-diff.json
uvx --with tiktoken python -I sdk/scripts/count_tokens.py sdk/before/context.md sdk/after/context.md sdk/after-2/context.md sdk/after-3/context.md sdk/after-4/context.md sdk/after-5/context.md
```

## Smoke tests (need infra/env.json and the server up)

```bash
sdk/before/venv/bin/python -I sdk/scripts/smoke_before.py infra/env.json
sdk/after/venv/bin/python -I sdk/scripts/smoke_after.py infra/env.json
```

Both create a v4 resource and delete it.

## Known differences with the release wheels

- "after" is built without `--features gopenpgp` (no Go here): its engine is OpenPGP.js in
  QuickJS (`passbolt.openpgp_engine()`); "before" uses rPGP, as its release did. Same Python API.
- Local maturin build, not in the manylinux container.
