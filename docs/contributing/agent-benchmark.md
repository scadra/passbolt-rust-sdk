---
title: Agent ergonomics benchmark
sidebar_position: 7
---

# Agent ergonomics benchmark

See how well small coding models use the Python SDK, what the November API changes did for them,
and which parts of the API still trip them up.

## At a glance

- **What it measures**: whether a 3 to 4B model, given the Python docs and nothing else, writes a
  script that does a Passbolt task correctly, checked on the server.
- **Why small models**: a large model guesses its way around an ambiguous API. A small one fails
  where the API is unclear, so each failure points at a flaw: a positional boolean, an error that
  does not say what failed, a doc example that misleads.
- **Result**: for `qwen2.5-coder:3b`, first-try success goes from **0 %** to **37 %** between
  `e747c12` and `ac394b7`, and signature errors disappear. `llama3.2:3b` and `gemma3:4b` stay at
  **0 %** on both sides: the API fixes help a model that can code, not one too weak for the task.
  The two error-handling tasks fail everywhere.
- **What to do with it**: the [findings](#findings) list the API defects the runs and the code
  reading point at, each with its file, its state and a proposed fix.

## What is measured

Each run gives a model the Python docs and one task, runs the script it writes against a test
Passbolt server, and checks the server state.

| | |
|---|---|
| Tasks | 10: list all, list favorites, list owned, read a password, create a resource, share with a user (read), share with a group (update), create and share a folder, wrong passphrase, missing resource. |
| Models | `qwen2.5-coder:3b`, `llama3.2:3b`, `gemma3:4b`, Q4_K_M, served by ollama on CPU. |
| SDK versions | **Before**: `e747c12` (November 3, 2026), the raw UniFFI module `passbolt_ffi`. **After**: `ac394b7` (December 4, 2026), the `passbolt` package. |
| Repetitions | 3 per task, model and version: 30 runs per (model, version), 180 planned. `gemma3:4b` after was stopped at 10 runs (about 15 minutes a run on CPU), so 160 ran. |
| Attempts | Up to 3 per run. After a failure, the model gets the exit code, stderr, stdout and, when the script raised nothing, the grader's reason. |
| Sampling | Temperature 0.6, 2,048 output tokens, 20,480-token context. One seed per attempt, derived from the task, the repetition and the attempt, so before and after start from the same draw. |
| Grading | The grader reads the server state through the after SDK: a resource shared with the wrong permission fails even if the output looks right. The two error tasks are graded on the last line and the exit code. |
| Server | Passbolt CE 5.18.0 in Docker, reset before every attempt. A 5xx at login is replayed, never counted. |

The model has no tools: it gets `docs/sdk/python.md`, the Python quick start of
`crates/passbolt-ffi/src/lib.rs` and an API reference introspected from the installed module,
then answers with one script.

### Limits

- **One turn of the loop, not a loop.** The API changes were made in November; the bench was
  built afterwards to measure them. "After" bundles the whole series (186 commits from
  `e747c12`), so the gap belongs to the series, not to one change.
- **Small sample.** 30 runs per (model, version), on 10 shared tasks: the intervals are
  optimistic. Enough to see an API problem all runs hit, not to rank models.
- **Longer context after.** The docs given to the model grow from 5,073 to 9,676 tokens
  (`o200k_base`), 2,251 of them for `AsyncClient`. Token counts are confounded by it.
- **Optimistic final rate.** The grader's reason is a hint no developer gets. It is the same on
  both sides, and the first-try rate does not depend on it.
- **Author bias.** The same person wrote the tasks and the fixes.
- **No MFA.** The test server has no TOTP account: the MFA findings come from reading the code.

## Results

`qwen2.5-coder:3b`, 30 runs per version. Tokens are input plus output as counted by the server,
summed over the attempts of a run.

| Metric | Before (`e747c12`) | After (`ac394b7`) | Difference |
|---|---:|---:|---|
| First-try success | **0 %** (0/30) | **37 %** (11/30) | +37 pts, 95 % CI +18 to +54, Fisher p = 0.0003 |
| Final success (3 attempts) | 3 % (1/30) | 43 % (13/30) | +40 pts, 95 % CI +19 to +58, Fisher p = 0.0004 |
| Mean attempts | 2.97 | 2.20 | |
| Failed runs ending on a signature error | 15/29 | **0/17** | |
| Tokens per run | 18,887 | 23,748 | +26 % |
| Output tokens per run | 1,183 | 713 | |
| Retries that resend the same script | 31/59 | 17/36 | |

All three models, first-try and final success (3 attempts), with tokens per run:

| Model | First try, before | First try, after | Final, before | Final, after | Tokens, before | Tokens, after |
|---|---:|---:|---:|---:|---:|---:|
| `qwen2.5-coder:3b` | 0 % (0/30) | **37 %** (11/30) | 3 % (1/30) | 43 % (13/30) | 18,887 | 23,748 (+26 %) |
| `llama3.2:3b` | 0 % (0/30) | 0 % (0/30) | 3 % (1/30) | 3 % (1/30) | 18,892 | 32,480 (+72 %) |
| `gemma3:4b` | 0 % (0/30) | 0 % (0/10) | 0 % (0/30) | 10 % (1/10) | 24,778 | 42,152 |

Failed attempts by group, all models:

| Group | Before | After |
|---|---:|---:|
| Signature/arguments | **115** (43 %) | **23** (14 %) |
| Misunderstood error | 72 (27 %) | 41 (24 %) |
| Wrong result | 28 (10 %) | 40 (24 %) |
| Nonexistent name | 21 (8 %) | 35 (21 %) |
| Other | 31 (12 %) | 31 (18 %) |
| **Total** | **267** | **170** |

What stands out:

- **Simple tasks flip**: `list_all` and `create_resource` go from 0/3 to 3/3. The hard part was
  the signature: positional `login_with_options`, a resource passed as a JSON string.
- **Error tasks do not move**: `wrong_passphrase` and `not_found` get one success in 32 runs,
  across all models and versions, and that one is an accident (Llama passes the key file path,
  login fails on `Failed to parse PGP key`, and the script maps that text to the marker). The
  errors are as coarse in both versions (see the findings).
- **Weaker models fail before the SDK**: Llama's signature errors only fall from 9 to 6 failed
  runs, and it keeps reading `os.environ["PASSBOLT_KEY_FILE"]` as a file object. Gemma's
  signature errors vanish (11 failed runs before, 0 after), but in 62 % of its after attempts it
  copies the docs into Python comments until it runs out of its 2,048 output tokens (23 % before).
- **The first attempt decides**: even with a fresh seed per attempt, about half the retries
  resend the same script. What the docs make the model write first is what counts.

:::note
The rates come from the `results/full-v2` run (one seed per attempt). An earlier run used one
seed for all the attempts of a run and froze the retries: do not reuse its numbers.
:::

## Findings

Each item names where the defect lives at `ac394b7`, its state, and the fix to make. Evidence is
"run" when the runs show it, "code" when it comes from reading the source.

| # | Finding | State |
|---|---|---|
| 1 | [Positional booleans still documented in Java](#1-positional-booleans-still-documented-in-java) | Fixed in `9c0c394` for the UniFFI languages, in [#7](https://github.com/scadra/passbolt-rust-sdk/pull/7) for Java (`ResourceQuery`, `ResourceViewQuery`, `UserQuery`) |
| 2 | [A missing resource is `Api(404)`, not `NotFound`](#2-a-missing-resource-is-api404-not-notfound) | Fixed in [#1](https://github.com/scadra/passbolt-rust-sdk/pull/1) |
| 3 | [`AuthError::SessionExpired` is never built](#3-autherrorsessionexpired-is-never-built) | Open |
| 4 | [Auth causes differ only by their text](#4-auth-causes-differ-only-by-their-text) | Fixed on WASM (`e9612f9`); a wrong passphrase is `WrongPassphrase` everywhere since [#10](https://github.com/scadra/passbolt-rust-sdk/pull/10); the other causes open for UniFFI |
| 5 | [`Transport` loses the cause](#5-transport-loses-the-cause) | Open |
| 6 | [`validation_errors` is dropped at the FFI boundary](#6-validation_errors-is-dropped-at-the-ffi-boundary) | Fixed in [#2](https://github.com/scadra/passbolt-rust-sdk/pull/2): the message names each invalid field |
| 7 | [`mfa_mode` is a string with two spellings](#7-mfa_mode-is-a-string-with-two-spellings) | Partly fixed in [#4](https://github.com/scadra/passbolt-rust-sdk/pull/4): `MfaMode`, and a warning for an unknown mode; the secret is not carried by the mode yet |
| 8 | [Python doc examples are not checked in CI](#8-python-doc-examples-are-not-checked-in-ci) | Fixed in [#3](https://github.com/scadra/passbolt-rust-sdk/pull/3), with Kotlin, Swift and Ruby; `dotnet.md` open |
| 9 | [The quick start is copied as written](#9-the-quick-start-is-copied-as-written) | Partly fixed in `0420224`; open |
| 10 | [The longer context costs tokens](#10-the-longer-context-costs-tokens) | Open, trade-off |

Two more changes come from the names the agents invented in the `after` runs, not from a finding
above: `Client.login(private_key_file=...)` and a key given as `bytes` ([#5](https://github.com/scadra/passbolt-rust-sdk/pull/5)), for the
`private_key=`, `private_key_path=` and binary reads the agents wrote; and `async with
AsyncClient.login(...)` without `await` ([#6](https://github.com/scadra/passbolt-rust-sdk/pull/6)). The version with these fixes is `after-2` in
`bench/agents/sdk/versions.json`.

The failures of the `after-2` runs led to a third series. Qwen2.5-Coder 3B, the model that
gained most from `after`, did not gain from `after-2`, and its 19 failed runs fell into a few
causes, by the error of their last attempt:

| Cause in the `after-2` runs | Runs | Fix |
|---|---|---|
| `list_resource_views(favorites_only=True)` refused, then `view.favorite` or `view.permission_type` invented | 4 | `list_resource_views` takes `favorites_only` and `owned_by_me` ([#14](https://github.com/scadra/passbolt-rust-sdk/pull/14)) |
| A view listed without `with_secrets`, whose `password` is `None`, printed | 2 | Documented, with an example that reads a password by name ([#14](https://github.com/scadra/passbolt-rust-sdk/pull/14)) |
| No way to tell a wrong passphrase from another login failure | 2 | `WrongPassphraseError` ([#10](https://github.com/scadra/passbolt-rust-sdk/pull/10)) |
| Python mistakes in the `except` blocks: `passbolt` or `sys` not imported | 6 | A table from failure to exception, and a whole script to copy ([#11](https://github.com/scadra/passbolt-rust-sdk/pull/11)) |
| A resource type guessed (`link`, then `password`) | 2 | The error lists the server's types ([#12](https://github.com/scadra/passbolt-rust-sdk/pull/12)) |
| A key path given as the armored key | 2 | A `TypeError` that names `private_key_file` ([#14](https://github.com/scadra/passbolt-rust-sdk/pull/14)) |
| A folder the server refused (400) | 1 | None: the message already names the invalid fields when the server sends them |

Every stderr also began with a `SyntaxWarning` of the generated bindings, sent back to the model
at each attempt ([#9](https://github.com/scadra/passbolt-rust-sdk/pull/9)). The version with these fixes is `after-3`.

`after-3` was run with the four models (`results/openrouter-v1`, Qwen in `results/full-v2`).
Final success out of 30:

| Model | after-2 | after-3 |
|---|---|---|
| Ministral 3B | 22 | 27 |
| Qwen2.5-Coder 3B | 11 | 14 |
| Gemma 3 4B | 12 | 12 |
| Llama 3.2 3B | 0 | 7 |

Two failures of Qwen remain in `after-3`, both new to read:

- `wrong_passphrase`: it now catches `WrongPassphraseError`, but prints `WRONG_PASSPHRASE` on stderr,
  as the error script of the Python page does, where the task wants stdout. The example is
  copied as written; it is not changed to fit the task.
- `share_user_read`: the error of an unknown type lists every type of the server, the v5 ones
  too, and the model then picks `v5-default`, which the server's settings refuse to create. The
  list should hold only the types the settings allow.

The 44 failed `after-3` runs of the four models led to `after-4` (#17 to #21): sharing refuses
a username where an id is expected (ten runs had got a 400 that named no field), the type
errors name only the creatable types, three Python mistakes get errors that name them, the
resources of a list are documented as having no permissions, and the error script prints a
sentence instead of `WRONG_PASSPHRASE`. Final success out of 30:

| Model | after-3 | after-4 |
|---|---|---|
| Ministral 3B | 27 | 30 |
| Qwen2.5-Coder 3B | 14 | 15 |
| Gemma 3 4B | 12 | 15 |
| Llama 3.2 3B | 7 | 4 |

All within the intervals but Ministral's. What it shows:

- The error script was not the cause of the `WRONG_PASSPHRASE` failures. With the token gone
  from the docs, Qwen, Gemma and Llama still print it on stderr: they take it from the task
  and write a failure where failures go. These tasks measure the prompt, not the SDK.
- The new errors are read, and seldom acted on: Gemma and Qwen get "is not a user id ... list
  the users", then pass the email again. A 3B model repeats more than it corrects.
- What fails is now mostly the model's own: a variable used out of its block, a method or
  class made up, a result filtered again. Python errors already name these.

For these sizes, `after-4` is the plateau of what an SDK change can reach.

`after-5` ([#24](https://github.com/scadra/passbolt-rust-sdk/pull/24), [#25](https://github.com/scadra/passbolt-rust-sdk/pull/25)) tries guidance before the first call instead of an
error after it, as the agent skills of Supabase do: `python.md` opens with "Mistakes to avoid",
each trap of the `after-3` and `after-4` runs as a wrong then a right example, and
`tls_skip_verify` reads the text of an environment variable. It ran with the four small models
and with two 8B models (`results/openrouter-8b`). Final success out of 30:

| Model | before | after | after-2 | after-3 | after-4 | after-5 |
|---|---|---|---|---|---|---|
| Ministral 3B | 21 | 19 | 22 | 27 | 30 | 30 |
| Qwen2.5-Coder 3B | 1 | 13 | 11 | 14 | 15 | 17 |
| Gemma 3 4B | 0 | 9 | 12 | 12 | 15 | 15 |
| Llama 3.2 3B | 0 | 0 | 0 | 7 | 4 | 7 |
| Llama 3.1 8B | 5 | 8 | 8 | 10 | 14 | 17 |
| Ministral 8B | 19 | 27 | 27 | 30 | 30 | 28 |

What it shows:

- For the small models, the total moves from 64 to 69 out of 120, and first-try success does
  not move (50 out of 120 for both). Within the intervals: the plateau holds.
- **Llama 3.1 8B gains at every version**, from 5 to 17, and never goes back: from `after-3`
  on, where the small models stall, it still gains 3 or 4 runs a version. The fixes that name
  the mistake and the examples that show it help a model that reads them, and an 8B model reads
  them more than a 3B one.
- Ministral 8B reaches 30 at `after-3`; its 28 at `after-5` is two runs of `list_owned`, within
  the intervals.

Six frontier models then ran the six versions (`results/openrouter-frontier`, 16,384 output
tokens for their reasoning). They pass all 1,080 runs, raw binding included, so final success
tells nothing; first-try success does, from 154 out of 180 on `before` to 180 on `after-4`:

| Model | before | after | after-2 | after-3 | after-4 | after-5 |
|---|---|---|---|---|---|---|
| Claude Sonnet 5.5 | 28 | 30 | 30 | 30 | 30 | 30 |
| Claude Haiku 5.5 | 23 | 27 | 27 | 30 | 30 | 30 |
| GPT-6.1 Terra | 27 | 27 | 30 | 30 | 30 | 30 |
| GPT-6 Luna | 24 | 23 | 24 | 28 | 30 | 30 |
| Kimi K3.1 Pro | 27 | 29 | 30 | 30 | 30 | 30 |
| DeepSeek V4.1 Flash | 25 | 28 | 28 | 30 | 30 | 29 |

Their failed first attempts fall on the traps the small models showed, and each goes with the
fix that targets it:

- `not_found`: 9 of 18 first attempts fail on `after`, all with `except passbolt.NotFoundError`,
  which a 404 did not raise. One is left on `after-2` (#1).
- `wrong_passphrase`: 17 of 18 fail on `before`, where the error text had to be guessed; none
  from `after-3` (`WrongPassphraseError`, #10).
- `list_owned`: 6, 5 and 6 fail on `before` to `after-2`, with exit code 0 and an empty list. 22
  of these 54 first attempts filter on `resource.permissions`, which a list leaves empty. From
  `after-3` (#14), all 54 use `owned_by_me=True`.

A large model recovers on the second attempt; the trap costs it a round trip, not the run. Tokens
per run still grow with the docs: 10,510 to 18,956 for Sonnet from `before` to `after-5`.

The SDK helps in proportion to what the model can take from it. The next runs stay with the
larger models, where the ten tasks no longer tell two versions apart: a hard set of six tasks
([#29](https://github.com/scadra/passbolt-rust-sdk/pull/29)), and `after-6` with an agent skill
for every language ([#27](https://github.com/scadra/passbolt-rust-sdk/pull/27)).

### 1. Positional booleans still documented in Java

- **Where**: `docs/sdk/java.md:148-150` tells you to write `listResources(null, false, false)`
  and `shareResource(id, 7, List.of(userId), List.of())`.
- **Fixed**: `9c0c394` puts `default(...)` on the optional arguments of the UniFFI methods
  (`crates/passbolt-ffi/src/lib.rs:364` for `list_resources`), so Python, Kotlin and Swift can
  name them. Ruby, TypeScript and Go take keywords, an options object or an options struct.
- **Evidence**: run. Before, 35 of 89 qwen attempts contain the quick start's
  `list_resources(None, False, False)` as written; after, no attempt passes a positional boolean.
- **Fix**: give Java a builder for the list and share options, as `NewResourceBuilder` and
  `LoginOptionsBuilder` already do for records, and show it in `docs/sdk/java.md`.

### 2. A missing resource is `Api(404)`, not `NotFound`

- **Where**: `parse_response` (`crates/passbolt-sdk/src/client.rs:565-576`) turns every status
  of 400 or more into `ApiError`. `PassboltError::NotFound` is built only for lookups done in the
  SDK (`client.rs:1232`, `client.rs:1525`, `resource/share.rs:239`).
- **Misleading doc**: `docs/sdk/api.md:2137-2146`, "Handle a missing resource", catches
  `passbolt.NotFoundError` around `get_resource_view`, which never raises it for a missing ID.
- **Evidence**: run and code. `not_found` stays at 0/3 for every model, on both sides. The after
  docs name `NotFoundError` and agents follow them: 9 after attempts catch it, against 4 that
  check `status == 404` (before, with only `Api` in the docs: 18 checks of 404, 3 of `NotFound`).
- **Fix**: map a 404 on a single-entity request (`get_resource` and its siblings) to `NotFound`,
  keeping `Api` for the rest; update `an_api_error_keeps_its_status`
  (`crates/passbolt-ffi/tests/session.rs:385`) to match. Until then, fix the example in
  `docs/sdk/api.md` to test `error.status == 404`.

### 3. `AuthError::SessionExpired` is never built

- **Where**: the variant is declared at `crates/passbolt-sdk/src/error.rs:53-54`, but no code
  constructs it: it appears only in tests and in the WASM mapping
  (`crates/passbolt-wasm/src/lib.rs:67`). A 401 goes through `parse_response` and comes out as
  `ApiError` with `status == 401`.
- **Evidence**: code. A caller who catches `AuthError`, or `SESSION_EXPIRED` in TypeScript,
  never sees an expired session.
- **Fix**: emit `AuthError::SessionExpired` on a 401 after login, in `parse_response`, and test
  it at the FFI and WASM levels.

### 4. Auth causes differ only by their text

- **Where**: the core has 8 `AuthError` variants (`crates/passbolt-sdk/src/error.rs:34-61`); the
  FFI flattens them into `Auth { reason: String }` with `auth_error.to_string()`
  (`crates/passbolt-ffi/src/error.rs:21` and `:51-53`). A wrong passphrase is a `LoginFailed`
  whose text starts with `Failed to decrypt server challenge` (`crates/passbolt-sdk/src/auth.rs:91`),
  like a rejected user or a missing CSRF token.
- **Fixed on WASM**: `e9612f9` gives each JavaScript error a `code` from the exact variant
  (`crates/passbolt-wasm/src/lib.rs:56`).
- **Evidence**: run and code. `wrong_passphrase` stays at 0/3; to tell the causes apart, Python
  code has to match on the message, whose inner part depends on the OpenPGP engine.
- **Fix**: add a `kind` to the FFI `Auth` variant, a `uniffi::Enum` mirroring the core variants,
  and give the wrong passphrase its own variant instead of a `LoginFailed` text.

### 5. `Transport` loses the cause

- **Where**: `crates/passbolt-sdk/src/platform/native.rs:145` formats the `reqwest` error with
  `{error}`, whose `Display` leaves out the source chain. A certificate rejection reads
  `error sending request for url (...)`, with nothing about TLS. `TransportError::Timeout`
  (`crates/passbolt-sdk/src/error.rs:28`) is never built either: a timeout is a `Network` error.
- **Evidence**: run. 40 before attempts, across the three models, fail on that message after
  forgetting to turn off TLS checks against the self-signed test server, with no hint that TLS is
  the cause. Gemma gets it 17 times and never adds the option. Qwen, once, blames the URL.
- **Fix**: append the `source()` chain to the message, and build `Timeout` when
  `error.is_timeout()`; a `Tls` or `Connect` variant would let callers branch without parsing.

### 6. `validation_errors` is dropped at the FFI boundary

- **Where**: the core keeps the server's field errors in `ApiError.validation_errors`
  (`crates/passbolt-sdk/src/error.rs:89`); the FFI mapping discards them with `..`
  (`crates/passbolt-ffi/src/error.rs:57-62`).
- **Evidence**: run. Qwen gets `Could not validate resource data` or `Could not validate folder
  data` in 5 before and 8 after attempts, without the field at fault (an email passed where a
  user ID goes, for instance).
- **Fix**: carry them as `validation_errors: Option<String>` (the JSON) on the FFI `Api`
  variant, and print the field names in the error text.

### 7. `mfa_mode` is a string with two spellings

- **Where**: `SdkConfig.mfa_mode` is a `String` documented by a comment
  (`crates/passbolt-sdk/src/config.rs:27-28`). The CLI accepts `noninteractive-totp` and
  `non-interactive-totp` (`crates/passbolt-cli/src/util/session.rs:53-54`) and treats any other
  value as no MFA (`session.rs:62`), pinned by `an_unknown_mfa_mode_is_none_as_for_go_passbolt_cli`
  (`crates/passbolt-cli/tests/cli_test.rs:453`). `docs/sdk/rust.md:97` gives one spelling,
  `docs/cli/configuration.md:39` the other. The core never reads the field: only the MFA
  provider passed to login decides.
- **Evidence**: code; no task covers MFA, and the Python binding derives the mode from
  `mfa_totp_token` (`crates/passbolt-ffi/src/lib.rs:152`), so agents never spell it.
- **Fix**: an `MfaMode` enum carrying the TOTP data, parsed with `FromStr` that accepts both
  spellings and rejects the rest; in the CLI, keep the go-passbolt-cli behavior but warn when the
  config loads.

### 8. Python doc examples are not checked in CI

- **Where**: `.github/workflows/sdk.yml` compiles the examples of `docs/sdk/javascript.md` and the
  npm README (lines 354-356), `docs/sdk/java.md` (line 421) and `docs/sdk/go.md` (line 541).
  Nothing checks `docs/sdk/python.md` or the quick start of `crates/passbolt-ffi/src/lib.rs`, the
  two pages the agent reads.
- **Evidence**: code and history. The quick start imported `passbolt_ffi` for two days after the
  module was renamed (`3bb99cd`, fixed by `0420224`).
- **Fix**: extract the `python` blocks as `doc-examples.mjs` does, then compile them and check
  every `passbolt.*` name and keyword against the installed wheel.

### 9. The quick start is copied as written

- **Where**: the quick start (`crates/passbolt-ffi/src/lib.rs:22-28`) and the first example of
  `docs/sdk/python.md:34-37`. The second calls `list_resource_views("github")`, the search passed
  by position.
- **Fixed**: `0420224` replaced `list_resources(None, False, False)` with `import passbolt` and a
  `with` block.
- **Evidence**: run. Before, 35 of 89 attempts reproduce the old quick start call; after, 28 of
  66 open the session with `with passbolt.Client.login`, as the new one does.
- **Fix**: show the named form in both places, `list_resource_views(search="github")`, and one
  filter by keyword, `list_resources(owned_by_me=True)`, since the first example is the one
  copied.

### 10. The longer context costs tokens

- **Where**: the after docs given to the agent are 1.9 times larger (9,676 tokens against 5,073):
  `docs/sdk/python.md` grew from 81 to 190 lines, and `AsyncClient` repeats every method of
  `Client` as a coroutine (2,251 tokens).
- **Evidence**: run. A qwen run costs 26 % more tokens after, although it writes fewer (713
  output tokens against 1,183); a llama run costs 72 % more. Gemma hits its output cap in 62 % of
  after attempts, mostly by copying the docs as comments.
- **Fix**: describe `AsyncClient` by its difference from `Client` (same methods, awaited) instead
  of repeating each signature in agent-facing references, and keep `docs/sdk/python.md` to what a
  first script needs.

## Reproduce the measure

The harness, the tasks, the graders and the reference solutions are described in
[`bench/agents/README.md`](https://github.com/scadra/passbolt-rust-sdk/blob/master/bench/agents/README.md).
You need Docker, `uv`, `cargo` and about 5 GB of free RAM; no GPU.

:::caution
Models run one after the other, on CPU: a full run of 180 runs takes hours (the 160 that ran here took about 11 hours of compute, 5.4 of them for `gemma3:4b`). The raw JSONL files
are the reference, since ollama does not return the same output with a cold and a warm cache.
:::

## Related

- [Benchmark](../security/benchmark.md): the speed of the OpenPGP engines, unrelated to agents.
- [Python SDK](../sdk/python.md): the page the agent reads.
- [Bindings and CI](bindings-and-ci.md): how the bindings and their doc examples are built and checked.
- [Writing the docs](docs-style.md): the rules for examples an agent will copy.
