"""Agent loop of sdk-agent-bench.

For every (task, rep) of the selected tasks, against one model and one SDK version:
reset the Passbolt server, ask the model for a Python script, run it in the venv of
the SDK version, judge it with tasks/check.py, feed the failure back, up to
--max-attempts. One JSONL line per run is appended to --out. See README.md.
"""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import fcntl
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import httpx
import yaml

from classify import classify_attempt, final_exception, is_infra_failure

HARNESS_VERSION = "3"
LLM_RETRIES = 3
LLM_RETRY_DELAY_S = 15
RATE_LIMIT_RETRIES = 8
RATE_LIMIT_MAX_DELAY_S = 120
RESET_RETRIES = 2
HARNESS_DIR = Path(__file__).resolve().parent
DEFAULT_ROOT = HARNESS_DIR.parent

SYSTEM_PROMPT = """You are a Python developer. You write one complete, self-contained Python 3 script that performs the task you are given, using only the Python standard library and the Passbolt Python SDK documented below (import it under the module name the documentation gives).

Answer with exactly one fenced code block starting with ```python and nothing else. The script is run as is; print exactly what the task asks for on standard output. If the script fails, you will receive the error and must answer with the full corrected script, again in a single ```python block."""

STDERR_FEEDBACK_CHARS = 3000
STDOUT_FEEDBACK_CHARS = 1000
STORED_OUTPUT_CHARS = 20000

_FENCE = re.compile(r"```[ \t]*(?P<lang>[\w+-]*)[^\n]*\n(?P<body>.*?)(?:```|\Z)", re.DOTALL)
_THINK = re.compile(r"<think>.*?</think>", re.DOTALL | re.IGNORECASE)


def log(message: str) -> None:
    """Print a timestamped progress line on stderr.

    @param message Text to print.
    """
    print(f"[{dt.datetime.now().strftime('%H:%M:%S')}] {message}", file=sys.stderr, flush=True)


def seed_for(task_id: str, rep: int) -> int:
    """Deterministic seed shared by every model and SDK version for one (task, rep).

    @param task_id Task identifier.
    @param rep Repetition index.
    @returns A 31-bit non-negative integer.
    """
    digest = hashlib.sha256(f"{task_id}:{rep}".encode()).digest()
    return int.from_bytes(digest[:4], "big") & 0x7FFFFFFF


def extract_code(reply: str) -> tuple[str | None, str]:
    """Extract the Python script from a model reply.

    Reasoning blocks (<think>...</think>) are dropped first. Fenced blocks tagged
    python/py/python3 are preferred; an untagged block is accepted as a fallback;
    an unterminated last block (reply cut by max_tokens) is accepted too. With
    several candidate blocks, the longest one is kept.

    @param reply Raw assistant message.
    @returns (code or None, extraction method label).
    """
    text = _THINK.sub("", reply or "")
    blocks = [(m.group("lang").lower(), m.group("body")) for m in _FENCE.finditer(text)]
    tagged = [body for lang, body in blocks if lang in ("python", "py", "python3")]
    untagged = [body for lang, body in blocks if lang == ""]
    if tagged:
        method = "python_block" if len(tagged) == 1 else "longest_of_python_blocks"
        code = max(tagged, key=len)
    elif untagged:
        method, code = "untagged_block", max(untagged, key=len)
    else:
        return None, "no_block"
    code = code.strip("\n")
    if not code.strip():
        return None, "empty_block"
    return code + "\n", method


def truncate(text: str, limit: int, keep: str = "tail") -> str:
    """Shorten text to at most limit characters, keeping its head or tail.

    @param text Text to shorten.
    @param limit Maximum length.
    @param keep "tail" or "head".
    @returns The possibly shortened text with a marker.
    """
    if text is None or len(text) <= limit:
        return text
    if keep == "tail":
        return f"[... {len(text) - limit} characters cut ...]\n" + text[-limit:]
    return text[:limit] + f"\n[... {len(text) - limit} characters cut ...]"


def rate_limit_delay(retry_after: str | None, attempt: int) -> int:
    """Seconds to wait before replaying a rate-limited request.

    @param retry_after The Retry-After header, in seconds, if the provider sent one.
    @param attempt Rank of this replay, from 1.
    @returns Retry-After when it is a number, else 5 s doubled at each replay, capped.
    """
    if retry_after and retry_after.strip().isdigit():
        return min(int(retry_after), RATE_LIMIT_MAX_DELAY_S)
    return min(5 * 2 ** (attempt - 1), RATE_LIMIT_MAX_DELAY_S)


class LLMClient:
    """Minimal chat client for an OpenAI-compatible endpoint (or ollama native API)."""

    def __init__(self, base_url: str, api: str, timeout: float, provider: str | None = None,
                 reasoning: str = "default") -> None:
        """Create the client.

        @param base_url Endpoint, e.g. http://localhost:11434/v1.
        @param api "openai" (/chat/completions) or "ollama" (/api/chat, honours num_ctx).
        @param timeout Request timeout in seconds.
        @param provider OpenRouter provider to pin, without fallback; None lets OpenRouter route.
        @param reasoning "default" sends nothing (the model as served), "off" disables reasoning,
            "low", "medium" or "high" set its effort.
        """
        self.provider = provider
        self.reasoning = reasoning
        self.base_url = base_url.rstrip("/")
        self.api = api
        # A hosted endpoint (OpenRouter) needs a key; it is read from the environment, never logged.
        key = os.environ.get("SAB_LLM_API_KEY")
        headers = {"Authorization": f"Bearer {key}"} if key else {}
        self.http = httpx.Client(timeout=timeout, headers=headers)

    def post(self, url: str, body: dict) -> httpx.Response:
        """POST to the LLM server, replaying the same request after a 5xx or a 429.

        A 5xx means the server lost the model runner (killed for memory, then reloaded),
        not a model answer: the identical request is sent again, up to LLM_RETRIES times.
        A 429 means a hosted provider is rate limiting: the request is replayed up to
        RATE_LIMIT_RETRIES times, after Retry-After or an exponential backoff.

        @param url Endpoint URL.
        @param body JSON body.
        @returns The successful response.
        @throws httpx.HTTPError When the failure persists or is not retryable.
        """
        server_errors = 0
        rate_limits = 0
        while True:
            response = self.http.post(url, json=body)
            if response.status_code == 429 and rate_limits < RATE_LIMIT_RETRIES:
                rate_limits += 1
                delay = rate_limit_delay(response.headers.get("retry-after"), rate_limits)
                log(f"  LLM rate limited (429), replaying the request in {delay}s")
                time.sleep(delay)
                continue
            if response.status_code >= 500 and server_errors < LLM_RETRIES:
                server_errors += 1
                log(f"  LLM server {response.status_code}, replaying the request in {LLM_RETRY_DELAY_S}s")
                time.sleep(LLM_RETRY_DELAY_S)
                continue
            response.raise_for_status()
            return response

    def chat(self, model: str, messages: list[dict], temperature: float, seed: int,
             max_tokens: int, num_ctx: int) -> dict:
        """Send one chat completion request.

        @param model Model tag.
        @param messages Chat messages.
        @param temperature Sampling temperature.
        @param seed Sampling seed.
        @param max_tokens Completion budget.
        @param num_ctx Context window requested from the server.
        @returns {"content", "prompt_tokens", "completion_tokens", "reasoning_tokens", "cost",
            "finish_reason", "provider"}.
        @throws httpx.HTTPError On transport or HTTP failure.
        """
        if self.api == "ollama":
            root = self.base_url[:-3] if self.base_url.endswith("/v1") else self.base_url
            body = {
                "model": model, "messages": messages, "stream": False,
                "options": {"temperature": temperature, "seed": seed,
                            "num_predict": max_tokens, "num_ctx": num_ctx},
            }
            response = self.post(f"{root}/api/chat", body)
            data = response.json()
            return {
                "content": data["message"]["content"],
                "prompt_tokens": data.get("prompt_eval_count"),
                "completion_tokens": data.get("eval_count"),
                "reasoning_tokens": None, "cost": None,
                "finish_reason": data.get("done_reason"),
                "provider": "ollama",
            }
        body = {
            "model": model, "messages": messages, "temperature": temperature,
            "seed": seed, "max_tokens": max_tokens, "stream": False,
            "options": {"num_ctx": num_ctx},
        }
        if self.provider:
            body["provider"] = {"order": [self.provider], "allow_fallbacks": False}
        # A reasoning model spends its completion budget thinking before it answers: the reasoning
        # is kept out of the reply (exclude), but its tokens are counted in completion_tokens.
        if self.reasoning == "off":
            body["reasoning"] = {"enabled": False}
        elif self.reasoning != "default":
            body["reasoning"] = {"effort": self.reasoning, "exclude": True}
        response = self.post(f"{self.base_url}/chat/completions", body)
        data = response.json()
        usage = data.get("usage") or {}
        choice = data["choices"][0]
        return {
            "content": choice["message"].get("content") or "",
            "prompt_tokens": usage.get("prompt_tokens"),
            "completion_tokens": usage.get("completion_tokens"),
            "reasoning_tokens": (usage.get("completion_tokens_details") or {}).get("reasoning_tokens"),
            "cost": usage.get("cost"),
            "finish_reason": choice.get("finish_reason"),
            # OpenRouter names the provider that served the request: the same model may run on
            # different hardware and quantizations from one request to the next.
            "provider": data.get("provider"),
        }


TASK_FILES = {"core": "tasks.yaml", "hard": "hard.yaml"}


def load_tasks(root: Path, task_set: str = "core") -> list[dict]:
    """Load tasks/tasks.yaml, or tasks/hard.yaml for the hard set (a list, or a mapping with a
    "tasks" list).

    @param root Benchmark root.
    @param task_set "core" (the ten tasks every version ran) or "hard".
    @returns Task dicts, each with at least "id" and "prompt".
    @throws ValueError If a task has no id or statement.
    """
    data = yaml.safe_load((root / "tasks" / TASK_FILES[task_set]).read_text(encoding="utf-8"))
    tasks = data["tasks"] if isinstance(data, dict) else data
    out = []
    for task in tasks:
        statement = next((task[k] for k in ("prompt", "statement", "description", "instruction") if k in task), None)
        if "id" not in task or not statement:
            raise ValueError(f"task without id or statement: {task}")
        out.append({**task, "prompt": str(statement).strip()})
    return out


_DROPPED_ENV = {"PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "PYTHONSAFEPATH", "VIRTUAL_ENV", "UV_PROJECT_ENVIRONMENT"}


def script_env(env_json: dict, task: dict, infra_dir: Path,
               task_vars: dict[str, str] | None) -> dict[str, str]:
    """Build the environment of the generated script.

    The base is os.environ (tasks/README.md contract) minus the variables that
    would hijack the venv interpreter (PYTHONPATH, PYTHONHOME, VIRTUAL_ENV...). The task variables come from tasks/check.py:task_env when it
    exists (task_vars); otherwise a fallback PASSBOLT_* set is built from the
    task's "user" field ("ada" by default) and its literal "env" mapping.

    @param env_json Content of infra/env.json.
    @param task Task dict.
    @param infra_dir infra/ directory (relative key paths are resolved from it).
    @param task_vars Variables resolved by check.task_env, or None.
    @returns Environment variables.
    """
    base = {k: v for k, v in os.environ.items() if k not in _DROPPED_ENV}
    base.update(PYTHONDONTWRITEBYTECODE="1", PYTHONUNBUFFERED="1")
    if task_vars is not None:
        return {**base, **task_vars}
    user_name = task.get("user") or task.get("as_user") or "ada"
    user = env_json["users"][user_name]
    key_path = Path(user["private_key_path"])
    if not key_path.is_absolute():
        key_path = (infra_dir / key_path).resolve()
    tls_skip = env_json.get("tls_skip_verify", False)
    env = {
        **base,
        "PASSBOLT_SERVER_URL": str(env_json["server_url"]),
        "PASSBOLT_USER_ID": str(user.get("user_id", "")),
        "PASSBOLT_PRIVATE_KEY_PATH": str(key_path),
        "PASSBOLT_PRIVATE_KEY": key_path.read_text(encoding="utf-8") if key_path.exists() else "",
        "PASSBOLT_PASSPHRASE": str(user.get("passphrase", "")),
        "PASSBOLT_TLS_SKIP_VERIFY": "1" if tls_skip in (True, "1", "true", "True", 1) else "0",
    }
    for name, value in (task.get("env") or {}).items():
        env[str(name)] = str(value)
    return env


def execute(python: Path, code: str, env: dict[str, str], timeout: float) -> dict:
    """Run a script in a fresh temporary directory with a timeout.

    The script runs in its own process group, killed as a whole on timeout.

    @param python Interpreter of the SDK venv.
    @param code Script source.
    @param env Environment variables.
    @param timeout Seconds before the process group is killed.
    @returns {"exit_code", "timed_out", "stdout", "stderr", "exec_s"}.
    """
    with tempfile.TemporaryDirectory(prefix="sab-run-") as tmp:
        script = Path(tmp) / "solution.py"
        script.write_text(code, encoding="utf-8")
        started = time.monotonic()
        proc = subprocess.Popen(
            [str(python), str(script)], cwd=tmp, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
        )
        timed_out = False
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            stdout, stderr = proc.communicate()
        return {
            "exit_code": proc.returncode,
            "timed_out": timed_out,
            "stdout": stdout.decode("utf-8", "replace"),
            "stderr": stderr.decode("utf-8", "replace"),
            "exec_s": round(time.monotonic() - started, 3),
        }


def call_tasks(checker_python: Path, root: Path, mode: str, payload: dict) -> dict:
    """Call tasks/check.py through harness/_check_runner.py in a separate interpreter.

    @param checker_python Interpreter that can import check.py (it needs PyYAML).
    @param root Benchmark root.
    @param mode "check", "env" or "setup".
    @param payload JSON payload of the mode.
    @returns The decoded JSON answer.
    @throws RuntimeError If the bridge or check.py crashes (infrastructure problem).
    """
    proc = subprocess.run(
        [str(checker_python), str(HARNESS_DIR / "_check_runner.py"), str(root / "tasks"), mode],
        input=json.dumps(payload).encode(), capture_output=True, timeout=600,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"tasks/check.py {mode} failed for {payload.get('task_id')}: "
                           f"{proc.stderr.decode(errors='replace')[-2000:]}")
    return json.loads(proc.stdout.decode().strip().splitlines()[-1])


def run_checker(checker_python: Path, root: Path, task_id: str, stdout: str, exit_code: int) -> dict:
    """Judge one script run with tasks/check.py:check.

    @param checker_python Interpreter for check.py.
    @param root Benchmark root.
    @param task_id Task identifier.
    @param stdout Script standard output.
    @param exit_code Script exit code.
    @returns {"pass": bool, "reason": str, "grader_error": bool}.
    """
    result = call_tasks(checker_python, root, "check", {
        "task_id": task_id, "env": None, "stdout": stdout, "exit_code": exit_code})
    return {"pass": bool(result["pass"]), "reason": str(result.get("reason", "")),
            "grader_error": bool(result.get("grader_error"))}


def reset_server(root: Path, timeout: float, checker_python: Path, task_id: str) -> float:
    """Run infra/reset.sh, then the task's setup (tasks/check.py:setup).

    @param root Benchmark root.
    @param timeout Seconds allowed for reset.sh.
    @param checker_python Interpreter for check.py.
    @param task_id Task identifier.
    @returns Duration in seconds (reset + setup).
    @throws RuntimeError If the reset or the setup fails.
    """
    started = time.monotonic()
    for reset_try in range(RESET_RETRIES + 1):
        try:
            proc = subprocess.run(["bash", str(root / "infra" / "reset.sh")], capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            if reset_try == RESET_RETRIES:
                raise
            log(f"  infra/reset.sh timed out after {timeout:.0f}s, retrying")
            continue
        if proc.returncode == 0 or reset_try == RESET_RETRIES:
            break
        log(f"  infra/reset.sh failed ({proc.returncode}), retrying")
    if proc.returncode != 0:
        raise RuntimeError(f"infra/reset.sh failed ({proc.returncode}): {proc.stderr.decode(errors='replace')[-2000:]}")
    call_tasks(checker_python, root, "setup", {"task_id": task_id, "env": None})
    return round(time.monotonic() - started, 3)


def feedback_message(attempt: dict) -> str:
    """Build the user message sent back to the model after a failed attempt.

    @param attempt Attempt record.
    @returns Message text.
    """
    if attempt["code"] is None:
        return "Your reply did not contain a ```python code block. Answer with the complete script in a single ```python block."
    parts = []
    if attempt["timed_out"]:
        parts.append(f"The script was killed after {attempt['timeout_s']:.0f} seconds (timeout).")
    else:
        parts.append(f"The script exited with code {attempt['exit_code']}.")
    if attempt["stderr"].strip():
        parts.append("stderr:\n```\n" + truncate(attempt["stderr"], STDERR_FEEDBACK_CHARS) + "\n```")
    if attempt["stdout"].strip():
        parts.append("stdout:\n```\n" + truncate(attempt["stdout"], STDOUT_FEEDBACK_CHARS) + "\n```")
    if final_exception(attempt["stderr"]) is None and not attempt["timed_out"]:
        parts.append(f"The task checker rejected the result: {attempt['check']['reason']}")
    parts.append("Fix the script. Answer with the complete corrected script in a single ```python block.")
    return "\n\n".join(parts)


def lookup_meta(root: Path, model: str, sdk: str) -> dict:
    """Collect provenance (model digest, SDK commit) when the files exist.

    @param root Benchmark root.
    @param model Model tag.
    @param sdk SDK version label.
    @returns Metadata dict (possibly empty values).
    """
    meta: dict[str, Any] = {"model_digest": None, "sdk_commit": None}
    models_file = root / "models" / "models.json"
    if models_file.exists():
        data = json.loads(models_file.read_text())
        entries = data.get("models", data) if isinstance(data, dict) else data
        for entry in entries if isinstance(entries, list) else []:
            if model in (entry.get("tag"), entry.get("name"), entry.get("model")):
                meta["model_digest"] = entry.get("digest")
    versions_file = root / "sdk" / "versions.json"
    if versions_file.exists():
        data = json.loads(versions_file.read_text())
        node = data.get(sdk) if isinstance(data.get(sdk), dict) else {}
        meta["sdk_commit"] = node.get("commit") or data.get(f"{sdk}_commit") or data.get(f"commit_{sdk}")
        if isinstance(meta["sdk_commit"], dict):
            meta["sdk_commit"] = meta["sdk_commit"].get("sha") or meta["sdk_commit"].get("commit")
    return meta


def sha(text: str) -> str:
    """Short SHA-256 of a text.

    @param text Input.
    @returns First 16 hex characters.
    """
    return hashlib.sha256(text.encode()).hexdigest()[:16]


@contextlib.contextmanager
def server_lock(root: Path):
    """Exclusive flock on <root>/.server.lock, shared with every process that resets the server.

    @param root Benchmark root.
    @returns Context manager holding the lock.
    """
    with open(root / ".server.lock", "a") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


def judge(args: argparse.Namespace, task: dict, rep: int, number: int, python: Path,
          checker_python: Path, code: str, env: dict[str, str]) -> dict:
    """Reset, set up, execute and grade one script, under the server lock.

    Two infrastructure failures are replayed with the SAME code, without calling the
    model and without using an attempt, up to args.infra_retries times each:
    a server 5xx at login in the script output, and a grader_error from check.py.

    @param args Parsed CLI arguments.
    @param task Task dict.
    @param rep Repetition index.
    @param number Attempt number.
    @param python Interpreter of the SDK venv.
    @param checker_python Interpreter for check.py.
    @param code Script source.
    @param env Script environment.
    @returns Execution fields, "check", "infra_retries", "grader_retries", "reset_s".
    @throws RuntimeError If an infrastructure failure persists (the run is then not recorded).
    """
    root = args.root
    out: dict[str, Any] = {"infra_retries": 0, "grader_retries": 0, "reset_s": 0.0}
    where = f"{task['id']} rep={rep} attempt={number}"
    with server_lock(root):
        while True:
            out["reset_s"] += reset_server(root, args.reset_timeout, checker_python, task["id"])
            out.update(execute(python, code, env, args.exec_timeout))
            if is_infra_failure(out["stderr"], out["stdout"]) and not out["timed_out"]:
                if out["infra_retries"] >= args.infra_retries:
                    raise RuntimeError(f"server 5xx at login persists after {args.infra_retries} replays "
                                       f"({where}): run not recorded, rerun to resume")
                out["infra_retries"] += 1
                log(f"  {where}: server 5xx at login, replaying the same code ({out['infra_retries']}/{args.infra_retries})")
                continue
            verdict = run_checker(checker_python, root, task["id"], out["stdout"], out["exit_code"])
            if verdict.get("grader_error"):
                if out["grader_retries"] >= args.infra_retries:
                    raise RuntimeError(f"grader error persists after {args.infra_retries} replays ({where}): "
                                       f"{verdict['reason']}: run not recorded, rerun to resume")
                out["grader_retries"] += 1
                log(f"  {where}: grader error ({verdict['reason'][:120]}), replaying the same code")
                continue
            out["check"] = {"pass": verdict["pass"], "reason": verdict["reason"]}
            out["reset_s"] = round(out["reset_s"], 3)
            return out


def run_one(args: argparse.Namespace, client: LLMClient, task: dict, rep: int, context: str,
            env_json: dict, meta: dict) -> dict:
    """Execute one run (one task, one rep) and return its JSONL record.

    @param args Parsed CLI arguments.
    @param client LLM client.
    @param task Task dict.
    @param rep Repetition index.
    @param context Content of sdk/<v>/context.md.
    @param env_json Content of infra/env.json.
    @param meta Provenance metadata.
    @returns Run record.
    """
    root = args.root
    seed = seed_for(task["id"], rep)
    python = root / "sdk" / args.sdk / "venv" / "bin" / "python"
    checker_python = args.checker_python
    task_vars = call_tasks(checker_python, root, "env", {"task_id": task["id"], "env": None})["env"]
    env = script_env(env_json, task, root / "infra", task_vars)
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": f"# SDK documentation\n\n{context}\n\n# Task\n\n{task['prompt']}"},
    ]
    attempts: list[dict] = []
    started_at = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    started = time.monotonic()
    reset_total = 0.0
    success = False
    for number in range(1, args.max_attempts + 1):
        llm_started = time.monotonic()
        attempt_seed = seed if number == 1 else seed_for(f"{task['id']}#a{number}", rep)
        reply = client.chat(args.model, messages, args.temperature, attempt_seed, args.max_tokens, args.num_ctx)
        llm_s = round(time.monotonic() - llm_started, 3)
        code, extraction = extract_code(reply["content"])
        attempt: dict[str, Any] = {
            "n": number, "seed": attempt_seed, "extraction": extraction, "code": code, "reply": reply["content"],
            "finish_reason": reply["finish_reason"], "provider": reply.get("provider"), "prompt_tokens": reply["prompt_tokens"],
            "completion_tokens": reply["completion_tokens"], "reasoning_tokens": reply.get("reasoning_tokens"),
            "cost": reply.get("cost"), "llm_s": llm_s, "timeout_s": args.exec_timeout,
            "exit_code": None, "timed_out": False, "stdout": "", "stderr": "", "exec_s": None,
            "check": {"pass": False, "reason": "no code extracted"},
        }
        attempt.update(infra_retries=0, grader_retries=0, reset_s=0.0)
        if code is not None:
            attempt.update(judge(args, task, rep, number, python, checker_python, code, env))
            reset_total += attempt["reset_s"]
        attempt["error_class"] = classify_attempt(attempt)
        feedback = None if attempt["check"]["pass"] else feedback_message(attempt)
        attempt["feedback"] = feedback
        attempt["stdout"] = truncate(attempt["stdout"], STORED_OUTPUT_CHARS, "head")
        attempt["stderr"] = truncate(attempt["stderr"], STORED_OUTPUT_CHARS)
        attempts.append(attempt)
        log(f"  {task['id']} rep={rep} attempt={number}: {attempt['error_class']} "
            f"(llm {llm_s:.0f}s, {reply['prompt_tokens']}+{reply['completion_tokens']} tok)")
        if attempt["check"]["pass"]:
            success = True
            break
        messages.append({"role": "assistant", "content": reply["content"]})
        messages.append({"role": "user", "content": feedback})

    def total(key: str) -> int | None:
        values = [a[key] for a in attempts]
        return None if any(v is None for v in values) else sum(values)

    classes = [a["error_class"] for a in attempts]
    prompt_chars = len(SYSTEM_PROMPT) + len(messages[1]["content"])
    first_prompt_tokens = attempts[0]["prompt_tokens"]
    return {
        "model": args.model, "sdk": args.sdk, "task_set": args.task_set, "task": task["id"], "rep": rep, "seed": seed,
        "temperature": args.temperature, "num_ctx": args.num_ctx,
        "num_ctx_enforced_by": "request" if args.api == "ollama" else "server (Modelfile / OLLAMA_CONTEXT_LENGTH)",
        "max_tokens": args.max_tokens, "reasoning": args.reasoning,
        "api": args.api, "base_url": args.base_url, "provider_pinned": args.provider, "max_attempts": args.max_attempts, "exec_timeout_s": args.exec_timeout,
        "reset_mode": "per-attempt",
        "infra_retries": sum(a["infra_retries"] for a in attempts),
        "grader_retries": sum(a["grader_retries"] for a in attempts),
        "success": success, "first_try": bool(attempts[0]["check"]["pass"]), "attempts": len(attempts),
        "prompt_tokens": total("prompt_tokens"), "completion_tokens": total("completion_tokens"),
        "reasoning_tokens": total("reasoning_tokens"), "cost": total("cost"),
        "error_class": None if success else classes[-1],
        "first_error_class": None if classes[0] == "none" else classes[0],
        "attempt_classes": classes,
        "duration_s": round(time.monotonic() - started, 3), "reset_s": round(reset_total, 3),
        "context_truncation_suspected": bool(first_prompt_tokens and first_prompt_tokens < prompt_chars / 8),
        "started_at": started_at,
        "harness_version": HARNESS_VERSION, "system_prompt_sha": sha(SYSTEM_PROMPT), "context_sha": sha(context),
        "task_categories": task.get("api", task.get("categories")),
        "task_env_vars": sorted(k for k in env if k.startswith("PASSBOLT")),
        **meta,
        "attempts_detail": attempts,
    }


def done_keys(path: Path) -> set[tuple]:
    """Keys of the runs already present in a JSONL file (for resuming).

    @param path Output file.
    @returns Set of (model, sdk, task, rep).
    """
    keys = set()
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                keys.add((row["model"], row["sdk"], row["task"], int(row["rep"])))
    return keys


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    """Parse the command line.

    @param argv Arguments.
    @returns Namespace.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", required=True)
    parser.add_argument("--sdk", required=True, choices=["before", "after", "after-2", "after-3", "after-4", "after-5", "after-6"])
    parser.add_argument("--tasks", default="all", help="'all' or comma separated ids")
    parser.add_argument("--task-set", choices=sorted(TASK_FILES), default="core",
                        help="core: tasks/tasks.yaml; hard: tasks/hard.yaml")
    parser.add_argument("--reps", type=int, default=1)
    parser.add_argument("--max-attempts", type=int, default=3)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT, help="benchmark root")
    parser.add_argument("--base-url", default=os.environ.get("SAB_LLM_URL", "http://localhost:11434/v1"))
    parser.add_argument("--api", choices=["openai", "ollama"], default="openai")
    parser.add_argument("--provider", default=None,
                        help="OpenRouter provider to pin, without fallback (e.g. DeepInfra)")
    parser.add_argument("--temperature", type=float, default=0.6)
    parser.add_argument("--num-ctx", type=int, default=16384)
    parser.add_argument("--max-tokens", type=int, default=2048)
    parser.add_argument("--reasoning", choices=["default", "off", "low", "medium", "high"], default="default",
                        help="reasoning sent to OpenRouter: default sends nothing (the model as served)")
    parser.add_argument("--exec-timeout", type=float, default=60.0)
    parser.add_argument("--llm-timeout", type=float, default=1800.0)
    parser.add_argument("--infra-retries", type=int, default=3,
                        help="replays of the same code after a server 5xx at login (no model call, no attempt used)")
    parser.add_argument("--reset-timeout", type=float, default=300.0)
    parser.add_argument("--checker-python", type=Path, default=Path(sys.executable),
                        help="interpreter for tasks/check.py (needs PyYAML); default: the harness's own")
    args = parser.parse_args(argv)
    args.root = args.root.resolve()
    return args


def main(argv: list[str] | None = None) -> int:
    """CLI entry point.

    @param argv Arguments.
    @returns Process exit code.
    """
    args = parse_args(argv)
    tasks = load_tasks(args.root, args.task_set)
    if args.tasks != "all":
        wanted = [t.strip() for t in args.tasks.split(",")]
        unknown = set(wanted) - {t["id"] for t in tasks}
        if unknown:
            log(f"unknown task ids: {sorted(unknown)}")
            return 2
        tasks = [t for t in tasks if t["id"] in wanted]
    context = (args.root / "sdk" / args.sdk / "context.md").read_text(encoding="utf-8")
    env_json = json.loads((args.root / "infra" / "env.json").read_text(encoding="utf-8"))
    meta = lookup_meta(args.root, args.model, args.sdk)
    client = LLMClient(args.base_url, args.api, args.llm_timeout, args.provider, args.reasoning)
    args.out.parent.mkdir(parents=True, exist_ok=True)

    done = done_keys(args.out)
    plan = [(t, r) for r in range(args.reps) for t in tasks if (args.model, args.sdk, t["id"], r) not in done]
    log(f"model={args.model} sdk={args.sdk} tasks={len(tasks)} reps={args.reps} "
        f"already done={len(tasks) * args.reps - len(plan)} to run={len(plan)} out={args.out}")
    durations: list[float] = []
    for index, (task, rep) in enumerate(plan, start=1):
        record = run_one(args, client, task, rep, context, env_json, meta)
        with open(args.out, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
        durations.append(record["duration_s"])
        eta = (sum(durations) / len(durations)) * (len(plan) - index)
        flag = " [context truncation suspected]" if record["context_truncation_suspected"] else ""
        log(f"[{index}/{len(plan)}] {task['id']} rep={rep}: success={record['success']} "
            f"attempts={record['attempts']} class={record['error_class']} {record['duration_s']:.0f}s "
            f"ETA {eta / 60:.0f} min{flag}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
