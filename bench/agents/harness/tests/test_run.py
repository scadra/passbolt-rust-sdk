"""Tests of the agent loop against a fake LLM server and fake venvs."""

import json

import run

GOOD = "Here:\n```python\nimport os, passbolt\nc = passbolt.Client(os.environ['PASSBOLT_SERVER_URL'], os.environ['PASSBOLT_USER_ID'])\nprint(c.answer())\n```\n"
BAD_ARGS = "```python\nimport passbolt\npassbolt.Client('x')\n```"
BAD_ATTR = "```python\nimport passbolt\npassbolt.Client('x', 'y').answr()\n```"
WRONG = "```python\nprint(41)\n```"
SDK_ERR = "```python\nimport passbolt\npassbolt.Client('x', 'y').find('nope')\n```"


def invoke(root, llm, out, *extra):
    return run.main(["--model", "fake:1b", "--sdk", "before", "--root", str(root), "--base-url", llm.url,
                     "--out", str(out), *extra])


def read(out):
    return [json.loads(line) for line in out.read_text().splitlines()]


def test_first_try_success(bench_root, fake_llm, tmp_path):
    llm = fake_llm([GOOD])
    out = tmp_path / "r.jsonl"
    assert invoke(bench_root, llm, out, "--tasks", "answer") == 0
    [row] = read(out)
    assert row["success"] and row["first_try"] and row["attempts"] == 1
    assert row["error_class"] is None
    assert row["prompt_tokens"] == 500 and row["completion_tokens"] == 50
    assert row["seed"] == run.seed_for("answer", 0) and row["temperature"] == 0.6 and row["num_ctx"] == 16384
    body = llm.requests[0][1]
    assert body["seed"] == row["seed"] and body["temperature"] == 0.6
    assert "passbolt SDK (before)" in body["messages"][1]["content"]
    assert body["messages"][0]["content"] == run.SYSTEM_PROMPT


def test_retry_feedback_and_classes(bench_root, fake_llm, tmp_path):
    llm = fake_llm([BAD_ARGS, WRONG, GOOD])
    out = tmp_path / "r.jsonl"
    invoke(bench_root, llm, out, "--tasks", "answer")
    [row] = read(out)
    assert row["success"] and not row["first_try"] and row["attempts"] == 3
    assert row["attempt_classes"] == ["signature", "wrong_output", "none"]
    assert row["first_error_class"] == "signature"
    second = llm.requests[1][1]["messages"]
    assert "TypeError" in second[-1]["content"] and "checker" not in second[-1]["content"]
    third = llm.requests[2][1]["messages"]
    assert "expected the answer 42" in third[-1]["content"]
    assert row["prompt_tokens"] == 1500
    assert (bench_root / "resets.log").read_text().count("reset") == 3


def test_failure_classes(bench_root, fake_llm, tmp_path):
    llm = fake_llm([BAD_ATTR, SDK_ERR, "I cannot do that."])
    out = tmp_path / "r.jsonl"
    invoke(bench_root, llm, out, "--tasks", "answer")
    [row] = read(out)
    assert not row["success"]
    assert row["attempt_classes"] == ["attribute", "sdk_error", "format"]
    assert row["error_class"] == "format"
    assert "did not contain" in llm.requests[-1][1]["messages"][-1]["content"] or row["attempts"] == 3


def test_timeout(bench_root, fake_llm, tmp_path):
    llm = fake_llm(["```python\nimport time\ntime.sleep(30)\n```"])
    out = tmp_path / "r.jsonl"
    invoke(bench_root, llm, out, "--tasks", "answer", "--max-attempts", "1", "--exec-timeout", "1")
    [row] = read(out)
    assert row["error_class"] == "timeout"
    assert row["attempts_detail"][0]["exec_s"] < 10


def test_env_and_resume(bench_root, fake_llm, tmp_path):
    code = "```python\nimport os\nprint(os.environ['PASSBOLT_PASSPHRASE'], os.environ['PASSBOLT_TLS_SKIP_VERIFY'], os.path.exists(os.environ['PASSBOLT_PRIVATE_KEY_PATH']))\n```"
    llm = fake_llm([code, code])
    out = tmp_path / "r.jsonl"
    invoke(bench_root, llm, out, "--tasks", "other", "--reps", "1")
    [row] = read(out)
    assert row["attempts_detail"][0]["stdout"].strip() == "pw-betty 1 True"
    invoke(bench_root, llm, out, "--tasks", "other", "--reps", "2")
    rows = read(out)
    assert [r["rep"] for r in rows] == [0, 1]
    assert len(llm.requests) == 2


def test_ollama_native_api(bench_root, fake_llm, tmp_path):
    llm = fake_llm([GOOD])
    out = tmp_path / "r.jsonl"
    invoke(bench_root, llm, out, "--tasks", "answer", "--api", "ollama", "--num-ctx", "8192")
    path, body = llm.requests[0]
    assert path == "/api/chat" and body["options"]["num_ctx"] == 8192
    assert read(out)[0]["success"]


def test_reasoning_is_set_and_counted(bench_root, fake_llm, tmp_path):
    llm = fake_llm([GOOD, GOOD, GOOD])
    for setting, expected in (("default", None), ("off", {"enabled": False}),
                              ("low", {"effort": "low", "exclude": True})):
        out = tmp_path / f"{setting}.jsonl"
        invoke(bench_root, llm, out, "--tasks", "answer", "--reasoning", setting)
        assert llm.requests[-1][1].get("reasoning") == expected
        [row] = read(out)
        assert row["reasoning"] == setting
        assert row["reasoning_tokens"] == 20 and row["cost"] == 0.001


def test_hard_set_reads_its_own_file(bench_root, fake_llm, tmp_path):
    (bench_root / "tasks" / "hard.yaml").write_text("tasks:\n  - id: answer\n    prompt: The hard one.\n")
    llm = fake_llm([GOOD])
    out = tmp_path / "hard.jsonl"
    invoke(bench_root, llm, out, "--task-set", "hard")
    [row] = read(out)
    assert row["task_set"] == "hard"
    assert "The hard one." in llm.requests[0][1]["messages"][1]["content"]


def test_extract_code():
    assert run.extract_code("<think>```python\nx=1\n```</think>```python\nprint(1)\n```") == ("print(1)\n", "python_block")
    assert run.extract_code("```\nprint(2)\n```")[1] == "untagged_block"
    assert run.extract_code("```python\nprint(3)\n")[0] == "print(3)\n"
    assert run.extract_code("no code here") == (None, "no_block")
    assert run.extract_code("```py\na\n```\n```python\nlonger\n```")[0] == "longer\n"
    assert run.extract_code("```python\n\n```") == (None, "empty_block")


def test_seed_is_stable():
    assert run.seed_for("t", 0) == run.seed_for("t", 0) != run.seed_for("t", 1)


def test_task_env_setup_and_grader_error(bench_root, fake_llm, tmp_path):
    check = bench_root / "tasks" / "check.py"
    check.write_text(check.read_text() + f'''
def task_env(task_id, env):
    return {{"MY_URL": "https://from-task-env", "MY_TASK": task_id}}

def setup(task_id, env):
    open("{bench_root}/setups.log", "a").write(task_id + "\\n")
''')
    code = "```python\nimport os\nprint(os.environ['MY_URL'], os.environ.get('PASSBOLT_PASSPHRASE'))\n```"
    llm = fake_llm([code])
    out = tmp_path / "r.jsonl"
    invoke(bench_root, llm, out, "--tasks", "other", "--max-attempts", "1")
    [row] = read(out)
    assert row["attempts_detail"][0]["stdout"].strip() == "https://from-task-env None"
    assert (bench_root / "setups.log").read_text() == "other\n"

    check.write_text("def check(task_id, env, stdout, exit_code):\n    return {'pass': False, 'reason': 'grader error: probe', 'grader_error': True}\n")
    llm2 = fake_llm([code])
    out2 = tmp_path / "r2.jsonl"
    import pytest
    with pytest.raises(RuntimeError, match="grader error"):
        invoke(bench_root, llm2, out2, "--tasks", "other", "--max-attempts", "1")
    assert not out2.exists() or out2.read_text() == ""


FLAKY = """```python
import os, sys
marker = os.path.join(os.environ['FLAKY_DIR'], 'count')
n = int(open(marker).read()) if os.path.exists(marker) else 0
open(marker, 'w').write(str(n + 1))
if n < {fails}:
    raise RuntimeError("Auth error: Login initiation failed (500): An Internal Error Has Occurred")
print(42)
```"""


def _flaky_task(bench_root, tmp_path):
    flaky = tmp_path / "flaky"
    flaky.mkdir()
    (bench_root / "tasks" / "tasks.yaml").write_text(
        f"tasks:\n  - id: answer\n    prompt: Print the answer.\n    env: {{FLAKY_DIR: '{flaky}'}}\n")


def test_infra_5xx_replayed_without_model_call(bench_root, fake_llm, tmp_path):
    _flaky_task(bench_root, tmp_path)
    llm = fake_llm([FLAKY.format(fails=2)])
    out = tmp_path / "r.jsonl"
    invoke(bench_root, llm, out, "--tasks", "answer")
    [row] = read(out)
    assert row["success"] and row["first_try"] and row["attempts"] == 1
    assert row["infra_retries"] == 2 and len(llm.requests) == 1


def test_infra_5xx_persistent_aborts(bench_root, fake_llm, tmp_path):
    import pytest
    _flaky_task(bench_root, tmp_path)
    llm = fake_llm([FLAKY.format(fails=10)])
    out = tmp_path / "r.jsonl"
    with pytest.raises(RuntimeError, match="persists"):
        invoke(bench_root, llm, out, "--tasks", "answer")
    assert not out.exists() or out.read_text() == ""


def test_server_lock_is_exclusive(bench_root, fake_llm, tmp_path):
    import fcntl
    import threading
    llm = fake_llm([GOOD])
    out = tmp_path / "r.jsonl"
    handle = open(bench_root / ".server.lock", "a")
    fcntl.flock(handle, fcntl.LOCK_EX)
    worker = threading.Thread(target=invoke, args=(bench_root, llm, out, "--tasks", "answer"))
    worker.start()
    worker.join(timeout=3)
    assert worker.is_alive() and not (bench_root / "resets.log").exists()
    fcntl.flock(handle, fcntl.LOCK_UN)
    worker.join(timeout=30)
    assert read(out)[0]["success"]


def test_rate_limit_delay_follows_retry_after_then_backs_off():
    assert run.rate_limit_delay("7", 1) == 7
    assert run.rate_limit_delay("600", 1) == run.RATE_LIMIT_MAX_DELAY_S
    assert [run.rate_limit_delay(None, n) for n in (1, 2, 3)] == [5, 10, 20]
    assert run.rate_limit_delay("Wed, 21 Oct 2026 07:28:00 GMT", 10) == run.RATE_LIMIT_MAX_DELAY_S


def test_a_429_is_replayed_until_the_provider_answers(monkeypatch):
    import httpx

    statuses = iter([429, 429, 200])
    monkeypatch.setattr(run.time, "sleep", lambda _: None)
    client = run.LLMClient("http://llm.test/v1", "openai", 5)
    client.http = httpx.Client(transport=httpx.MockTransport(
        lambda request: httpx.Response(next(statuses), headers={"retry-after": "1"}, json={})))
    assert client.post("http://llm.test/v1/chat/completions", {}).status_code == 200


def test_a_persistent_429_raises(monkeypatch):
    import httpx
    import pytest

    monkeypatch.setattr(run.time, "sleep", lambda _: None)
    client = run.LLMClient("http://llm.test/v1", "openai", 5)
    client.http = httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(429, json={})))
    with pytest.raises(httpx.HTTPStatusError):
        client.post("http://llm.test/v1/chat/completions", {})
