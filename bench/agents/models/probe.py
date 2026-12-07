#!/usr/bin/env python3
"""Smoke test + measurement of one ollama model for sdk-agent-bench.

Usage: python3 probe.py <model> [--out probe-results/<name>.json]

Measures, on the running sdk-bench-ollama container (stdlib only):
  1. OpenAI-compatible /v1/chat/completions works and returns usage.prompt_tokens / completion_tokens
  2. seed + temperature reproducibility (two calls same seed, one call other seed)
  3. long-context prefill (~6000 tokens) : prompt_tokens not truncated, a needle placed at the very
     start of the prompt is retrieved, prefill and generation tok/s (native /api/chat timings)
  4. resident memory of the container while the model is loaded (docker stats)
"""
import argparse
import json
import subprocess
import sys
import time
import urllib.request

BASE = "http://127.0.0.1:11434"
SHORT_PROMPT = (
    "Write a Python function `is_prime(n: int) -> bool` and a one-line usage example. "
    "Reply with a single ```python code block and nothing else."
)
SYSTEM = "You are a careful Python programmer. Answer with code only."


def post(path, payload, timeout=1800):
    req = urllib.request.Request(
        BASE + path, data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"}
    )
    t0 = time.time()
    with urllib.request.urlopen(req, timeout=timeout) as r:
        body = json.loads(r.read())
    return body, time.time() - t0


def openai_chat(model, messages, seed, temperature, max_tokens=256):
    return post(
        "/v1/chat/completions",
        {"model": model, "messages": messages, "seed": seed, "temperature": temperature, "max_tokens": max_tokens},
    )


def container_mem():
    out = subprocess.run(
        ["docker", "stats", "--no-stream", "--format", "{{.MemUsage}}", "sdk-bench-ollama"],
        capture_output=True, text=True,
    ).stdout.strip()
    return out


def long_context(n_blocks):
    """Synthetic SDK-like API doc. Needle at the very beginning to detect left truncation."""
    lines = ["IMPORTANT: the project codename is ZEBRA-4417. Remember it.", ""]
    for i in range(n_blocks):
        lines += [
            f"### `Client.resource_op_{i}(self, resource_id: str, *, folder_id: str | None = None, "
            f"tags: list[str] | None = None, timeout: float = 30.0) -> ResourceOp{i}Result`",
            f"Performs operation number {i} on the resource identified by `resource_id`. "
            f"Raises `PassboltError` if the server rejects the request or `NotFoundError` if the "
            f"resource does not exist. The optional `folder_id` restricts the lookup to a folder.",
            "",
        ]
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("model")
    ap.add_argument("--blocks", type=int, default=82, help="doc blocks (~73 tokens each)")
    ap.add_argument("--out")
    a = ap.parse_args()
    m = a.model
    res = {"model": m}

    msgs = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": SHORT_PROMPT}]
    # warm-up / load (excluded from timings)
    _, load_s = openai_chat(m, msgs, seed=1, temperature=0.2, max_tokens=8)
    res["cold_load_s"] = round(load_s, 1)
    res["mem_loaded_idle"] = container_mem()

    r1, d1 = openai_chat(m, msgs, seed=42, temperature=0.2)
    r2, d2 = openai_chat(m, msgs, seed=42, temperature=0.2)
    r3, _ = openai_chat(m, msgs, seed=43, temperature=0.2)
    t1 = r1["choices"][0]["message"]["content"]
    res["openai_short"] = {
        "usage": r1.get("usage"),
        "finish_reason": r1["choices"][0].get("finish_reason"),
        "wall_s": round(d1, 2),
        "sample_output": t1[:600],
    }
    res["seed_same_output_identical"] = t1 == r2["choices"][0]["message"]["content"]
    res["seed_other_output_differs"] = t1 != r3["choices"][0]["message"]["content"]

    doc = long_context(a.blocks)
    question = "\n\nQuestion: what is the project codename given at the very top of this document? Answer with the codename only."
    lmsgs = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": doc + question}]
    rl, dl = openai_chat(m, lmsgs, seed=42, temperature=0.0, max_tokens=32)
    res["openai_long"] = {
        "usage": rl.get("usage"),
        "answer": rl["choices"][0]["message"]["content"][:200],
        "needle_found": "ZEBRA-4417" in rl["choices"][0]["message"]["content"],
        "wall_s": round(dl, 1),
    }
    res["mem_after_long"] = container_mem()

    # Native endpoint for precise timings. Long prompt with a cache-busting prefix so prefill is real.
    nmsgs = [{"role": "system", "content": SYSTEM + f" run={time.time()}"},
             {"role": "user", "content": doc + "\n\nWrite a Python script that calls resource_op_3 on resource 'abc' and prints the result."}]
    nb, nd = post("/api/chat", {"model": m, "messages": nmsgs, "stream": False,
                                "options": {"seed": 42, "temperature": 0.2, "num_predict": 256}})
    res["native_long"] = {
        "prompt_eval_count": nb.get("prompt_eval_count"),
        "eval_count": nb.get("eval_count"),
        "prefill_tok_s": round(nb["prompt_eval_count"] / (nb["prompt_eval_duration"] / 1e9), 1),
        "gen_tok_s": round(nb["eval_count"] / (nb["eval_duration"] / 1e9), 1),
        "total_s": round(nd, 1),
    }
    res["mem_peak_sample"] = container_mem()
    ps, _ = post_get("/api/ps")
    res["api_ps"] = [{k: x.get(k) for k in ("name", "size", "size_vram", "context_length")} for x in ps.get("models", [])]
    js = json.dumps(res, indent=2, ensure_ascii=False)
    print(js)
    if a.out:
        with open(a.out, "w") as f:
            f.write(js + "\n")


def post_get(path):
    t0 = time.time()
    with urllib.request.urlopen(BASE + path, timeout=30) as r:
        return json.loads(r.read()), time.time() - t0


if __name__ == "__main__":
    sys.exit(main())
