#!/usr/bin/env python3
"""Realistic probe: the real sdk/<v>/context.md and real task statements, laid out like harness/run.py.

Measures for one model and one SDK version:
  A. cold request (system + context.md + task 1): prefill tok/s, gen tok/s, wall time
  B. same prefix, other task (what happens between two tasks): how much of the prefix is reused
  C. B again via /v1 with seed 7, temperature 0.6 (harness default), twice: identical output?
  plus resident size (/api/ps) and the container cgroup memory peak.
Usage: python3 -I probe_ctx.py <model> <before|after|after-2|after-3|after-4|after-5|after-6> [--out file]
"""
import argparse
import json
import pathlib
import re
import subprocess
import time
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
BASE = "http://127.0.0.1:11434"


def post(path, payload):
    t0 = time.time()
    req = urllib.request.Request(BASE + path, json.dumps(payload).encode(), {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=3600) as r:
        return json.loads(r.read()), round(time.time() - t0, 1)


def cgroup(name):
    return subprocess.run(["docker", "exec", "sdk-bench-ollama", "cat", f"/sys/fs/cgroup/{name}"],
                          capture_output=True, text=True).stdout.strip()


def system_prompt():
    src = (ROOT / "harness" / "run.py").read_text()
    return re.search(r'SYSTEM_PROMPT = """(.*?)"""', src, re.S).group(1)


def statements():
    out, cur = [], None
    for line in (ROOT / "tasks" / "tasks.yaml").read_text().splitlines():
        if line.startswith("  statement: |-"):
            cur = []
            continue
        if cur is not None:
            if line.startswith("    ") or line == "":
                cur.append(line[4:])
            else:
                out.append("\n".join(cur).strip())
                cur = None
    return out


def native(model, msgs, seed):
    b, wall = post("/api/chat", {"model": model, "messages": msgs, "stream": False,
                                 "options": {"seed": seed, "temperature": 0.6, "num_predict": 512}})
    return {
        "prompt_eval_count": b["prompt_eval_count"], "eval_count": b["eval_count"],
        "prefill_s": round(b["prompt_eval_duration"] / 1e9, 1),
        "prefill_tok_s": round(b["prompt_eval_count"] / (b["prompt_eval_duration"] / 1e9), 1),
        "gen_tok_s": round(b["eval_count"] / (b["eval_duration"] / 1e9), 1),
        "load_s": round(b["load_duration"] / 1e9, 1), "wall_s": wall,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("model")
    ap.add_argument("sdk", choices=["before", "after", "after-2", "after-3", "after-4", "after-5", "after-6"])
    ap.add_argument("--out")
    a = ap.parse_args()
    ctx = (ROOT / "sdk" / a.sdk / "context.md").read_text()
    sys_p = system_prompt()
    st = statements()
    msgs = lambda s: [{"role": "system", "content": sys_p},
                      {"role": "user", "content": f"# SDK documentation\n\n{ctx}\n\n# Task\n\n{s}"}]
    res = {"model": a.model, "sdk": a.sdk, "started_utc": time.strftime("%H:%M:%S", time.gmtime())}
    res["A_cold"] = native(a.model, msgs(st[0]), 1)
    res["B_other_task_same_prefix"] = native(a.model, msgs(st[1]), 2)
    outs = []
    for _ in range(2):
        b, wall = post("/v1/chat/completions", {"model": a.model, "messages": msgs(st[1]), "seed": 7,
                                                 "temperature": 0.6, "max_tokens": 512})
        outs.append(b["choices"][0]["message"]["content"])
        res.setdefault("C_openai", []).append({"usage": b["usage"], "wall_s": wall})
    res["C_seed7_t06_identical"] = outs[0] == outs[1]
    ps = json.loads(urllib.request.urlopen(BASE + "/api/ps").read())
    res["api_ps"] = [{k: m.get(k) for k in ("name", "size", "context_length")} for m in ps["models"]]
    res["cgroup_anon_bytes_end"] = int(re.search(r"^anon (\d+)", cgroup("memory.stat"), re.M).group(1))
    res["cgroup_memory_peak_bytes_since_start"] = int(cgroup("memory.peak"))
    res["ended_utc"] = time.strftime("%H:%M:%S", time.gmtime())
    js = json.dumps(res, indent=2)
    print(js)
    if a.out:
        pathlib.Path(a.out).write_text(js + "\n")


if __name__ == "__main__":
    main()
