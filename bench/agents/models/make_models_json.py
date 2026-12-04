#!/usr/bin/env python3
"""Build models.json from the running ollama server (tags, digests, quantization) and probe-results/*.json.

Only measured values are written; a model without a clean probe gets null throughput.
Usage: python3 -I make_models_json.py
"""
import json
import pathlib
import urllib.request

BASE = "http://127.0.0.1:11434"
HERE = pathlib.Path(__file__).resolve().parent

SELECTED = [
    # (bench name, upstream tag, family, why)
    ("bench-qwen2.5-coder-3b", "qwen2.5-coder:3b", "Qwen 2.5 Coder (Alibaba)",
     "code-specialised reference small coder; smallest footprint (container RAM 2.6-2.8 GB)"),
    ("bench-llama3.2-3b", "llama3.2:3b", "Llama 3.2 (Meta)",
     "general instruct model, very widespread; container RAM 3.5-3.6 GB"),
    ("bench-gemma3-4b", "gemma3:4b", "Gemma 3 (Google)",
     "general instruct model, fastest prefill; derived model is TEXT-ONLY (vision projector layer dropped, see modelfiles/), container RAM 3.4-3.8 GB"),
]
ALTERNATES = [
    ("bench-phi4-mini", "phi4-mini:latest", "Phi-4-mini (Microsoft)",
     "rejected: 3.8 GB resident at 16k ctx, container at its 4.4 GiB limit; above the ~3 GB budget"),
    ("bench-granite3.3-2b", "granite3.3:2b", "Granite 3.3 (IBM)",
     "alternate: fits (2.4 GB) but slowest prefill and least efficient tokenizer (+17% tokens on context.md)"),
]


def get(path, payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    with urllib.request.urlopen(urllib.request.Request(BASE + path, data=data), timeout=60) as r:
        return json.loads(r.read())


def entry(name, base, family, why, tags, version):
    tag = next((t for t in tags if t["name"] in (base, base + ":latest")), None)
    show = get("/api/show", {"model": name})
    det = show.get("details", {})
    probe_p = HERE / "probe-results" / f"{name}.json"
    probe = json.loads(probe_p.read_text()) if probe_p.exists() else {}
    clean = probe.get("exclusive_use", False) and "native_long" in probe
    nl = probe.get("native_long", {})
    params = {}
    for line in show.get("parameters", "").splitlines():
        k, _, v = line.partition(" ")
        if k == "num_ctx":
            params["num_ctx"] = int(v.strip())
    return {
        "name": name,
        "base": base,
        "family": family,
        "why": why,
        "digest": tag["digest"] if tag else None,
        "size_bytes": tag["size"] if tag else None,
        "parameter_size": det.get("parameter_size"),
        "quantization": det.get("quantization_level"),
        "format": det.get("format"),
        "num_ctx": params.get("num_ctx"),
        "ollama_version": version,
        "measured": {
            "valid": clean,
            "window_utc": probe.get("window_utc"),
            "host_loadavg_at_start": probe.get("host_loadavg_at_start"),
            "prefill_tok_s": nl.get("prefill_tok_s") if clean else None,
            "gen_tok_s": nl.get("gen_tok_s") if clean else None,
            "prefill_prompt_tokens": nl.get("prompt_eval_count") if clean else None,
            "short_prompt_wall_s": probe.get("openai_short", {}).get("wall_s") if clean else None,
            "cold_load_s": probe.get("cold_load_s") if clean else None,
            "resident_size_bytes": (probe.get("api_ps") or [{}])[0].get("size") if clean else None,
            "probe_num_ctx": (probe.get("api_ps") or [{}])[0].get("context_length"),
            "docker_stats_mem_incl_page_cache": probe.get("mem_peak_sample") if clean else None,
            "usage_returned": bool(probe.get("openai_short", {}).get("usage", {}).get("completion_tokens")),
            "seed_same_output_identical": probe.get("seed_same_output_identical"),
            "seed_other_output_differs": probe.get("seed_other_output_differs"),
            "needle_at_start_found_6k": probe.get("openai_long", {}).get("needle_found"),
            "long_prompt_tokens": probe.get("openai_long", {}).get("usage", {}).get("prompt_tokens"),
        },
        "context_md_tokens": tokens.get(name),
        "realistic": realistic(name),
    }


def realistic(name):
    """Results of probe_ctx.py (real context.md + real task statements, harness layout)."""
    out = {}
    for v in ("before", "after", "after-2", "after-3", "after-4", "after-5", "after-6"):
        p = HERE / "probe-results" / f"ctx-{v}-{name}.json"
        if not p.exists():
            continue
        d = json.loads(p.read_text())
        out[v] = {
            "num_ctx": d["api_ps"][0]["context_length"],
            "cold_prompt_tokens": d["A_cold"]["prompt_eval_count"],
            "cold_prefill_s": d["A_cold"]["prefill_s"],
            "cold_prefill_tok_s": d["A_cold"]["prefill_tok_s"],
            "cold_wall_s": d["A_cold"]["wall_s"],
            "gen_tok_s": d["A_cold"]["gen_tok_s"],
            "next_task_prefill_s": d["B_other_task_same_prefix"]["prefill_s"],
            "next_task_wall_s": d["B_other_task_same_prefix"]["wall_s"],
            "next_task_completion_tokens": d["B_other_task_same_prefix"]["eval_count"],
            "seed7_t06_identical_when_cached": d["C_seed7_t06_identical"],
            "resident_size_bytes": d["api_ps"][0]["size"],
            "container_anon_bytes": d["cgroup_anon_bytes_end"],
        }
    return out


def load_tokens():
    p = HERE / "probe-results" / "context-tokens.jsonl"
    res = {}
    if p.exists():
        for line in p.read_text().splitlines():
            d = json.loads(line)
            res[d["model"]] = {k.split("/")[1]: v for k, v in d["tokens"].items()}
    return res


tokens = load_tokens()


def main():
    tags = get("/api/tags")["models"]
    version = get("/api/version")["version"]
    out = {
        "endpoint": "http://localhost:11434/v1",
        "container": "sdk-bench-ollama",
        "note": "Measured on CPU only (WSL2, 32 threads shared with other workloads). See README.md.",
        "models": [entry(*s, tags, version) for s in SELECTED],
        "alternates": [entry(*s, tags, version) for s in ALTERNATES],
    }
    (HERE / "models.json").write_text(json.dumps(out, indent=2, ensure_ascii=False) + "\n")
    print(json.dumps(out, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
