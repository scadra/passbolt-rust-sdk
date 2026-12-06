#!/usr/bin/env python3
"""Count tokens of files with a model's own tokenizer, without paying a prefill.

Loads <model> with a 1-token request, then calls the internal llama-server /tokenize endpoint
inside the container (bash /dev/tcp; the image has no curl). Chat-template overhead is not included
(a few dozen tokens).
Usage: python3 -I count_tokens.py <model> <file>...
"""
import json
import re
import subprocess
import sys
import urllib.request


def load(model):
    body = {"model": model, "prompt": "hi", "stream": False, "options": {"num_predict": 1}}
    urllib.request.urlopen(urllib.request.Request(
        "http://127.0.0.1:11434/api/generate", json.dumps(body).encode()), timeout=600).read()


def runner_port():
    ps = subprocess.run(["docker", "exec", "sdk-bench-ollama", "ps", "-eo", "args"],
                        capture_output=True, text=True).stdout
    ports = re.findall(r"llama-server .*?--port (\d+)", ps)
    if len(ports) != 1:
        raise SystemExit(f"expected exactly one loaded runner, found {ports}")
    return ports[0]


def tokenize(port, text):
    body = json.dumps({"content": text}).encode()
    req = (f"POST /tokenize HTTP/1.0\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
           f"Content-Length: {len(body)}\r\n\r\n").encode() + body
    out = subprocess.run(
        ["docker", "exec", "-i", "sdk-bench-ollama", "bash", "-c",
         f"exec 3<>/dev/tcp/127.0.0.1/{port}; cat >&3; cat <&3"],
        input=req, capture_output=True,
    ).stdout
    payload = out.split(b"\r\n\r\n", 1)[1]
    return len(json.loads(payload)["tokens"])


def main():
    model, files = sys.argv[1], sys.argv[2:]
    load(model)
    port = runner_port()
    res = {f: tokenize(port, open(f).read()) for f in files}
    print(json.dumps({"model": model, "tokens": res}))


if __name__ == "__main__":
    main()
