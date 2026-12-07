#!/usr/bin/env python3
"""Same seed, same request: cold (model just loaded, no cache) vs warm (prefix cached) vs after another request.
Usage: python3 -I determinism_check.py <model>"""
import json, sys, time, urllib.request
from pathlib import Path
B="http://127.0.0.1:11434"
def post(p, b):
    return json.loads(urllib.request.urlopen(urllib.request.Request(B+p, json.dumps(b).encode()), timeout=900).read())
m=sys.argv[1]
ctx=(Path(__file__).resolve().parent.parent / "sdk" / "before" / "context.md").read_text()
msgs=[{"role":"system","content":"Answer with one python code block."},{"role":"user","content":ctx[:6000]+"\n\nWrite a script that lists resources with this SDK."}]
other=[{"role":"user","content":"Write a haiku about rust."}]
req={"model":m,"messages":msgs,"seed":42,"temperature":0.6,"max_tokens":160}
post("/api/generate",{"model":m,"keep_alive":0})  # unload
time.sleep(3)
outs=[]
r=post("/v1/chat/completions",req); outs.append(r["choices"][0]["message"]["content"]); print("cold", r["usage"])
r=post("/v1/chat/completions",req); outs.append(r["choices"][0]["message"]["content"]); print("warm", r["usage"])
post("/v1/chat/completions",{"model":m,"messages":other,"seed":1,"max_tokens":30})
r=post("/v1/chat/completions",req); outs.append(r["choices"][0]["message"]["content"]); print("after other", r["usage"])
print("cold==warm", outs[0]==outs[1], "warm==after_other", outs[1]==outs[2])
