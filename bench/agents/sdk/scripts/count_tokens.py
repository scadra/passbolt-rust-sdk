"""Approximate token counts of sdk/<v>/context.md: tiktoken o200k_base, and len(text)/4.

Run: uvx --with tiktoken python -I sdk/scripts/count_tokens.py sdk/before/context.md sdk/after/context.md
"""
import json, os, sys
import tiktoken

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

enc = tiktoken.get_encoding("o200k_base")
out = {}
for path in sys.argv[1:]:
    text = open(path).read()
    out[os.path.relpath(os.path.abspath(path), ROOT)] = {"chars": len(text), "tiktoken_o200k_base": len(enc.encode(text)), "len_div_4": len(text) // 4}
print(json.dumps(out, indent=1))
