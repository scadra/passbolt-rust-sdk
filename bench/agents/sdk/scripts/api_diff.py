"""Public API differences between sdk/before/api.json and sdk/after/api.json (both from introspect.py).

Usage: python3 api_diff.py > api-diff.json

Matching rules (the only ones): the client class is PassboltClient before and Client after; a
record or error named ``FfiX`` / ``PassboltFfiError`` before is matched to ``X`` /
``PassboltError`` after (the rename of c960efe). Type names inside signatures are compared after
dropping the ``Ffi`` prefix, so that a pure rename is not reported as a signature change.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent


def norm(text: str) -> str:
    return re.sub(r"\bFfi(?=[A-Z])", "", text).replace("PassboltFfiError", "PassboltError")


def methods(cls: dict) -> dict[str, dict]:
    return {m["name"]: m for m in cls.get("methods", [])}


def compare_callables(before: dict[str, dict], after: dict[str, dict]) -> dict:
    out: dict = {"removed": sorted(set(before) - set(after)), "added": sorted(set(after) - set(before)),
                 "changed": []}
    for name in sorted(set(before) & set(after)):
        b, a = before[name]["signature"], after[name]["signature"]
        if norm(b) != norm(a):
            out["changed"].append({"name": name, "before": b, "after": a})
    return out


def main() -> None:
    b = json.loads((HERE / "before/api.json").read_text())
    a = json.loads((HERE / "after/api.json").read_text())
    b_classes = {c["name"]: c for c in b["classes"]}
    a_classes = {c["name"]: c for c in a["classes"]}
    diff: dict = {
        "import": {"before": b["module"], "after": a["module"]},
        "functions": compare_callables({f["name"]: f for f in b["functions"]},
                                       {f["name"]: f for f in a["functions"]}),
        "client": {"before_class": "PassboltClient", "after_class": "Client",
                   **compare_callables(methods(b_classes["PassboltClient"]), methods(a_classes["Client"]))},
        "client_is_context_manager": {"before": b_classes["PassboltClient"]["context_manager"],
                                      "after": a_classes["Client"]["context_manager"]},
    }
    renamed, b_only, changed_ctor = [], [], []
    a_names = set(a_classes) | {e["name"] for e in a["enums"]}
    for name, cls in b_classes.items():
        target = norm(name)
        if target != name and target in a_names:
            renamed.append([name, target])
        elif target not in a_names:
            b_only.append(name)
        if target in a_classes and "constructor" in cls:
            ca = a_classes[target].get("constructor", "")
            if norm(cls["constructor"]) != norm(ca):
                changed_ctor.append({"name": target, "before": cls["constructor"], "after": ca})
    b_norm = {norm(n) for n in b_classes} | {norm(e["name"]) for e in b["enums"]}
    diff["records"] = {
        "renamed": sorted(renamed),
        "only_before": sorted(b_only),
        "only_after": sorted(n for n in a_names if n not in b_norm),
        "constructor_changed": changed_ctor,
    }
    diff["exceptions"] = {
        "before": [e["name"] for e in b["exceptions"]] + [v["name"] for e in b["exceptions"] for v in e.get("variants", [])],
        "after": [e["name"] for e in a["exceptions"]] + [v["name"] for e in a["exceptions"] for v in e.get("variants", [])],
        "after_aliases": {x["name"]: x["target"] for x in a["aliases"]},
    }
    print(json.dumps(diff, indent=1))


if __name__ == "__main__":
    main()
