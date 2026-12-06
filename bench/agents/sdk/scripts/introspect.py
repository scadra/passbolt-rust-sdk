"""Mechanical API reference of an installed Python module, by introspection.

Usage: <venv>/bin/python introspect.py <module> --markdown out.md --json out.json

Only inspect.signature, __doc__, the class hierarchy and the source of the generated functions
are read: nothing is written by hand. Formatting rules (the only transformations):
- annotations given as strings by UniFFI ("typing.Optional[str]") are printed without the
  quotes and without the ``typing.`` prefix;
- a UniFFI default (the sentinel ``_DEFAULT`` in the signature) is replaced by the value the
  generated body assigns to it (``if x is _DEFAULT: x = <value>``), read with ``ast``;
- members of ``object``/``Exception``/``enum`` and names starting with ``_`` are skipped.
"""

from __future__ import annotations

import argparse
import enum
import importlib
import inspect
import json
import re
import textwrap
from typing import Any


def clean_annotation(text: str) -> str:
    text = text.strip("'\"")
    text = re.sub(r"\btyping\.", "", text)
    return text.replace("'", "").replace('"', "")


def defaults_from_source(func: Any) -> dict[str, str]:
    """The values UniFFI assigns to parameters left at the ``_DEFAULT`` sentinel.

    The generated body reads ``if x is _DEFAULT:`` then ``x = <value>`` (``self.x = <value>`` in
    a record constructor) on the next line; a
    regex rather than ``ast`` because the generated async bodies are not consistently indented.
    """
    try:
        source = inspect.getsource(func)
    except (OSError, TypeError):
        return {}
    # Functions assign ``x = value``, record constructors ``self.x = value``.
    pattern = re.compile(r"^\s*if (\w+) is _DEFAULT:\s*\n\s*(?:self\.)?\1 = (.+?)\s*$", re.M)
    return {name: value for name, value in pattern.findall(source)}


def render_signature(func: Any, skip_first: bool = False) -> str:
    try:
        sig = inspect.signature(func)
    except (TypeError, ValueError):
        return "(...)"
    resolved = defaults_from_source(func)
    parts: list[str] = []
    seen_kw_only = False
    params = list(sig.parameters.values())
    if skip_first and params and params[0].name in ("self", "cls"):
        params = params[1:]
    for param in params:
        if param.kind is inspect.Parameter.KEYWORD_ONLY and not seen_kw_only:
            parts.append("*")
            seen_kw_only = True
        if param.kind is inspect.Parameter.VAR_POSITIONAL:
            seen_kw_only = True
        text = param.name
        if param.kind is inspect.Parameter.VAR_POSITIONAL:
            text = "*" + text
        elif param.kind is inspect.Parameter.VAR_KEYWORD:
            text = "**" + text
        if param.annotation is not inspect.Parameter.empty:
            annotation = param.annotation
            annotation = annotation if isinstance(annotation, str) else inspect.formatannotation(annotation)
            annotation = clean_annotation(annotation)
            if param.default is not inspect.Parameter.empty and param.name in resolved:
                annotation = re.sub(r"^Union\[object, (.*)\]$", r"\1", annotation)
            text += f": {annotation}"
        if param.default is not inspect.Parameter.empty:
            if param.name in resolved:
                value = resolved[param.name]
            else:
                value = repr(param.default)
            text += f" = {value}"
        parts.append(text)
    out = "(" + ", ".join(parts) + ")"
    if sig.return_annotation is not inspect.Signature.empty:
        ret = sig.return_annotation
        ret = ret if isinstance(ret, str) else inspect.formatannotation(ret)
        out += f" -> {clean_annotation(ret)}"
    return out


def doc_of(obj: Any) -> str:
    """The object's own docstring: a class does not inherit the one of its base."""
    doc = vars(obj).get("__doc__") if inspect.isclass(obj) else getattr(obj, "__doc__", None)
    return inspect.cleandoc(doc).strip() if isinstance(doc, str) else ""


SKIP_BASES = (object, BaseException, Exception, enum.Enum, enum.IntEnum, int)


def is_skipped_owner(owner: type) -> bool:
    return owner in SKIP_BASES or owner.__module__ in ("builtins", "enum", "abc", "typing")


def class_members(cls: type) -> list[tuple[str, str, Any]]:
    """(name, kind, function) of the public methods, inherited ones included."""
    members: list[tuple[str, str, Any]] = []
    seen: set[str] = set()
    for owner in cls.__mro__:
        if is_skipped_owner(owner):
            continue
        for name, raw in vars(owner).items():
            if name.startswith("_") or name in seen:
                continue
            if isinstance(raw, classmethod):
                members.append((name, "classmethod", raw.__func__))
            elif isinstance(raw, staticmethod):
                members.append((name, "staticmethod", raw.__func__))
            elif inspect.isfunction(raw):
                members.append((name, "method", raw))
            else:
                continue
            seen.add(name)
    return sorted(members, key=lambda m: m[0])


def describe_class(name: str, cls: type) -> dict[str, Any]:
    bases = [b.__qualname__ for b in cls.__bases__ if b is not object]
    entry: dict[str, Any] = {"name": name, "bases": bases, "doc": doc_of(cls)}
    if issubclass(cls, enum.Enum):
        entry["kind"] = "enum"
        entry["members"] = [f"{m.name} = {m.value!r}" for m in cls]
        return entry
    if issubclass(cls, BaseException):
        entry["kind"] = "exception"
    else:
        entry["kind"] = "class"
    init = vars(cls).get("__init__")
    if init is None:
        for owner in cls.__mro__[1:]:
            if is_skipped_owner(owner):
                continue
            if "__init__" in vars(owner):
                init = vars(owner)["__init__"]
                break
    if init is not None and inspect.isfunction(init):
        entry["constructor"] = render_signature(init, skip_first=True)
    entry["methods"] = [
        {
            "name": m,
            "kind": kind,
            "signature": render_signature(fn, skip_first=kind in ("method", "classmethod")),
            "doc": doc_of(fn),
        }
        for m, kind, fn in class_members(cls)
    ]
    entry["context_manager"] = hasattr(cls, "__enter__") or hasattr(cls, "__aenter__")
    # Nested exception variants (UniFFI errors: PassboltError.Api, ...).
    variants = []
    for attr, value in vars(cls).items():
        if attr.startswith("_"):
            continue
        if inspect.isclass(value) and issubclass(value, cls):
            variants.append(describe_class(f"{name}.{attr}", value))
    if variants:
        entry["variants"] = variants
    return entry


def public_names(module: Any) -> list[str]:
    names = getattr(module, "__all__", None)
    if names is None:
        names = [n for n in vars(module) if not n.startswith("_")]
    return list(names)


def collect(module_name: str) -> dict[str, Any]:
    module = importlib.import_module(module_name)
    result: dict[str, Any] = {"module": module_name, "doc": doc_of(module), "functions": [], "classes": [],
                              "exceptions": [], "enums": [], "aliases": []}
    for name in public_names(module):
        obj = getattr(module, name)
        if inspect.ismodule(obj):
            continue
        if inspect.isclass(obj):
            if obj.__module__ in ("builtins", "typing", "enum", "abc", "dataclasses", "asyncio", "threading", "ctypes"):
                continue
            qual = obj.__qualname__
            if qual != name:
                result["aliases"].append({"name": name, "target": qual})
                continue
            entry = describe_class(name, obj)
            bucket = {"enum": "enums", "exception": "exceptions", "class": "classes"}[entry["kind"]]
            result[bucket].append(entry)
        elif inspect.isfunction(obj) or inspect.isbuiltin(obj):
            if getattr(obj, "__module__", "").split(".")[0] in ("typing", "builtins", "enum", "asyncio"):
                continue
            result["functions"].append({"name": name, "signature": render_signature(obj), "doc": doc_of(obj)})
    for key in ("functions", "classes", "exceptions", "enums", "aliases"):
        result[key].sort(key=lambda e: e["name"])
    return result


def md_doc(doc: str) -> list[str]:
    return [doc, ""] if doc else []


def md_class(entry: dict[str, Any], level: str = "###") -> list[str]:
    bases = f"({', '.join(entry['bases'])})" if entry["bases"] else ""
    lines = [f"{level} `{entry['name']}{bases}`", ""]
    lines += md_doc(entry["doc"])
    if entry["kind"] == "enum":
        lines += [f"- `{m}`" for m in entry["members"]] + [""]
        return lines
    if "constructor" in entry:
        lines += [f"Constructor: `{entry['name']}{entry['constructor']}`", ""]
    for method in entry.get("methods", []):
        prefix = "" if method["kind"] == "method" else f"{method['kind']} "
        lines.append(f"- {prefix}`{method['name']}{method['signature']}`")
        if method["doc"]:
            lines += ["  " + l if l else "" for l in method["doc"].splitlines()]
    if entry.get("methods"):
        lines.append("")
    for variant in entry.get("variants", []):
        lines += md_class(variant, level + "#")
    return lines


def to_markdown(api: dict[str, Any]) -> str:
    lines = [f"## API reference of `{api['module']}`", "",
             "Generated by introspection of the installed module (signatures and docstrings).", ""]
    lines += md_doc(api["doc"])
    lines += ["### Functions", ""]
    for fn in api["functions"]:
        lines.append(f"- `{fn['name']}{fn['signature']}`")
        if fn["doc"]:
            lines += ["  " + l if l else "" for l in fn["doc"].splitlines()]
    lines += ["", "### Exceptions", ""]
    for entry in api["exceptions"]:
        lines += md_class(entry, "####")
    if api["aliases"]:
        lines += ["Aliases exported by the module:", ""]
        lines += [f"- `{a['name']}` = `{a['target']}`" for a in api["aliases"]] + [""]
    lines += ["### Enums", ""]
    for entry in api["enums"]:
        lines += md_class(entry, "####")
    lines += ["### Classes and records", ""]
    for entry in api["classes"]:
        lines += md_class(entry, "####")
    return "\n".join(lines).rstrip() + "\n"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("module")
    parser.add_argument("--markdown", required=True)
    parser.add_argument("--json", required=True)
    args = parser.parse_args()
    api = collect(args.module)
    with open(args.json, "w") as f:
        json.dump(api, f, indent=1)
    with open(args.markdown, "w") as f:
        f.write(to_markdown(api))


if __name__ == "__main__":
    main()
