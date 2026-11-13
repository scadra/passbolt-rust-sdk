"""Checks the ```python examples of a Markdown page against the installed passbolt package.

The examples are fragments (`client` comes from an earlier one), so they are not run: each one is
parsed, then every name it reads from the package must exist, and every call to the package or to
a client must match the signature, its keyword arguments included. A renamed method, a dropped
option or a misspelt enum member fails the check, as it would fail a reader who copies it.

    python packaging/python/doc_examples.py docs/sdk/python.md
"""

import ast
import inspect
import re
import sys
from pathlib import Path

import passbolt

CLIENT_NAMES = {"client"}
FENCE = re.compile(r"^```python\n(.*?)^```$", re.DOTALL | re.MULTILINE)


def attribute_chain(node: ast.AST) -> list[str]:
    """The dotted names of `a.b.c`, outermost first, or [] when it does not start with a name."""
    names = []
    while isinstance(node, ast.Attribute):
        names.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return []
    names.append(node.id)
    return names[::-1]


def resolve(chain: list[str], client_class: type) -> object:
    """The object `chain` names in the package, `client.x` being looked up on the client class."""
    root, *rest = chain
    target: object = client_class if root in CLIENT_NAMES else passbolt
    for name in rest:
        if not hasattr(target, name):
            raise LookupError(f"{'.'.join(chain)}: {name} does not exist")
        target = getattr(target, name)
    return target


def check_call(call: ast.Call, target: object, label: str) -> None:
    """Fails when the arguments of `call` do not bind to the signature of `target`."""
    try:
        signature = inspect.signature(target)
    except (TypeError, ValueError):
        return
    if inspect.isclass(target) is False and label.split(".")[0] in CLIENT_NAMES:
        signature = signature.replace(parameters=list(signature.parameters.values())[1:])
    if any(isinstance(arg, ast.Starred) for arg in call.args) or any(k.arg is None for k in call.keywords):
        return
    try:
        signature.bind(*range(len(call.args)), **{k.arg: None for k in call.keywords})
    except TypeError as error:
        raise LookupError(f"{label}(): {error}") from None


def check_example(source: str, client_class: type) -> list[str]:
    """The problems of one example, empty when it matches the package."""
    problems = []
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.AsyncWith):
            client_class = passbolt.AsyncClient
    for node in ast.walk(tree):
        if not isinstance(node, (ast.Attribute, ast.Call)):
            continue
        chain = attribute_chain(node.func if isinstance(node, ast.Call) else node)
        if len(chain) < 2 or chain[0] not in CLIENT_NAMES | {"passbolt"}:
            continue
        try:
            target = resolve(chain, client_class)
            if isinstance(node, ast.Call):
                check_call(node, target, ".".join(chain))
        except LookupError as error:
            problems.append(f"line {node.lineno}: {error}")
    return list(dict.fromkeys(problems))


def main(page: str) -> int:
    examples = FENCE.findall(Path(page).read_text())
    if not examples:
        print(f"{page}: no python example", file=sys.stderr)
        return 1
    failed = 0
    for number, source in enumerate(examples, 1):
        for problem in check_example(source, passbolt.Client):
            print(f"{page}, example {number}, {problem}", file=sys.stderr)
            failed += 1
    print(f"{page}: {len(examples)} examples, {failed} problem(s)")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
