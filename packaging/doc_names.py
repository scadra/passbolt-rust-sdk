"""Checks that the examples of a language page call methods that exist, with arguments they take.

The pages of the compiled languages are fragments (`client` comes from an earlier example), so
they are not compiled: each call on a client, or on the client class, is looked up in the
sources of the binding (the generated one and the hand-written wrappers), and each argument
named in the call (`search = "github"` in Kotlin, `search:` in Swift and Ruby) must be a
parameter of that method. A renamed method or a dropped option fails the check.

    python3 packaging/doc_names.py kotlin docs/sdk/android.md bindings/kotlin
    python3 packaging/doc_names.py swift docs/sdk/swift.md bindings/swift packaging/swift/Sources
    python3 packaging/doc_names.py ruby docs/sdk/ruby.md bindings/ruby packaging/ruby
"""

import re
import sys
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Language:
    fence: str
    suffixes: tuple[str, ...]
    receivers: str
    declaration: str
    named_argument: str
    parameter: str


LANGUAGES = {
    "kotlin": Language(
        fence="kotlin",
        suffixes=(".kt",),
        receivers=r"client|PassboltClient|AsyncPassboltClient",
        declaration=r"\bfun\s+`?{name}`?\s*\(",
        named_argument=r"^\s*(\w+)\s*=(?!=)",
        parameter=r"^\s*(?:vararg\s+)?`?(\w+)`?\s*:",
    ),
    "swift": Language(
        fence="swift",
        suffixes=(".swift",),
        receivers=r"client|PassboltClient|AsyncPassboltClient",
        declaration=r"\bfunc\s+{name}\s*\(",
        named_argument=r"^\s*(\w+)\s*:",
        parameter=r"^\s*(\w+)(?:\s+\w+)?\s*:",
    ),
    "ruby": Language(
        fence="ruby",
        suffixes=(".rb",),
        receivers=r"client|Passbolt::Client|Passbolt",
        declaration=r"\bdef\s+(?:self\.)?{name}\b\s*\(",
        named_argument=r"^\s*(\w+):(?!:)",
        parameter=r"^\s*\**&?(\w+)\s*(?::|=|$)",
    ),
}


def balanced(text: str, start: int) -> str:
    """The text between the parenthesis at `start` and the one that closes it."""
    depth = 0
    for index in range(start, len(text)):
        if text[index] in "([{":
            depth += 1
        elif text[index] in ")]}":
            depth -= 1
            if depth == 0:
                return text[start + 1 : index]
    return text[start + 1 :]


def top_level(arguments: str) -> list[str]:
    """The arguments of a call, split on the commas that are not nested."""
    parts, depth, current = [], 0, ""
    for char in arguments:
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        if char == "," and depth == 0:
            parts.append(current)
            current = ""
        else:
            current += char
    parts.append(current)
    return [part for part in parts if part.strip()]


def parameters(language: Language, sources: str, name: str) -> list[set[str]] | None:
    """The parameter names of each declaration of `name`; None when there is none."""
    found = []
    for match in re.finditer(language.declaration.format(name=re.escape(name)), sources):
        names = set()
        for part in top_level(balanced(sources, match.end() - 1)):
            if part.strip().startswith("**"):
                names.add("**")
            parameter = re.match(language.parameter, part)
            if parameter:
                names.add(parameter.group(1))
        found.append(names)
    return found or None


def check(language: Language, page: str, sources: str) -> tuple[int, list[str]]:
    """The number of examples of `page` and the problems found in them."""
    examples = re.findall(rf"^```{language.fence}\n(.*?)^```$", Path(page).read_text(), re.DOTALL | re.MULTILINE)
    problems = []
    call = re.compile(rf"\b(?:{language.receivers})\.(\w+)\s*\(")
    for number, example in enumerate(examples, 1):
        for match in call.finditer(example):
            name = match.group(1)
            declarations = parameters(language, sources, name)
            line = example[: match.start()].count("\n") + 1
            if declarations is None:
                problems.append(f"example {number}, line {line}: {name} does not exist")
                continue
            arguments = top_level(balanced(example, match.end() - 1))
            named = {m.group(1) for part in arguments if (m := re.match(language.named_argument, part))}
            if not any(named <= declared or "**" in declared for declared in declarations):
                problems.append(f"example {number}, line {line}: no {name} takes {sorted(named)}")
    return len(examples), problems


def main(language_name: str, page: str, *roots: str) -> int:
    language = LANGUAGES[language_name]
    sources = "\n".join(
        path.read_text(errors="replace")
        for root in roots
        for path in sorted(Path(root).rglob("*"))
        if path.suffix in language.suffixes
    )
    if not sources:
        print(f"no {language_name} source under {', '.join(roots)}", file=sys.stderr)
        return 1
    count, problems = check(language, page, sources)
    for problem in problems:
        print(f"{page}, {problem}", file=sys.stderr)
    print(f"{page}: {count} examples, {len(problems)} problem(s)")
    return 1 if problems or count == 0 else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
