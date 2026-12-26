"""Lint: no failure in tools/ or the module may be skipped without a word.

python3 -I tests/lint-silent.py   (just py-lint, from the top of the repo)

It flags, in tools/*.py, an `except` whose whole body is `pass`, `continue`,
`return`, `return None` or an empty `return []` / `{}` / `()` / `""`; and in
tools/*.sh and modules/*.nix, a shell `|| true` or `|| :`. Such a line hides
a failure unless skipping is right, or the failure is counted where the user
sees it (a "could not check N" line). Each must carry a comment

    # skip-ok: <the reason>

on the flagged line (or the `except` line), or on the line just above the
statement (for shell, above the first line of a command continued with
backslashes). Before the tree, it checks
itself on planted examples, so a lint that flags nothing fails too.
"""

import ast
import os
import re
import subprocess
import sys
import tempfile

MARK = re.compile(r"#\s*skip-ok:\s*\S")
# `|| true`, or `|| :` on its own (`|| : > f` makes a file: no skip)
SHELL = re.compile(r"\|\|\s*(true\b|:\s*($|\)|;))")


def empty(v):
    """A return value that says nothing: None, or an empty literal."""
    if v is None:
        return True
    if isinstance(v, ast.Constant):
        return v.value is None or v.value == ""
    if isinstance(v, (ast.List, ast.Tuple, ast.Set)):
        return not v.elts
    return isinstance(v, ast.Dict) and not v.keys


def silent(stmt):
    if isinstance(stmt, (ast.Pass, ast.Continue)):
        return True
    return isinstance(stmt, ast.Return) and empty(stmt.value)


def marked(lines, *linenos):
    """Whether a skip-ok comment is on one of the lines or just above the first."""
    first = min(linenos)
    near = set(linenos) | {first - 1}
    return any(0 < n <= len(lines) and MARK.search(lines[n - 1]) for n in near)


def python(path):
    with open(path, encoding="utf-8") as f:
        src = f.read()
    lines = src.splitlines()
    for node in ast.walk(ast.parse(src, path)):
        if isinstance(node, ast.ExceptHandler) and len(node.body) == 1:
            stmt = node.body[0]
            if silent(stmt) and not marked(lines, node.lineno, stmt.lineno - 1, stmt.lineno):
                yield (
                    node.lineno,
                    lines[node.lineno - 1].strip() + " " + lines[stmt.lineno - 1].strip(),
                )


def shell(path):
    with open(path, encoding="utf-8") as f:
        lines = f.read().splitlines()
    for n, text in enumerate(lines, 1):
        if not SHELL.search(text):
            continue
        start = n  # the first line of a command continued with backslashes
        while start > 1 and lines[start - 2].rstrip().endswith("\\"):
            start -= 1
        if not marked(lines, *range(start, n + 1)):
            yield n, text.strip()


def lint(paths):
    """['path:line: text', ...] for every unmarked silent skip"""
    out = []
    for p in paths:
        check = python if p.endswith(".py") else shell
        out += [f"{p}:{n}: {t}" for n, t in sorted(check(p))]
    return out


PLANTED = {
    "a.py": (
        "def f(p):\n"
        "    for x in p:\n"
        "        try:\n"
        "            open(x)\n"
        "        except OSError:\n"
        "            continue\n"
        "    try:\n"
        "        return open(p).read()\n"
        "    except OSError:\n"
        "        return []\n"
        "    try:\n"
        "        pass\n"
        "    except (OSError, ValueError):\n"
        "        pass\n"
        "    try:\n"
        "        pass\n"
        "    except OSError:\n"
        "        return None\n"
        "    try:\n"
        "        pass\n"
        "    except OSError:  # skip-ok: the file is optional\n"
        "        pass\n"
        "    try:\n"
        "        pass\n"
        "    except OSError:\n"
        "        return False\n"
    ),
    "b.nix": (
        "''\n"
        "  restorecon /run || true\n"
        "  x=$(grep a b || :)\n"
        "  restorecon /etc || true  # skip-ok: best effort, the unit relabels again\n"
        "  # skip-ok: setfiles says what it could not label\n"
        "  setfiles -F /etc \\\n"
        "    /bin || true\n"
        "''\n"
    ),
}
WANT = ["a.py:5", "a.py:9", "a.py:13", "a.py:17", "b.nix:2", "b.nix:3"]


def self_test():
    """The lint flags the planted silent skips and leaves the marked ones."""
    with tempfile.TemporaryDirectory() as d:
        paths = []
        for name, text in PLANTED.items():
            paths.append(os.path.join(d, name))
            with open(paths[-1], "w") as f:
                f.write(text)
        got = [":".join(x.split(":")[:2]).removeprefix(d + "/") for x in lint(paths)]
    if got != WANT:
        sys.exit(f"lint-silent: the self-test failed: got {got}, want {WANT}")


def main():
    self_test()
    files = subprocess.run(
        ["git", "ls-files", "tools/*.py", "tools/*.sh", "modules/*.nix"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split()
    found = lint(files)
    for x in found:
        print(x)
    if found:
        print(
            f"lint-silent: {len(found)} failures skipped without a word: count them in a"
            " visible 'could not check' line, or add '# skip-ok: <reason>'",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
