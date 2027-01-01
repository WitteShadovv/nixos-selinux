#!/usr/bin/env python3
"""The changelog's entries: one file per change in changelog.d/ (its README.md
has the format), so that two pull requests do not conflict in CHANGELOG.md.

  python3 -I docs/changelog.py check           names and format (`just lint`)
  python3 -I docs/changelog.py join VERSION    move the entries into a new
                                               section of CHANGELOG.md
  python3 -I docs/changelog.py notes VERSION   print a version's section for its
                                               GitHub release
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPO = "https://github.com/WitteShadovv/nixos-selinux"
# The <topic> in <name>.<topic>.md and its heading, in the changelog's order
TOPICS = {
    "update": "Before you update",
    "logins": "Confined logins",
    "services": "Services",
    "system": "System and builds",
    "tools": "Tools",
    "tests": "Tests",
}
NAME = re.compile(rf"[a-z0-9-]+\.({'|'.join(TOPICS)})\.md")
# A link into the repository
LINK = re.compile(r"\]\((?!\w+:|#)")
# A line break inside a paragraph, which GitHub shows as one in release notes.
# Not in a code block, and not before a list item or a heading.
WRAP = re.compile(r"(```.*?```\n?)|(?<!\n)\n *(?!\s|- |\d+\. |#|```)", re.S)


def entries(root):
    return sorted(p for p in (root / "changelog.d").iterdir() if p.name != "README.md")


def check(root):
    changelog = (root / "CHANGELOG.md").read_text()
    for path in entries(root):
        text = path.read_text().strip("\n")
        if not NAME.fullmatch(path.name):
            yield f"{path.name}: the name is not <name>.<topic>.md with one of {', '.join(TOPICS)}"
        elif not text.startswith("- ") or re.search(r"^(?!- |  |$)", text, re.M):
            yield f"{path.name}: not a list (`- `, and two spaces before the lines that follow)"
        elif text in changelog:
            yield f"{path.name}: CHANGELOG.md has this text already, delete the file"


def join(root, version):
    path = root / "CHANGELOG.md"
    old = path.read_text()
    files = entries(root)
    if wrong := list(check(root)):
        sys.exit("\n".join(wrong))
    if not files or not re.fullmatch(r"\d+\.\d+\.\d+", version) or f"\n## {version}\n" in old:
        sys.exit("changelog.d/ is empty, or this is no new version like 0.1.0")
    new = f"## {version}\n\n"
    for topic, heading in TOPICS.items():
        if texts := [p.read_text().strip("\n") for p in files if p.name.endswith(f".{topic}.md")]:
            new += "\n".join([f"### {heading}\n", *texts]) + "\n\n"
    top = old.index("\n## ") + 1
    path.write_text(old[:top] + new + old[top:])
    for p in files:
        p.unlink()


def notes(root, version):
    parts = re.split(r"^## (.*)\n", (root / "CHANGELOG.md").read_text(), flags=re.M)
    text = dict(zip(parts[1::2], parts[2::2], strict=True)).get(version, "").strip()
    if not text:
        sys.exit(f"CHANGELOG.md has no section {version}")
    text = WRAP.sub(lambda m: m[1] or " ", text)
    return LINK.sub(f"]({REPO}/blob/v{version}/", text)


def main(args, root=ROOT):
    match args:
        case ["check"]:
            sys.exit("\n".join(check(root)) or None)
        case ["join", version]:
            join(root, version)
        case ["notes", version]:
            print(notes(root, version))
        case _:
            sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
