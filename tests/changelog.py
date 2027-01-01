"""docs/changelog.py: the entries' format, the joined section and the notes:
python3 -I tests/changelog.py docs/changelog.py   (just test-applier)"""

import importlib.util
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("changelog", sys.argv[1])
changelog = importlib.util.module_from_spec(spec)
spec.loader.exec_module(changelog)

TMP = tempfile.TemporaryDirectory()
OLD = "## 0.1.0\n\nFirst.\n\nSecond\nparagraph.\n\n### Fixed\n\n- An old entry\n  of two lines.\n"


def repo(files):
    root = Path(tempfile.mkdtemp(dir=TMP.name))
    (root / "changelog.d").mkdir()
    (root / "changelog.d/README.md").write_text("# Entries\n")
    (root / "CHANGELOG.md").write_text("# Changelog\n\nIntro.\n\n" + OLD)
    for name, text in files.items():
        (root / "changelog.d" / name).write_text(text)
    return root


def state(root):
    return {p.name: p.read_text() for p in root.rglob("*.md")}


def refuses(run, *args):
    try:
        run(*args)
    except SystemExit as e:
        return e.code not in (None, 0)
    return False


good = {
    "b-two.services.md": "- Service b\n  starts.\n- Service c starts.\n",
    "a.services.md": "- Service a starts.\n\n  ```sh\n  one\n  two\n  ```\n",
    "z.update.md": "- **Look** [here](docs/a.md#b)\n  and [there](https://a.org).\n  - Inner.\n",
}
assert not list(changelog.check(repo(good)))
for name, text in {
    "a.md": "- No topic.\n",
    "a.fixed.md": "- An unknown topic.\n",
    "A_b.services.md": "- Not that name.\n",
    "a.services.txt": "- No Markdown.\n",
    "empty.services.md": "\n",
    "prose.services.md": "Prose.\n",
    "indented.services.md": "  Not at the margin.\n",
    "heading.services.md": "- An entry.\n\n### Services\n",
    "lazy.services.md": "- An entry\nwithout the spaces.\n",
    "old.services.md": "- An old entry\n  of two lines.\n",
}.items():
    bad = repo({name: text})
    before = state(bad)
    assert [m.split(":")[0] for m in changelog.check(bad)] == [name], name
    assert refuses(changelog.main, ["check"], bad), name
    assert refuses(changelog.join, bad, "0.2.0") and state(bad) == before, name

for files, version in (({}, "0.2.0"), (good, "0.1.0"), (good, "v0.2.0"), (good, "next")):
    root = repo(files)
    before = state(root)
    assert refuses(changelog.join, root, version) and state(root) == before, version

root = repo(good)
changelog.join(root, "0.2.0")
SECTION = """\
### Before you update

- **Look** [here](docs/a.md#b)
  and [there](https://a.org).
  - Inner.

### Services

- Service a starts.

  ```sh
  one
  two
  ```
- Service b
  starts.
- Service c starts.
"""
assert state(root) == {
    "README.md": "# Entries\n",
    "CHANGELOG.md": f"# Changelog\n\nIntro.\n\n## 0.2.0\n\n{SECTION}\n{OLD}",
}, state(root)

NOTES = SECTION.strip()
for wrapped, want in (
    ("docs/a.md#b", "https://github.com/WitteShadovv/nixos-selinux/blob/v0.2.0/docs/a.md#b"),
    (")\n  and", ") and"),
    ("b\n  starts", "b starts"),
):
    assert wrapped in NOTES
    NOTES = NOTES.replace(wrapped, want)
assert changelog.notes(root, "0.2.0") == NOTES, changelog.notes(root, "0.2.0")
assert changelog.notes(root, "0.1.0") == (
    "First.\n\nSecond paragraph.\n\n### Fixed\n\n- An old entry of two lines."
)
assert refuses(changelog.notes, root, "0.3.0")
print("changelog: ok")
