"""The label manifest's format, shared by the tools that write and read it.

One line per store file whose label differs from the store default:

    <context> TAB <path> NEWLINE

compute-labels.py writes it; apply-labels.py (also for its record of what it
applied), image-file-contexts.py, selinux-why.py and predict-domains.py read
it. A file name can hold any byte but `/` and NUL, so a name may itself look
like a line break and the fields of another entry. Therefore:

- A path that has a control character, a line or paragraph separator, or a
  byte that is not UTF-8 is never written: the file keeps the store default.
- A reader takes a line only if it has exactly two fields, the context is a
  plain SELinux context (CONTEXT) and the path is an absolute, normalised path
  below the store with none of those characters. Every other line is rejected:
  a build-time caller says so and fails; apply-labels.py and selinux-why.py,
  which run on a machine, warn and drop the line.
"""

import re

STORE = "/nix/store"

# user:role:type:level, with an optional range and categories (s0-s0:c0.c1023)
CONTEXT = re.compile(
    r"[A-Za-z0-9_]+:[A-Za-z0-9_]+:[A-Za-z0-9_]+:s[0-9]+(?:-s[0-9]+)?(?::c[0-9]+(?:[.,]c[0-9]+)*)?"
)
# C0 and C1 control characters, DEL, the line and paragraph separators, and the
# lone surrogates that stand for bytes that are not UTF-8 (surrogateescape)
UNSAFE = re.compile("[\x00-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff]")


def safe_path(path, store=STORE):
    """Whether path can be an entry: below store, normalised, nothing UNSAFE."""
    root = store.rstrip("/") + "/"
    if not path.startswith(root) or UNSAFE.search(path):
        return False
    return all(c not in ("", ".", "..") for c in path[len(root) :].split("/"))


def line(ctx, path, store=STORE):
    """One manifest line; ValueError if a reader would reject it."""
    if not CONTEXT.fullmatch(ctx) or not safe_path(path, store):
        raise ValueError(f"not a manifest entry: {ctx!r} {path!r}")
    return f"{ctx}\t{path}\n"


def read(path, store=STORE, key=CONTEXT):
    """({path: first field}, [rejected lines, described]) of a file in this
    format. key is the pattern of the first field (apply-labels.py also keeps
    inode numbers in it)."""
    entries, bad = {}, []
    # newline="\n": only a line feed ends a line (not \r, as by default)
    with open(path, encoding="utf-8", errors="surrogateescape", newline="\n") as f:
        for n, text in enumerate(f, 1):
            fields = text.removesuffix("\n").split("\t")
            if (
                text.endswith("\n")
                and len(fields) == 2
                and key.fullmatch(fields[0])
                and safe_path(fields[1], store)
            ):
                entries[fields[1]] = fields[0]
            else:
                bad.append(f"{path}:{n}: rejected line {text!r}")
    return entries, bad
