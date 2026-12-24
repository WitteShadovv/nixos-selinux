#!/usr/bin/env python3
"""The file contexts a read-only store image is labelled with while it is
built (mkfs.erofs --file-contexts), so that every file in it carries the
label the store labeller (apply-labels.py) gives it on a running system:

- the policy's file contexts, with the line that leaves the store's content
  to the labeller (/nix/store/.+ <<none>>) replaced by the store default;
- every path of the label manifest as a specification of its own, but empty
  regular files, which the labeller leaves at the default (in an optimised
  store all empty files are one inode);
- aliases: a path that gets another path's manifest label (<toplevel>/init,
  a copy of systemd's program).

What else the image holds (a root file system's /etc or /var) is labelled by
the policy's own specifications, as setfiles would label it: the other context
files (homedirs, local, subs, subs_dist) are copied next to the new one. Not
the compiled .bin files: libselinux prefers file_contexts.bin to the text when
both are there, and would never see the changes.
"""

import argparse
import os
import re
import shutil
import stat
import sys

# the shared helpers (selinux_lib.py, next to this file); no bytecode cache,
# which would be written into the tool's store path
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import selinux_lib  # noqa: E402
from selinux_lib import STORE  # noqa: E402

# the store's line in the policy (the NixOS add-on module's file contexts)
STORE_LINE = re.compile(r"/nix/store/\.\+\s+<<none>>\s*")
SIBLINGS = ("homedirs", "local", "subs", "subs_dist")
# characters a file_contexts regex gives a meaning to
SPECIAL = re.compile(r"([.^$?*+|\[\](){}\\])")
# a byte that is not printable ASCII (blank, control, or part of a character
# that is not ASCII)
NOT_PLAIN = re.compile(rb"[^!-~]")


def literal(path):
    """A file_contexts specification that matches exactly this path. Fields are
    separated by whitespace, and libselinux refuses a whole file for one byte
    that is not ASCII, so each byte that is not printable ASCII is written as
    its code (the specification is then a regular expression, which still
    matches nothing else: libselinux compares bytes)."""
    escaped = SPECIAL.sub(r"\\\1", path).encode("utf-8", "surrogateescape")
    return NOT_PLAIN.sub(lambda m: b"\\x%02x" % m.group()[0], escaped).decode("ascii")


def empty_file(path):
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    return stat.S_ISREG(st.st_mode) and st.st_size == 0


def main():
    ap = argparse.ArgumentParser(
        prog="image-file-contexts",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("--file-contexts", required=True, help="the policy's file_contexts")
    ap.add_argument("--manifest", required=True, help="the label manifest (manifest.tsv)")
    ap.add_argument("--default-context", required=True, help="the store default")
    ap.add_argument(
        "--alias",
        action="append",
        default=[],
        metavar="PATH=LIKE",
        help="give PATH the manifest label of LIKE (as apply-labels.py --alias)",
    )
    ap.add_argument("--out", required=True, help="directory to write the context files to")
    ap.add_argument("--store", default=STORE, help="the store's directory (tests use another)")
    args = ap.parse_args()

    manifest, bad = selinux_lib.read_manifest(args.manifest, args.store)
    if bad:
        print("\n".join(bad), file=sys.stderr)
        sys.exit(f"{args.manifest} is not a valid label manifest")
    selinux_lib.with_aliases(manifest, args.alias)
    specials = {p: ctx for p, ctx in manifest.items() if not empty_file(p)}

    os.makedirs(args.out, exist_ok=True)
    replaced = 0
    with open(args.file_contexts, encoding="utf-8", errors="surrogateescape") as src:
        lines = src.read().split("\n")
    with open(
        os.path.join(args.out, "file_contexts"), "w", encoding="utf-8", errors="surrogateescape"
    ) as f:
        for line in lines:
            if STORE_LINE.fullmatch(line):
                replaced += 1
                line = f"{STORE}/.+\t{args.default_context}"
            f.write(line + "\n")
        # Exact paths win over every regular expression, so where these go
        # does not matter; at the end, a path written as one (whitespace)
        # comes after the store default and wins too.
        f.write("\n# the label manifest\n")
        for p, ctx in sorted(specials.items()):
            f.write(f"{literal(p)}\t{ctx}\n")
    if replaced != 1:
        sys.exit(f"{args.file_contexts}: expected one line '{STORE}/.+ <<none>>', found {replaced}")

    for name in SIBLINGS:
        sibling = f"{args.file_contexts}.{name}"
        if os.path.exists(sibling):
            shutil.copyfile(sibling, os.path.join(args.out, f"file_contexts.{name}"))

    print(
        f"image file contexts: {len(specials)} paths of the manifest,"
        f" {len(manifest) - len(specials)} empty files left at the default"
    )


if __name__ == "__main__":
    main()
