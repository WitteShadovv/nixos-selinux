#!/usr/bin/env python3
"""Label NixOS' /etc image: every entry gets the label of its /etc path.

With the /etc overlay (system.etc.overlay), NixOS builds /etc as an erofs
image (the lower layer) from a composefs dump, one line per entry (its
nixos/modules/system/etc/build-composefs-dump.py):

    PATH SIZE MODE NLINK UID GID RDEV MTIME PAYLOAD CONTENT DIGEST [XATTR...]

(composefs-dump(5)), PATH relative to /etc. An entry of an erofs image
without a security.selinux attribute is file_t to the kernel, and the image
is read-only: nothing can label it later. Labelling through the overlay
does not help either: setting an attribute copies the file up into the
upper directory, where it hides what the next generation brings.

This adds the attribute to every line: the context the file contexts give
/etc + PATH for the entry's file type, exactly what restorecon would set
(the same lookup, file_contexts.local and .subs included). A hard link
(MODE "@..."), which has no inode of its own, keeps its line.

usage: label-etc-image.py --libselinux LIB --file-contexts FC < dump > labelled
"""

import argparse
import ctypes
import re
import sys

SELABEL_CTX_FILE = 0
SELABEL_OPT_PATH = 3
XATTR = "security.selinux"


class SelinuxOpt(ctypes.Structure):
    _fields_ = [("type", ctypes.c_int), ("value", ctypes.c_char_p)]


class Labeler:
    """selabel_open()/selabel_lookup_raw() through ctypes (as
    compute-labels.py does)."""

    def __init__(self, libselinux, file_contexts):
        self.lib = ctypes.CDLL(libselinux, use_errno=True)
        self.lib.selabel_open.restype = ctypes.c_void_p
        self.lib.selabel_open.argtypes = [ctypes.c_uint, ctypes.POINTER(SelinuxOpt), ctypes.c_uint]
        self.lib.selabel_lookup_raw.restype = ctypes.c_int
        self.lib.selabel_lookup_raw.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.c_char_p,
            ctypes.c_int,
        ]
        self.lib.freecon.argtypes = [ctypes.c_void_p]
        self.lib.freecon.restype = None
        opts = (SelinuxOpt * 1)(SelinuxOpt(SELABEL_OPT_PATH, file_contexts.encode()))
        self.hnd = self.lib.selabel_open(SELABEL_CTX_FILE, opts, 1)
        if not self.hnd:
            raise OSError(ctypes.get_errno(), f"selabel_open({file_contexts}) failed")

    def lookup(self, path, mode):
        """The context for path (bytes) with file type mode, or None (no match)."""
        con = ctypes.c_void_p()
        if self.lib.selabel_lookup_raw(self.hnd, ctypes.byref(con), path, mode) != 0:
            return None
        if not con.value:
            return None
        try:
            return ctypes.string_at(con.value)
        finally:
            self.lib.freecon(con)


# composefs-dump(5): "\\", "\n", "\r", "\t" and "\xHH"
SHORT = {b"\\": b"\\", b"n": b"\n", b"r": b"\r", b"t": b"\t"}


def unescape(field):
    """A dump field as the bytes it stands for."""

    def one(m):
        s = m.group(1)
        return bytes([int(s[1:], 16)]) if s[:1] == b"x" else SHORT[s]

    return re.sub(rb"\\(x[0-9a-fA-F]{2}|[\\nrt])", one, field)


def escape(data):
    """Bytes as a dump field: what build-composefs-dump.py escapes (and
    mkcomposefs reads back), \\xHH for everything else that is not printable."""
    out = bytearray()
    for b in data:
        c = bytes([b])
        if c in (b"\\", b"\n", b"\r", b"\t"):
            out += {b"\\": b"\\\\", b"\n": b"\\n", b"\r": b"\\r", b"\t": b"\\t"}[c]
        elif c in (b" ", b"=") or not 0x20 <= b <= 0x7E:
            out += b"\\x%02x" % b
        else:
            out += c
    return bytes(out)


def label(lines, labeler):
    """The dump's lines with the label appended to each; raises ValueError
    for a line it does not understand or a path the contexts have no entry
    for (restorecon would leave such a file alone: here it would be file_t)."""
    out = []
    for n, line in enumerate(lines, 1):
        if not line.strip():
            out.append(line)
            continue
        fields = line.split(b" ")
        if len(fields) < 11:
            raise ValueError(f"line {n}: {len(fields)} fields, expected at least 11: {line!r}")
        if any(f.split(b"=", 1)[0] == XATTR.encode() for f in fields[11:]):
            raise ValueError(f"line {n}: already labelled: {line!r}")
        if fields[2].startswith(b"@"):
            out.append(line)  # a hard link: the inode is another line's
            continue
        rel = unescape(fields[0])
        if not rel.startswith(b"/"):
            raise ValueError(f"line {n}: not an absolute path: {line!r}")
        path = b"/etc" + (rel if rel != b"/" else b"")
        ctx = labeler.lookup(path, int(fields[2], 8))
        if ctx is None:
            raise ValueError(f"line {n}: no file context for {path!r}")
        out.append(line + b" " + XATTR.encode() + b"=" + escape(ctx + b"\0"))
    return out


def main():
    p = argparse.ArgumentParser(prog="label-etc-image", description=__doc__.split("\n", 1)[0])
    p.add_argument("--libselinux", required=True)
    p.add_argument("--file-contexts", required=True)
    args = p.parse_args()
    labeler = Labeler(args.libselinux, args.file_contexts)
    lines = sys.stdin.buffer.read().split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    try:
        out = label(lines, labeler)
    except ValueError as e:
        sys.exit(f"label-etc-image: {e}")
    sys.stdout.buffer.write(b"".join(x + b"\n" for x in out))


if __name__ == "__main__":
    main()
