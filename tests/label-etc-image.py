"""What tools/label-etc-image.py makes of a composefs dump of /etc:
python3 -I tests/label-etc-image.py tools/label-etc-image.py   (just test-applier)"""

import importlib.util
import io
import stat
import sys
import types

spec = importlib.util.spec_from_file_location("label_etc_image", sys.argv[1])
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)


class Fake:
    """The lookups the tool makes, answered like Fedora's contexts would."""

    def __init__(self):
        self.asked = []

    def lookup(self, path, mode):
        self.asked.append((path, stat.S_IFMT(mode)))
        if path == b"/etc/nowhere":
            return None
        if stat.S_ISLNK(mode):
            return "system_u:object_r:etc_t:s0"
        if path == b"/etc/shadow":
            return "system_u:object_r:shadow_t:s0"
        return "system_u:object_r:etc_t:s0"


# as nixos/modules/system/etc/build-composefs-dump.py writes it: the root, a
# directory, a symlink, an inlined file (its content escaped), a file served
# from the data layer, a name with an escape, a hard link
DUMP = [
    b"/ 4096 40755 1 0 0 0 0.0 - - -",
    b"/ssh 4096 40755 1 0 0 0 1.0 - - -",
    b"/ssh/sshd_config 100 120777 1 0 0 0 1.0 /nix/store/abc-sshd_config - -",
    b"/shadow 6 100640 1 0 0 0 1.0 - a\\x20b=\\n -",
    b"/big 5000 100644 1 0 0 0 1.0 big - -",
    b"/odd\\x20name 0 100644 1 0 0 0 1.0 - - -",
    b"/linked 0 @100644 1 0 0 0 1.0 big - -",
]

fake = Fake()
out = tool.label(DUMP, fake)
x = " security.selinux=system_u:object_r:{}_t:s0\\x00"
want = [
    DUMP[0] + x.format("etc").encode(),
    DUMP[1] + x.format("etc").encode(),
    DUMP[2] + x.format("etc").encode(),
    DUMP[3] + x.format("shadow").encode(),
    DUMP[4] + x.format("etc").encode(),
    DUMP[5] + x.format("etc").encode(),
    DUMP[6],
]
assert out == want, "\n".join(map(repr, out))
# looked up as /etc paths, with their file types, unescaped
assert fake.asked == [
    (b"/etc", stat.S_IFDIR),
    (b"/etc/ssh", stat.S_IFDIR),
    (b"/etc/ssh/sshd_config", stat.S_IFLNK),
    (b"/etc/shadow", stat.S_IFREG),
    (b"/etc/big", stat.S_IFREG),
    (b"/etc/odd name", stat.S_IFREG),
], fake.asked
print("ok   every entry labelled as its /etc path, a hard link left alone")

assert tool.unescape(b"a\\x20b\\\\c\\nd\\te") == b"a b\\c\nd\te"
assert tool.escape(b"a b=c\\\n\0\xff") == b"a\\x20b\\x3dc\\\\\\n\\x00\\xff"
assert tool.unescape(tool.escape(bytes(range(256)))) == bytes(range(256))
print("ok   the dump's escapes, both ways")

for bad, why in (
    (b"/a 0 100644 1 0 0 0", "fields"),
    (DUMP[1] + b" security.selinux=x", "already labelled"),
    (b"/nowhere 0 100644 1 0 0 0 1.0 - - -", "no file context"),
    (b"rel 0 100644 1 0 0 0 1.0 - - -", "absolute"),
):
    try:
        tool.label([bad], Fake())
    except ValueError as e:
        assert why in str(e), (bad, e)
    else:
        raise AssertionError(f"accepted {bad!r}")
print("ok   what it does not understand stops the build")


def main(dump):
    """The tool's run on these bytes: its exit status and what it writes"""
    tool.selinux_lib.FileContexts = lambda lib, contexts: Fake()
    argv, stdin, stdout = sys.argv, sys.stdin, sys.stdout
    sys.argv = ["label-etc-image", "--libselinux", "x", "--file-contexts", "x"]
    sys.stdin = types.SimpleNamespace(buffer=io.BytesIO(dump))
    sys.stdout = types.SimpleNamespace(buffer=io.BytesIO())
    try:
        tool.main()
        return None, sys.stdout.buffer.getvalue()
    except SystemExit as e:
        return e.code, sys.stdout.buffer.getvalue()
    finally:
        sys.argv, sys.stdin, sys.stdout = argv, stdin, stdout


assert main(b"\n".join(DUMP) + b"\n") == (None, b"\n".join(want) + b"\n")
assert main(DUMP[0] + b"\n\n" + DUMP[6])[1] == want[0] + b"\n\n" + want[6] + b"\n"
code, written = main(DUMP[0] + b"\nrel 0 100644 1 0 0 0 1.0 - - -\n")
assert "absolute" in str(code) and not written, (code, written)
print("ok   the whole run: a dump in, a dump out, or an error and nothing")
print("OK")
