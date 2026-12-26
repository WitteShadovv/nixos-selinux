"""Hostile file names against the real setfiles (it globs every path it is
given: braces, `*`, `?`, `[...]`, `~`), with -n -v (nothing is written):
python3 -I tests/relabel-glob.py tools/relabel.py tools/setfiles-escape.sh
(just test-applier; setfiles from PATH, the dev shell's policycoreutils)

- tools/relabel.py's full pass (each directory of the first levels a run of
  its own, as with many CPUs) walks every file of the tree exactly once, with
  the label of its literal path, and nothing outside it: a directory named
  `{..` holding `tgt,q}` does not walk a sibling with the wrong labels,
  `{..,q}/{..,q}/victim` does not walk a tree outside, `[bc]` next to `b`
  is not left out
- --boot's labelling of single paths (--label) labels the literal path
- a run whose directory with such a name is gone has gone through (setfiles
  names it escaped then), one that cannot be read has not
- a full pass, for real (a user namespace's tmpfs takes labels): a customizable
  type stays (a container's volume), and any other wrong label is set, its
  user too; in a system directory and on a program with an entrypoint type
  outside of them the customizable type goes; with -F in the trigger it goes
  everywhere
- the shell helper (selinux-relabel-paths, selinux-relabel-setup and the
  activation use it) escapes so that setfiles and restorecon take the literal
  path, and leaves a plain one as it is"""

import os
import re
import shutil
import subprocess
import sys
import tempfile

relabel_py = os.path.abspath(sys.argv[1])
escape_sh = os.path.abspath(sys.argv[2])
real = shutil.which("setfiles")
assert real, "setfiles is not on PATH (nix develop)"

# (the last five as in PR #63's test, fdcc928: a trailing backslash, an
# escaped star, a space, a byte that is not UTF-8)
NAMES = ["{..", "tgt,q}", "[bc]", "*", "?", "~x", "x\\{y", "a{b", "[!z]", "\\", "{b,c}"]
NAMES += ["~", "a\\", "\\*", "x y", os.fsdecode(b"\xff{")]

with tempfile.TemporaryDirectory() as tmp:
    tmp = os.path.realpath(tmp)
    top = os.path.join(tmp, "w", "tree")
    victim = os.path.join(tmp, "victim")
    for d in [
        "a/b",
        "a/c",
        "a/[bc]/keep",
        "a/{../tgt,q}",
        # GLOB_PERIOD: `.{.,x}` stands for `..` (PR #63's case)
        "a/.{.,x}/b",
        "b",
        "{..,q}/{..,q}/victim",
        "tgt/sub",
        *(f"s/{n}/in" for n in NAMES),
        "s/b",
        "s/c",
        "s/{..",
    ]:
        os.makedirs(os.path.join(top, d), exist_ok=True)
    os.makedirs(os.path.join(victim, "v"))
    for dirpath, _, _ in os.walk(top):
        open(os.path.join(dirpath, "f"), "w").close()
    open(os.path.join(victim, "v", "f"), "w").close()

    fc = os.path.join(tmp, "file_contexts")
    with open(fc, "w") as f:
        f.write(f"{re.escape(top)}(/.*)?\tsystem_u:object_r:user_home_t:s0\n")
        f.write(f"{re.escape(top)}/tgt(/.*)?\tsystem_u:object_r:etc_t:s0\n")
        f.write(f"{re.escape(victim)}(/.*)?\tsystem_u:object_r:bin_t:s0\n")

    def want(p):
        return "etc_t" if p == f"{top}/tgt" or p.startswith(f"{top}/tgt/") else "user_home_t"

    every = {top}
    for dirpath, dirs, files in os.walk(top):
        every.update(os.path.join(dirpath, n) for n in dirs + files)

    # setfiles that changes nothing and says what it would relabel, on its
    # stdout and in a file of its own (relabel.py's walks drop setfiles'
    # stdout: said())
    would = os.path.join(tmp, "would")
    os.mkdir(would)
    dry = os.path.join(tmp, "setfiles")
    with open(dry, "w") as f:
        f.write(
            f'#!/bin/sh\no=$(mktemp -p {would})\n{real} -n -v "$@" > "$o"\ns=$?\n'
            f'cat "$o"\nexit $s\n'
        )
    os.chmod(dry, 0o755)

    def walked():
        out = []
        for n in os.listdir(would):
            with open(os.path.join(would, n), errors="surrogateescape") as f:
                out.append(f.read())
            os.unlink(os.path.join(would, n))
        return "\n".join(out)

    WOULD = re.compile(r"^Would relabel (.*) from (.*) to (\S+)$")

    def relabelled(out):
        seen = {}
        for line in out.split("\n"):
            m = WOULD.match(line)
            if m:
                seen.setdefault(m.group(1), []).append(m.group(3).split(":")[2])
        return seen

    def check(seen, expect):
        wrong = {p: t for p, t in seen.items() if p not in expect}
        assert not wrong, f"walked paths that are not literal paths of the tree: {wrong}"
        missing = sorted(expect - set(seen))
        assert not missing, f"never labelled: {missing}"
        twice = {p: t for p, t in seen.items() if len(t) != 1}
        assert not twice, f"labelled more than once: {twice}"
        bad = {p: t[0] for p, t in seen.items() if t[0] != want(p)}
        assert not bad, f"labels of another path: {bad}"

    # many CPUs: every directory of the first three levels is a run
    many = os.path.join(tmp, "many.py")
    with open(many, "w") as f:
        f.write(
            "import importlib.util, os, sys\n"
            "os.sched_getaffinity = lambda pid: set(range(512))\n"
            "spec = importlib.util.spec_from_file_location('relabel', sys.argv.pop(1))\n"
            "relabel = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(relabel)\n"
            "sys.exit(relabel.main())\n"
        )
    mountinfo = f"2 1 8:1 / /sysroot{top} rw,relatime shared:1 - ext4 /dev/x rw\n"
    state = os.path.join(tmp, "state")
    r = subprocess.run(
        [
            sys.executable,
            "-I",
            many,
            relabel_py,
            "--file-contexts",
            fc,
            "--setfiles",
            dry,
            "--state",
            state,
        ],
        input=mountinfo,
        capture_output=True,
        text=True,
        errors="surrogateescape",
        env={"PATH": os.environ["PATH"]},
    )
    assert r.returncode == 0, (r.stdout, r.stderr)
    runs = re.search(r"in (\d+) runs", r.stdout)
    assert runs and int(runs.group(1)) > 20, r.stdout
    check(relabelled(walked()), every)
    print(f"ok   a full pass in {runs.group(1)} runs labels every hostile name once, literally")

    # labelled(): single paths in one setfiles (--label, --home, mount points)
    single = [os.path.join(top, "s", n) for n in NAMES] + [os.path.join(top, "a", "{../tgt,q}")]
    expect = set()
    for p in single:
        expect.add(p)
        for dirpath, dirs, files in os.walk(p):
            expect.update(os.path.join(dirpath, n) for n in dirs + files)
    code = (
        "import importlib.util, sys, types\n"
        "spec = importlib.util.spec_from_file_location('relabel', sys.argv[1])\n"
        "relabel = importlib.util.module_from_spec(spec)\n"
        "spec.loader.exec_module(relabel)\n"
        "args = types.SimpleNamespace(setfiles=sys.argv[2], file_contexts=sys.argv[3])\n"
        "relabel.labelled(args, sys.argv[4:])\n"
    )
    r = subprocess.run(
        [sys.executable, "-I", "-c", code, relabel_py, dry, fc, *single],
        capture_output=True,
        text=True,
        errors="surrogateescape",
        env={"PATH": os.environ["PATH"]},
    )
    assert r.returncode == 0, (r.stdout, r.stderr)
    check(relabelled(r.stdout), expect)
    print("ok   single paths with hostile names are labelled as their literal paths")

    # the shell helper (sets $escaped), with setfiles as the scripts run it
    # (restorecon is setfiles: the same glob)
    for p in single:
        sub = set()
        for dirpath, dirs, files in os.walk(p):
            sub.update(os.path.join(dirpath, n) for n in dirs + files)
        sh = f'. {escape_sh}; setfiles_escape "$3"; exec "$1" -F "$2" "$escaped"'
        r = subprocess.run(
            ["bash", "-c", sh, "sh", dry, fc, p],
            capture_output=True,
            text=True,
            errors="surrogateescape",
            env={"PATH": os.environ["PATH"]},
        )
        assert r.returncode == 0, (p, r.stdout, r.stderr)
        check(relabelled(r.stdout), {p} | sub)
    for plain in ["/nix/store/x-y", "/home/alice/a b/c.d", "/etc/rc_1+2=3", "/x\n"]:
        r = subprocess.run(
            [
                "bash",
                "-c",
                f'. {escape_sh}; setfiles_escape "$1"; printf %s "$escaped"',
                "sh",
                plain,
            ],
            capture_output=True,
            text=True,
        )
        assert r.returncode == 0 and r.stdout == plain, (plain, r.stdout)
    r = subprocess.run(
        [
            "bash",
            "-c",
            f'. {escape_sh}; setfiles_escape "$1"; printf %s "$escaped"',
            "sh",
            "/a\\b*c?[d]{e}~f",
        ],
        capture_output=True,
        text=True,
    )
    assert r.stdout == "/a\\\\b\\*c\\?\\[d\\]\\{e\\}\\~f", r.stdout
    print("ok   the shell helper makes setfiles take the literal path")

    # through(): setfiles' message about a directory that is gone, with the
    # name escaped (nothing matched it), or not readable
    spec = __import__("importlib.util").util.spec_from_file_location("relabel", relabel_py)
    relabel = __import__("importlib.util").util.module_from_spec(spec)
    spec.loader.exec_module(relabel)
    gone = os.path.join(top, "s", "gone{x,y}*")
    r = subprocess.run(
        [real, "-n", "-F", "-C", "-q", fc, relabel.selinux_lib.setfiles_path(gone)],
        capture_output=True,
        text=True,
    )
    assert r.returncode == 255 and "gone\\{x" in r.stderr, (r.returncode, r.stderr)
    assert relabel.through(r.returncode, r.stderr, gone), r.stderr
    assert not relabel.through(255, r.stderr, os.path.join(top, "s", "other")), r.stderr
    unreadable = os.path.join(top, "s", "[bc]")
    text = f"Could not read {relabel.selinux_lib.setfiles_path(unreadable)}: Permission denied\n"
    assert not relabel.through(1, text, unreadable)
    assert not relabel.through(1, f"Could not read {unreadable}: Permission denied\n", unreadable)
    print("ok   a run whose escaped directory is gone has gone through; unreadable has not")

    types = """
import importlib.util, os, re, sys
relabel_py, setfiles, d = sys.argv[1:]
spec = importlib.util.spec_from_file_location("relabel", relabel_py)
relabel = importlib.util.module_from_spec(spec)
spec.loader.exec_module(relabel)
relabel.LABELLED = {"tmpfs"}
relabel.SYSTEM = (d + "/tree/etc",)
relabel.AUTORELABEL = d + "/dot-autorelabel"
os.makedirs("/etc/selinux/targeted/contexts")
with open("/etc/selinux/config", "w") as f:
    f.write("SELINUX=enforcing\\nSELINUXTYPE=targeted\\n")
with open("/etc/selinux/targeted/contexts/customizable_types", "w") as f:
    f.write("container_file_t\\n")
VOLUME = "system_u:object_r:container_file_t:s0:c1,c2"
DEFAULT = "system_u:object_r:var_t:s0"
EXEC = "system_u:object_r:shell_exec_t:s0"
start = {
    "vol/f": VOLUME,
    "etc/shadow": VOLUME,
    "opt/daemon": VOLUME,
    "opt/tmp": "system_u:object_r:tmp_t:s0",
    "opt/user": "user_u:object_r:var_t:s0",
}
os.makedirs(d + "/fc")
with open(d + "/fc/file_contexts", "w") as f:
    # (escaped: the directory's name can have a dot, as in `nix develop`)
    tree = re.escape(d + "/tree")
    f.write(f"{tree}(/.*)?\\t{DEFAULT}\\n{tree}/opt/daemon\\t--\\t{EXEC}\\n")
for name in start:
    os.makedirs(os.path.dirname(f"{d}/tree/{name}"), exist_ok=True)
    open(f"{d}/tree/{name}", "w").close()
want = dict.fromkeys(start, DEFAULT) | {"opt/daemon": EXEC}
for trigger, expected in (("", want | {"vol/f": VOLUME}), ("-F", want)):
    for name, context in start.items():
        os.setxattr(f"{d}/tree/{name}", "security.selinux", context.encode() + b"\\0")
    with open(relabel.AUTORELABEL, "w") as f:
        f.write(trigger)
    with open(d + "/mountinfo", "w") as f:
        f.write(f"2 1 0:9 / /sysroot{d}/tree rw - tmpfs t rw\\n")
    sys.stdin = open(d + "/mountinfo")
    sys.argv = ["relabel", "--boot", "--state", d + "/state", "--setfiles", setfiles]
    sys.argv += ["--file-contexts", d + "/fc/file_contexts"]
    assert relabel.main() == 0
    got = {
        n: os.getxattr(f"{d}/tree/{n}", "security.selinux").rstrip(b"\\0").decode() for n in start
    }
    assert got == expected, (trigger, got)
"""
    if subprocess.run(["unshare", "-Urm", "true"], capture_output=True).returncode == 0:
        ns = os.path.join(tmp, "ns")
        os.mkdir(ns)
        r = subprocess.run(
            ["unshare", "-Urm", "sh", "-c"]
            + ['mount -t tmpfs t "$0" && mount -t tmpfs t /etc && exec "$@"', ns]
            + [sys.executable, "-I", "-c", types, relabel_py, os.path.realpath(real), ns],
            capture_output=True,
            text=True,
        )
        assert r.returncode == 0, (r.stdout, r.stderr)
        print("ok   a full pass keeps a container volume's label, not one in a system directory")
    else:
        print("skip a full pass that sets labels (no user namespaces here)")

    # bytes, not characters: in BIG5 or GBK the second byte of a character
    # can be 0x5c, which glob (setfiles calls no setlocale) reads as a backslash
    name = b"/t/\xa5\x5c{a,b}"
    escaped = b"/t/\xa5\\\\\\{a,b\\}"
    got = os.fsencode(relabel.selinux_lib.setfiles_path(os.fsdecode(name)))
    assert got == escaped, got
    for locale in ("C", "C.UTF-8", "zh_TW.BIG5", "zh_CN.GBK"):
        r = subprocess.run(
            [
                "bash",
                "-c",
                f'. {escape_sh}; setfiles_escape "$1"; printf %s "$escaped"',
                "sh",
                name,
            ],
            capture_output=True,
            env={"PATH": os.environ["PATH"], "LC_ALL": locale},
        )
        assert r.stdout == escaped, (locale, r.stdout)
    print("ok   escaped byte by byte, whatever the locale")
