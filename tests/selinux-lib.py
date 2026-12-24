"""The helpers the tools share (tools/selinux_lib.py): mountinfo's escapes,
store path names, state files, audit records, and the file contexts lookup
against a small contexts directory, with the real libselinux when LIBSELINUX
names it (the dev shell does):
python3 -I tests/selinux-lib.py tools/selinux_lib.py   (just test-applier)

The label manifest's reader and writer are tested in tests/label-manifest.py."""

import importlib.util
import os
import stat
import sys
import tempfile

spec = importlib.util.spec_from_file_location("selinux_lib", sys.argv[1])
lib = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lib)

CTX = "system_u:object_r:{}:s0"


def check(name, ok, detail=""):
    if not ok:
        print(f"FAIL {name}\n{detail}")
        sys.exit(1)
    print(f"ok   {name}")


# -- contexts and store paths --------------------------------------------------

check(
    "ctx_type: the third field, the level may hold ':'",
    lib.ctx_type("u:r:t_t:s0-s0:c0.c1023") == "t_t"
    and lib.ctx_type("u:r") is None
    and lib.ctx_type(None) is None
    and lib.ctx_type("") is None,
)
check(
    "store_top: the store path a file is in",
    lib.store_top("/nix/store/abc-x/bin/y") == "/nix/store/abc-x"
    and lib.store_top("/nix/store/abc-x") == "/nix/store/abc-x"
    and lib.store_top("/s/abc-x/y", "/s") == "/s/abc-x",
)
names = {
    "/nix/store/abc-openssh-9.8p1": "openssh",
    "/nix/store/abc-foo-bar-2.0": "foo-bar",
    "/nix/store/abc-python3.12-foo-1.0": "python3.12-foo",
    "/nix/store/abc-unit-script-x-start": "unit-script-x-start",
    "/nix/store/abc-foo-2bar-baz": "foo",
    "/nix/store/abc-sshd.conf": "sshd.conf",
}
got = {p: lib.pname(p) for p in names}
check("pname: builtins.parseDrvName's split", got == names, repr(got))
check(
    "shown: control characters and bytes that are not UTF-8 as \\xNN",
    lib.shown("a\x1b[2Jb\nc\udcff d") == "a\\x1b[2Jb\\x0ac\\xff d",
    lib.shown("a\x1b[2Jb\nc\udcff d"),
)
check(
    "with_aliases: PATH=LIKE takes LIKE's entry, if it has one",
    lib.with_aliases({"/a": "x"}, ["/b=/a", "/c=/none"]) == {"/a": "x", "/b": "x"},
)

# -- mountinfo -----------------------------------------------------------------

MOUNTINFO = "\n".join(
    [
        "22 1 253:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw",
        r"30 22 0:40 / /media/a\040b\011c\012d\134e rw shared:2 - tmpfs tmp\040fs rw",
        "31 22 0:41 /sub /media/jürgen rw - btrfs /dev/vdb rw",
        "32 22 0:42 / /x\udcff rw master:1 unbindable - xfs /dev/vdc rw",
        "garbage",
        "",
    ]
)
m = lib.parse_mountinfo(MOUNTINFO)
check(
    "mountinfo: fields, optional fields skipped",
    [(x.dev, x.root, x.fstype, x.source) for x in m]
    == [
        ("253:1", "/", "ext4", "/dev/vda1"),
        ("0:40", "/", "tmpfs", "tmp fs"),
        ("0:41", "/sub", "btrfs", "/dev/vdb"),
        ("0:42", "/", "xfs", "/dev/vdc"),
    ],
    repr(m),
)
check(
    "mountinfo: \\ooo unescaped, non-ASCII and non-UTF-8 names kept",
    [x.path for x in m] == ["/", "/media/a b\tc\nd\\e", "/media/jürgen", "/x\udcff"],
    repr([x.path for x in m]),
)

# -- state files -------------------------------------------------------------------

with tempfile.TemporaryDirectory() as top:
    p = os.path.join(top, "state")
    lib.write_state(p, "one\n")
    lib.write_state(p, "two\n", sync=True)
    check(
        "write_state: replaced whole, no .tmp left",
        open(p).read() == "two\n" and os.listdir(top) == ["state"],
        repr(os.listdir(top)),
    )
    # only root reads them (relabel-failures names files in private homes),
    # and a link put where the temporary file goes is not followed
    check("write_state: mode 0600", os.stat(p).st_mode & 0o777 == 0o600, oct(os.stat(p).st_mode))
    os.symlink(os.path.join(top, "elsewhere"), p + ".tmp")
    try:
        lib.write_state(p, "three\n")
        followed = True
    except OSError:
        followed = False
    check(
        "write_state: no link followed",
        not followed and not os.path.exists(os.path.join(top, "elsewhere")),
        repr(os.listdir(top)),
    )
    os.unlink(p + ".tmp")

    # open_nofollow: a path with no link in it opens; one with a link
    # anywhere in it does not (ELOOP), whatever it leads to
    os.makedirs(os.path.join(top, "d", "e"))
    os.symlink(os.path.join(top, "d"), os.path.join(top, "l"))
    fd = lib.open_nofollow(os.path.join(top, "d", "e"))
    check("open_nofollow: a plain path", os.path.samestat(os.fstat(fd), os.stat(top + "/d/e")))
    os.close(fd)
    for bad in ("l", "l/e", "d/../l"):
        try:
            os.close(lib.open_nofollow(os.path.join(top, bad)))
            got = None
        except OSError as e:
            got = e.errno
        check(f"open_nofollow: refuses {bad}", got in (40, 22), repr(got))

    # root_only: a directory only root can change what is in (the walk
    # through root's links: tests/relabel-boot.py, in a user namespace)
    for uid, mode, ok in [
        (0, 0o755, True),
        (1000, 0o755, False),  # the user's
        (0, 0o775, False),  # its group can write it
        (0, 0o777, False),
        (0, 0o1777, True),  # /tmp: others can only add to it
    ]:
        st = os.stat_result((stat.S_IFDIR | mode, 0, 0, 0, uid, 0, 0, 0, 0, 0))
        got = lib.root_only(st)
        check(f"root_only: {uid}:{mode:o}", got == ok, repr(got))
    # open_flags: a regular file or directory, opened for its flags; not a
    # link, a fifo, or anything reached through a link
    open(os.path.join(top, "d", "f"), "w").close()
    os.mkfifo(os.path.join(top, "d", "fifo"))
    fd = lib.open_flags(os.path.join(top, "d", "f"))
    check("open_flags: a file", fd is not None)
    os.close(fd)
    for bad in ("d/fifo", "l/f"):
        try:
            got = lib.open_flags(os.path.join(top, bad))
        except OSError as e:
            got = e.errno
        check(f"open_flags: not {bad}", got in (None, 40), repr(got))

# -- audit records ---------------------------------------------------------------

AVC = (
    'type=AVC msg=audit(1.5:7): avc:  denied  { read write } for  pid=1 comm="x"'
    ' name=2F612062 dev="vda" ino=4 scontext=u:r:a_t:s0 tcontext=u:o:b_t:s0'
    ' tclass=file permissive=0\x1dUID="root"'
)
PATH = 'type=PATH msg=audit(1.5:7): item=0 name="/etc/x" inode=4 nametype=NORMAL'
USER = (
    "type=USER_AVC msg=audit(2.0:8): pid=1 uid=0 msg='avc:  denied  { send_msg } for"
    ' scontext=u:r:a_t:s0 tcontext=u:r:c_t:s0 tclass=dbus permissive=0 exe="/x" terminal=?\''
)
d = lib.denials([AVC, PATH, USER, "type=SYSCALL msg=audit(3.0:9): x=1"])
check(
    "denials: AVC with its event's PATH, hex name decoded, enrichment dropped",
    d[0]["perms"] == ["read", "write"]
    and d[0]["name"] == "/a b"
    and d[0]["paths"] == [("/etc/x", "4", "NORMAL")]
    and d[0]["comm"] == "x"
    and not d[0]["user"],
    repr(d[0]),
)
check(
    "denials: USER_AVC from msg='...'",
    len(d) == 2 and d[1]["tclass"] == "dbus" and d[1]["user"] and d[1]["comm"] == "/x",
    repr(d[1:]),
)

# a name that holds msg=audit(...), as the header does: only the header's goes
d = lib.denials(
    [
        AVC,
        'type=PATH msg=audit(1.5:7): item=0 name="/tmp/msg=audit(1.0:1)/x" inode=4 nametype=NORMAL',
        'type=CWD msg=audit(1.5:7): cwd="/home/a/msg=audit(2.0:2):"',
    ]
)
check(
    "denials: a PATH name and a cwd that hold msg=audit(...) are read as they are",
    d[0]["paths"] == [("/tmp/msg=audit(1.0:1)/x", "4", "NORMAL")]
    and d[0]["cwd"] == "/home/a/msg=audit(2.0:2):",
    repr(d[0]),
)

# -- file contexts: the real lookup ----------------------------------------------

LIBSELINUX = os.environ.get("LIBSELINUX")
if not LIBSELINUX:
    print("skip the file contexts lookup: LIBSELINUX is not set (it is in the dev shell)")
    sys.exit(0)
with tempfile.TemporaryDirectory() as top:
    fc = os.path.join(top, "file_contexts")
    with open(fc, "w") as f:
        f.write(
            f"/etc(/.*)?\t{CTX.format('etc_t')}\n"
            f"/etc/x\t--\t{CTX.format('shadow_t')}\n"
            f"/home/[^/]+/www(/.*)?\t{CTX.format('httpd_user_content_t')}\n"
            "/nix/store/.+\t<<none>>\n"
        )
    with open(fc + ".local", "w") as f:
        f.write(f"/etc/loc\t{CTX.format('tmp_t')}\n")
    with open(fc + ".subs", "w") as f:
        f.write("/alias /etc\n")
    fcs = lib.FileContexts(LIBSELINUX, fc)
    got = {
        (p, k): fcs.lookup(p, k)
        for p, k in [
            ("/etc/x", stat.S_IFREG | 0o644),
            ("/etc/x", stat.S_IFDIR),
            (b"/etc/x", stat.S_IFREG),
            ("/etc/loc", stat.S_IFREG),
            ("/alias/x", stat.S_IFREG),
            ("/home/bob/www/i", stat.S_IFREG),
            ("/nix/store/a-b", stat.S_IFREG),
            ("/elsewhere", stat.S_IFREG),
        ]
    }
    want = {
        ("/etc/x", stat.S_IFREG | 0o644): CTX.format("shadow_t"),
        ("/etc/x", stat.S_IFDIR): CTX.format("etc_t"),
        (b"/etc/x", stat.S_IFREG): CTX.format("shadow_t"),
        ("/etc/loc", stat.S_IFREG): CTX.format("tmp_t"),
        ("/alias/x", stat.S_IFREG): CTX.format("shadow_t"),
        ("/home/bob/www/i", stat.S_IFREG): CTX.format("httpd_user_content_t"),
        ("/nix/store/a-b", stat.S_IFREG): None,
        ("/elsewhere", stat.S_IFREG): None,
    }
    check(
        "FileContexts: by file type, .local and .subs included, <<none>> and no entry None",
        got == want,
        repr(got),
    )
    try:
        lib.FileContexts(LIBSELINUX, os.path.join(top, "missing"))
        check("FileContexts: a missing file_contexts is an error", False)
    except OSError:
        check("FileContexts: a missing file_contexts is an error", True)
print("OK")
