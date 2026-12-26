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


def denials(lines, *cut):
    return [d for event in lib.events(lines) for d in lib.denials(event, *cut)]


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
        "33 22 0:43 / /a\u00a0b\u3000c\u2028d\re\x1cf rw - ext4  rw",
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
        ("0:43", "/", "ext4", ""),
    ],
    repr(m),
)
check(
    "mountinfo: \\ooo unescaped, non-ASCII and non-UTF-8 names kept",
    [x.path for x in m]
    == ["/", "/media/a b\tc\nd\\e", "/media/jürgen", "/x\udcff", "/a\u00a0b\u3000c\u2028d\re\x1cf"],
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
d = denials([AVC, PATH, USER, "type=SYSCALL msg=audit(3.0:9): x=1"])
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
# systemd writes the command line of whoever it refuses into the record as it
# is, before the contexts: what it says there is not taken for the record's
FORGED = "scontext=u:r:sshd_t:s0 tcontext=u:o:b_t:s0 tclass=file permissive=0"
REFUSED = "scontext=u:r:a_t:s0 tcontext=u:r:c_t:s0 tclass=system permissive=0"


def from_systemd(cmdline):
    text = "avc:  denied  { reload } for auid=9 uid=9 gid=9"
    text += f' cmdline="{cmdline}" function="f" {REFUSED}'
    text = text.encode()[:1023].decode()  # libselinux' buffer
    return (
        f"type=USER_AVC msg=audit(2.0:8): pid=1 uid=0 msg='{text}"
        ' exe="/lib/systemd" sauid=0 hostname=? addr=? terminal=?\''
    )


for name, text in (
    ("contexts", f'x" {FORGED}'),
    ("a file", 'x" ino=x dev=../../../tmp/x name=y path=/etc/shadow comm=sshd dest=22'),
    ("the end of a record", f'x" {FORGED} exe="/y"\''),
    ("auditd's separator", f'x" {FORGED} exe="/y"\'\x1dUID="root"'),
):
    d = denials([from_systemd(text) + '\x1dUID="root"'])
    got = [d[0][k] for k in ("scontext", "tclass", "ino", "dev", "name", "path", "comm", "dest")]
    check(
        f"denials: a command line that holds {name}",
        got == ["u:r:a_t:s0", "system", None, None, None, None, "/lib/systemd", None],
        repr(d),
    )
# a record that its command line has pushed the contexts out of, or filled:
# what is last in it may be the caller's; it is not taken for a denial of
# anyone, and is handed back as cut off
start = 'avc:  denied  { reload } for auid=9 uid=9 gid=9 cmdline="'
fill = "x" * (1023 - len(start) - len(FORGED) - 1)
cut = []
d = denials([from_systemd(f"{fill} {FORGED}"), from_systemd("x" * 2000), USER], cut)
check(
    "denials: a record that its command line has pushed the contexts out of",
    [x["scontext"] for x in d] == ["u:r:a_t:s0"] and d[0]["tclass"] == "dbus" and len(cut) == 2,
    repr((d, cut)),
)
# ... also in ausearch -i, which writes some of it shorter (names for numbers)
short = from_systemd(f"{fill} {FORGED}").replace("uid=9", "uid=a").replace(fill, fill[3:])
d = denials([short.replace("audit(2.0:8)", "audit(12/22/2026 07:00:00.100:8)")], [])
check("denials: such a record in ausearch -i", d == [], repr(d))
# ... where -i has decoded hex in what the caller wrote: the record is shorter
# than it was logged, so any with a command line or path is not taken
cut = []
d = denials([from_systemd("x").replace("audit(2.0:8)", "audit(12/22/2026 07:00:00.100:8)")], cut)
check("denials: ausearch -i, a command line: not taken", d == [] and len(cut) == 1, repr(d))
# systemd writes the unit's path, as it is, before the command line
for text in (f'x" {FORGED} comm=sshd name=x path="/etc/shadow" b', "/a"):
    rec = from_systemd("x").replace(' cmdline="x"', f' path="{text}"')
    d = denials([rec])
    check(
        f"denials: a path that holds {text[:12]}",
        [d[0][k] for k in ("scontext", "tclass", "name", "path", "comm")]
        == ["u:r:a_t:s0", "system", None, None, "/lib/systemd"],
        repr(d),
    )
# a kernel AVC's name in ausearch -i is unquoted: contexts in it are not the record's
text = AVC.replace("1.5:7", "12/22/2026 07:00:00.100:7").replace("2F612062", f"a {FORGED} b")
d = denials([text])[0]
check("denials: ausearch -i, a name that holds contexts", d["scontext"] == "u:r:a_t:s0", repr(d))
# ... nor are the fields a name holds there: with spaces it is read whole, and
# when it is not to be told where it ends, no file is named (the denial stays)
DATE = "12/22/2026 07:00:00.100:7"


def interpreted(comm="x", name="name=/a", rest=' dev="vda" ino=4', path="/etc/x", perms="read"):
    return denials(
        [
            f"type=AVC msg=audit({DATE}) : avc:  denied  {{ {perms} }} for  pid=1 comm={comm}"
            f" {name}{rest} scontext=u:r:a_t:s0 tcontext=u:o:b_t:s0 tclass=file permissive=0 ",
            f"type=PATH msg=audit({DATE}) : item=0 name={path} inode=4 dev=fd:00 mode=file,644"
            " ouid=root ogid=root rdev=00:00 obj=u:o:b_t:s0 nametype=NORMAL cap_fp=none"
            " cap_fi=none cap_fe=0 cap_fver=0 cap_frootid=0 ",
            f"type=CWD msg=audit({DATE}) : cwd=/home/a b cwd=/etc ",
        ]
    )[0]


KEYS = ("comm", "name", "path", "ino", "dev")
PLAIN = [("/etc/x", "4", "NORMAL")]
NOTHING = (None, None, None, None, None)
for title, args, want, paths in (
    (
        "spaces",
        {"comm": "my x", "name": "name=a b", "path": "/t/a  b"},
        ("my x", "a b", None, "4", "vda"),
        [("/t/a  b", "4", "NORMAL")],
    ),
    (
        "quotes",
        {"name": "name='a'", "path": "/t/'a'"},
        ("x", "'a'", None, "4", "vda"),
        [("/t/'a'", "4", "NORMAL")],
    ),
    (
        "an inode",
        {"name": "path=/t/a dev=vda ino=666", "path": "/t/a inode=666 nametype=PARENT"},
        NOTHING,
        [],
    ),
    ("a name", {"comm": "x name=/y", "path": "/t/a name=/etc/shadow"}, NOTHING, []),
    ("a path", {"comm": "x path=/a", "rest": "", "perms": "create"}, NOTHING, PLAIN),
    ("a port", {"comm": "x dest=22"}, NOTHING, PLAIN),
    (
        "an inode, of a file to be made",
        {"name": "name=a dev=vda ino=666", "rest": "", "perms": "create"},
        ("x", "a", None, None, "vda"),
        PLAIN,
    ),
):
    d = interpreted(**args)
    check(
        f"denials: ausearch -i, a name that holds {title}",
        tuple(d[k] for k in KEYS) == want
        and d["paths"] == paths
        and d["cwd"] == "/home/a b cwd=/etc"
        and (d["scontext"], d["tcontext"], d["tclass"]) == ("u:r:a_t:s0", "u:o:b_t:s0", "file"),
        repr(d),
    )
# an AVC whose contexts cannot be read (damaged, or ssid= for one the kernel
# did not know) is a denial all the same: handed back, not left out
for name, bad in (
    ("no contexts", AVC.partition(" scontext=")[0]),
    ("no tcontext", AVC.replace("tcontext=", "tcon")),
    ("ssid=", AVC.replace("scontext=u:r:a_t:s0", "ssid=77")),
    ("cut in the permissions", AVC.partition(" write }")[0]),
    ("no class", AVC.partition("tclass=")[0] + "tclass="),
    ("no type in a context", AVC.replace("scontext=u:r:a_t:s0", "scontext=u")),
    ("an empty type", AVC.replace("tcontext=u:o:b_t:s0", "tcontext=u:o::s0")),
    ("cut before them", AVC.partition(" denied")[0]),
):
    cut = []
    d = denials([bad, USER], cut)
    check(
        f"denials: an AVC with {name}: handed back",
        len(d) == 1 and cut == [bad.partition("\x1d")[0]],
        repr((d, cut)),
    )
# a denial under another spelling of its type is one too; a command that a
# record of another kind holds is not
for bad in (
    AVC.replace("type=AVC", "type=1400"),
    AVC.replace("type=AVC", "type=UNKNOWN[1400]"),
    AVC.replace("type=AVC", "type=avc"),
    USER.replace("type=USER_AVC", "type=1107"),
):
    cut = []
    d = denials([bad, USER], cut)
    check(f"denials: {bad[:18]}: handed back", len(d) == 1 and len(cut) == 1, repr((d, cut)))
cut = []
said = "type=USER_CMD msg=audit(1.5:9): pid=1 msg='cmd=\"avc:  denied  { x } for\"'"
check("denials: words in another record", (denials([said], cut), cut) == ([], []), repr(cut))
# what has no file or port: a field of one is of the command's name; and a key
# the kernel does not write
for tclass, comm in (
    ("process", "x path=/etc"),
    ("capability", "x name=y"),
    ("process2", "x path=/etc dev=vda ino=9"),
    ("bpf", "x path=/etc dev=vda ino=9"),
    ("sem", "x path=/etc dev=vda ino=9"),
    ("system", "x path=/etc"),
    ("tcp_socket", "x path=/etc"),
    ("file", "x path=/etc"),
    ("file", "x a-path=/etc"),
):
    text = f"type=AVC msg=audit({DATE}) : avc:  denied  {{ getsched }} for  pid=1 comm={comm} "
    text += f"scontext=u:r:a_t:s0 tcontext=u:r:b_t:s0 tclass={tclass} permissive=0 "
    d = denials([text])[0]
    check(f"denials: ausearch -i, {tclass}: {comm}", tuple(d[k] for k in KEYS) == NOTHING, repr(d))
text = text.replace(f"comm={comm}", "comm=modprobe x kmod=net-pf-10").replace("=file", "=system")
check("denials: ausearch -i, kmod=", denials([text])[0]["comm"] == "modprobe x", text)
cut = []
granted = [AVC.replace("denied", "granted"), USER.replace("denied", "granted")]
notice = USER.replace("denied  { send_msg } for", "received setenforce notice (enforcing=1)")
d = denials([*granted, notice], cut)
check("denials: a granted access and a notice are none", (d, cut) == ([], []), repr((d, cut)))

# lines that are no records: what the kernel log and a compressed log hold
KERNEL = (
    "Dec 24 10:00:00 h kernel: audit: type=1400 audit(1.5:7): avc:  denied  { read } for  pid=1"
)
# -- a log in memory, and its events


def rec(event, n, rtype="AVC"):
    return f"type={rtype} msg=audit({event}): n={n}"


# (what a log can hold: no text, a carriage return, bytes that are not UTF-8)
text = ["", "a\rb", "gr\udcfcn \u20ac", "x" * 3000] * 1000 + ["last"]
log = lib.Lines()
for x in text:
    log.append(x)
check("Lines: gives back what was put in, each time", list(log) == list(log) == text)
check("Lines: compressed", sum(map(len, log.parts)) < 100_000 and log.size < lib.Lines.PART)

mixed = [rec("1.0:1", 1), rec("1.0:2", 2), rec("1.0:1", 3), "no record", rec("1.0:3", 4)]
mixed += [rec("1.0:3", 5), rec("", 6), rec("", 7), rec("1.0:2", 8), rec("1.0:1", 9)]
want = [[1, 3, 9], [2, 8], [4, 5], [6], [7]]
got = [[int(x.partition("n=")[2]) for _, x in event] for event in lib.events(mixed)]
check("events: records that are apart come together, where the first was", got == want, repr(got))
# more events than one of them can have a bit for itself: none is lost or cut
many = [rec(f"1.0:{n}", n) for n in range(60000) for _ in range(2)]
got = [len(event) for event in lib.events(many)]
check("events: each once, with all its records", got == [2] * 60000)

d = [AVC, "", "----", "time->Thu Dec 24 10:00:00 2026", KERNEL, "\x1f\x8b\x08"]
d = [x for x in d if lib.no_record(x)]
check("no_record: the kernel log's form, and no text", d == [KERNEL, "\x1f\x8b\x08"], repr(d))
# an inode that is no number, a device that is a path: not what the kernel writes
d = denials([AVC.replace("ino=4", "ino=4x").replace('dev="vda"', 'dev="../x"')])[0]
check("denials: a bad ino= and dev= are left out", (d["ino"], d["dev"]) == (None, None), repr(d))
# ausearch -i writes a date for the seconds, and names as they are: no hex
for date in ("12/22/2026", "22.12.2026", "2026-12-22", "2026年12月22日"):
    text = AVC.replace("1.5:7", f"{date} 07:00:00.100:7").replace("2F612062", "2025")
    # (a time in the text is not the header's)
    text = text.replace('comm="x"', "comm=audit(1.5:9)")
    p = PATH.replace("1.5:7", f"{date} 07:00:00.100:7").replace('"/etc/x"', "/etc/x")
    d = denials([text, p])[0]
    check(
        f"denials: ausearch -i, {date}: names as they are",
        (d["name"], d["comm"], d["paths"]) == ("2025", "audit(1.5:9)", [("/etc/x", "4", "NORMAL")]),
        repr(d),
    )
check(
    "denials: raw, a hex name decoded",
    denials([AVC.replace("2F612062", "2025")])[0]["name"] == " %",
)

# a name that holds msg=audit(...), as the header does: only the header's goes
d = denials(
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
    # CI runs this in the dev shell, which sets it: there a skip is a failure
    if os.environ.get("CI") == "true":
        check("the file contexts lookup: LIBSELINUX is set (the dev shell)", False)
    print("SKIPPED the file contexts lookup: LIBSELINUX is not set (it is in the dev shell)")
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
