"""What tools/relabel.py walks, for the mount layouts it has to get right:
python3 -I tests/relabel-plan.py tools/relabel.py   (just test-applier)"""

import importlib.util
import os
import struct
import sys
import tempfile
import types

spec = importlib.util.spec_from_file_location("relabel", sys.argv[1])
relabel = importlib.util.module_from_spec(spec)
spec.loader.exec_module(relabel)


def mountinfo(*mounts):
    """(dev, root, mount point, fstype) -> mountinfo lines"""
    return "".join(
        f"{i} 1 {dev} {root} {mp} rw,relatime shared:{i} - {fs} /dev/x rw\n"
        for i, (dev, root, mp, fs) in enumerate(mounts, 2)
    )


def check(name, mounts, want, binds=(), subvols=None, keep=None):
    got = relabel.plan(
        relabel.parse_mountinfo(mountinfo(*mounts)), binds=binds, subvols=subvols, keep=keep
    )
    # setfiles is in the store: a run without the mount that has it cannot start
    # it (btrfs with / and /nix as subvolumes, /nix bound from the same disk)
    for path, _, detach, _ in got:
        assert not [d for d in detach if relabel.under("/nix/store", d)], (name, path, detach)
    got = {path: excludes for path, excludes, *_ in got}
    want = {path: sorted(excludes) for path, excludes in want.items()}
    if got != want:
        print(f"FAIL {name}:\n  got  {got}\n  want {want}")
        sys.exit(1)
    print(f"ok   {name}")


ROOT_EXCLUDES = ["/dev", "/nix/store", "/proc", "/run", "/sys"]

# initrd view: the initrd's own root and /run are not below /sysroot
INITRD = [("0:2", "/", "/", "rootfs"), ("0:25", "/", "/run", "tmpfs")]

check(
    "an ordinary install: the store on the root file system",
    INITRD
    + [
        ("8:1", "/", "/sysroot", "ext4"),
        ("8:1", "/nix/store", "/sysroot/nix/store", "ext4"),
        ("0:30", "/", "/sysroot/run", "tmpfs"),
        ("0:31", "/", "/sysroot/proc", "proc"),
    ],
    {"/": ROOT_EXCLUDES},
)

check(
    "separate /home and /boot (vfat)",
    INITRD
    + [
        ("8:1", "/", "/sysroot", "ext4"),
        ("8:1", "/nix/store", "/sysroot/nix/store", "ext4"),
        ("8:2", "/", "/sysroot/home", "xfs"),
        ("8:3", "/", "/sysroot/boot", "vfat"),
    ],
    # /boot stores no labels: setfiles stops there anyway, and a --since
    # root below it is not walked through it either
    {"/": ROOT_EXCLUDES + ["/boot"], "/home": []},
)

# NixOS' /etc overlay (system.etc.overlay): its image is labelled when it is
# built, and the walk of / goes through the upper directory where it lies
# (/.rw-etc/upper, an alias of /etc), never through the overlay, which would
# copy every file whose label differs up into the upper directory.
overlay = INITRD + [
    ("8:1", "/", "/sysroot", "ext4"),
    ("8:1", "/nix/store", "/sysroot/nix/store", "ext4"),
    ("0:40", "/", "/sysroot/etc", "overlay"),
    ("0:41", "/", "/sysroot/etc/machine-id", "tmpfs"),
]
check("the /etc overlay", overlay, {"/": ROOT_EXCLUDES + ["/etc"]})
walks = relabel.plan(relabel.parse_mountinfo(mountinfo(*overlay)))
runs = relabel.since_runs(walks, ["/etc/ssh", "/.rw-etc/upper/ssh"])
assert [(w[0], d) for w, d, _ in runs] == [("/", "/.rw-etc/upper/ssh")], runs
print("ok   ... and a changed directory below /etc only in the upper directory")

check(
    "separate /nix",
    INITRD
    + [
        ("8:1", "/", "/sysroot", "ext4"),
        ("8:2", "/", "/sysroot/nix", "ext4"),
        ("8:2", "/store", "/sysroot/nix/store", "ext4"),
    ],
    {"/": ROOT_EXCLUDES, "/nix": ["/nix/store"]},
)

check(
    "btrfs subvolumes, and the top level mounted too",
    INITRD
    + [
        ("0:40", "/@", "/sysroot", "btrfs"),
        ("0:40", "/@nix", "/sysroot/nix", "btrfs"),
        ("0:40", "/@nix/store", "/sysroot/nix/store", "btrfs"),
        ("0:40", "/@home", "/sysroot/home", "btrfs"),
        ("0:40", "/", "/sysroot/mnt/pool", "btrfs"),
    ],
    {
        "/": ["/dev", "/home", "/mnt/pool", "/nix", "/nix/store", "/proc", "/run", "/sys"],
        "/nix": ["/nix/store"],
        "/home": [],
        "/mnt/pool": ["/mnt/pool/@", "/mnt/pool/@home", "/mnt/pool/@nix", "/mnt/pool/@nix/store"],
    },
)

# btrfs subvolumes that are not mount points (made by an installer, snapper,
# machined, docker): each has a device number of its own, where setfiles
# stops, and none is in mountinfo. Each is walked at the path where it is
# seen; the walk around it stops there by itself (no exclude, nothing
# detached: it is no mount). Not one that another mount hides, one that is
# mounted itself, a read-only one (it cannot take labels) or a snapshot.
SUBVOL_MOUNTS = INITRD + [
    ("0:40", "/@", "/sysroot", "btrfs"),
    ("0:40", "/@/nix/store", "/sysroot/nix/store", "btrfs"),
    ("0:40", "/@home", "/sysroot/home", "btrfs"),
    ("8:1", "/", "/sysroot/srv", "ext4"),
]
RO, SNAP = "a read-only subvolume", "a snapshot"
SUBVOLS = {
    "0:40": [
        ("/@", None),
        ("/@home", None),
        ("/@/var/lib/machines", None),
        ("/@/var/lib/machines/c1", None),
        ("/@home/alice", None),
        # below /srv, another file system's mount point: not seen
        ("/@/srv/hidden", None),
        ("/@/.snapshots/1/snapshot", RO),
        ("/@/snap", SNAP),
        ("/@/nix/store/x", None),
    ]
}
check(
    "btrfs subvolumes that are not mount points",
    SUBVOL_MOUNTS,
    {
        "/": ROOT_EXCLUDES + ["/home"],
        "/var/lib/machines": [],
        "/var/lib/machines/c1": [],
        "/home": [],
        "/home/alice": [],
        "/srv": [],
    },
    subvols=SUBVOLS,
)
skipped = []
walks = relabel.plan(
    relabel.parse_mountinfo(mountinfo(*SUBVOL_MOUNTS)), subvols=SUBVOLS, skipped=skipped
)
assert skipped == [("/.snapshots/1/snapshot", RO), ("/snap", SNAP)], skipped
assert dict((p, d) for p, _, d, _ in walks)["/"] == ["/home"], walks
runs = relabel.since_runs(
    walks, ["/var/lib/machines/c1/etc", "/var/lib", "/snap/etc", "/.snapshots"], skipped
)
got = sorted((w[0], d, tuple(ex)) for w, d, ex in runs)
assert got == [
    ("/", "/.snapshots", ()),
    ("/", "/var/lib", ()),
    ("/var/lib/machines", "/var/lib/machines", ()),
    ("/var/lib/machines/c1", "/var/lib/machines/c1", ()),
    ("/var/lib/machines/c1", "/var/lib/machines/c1/etc", ()),
], got
print("ok   ... nothing detached, those left out listed, --since roots in them (not in those)")
# a user's thousands of subvolumes in their home: walks of their own, no
# excludes of the walk around them (setfiles' argument list would be too long)
many = {"0:40": [("/@home", None)] + [(f"/@home/alice/v{i}", None) for i in range(5000)]}
walks = relabel.plan(relabel.parse_mountinfo(mountinfo(*SUBVOL_MOUNTS)), subvols=many)
assert len(walks) == 5003 and all(len(ex) <= 7 for _, ex, _, _ in walks), max(
    len(ex) for _, ex, _, _ in walks
)
print("ok   ... thousands of them: no excludes for them")


# The planning is linear in the subvolumes (a user can make thousands, and
# it runs at every boot and switch): count the path comparisons it makes.
def comparisons(n):
    vols = {"0:40": [("/@home", None)] + [(f"/@home/alice/v{i}", None) for i in range(n)]}
    mounts = relabel.parse_mountinfo(mountinfo(*SUBVOL_MOUNTS))
    calls = [0]
    real = relabel.under

    def counting(path, top):
        calls[0] += 1
        return real(path, top)

    relabel.under = counting
    try:
        assert len(relabel.plan(mounts, subvols=vols)) == n + 3
    finally:
        relabel.under = real
    return calls[0]


small, large = comparisons(1000), comparisons(4000)
assert large < 5 * small, (small, large)
print(f"ok   ... planning grows linearly with them ({small} and {large} comparisons)")


# Listing them (btrfs' ioctls stubbed): a user can nest a thousand and more
# (cd v; btrfs subvolume create v, again and again), and a reference that
# cannot be followed is logged and listed, never a crash.
def listed(refs, lookup=lambda fd, req, buf: 0):
    """btrfs_subvolumes with ROOT_REF items refs {(parent, child): (dirid,
    name)}, no ROOT_ITEMs, and lookup as the ioctl (which leaves the
    directory "": the top of the parent)"""
    items = {
        key: struct.pack("<QQH", dirid, 0, len(name)) + name for key, (dirid, name) in refs.items()
    }
    real_items, real_fcntl = relabel.btrfs_items, relabel.fcntl
    relabel.btrfs_items = lambda fd, typ: items if typ == relabel.ROOT_REF else {}
    relabel.fcntl = types.SimpleNamespace(ioctl=lookup)
    problems = []
    try:
        with tempfile.TemporaryDirectory() as d:
            return relabel.btrfs_subvolumes(d, problems), problems
    finally:
        relabel.btrfs_items, relabel.fcntl = real_items, real_fcntl


# (each made first and moved into the next later: the deepest has the
# lowest id, and btrfs lists the references in the order of their keys)
ids = list(range(256 + 1000, 256, -1))
deep = dict(
    sorted({(5 if k == 0 else ids[k - 1], i): (256, b"v") for k, i in enumerate(ids)}.items())
)
found, problems = listed(deep)
assert len(found) == 1000 and not problems, (len(found), problems)
assert ("/v" * 1000, None) in found
print("ok   1000 nested btrfs subvolumes are listed")

# a loop of references (a corrupt tree), and a lookup that fails oddly
odd = {
    (5, 256): (256, b"ok"),
    (258, 257): (256, b"a"),
    (257, 258): (256, b"b"),
    (5, 259): (1, b"x"),
}


def lookup(fd, req, buf):
    if struct.unpack_from("=QQ", buf) == (5, 1):
        raise ValueError("odd")
    return 0


found, problems = listed(odd, lookup)
assert found == [("/ok", None)], found
assert len(problems) == 3 and all("btrfs subvolume" in p for p in problems), problems
print("ok   ... one whose place cannot be found is listed as a problem, the rest go on")
# only what keep keeps, and the subvolumes seen in it (--late)
check(
    "... only the walks of the mounts kept",
    SUBVOL_MOUNTS,
    {"/home": [], "/home/alice": []},
    subvols=SUBVOLS,
    keep=lambda m: m.path == "/home",
)
# a subvolume in the directory a later bind mount shows (impermanence)
check(
    "a btrfs subvolume below a bind mount made after the initrd",
    INITRD
    + [
        ("0:30", "/", "/sysroot", "tmpfs"),
        ("0:50", "/", "/sysroot/persistent", "btrfs"),
        ("0:50", "/nix/store", "/sysroot/nix/store", "btrfs"),
    ],
    {
        "/": ROOT_EXCLUDES,
        "/persistent": ["/persistent/nix/store", "/persistent/var/lib/machines"],
        "/var/lib/machines": [],
        "/var/lib/machines/c1": [],
    },
    binds=[("/persistent/var/lib/machines", "/var/lib/machines")],
    subvols={"0:50": [("/var/lib/machines/c1", None)]},
)
walks = relabel.plan(
    relabel.parse_mountinfo(
        mountinfo(("0:50", "/", "/sysroot/persistent", "btrfs"), ("0:30", "/", "/sysroot", "tmpfs"))
    ),
    binds=[("/persistent/var/lib/machines", "/var/lib/machines")],
    subvols={"0:50": [("/var/lib/machines/c1", None)]},
)
assert ("/var/lib/machines/c1", [], [], "/persistent/var/lib/machines/c1") in walks, walks
print("ok   ... made for its run, from where it is now")

# A standard directory shown a second time, at a mount point that
# file_contexts.subs cannot name (a blank): it is walked where it is, not at
# that mount point, whose labels would be those of any directory there
HOMES = INITRD + [
    ("8:1", "/", "/sysroot", "ext4"),
    ("8:1", "/nix/store", "/sysroot/nix/store", "ext4"),
]
SHOWN = "/export/my homes"
relabel.Mount.elsewhere = frozenset([SHOWN])
check(
    "--not-at: /home on the root file system, shown a second time after the initrd",
    HOMES,
    {"/": sorted([*ROOT_EXCLUDES, SHOWN])},
    binds=[("/home", SHOWN)],
)
check(
    "... mounted already",
    [*HOMES, ("8:1", "/home", "/sysroot/export/my\\040homes", "ext4")],
    {"/": sorted([*ROOT_EXCLUDES, SHOWN])},
)
check(
    "... with a btrfs subvolume in it, walked where /home is",
    INITRD
    + [
        ("0:50", "/", "/sysroot", "btrfs"),
        ("0:50", "/nix/store", "/sysroot/nix/store", "btrfs"),
    ],
    {"/": sorted([*ROOT_EXCLUDES, SHOWN]), "/home/alice": []},
    binds=[("/home", SHOWN)],
    subvols={"0:50": [("/home/alice", None)]},
)
relabel.Mount.elsewhere = frozenset()

# Homes mounted a second time in a way the module does not see (by hand, or
# from a symbolic link): labelled as homes, not as what the other place holds.
# The contexts know no alias for that path then.
SUBS = ["/var/home /home\n", "/export/declared /home\n/data/home /home\n"]


def elsewhere(name, mounts, want, homes=("/home/alice",)):
    mounts = relabel.parse_mountinfo(mountinfo(*mounts))
    relabel.leave_homes(mounts, homes, SUBS)
    got = [m.path for m in mounts if m.fixed == relabel.ELSEWHERE]
    assert got == want, f"{name}: {got}, not {want}"
    walks = {path: excludes for path, excludes, *_ in relabel.plan(mounts)}
    for path in want:
        assert path not in walks, (name, walks)
    print(f"ok   {name}")
    return walks


for where in ("/srv/x", "/var/ftp"):
    walks = elsewhere(
        f"/home mounted at {where} by hand",
        [*HOMES, ("8:1", "/home", f"/sysroot{where}", "ext4")],
        [where],
    )
    assert walks == {"/": sorted([*ROOT_EXCLUDES, where])}, walks
elsewhere(
    "... one home, and /root",
    [
        *HOMES,
        ("8:1", "/home/alice", "/sysroot/srv/a", "ext4"),
        ("8:1", "/root", "/sysroot/srv/r", "ext4"),
    ],
    ["/srv/a", "/srv/r"],
)
for first, second in (("/home", "/export/home"), ("/export/home", "/home")):
    walks = elsewhere(
        f"a disk with the homes mounted at {first}, then at {second}",
        [
            *HOMES,
            ("8:2", "/", f"/sysroot{first}", "ext4"),
            ("8:2", "/", f"/sysroot{second}", "ext4"),
        ],
        ["/export/home"],
    )
    assert walks["/home"] == [], walks
elsewhere(
    "homes outside /home",
    [*HOMES, ("8:1", "/data/users", "/sysroot/export/users", "ext4")],
    ["/export/users"],
    homes=["/data/users/alice"],
)
elsewhere(
    "not where an alias names the homes",
    [
        *HOMES,
        ("8:1", "/home", "/sysroot/export/declared", "ext4"),
        ("8:1", "/home", "/sysroot/var/home", "ext4"),
    ],
    [],
)
walks = elsewhere(
    "not a persisted directory: its mount point is where it is used",
    [
        *HOMES,
        ("8:1", "/persist/home", "/sysroot/home", "ext4"),
        ("8:1", "/persist/root", "/sysroot/root", "ext4"),
        ("8:1", "/persist/var/lib/postgresql", "/sysroot/var/lib/postgresql", "ext4"),
        ("8:1", "/home/log", "/sysroot/var/log", "ext4"),
    ],
    [],
)
assert set(walks) == {"/", "/home", "/root", "/var/lib/postgresql", "/var/log"}, walks
elsewhere(
    "not what another disk's homes hide",
    [
        *HOMES,
        ("8:2", "/", "/sysroot/home", "ext4"),
        ("8:1", "/home", "/sysroot/mnt/old", "ext4"),
    ],
    [],
)

# The machine of the report: tmpfs root, a LUKS ext4 volume at /persistent,
# and impermanence's bind mounts out of it, the store among them (also
# mounted at /persistent/nix/store). Before, /persistent was walked whole:
# the store got default_t through /persistent/nix/store.
check(
    "impermanence: tmpfs root, everything bind mounted from /persistent",
    INITRD
    + [
        ("0:30", "/", "/sysroot", "tmpfs"),
        ("254:0", "/", "/sysroot/persistent", "ext4"),
        ("254:0", "/nix", "/sysroot/nix", "ext4"),
        ("254:0", "/nix/store", "/sysroot/nix/store", "ext4"),
        ("254:0", "/var/log", "/sysroot/var/log", "ext4"),
        ("254:0", "/var/lib/nixos", "/sysroot/var/lib/nixos", "ext4"),
        ("254:0", "/nix/store", "/sysroot/persistent/nix/store", "ext4"),
        ("254:0", "/etc/machine-id", "/sysroot/etc/machine-id", "ext4"),
        ("254:0", "/var/lib/selinux", "/sysroot/var/lib/selinux", "ext4"),
    ],
    {
        "/": ROOT_EXCLUDES,
        "/persistent": [
            "/persistent/etc/machine-id",
            "/persistent/nix",
            "/persistent/nix/store",
            "/persistent/var/lib/nixos",
            "/persistent/var/lib/selinux",
            "/persistent/var/log",
        ],
        "/nix": ["/nix/store"],
        "/var/log": [],
        "/var/lib/nixos": [],
        "/etc/machine-id": [],
        "/var/lib/selinux": [],
    },
)

# The same machine with impermanence's other persisted directories, which
# are bind mounted only after the initrd (/var/lib/selinux among them: the
# relabel's record lives there). Each is walked at its own path, from the
# persistent volume, and the walk of /persistent leaves them out.
check(
    "impermanence: directories bind mounted after the initrd",
    INITRD
    + [
        ("0:30", "/", "/sysroot", "tmpfs"),
        ("254:0", "/", "/sysroot/persistent", "ext4"),
        ("254:0", "/nix", "/sysroot/nix", "ext4"),
        ("254:0", "/nix/store", "/sysroot/nix/store", "ext4"),
        ("254:0", "/var/log", "/sysroot/var/log", "ext4"),
    ],
    {
        "/": ROOT_EXCLUDES,
        "/persistent": [
            "/persistent/nix",
            "/persistent/nix/store",
            "/persistent/run/NetworkManager",
            "/persistent/var/lib/NetworkManager",
            "/persistent/var/lib/selinux",
            "/persistent/var/log",
        ],
        "/nix": ["/nix/store"],
        "/var/log": [],
        "/var/lib/selinux": [],
        "/var/lib/NetworkManager": [],
        # below /run, which the initrd's own walk leaves out
        "/run/NetworkManager": [],
    },
    binds=[
        ("/persistent/var/lib/selinux", "/var/lib/selinux"),
        ("/persistent/var/lib/NetworkManager", "/var/lib/NetworkManager"),
        ("/persistent/run/NetworkManager", "/run/NetworkManager"),
        # mounted in the initrd already
        ("/persistent/var/log", "/var/log"),
        # from a file system the initrd does not mount: nothing to do
        ("/data/x", "/srv/x"),
    ],
)

check(
    "the store's mount over another (NixOS' read-only bind), a mount point with a space",
    INITRD
    + [
        ("8:1", "/", "/sysroot", "ext4"),
        ("8:1", "/nix/store", "/sysroot/nix/store", "ext4"),
        ("8:1", "/nix/store", "/sysroot/nix/store", "ext4"),
        ("8:1", "/srv/a\\040b", "/sysroot/srv/x\\040y", "ext4"),
    ],
    {"/": ROOT_EXCLUDES + ["/srv/a b", "/srv/x y"], "/srv/x y": []},
)
# The layout of the VM test: a bind mount of / below / (a cycle for setfiles,
# whatever it excludes), so the walk of / runs with it detached.
mounts = INITRD + [
    ("8:1", "/", "/sysroot", "ext4"),
    ("8:1", "/nix/store", "/sysroot/nix/store", "ext4"),
    ("8:1", "/", "/sysroot/persist-root", "ext4"),
    ("8:1", "/nix/store", "/sysroot/persist-root/nix/store", "ext4"),
    ("8:1", "/persist/var/lib/bound", "/sysroot/var/lib/bound", "ext4"),
]
check(
    "a bind mount of / below / (the VM test)",
    mounts,
    {
        "/": ROOT_EXCLUDES
        + ["/persist-root", "/persist-root/nix/store", "/persist/var/lib/bound", "/var/lib/bound"],
        "/var/lib/bound": [],
    },
)
detach = dict((p, d) for p, _, d, _ in relabel.plan(relabel.parse_mountinfo(mountinfo(*mounts))))
d = detach["/"]
assert set(d) == {"/persist-root/nix/store", "/persist-root", "/var/lib/bound"}, d
assert [x.count("/") for x in d] == sorted((x.count("/") for x in d), reverse=True), d
print("ok   ... with the mounts below / detached, deepest first")
# setfiles' messages as the VM test saw them: they start with its path
SF = "/nix/store/0wa0i15lpj0dhp96c35k0c6d2ky8zn1d-policycoreutils-3.11/bin/setfiles"
for line in (
    f"{SF}: Could not set context for /persist/var/empty:  Operation not permitted",
    'Can\'t stat exclude path "/persist-root/nix/store", No such file or directory - ignoring.',
):
    assert relabel.PER_FILE.match(line), line
m = relabel.named(f"{SF}: Could not set context for /a b:  c:  Operation not permitted")
assert m == ("set", "/a b:  c", "Operation not permitted"), m
for line in (f"{SF}: Directory cycle on /persist-root.", "Error obtaining file context handle"):
    assert not relabel.PER_FILE.match(line), line
# file names with newlines, made to look like the end of a message (a reason
# that is no strerror, or more lines after one that is): the whole name
EPERM, EIO = "Operation not permitted", "Input/output error"
for name in ("/h/x:  y\nfoo", "/h/q\nr/empty:  " + EPERM + "\nz", "/h/a\nb", "/h/c: d.\ne"):
    for kind, fmt in (
        ("set", "Could not set context for {}:  {}"),
        ("stat", "Could not stat {}: {}."),
        ("read", "Could not read directory {}: {}."),
    ):
        text = f"{SF}: " + fmt.format(name, EIO) + "\nError obtaining file context handle\n"
        got = relabel.messages(text)
        assert len(got) == 2 and relabel.named(got[0]) == (kind, name, EIO), (name, got)
assert not relabel.plain("/h/a\nb") and relabel.plain("/h/bad\udcff")
# whether a run went through: setfiles -C's exit status and its first
# message only (what follows can be made with file names)
EACCES = "Permission denied"
forged = (
    f"{SF}: Could not set context for /h/a:  {EACCES}\nJUNK\nDirectory cycle on /h.\n"
    f"open(/h) failed: {EACCES}\nCould not read /h: {EACCES}\nb:  {EPERM}\n"
)
for code, text, want in (
    (0, "", True),
    (1, forged, True),
    (1, f"Could not open /h/a: {EACCES}.\n", True),
    (
        1,
        f'{SF}: Can\'t stat exclude path "/x", No such file or directory - ignoring.\n'
        f"{SF}: Could not read /h: {EACCES}\n",
        False,
    ),
    (1, f"Could not read /h: {EACCES}\n", False),
    # setfiles -C can exit 0 after a file it could not label
    (0, f"Could not read /h: {EACCES}\n", False),
    (1, f"Could not read directory /h: {EIO}.\n", True),
    (255, f"open(/h) failed: {relabel.ENOENT}\n", True),
    (255, f"open(/h) failed: {os.strerror(40)}\n", False),
    (255, f"Could not set context for /h/a:  {EACCES}\nopen(/h) failed: {relabel.ENOENT}\n", False),
    (255, "Error obtaining file context handle\n", False),
    # 1 also before the walk, for file contexts it cannot load: no file named
    (1, "fc: line 1 has invalid context x\nfc: Invalid argument\n", False),
    (1, "", False),
    (1, f'{SF}: Can\'t stat exclude path "/x", No such file or directory - ignoring.\n', False),
    (1, f"{SF}: Path name too long\n", True),
    (-9, "", False),
):
    assert relabel.through(code, text, "/h") == want, (code, text)
print("ok   a run went through: by setfiles -C's exit status and first message")
print("ok   setfiles' messages: about one file, or not; names that look like messages")
# mountinfo's escapes: space, tab, newline, backslash
m = relabel.parse_mountinfo(
    mountinfo(
        ("8:1", "/", "/sysroot", "ext4"),
        ("8:1", "/a\\040b\\011c\\012d\\134e", "/sysroot/x\\040y", "ext4"),
    )
)
assert [(x.root, x.path) for x in m] == [("/", "/"), ("/a b\tc\nd\\e", "/x y")], m
# a live system (--sysroot /): every mount, at its own path
m = relabel.parse_mountinfo(mountinfo(("8:1", "/", "/", "ext4"), ("8:2", "/", "/home", "xfs")), "/")
assert [x.path for x in m] == ["/", "/home"], m
print("ok   mountinfo: escapes, and a live system")

# A file system mounted with context= has one label for all its files and
# cannot be relabelled (setfiles fails on every file): not walked, and left
# out of the walk above it. defcontext=, fscontext= and rootcontext= can.
text = (
    mountinfo(("8:1", "/", "/sysroot", "ext4"))
    + "3 1 8:2 / /sysroot/data rw shared:3 - ext4 /dev/y rw,context=system_u:object_r:tmp_t:s0\n"
    + "4 1 8:3 / /sysroot/old rw shared:4 - xfs /dev/z rw,defcontext=system_u:object_r:tmp_t:s0\n"
    + '5 1 8:4 / /sysroot/usb rw,context="system_u:object_r:tmp_t:s0" shared:5 - xfs /dev/w rw\n'
)
skipped = []
got = {p: ex for p, ex, *_ in relabel.plan(relabel.parse_mountinfo(text), skipped=skipped)}
assert sorted(got) == ["/", "/old"], got
assert "/data" in got["/"] and "/usb" in got["/"], got
assert [p for p, _ in skipped] == ["/data", "/usb"] and "context=" in skipped[0][1], skipped
print("ok   a file system mounted with context= is not walked")
# ... also after a mount point whose name holds what splitlines() splits at
# (a file system label can): the lines counted are those parse_mountinfo keeps
odd = "2 1 8:5 / /sysroot/media/a\u2028b\u00a0c rw shared:6 - ext4 /dev/v rw\n"
text = text.replace("3 1 8:2", odd + "3 1 8:2")
skipped = []
got = {p: ex for p, ex, *_ in relabel.plan(relabel.parse_mountinfo(text), skipped=skipped)}
assert sorted(got) == ["/", "/media/a\u2028b\u00a0c", "/old"], got
assert [p for p, _ in skipped] == ["/data", "/usb"], skipped
print("ok   context= mounts found after a mount point with U+2028 in its name")

# A mount that is read-only (the mount, or its file system) takes no labels
# (setfiles would fail on every file): not walked, said so once, and left out
# of the walk above it. Not the store (read-only on NixOS: left out anyway).
text = (
    mountinfo(("8:1", "/", "/sysroot", "ext4"))
    + "3 1 8:1 /nix/store /sysroot/nix/store ro,relatime shared:3 - ext4 /dev/x rw\n"
    + "4 1 8:2 / /sysroot/iso ro,relatime shared:4 - ext4 /dev/y rw\n"
    + "5 1 8:3 / /sysroot/old rw,relatime shared:5 - xfs /dev/z ro,attr2\n"
    + "6 1 8:4 / /sysroot/old/new rw,relatime shared:6 - xfs /dev/w rw\n"
)
skipped = []
walks = relabel.plan(relabel.parse_mountinfo(text), skipped=skipped)
got = {p: ex for p, ex, *_ in walks}
assert sorted(got) == ["/", "/old/new"], got
assert "/iso" in got["/"] and "/old" in got["/"], got
assert [p for p, _ in skipped] == ["/iso", "/old"] and "read-only" in skipped[0][1], skipped
# --since: a root in the read-only mount is not walked, one in a mount below it is
runs = relabel.since_runs(walks, ["/old/x", "/old/new/y", "/iso/z"], skipped)
assert sorted((w[0], d) for w, d, _ in runs) == [("/old/new", "/old/new/y")], runs
# a bind mount made later from a read-only file system: the same
binds = [("/old/a", "/srv/a")]
skipped = []
got = {p for p, *_ in relabel.plan(relabel.parse_mountinfo(text), binds=binds, skipped=skipped)}
assert "/srv/a" not in got and "/srv/a" in [p for p, _ in skipped], (got, skipped)
# not recorded as walked either: --late walks it once it is not read-only
keys = relabel.trees(relabel.parse_mountinfo(text), [])
assert sorted(k.split(" ", 1)[1] for k in keys) == ["/", "/old/new"], keys
print("ok   a read-only mount is not walked")

# The split of a walk into runs side by side: every directory in exactly
# one run, the excludes kept, nothing left out twice.

with tempfile.TemporaryDirectory() as top:
    for d in ("a/1/x/deep", "a/2", "b", "c/skip/in", "c/keep", "many"):
        os.makedirs(f"{top}/{d}")
    for i in range(relabel.MAX_SUBDIRS + 1):
        os.makedirs(f"{top}/many/{i}")
    os.symlink("a", f"{top}/link")
    runs = relabel.split(top, [f"{top}/c/skip"], cpus=8)
    got = {d[len(top) :] or "/": [e[len(top) :] for e in ex] for d, ex in runs}
    want = {
        "/": ["/a", "/b", "/c", "/many"],
        "/a": ["/a/1", "/a/2"],
        "/a/1": ["/a/1/x"],
        "/a/1/x": [],
        "/a/2": [],
        "/b": [],
        "/c": ["/c/keep", "/c/skip"],
        "/c/keep": [],
        # too many subdirectories: one run
        "/many": [],
    }
    assert got == want, got
    # the runs that hold a whole tree come first
    assert {d for d, _ in runs[-4:]} == {f"{top}{d}" for d in ("", "/a", "/a/1", "/c")}, runs
    # fewer CPUs: it stops at about two runs per CPU, the directories with the
    # most subdirectories first
    few = relabel.split(top, [f"{top}/c/skip"], cpus=4)
    assert len(few) == 4 * relabel.RUNS_PER_CPU, few
    assert f"{top}/a/1" in [d for d, _ in few], few
    # one CPU: one run, as before
    assert relabel.split(top, [f"{top}/c/skip"], cpus=1) == [(top, [f"{top}/c/skip"])]
    # a bind mount not made yet: listed at its source, named at its target
    runs = relabel.split("/var/lib/x", [], cpus=4, source=top)
    assert ("/var/lib/x/a", ["/var/lib/x/a/1", "/var/lib/x/a/2"]) in runs, runs
print("ok   a walk split into runs side by side")

# What a change of the file contexts makes the next pass walk (--since).
for regex, root in (
    ("/var/lib/rpm(/.*)?", "/var/lib/rpm"),
    ("/usr/lib/systemd/system/[^/]*\\.service", "/usr/lib/systemd/system"),
    ("/etc/passwd", "/etc/passwd"),
    ("/etc/ssh/ssh_host.*_key", "/etc/ssh"),
    ("/var/lib/\\.foo(/.*)?", "/var/lib/.foo"),
    ("/(.*/)?\\.ssh(/.*)?", "/"),
    ("/home/[^/]+/\\.ssh(/.*)?", "/home"),
    ("/dev/[^/]*tty[^/]*", "/dev"),
    ("/usr/s?bin/foo", "/usr"),
    ("/var/run/\\d+", "/var/run"),
    ("relative", None),
):
    got = relabel.spec_root(regex)
    assert got == root, (regex, got, root)
print("ok   the directory a file contexts spec can match below")

OLD = """/var/lib/rpm(/.*)?\tsystem_u:object_r:rpm_var_lib_t:s0
/srv/web(/.*)?\tsystem_u:object_r:httpd_sys_content_t:s0
/etc/foo\t--\tsystem_u:object_r:etc_t:s0
/opt/x(/.*)?\tsystem_u:object_r:usr_t:s0
"""
NEW = """/var/lib/rpm(/.*)?\tsystem_u:object_r:rpm_var_lib_t:s0
/srv/web(/.*)?\tsystem_u:object_r:httpd_sys_rw_content_t:s0
/etc/foo\t--\tsystem_u:object_r:etc_t:s0
/var/lib/newd(/.*)?\tsystem_u:object_r:newd_var_lib_t:s0
/(.*/)?\\.ssh(/.*)?\tsystem_u:object_r:ssh_home_t:s0
"""


def roots(old, new):
    return relabel.changed_roots(old, new)


r, broad = roots({"file_contexts": OLD}, {"file_contexts": NEW})
# changed context, added, removed; the anywhere-spec is broad, the unchanged stay
assert r == ["/opt/x", "/srv/web", "/var/lib/newd"], r
assert broad == ["/(.*/)?\\.ssh(/.*)?"], broad
# nothing changed
assert roots({"file_contexts": OLD}, {"file_contexts": OLD}) == ([], [])
# an alias with a blank in its path, which earlier versions wrote: libselinux
# read two words of it (/home as /export/my), so that all homes were labelled
assert roots({"file_contexts.subs": "/home /export/my homes\n"}, {}) == ([], ["/home"])
# the same spec in .local counts too; a file type of its own is another spec
r, _ = roots(
    {"file_contexts": OLD},
    {"file_contexts": OLD, "file_contexts.local": "/etc/.*\t-l\tsystem_u:object_r:etc_t:s0\n"},
)
assert r == ["/etc"], r
# an alias: its files take the labels of the directory it stands for
subs = "/persist/srv /srv\n"
r, _ = roots(
    {"file_contexts": OLD, "file_contexts.subs": subs},
    {"file_contexts": NEW, "file_contexts.subs": subs},
)
assert "/persist/srv/web" in r and "/srv/web" in r, r
# a new alias: the files below it, not the directory it stands for (whose
# labels do not change: Fedora's /var/named/chroot/var = /var is no reason to
# relabel /var); a removed one the same
r, broad = roots(
    {"file_contexts": OLD, "file_contexts.subs_dist": "/old/srv /srv\n"},
    {
        "file_contexts": OLD,
        "file_contexts.subs_dist": "/data /var/lib/mysql\n/var/named/chroot/var /var\n",
    },
)
assert r == ["/data", "/old/srv", "/var/named/chroot/var"] and not broad, (r, broad)
# Fedora's aliases of / for systemd-sysext images (with a wildcard) name no
# directory; an alias of / without one does, once (not an alias of an alias)
fedora_subs = "/etc/extensions/* /\n/run/extensions/* /\n/var/lib/extensions/* /\n/var/srv /srv\n"
r, broad = roots(
    {"file_contexts": OLD, "file_contexts.subs_dist": fedora_subs},
    {"file_contexts": NEW, "file_contexts.subs_dist": fedora_subs},
)
assert r == ["/opt/x", "/srv/web", "/var/lib/newd", "/var/srv/web"], r
r, _ = roots(
    {"file_contexts": "", "file_contexts.subs": "/mnt/sysimage /\n"},
    {"file_contexts": "/srv/a(/.*)?\tx_t\n", "file_contexts.subs": "/mnt/sysimage /\n"},
)
assert r == ["/mnt/sysimage/srv/a", "/srv/a"], r
# nested roots: the outer one
r, _ = roots({"file_contexts": ""}, {"file_contexts": "/srv/a(/.*)?\tx_t\n/srv/a/b(/.*)?\ty_t\n"})
assert r == ["/srv/a"], r
# many directories: all of them (relabel.py --since counts those that exist)
many = "".join(f"/srv/d{i}(/.*)?\tx_t\n" for i in range(relabel.MAX_ROOTS + 1))
r, broad = roots({"file_contexts": ""}, {"file_contexts": many})
assert len(r) == relabel.MAX_ROOTS + 1 and broad == [], (r, broad)
# the same specs in another order: the last of equal ones wins, which
# files that changes cannot be told
two = "/srv/a(/.*)?\tx_t\n/srv/[ab](/.*)?\ty_t\n"
swapped = "/srv/[ab](/.*)?\ty_t\n/srv/a(/.*)?\tx_t\n"
r, broad = roots({"file_contexts": two}, {"file_contexts": swapped})
assert r == [] and broad == ["(the order of file_contexts)"], (r, broad)
# one added between them is no reorder
r, broad = roots({"file_contexts": two}, {"file_contexts": two.replace("\n", "\n/opt/c\tz_t\n", 1)})
assert r == ["/opt/c"] and not broad, (r, broad)
print("ok   a change of the file contexts: what it touches")

# where each changed directory is walked: within the walk that holds it
walks = [
    (
        "/",
        ["/dev", "/nix/store", "/persist/var/lib/bound", "/proc", "/run", "/sys", "/var/lib/bound"],
        [],
        None,
    ),
    ("/var/lib/bound", [], [], "/persist/var/lib/bound"),
    ("/home", [], [], None),
]
runs = relabel.since_runs(walks, ["/var/lib/bound/x", "/srv/web", "/var/lib", "/nix/store/abc"])
got = sorted((w[0], d, tuple(ex)) for w, d, ex in runs)
assert got == [
    ("/", "/srv/web", ()),
    ("/", "/var/lib", ("/var/lib/bound",)),
    ("/var/lib/bound", "/var/lib/bound", ()),
    ("/var/lib/bound", "/var/lib/bound/x", ()),
], got
print("ok   ... each walked where it is used (bind mounts, the store left out)")

with tempfile.TemporaryDirectory() as top:
    # setfiles is given no exclude of another file system (it stops there by
    # itself; a thousand FUSE mounts of a user would make its arguments too long)
    os.makedirs(f"{top}/same")
    assert relabel.needed(top, [f"{top}/same", "/proc"]) == [f"{top}/same"]
    assert relabel.needed("/t", ["/t/same", "/t/gone"], bind=(top, "/t")) == ["/t/same"]
    # a bind mount's mount point is made without following a symbolic link a
    # user put on the way; the walk is left out and listed
    os.makedirs(f"{top}/src/d")
    open(f"{top}/src/f", "w").close()
    os.makedirs(f"{top}/etc")
    os.symlink(f"{top}/etc", f"{top}/home")
    problems = []
    for src, target in (("d", "home/u/d"), ("f", "home/f")):
        walk = (f"{top}/{target}", [], [], f"{top}/src/{src}")
        assert relabel.prepare(walk, problems) is None, target
    assert os.listdir(f"{top}/etc") == [] and len(problems) == 2, problems
    for src, target in (("d", "new/a/d"), ("f", "new/b/f")):
        walk = (f"{top}/{target}", [], [], f"{top}/src/{src}")
        assert relabel.prepare(walk, problems) == walk
    assert os.path.isdir(f"{top}/new/a/d") and os.path.isfile(f"{top}/new/b/f")
    # a --since root reached through a symbolic link (/var/run/x) is not walked
    assert relabel.reachable(f"{top}/etc")
    os.makedirs(f"{top}/etc/x")
    assert not relabel.reachable(f"{top}/home/x")
print("ok   no exclude of another file system; mount points made without following links")

# setfiles' messages are read in linear time, and not all kept: a user can
# make a million files with a message of 4 KB each, or a name of many lines
# that never ends like a message
import time  # noqa: E402

t = time.time()
text = f"{SF}: Could not set context for /h/x\n" + "y\n" * 200000
got = relabel.messages(text)
assert len(got) == 200001 and time.time() - t < 10, (len(got), time.time() - t)
text = "".join(f"Could not set context for /h/{i}:  {EPERM}\nz:  {EPERM}\n" for i in range(20000))
t = time.time()
got = relabel.messages(text)
assert len(got) == 20000 and time.time() - t < 10, (len(got), time.time() - t)
# (the newline at the end is part of no name)
assert relabel.messages(f"Could not set context for /h/x:  {EPERM}\n") == [
    f"Could not set context for /h/x:  {EPERM}"
]
code, text = relabel.said(
    ["sh", "-c", "head -c 3000000 /dev/zero | tr '\\0' 'a' | fold >&2; exit 1"]
)
assert code == 1 and len(text) < 2 * relabel.KEPT + 100 and "messages left out: " in text, len(text)
print("ok   setfiles' messages: read in linear time, the start and the end kept")

# On a first boot with nixos-init the chroot has no /dev yet: setfiles runs
# without /dev/null (nothing was labelled once, and no service started), and
# what it writes to stdout, however much, holds nothing up and is not kept
kept, os.devnull = os.devnull, "/nowhere/null"
try:
    got = relabel.said(["sh", "-c", "head -c 300000 /dev/zero; echo x >&2; exit 3"])
finally:
    os.devnull = kept
assert got == (3, "x\n"), got
got = relabel.said(["sh", "-c", "echo out; echo err >&2"], stdout=True)
assert got == (0, "err\n", "out\n"), got
print("ok   setfiles runs where there is no /dev/null")

# Where a full pass resets customizable types too (-F): the system's own
# directories, also where they are kept (aliases of /etc). Not a container
# volume, wherever it lies: /nix holds more than Nix's own files on a machine
# with a tmpfs root
with tempfile.TemporaryDirectory() as tmp:
    with open(os.path.join(tmp, "file_contexts.subs"), "w") as f:
        f.write("/persist/etc /etc\n/nix/persist/etc /etc\n/srv/www /var/www\n")
    args = types.SimpleNamespace(file_contexts=os.path.join(tmp, "file_contexts"), label=[])
    walk = ("/", ROOT_EXCLUDES, [], None)
    reachable, relabel.reachable = relabel.reachable, lambda path: True
    runs = relabel.forced([(walk, "/", ROOT_EXCLUDES, False)], [walk], relabel.system_paths(args))
    relabel.reachable = reachable
    for path, want in {
        "/etc/shadow": True,
        "/usr/bin/env": True,
        "/bin/sh": True,
        "/boot/grub/grub.cfg": True,
        "/nix/var/nix/db/db.sqlite": True,
        "/var/lib/nixos/uid-map": True,
        "/var/lib/selinux/boots": True,
        "/persist/etc/shadow": True,
        "/nix/persist/etc/shadow": True,
        "/nix/persist/app/f": False,
        "/persist/app/f": False,
        "/var/lib/containers/storage/volumes/v/f": False,
        "/home/a/f": False,
        "/srv/www/f": False,
    }.items():
        got = any(force for _, d, _, force in runs if relabel.under(path, d))
        assert got == want, (path, got)
print("ok   -F for the system's directories, not for a volume in /nix/persist")
print("OK")
