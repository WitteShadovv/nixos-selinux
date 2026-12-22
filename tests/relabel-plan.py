"""What tools/relabel.py walks, for the mount layouts it has to get right:
python3 -I tests/relabel-plan.py tools/relabel.py   (just test-applier)"""

import ctypes
import errno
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
    """(dev, root, mount point, fstype, "ro" or nothing) -> mountinfo lines"""
    return "".join(
        f"{i} 1 {dev} {root} {mp} {(*o, 'rw')[0]},relatime shared:{i} - {fs} /dev/x rw\n"
        for i, (dev, root, mp, fs, *o) in enumerate(mounts, 2)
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
disk = mountinfo(("8:1", "/", "/", "ext4"), ("8:2", "/", "/srv/a/b", "ext4"))
walks = relabel.plan(relabel.parse_mountinfo(disk, "/"))
runs = relabel.since_runs(walks, ["/srv", "/srv/a", "/srv/a/b"])
assert sorted(d for _, d, _ in runs) == ["/srv", "/srv/a", "/srv/a/b"], runs
print("ok   ... each directory once, though changed directories lie in each other")


# The directories behind an overlay belong where it is mounted: they are left
# out of the walk of the file system they lie on, and nothing else of it.
# (The options as the kernel shows them, here and below: from real mounts,
# Linux 6.18.)
def overlay_line(dev, path, options):
    return f"9 1 {dev} / {path} rw,relatime - overlay overlay rw,seclabel,{options},uuid=null\n"


SESSION = mountinfo(
    ("8:1", "/", "/data", "ext4"),
    ("8:1", "/srv", "/srv", "ext4"),
    ("8:1", "/root/upper/var/x", "/var/x", "ext4"),
    ("0:50", "/", "/pool", "btrfs"),
    ("8:7", "/", "/base", "ext4"),
) + overlay_line(
    "0:60",
    "/",
    "lowerdir=/base:/pool/low,upperdir=/data/root/upper,workdir=/data/root/work",
)
skipped = []
session = relabel.parse_mountinfo(SESSION, "/")
subvols = {"0:50": [("/low/v", None), ("/v", None)]}
walks = relabel.plan(session, subvols=subvols, skipped=skipped)
assert {p: ex for p, ex, *_ in walks} == {
    "/data": [
        "/data/root/upper",
        "/data/root/upper/var/x",
        "/data/root/work",
        "/data/srv",
    ],
    "/srv": [],
    # mounted somewhere else too: walked there
    "/var/x": [],
    "/pool": ["/pool/low"],
    "/pool/v": [],
}, walks
assert [p for p, _ in skipped] == [
    "/base",
    "/pool/low",
    "/data/root/upper",
    "/data/root/work",
], skipped
assert skipped[2][1].startswith("the upperdir of the overlay at /, left out"), skipped
runs = relabel.since_runs(walks, ["/data/root", "/data/root/upper/etc"], skipped)
assert [(d, ex) for _, d, ex in runs] == [
    ("/data/root", ["/data/root/upper", "/data/root/upper/var/x", "/data/root/work"])
], runs
# (also of a file system that lies wholly below the changed directory)
runs = relabel.since_runs(walks, ["/"], skipped)
assert {d: ex for _, d, ex in runs} == {p: ex for p, ex, *_ in walks}, runs
print("ok   the directories behind an overlay are left out where they lie")
# only those on a mount that is walked are told (--late), at every boot
skipped = []
assert relabel.plan(session, keep=lambda m: False, skipped=skipped) == [] and not skipped
# one that is not seen: said, and nothing left out
for d in ("gone/upper", "/gone/upper"):
    skipped = []
    walks = relabel.plan(
        relabel.parse_mountinfo(
            mountinfo(("8:1", "/", "/data", "ext4")) + overlay_line("0:60", "/", f"upperdir={d}"),
            "/",
        ),
        skipped=skipped,
    )
    assert walks == [("/data", [], [], None)], walks
    assert len(skipped) == 1 and skipped[0][0] == "/" and d in skipped[0][1], skipped
print("ok   ... one that is not in the mount table is said")

for options, want in (
    (
        "lowerdir=a\\040b:l\\134:c:q\\134\\134z,upperdir=u\\054x,workdir=w,redirect_dir=nofollow",
        [("lowerdir", "a b"), ("lowerdir", "l:c"), ("lowerdir", "q\\z")]
        + [("upperdir", "u,x"), ("workdir", "w")],
    ),
    ("lowerdir=/n\\012l,upperdir=up:c", [("lowerdir", "/n\nl"), ("upperdir", "up:c")]),
    ("upperdir=up\\134:c", [("upperdir", "up:c")]),
    ("upperdir=up\\134\\134b", [("upperdir", "up\\b")]),
    (
        "lowerdir+=/low,lowerdir+=/lo:w,lowerdir+=/lo\\134w,redirect_dir=on",
        [("lowerdir+", "/low"), ("lowerdir+", "/lo:w"), ("lowerdir+", "/lo\\w")],
    ),
    # data-only layers (Documentation/filesystems/overlayfs.rst)
    ("lowerdir=/a::/b", [("lowerdir", "/a"), ("lowerdir", "/b")]),
    # mounted in the initrd
    ("upperdir=/sysroot/data/u", [("upperdir", "/data/u")]),
):
    (m,) = relabel.parse_mountinfo(overlay_line("0:60", "/m", options), "/")
    assert m.storage == want, (options, m.storage)
print("ok   ... mountinfo's escapes in an overlay's options")

# Not left out: what the file contexts describe where it lies.
CONTEXTS = dict.fromkeys(relabel.CONTEXT_FILES, "")
CONTEXTS["file_contexts"] = "".join(
    f"{regex}\tsystem_u:object_r:some_t:s0\n"
    for regex in (
        "/.*",
        "/srv/.*",
        "/var/.*",
        "/var/lib(/.*)?",
        "/usr/.*",
        "/var/lib/containerd/[^/]*/snapshots(/.*)?",
        "/var/lib/containers/storage/overlay(/.*)?",
        "/var/lib/docker/overlay2(/.*)?",
    )
)
CONTEXTS["file_contexts.homedirs"] = "/home/[^/]+/.+\tsystem_u:object_r:user_home_t:s0\n"
CONTEXTS["file_contexts.subs"] = "/.rw-etc/upper /etc\n/persistent/var/log /var/log\n"


def left_out(options, contexts=CONTEXTS):
    (m,) = relabel.parse_mountinfo(overlay_line("0:60", "/m", options), "/")
    return [d for _, d in relabel.undescribed(m.storage, contexts)]


STORAGE = "/var/lib/containers/storage/overlay"
SNAPSHOTS = "/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots"
for options, want in (
    # NixOS' /etc overlay, its workdir with it
    (
        "lowerdir=/run/nixos-etc-metadata::/nix/store/x-etc-lowerdir"
        ",upperdir=/.rw-etc/upper,workdir=/.rw-etc/work",
        [],
    ),
    # podman, docker, containerd
    (
        f"lowerdir={STORAGE}/l/AB:{STORAGE}/l/CD,upperdir={STORAGE}/1/diff"
        f",workdir={STORAGE}/1/work",
        [],
    ),
    ("lowerdir=/var/lib/docker/overlay2/l/AB,upperdir=/var/lib/docker/overlay2/1/diff", []),
    (f"lowerdir={SNAPSHOTS}/1/fs,upperdir={SNAPSHOTS}/2/fs,workdir={SNAPSHOTS}/2/work", []),
    # a place of its own used as a lower layer: all of /, a home directory,
    # one that holds directories with labels of their own
    ("lowerdir=/", []),
    ("lowerdir=/usr:/srv:/var/lib:/home/alice/src:/persistent", []),
    # only "somewhere below /", /srv or /var/lib
    (
        "lowerdir=/srv/base,upperdir=/data/root/upper,workdir=/data/root/work",
        ["/srv/base", "/data/root/upper", "/data/root/work"],
    ),
    ("lowerdir=/usr,upperdir=/var/lib/session/upper", ["/var/lib/session/upper"]),
):
    assert left_out(options) == want, (options, left_out(options))
with tempfile.TemporaryDirectory() as top:
    top = os.path.realpath(top)
    os.symlink("real", f"{top}/link")
    # (TMPDIR may be below /home, as on GitHub's runners)
    no_homes = {**CONTEXTS, "file_contexts.homedirs": ""}
    got = left_out(f"upperdir={top}/link/upper", no_homes)
    assert got == [f"{top}/real/upper"], got
print("ok   ... but not what the file contexts describe: /etc's, containers, homes")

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
# ... but in use: a rollback has put it in the place of /home or /var
check(
    "a snapshot that is /home",
    [("0:40", "/", "/sysroot", "btrfs"), ("0:40", "/nix/store", "/sysroot/nix/store", "btrfs")],
    {"/": ROOT_EXCLUDES, "/home": []},
    subvols={"0:40": [("/home", relabel.SNAPSHOT), ("/home.old", relabel.SNAPSHOT)]},
)
# mounted read-only in a second place: walked where it can be written to
check(
    "a btrfs subvolume that is also mounted read-only elsewhere",
    [
        ("0:40", "/", "/sysroot", "btrfs"),
        ("0:40", "/nix/store", "/sysroot/nix/store", "btrfs"),
        ("0:40", "/home", "/sysroot/export", "btrfs", "ro"),
    ],
    {"/": ROOT_EXCLUDES + ["/export"], "/home": []},
    subvols={"0:40": [("/home", None)]},
)
# ... for the labels it has: of one without any (from before SELinux, or received
# from another system) the log says how to label it
real = os.getxattr


def getxattr(path, name, follow_symlinks=True):
    if path.startswith("/home/old"):
        raise OSError(errno.ENODATA, "injected")
    return b"system_u:object_r:home_root_t:s0\0"


try:
    relabel.os.getxattr = getxattr
    skipped = []
    walks = relabel.plan(
        relabel.parse_mountinfo(mountinfo(*SUBVOL_MOUNTS)),
        subvols={"0:40": [(f"/@home/{n}", relabel.SNAPSHOT) for n in ("old", "new", "old; x\n")]},
        skipped=skipped,
    )
finally:
    relabel.os.getxattr = real
assert skipped == [
    ("/home/old", "a snapshot without labels, left out: sudo restorecon -R /home/old"),
    ("/home/new", relabel.SNAPSHOT),
    # (safe to paste, whatever name a user has given it)
    (
        "/home/old; x\n",
        "a snapshot without labels, left out: sudo restorecon -R $'/home/old; x\\x0a'",
    ),
], skipped
print("ok   ... a snapshot without labels is named as one")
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
# a message that never ends (a directory with such a name, in one about a path
# that is too long) does not swallow the lines after it, each read again with
# all before it: that takes hours for some ten thousand files
odd = f"{SF}: Path name too long under /h/a\nCould not stat b/" + "d" * 4000 + ", skipping."
seen, named = [], relabel.named
relabel.named = lambda text: seen.append(len(text)) or named(text)
try:
    got = relabel.messages("\n".join([odd] * 200))
finally:
    relabel.named = named
assert max(seen) < 20000 and len(got) == 400, (max(seen), len(got))
assert not relabel.plain("/h/a\nb") and relabel.plain("/h/bad\udcff")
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
# ... also where that lies below the changed one
subs = "/persist/data /srv/web/data\n"
r, _ = roots(
    {"file_contexts": OLD, "file_contexts.subs": subs},
    {"file_contexts": NEW, "file_contexts.subs": subs},
)
assert "/persist/data" in r and "/srv/web" in r, r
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

# Read-only mounts cannot take labels: not walked (setfiles would complain about
# every file), said so, and not on record as walked; what is mounted
# read-write below them still is, by --since too.
text = (
    mountinfo(*INITRD, ("8:1", "/", "/sysroot", "ext4"), ("8:4", "/", "/sysroot/a/rw", "ext4"))
    + "20 1 8:2 / /sysroot/a ro,relatime shared:20 - ext4 /dev/y rw\n"
    + "21 1 8:3 / /sysroot/b rw,relatime shared:21 - xfs /dev/z ro,attr2\n"
    + "22 1 8:1 /nix/store /sysroot/nix/store ro,nodev shared:1 - ext4 /dev/x rw\n"
)
mounts = relabel.parse_mountinfo(text)
skipped = []
walks = relabel.plan(mounts, skipped=skipped, binds=[("/a/x", "/c")])
assert [w[0] for w in walks] == ["/", "/a/rw"], walks
assert "/nix/store" in walks[0][1], walks
assert skipped == [(p, "mounted read-only, not relabelled") for p in ("/a", "/b", "/c")], skipped
assert {k.split()[1] for k in relabel.trees(mounts, [])} == {"/", "/nix/store", "/a/rw"} - {
    "/nix/store"
}
runs = relabel.since_runs(walks, ["/a/x", "/a/rw/y", "/z"], skipped)
assert [r[1] for r in runs] == ["/a/rw/y", "/z"], runs
print("ok   read-only mounts")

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
    # ... nor is one used that is there, but through such a link (systemd mounts
    # nothing there, and setfiles would fail, and the pass with it)
    os.makedirs(f"{top}/etc/there")
    walk, problems = (f"{top}/home/there", [], [], f"{top}/src/d"), []
    assert relabel.prepare(walk, problems) is None and len(problems) == 1, problems
    os.rmdir(f"{top}/etc/there")
    # nor is one walked whose source a user has made a link, itself or a
    # directory above it (root's own links: tests/relabel-boot.py)
    os.symlink(f"{top}/etc", f"{top}/src/link")
    os.symlink(f"{top}/src", f"{top}/up")
    for source in (f"{top}/src/link", f"{top}/up/d") if os.getuid() != 0 else ():
        problems = []
        assert relabel.prepare((f"{top}/new/a/d", [], [], source), problems) is None, source
        assert len(problems) == 1 and "symbolic link" in problems[0], problems
    # a --since root reached through a symbolic link (/var/run/x) is not walked
    assert relabel.reachable(f"{top}/etc")
    os.makedirs(f"{top}/etc/x")
    assert not relabel.reachable(f"{top}/home/x")
print("ok   no exclude of another file system; mount points made without following links")

with tempfile.TemporaryDirectory() as top:
    # setfiles expands the path it is to walk with glob(3) (policycoreutils'
    # process_glob: these flags); here a setfiles that writes down what it gets
    libc = ctypes.CDLL(None)
    flags = 1 << 4 | 1 << 7 | 1 << 10 | 1 << 12  # NOCHECK, PERIOD, BRACE, TILDE

    class Glob(ctypes.Structure):
        _fields_ = [("n", ctypes.c_size_t), ("paths", ctypes.POINTER(ctypes.c_char_p))]
        _fields_ += [("rest", ctypes.c_char * 256)]

    def expanded(pattern):
        g = Glob()
        assert libc.glob(pattern, flags, None, ctypes.byref(g)) == 0
        return [os.fsdecode(g.paths[i]) for i in range(g.n)]

    fake = f"{top}/setfiles"
    with open(fake, "w") as f:
        f.write(f'#!/bin/sh\nfor last; do :; done\nprintf %s "$last" > {top}/last\n')
    os.chmod(fake, 0o755)
    os.makedirs(f"{top}/home/b")
    for name in (".{.,x}/b", "{a,b}", "[ab]", "*", "a\\", "\\*", "~", "x y", "\udcff{"):
        d = f"{top}/home/a/{name}"
        os.makedirs(d)
        relabel.setfiles(types.SimpleNamespace(setfiles=fake), "fc", d, [], 1)
        with open(f"{top}/last", "rb") as f:
            got = expanded(f.read())
        assert got == [d], f"setfiles would walk {got} for {d!r}"
print("ok   setfiles walks the directory it is given, not what its name stands for")

# what setfiles says is not all kept: a user can have it say gigabytes
with tempfile.TemporaryDirectory() as top:
    with open(f"{top}/setfiles", "w") as f:
        f.write("#!/bin/sh\necho first >&2\nhead -c 9000000 /dev/zero | tr '\\0' '\\n' >&2\n")
        f.write("echo last >&2\nexit 3\n")
    os.chmod(f"{top}/setfiles", 0o755)
    kept, messages = [], relabel.messages
    relabel.messages = lambda text: kept.append(len(text)) or messages(text)
    try:
        code, got = relabel.setfiles(
            types.SimpleNamespace(setfiles=f"{top}/setfiles"), "fc", top, [], 1
        )
    finally:
        relabel.messages = messages
    assert code == 3 and (got[0], got[-1]) == ("first", "last"), (code, got)
    assert kept[0] < 3 << 20, kept
print("ok   setfiles may say more than there is memory for")

# a mount without a label is not the one that was walked: what the kernel says of
# one, before a policy is loaded and after; not where none can be
real, labels = os.getxattr, {}


def getxattr(path, name, follow_symlinks=True):
    if isinstance(labels[path], int):
        raise OSError(labels[path], "injected")
    return labels[path]


try:
    relabel.os.getxattr = getxattr
    for p in ("/", "/usr/bin"):
        m = relabel.Mount("8:1", "/", p, "xfs")
        for labels[p], want in (
            (errno.ENODATA, True),
            (b"system_u:object_r:unlabeled_t:s0\0", True),
            (b"system_u:object_r:root_t:s0\0", False),
            (errno.EOPNOTSUPP, False),
        ):
            assert relabel.unlabelled(p) == want, (p, labels)
            assert relabel.tree_key(m).endswith(p + (" (no label)" if want else "")), labels
finally:
    relabel.os.getxattr = real
print("ok   a mount made anew has no label")

# On a first boot with nixos-init the chroot has no /dev yet: setfiles is run
# without /dev/null (nothing was labelled, and no service started), and what it
# writes to stdout, however much, holds nothing up
kept, os.devnull = os.devnull, "/nowhere/null"
got = relabel.said(["sh", "-c", "head -c 300000 /dev/zero; echo x >&2; exit 3"])
os.devnull = kept
assert got == (3, "x\n"), got
print("ok   setfiles runs where there is no /dev/null")
# which file system: on XFS and f2fs statvfs has the device number, which changes
# with the order the disks are found in, so their UUID is asked for (Linux 6.9)
boot = types.SimpleNamespace(device=1, uuid=b"\x10" + bytes(range(16)))


def ioctl(fd, request, buf):
    assert request == relabel.FS_IOC_GETFSUUID and len(buf) == 17
    if boot.uuid is None:
        raise OSError(errno.ENOTTY, "injected")
    buf[:] = boot.uuid


real_statvfs, real_fcntl = os.statvfs, relabel.fcntl
try:
    relabel.os.statvfs = lambda p: types.SimpleNamespace(f_fsid=boot.device)
    relabel.fcntl = types.SimpleNamespace(ioctl=ioctl)
    with tempfile.TemporaryDirectory() as top:
        keys = {}
        for boot.device in (0x811, 0x821):
            for fs in ("xfs", "f2fs", "ext4"):
                keys.setdefault(fs, set()).add(relabel.tree_key(relabel.Mount("8:1", "/", top, fs)))
        assert {fs: len(k) for fs, k in keys.items()} == {"xfs": 1, "f2fs": 1, "ext4": 2}, keys
        assert min(keys["xfs"]).startswith(bytes(range(16)).hex() + f" {top}"), keys
        # none (a kernel before that, a file system without one): as before
        for boot.uuid in (None, bytes(17)):
            key = relabel.tree_key(relabel.Mount("8:1", "/", top, "xfs"))
            assert key.startswith(f"{0x821} {top}"), key
finally:
    relabel.os.statvfs, relabel.fcntl = real_statvfs, real_fcntl
print("ok   an XFS disk is the same one under another device number")
print("OK")
