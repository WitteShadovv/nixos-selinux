"""What tools/relabel.py walks, for the mount layouts it has to get right:
python3 -I tests/relabel-plan.py tools/relabel.py   (just test-applier)"""

import importlib.util
import sys

spec = importlib.util.spec_from_file_location("relabel", sys.argv[1])
relabel = importlib.util.module_from_spec(spec)
spec.loader.exec_module(relabel)


def mountinfo(*mounts):
    """(dev, root, mount point, fstype) -> mountinfo lines"""
    return "".join(
        f"{i} 1 {dev} {root} {mp} rw,relatime shared:{i} - {fs} /dev/x rw\n"
        for i, (dev, root, mp, fs) in enumerate(mounts, 2)
    )


def check(name, mounts, want, binds=()):
    got = relabel.plan(relabel.parse_mountinfo(mountinfo(*mounts)), binds=binds)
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
    {"/": ROOT_EXCLUDES, "/home": []},
)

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
assert set(d) == {"/persist-root/nix/store", "/nix/store", "/persist-root", "/var/lib/bound"}, d
assert [x.count("/") for x in d] == sorted((x.count("/") for x in d), reverse=True), d
print("ok   ... with the mounts below / detached, deepest first")
# setfiles' messages as the VM test saw them: they start with its path
SF = "/nix/store/0wa0i15lpj0dhp96c35k0c6d2ky8zn1d-policycoreutils-3.11/bin/setfiles"
for line in (
    f"{SF}: Could not set context for /persist/var/empty:  Operation not permitted",
    'Can\'t stat exclude path "/persist-root/nix/store", No such file or directory - ignoring.',
):
    assert relabel.PER_FILE.match(line), line
m = relabel.NOT_SET.match(f"{SF}: Could not set context for /a b:  c:  Operation not permitted")
assert m and m.groups() == ("/a b:  c", "Operation not permitted"), m and m.groups()
for line in (f"{SF}: Directory cycle on /persist-root.", "Error obtaining file context handle"):
    assert not relabel.PER_FILE.match(line), line
print("ok   setfiles' messages: about one file, or not")
print("OK")
