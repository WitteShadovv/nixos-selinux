#!/usr/bin/env python3
"""The one-off relabel of everything outside the Nix store ("autorelabel").

Runs from the initrd, chrooted into the system being booted, after NixOS'
activation. Reads the initrd's /proc/self/mountinfo on standard input, so that
it sees the mounts as they are below /sysroot.

1. Plan: one setfiles run per file system tree that is mounted and stores
   labels. setfiles stops only where the device number changes, and a bind
   mount of the same file system has the same one, so each run excludes:
   - the Nix store wherever it can be reached, also through the directory a
     store bind mount comes from (a store under /persistent/nix/store, bind
     mounted to /nix/store, is otherwise relabelled as
     /persistent/nix/store/..., to default_t, which the labeller of the store
     takes for "done");
   - the directory another mount of the same file system comes from (what
     impermanence's bind mounts are made of): those files are labelled at the
     path where they are used, which is the one the file contexts describe;
   - every other mount of the same file system below it, which has its own
     run or is the store. Those are also detached for the run, in a mount
     namespace of its own: setfiles checks for a directory cycle before it
     checks its exclusions, and gives up on the whole walk when a mount below
     shows a directory above (a bind mount of / below /);
   - every other file system below it that is not walked itself (/boot,
     NixOS' /etc overlay, whose upper directory is walked where it lies).
   Bind mounts that the system makes only after the initrd (--bind; with
   impermanence, every persisted directory but those needed for boot) are
   made for their run, in its namespace, so that their files too are
   labelled at the path where they are used.
   A btrfs subvolume that is not a mount point has a device number of its
   own too, so setfiles stops at it, and mountinfo does not show it: the
   subvolumes are listed (ioctls, as btrfs-progs does it) and each is a run
   of its own, at the path where it is seen; a read-only one (a snapshot)
   cannot take labels and is left out; one whose place cannot be found is
   listed in relabel-failures. (bcachefs gives its subvolumes the
   file system's device number: setfiles walks into them.)
   The directories behind an overlay (upperdir, workdir, lowerdir) are left
   out where they lie, with a line of output: what is in them has its place
   where the overlay is mounted, and the path they lie at gives it the label
   of something else (/data/root/upper/etc/shadow: default_t). Not those the
   file contexts have a word for (undescribed(): the upper directory of
   NixOS' /etc overlay, container storage).
   A mount of a tree that another mount already shows in full is not run
   twice. Where two mounts show the same files, the deeper directory of the
   file system wins (a bind mount's target, as with impermanence: /var/log,
   not /persistent/var/log).
2. Split each walk into about two runs per CPU, directories of its first
   levels (the ones with the most subdirectories first), each run by a
   setfiles of its own that leaves out the subdirectories that are runs too;
   run them side by side, one per CPU, with two threads each. setfiles walks
   a tree one directory after the other whatever its thread count (-T only
   spreads the labelling): where the walk is the work (a slow disk), runs
   side by side help, where labelling is (a fast one), threads do.
   Measurements at RUNS_PER_CPU.
   A file that refuses its label because it is immutable
   (chattr +i: NixOS' /var/empty, also a stray copy below a persistent volume)
   gets the flag lifted for the moment: not one whose name holds a control
   character (setfiles' messages about it cannot be read for sure), nor one
   reached through a symbolic link. Which file that is, is noted first, and
   the next run sets the flag again if this one died before it could.
3. Mark the pass done (/var/lib/selinux/.relabelled) when setfiles went
   through: files and directories it could still not label are listed in
   /var/lib/selinux/relabel-failures and show up as denials, which is far
   better than repeating the whole pass on every boot. When setfiles itself
   failed, or could not open the directory it was to walk, the next boot
   tries again, three times at most; then it gives up, writes
   relabel-gave-up, and selinux-relabel-mounts fails at every boot until a
   full pass has gone through.

With --since (every other boot, and a live switch): relabel only what a
change of the file contexts touches, as Fedora's fixfiles -C does after a
policy update. A copy of the contexts the last pass applied is kept in
/var/lib/selinux/applied; the specs that differ name the directories to
walk (the regex up to its first metacharacter), plus their aliases
(file_contexts.subs), plus bind mounts that are new. Those runs keep
customizable types (no -F), like fixfiles -C. A change that can match
anywhere or below a whole tree such as /home, and the same specs in
another order (the last of equal ones wins), are not walked at boot: it is
noted in /var/lib/selinux/relabel-pending, and the logins of root and wheel say so
until a full pass (touch /var/lib/selinux/autorelabel) has caught up. When setfiles
itself fails, nothing is recorded and the exit status is 1 (a live switch fails;
the next switch or boot tries again).

With --late (the running system, after local-fs.target): the file systems
the initrd did not mount (a /home partition not needed for boot, ZFS
datasets that zfs-mount.service mounts). The initrd's full pass records
what it walked (/var/lib/selinux/relabelled-mounts, each mount by statvfs'
fsid and path); --late walks, as a full pass does, each labelled mount but
/ that is not in the record, and adds it. A full pass thus resets it, and a
file system mounted for the first time is walked once. The initrd's --since
leaves the roots it found in relabel-late-roots, which --late walks in the
mounts the initrd did not have.
"""

import argparse
import concurrent.futures
import ctypes
import errno
import fcntl
import json
import os
import re
import resource
import shutil
import struct
import subprocess
import sys
import threading
import time

# file systems that store labels; a tmpfs only as the root (impermanence)
LABELLED = {"ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "bcachefs", "zfs", "jfs"}
# never walked
BASE_EXCLUDES = ("/proc", "/sys", "/dev", "/run")
ATTEMPTS = 3
NO_LOGIN = (
    "If nobody can log in: add enforcing=0 autorelabel to the kernel command line in the boot menu"
)
# the file whose immutable flag is lifted for the moment (in the state directory)
IMMUTABLE = ".relabel-immutable"
# seconds between progress lines of a long pass
PROGRESS = 15
# the split: how deep, how many runs (CPUs times RUNS_PER_CPU; a cap), and a
# directory with more subdirectories than this stays in one run (each is an
# exclusion, checked against every file). Each run labels with THREADS
# threads. Measured (cold cache): a laptop's home directory, whose walk is
# slow (LUKS), 825 s in one run with 12 threads, 432 s in 12 runs; a cloud
# machine (8 CPUs, NVMe, 400,000 files), where labelling is the work, 14.2 s
# in one run with one thread, 10.0 s with 8, 14.3 s in 413 runs with one
# (each setfiles takes 33 ms to start), 8.1 s in 12 runs with 2.
SPLIT_DEPTH = 3
RUNS_PER_CPU = 2
THREADS = 2
MAX_RUNS = 1024
MAX_SUBDIRS = 200
# of a run's messages, the first and the last to print
SHOWN = 10
# what the --since pass compares (contexts/files/<name>), and keeps in applied/
CONTEXT_FILES = (
    "file_contexts",
    "file_contexts.homedirs",
    "file_contexts.local",
    "file_contexts.subs",
    "file_contexts.subs_dist",
)
# a changed spec below one of these, or more directories to walk than
# MAX_ROOTS, is too much for a boot (a stall of minutes): a full pass is asked for
BROAD = {"/", "/home", "/var", "/var/lib", "/nix", "/srv", "/mnt", "/media", "/opt"}
MAX_ROOTS = 50
# setfiles' messages about one file (or harmless); anything else means it
# did not go through. They start with the program's path.
PREFIX = r"^(?:\S*setfiles: )?"
PER_FILE = re.compile(
    PREFIX + r"(Could not set context for |Could not read directory |Could not stat |lstat\("
    r"|open\(|Could not set digest on |Path name too long|conflicting specifications for "
    r"|treating conflicting specifications|\s+from: |Can't stat exclude path )"
)
# setfiles' messages that name a file and end with why (strerror: %m), each
# as (kind, regex). re.S: a file name can hold a newline (see messages()).
NAMED = [
    (kind, re.compile(PREFIX + start + rest, re.S))
    for kind, start, rest in (
        ("set", r"Could not set context for ", r"(.*):  ([^:\n]*)$"),
        ("read", r"Could not read directory ", r"(.*): ([^:\n]*)\.$"),
        ("stat", r"Could not stat ", r"(.*): ([^:\n]*)\.$"),
        ("lstat", r"lstat\(", r"(.*)\) failed: ([^:\n]*)$"),
        # (only ever the directory a run walks)
        ("open", r"open\(", r"(.*)\) failed: ([^:\n]*)$"),
    )
]
NAMED_START = re.compile(
    PREFIX
    + r"(Could not set context for |Could not read directory |Could not stat |lstat\(|open\()"
)
TOO_LONG = re.compile(PREFIX + "Path name too long")
REASONS = {os.strerror(e) for e in range(1, 256)}
ENOENT = os.strerror(2)


def named(text):
    """(kind, file, why) of a message of setfiles that names a file, or None"""
    for kind, regex in NAMED:
        m = regex.match(text)
        if m and m.group(2) in REASONS:
            return (kind, *m.groups())
    return None


def messages(text):
    """setfiles' stderr, one entry per message. It prints file names as they
    are: a name with a newline in it continues the message on the next
    lines, up to the one that ends it with a reason; a line after a message
    that names a file, which starts like no message and ends with a reason,
    was part of that name too. (So that a name made to look like the end of
    a message neither fails the pass nor names another file.)"""
    out, pending = [], []
    for line in text.split("\n"):
        if pending:
            pending.append(line)
            if named("\n".join(pending)):
                out.append("\n".join(pending))
                pending = []
        elif NAMED_START.match(line) and not named(line):
            pending = [line]
        elif out and not PER_FILE.match(line) and named(out[-1]) and named(out[-1] + "\n" + line):
            out[-1] += "\n" + line
        elif line.strip():
            out.append(line)
    # never ended: lines that are not understood (the pass did not go through)
    return out + [x for x in pending if x.strip()]


def plain(name):
    """name has no control character (setfiles' messages about it are sure)"""
    return not any(ord(c) < 32 or ord(c) == 127 for c in name)


class Mount:
    def __init__(self, dev, root, path, fstype, source=None, parent=None, ro=False):
        self.dev = dev  # major:minor of the file system
        self.root = root  # the directory of that file system that is mounted
        self.path = path  # where (inside the system being booted)
        self.fstype = fstype
        # a bind mount the system makes later, from this path: not mounted yet
        self.source = source
        # a nested btrfs subvolume, not mounted itself: the mount it is seen in
        self.parent = parent
        # read-only, the mount or its file system: takes no labels
        self.ro = ro
        # an overlay: the directories behind it, [(mount option, path)]
        self.storage = []

    def __repr__(self):
        return f"Mount({self.dev} {self.root} at {self.path}, {self.fstype})"


def unescape(s):
    # mountinfo writes space, tab, newline and backslash as \ooo
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), s)


def overlay_storage(options):
    """[(mount option, path)] of the directories behind an overlay, from the
    last field of its line in mountinfo. The kernel shows the paths as they
    were given to mount (fs/overlayfs/params.c): with a backslash before a
    colon or a backslash, but for lowerdir+ and datadir+ (one directory each);
    a comma as \\054. One mounted in the initrd keeps its /sysroot for good."""
    found = []
    for option in options.split(","):
        key, _, value = option.partition("=")
        if key not in ("lowerdir", "lowerdir+", "datadir+", "upperdir", "workdir"):
            continue
        value = unescape(value)
        for d in re.findall(r"(?:\\.|[^\\:])+", value, re.S) if key == "lowerdir" else [value]:
            if not key.endswith("+"):
                d = re.sub(r"\\(.)", r"\1", d, flags=re.S)
            d = os.path.normpath(d)
            found.append((key, (d[len("/sysroot") :] or "/") if under(d, "/sysroot") else d))
    return found


def under(path, top):
    """path is top or lies below it"""
    return top == "/" or path == top or path.startswith(top + "/")


def join(top, rest):
    """top/rest, for rest an absolute path"""
    return top.rstrip("/") + rest if rest != "/" else top


def parse_mountinfo(text, sysroot="/sysroot"):
    """The mounts below sysroot, as the system will see them, in mount order;
    a mount point mounted over keeps only its topmost mount."""
    found = {}
    for line in text.splitlines():
        f = line.split()
        if "-" not in f[6:]:
            continue
        sep = f.index("-", 6)
        path = unescape(f[4])
        if not under(path, sysroot):
            continue
        rel = path if sysroot == "/" else path[len(sysroot) :] or "/"
        found.pop(rel, None)  # a later mount on the same point hides the earlier
        # the options of the mount, and those of its file system
        ro = any("ro" in o.split(",") for o in (f[5], *f[sep + 3 : sep + 4]))
        found[rel] = Mount(f[2], unescape(f[3]), rel, f[sep + 1], ro=ro)
        if f[sep + 1] == "overlay":
            found[rel].storage = overlay_storage(f[sep + 3])
    return list(found.values())


def lies_on(mounts, path):
    """(the mount path is on, the deepest that contains it; the directory of
    its file system it is there), or (None, None)"""
    on = max((m for m in mounts if under(path, m.path)), key=lambda m: len(m.path), default=None)
    if on is None:
        return None, None
    return on, join(on.root, (path[len(on.path) :] if on.path != "/" else path) or "/")


def later_mounts(mounts, binds):
    """The bind mounts made later, (source, target), as the mounts they will
    be; not those mounted already, nor those whose source is on a file system
    not mounted yet (it then looks like a directory of the root, a tmpfs one
    even)."""
    later = []
    for source, target in binds:
        if any(m.path == target for m in mounts):
            continue
        src, root = lies_on(mounts, source)
        if src is None or src.fstype not in LABELLED:
            continue
        later.append(Mount(src.dev, root, target, src.fstype, source, ro=src.ro))
    return later


def subvolume_mounts(mounts, subvols):
    """The nested btrfs subvolumes that are not mounted (each has a device
    number of its own, where setfiles stops, and none is in mountinfo) as
    mounts of their own, at the path where they are seen: in the mount that
    shows the deepest directory above them, unless another mount hides
    them. subvols: {dev: [(directory in the file system, why it is left
    out or None)]}. [(mount, why it is left out or None)]"""
    found = []
    for dev, vols in subvols.items():
        for root, why in vols:
            seen = [m for m in mounts if m.dev == dev and under(root, m.root)]
            # (one that is mounted is walked as that mount)
            if not seen or any(m.root == root for m in seen):
                continue
            m = max(seen, key=lambda m: len(m.root))
            rest = root[len(m.root) :] if m.root != "/" else root
            path = join(m.path, rest)
            if any(
                o.path != m.path and under(o.path, m.path) and under(path, o.path) for o in mounts
            ):
                continue
            source = join(m.source, rest) if m.source else None
            found.append((Mount(dev, root, path, m.fstype, source, parent=m, ro=m.ro), why))
    return found


def plan(mounts, store="/nix/store", binds=(), subvols=None, keep=None, skipped=None):
    """[(path, [excludes], [to detach], bind source or None)]: what to walk,
    what each walk leaves out, and how. binds: (source, target) of bind
    mounts that are made later; subvols: the btrfs subvolumes of each file
    system (subvolume_mounts). keep: only the walks of the mounts it keeps
    (and of the subvolumes seen in them). skipped: a list to add (path, why)
    of what is not walked to: read-only mounts and subvolumes (they cannot
    take labels), snapshots (btrfs_subvolumes) and the directories behind
    overlays (each Mount's storage)."""
    # The store's file system and directory there
    on, root = lies_on(mounts, store)
    stores = [(on.dev, root)] if on is not None else []

    def is_store(m):
        return under(m.path, store) or any(
            m.dev == dev and under(m.root, root) for dev, root in stores
        )

    mounts = mounts + later_mounts(mounts, binds)

    # The directories behind overlays: {path: (file system, directory there)}
    behind, unseen = {}, []
    for o in mounts:
        for key, d in o.storage:
            on, root = lies_on(mounts, d) if d.startswith("/") else (None, None)
            if on is None or on is o:
                why = f"the {key} of this overlay, {d}, is not seen here: it may get wrong labels"
                unseen.append((o.path, why))
            elif d not in behind and (on.fstype in LABELLED or on.path == "/"):
                behind[d] = (on.dev, root)
                if skipped is not None and (keep is None or keep(on)):
                    why = f"the {key} of the overlay at {o.path}, left out (its files belong there)"
                    skipped.append((d, why))

    for m, why in subvolume_mounts(mounts, subvols or {}):
        if is_store(m):
            continue
        if not why:
            mounts.append(m)
        elif skipped is not None and (keep is None or keep(m.parent)):
            skipped.append((m.path, why))

    walks, walked = [], set()
    for m in mounts:
        if m.fstype not in LABELLED and not (m.fstype == "tmpfs" and m.path == "/"):
            continue
        if is_store(m):
            continue
        # (a later bind mount onto /run is labelled where it will be: systemd
        # relabels /run, but does not cross into mounts)
        if m.source is None and any(under(m.path, e) for e in BASE_EXCLUDES):
            continue
        if any(under(m.path, d) for d in behind):
            continue
        if m.ro:
            if m.parent is None and skipped is not None and (keep is None or keep(m)):
                skipped.append((m.path, "mounted read-only, not relabelled"))
            continue
        # the same tree mounted twice: walked once
        if (m.dev, m.root) in walked:
            continue
        walked.add((m.dev, m.root))
        walks.append(m)

    # Only the mounts that are no subvolume are looked at for each walk: a
    # subvolume needs no exclude (setfiles stops there by itself, its device
    # number differs, and it is walked itself; a user who makes thousands
    # would make setfiles' argument list too long), and so the planning
    # grows with their number, not with its square.
    real = [m for m in mounts if m.parent is None]
    real_walks = {id(m) for m in walks if m.parent is None}
    result = []
    for w in walks:
        if keep is not None and not keep(w.parent or w):
            continue
        excludes = [e for e in (*BASE_EXCLUDES, store) if under(e, w.path) and e != w.path]
        detach = []
        for o in real:
            if o is w or o.path == w.path or not under(o.path, w.path):
                continue
            if o.dev != w.dev:
                # another file system below this one that is not walked itself
                # (/boot, NixOS' /etc overlay): setfiles stops there, but a
                # --since root below it would be walked through it, and through
                # the overlay that copies every file whose label differs up
                # into the upper directory, where it hides what later
                # generations bring
                if id(o) not in real_walks and not is_store(o):
                    if not any(under(o.path, e) for e in excludes):
                        excludes.append(o.path)
                continue
            # another mount of this file system below this one: setfiles would
            # cross into it
            excludes.append(o.path)
            if o.source is None:
                detach.append(o.path)
        # where other trees of this file system (walked themselves, the store,
        # or behind an overlay) lie inside this one
        # (not subvolumes: setfiles stops at them)
        inner = [(o.dev, o.root) for o in real if id(o) in real_walks and o is not w]
        for dev, root in (*inner, *stores, *behind.values()):
            if dev == w.dev and root != w.root and under(root, w.root):
                excludes.append(join(w.path, root[len(w.root) :] if w.root != "/" else root))
        # deepest first
        detach = sorted(set(detach), key=lambda d: -d.count("/"))
        result.append((w.path, sorted(set(excludes)), detach, w.source))
    if result and skipped is not None:
        skipped += unseen
    return result


# btrfs' ioctls (linux/btrfs.h, btrfs_tree.h): a search of the tree of tree
# roots, and the path of a directory in a subvolume
BTRFS_IOC_TREE_SEARCH = 0xD0009411
BTRFS_IOC_INO_LOOKUP = 0xD0009412
ROOT_TREE, FS_TREE, LAST_FREE = 1, 5, 2**64 - 256
ROOT_ITEM, ROOT_REF = 132, 156
ROOT_SUBVOL_RDONLY = 1
# btrfs_root_item: flags, and parent_uuid (that of the subvolume a snapshot
# was taken of; zeros for one made empty)
ROOT_FLAGS, PARENT_UUID = 208, 263
U64 = 2**64 - 1


def btrfs_items(fd, typ):
    """{(objectid, offset): item} of the items of type typ in the tree of
    tree roots (as btrfs-progs searches it)"""
    found = {}
    obj, t, off = FS_TREE, typ, 0
    while True:
        key = struct.pack(
            "=7Q4I4Q", ROOT_TREE, obj, LAST_FREE, off, U64, 0, U64, t, typ, 4096, 0, 0, 0, 0, 0
        )
        buf = bytearray(key.ljust(4096, b"\0"))
        fcntl.ioctl(fd, BTRFS_IOC_TREE_SEARCH, buf)
        (n,) = struct.unpack_from("=I", buf, 64)
        if n == 0:
            return found
        pos = 104
        for _ in range(n):
            _, obj, off, t, size = struct.unpack_from("=3Q2I", buf, pos)
            if t == typ:
                found[(obj, off)] = bytes(buf[pos + 32 : pos + 32 + size])
            pos += 32 + size
        # on from just after the last item
        if off < U64:
            off += 1
        elif t < 255:
            t, off = t + 1, 0
        elif obj < LAST_FREE:
            obj, t, off = obj + 1, 0, 0
        else:
            return found


def btrfs_subvolumes(path, problems=None):
    """[(directory in the file system, why it is left out or None)] of every
    subvolume of the btrfs file system mounted at path but its top level; []
    when that cannot be read (needs CAP_SYS_ADMIN). Left out: a read-only
    one (it cannot take labels), and a snapshot, whose files have the labels
    of the files it was taken of (Fedora's setfiles leaves all subvolumes
    out: a writable snapshot of /, relabelled by the path where it is seen,
    would lose the labels it needs to boot from). A subvolume whose place
    cannot be found is logged and added to problems (a list), the others are
    listed all the same: a user can make subvolumes, and nest them."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    except OSError:
        return []
    try:
        # a subvolume's reference in its parent: the directory it is in there,
        # and its name
        refs = {}
        for (parent, child), item in btrfs_items(fd, ROOT_REF).items():
            dirid, _, size = struct.unpack_from("<QQH", item)
            refs[child] = (parent, dirid, item[18 : 18 + size])
        why = {}
        for (obj, _), item in btrfs_items(fd, ROOT_ITEM).items():
            if len(item) >= ROOT_FLAGS + 8:
                (flags,) = struct.unpack_from("<Q", item, ROOT_FLAGS)
                if flags & ROOT_SUBVOL_RDONLY:
                    why[obj] = "a read-only subvolume, left out (it cannot take labels)"
                    continue
            if any(item[PARENT_UUID : PARENT_UUID + 16]):
                why[obj] = "a snapshot, left out (it keeps the labels of what it was taken of)"
        paths = {FS_TREE: b""}

        def where(i):
            # up to a parent whose path is known, then down again (a loop,
            # not a recursion: a user can nest thousands)
            chain, up = [], i
            while up not in paths:
                if up in chain:
                    raise ValueError("its references go round in a loop")
                chain.append(up)
                up = refs[up][0]
            for j in reversed(chain):
                parent, dirid, name = refs[j]
                args = bytearray(struct.pack("=QQ", parent, dirid).ljust(4096, b"\0"))
                fcntl.ioctl(fd, BTRFS_IOC_INO_LOOKUP, args)
                # ("" for the top directory, else with a slash at its end)
                directory = bytes(args[16:]).split(b"\0", 1)[0]
                paths[j] = paths[parent] + b"/" + directory + name
            return paths[i]

        found = []
        for i in refs:
            try:
                found.append((os.fsdecode(where(i)), why.get(i)))
            except (KeyError, OSError):
                pass  # one being deleted
            except Exception as e:
                problem = f"{path} (btrfs subvolume {i}): not relabelled, not found ({e!r})"
                print(f"SELinux: {problem}", file=sys.stderr)
                if problems is not None:
                    problems.append(problem)
        return found
    except OSError as e:
        print(f"SELinux: cannot list the btrfs subvolumes of {path}: {e}", file=sys.stderr)
        return []
    except Exception as e:
        problem = f"{path}: btrfs subvolumes not relabelled, not listed ({e!r})"
        print(f"SELinux: {problem}", file=sys.stderr)
        if problems is not None:
            problems.append(problem)
        return []
    finally:
        os.close(fd)


def subvolumes(mounts, problems=None):
    """{dev: btrfs_subvolumes} of each btrfs file system mounted"""
    found = {}
    for m in mounts:
        if m.fstype == "btrfs" and m.dev not in found:
            found[m.dev] = btrfs_subvolumes(m.path, problems)
    return found


def split(path, excludes, cpus, source=None):
    """[(directory, [excludes])]: the walk of path as runs of their own, the
    directories of its first levels; each leaves out the excludes below it
    and the subdirectories that are runs themselves. source: where the files
    of path are seen now (a bind mount that is not made yet)."""

    def seen(p):
        return source + p[len(path) :] if source else p

    try:
        dev = os.lstat(seen(path)).st_dev
    except OSError:
        return [(path, excludes)]

    def subdirs(d):
        """d's subdirectories that are walked (on the same file system: setfiles
        does not cross into another), or None for too many"""
        found = []
        try:
            with os.scandir(seen(d)) as it:
                for e in it:
                    if not e.is_dir(follow_symlinks=False):
                        continue
                    sub = join(d, "/" + e.name)
                    if any(under(sub, x) for x in excludes):
                        continue
                    if e.stat(follow_symlinks=False).st_dev != dev:
                        continue
                    found.append(sub)
                    if len(found) > MAX_SUBDIRS:
                        return None
        except OSError:
            return None
        return sorted(found)

    want = min(cpus * RUNS_PER_CPU, MAX_RUNS)
    runs, children, frontier = [path], {}, [path]
    for _ in range(SPLIT_DEPTH):
        if len(runs) >= want or cpus < 2:
            break
        listed = [(d, subdirs(d)) for d in frontier]
        # the directories with the most subdirectories first, while there is room
        listed.sort(key=lambda x: -len(x[1] or ()))
        frontier = []
        for d, subs in listed:
            if len(runs) >= want:
                break
            if not subs or len(runs) + len(subs) > MAX_RUNS:
                continue
            children[d] = subs
            runs += subs
            frontier += subs

    result = []
    for d in runs:
        subs = children.get(d, [])
        own = [x for x in excludes if x != d and under(x, d) and not any(under(x, c) for c in subs)]
        result.append((d, sorted(own + subs)))
    # those that hold a whole tree first (the last level, and directories
    # left whole), then those that hold their own files only
    result.sort(key=lambda r: r[0] in children)
    return result


METACHARS = set(".*+?[]()|^${}")


def spec_root(regex):
    """The directory below which a file contexts regex can match: its
    literal prefix, cut back to a whole path component. None for a regex
    that matches nothing absolute."""
    prefix, i, stop = "", 0, None
    while i < len(regex):
        c = regex[i]
        if c == "\\":
            nxt = regex[i + 1 : i + 2]
            if not nxt or nxt.isalnum():  # \d, \s, \w...: a class
                stop = c
                break
            prefix += nxt
            i += 2
            continue
        if c in METACHARS:
            stop = c
            break
        prefix += c
        i += 1
    if not prefix.startswith("/"):
        return None
    if stop is None:
        return prefix  # an exact path
    # "x(/.*)?" and "x/...": x is a whole component; otherwise its directory
    if prefix.endswith("/"):
        return prefix.rstrip("/") or "/"
    if stop == "(" and regex[i + 1 : i + 2] == "/":
        return prefix
    return prefix.rsplit("/", 1)[0] or "/"


def parse_specs(text):
    """{(regex, file type): context} of file_contexts text"""
    specs = {}
    for line in text.splitlines():
        f = line.split()
        if not f or f[0].startswith("#"):
            continue
        if len(f) == 2:
            specs[(f[0], "")] = f[1]
        elif len(f) >= 3:
            specs[(f[0], f[1])] = f[2]
    return specs


def parse_subs(text):
    """[(alias, original)] of file_contexts.subs text"""
    subs = []
    for line in text.splitlines():
        f = line.split()
        if len(f) == 2 and not f[0].startswith("#"):
            subs.append((f[0], f[1]))
    return subs


def read_contexts(directory):
    """{name: text} of the context files there (missing ones empty)"""
    out = {}
    for name in CONTEXT_FILES:
        try:
            with open(
                os.path.join(directory, name), encoding="utf-8", errors="surrogateescape"
            ) as f:
                out[name] = f.read()
        except FileNotFoundError:
            out[name] = ""
    return out


def changed_roots(old, new):
    """(roots, broad specs): the directories whose labels a change from the
    old context files to the new ones can affect, and the changed specs
    that are too broad to walk on their own"""
    roots, broad = set(), []
    for name in ("file_contexts", "file_contexts.homedirs", "file_contexts.local"):
        a, b = parse_specs(old.get(name, "")), parse_specs(new.get(name, ""))
        for key in set(a) | set(b):
            if a.get(key) == b.get(key):
                continue
            r = spec_root(key[0])
            if r is None:
                continue
            if r in BROAD:
                broad.append(key[0])
            else:
                roots.add(r)
        # the same specs in another order: of two that match a file equally
        # well the last one wins, and which files that is cannot be told
        same = [k for k in a if k in b and a[k] == b[k]]
        if same != [k for k in b if k in a and a[k] == b[k]]:
            broad.append(f"(the order of {name})")
    old_subs = set(
        parse_subs(
            old.get("file_contexts.subs", "") + "\n" + old.get("file_contexts.subs_dist", "")
        )
    )
    new_subs = set(
        parse_subs(
            new.get("file_contexts.subs", "") + "\n" + new.get("file_contexts.subs_dist", "")
        )
    )
    # a changed alias: the files below the alias take other labels (those of
    # the directory it stands for, or their own again); the directory it
    # stands for keeps its own (Fedora's /var/named/chroot/var = /var must not
    # make /var a root). Not an alias with a wildcard: it names no directory.
    for alias, _orig in old_subs ^ new_subs:
        if not any(c in alias for c in "*?["):
            (broad.append(alias) if alias in BROAD else roots.add(alias))
    # an alias of a changed directory: its files take that directory's labels.
    # Once, from the directories the specs name (an alias of an alias is in
    # the list itself); not for an alias with a wildcard (Fedora's aliases of
    # / for systemd-sysext images, /etc/extensions/* and others): it names no
    # directory there is.
    for r in list(roots):
        for alias, orig in new_subs:
            if any(c in alias for c in "*?["):
                continue
            if under(r, orig):
                roots.add(join(alias, r[len(orig) :] or "/") if orig != "/" else alias + r)
            elif under(orig, r):
                roots.add(alias)
    # the outermost only
    roots = {r for r in roots if not any(o != r and under(r, o) for o in roots)}
    return sorted(roots), broad


def undescribed(storage, contexts, store="/nix/store"):
    """Of an overlay's storage, what plan() is to leave out: not a directory
    that the file contexts (read_contexts) describe where it lies, or
    something below it, more closely than "somewhere below /data" (or /var:
    BROAD, but for home directories, which a lowerdir may well be). Its files
    get the right labels there: container storage, a pathAlias, the upper
    directory of NixOS' /etc overlay (with its workdir). Nor what is never
    walked anyway."""

    def up(d):
        while d not in ("", "/"):
            yield d
            d = os.path.dirname(d)

    specs = {spec_root(r) for f in CONTEXT_FILES[:3] for r, _ in parse_specs(contexts[f])}
    aliases = {a for f in CONTEXT_FILES[3:] for a, _ in parse_subs(contexts[f])}
    described = (specs | aliases) - {None}
    above = {"/"} | {d for r in described for d in up(r)}
    described -= BROAD - {"/home"}
    # (a mount option may name a link)
    storage = [(key, os.path.realpath(d) if d.startswith("/") else d) for key, d in storage]
    upper = dict(storage).get("upperdir")

    def left_out(key, d):
        if any(under(d, e) for e in (*BASE_EXCLUDES, store)):
            return False
        place = upper if key == "workdir" else d
        return place not in above and not any(x in described for x in up(place))

    return [(key, d) for key, d in storage if left_out(key, d)]


def since_runs(walks, roots, skipped=()):
    """[(walk, directory, excludes)]: each root walked within the walk that
    holds it (the deepest; with its bind mount, store exclusion and detached
    mounts), and walks that lie wholly below a root; not a root in a mount
    or subvolume that is left out (skipped: plan's)"""
    runs = []
    for r in roots:
        holders = [w for w in walks if under(r, w[0]) and not any(under(r, e) for e in w[1])]
        if holders:
            w = max(holders, key=lambda w: len(w[0]))
            if not any(under(r, p) and len(p) > len(w[0]) for p, _ in skipped):
                runs.append((w, r, [e for e in w[1] if under(e, r) and e != r]))
        for w in walks:
            if w[0] != r and under(w[0], r):
                runs.append((w, w[0], w[1]))
    return runs


def detached(paths, bind=None):
    """For the child about to run setfiles: a mount namespace of its own,
    private (so that nothing below propagates back), without these mounts,
    and with the bind mount bind = (source, target) made."""
    libc = ctypes.CDLL(None, use_errno=True)
    ms_bind, ms_rec, ms_private, mnt_detach = 0x1000, 0x4000, 0x40000, 2

    def call(r):
        if r != 0:
            e = ctypes.get_errno()
            raise OSError(e, os.strerror(e))

    def prepare():
        os.unshare(os.CLONE_NEWNS)
        call(libc.mount(None, b"/", None, ms_rec | ms_private, None))
        for p in paths:
            call(libc.umount2(os.fsencode(p), mnt_detach))
        if bind:
            source, target = (os.fsencode(x) for x in bind)
            call(libc.mount(source, target, None, ms_bind, None))

    return prepare


def lsattr_immutable(lsattr, path):
    # bytes: lsattr prints the name as it is, which need not be UTF-8
    r = subprocess.run([lsattr, "-d", path], capture_output=True)
    return r.returncode == 0 and b"i" in r.stdout.split(b" ", 1)[0]


def needed(path, excludes, bind=None):
    """The excludes setfiles needs for its walk of path: not the mount points
    of other file systems, where it stops by itself (a user's FUSE mounts,
    a thousand of them, would make its argument list too long). The plan
    keeps them, so that a --since root below one is not walked through it."""

    def dev(p):
        try:
            return os.lstat(bind[0] + p[len(bind[1]) :] if bind else p).st_dev
        except OSError:
            return None

    top = dev(path)
    return excludes if top is None else [e for e in excludes if dev(e) == top]


def setfiles(args, fc, path, excludes, threads, detach=(), bind=None, force=True):
    def cmd(excludes):
        # -A: no table of every file labelled (only good for warnings about
        # hard links with conflicting labels), which takes memory by the file.
        # Without -F (force): customizable types stay, like fixfiles -C.
        c = [args.setfiles, *(["-F"] if force else []), "-q", "-A", "-T", str(threads)]
        for e in excludes:
            c += ["-e", e]
        return c + [fc, path]

    run = dict(stderr=subprocess.PIPE, text=True, errors="surrogateescape")
    excludes = needed(path, excludes, bind)
    try:
        try:
            # what lies below a detached mount is not there to exclude
            # (setfiles would warn)
            there = [e for e in excludes if not any(e != d and under(e, d) for d in detach)]
            prepare = detached(detach, bind) if detach or bind else None
            r = subprocess.run(cmd(there), preexec_fn=prepare, **run)
        except subprocess.SubprocessError as e:
            if bind:
                # without its mount, the walk would label something else
                print(f"  cannot bind {bind[0]} to {bind[1]}: {e}", file=sys.stderr)
                return 1, [f"cannot bind {bind[0]} to {bind[1]}"]
            # the exclusions alone, then
            print(f"  cannot detach {' '.join(detach)}: {e}", file=sys.stderr)
            r = subprocess.run(cmd(excludes), **run)
    except OSError as e:
        # setfiles did not start (missing, or an argument list too long): a
        # walk that failed, not a pass that dies
        print(f"  cannot run setfiles on {path}: {e}", file=sys.stderr)
        return 1, [f"cannot run setfiles on {path}: {e}"]
    lines = messages(r.stderr)
    # (not all: it may be every file there is, on a slow console; the files are
    # listed in relabel-failures)
    n = len(lines) - 2 * SHOWN
    for line in lines if n <= 0 else (*lines[:SHOWN], f"... {n} more ...", *lines[-SHOWN:]):
        print(line, file=sys.stderr)
    return r.returncode, lines


def writable(path):
    """Whether the file system of path still takes changes: one with errors
    turns read-only, or refuses everything, under the walk"""
    try:
        st = os.stat(path)
        os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
    except OSError as e:
        return e.errno not in (errno.EROFS, errno.EIO)
    return True


def write(path, text, sync=False):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", errors="surrogateescape") as f:
        f.write(text)
        if sync:
            f.flush()
            os.fsync(f.fileno())
    os.replace(tmp, path)
    if sync:
        fd = os.open(os.path.dirname(path) or ".", os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def keep(f, *a, **kw):
    """Whether f, which writes something down, could. A full disk (or one that
    fails) must not keep the walk from its work: files without labels lock
    everyone out, a pass that is not on record is only repeated."""
    try:
        f(*a, **kw)
        return True
    except OSError as e:
        print(f"SELinux: relabel: cannot write its state: {e}", file=sys.stderr)
        return False


def load(path):
    """The JSON in path; None if there is none. A damaged one (cut off by a
    power failure) is deleted, and the next boot relabels everything."""
    try:
        with open(path) as f:
            return json.load(f)
    except FileNotFoundError:
        return None
    except ValueError as e:
        print(f"{path} is damaged, the next boot relabels everything: {e}", file=sys.stderr)
        for p in (path, os.path.join(os.path.dirname(path), ".relabelled")):
            if os.path.exists(p):
                keep(os.unlink, p)
        return None


def main():
    # names of files are whatever bytes somebody chose
    for f in (sys.stdin, sys.stdout, sys.stderr):
        f.reconfigure(errors="surrogateescape")
    ap = argparse.ArgumentParser(
        prog="relabel",
        description=__doc__.split("\n")[0],
        epilog="Exit status: 0 when the walk went through (or there was nothing to do),"
        " 1 when setfiles or a walk failed (the next boot or switch tries again).",
    )
    ap.add_argument("--file-contexts", required=True)
    ap.add_argument("--setfiles", required=True)
    ap.add_argument("--lsattr", required=True)
    ap.add_argument("--chattr", required=True)
    ap.add_argument(
        "--state",
        default="/var/lib/selinux",
        help="where the state directory is while the initrd runs",
    )
    ap.add_argument(
        "--bind",
        action="append",
        default=[],
        metavar="SOURCE=TARGET",
        help="a bind mount the system makes after the initrd",
    )
    ap.add_argument("--sysroot", default="/sysroot", help="where mountinfo shows the system")
    ap.add_argument("--plan", action="store_true", help="print the plan and stop")
    ap.add_argument(
        "--memory-stat-fd",
        type=int,
        help="an open descriptor of the unit's cgroup memory.stat (the chroot has no /sys)",
    )
    ap.add_argument("--memory-peak-fd", type=int, help="... and of its memory.peak")
    ap.add_argument(
        "--since",
        action="store_true",
        help="relabel only what changed since the contexts the last pass applied",
    )
    ap.add_argument(
        "--late",
        action="store_true",
        help="in the running system: the file systems mounted after the initrd",
    )
    args = ap.parse_args()

    t0 = time.time()
    full = not (args.plan or args.late or args.since)
    attempts_file = os.path.join(args.state, ".relabel-attempts")
    gave_up = os.path.join(args.state, "relabel-gave-up")
    attempts = 0
    if not args.plan:
        keep(os.makedirs, args.state, exist_ok=True)
    if full:
        # Counted before anything else, the walk included: a boot that dies
        # or crashes on the way counts too, or it would be tried again and
        # again.
        try:
            with open(attempts_file) as f:
                attempts = int(f.read().strip() or 0)
        except (OSError, ValueError):
            pass
        if attempts < ATTEMPTS:
            keep(write, attempts_file, f"{attempts + 1}\n", sync=True)

    binds = [tuple(b.split("=", 1)) for b in args.bind]
    mounts = parse_mountinfo(sys.stdin.read(), args.sysroot)
    if not args.plan:
        restore_immutable(args)
    if full and attempts >= ATTEMPTS:
        return give_up(args, mounts, binds, attempts, attempts_file, gave_up)
    overlays = [m for m in mounts if m.storage]
    if overlays:
        contexts = read_contexts(os.path.dirname(args.file_contexts))
        for m in overlays:
            m.storage = undescribed(m.storage, contexts)
    # btrfs subvolumes that could not be listed: in relabel-failures
    problems = []
    subvols = subvolumes(mounts, problems)
    skipped = []
    walks = plan(mounts, binds=binds, subvols=subvols, skipped=skipped)
    if args.plan:
        for path, excludes, detach, source in walks:
            print(
                path,
                *([f"(from {source})"] if source else []),
                *(f"-e {e}" for e in excludes),
                *(f"-d {d}" for d in detach),
            )
        return 0

    # (setfiles' own count reads /sys, which the chroot lacks)
    cpus = len(os.sched_getaffinity(0))
    if args.late:
        return late(args, mounts, binds, subvols, cpus, problems)
    if args.since:
        return since(args, walks, binds, cpus, mounts, skipped, problems)

    for path, why in skipped:
        print(f"{path}: {why}")
    runs = []
    for walk in walks:
        walk = prepare(walk, problems)
        if walk is None:
            continue
        path, excludes, _, source = walk
        parts = split(path, excludes, cpus, source)
        print(
            f"relabelling {path}"
            + (f" (from {source})" if source else "")
            + "".join(f" -e {e}" for e in excludes)
            + (f", in {len(parts)} runs" if len(parts) > 1 else "")
        )
        runs += [(walk, d, ex, True) for d, ex in parts]
    went_through = execute(args, runs, cpus, problems=problems)
    report(args, runs, cpus, went_through, attempts + 1, t0)
    # the labels on disk before the record that says they are there
    os.sync()
    if went_through and finish(args):
        # what later passes compare with; nothing is pending any more
        keep(record, args, binds)
        keep(record_trees, args, mounts, binds)
        for done in (
            attempts_file,
            gave_up,
            # (the marker of a pass under way that versions before kept)
            os.path.join(args.state, ".relabelling"),
            "/.autorelabel",
            os.path.join(args.state, "autorelabel"),
            os.path.join(args.state, "relabel-pending"),
        ):
            if os.path.exists(done):
                keep(os.unlink, done)
        label_state(args)
        print(f"relabelled in {time.time() - t0:.0f} s")
        return 0
    label_state(args)
    if went_through:
        print(
            "SELinux: all file systems are relabelled, but that could not be recorded"
            f" in {args.state} (is the disk full?): it will run again on the next boot",
            file=sys.stderr,
        )
        return 1
    if attempts + 1 >= ATTEMPTS:
        return give_up(args, mounts, binds, attempts + 1, attempts_file, gave_up)
    print(
        f"SELinux: the one-off relabel failed; it will run again on the next boot. {NO_LOGIN}",
        file=sys.stderr,
    )
    return 1


def finish(args):
    """The record that a full pass is done. What the pass before it walked
    goes first: the caller may not get to write the new list (a full disk,
    the power), and by the old one --late would take a later /home as done.
    Without one, the next boot's --since makes it."""
    trees_file = os.path.join(args.state, "relabelled-mounts")
    if os.path.exists(trees_file):
        keep(os.unlink, trees_file)
    return keep(write, os.path.join(args.state, ".relabelled"), "", sync=True)


def give_up(args, mounts, binds, attempts, attempts_file, gave_up):
    """After ATTEMPTS passes that failed or never finished: stop trying (each
    holds up a boot for minutes), and say so until a full pass is asked for:
    in relabel-gave-up, which logins show and which makes
    selinux-relabel-mounts (--late) fail at every boot. Exit status 1."""
    failures = os.path.join(args.state, "relabel-failures")
    msg = (
        f"SELinux: the one-off relabel failed or did not finish {attempts} times;"
        f" not trying again (to: touch /var/lib/selinux/autorelabel, and reboot). {NO_LOGIN}"
        + (f". What it could not label: {failures}" if os.path.exists(failures) else "")
    )
    print(msg, file=sys.stderr)
    keep(write, gave_up, msg + "\n")
    if finish(args):
        keep(record, args, binds)
        keep(record_trees, args, mounts, binds)
        for done in (
            attempts_file,
            "/.autorelabel",
            os.path.join(args.state, "autorelabel"),
            os.path.join(args.state, ".relabelling"),
        ):
            if os.path.exists(done):
                keep(os.unlink, done)
    label_state(args)
    return 1


def report(args, runs, cpus, went_through, attempt, t0):
    """relabel-report.json: what the last full pass did and took"""
    walks = {}
    for (path, _, _, _), _, _, _ in runs:
        walks[path] = walks.get(path, 0) + 1
    m = memory(args)
    rss = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss << 10
    data = {
        "seconds": round(time.time() - t0, 1),
        "went_through": went_through,
        "attempt": attempt,
        "cpus": cpus,
        "threads_per_run": THREADS,
        "runs": len(runs),
        "walks": walks,
        "largest_setfiles_rss": rss,
        "cgroup_memory": m,
    }
    print(f"relabel: largest setfiles {rss >> 20} MiB; cgroup {mib(m)}")
    keep(write, os.path.join(args.state, "relabel-report.json"), json.dumps(data, indent=1) + "\n")


def prepare(walk, problems=None):
    """The walk with its excludes that exist, and the mount point of a bind
    mount not made yet created; None if its source is gone, or if that
    cannot be made (added to problems, a list)."""
    path, excludes, detach, source = walk
    # (setfiles warns about one that does not exist: a deleted bind source)
    excludes = [e for e in excludes if os.path.lexists(e)]
    if source:
        if not os.path.lexists(source):
            return None
        # what the mount goes on (on a tmpfs root, often not there yet)
        if not os.path.lexists(path) and not make(path, os.path.isdir(source)):
            problem = f"{path}: not relabelled, its mount point cannot be made"
            print(f"SELinux: {problem}", file=sys.stderr)
            if problems is not None:
                problems.append(problem)
            return None
    return (path, excludes, detach, source)


def reachable(p):
    """p is there, and not through a symbolic link: setfiles follows none on
    the way to the directory it walks, and fails (/var/run/x, which is
    labelled as /run/x where it is)"""
    up = os.path.dirname(p)
    return os.path.lexists(p) and os.path.realpath(up) == up


def make(path, directory):
    """Make path, a directory or an empty file, and the directories it is
    in, without following a symbolic link: a user could have put one on the
    way (in a home directory), and root would make the file where it points
    (/etc/nologin). Whether it could."""
    fd = os.open("/", os.O_PATH | os.O_DIRECTORY)
    try:
        names = [n for n in path.split("/") if n]
        for i, name in enumerate(names):
            if i == len(names) - 1 and not directory:
                flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
                os.close(os.open(name, flags, 0o666, dir_fd=fd))
                break
            try:
                os.mkdir(name, 0o777, dir_fd=fd)
            except FileExistsError:
                pass
            below = os.open(name, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = below
        return True
    except OSError as e:
        print(f"SELinux: cannot make {path}: {e}", file=sys.stderr)
        return False
    finally:
        os.close(fd)


def memory(args):
    """{name: bytes} of the relabel's cgroup: memory.stat's anon, file and
    slab, and memory.peak, read through the descriptors the unit opened
    before the chroot (which has no /sys); {} without them."""
    out = {}
    for fd, names in ((args.memory_stat_fd, ("anon", "file", "slab")), (args.memory_peak_fd, None)):
        if fd is None:
            continue
        try:
            text = os.pread(fd, 65536, 0).decode()
        except OSError:
            continue
        if names is None:
            if text.strip().isdigit():
                out["peak"] = int(text)
            continue
        for line in text.splitlines():
            k, _, v = line.partition(" ")
            if k in names and v.strip().isdigit():
                out[k] = int(v)
    return out


def mib(m):
    return " ".join(f"{k}={v >> 20} MiB" for k, v in m.items())


def execute(args, runs, cpus, full=True, problems=()):
    """Run setfiles for each (walk, directory, excludes, force), side by
    side; list the files it could not label, and the problems (lines of
    what else was not labelled) (a full pass replaces the list, another adds
    to it). Whether it went through."""
    failures_file = os.path.join(args.state, "relabel-failures")

    running, done = {}, [0]
    lock = threading.Lock()

    def run(r):
        (path, _, detach, source), d, excludes, force = r
        bind = (source, path) if source else None
        t = time.time()
        with lock:
            running[d] = t
        code, lines = setfiles(args, args.file_contexts, d, excludes, THREADS, detach, bind, force)
        with lock:
            del running[d]
            done[0] += 1
        return code, lines, t, time.time()

    # a line now and then, so that a long pass shows it is getting on
    t0, stop = time.time(), threading.Event()

    def progress():
        while not stop.wait(PROGRESS):
            with lock:
                oldest = sorted(running, key=running.get)[:3]
                n = done[0]
            print(
                f"relabel: {n}/{len(runs)} runs done, {time.time() - t0:.0f} s,"
                f" still running {' '.join(oldest)} {mib(memory(args))}",
                flush=True,
            )

    ticker = threading.Thread(target=progress, daemon=True)
    ticker.start()
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=cpus) as pool:
            results = list(pool.map(run, runs))
    finally:
        stop.set()

    went_through = True
    full_disk = False
    failed = list(problems)
    spent = {}
    for ((path, excludes, detach, source), d, _, force), (code, lines, t, t1) in zip(
        runs, results, strict=True
    ):
        a, b = spent.get(path, (t, t1))
        spent[path] = (min(a, t), max(b, t1))
        # (below zero: killed, by the kernel when memory runs out)
        if code < 0 or (code != 0 and not (lines and all(PER_FILE.match(x) for x in lines))):
            went_through = False
        if code != 0 and not writable(source or path):
            went_through = False
            failed.append(f"{path}: its file system is read-only or fails (see journalctl -k)")
        bind = (source, path) if source else None

        def seen(p, source=source, path=path):
            # where that file is outside the run's own mounts
            return source + p[len(path) :] if source else p

        for line in lines:
            m = named(line)
            if not m:
                if TOO_LONG.match(line):
                    failed.append(line.replace("\n", "\\n"))
                continue
            kind, p, why = m
            if kind == "open" and why == ENOENT:
                continue  # gone: nothing to label
            if kind == "open" or (kind == "read" and p.rstrip("/") == d.rstrip("/")):
                # the directory the run was to walk: it did not happen (a
                # symbolic link on the way, which setfiles does not follow)
                went_through = False
            if kind == "set" and why == os.strerror(1) and immutable(args, seen(p), seen(d)):
                if lifted(args, seen(p), p, excludes, detach, bind, force):
                    print(f"  {p}: immutable, labelled with the flag lifted")
                    continue
            if why in ("No space left on device", "Disk quota exceeded"):
                went_through = False
                full_disk = True
            # one line per file in the list
            shown = p.replace("\n", "\\n")
            failed.append(f"{shown}: {why}" if kind == "set" else line.replace("\n", "\\n"))
    for path, (a, b) in spent.items():
        print(f"  {path}: {b - a:.0f} s")

    if failed:
        if not full and os.path.exists(failures_file):
            with open(failures_file, encoding="utf-8", errors="surrogateescape") as f:
                failed = [x for x in f.read().split("\n") if x] + failed
        keep(write, failures_file, "".join(f + "\n" for f in dict.fromkeys(failed)))
        print(
            f"SELinux: {len(failed)} files could not be labelled (listed in {failures_file})"
            + (": the disk is full, free some space" if full_disk else ""),
            file=sys.stderr,
        )
    elif full and os.path.exists(failures_file):
        keep(os.unlink, failures_file)
    return went_through


def immutable(args, real, top):
    """real refused its label as it is immutable, and the flag can be lifted
    with care: its name holds no control character, it is reached through
    no symbolic link (one a user swapped in after the walk), and it lies
    on the file system of the run's directory top"""
    try:
        return (
            plain(real)
            and os.path.realpath(real) == real
            and os.lstat(real).st_dev == os.lstat(top).st_dev
            and lsattr_immutable(args.lsattr, real)
        )
    except OSError:
        return False


def lifted(args, real, p, excludes, detach, bind, force):
    """Lift real's immutable flag, label it (p, in the run's mounts), set
    the flag again; whether it is labelled. Noted first in IMMUTABLE: a run
    that dies in between leaves it, and the next sets the flag again."""
    note = os.path.join(args.state, IMMUTABLE)
    st = os.lstat(real)
    if not keep(write, note, f"{st.st_dev} {st.st_ino} {real}\n", sync=True):
        return False
    try:
        if subprocess.run([args.chattr, "-i", real]).returncode != 0:
            return False
        try:
            code, _ = setfiles(args, args.file_contexts, p, excludes, 1, detach, bind, force)
        finally:
            subprocess.run([args.chattr, "+i", real])
        return code == 0
    finally:
        keep(os.unlink, note)


def restore_immutable(args):
    """A run that died with an immutable flag lifted: set it again, on the
    same file (not on another a user has put at its path)."""
    note = os.path.join(args.state, IMMUTABLE)
    try:
        with open(note, encoding="utf-8", errors="surrogateescape") as f:
            dev, ino, real = f.read().rstrip("\n").split(" ", 2)
    except (OSError, ValueError):
        return
    try:
        st = os.lstat(real)
        if (st.st_dev, st.st_ino) == (int(dev), int(ino)) and os.path.realpath(real) == real:
            print(f"  {real}: immutable again (a run before died with the flag lifted)")
            subprocess.run([args.chattr, "+i", real])
    except (OSError, ValueError):
        pass
    keep(os.unlink, note)


def label_state(args):
    """What this pass wrote after its walk (the record, the lists) was
    created without a policy, so without a label: give it that of the state
    directory, which is what the file contexts say for all of it. Then note
    in .relabelled the label it has: a copy of the system made without labels
    has the note, not the label, and the next boot relabels it."""
    done = os.path.join(args.state, ".relabelled")

    def note():
        with open(done, "r+") as f:  # in place: a new file has no label
            f.truncate()
            f.write(os.getxattr(done, "security.selinux").decode().strip("\0") + "\n")

    try:
        ctx = os.getxattr(args.state, "security.selinux")
    except OSError:
        return
    for top, dirs, files in os.walk(args.state):
        for name in dirs + files:
            p = os.path.join(top, name)
            try:
                os.getxattr(p, "security.selinux", follow_symlinks=False)
            except OSError:
                try:
                    os.setxattr(p, "security.selinux", ctx, follow_symlinks=False)
                except OSError:
                    pass
    if os.path.exists(done):
        keep(note)


def record(args, binds):
    """Keep a copy of the context files (and the later bind mounts) this
    pass applied, for the next --since to compare with; a copy, as the store
    path of this generation's policy may be collected."""
    applied = os.path.join(args.state, "applied")
    tmp = applied + ".tmp"
    shutil.rmtree(tmp, ignore_errors=True)
    os.makedirs(tmp)
    fc_dir = os.path.dirname(args.file_contexts)
    for name, text in read_contexts(fc_dir).items():
        write(os.path.join(tmp, name), text)
    write(os.path.join(tmp, "binds"), "".join(f"{a}={b}\n" for a, b in binds))
    old = applied + ".old"
    shutil.rmtree(old, ignore_errors=True)
    if os.path.exists(applied):
        os.rename(applied, old)
    os.rename(tmp, applied)
    shutil.rmtree(old, ignore_errors=True)
    os.sync()


def tree_key(m):
    """Which file system a mount shows, and where: statvfs' fsid (made from
    the file system's UUID on most; on btrfs, of each subvolume; on XFS and
    f2fs the device number, so that one made anew on the same device counts
    as walked: notes/02-design.md section 8) and the path, whose labels the
    file contexts give."""
    try:
        fsid = os.statvfs(m.source or m.path).f_fsid
    except OSError:
        fsid = None
    return f"{fsid} {m.path}"


def trees(mounts, binds):
    """tree_key of every mount, those made later included, that takes labels"""
    return {
        tree_key(m)
        for m in mounts + later_mounts(mounts, binds)
        if m.fstype in LABELLED and not m.ro
    }


def record_trees(args, mounts, binds):
    """What the initrd has walked (and the system has not yet: --late)"""
    path = os.path.join(args.state, "relabelled-mounts")
    write(path, json.dumps(sorted(trees(mounts, binds)), indent=0) + "\n", sync=True)


def late(args, mounts, binds, subvols, cpus, problems=None):
    """In the running system, after local-fs.target: the one-off relabel of
    the file systems the initrd did not mount (a /home partition not needed
    for boot, ZFS datasets that zfs-mount.service mounts), each once after
    every full pass; and what a change of the file contexts touches in them
    that the initrd could not reach (relabel-late-roots, from --since).
    Exit status 1 when that fails, and at every boot while a full pass has
    given up (relabel-gave-up): the unit fails, and the system shows it."""
    problems = [] if problems is None else problems
    done_file = os.path.join(args.state, "relabelled-mounts")
    roots_file = os.path.join(args.state, "relabel-late-roots")
    if not os.path.exists(os.path.join(args.state, ".relabelled")):
        return 0  # the next boot relabels everything
    done = load(done_file)
    if done is None:
        return 0  # made by the initrd: not this module's at that boot
    done = set(done)
    later = {}

    def new(m):
        if m not in later:
            later[m] = m.path != "/" and tree_key(m) not in done
        return later[m]

    skipped = []
    walks = [
        w
        for w in (
            prepare(w, problems)
            for w in plan(mounts, binds=binds, subvols=subvols, keep=new, skipped=skipped)
        )
        if w is not None
    ]
    for path, why in skipped:
        print(f"{path}: {why}")
    runs = []
    for walk in walks:
        path, excludes, _, source = walk
        parts = split(path, excludes, cpus, source)
        print(f"relabelling {path}" + "".join(f" -e {e}" for e in excludes))
        runs += [(walk, d, ex, True) for d, ex in parts]
    changed = load(roots_file)
    if changed:
        initrd = set(changed["mounts"])

        def missed(m):
            return m.path != "/" and tree_key(m) not in initrd and not new(m)

        skipped = []
        held = plan(mounts, binds=binds, subvols=subvols, keep=missed, skipped=skipped)
        prepared = [w for w in (prepare(w, problems) for w in held) if w is not None]
        for walk, d, excludes in since_runs(prepared, changed["roots"], skipped):
            path, _, _, source = walk
            if reachable(source + d[len(path) :] if source else d):
                print(f"file contexts changed: relabelling {d}")
                runs.append((walk, d, excludes, False))
    if not runs and not problems:
        went_through = True
    else:
        went_through = execute(args, runs, cpus, full=False, problems=problems)
    # once, whether it went through or not (it is not repeated at every
    # boot); a full pass asked for (autorelabel) walks them again
    keep(
        write,
        done_file,
        json.dumps(sorted(done | trees(mounts, binds)), indent=0) + "\n",
        sync=True,
    )
    if os.path.exists(roots_file):
        keep(os.unlink, roots_file)
    if not went_through:
        msg = (
            "SELinux: relabelling the file systems mounted after the initrd ("
            + " ".join(sorted({w[0] for w, _, _, _ in runs}))
            + ") failed; not trying again (to: touch /var/lib/selinux/autorelabel, and reboot)"
        )
        print(msg, file=sys.stderr)
        # new logins say so, as after a full pass given up
        keep(write, os.path.join(args.state, "relabel-gave-up"), msg + "\n")
    label_state(args)
    if not went_through:
        return 1
    return still_given_up(args)


def still_given_up(args):
    """1, and what relabel-gave-up says, while it is there; else 0"""
    try:
        with open(os.path.join(args.state, "relabel-gave-up"), errors="replace") as f:
            print(f.read().strip(), file=sys.stderr)
        return 1
    except FileNotFoundError:
        return 0


def since(args, walks, binds, cpus, mounts, skipped=(), problems=None):
    """Relabel what changed since the contexts the last pass applied."""
    t0 = time.time()
    applied = os.path.join(args.state, "applied")
    pending = os.path.join(args.state, "relabel-pending")
    initrd = args.sysroot != "/"
    if initrd and not os.path.exists(os.path.join(args.state, "relabelled-mounts")):
        # a full pass from before this record was kept: it walked what the
        # initrd mounts; --late walks the rest, once
        keep(record_trees, args, mounts, binds)
        label_state(args)
    if not os.path.isdir(applied):
        # an installation from before this was kept: the last full pass is
        # taken as having applied what is in use now
        if not keep(record, args, binds):
            return 1
        label_state(args)
        print("SELinux: recorded the file contexts in use, for later changes")
        return 0
    old = read_contexts(applied)
    new = read_contexts(os.path.dirname(args.file_contexts))
    roots, broad = changed_roots(old, new)
    try:
        with open(os.path.join(applied, "binds")) as f:
            old_binds = {tuple(x.split("=", 1)) for x in f.read().split("\n") if "=" in x}
    except FileNotFoundError:
        old_binds = set()
    new_sources = {a for a, b in binds if (a, b) not in old_binds}
    if not roots and not broad and not new_sources:
        return 0

    runs = []
    kept = True
    problems = [] if problems is None else problems
    prepared = [w for w in (prepare(w, problems) for w in walks) if w is not None]
    if roots and initrd:
        # and in what the system mounts only later, there (--late)
        late_roots = os.path.join(args.state, "relabel-late-roots")
        known = (load(late_roots) or {"roots": []})["roots"]
        changed = {"roots": sorted(set(known + roots)), "mounts": sorted(trees(mounts, binds))}
        kept &= keep(write, late_roots, json.dumps(changed, indent=0) + "\n", sync=True)
    if roots:
        for walk, d, excludes in since_runs(prepared, roots, skipped):
            path, _, _, source = walk
            if reachable(source + d[len(path) :] if source else d):
                runs.append((walk, d, excludes, False))
        # of what exists: a new Fedora release changes some hundred specs,
        # most of them of programs that are not here
        if len(runs) > MAX_ROOTS:
            broad.append(f"({len(runs)} directories)")
            runs = []
        print("file contexts changed: relabelling " + (" ".join(r[1] for r in runs) or "nothing"))
    for walk in prepared:
        path, excludes, _, source = walk
        if source in new_sources:
            # never labelled where it is used: all of it
            print(f"a new bind mount: relabelling {path} (from {source})")
            # (not a part of it a second time, for contexts that changed too)
            runs = [r for r in runs if r[0] is not walk]
            runs += [(walk, d, ex, True) for d, ex in split(path, excludes, cpus, source)]
    went_through = execute(args, runs, cpus, full=False, problems=problems)

    if broad:
        known = []
        if os.path.exists(pending):
            with open(pending) as f:
                known = f.read().split("\n")
        kept &= keep(write, pending, "".join(f"{x}\n" for x in dict.fromkeys(known + broad) if x))
        print(
            "SELinux: the file contexts changed for "
            + ", ".join(broad[:5])
            + (f" and {len(broad) - 5} more" if len(broad) > 5 else "")
            + ", which can match too much to relabel at every switch or boot:"
            " to apply it: touch /var/lib/selinux/autorelabel, and reboot",
            file=sys.stderr,
        )
    went_through = went_through and kept and keep(record, args, binds)
    label_state(args)
    if not went_through:
        # a live switch fails on it; at boot it is only logged
        print("setfiles or its record failed: nothing recorded, the next run tries again")
        return 1
    print(f"relabelled what changed in {time.time() - t0:.0f} s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
