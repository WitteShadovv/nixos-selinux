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
     run or is the store. Those (but the store's and those above it: setfiles
     is in it) are also detached for the run, in a mount namespace of its
     own: setfiles checks for a directory cycle before it checks its
     exclusions, and gives up on the whole walk when a mount below shows a
     directory above (a bind mount of / below /);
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
   listed in relabel-failures. One made while the pass runs is walked
   after it, as a run of its own; one made after that is listed in
   relabel-failures. (bcachefs gives its subvolumes the
   file system's device number: setfiles walks into them.)
   A mount point named in --not-at is not walked: its files are labelled at
   the other path that shows them (a bind mount of a standard directory at a
   path that file_contexts.subs cannot name). Nor is a mount that shows users'
   homes at a path without an alias (made by hand, or from a symbolic link):
   those are labelled where they are homes, not as what the other place holds.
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
   reached through a symbolic link not root's, nor one whose label does not
   differ from what the file contexts give it (setfiles -n -v on it alone,
   the same file still: a message made with a file name can name one).
   Which file that is, is noted first, and the next run sets the flag again
   if this one died before it could.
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
(file_contexts.subs), plus bind mounts that are new. A change that can match
anywhere or below a whole tree such as /home, and the same specs in
another order (the last of equal ones wins), are not walked at boot: it is
noted in /var/lib/selinux/relabel-pending, and every login of root and
of wheel says so until a full pass (touch /var/lib/selinux/autorelabel,
which a tmpfs root keeps, or /.autorelabel) has caught up. When setfiles
itself fails, nothing is recorded and the exit status is 1 (a live switch fails;
the next switch or boot tries again).

With --boot (the initrd, every boot): a full pass when none has gone
through yet, when one is asked for (autorelabel on the kernel command line,
/.autorelabel, /var/lib/selinux/autorelabel), or when the journal's last boot
is not one with SELinux (once for each: boot-without); else what activation rewrites at every boot
(--label), --since, and home directories that have no label yet (--home).

Customizable types (the policy's contexts/customizable_types: container
volumes given with :z or :Z, VM disks, ~/bin) are kept, as Fedora's
autorelabel keeps them: setfiles runs with -U, which sets type, role and
user but leaves such a file alone, not with -F. -F is used
- for everything when the trigger asks for it as Fedora's does, with the word
  -F in it (fixfiles -F onboot; echo -F > /.autorelabel, or in the state
  directory's autorelabel);
- always in the system's own directories (SYSTEM, and what --label names)
  and on programs with an entrypoint type elsewhere (system_paths): there a
  customizable type is a mistake or an attack, and a container or a user's
  script could change what it is on.

A file system mounted with context= shows one label for all its files and
cannot be relabelled: no pass walks it.

With --permissive-first-boot (the wrapper gives it when the configuration
says enforcing), --boot notes when it starts to label a machine that never
had labels (first_labelling), and --first-boot, which the initrd runs after
it, however it ended, uses that note up and makes this one boot permissive
(permissive_once, cover_config). A machine that ran
with SELinux before has labels on its file systems, which nothing can remove
while SELinux is on, so neither a deleted state directory nor a trigger file
nor a pass that fails brings it back to permissive.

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
import stat
import struct
import subprocess
import sys
import threading
import time

# the shared helpers (selinux_lib.py, next to this file); no bytecode cache,
# which would be written into the tool's store path
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import selinux_lib  # noqa: E402
from selinux_lib import (  # noqa: E402, F401 (the tests name some)
    BROAD,
    CONTEXT_FILES,
    MAX_ROOTS,
    changed_roots,
    join,
    open_flags,
    open_nofollow,
    parse_specs,
    parse_subs,
    read_contexts,
    shown,
    spec_root,
    under,
)
from selinux_lib import write_state as write  # noqa: E402

# file systems that store labels; a tmpfs only as the root (impermanence)
LABELLED = {"ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "bcachefs", "zfs", "jfs"}
# never walked
BASE_EXCLUDES = ("/proc", "/sys", "/dev", "/run")
ATTEMPTS = 3
# what a full disk says: an enforcing system can refuse every login then
NO_LOGIN = "If nobody can log in: add enforcing=0 to the kernel command line in the boot menu"
# the file whose immutable flag is lifted for the moment (in the state directory)
IMMUTABLE = ".relabel-immutable"
# a full pass that was asked for with -F: --late does its part so too
LATE_FORCE = "relabel-late-force"
# the one permissive boot: "started" when the first labelling began, "used"
# once a boot was given it. A second copy lies next to the records of the
# store's labels, which a machine keeps when it empties / at every boot.
FIRST = "first-boot"
STORE_STATE = "/nix/var/nix/selinux"
# that boot's /etc/selinux (cover_config)
ETC_SELINUX = "/etc/selinux"
COVER = "/run/selinux-first-boot"
MS_BIND = 0x1000
# there when the initrd could not label the store (selinux-label)
LABEL_FAILED = "/run/selinux-label-failed"
# where no file keeps a customizable type (system_paths)
SYSTEM = (
    "/bin",
    "/boot",
    "/etc",
    "/lib",
    "/lib64",
    "/nix/var",
    "/sbin",
    "/usr",
    "/var/lib/nixos",
    "/var/lib/selinux",
)
# seconds between progress lines of a long pass
PROGRESS = 15
# the split: how deep, how many runs (CPUs times RUNS_PER_CPU; a cap), and a
# directory with more subdirectories than this stays in one run (each is an
# exclusion, checked against every file). Each run labels with THREADS
# threads. Measured (cold cache): a large home directory, whose walk is
# slow (encrypted disk), 825 s in one run with 12 threads, 432 s in 12 runs; a cloud
# machine (8 CPUs, NVMe, 400,000 files), where labelling is the work, 14.2 s
# in one run with one thread, 10.0 s with 8, 14.3 s in 413 runs with one
# (each setfiles takes 33 ms to start), 8.1 s in 12 runs with 2.
SPLIT_DEPTH = 3
RUNS_PER_CPU = 2
THREADS = 2
MAX_RUNS = 1024
MAX_SUBDIRS = 200
# setfiles' messages about one file (or harmless). They start with the
# program's path. Whether a run went through is not read from them (file
# names in them can hold newlines and look like any message), but from
# setfiles -C's exit status and the first message (through()).
PREFIX = r"^(?:\S*setfiles: )?"
PER_FILE = re.compile(
    PREFIX + r"(Could not set context for |Could not read |Could not open |Could not stat "
    r"|lstat\(|open\(|Could not set digest on |Path name too long|conflicting specifications for "
    r"|treating conflicting specifications|\s+from: |Can't stat exclude path |messages left out"
    r"|Error on )"
)
EXCLUDE_WARNING = re.compile(PREFIX + "Can't stat exclude path ")
# setfiles' messages that name a file and end with why (strerror: %m), each
# as (kind, regex). re.S: a file name can hold a newline (see messages()).
NAMED = [
    (kind, re.compile(PREFIX + start + rest, re.S))
    for kind, start, rest in (
        ("set", r"Could not set context for ", r"(.*):  ([^:\n]*)$"),
        ("read", r"Could not read directory ", r"(.*): ([^:\n]*)\.$"),
        ("stat", r"Could not stat ", r"(.*): ([^:\n]*)\.$"),
        # (a directory it cannot open, or a file; libselinux 3.11)
        ("reach", r"Could not open ", r"(.*): ([^:\n]*)\.$"),
        ("lstat", r"lstat\(", r"(.*)\) failed: ([^:\n]*)$"),
        # (only ever the directory a run walks)
        ("open", r"open\(", r"(.*)\) failed: ([^:\n]*)$"),
    )
]
NAMED_START = re.compile(
    PREFIX
    + r"(Could not set context for |Could not read directory |Could not stat |Could not open "
    r"|lstat\(|open\()"
)
TOO_LONG = re.compile(PREFIX + "Path name too long")
LEFT_OUT = re.compile("messages left out: ")
# the longest message: a path (PATH_MAX), and setfiles' own words
LONGEST = 4096 + 1024
# of what one setfiles says, so much of its start and of its end is kept: a
# user can make a million files that it has a message of 4 KB for
KEPT = 1 << 20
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
    a message neither fails the pass nor names another file.) In linear
    time: no message is longer than LONGEST, and the regular expressions,
    which read all of one again, only at a line that ends with a reason."""
    out, pending = [], ""
    for line in text.removesuffix("\n").split("\n"):
        ends = line.rpartition(": ")[2].strip().removesuffix(".") in REASONS
        if pending:
            pending += "\n" + line
            if ends and named(pending):
                out.append(pending)
                pending = ""
            elif len(pending) > LONGEST:
                # never ended: lines that are not understood
                out += [x for x in pending.split("\n") if x.strip()]
                pending = ""
        elif NAMED_START.match(line) and not named(line):
            pending = line
        elif (
            ends
            and out
            and len(out[-1]) < LONGEST
            and not PER_FILE.match(line)
            and named(out[-1])
            and named(out[-1] + "\n" + line)
        ):
            out[-1] += "\n" + line
        elif line.strip():
            out.append(line)
    # never ended: lines that are not understood (the pass did not go through)
    return out + [x for x in pending.split("\n") if x.strip()]


def said(cmd, prepare=None, stdout=False):
    """Run cmd: (its exit status, what it wrote to stderr: KEPT of its start
    and of its end, where it says whether it went through), and with stdout
    what it wrote there (KEPT of its start). Else its stdout is read and
    dropped: it names files the file contexts give no label as they are,
    for the console to take as it will, and a first boot with nixos-init
    has no /dev yet, so no /dev/null."""
    pipes = dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out = []
    with subprocess.Popen(cmd, preexec_fn=prepare, **pipes) as p:

        def drain():
            kept = 0
            while block := p.stdout.read(KEPT):
                if stdout and kept < KEPT:
                    out.append(block[: KEPT - kept])
                    kept += len(out[-1])

        reader = threading.Thread(target=drain, daemon=True)
        reader.start()
        text, tail, size = p.stderr.read(KEPT), b"", 0
        while block := p.stderr.read(KEPT):
            size += len(block)
            tail = (tail + block)[-KEPT:]
        reader.join()
    if size > len(tail):
        left_out = f"messages left out: {(size - len(tail)) >> 10} KB".encode()
        text = b"\n".join((text.rpartition(b"\n")[0], left_out, tail.partition(b"\n")[2]))
    else:
        text += tail
    text = text.decode("utf-8", "surrogateescape")
    if stdout:
        return p.returncode, text, b"".join(out).decode("utf-8", "surrogateescape")
    return p.returncode, text


def through(code, text, d):
    """Whether a setfiles -C run that walked d went through: it exits 255 on
    a fatal error (d cannot be opened, a directory cycle, no file contexts),
    0 or 1 when it could not label some files (listed), and 1 for file
    contexts it cannot load (no file named). Only its first message
    is read, which comes before any file below d is named: d gone (open
    fails with ENOENT: nothing to label), or d not readable (labelled
    itself, nothing below it). The messages after it can hold file names,
    which can hold newlines and look like any message: they decide nothing."""
    first = next((x for x in text.split("\n") if x.strip() and not EXCLUDE_WARNING.match(x)), "")
    first = re.sub(PREFIX, "", first)
    if code == 255:
        # (the name as given when nothing matched it: escaped, see setfiles_path)
        return first in {f"open({x}) failed: {ENOENT}" for x in (d, selinux_lib.setfiles_path(d))}
    if code not in (0, 1):
        return False
    # 1 also before the walk, when it cannot load the file contexts (a type
    # the loaded policy does not have, no memory): then it names no file
    if code == 1 and not any(
        PER_FILE.match(x) and not EXCLUDE_WARNING.match(x) for x in text.split("\n")
    ):
        return False
    # (also with status 0: setfiles -C can exit 0 after files it could not
    # label, when errno was left set)
    return not first.startswith(
        (f"Could not read {d}: ", f"Could not read {selinux_lib.setfiles_path(d)}: ")
    )


def plain(name):
    """name has no control character (setfiles' messages about it are sure)"""
    return not any(ord(c) < 32 or ord(c) == 127 for c in name)


ELSEWHERE = "shows files that are labelled at another path"


class Mount:
    # the mount points of --not-at
    elsewhere = frozenset()

    def __init__(self, dev, root, path, fstype, source=None, parent=None, fixed=False):
        self.dev = dev  # major:minor of the file system
        self.root = root  # the directory of that file system that is mounted
        self.path = path  # where (inside the system being booted)
        self.fstype = fstype
        # why none of its files can be relabelled here, or False: mounted with
        # context= (one label for every file) or read-only, or ELSEWHERE
        self.fixed = fixed or (path in self.elsewhere and ELSEWHERE)
        # a bind mount the system makes later, from this path: not mounted yet
        self.source = source
        # a nested btrfs subvolume, not mounted itself: the mount it is seen in
        self.parent = parent

    def __repr__(self):
        return f"Mount({self.dev} {self.root} at {self.path}, {self.fstype})"


def parse_mountinfo(text, sysroot="/sysroot"):
    """The mounts below sysroot, as the system will see them, in mount order;
    a mount point mounted over keeps only its topmost mount."""
    fixed = context_mounts(text)
    found = {}
    for i, m in enumerate(selinux_lib.parse_mountinfo(text)):
        if not under(m.path, sysroot):
            continue
        rel = m.path if sysroot == "/" else m.path[len(sysroot) :] or "/"
        found.pop(rel, None)  # a later mount on the same point hides the earlier
        found[rel] = Mount(m.dev, m.root, rel, m.fstype, fixed=fixed.get(i, False))
    return list(found.values())


CONTEXT = "mounted with context=, its files cannot be relabelled"
READ_ONLY = "mounted read-only, not relabelled"
READ_ONLY_FS = "on a file system mounted read-only, not relabelled"


def context_mounts(text):
    """{index: why} (among the lines selinux_lib.parse_mountinfo keeps) of
    the mounts whose files cannot be relabelled: with the option context=
    (in the mount's options or the file system's; not defcontext=,
    fscontext= or rootcontext=, under which files can be relabelled), or
    read-only (the mount, or its file system)."""
    out = {}
    for i, f in enumerate(selinux_lib.mountinfo_fields(text)):
        sep = f.index("-", 6)
        mount = f[5].split(",")
        fs = f[sep + 3].split(",") if len(f) > sep + 3 else []
        if any(o.startswith("context=") for o in mount + fs):
            out[i] = CONTEXT
        elif "ro" in fs:
            out[i] = READ_ONLY_FS
        elif "ro" in mount:
            out[i] = READ_ONLY
    return out


def later_mounts(mounts, binds):
    """The bind mounts made later, (source, target), as the mounts they will
    be; not those mounted already, nor those whose source is on a file system
    not mounted yet (it then looks like a directory of the root, a tmpfs one
    even)."""
    later = []
    for source, target in binds:
        if any(m.path == target for m in mounts):
            continue
        src = max(
            (m for m in mounts if under(source, m.path)),
            key=lambda m: len(m.path),
            default=None,
        )
        if src is None or src.fstype not in LABELLED:
            continue
        rest = source[len(src.path) :] if src.path != "/" else source
        # (read-only too when the mount it is made from is: a bind mount
        # keeps that. ELSEWHERE is said of that mount's own path only)
        fixed = src.fixed if src.fixed != ELSEWHERE else False
        later.append(
            Mount(src.dev, join(src.root, rest or "/"), target, src.fstype, source, fixed=fixed)
        )
    return later


def aliased(path, subs):
    """path as the file contexts look it up. subs: the text of
    file_contexts.subs_dist and of file_contexts.subs. libselinux follows one
    alias of the second, then one of the first, each time the last line that
    fits."""
    for text in reversed(subs):
        for alias, original in reversed(selinux_lib.parse_subs(text)):
            if under(path, alias):
                path = original.rstrip("/") + path[len(alias) :] or "/"
                break
    return path


def leave_homes(mounts, homes, subs):
    """Marks the mounts that are not to be walked because their files are
    users' homes, seen at another path without an alias (subs). homes:
    the homes the system declares, besides /home and /root. Only homes: of
    other files seen twice, the second place may be the one they are used at,
    as with a persisted directory."""
    homes = ["/home", "/root", *homes]

    def holds(path):
        return any(under(home, path) for home in homes)

    for m in mounts:
        if m.fstype not in LABELLED or m.fixed or holds(aliased(m.path, subs)):
            continue
        for n in mounts:
            if n is m or n.dev != m.dev or not under(m.root, n.root):
                continue
            path = join(n.path, m.root[len(n.root) :] if n.root != "/" else m.root)
            if (
                holds(path)
                and aliased(path, subs) != aliased(m.path, subs)
                # (not below a mount that hides it there)
                and not any(
                    o.path != n.path and under(o.path, n.path) and under(path, o.path)
                    for o in mounts
                )
            ):
                m.fixed = ELSEWHERE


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
            # (labelled at the other path, and so is what is below it)
            seen = [m for m in seen if m.fixed != ELSEWHERE] or seen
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
            found.append((Mount(dev, root, path, m.fstype, source, parent=m, fixed=m.fixed), why))
    return found


def plan(mounts, store="/nix/store", binds=(), subvols=None, keep=None, skipped=None):
    """[(path, [excludes], [to detach], bind source or None)]: what to walk,
    what each walk leaves out, and how. binds: (source, target) of bind
    mounts that are made later; subvols: the btrfs subvolumes of each file
    system (subvolume_mounts). keep: only the walks of the mounts it keeps
    (and of the subvolumes seen in them). skipped: a list to add (path, why)
    of what is not walked to: read-only mounts and subvolumes (they cannot
    take labels), snapshots (btrfs_subvolumes) and mounts with context=."""
    # The store's file system and directory there: the mount it is on (the
    # deepest that contains it).
    on = max(
        (m for m in mounts if under(store, m.path)),
        key=lambda m: len(m.path),
        default=None,
    )
    stores = []
    if on is not None:
        rest = store[len(on.path) :] if on.path != "/" else store
        stores.append((on.dev, join(on.root, rest or "/")))

    def is_store(m):
        return under(m.path, store) or any(
            m.dev == dev and under(m.root, root) for dev, root in stores
        )

    mounts = mounts + later_mounts(mounts, binds)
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
        if m.fixed:
            # (its subvolumes too, without a line each)
            if skipped is not None and m.parent is None and (keep is None or keep(m)):
                skipped.append((m.path, m.fixed))
            continue
        # (a later bind mount onto /run is labelled where it will be: systemd
        # relabels /run, but does not cross into mounts)
        if m.source is None and any(under(m.path, e) for e in BASE_EXCLUDES):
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
            # (never the mount setfiles itself is in, or one above it: it
            # could not be started; setfiles leaves the store out by its path)
            if o.source is None and not under(store, o.path):
                detach.append(o.path)
        # where other trees of this file system (walked themselves, or the
        # store) lie inside this one
        # (not subvolumes: setfiles stops at them)
        inner = [(o.dev, o.root) for o in real if id(o) in real_walks and o is not w] + stores
        for dev, root in inner:
            if dev == w.dev and root != w.root and under(root, w.root):
                excludes.append(join(w.path, root[len(w.root) :] if w.root != "/" else root))
        # deepest first
        detach = sorted(set(detach), key=lambda d: -d.count("/"))
        result.append((w.path, sorted(set(excludes)), detach, w.source))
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
        return []  # skip-ok: mount point gone meanwhile: nothing to leave out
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
                pass  # skip-ok: one being deleted
            except Exception as e:
                problem = f"{path} (btrfs subvolume {i}): not relabelled, not found ({e!r})"
                print(shown(f"SELinux: {problem}"), file=sys.stderr)
                if problems is not None:
                    problems.append(problem)
        return found
    except OSError as e:
        print(shown(f"SELinux: cannot list the btrfs subvolumes of {path}: {e}"), file=sys.stderr)
        return []
    except Exception as e:
        problem = f"{path}: btrfs subvolumes not relabelled, not listed ({e!r})"
        print(shown(f"SELinux: {problem}"), file=sys.stderr)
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
            return None  # skip-ok: None: not split, setfiles walks d whole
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


def since_runs(walks, roots, skipped=()):
    """[(walk, directory, excludes)]: each root walked within the walk that
    holds it (the deepest; with its bind mount, store exclusion and detached
    mounts), and walks that lie wholly below a root; not a root in a
    subvolume that is left out (skipped: plan's)"""
    runs = []
    for r in roots:
        holders = [w for w in walks if under(r, w[0]) and not any(under(r, e) for e in w[1])]
        if holders:
            w = max(holders, key=lambda w: len(w[0]))
            # (left out: in a mount or subvolume below the walk that holds it)
            if not any(under(r, p) and len(p) > len(w[0]) for p, _ in skipped):
                runs.append((w, r, [e for e in w[1] if under(e, r) and e != r]))
        for w in walks:
            if w[0] != r and under(w[0], r):
                runs.append((w, w[0], w[1]))
    return runs


def system_paths(args):
    """Where a customizable type is never kept: SYSTEM, what every boot labels
    (--label), the aliases of a directory in it (/persist/etc = /etc), and each
    path outside it that the file contexts name as a program with an
    entrypoint type (*_exec_t; exact paths only), if it is there."""
    top = [*SYSTEM, *args.label]
    texts = read_contexts(os.path.dirname(args.file_contexts))
    subs = parse_subs(texts["file_contexts.subs"] + "\n" + texts["file_contexts.subs_dist"])
    top += [a for a, b in subs if a != "/" and any(under(b, t) for t in top)]
    found = set(top)
    for name in ("file_contexts", "file_contexts.homedirs", "file_contexts.local"):
        for (regex, _), context in parse_specs(texts[name]).items():
            if not context.split(":")[2:3] or not context.split(":")[2].endswith("_exec_t"):
                continue
            path = spec_root(regex)
            # (an exact path: what is left of the regex is the path itself)
            if path is None or re.sub(r"\\(.)", r"\1", regex) != path:
                continue
            names = [path]
            names += [join(a, path[len(b) :]) for a, b in subs if b != "/" and under(path, b)]
            found |= {n for n in names if os.path.lexists(n)}
    # the outermost only
    return sorted(p for p in found if not any(o != p and under(p, o) for o in found))


def forced(runs, walks, system, skipped=()):
    """The runs (walk, directory, excludes, force) with -F on those in a
    system path (system_paths), and a run of its own for each system path
    that lies inside another run"""
    out = [
        (walk, d, excludes, force or any(under(d, s) for s in system))
        for walk, d, excludes, force in runs
    ]
    done = {d for _, d, _, force in out if force}
    for walk, d, excludes in since_runs(walks, system, skipped):
        path, _, _, source = walk
        # (only below a directory these runs walk)
        inside = any(w[0] == path and under(d, top) for w, top, _, _ in runs)
        if inside and d not in done and reachable(source + d[len(path) :] if source else d):
            done.add(d)
            out.append((walk, d, excludes, True))
    return out


def asked_force(args):
    """Whether the trigger of a full pass has the word -F in it, as `fixfiles
    -F onboot` writes it to /.autorelabel"""
    for path in (AUTORELABEL, os.path.join(args.state, "autorelabel")):
        try:
            with open(path, errors="replace") as f:
                if "-F" in f.read(4096).split():
                    return True
        except OSError:
            pass  # skip-ok: not there, or not a file: it asks for nothing more
    return False


def linked(path):
    """Why path cannot be opened through no symbolic link but root's
    (open_nofollow), or None"""
    try:
        os.close(open_nofollow(path))
        return None
    except OSError as e:
        return e.strerror or str(e)


def real_source(path):
    """The real path of a bind mount's source. As written if it is reached
    through a link that is not root's: that mount is not made (detached), and
    what a user's link leads to is no reason to leave anything else alone."""
    return path if linked(path) else os.path.realpath(path)


def detached(paths, bind=None):
    """For the child about to run setfiles: a mount namespace of its own,
    private (so that nothing below propagates back), without these mounts,
    and with the bind mount bind = (source, target) made."""
    libc = ctypes.CDLL(None, use_errno=True)
    # looked up here, not in the child of a parent with threads
    mount, umount2, syscall = libc.mount, libc.umount2, libc.syscall
    ms_rec, ms_private, mnt_detach, umount_nofollow = 0x4000, 0x40000, 2, 8

    def call(r):
        if r != 0:
            e = ctypes.get_errno()
            raise OSError(e, os.strerror(e))

    def prepare():
        os.unshare(os.CLONE_NEWNS)
        call(mount(None, b"/", None, ms_rec | ms_private, None))
        for p in paths:
            call(umount2(os.fsencode(p), mnt_detach | umount_nofollow))
        if bind:
            # Source and target opened through no symbolic link but root's
            # on the way (a user's persisted directory, swapped for a link to /
            # or /etc/ssh, would have that labelled as the target), and the
            # mount made from and onto what was opened.
            source = open_nofollow(bind[0])
            try:
                target = open_nofollow(bind[1])
                try:
                    selinux_lib.bind_fd(source, target, syscall)
                finally:
                    os.close(target)
            finally:
                os.close(source)

    return prepare


def needed(path, excludes, bind=None):
    """The excludes setfiles needs for its walk of path: not the mount points
    of other file systems, where it stops by itself (a user's FUSE mounts,
    a thousand of them, would make its argument list too long). The plan
    keeps them, so that a --since root below one is not walked through it."""

    def dev(p):
        try:
            return os.lstat(bind[0] + p[len(bind[1]) :] if bind else p).st_dev
        except OSError:
            return None  # skip-ok: None: all excludes are kept

    top = dev(path)
    return excludes if top is None else [e for e in excludes if dev(e) == top]


def setfiles(args, fc, path, excludes, threads, detach=(), bind=None, force=True, dry=False):
    """(exit status, messages); dry: setfiles -n -v (change nothing, say what
    it would relabel), its standard output among the messages, not printed"""

    def cmd(excludes):
        # -A: no table of every file labelled (only good for warnings about
        # hard links with conflicting labels), which takes memory by the file.
        # Without -F (force): customizable types stay, like fixfiles without
        # -F; -U: but the user and the role are set, not only the type.
        # -C: exit status 1 for files it could not label, 255 for a fatal
        # error (see through()).
        c = [args.setfiles, "-F" if force else "-U", "-C", "-q", "-A", "-T", str(threads)]
        c += ["-n", "-v"] if dry else []
        for e in excludes:
            c += ["-e", e]
        return c + [fc, selinux_lib.setfiles_path(path)]

    def run(c, prepare=None):
        r = said(c, prepare, stdout=dry)
        return r if dry else (*r, "")

    excludes = needed(path, excludes, bind)
    try:
        try:
            # what lies below a detached mount is not there to exclude
            # (setfiles would warn)
            there = [e for e in excludes if not any(e != d and under(e, d) for d in detach)]
            prepare = detached(detach, bind) if detach or bind else None
            code, text, out = run(cmd(there), prepare)
        except subprocess.SubprocessError as e:
            if bind:
                # without its mount, the walk would label something else
                print(shown(f"  cannot bind {bind[0]} to {bind[1]}: {e}"), file=sys.stderr)
                return 255, [f"cannot bind {bind[0]} to {bind[1]}"]
            # the exclusions alone, then
            print(shown(f"  cannot detach {' '.join(detach)}: {e}"), file=sys.stderr)
            code, text, out = run(cmd(excludes))
    except OSError as e:
        # setfiles did not start (missing, or an argument list too long): a
        # walk that failed, not a pass that dies
        print(shown(f"  cannot run setfiles on {path}: {e}"), file=sys.stderr)
        return 255, [f"cannot run setfiles on {path}: {e}"]
    lines = messages(text)
    for line in lines if not dry else ():
        print(shown(line), file=sys.stderr)
    if dry:
        lines += out.split("\n")
    return code, lines


def main():
    ap = argparse.ArgumentParser(
        prog="relabel",
        description=__doc__.split("\n")[0],
        epilog="Exit status: 0 when the walk went through (or there was nothing to do),"
        " 1 when setfiles or a walk failed (the next boot or switch tries again).",
    )
    ap.add_argument("--file-contexts", required=True)
    ap.add_argument("--setfiles", required=True)
    ap.add_argument(
        "--state",
        default="/var/lib/selinux",
        help="where the state directory is while the initrd runs",
    )
    ap.add_argument(
        "--bind",
        action="append",
        default=[],
        nargs=2,
        metavar=("SOURCE", "TARGET"),
        help="a bind mount the system makes after the initrd",
    )
    ap.add_argument(
        "--not-at",
        metavar="FILE",
        help="a JSON list of mount points whose files are labelled at another path",
    )
    ap.add_argument(
        "--user-home",
        action="append",
        default=[],
        metavar="PATH",
        help="a home directory the system declares, besides those in /home",
    )
    ap.add_argument("--sysroot", default="/sysroot", help="where mountinfo shows the system")
    ap.add_argument("--plan", action="store_true", help="print the plan and stop")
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
    ap.add_argument(
        "--boot",
        action="store_true",
        help="at boot, in the initrd: a full pass if one is asked for or due, else --since",
    )
    ap.add_argument(
        "--permissive-first-boot",
        action="store_true",
        help="--boot: note when the machine is labelled for the first time",
    )
    ap.add_argument(
        "--first-boot",
        action="store_true",
        help="after --boot: exit 0 if this boot is to be permissive (once per machine)",
    )
    ap.add_argument("--cmdline", default="", help="--boot, --first-boot: the kernel command line")
    ap.add_argument(
        "--boots-fd",
        type=int,
        help="--boot: a descriptor to read `journalctl --list-boots` of the system from",
    )
    ap.add_argument(
        "--label",
        action="append",
        default=[],
        metavar="PATH",
        help="--boot, unless a full pass: label PATH (what activation rewrites at every boot)",
    )
    ap.add_argument(
        "--home",
        action="append",
        default=[],
        metavar="PATH",
        help="--boot, unless a full pass: label PATH if it has no label yet (a new home)",
    )
    args = ap.parse_args()
    if args.first_boot:
        return permissive_once(args)
    # setfiles holds a descriptor per directory level of its walk, and a
    # user can nest directories two thousand deep: with too few, its walk
    # skips other files too (Too many open files)
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft != hard:
        resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
    if not args.boot:
        return run(args)
    try:
        return run(args)
    except Exception:
        # (a full disk: a list that cannot be written)
        labelled(args, args.label)
        new_homes(args)
        raise
    finally:
        mount_points(args)


def mount_points(args):
    """--boot: the mount points of the bind mounts the system makes later.
    systemd would create a missing one itself, with the label the file
    contexts name, and is not allowed to make some of those
    (/var/lib/selinux: semanage_store_t), so that the mount fails, and with
    it local-fs.target. On a tmpfs root they are missing on every boot. Made
    through no symbolic link but root's (as the source is looked at), and
    labelled: here no policy is loaded yet."""
    made = []
    for source, target in args.bind:
        if os.path.lexists(target):
            continue
        try:
            fd = open_nofollow(source)
        except OSError:
            continue  # skip-ok: gone, or a link (a full pass lists that)
        try:
            directory = stat.S_ISDIR(os.fstat(fd).st_mode)
        finally:
            os.close(fd)
        if make(target, directory):
            made.append(target)
    labelled(args, made)


def run(args):
    t0 = time.time()
    if args.boot:
        try:
            full = boot_full(args)
        except OSError as e:
            # (what every boot labels is still labelled)
            print(f"SELinux: cannot tell whether a full relabel is due: {e}", file=sys.stderr)
            full = False
        if full:
            print("relabelling all file systems (one-off)...")
        else:
            args.since = True
            # what activation (re)writes at every boot, in the initrd, where
            # what it creates gets no label at all (/etc, /bin/sh, ...)
            labelled(args, args.label)
    full = not (args.plan or args.late or args.since)
    attempts_file = os.path.join(args.state, ".relabel-attempts")
    gave_up = os.path.join(args.state, "relabel-gave-up")
    attempts = 0
    if full:
        # Counted before anything else, the walk included: a boot that dies
        # or crashes on the way counts too, or it would be tried again and
        # again.
        os.makedirs(args.state, exist_ok=True)
        try:
            with open(attempts_file) as f:
                attempts = int(f.read().strip() or 0)
        except (FileNotFoundError, ValueError):
            pass  # skip-ok: no count yet, or a broken one: start at 0
        # (asked for at the boot menu, after passes that gave up: a new count)
        if args.boot and on_cmdline(args):
            attempts = 0
        if attempts < ATTEMPTS:
            try:
                write(attempts_file, f"{attempts + 1}\n", sync=True)
            except OSError as e:
                # (a full disk: the walk comes first, files without labels
                # can lock everyone out)
                print(f"SELinux: cannot count the attempt: {e}", file=sys.stderr)
        # (an earlier pass's: this one is not done until it says so, also when
        # what asked for it is gone at the next boot, as the kernel command
        # line is)
        relabelled = os.path.join(args.state, ".relabelled")
        if os.path.exists(relabelled):
            os.unlink(relabelled)

    binds = [tuple(b) for b in args.bind]
    if args.not_at:
        Mount.elsewhere = frozenset(load(args.not_at, list) or ())
    # (as bytes: a carriage return in a mount point's name ends no line)
    mounts = parse_mountinfo(sys.stdin.buffer.read().decode(errors="surrogateescape"), args.sysroot)
    contexts = read_contexts(os.path.dirname(args.file_contexts))
    # (those made later too, by the real path of what they show: the aliases
    # know a symbolic link as the configuration writes it)
    later = later_mounts(mounts, [(real_source(source), target) for source, target in binds])
    leave_homes(
        mounts + later,
        args.user_home,
        [contexts["file_contexts.subs_dist"], contexts["file_contexts.subs"]],
    )
    Mount.elsewhere |= {m.path for m in later if m.fixed == ELSEWHERE}
    if full and args.boot and args.permissive_first_boot:
        first_labelling(args, mounts)
    if not args.plan:
        restore_immutable(args)
    if full and attempts >= ATTEMPTS:
        # (what every other boot labels, or an enforcing system refuses logins
        # until the next one. The homes last: one the passes never reached is
        # walked in full, which may not finish either.)
        labelled(args, args.label)
        code = give_up(args, mounts, binds, attempts, attempts_file, gave_up)
        new_homes(args)
        return code
    # btrfs subvolumes that could not be listed: in relabel-failures
    problems = []
    subvols = subvolumes(mounts, problems)
    skipped = []
    walks = plan(mounts, binds=binds, subvols=subvols, skipped=skipped)
    if args.plan:
        for path, excludes, detach, source in walks:
            print(
                shown(
                    " ".join(
                        [path]
                        + ([f"(from {source})"] if source else [])
                        + [f"-e {e}" for e in excludes]
                        + [f"-d {d}" for d in detach]
                    )
                )
            )
        return 0

    os.makedirs(args.state, exist_ok=True)
    # (setfiles' own count reads /sys, which the chroot lacks)
    cpus = len(os.sched_getaffinity(0))
    if args.late:
        return late(args, mounts, binds, subvols, cpus, problems)
    if args.since:
        code = since(args, walks, binds, cpus, mounts, skipped, problems)
        if args.boot:
            new_homes(args)
        return code

    for path, why in skipped:
        print(shown(f"{path}: {why}"))
        if path == "/" and why in (READ_ONLY, READ_ONLY_FS):
            # (in relabel-failures, which logins show. Any other read-only
            # mount only here: no relabel would clear the list, and --late
            # walks it once it is not read-only, but never the root)
            problems.append(f"{path}: {why}")
    force = asked_force(args)
    late_force = os.path.join(args.state, LATE_FORCE)
    if force:
        print("-F asked for: labels of container volumes and VM disks are reset too")
        write(late_force, "")
    elif os.path.exists(late_force):
        os.unlink(late_force)  # (of a pass before this one, which failed)
    runs, prepared = [], []
    for walk in walks:
        walk = prepare(walk, problems)
        if walk is None:
            continue
        path, excludes, _, source = walk
        parts = split(path, excludes, cpus, source)
        print(
            shown(
                f"relabelling {path}"
                + (f" (from {source})" if source else "")
                + "".join(f" -e {e}" for e in excludes)
                + (f", in {len(parts)} runs" if len(parts) > 1 else "")
            )
        )
        prepared.append(walk)
        runs += [(walk, d, ex, force) for d, ex in parts]
    if not force:
        runs = forced(runs, prepared, system_paths(args), skipped)
    went_through = execute(args, runs, cpus, problems=problems)
    went_through = (
        appeared(args, mounts, binds, walks, cpus, problems, force=force) and went_through
    )
    report(args, runs, cpus, went_through, attempts + 1, t0)
    if went_through:
        # the labels on disk before the record that says they are there
        os.sync()
        write(os.path.join(args.state, ".relabelled"), "", sync=True)
        # what later passes compare with; nothing is pending any more
        record(args, binds)
        record_trees(args, mounts, binds)
        for done in (
            attempts_file,
            gave_up,
            # (the marker of a pass under way that versions before kept)
            os.path.join(args.state, ".relabelling"),
            AUTORELABEL,
            os.path.join(args.state, "autorelabel"),
            os.path.join(args.state, "relabel-pending"),
        ):
            if os.path.exists(done):
                os.unlink(done)
        label_state(args)
        print(f"relabelled in {time.time() - t0:.0f} s")
        return 0
    labelled(args, args.label)  # (as above)
    label_state(args)
    if attempts + 1 >= ATTEMPTS:
        give_up(args, mounts, binds, attempts + 1, attempts_file, gave_up)
    else:
        print(
            "SELinux: the one-off relabel failed. It will run again on the next boot",
            file=sys.stderr,
        )
    new_homes(args)
    return 1


# the trigger of a full pass Fedora has (lost at shutdown on a tmpfs root),
# and where the system's journal is
AUTORELABEL = "/.autorelabel"
JOURNAL = "/var/log/journal"


def on_cmdline(args):
    """--boot: autorelabel (or autorelabel=...) is on the kernel command line"""
    return any(w == "autorelabel" or w.startswith("autorelabel=") for w in args.cmdline.split())


def boot_full(args):
    """--boot: whether this boot is to relabel everything. When no pass has
    gone through yet (.relabelled), when one is asked for (autorelabel on the
    kernel command line, as on Fedora; /.autorelabel; the state directory's
    autorelabel, which a tmpfs root keeps), and when the journal's last boot
    is not one with SELinux (selinux-record-boot's list): a boot without it
    leaves files without labels. A generation with this module marks that
    itself (selinux-autorelabel-mark), one from before SELinux was turned on
    does not. Each such boot once (boot-without): a journal no longer kept on
    disk (Storage=volatile) ends with the same boot for ever."""
    if on_cmdline(args):
        print("autorelabel on the kernel command line")
        return True
    state = args.state
    if (
        not os.path.exists(os.path.join(state, ".relabelled"))
        or os.path.exists(os.path.join(state, "autorelabel"))
        or os.path.exists(AUTORELABEL)
    ):
        return True
    boots_file = os.path.join(state, "boots")
    if args.boots_fd is None or not os.path.isdir(JOURNAL):
        return False
    try:
        if os.path.getsize(boots_file) == 0:
            return False
        with open(boots_file, errors="replace") as f:
            boots = {x.strip() for x in f}
    except FileNotFoundError:
        return False
    # (and the one a full pass was last asked for by this: where the journal
    # is no longer kept on disk, Storage=volatile, it stays the last for ever)
    without = os.path.join(state, "boot-without")
    try:
        with open(without, errors="replace") as f:
            boots.add(f.read().strip())
    except FileNotFoundError:
        pass  # skip-ok: none noticed yet
    with open(args.boots_fd, errors="replace", closefd=True) as f:
        listed = f.read()
    prev = None
    for line in listed.splitlines():
        f = line.split()
        if len(f) > 1 and re.match(r"[0-9a-f]", f[1]):
            prev = f[1]
    if prev and prev not in boots:
        print(f"the last boot ({prev}) ran without SELinux")
        # first: from here on it is a pass not gone through yet (tried again
        # at the next boot if this one fails), whatever happens
        marker = os.path.join(state, ".relabelled")
        if os.path.exists(marker):
            os.unlink(marker)
        try:
            write(without, prev + "\n", sync=True)
        except OSError as e:
            # (noticed again at the next boot)
            print(f"SELinux: cannot note that boot: {e}", file=sys.stderr)
        return True
    return False


def labelled_mount(m):
    """Whether the directory a mount shows carries a label. Yes also when
    that cannot be told: only a clear no counts for a permissive boot."""
    try:
        os.getxattr(m.path, "security.selinux", follow_symlinks=False)
    except OSError as e:
        return e.errno not in (errno.ENODATA, errno.ENOENT)
    return True


def note(path):
    """What a FIRST file says, or None when there is none; "used" when it
    cannot be read"""
    try:
        with open(path, errors="replace") as f:
            return f.read(64).strip()
    except FileNotFoundError:
        return None  # skip-ok: no note: None, as documented
    except OSError:
        return "used"


def mode_given(args):
    """Whether enforcing= on the kernel command line decides, as libselinux
    reads it: the word in any place, whatever its value"""
    return re.search(r"(^|\s)enforcing=", args.cmdline) is not None


def first_labelling(args, mounts):
    """Before a full pass: note in FIRST that this machine's first labelling
    begins, if it is that: no file system has a label yet (looked at before
    this pass sets any; not the store's, whose own labeller ran already), and
    the state directory lies on one that keeps the note. The note of a pass
    that was cut off stays: that boot never came up."""
    state = os.path.join(args.state, FIRST)
    copy = os.path.join(STORE_STATE, FIRST)
    if mode_given(args):
        return
    if note(state) is not None:
        return  # begun before, or used: permissive_once() looks at it
    on = max(
        (m for m in mounts if under(args.state, m.path)),
        key=lambda m: len(m.path),
        default=None,
    )
    if on is None or on.fstype not in LABELLED or on.fixed not in (False, ELSEWHERE):
        print(f"SELinux: {args.state} is not kept across boots, so this boot enforces")
        return
    # (the store's directory can be mounted at a second place too, as
    # /persist/nix/store with impermanence)
    stores = [(m.dev, m.root) for m in mounts if m.path == "/nix/store"]
    before = [
        m.path
        for m in mounts
        if m.fstype in LABELLED
        and not under(m.path, "/nix/store")
        and not any(m.dev == dev and under(m.root, root) for dev, root in stores)
        and labelled_mount(m)
    ]
    names = [os.path.join(args.state, x) for x in ("boots", "applied", "relabel-gave-up")]
    before += [x for x in names if os.path.lexists(x)]
    # ("started": cut off between the two notes below)
    if note(copy) not in (None, "started"):
        before.append(copy)
    if before:
        print(
            shown(
                f"SELinux: this machine was labelled before ({', '.join(before)}):"
                " this boot enforces"
            )
        )
        return
    try:
        if os.path.isdir(STORE_STATE):
            write(copy, "started\n", sync=True)
        write(state, "started\n", sync=True)
    except OSError as e:
        print(
            f"SELinux: cannot note the first labelling, so this boot enforces: {e}. {NO_LOGIN}",
            file=sys.stderr,
        )


def permissive_once(args):
    """--first-boot: exit status 0 if this boot is permissive now: the first
    labelling has begun (both notes say so), and no boot came up since. The
    note is used up first, on disk. If that or the cover (cover_config) fails,
    the boot enforces. Where the labelling failed, the next boot tries it
    again (also when it was given up, with a new count): that one enforces."""
    state = os.path.join(args.state, FIRST)
    copy = os.path.join(STORE_STATE, FIRST)
    if mode_given(args) or note(state) != "started":
        return 1
    came_up = os.path.lexists(os.path.join(args.state, "boots"))
    if came_up or (os.path.isdir(STORE_STATE) and note(copy) != "started"):
        os.unlink(state)
        return 1
    try:
        write(state, "used\n", sync=True)
    except OSError as e:
        print(f"SELinux: cannot note the permissive boot, so this boot enforces: {e}. {NO_LOGIN}")
        os.unlink(state)
        return 1
    if os.path.lexists(copy):
        try:
            write(copy, "used\n", sync=True)
            ctx = os.getxattr(STORE_STATE, "security.selinux")
            os.setxattr(copy, "security.selinux", ctx)
        except OSError as e:
            # (the note in the state directory is the one that counts)
            print(shown(f"SELinux: {copy}: {e}"))
    label_state(args)
    gave_up = os.path.exists(os.path.join(args.state, "relabel-gave-up"))
    if gave_up:
        # (with -F, if that was asked for: the trigger itself is used up)
        force = os.path.exists(os.path.join(args.state, LATE_FORCE))
        try:
            write(os.path.join(args.state, "autorelabel"), "-F\n" if force else "")
        except OSError as e:
            print(f"SELinux: cannot ask for the labelling again: {e}")
    try:
        cover_config()
    except OSError as e:
        print(
            shown(f"SELinux: cannot make this boot permissive, so this boot enforces: {e}.")
            + f" {NO_LOGIN}"
        )
        return 1
    print("SELinux: the first labelling: this boot is permissive, the next one enforces")
    failed = gave_up or not os.path.exists(os.path.join(args.state, ".relabelled"))
    if failed or os.path.exists(LABEL_FAILED):
        print(
            "SELinux: the labelling failed. The next boot tries it again and enforces, also when"
            " it fails again. Files without labels can then keep you from logging in. Before you"
            " reboot, fix what the lines above name, or set security.selinux.mode ="
            f' "permissive". {NO_LOGIN}.'
        )
    return 0


def cover_config():
    """Make PID 1 load the policy permissive: it takes the mode from
    /etc/selinux/config of the root it switches to (selinux_init_load_policy),
    so nothing of the new root has to run for it, which without labels in the
    store could not. A copy of that directory that says permissive is mounted
    over it from /run, so both are gone at the next boot whatever happens.
    selinux-first-boot.service takes it away again early in this boot. The
    whole directory: config leads into the store, which other mounts may still
    cover. OSError, and nothing covered, if anything is not as expected:
    without its policy, PID 1 would go on without SELinux."""
    run = os.path.dirname(COVER)
    if os.stat(run).st_dev == os.stat("/").st_dev:
        raise OSError(f"{run} is not mounted")
    config = os.path.join(ETC_SELINUX, "config")
    with open(config) as f:
        text, n = re.subn(r"(?m)^SELINUX=enforcing$", "SELINUX=permissive", f.read())
    kind = re.search(r"(?m)^SELINUXTYPE=([\w-]+)$", text)
    if n != 1 or not kind:
        raise OSError(f"{config} has no SELINUX=enforcing or no SELINUXTYPE=")
    new = os.path.join(COVER, "etc")
    shutil.rmtree(COVER, ignore_errors=True)
    try:
        # (links only: what they lead to stays where it is)
        shutil.copytree(ETC_SELINUX, new, symlinks=True, ignore=lambda *_: ["config"])
        with open(os.path.join(new, "config"), "w") as f:
            f.write(text)
        for path in (COVER, new):
            os.chmod(path, 0o755)
        os.chmod(os.path.join(new, "config"), 0o644)
        policy = os.path.join(new, kind.group(1), "policy")
        if not any(x.startswith("policy.") for x in os.listdir(policy)):
            raise OSError(f"no policy in {policy}")
        mount = ctypes.CDLL(None, use_errno=True).mount
        if mount(os.fsencode(new), os.fsencode(ETC_SELINUX), None, MS_BIND, None) != 0:
            e = ctypes.get_errno()
            raise OSError(e, os.strerror(e), ETC_SELINUX)
    except (OSError, shutil.Error) as e:
        shutil.rmtree(COVER, ignore_errors=True)
        raise OSError(str(e)) from e


def has_label(path):
    try:
        os.getxattr(path, "security.selinux", follow_symlinks=False)
        return True
    except OSError:
        return False


def labelled(args, paths):
    """setfiles -F on paths (one run); a failure is only logged, as at boot
    what is not labelled shows up as denials"""
    if not paths:
        return
    try:
        subprocess.run(
            [args.setfiles, "-F", "-C", "-q", args.file_contexts]
            + [selinux_lib.setfiles_path(p) for p in paths]
        )
    except OSError as e:
        print(f"SELinux: cannot run setfiles: {e}", file=sys.stderr)


def new_homes(args):
    """--boot: home directories without a label: activation has just created
    them (a user added in this generation), or no full pass reached them"""
    labelled(args, [h for h in args.home if os.path.isdir(h) and not has_label(h)])


def give_up(args, mounts, binds, attempts, attempts_file, gave_up):
    """After ATTEMPTS passes that failed or never finished: stop trying (each
    holds up a boot for minutes), and say so until a full pass is asked for:
    in relabel-gave-up, which logins show and which makes
    selinux-relabel-mounts (--late) fail at every boot. Exit status 1."""
    failures = os.path.join(args.state, "relabel-failures")
    msg = (
        f"SELinux: the one-off relabel failed or did not finish {attempts} times."
        " Not trying again (touch /var/lib/selinux/autorelabel and reboot to)"
        + (f". What it could not label: {failures}" if os.path.exists(failures) else "")
    )
    print(msg, file=sys.stderr)
    # The triggers first: they are used up. .relabelled only after the notice:
    # where that cannot be written (a full disk), it would report the relabel
    # as done without a word. The next boots then try again, with a new count.
    for done in (
        attempts_file,
        AUTORELABEL,
        os.path.join(args.state, "autorelabel"),
        os.path.join(args.state, ".relabelling"),
    ):
        if os.path.exists(done):
            os.unlink(done)
    try:
        write(gave_up, msg + "\n")
        write(os.path.join(args.state, ".relabelled"), "")
        record(args, binds)
        record_trees(args, mounts, binds)
        label_state(args)
    except Exception as e:  # noqa: BLE001 (any error: the result is the same)
        print(f"SELinux: recording that the relabel gave up failed: {e}", file=sys.stderr)
    # (on disk before anything else is walked: new_homes)
    os.sync()
    return 1


def report(args, runs, cpus, went_through, attempt, t0):
    """relabel-report.json: what the last full pass did and took"""
    walks = {}
    for (path, _, _, _), _, _, _ in runs:
        walks[path] = walks.get(path, 0) + 1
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
    }
    print(f"relabel: largest setfiles {rss >> 20} MiB")
    try:
        write(os.path.join(args.state, "relabel-report.json"), json.dumps(data, indent=1) + "\n")
    except OSError as e:
        # (a full disk: what matters is said already)
        print(f"SELinux: cannot write the report: {e}", file=sys.stderr)


def prepare(walk, problems=None):
    """The walk with its excludes that exist, and the mount point of a bind
    mount not made yet created; None if its source is gone, or if it or its
    mount point is (reached through) a symbolic link not root's or cannot be
    made (added to problems, a list)."""
    path, excludes, detach, source = walk
    # (setfiles warns about one that does not exist: a deleted bind source)
    excludes = [e for e in excludes if os.path.lexists(e)]
    if not source:
        # (a user's btrfs subvolume, whose directory above was swapped for
        # a link to /, would have /etc labelled as a home directory)
        why = linked(path)
        if not why or not os.path.lexists(path):
            return (path, excludes, detach, source)
        problem = f"{path}: not relabelled, {why}"
        print(shown(f"SELinux: {problem}"), file=sys.stderr)
        if problems is not None:
            problems.append(problem)
        return None
    if not os.path.lexists(source):
        return None
    # A link (a user's persisted directory, swapped for one to / or
    # /etc/ssh) would have what it leads to labelled as the target. And
    # what the mount goes on (on a tmpfs root, often not there yet).
    why = linked(source)
    if why:
        problem = f"{path}: not relabelled, its bind mount source {source}: {why}"
    elif not os.path.lexists(path) and not make(path, os.path.isdir(source)):
        problem = f"{path}: not relabelled, its mount point cannot be made"
    elif linked(path):
        problem = f"{path}: not relabelled, its mount point: {linked(path)}"
    else:
        return (path, excludes, detach, source)
    print(shown(f"SELinux: {problem}"), file=sys.stderr)
    if problems is not None:
        problems.append(problem)
    return None


def reachable(p):
    """p is there, and not through a symbolic link: setfiles follows none on
    the way to the directory it walks, and fails (/var/run/x, which is
    labelled as /run/x where it is)"""
    up = os.path.dirname(p)
    return os.path.lexists(p) and os.path.realpath(up) == up


def make(path, directory):
    """Make path, a directory or an empty file, and the directories it is
    in, through no symbolic link but root's (open_nofollow): a user could
    have put one on the way (in a home directory), and root would make the
    file where it points (/etc/nologin). Whether it could."""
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
                pass  # skip-ok: it is there already
            # through root's links only (/home -> /persist/home)
            below = open_nofollow("/" + "/".join(names[: i + 1]))
            os.close(fd)
            fd = below
            if not stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError(errno.ENOTDIR, os.strerror(errno.ENOTDIR))
        return True
    except OSError as e:
        print(shown(f"SELinux: cannot make {path}: {e}"), file=sys.stderr)
        return False
    finally:
        os.close(fd)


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
        # (two runs can have the same directory)
        t, key = time.time(), object()
        with lock:
            running[key] = (t, d)
        # (again: a user can swap a directory above it for a link meanwhile.
        # A link below the walk's directory, /var/lib/tang, is labelled
        # itself: setfiles does not follow it)
        above = d if d == path else os.path.dirname(d)
        why = None if bind or not os.path.lexists(d) else linked(above)
        if why:
            code, lines = 0, [f"{d}: not relabelled, {why}"]
        else:
            code, lines = setfiles(
                args, args.file_contexts, d, excludes, THREADS, detach, bind, force
            )
        with lock:
            del running[key]
            done[0] += 1
        return code, lines, t, time.time()

    # a line now and then, so that a long pass shows it is getting on
    t0, stop = time.time(), threading.Event()

    def progress():
        while not stop.wait(PROGRESS):
            with lock:
                oldest = [d for _, d in sorted(running.values())[:3]]
                n = done[0]
            print(
                shown(
                    f"relabel: {n}/{len(runs)} runs done, {time.time() - t0:.0f} s,"
                    f" still running {' '.join(oldest)}"
                ),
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
        if not through(code, "\n".join(lines), d):
            went_through = False
        bind = (source, path) if source else None
        # lines not understood: part of a file name, which can make a line
        # that names any file; then no immutable flag is lifted in this run
        # (not the mark of messages left out: a user can make that many)
        odd = [
            x
            for x in lines
            if not named(x) and not EXCLUDE_WARNING.match(x) and not LEFT_OUT.match(x)
        ]

        def seen(p, source=source, path=path):
            # where that file is outside the run's own mounts
            return source + p[len(path) :] if source else p

        for line in lines:
            m = named(line)
            if not m:
                # a line not understood (part of a file name, or a message
                # this does not know): listed as it is
                if code != 255 and not EXCLUDE_WARNING.match(line):
                    failed.append(line.replace("\n", "\\n"))
                continue
            kind, p, why = m
            if kind == "open" and why == ENOENT:
                continue  # gone: nothing to label
            # (a file in this run's walk only: a message made with a file
            # name can name any)
            lift = kind == "set" and why == os.strerror(1) and under(p, d) and not odd
            fd = immutable(seen(p), seen(d)) if lift else None
            if fd is not None:
                try:
                    right = differs(args, fd, seen(p), p, excludes, detach, bind, force) is False
                    done = right or lifted(args, fd, seen(p), p, excludes, detach, bind, force)
                finally:
                    os.close(fd)
                if right:
                    # (a message made with a file name can name one)
                    print(shown(f"  {p}: immutable, already labelled, its flag left as it is"))
                    continue
                if done:
                    print(shown(f"  {p}: immutable, labelled with the flag lifted"))
                    continue
            # no room for the label of one of root's own files: the disk is
            # full (also btrfs' metadata, with data space left), and nothing
            # more is labelled. Not a user's file: its attributes, full of
            # user.* ones, or its owner's quota would let a user keep the
            # pass from going through.
            nospace = (os.strerror(errno.ENOSPC), os.strerror(errno.EDQUOT))
            if why in nospace and plain(p) and under(p, d) and not odd and roots_own(seen(p)):
                went_through = False
                full_disk = True
            # one line per file in the list
            name = p.replace("\n", "\\n")
            failed.append(f"{name}: {why}" if kind == "set" else line.replace("\n", "\\n"))
    for path, (a, b) in spent.items():
        print(shown(f"  {path}: {b - a:.0f} s"))

    if full_disk:
        # first: the list below may not fit
        print(f"SELinux: the disk is full, free some space. {NO_LOGIN}", file=sys.stderr)
    if failed:
        if not full and os.path.exists(failures_file):
            with open(failures_file, encoding="utf-8", errors="surrogateescape") as f:
                failed = [x for x in f.read().split("\n") if x] + failed
        try:
            write(failures_file, "".join(f + "\n" for f in dict.fromkeys(failed)))
        except OSError as e:
            if not full_disk:
                raise
            print(f"SELinux: cannot list them in {failures_file}: {e}", file=sys.stderr)
        print(
            f"SELinux: {len(failed)} files could not be labelled (listed in {failures_file})",
            file=sys.stderr,
        )
    elif full and os.path.exists(failures_file):
        os.unlink(failures_file)
    return went_through


def appeared(args, mounts, binds, walks, cpus, problems, keep=None, force=False):
    """After a full pass (or --late's): the btrfs subvolumes made while it
    ran (a user can make them in a home directory). setfiles stops at their
    device number, and the plan (walks) did not know them, so they are
    walked now, each as a run of its own, as the plan would have; one made
    after that is listed in relabel-failures. (Mounts cannot appear: the
    initrd's mounts are read once, and --late runs when they are made.)
    problems: those listed already. Whether the runs went through."""
    walked = {w[0] for w in walks}
    went_through = True
    for last in (False, True):
        listed = []
        fresh = [
            w
            for w in plan(mounts, binds=binds, subvols=subvolumes(mounts, listed), keep=keep)
            if w[0] not in walked
        ]
        runs = []
        for walk in fresh:
            if last:
                listed.append(
                    f"{walk[0]}: a btrfs subvolume made during the pass, not relabelled"
                    " (touch /var/lib/selinux/autorelabel and reboot to)"
                )
                continue
            walked.add(walk[0])
            walk = prepare(walk, listed)
            if walk is None:
                continue
            path, excludes, _, source = walk
            print(shown(f"a btrfs subvolume made during the pass: relabelling {path}"))
            runs += [(walk, d, ex, force) for d, ex in split(path, excludes, cpus, source)]
        listed = [x for x in listed if x not in problems]
        if runs or listed:
            went_through = execute(args, runs, cpus, full=False, problems=listed) and went_through
            problems += listed
        if not fresh:
            break
    return went_through


def roots_own(path):
    """Whether path (not followed if a link) is the relabel's own user's:
    root's, so no user's"""
    try:
        return os.lstat(path).st_uid == os.getuid()
    except OSError:
        return False


def immutable(real, top):
    """A descriptor of real, which refused its label as it is immutable, if
    the flag can be lifted with care: its name holds no control character,
    it is reached through no symbolic link (one a user swapped in after the
    walk), it lies on the file system of the run's directory top, and it is
    immutable; else None. The flag is read and set through it: nothing can
    be swapped in between."""
    if not plain(real):
        return None
    try:
        fd = open_flags(real)
    except OSError:
        return None  # skip-ok: None: the flag is not lifted, the caller reports it
    if fd is None:
        return None
    try:
        if os.fstat(fd).st_dev == os.lstat(top).st_dev and (
            selinux_lib.get_flags_fd(fd) & selinux_lib.FS_IMMUTABLE_FL
        ):
            return fd
    except OSError:
        pass  # skip-ok: not immutable on this file system: nothing to lift
    os.close(fd)
    return None


def differs(args, fd, real, p, excludes, detach, bind, force):
    """Whether the label of p (in the run's mounts; real, open as fd)
    differs from the one the file contexts give it, by setfiles -n -v on p
    alone (the same rules as the run: -F or not, its mounts); None when that
    cannot be told, also when p is no longer the file of fd (a user can swap
    a directory above it). An immutable flag is lifted unless it is False."""
    code, lines = setfiles(args, args.file_contexts, p, excludes, 1, detach, bind, force, dry=True)
    if code not in (0, 1):
        return None
    try:
        st, now = os.fstat(fd), os.lstat(real)
    except OSError:
        return None  # skip-ok: None: cannot be told, as documented
    if (st.st_dev, st.st_ino) != (now.st_dev, now.st_ino):
        return None
    starts = tuple(f"{w} {p} from " for w in ("Would relabel", "Relabeled"))
    return any(re.sub(PREFIX, "", x).startswith(starts) for x in lines)


def lifted(args, fd, real, p, excludes, detach, bind, force):
    """Lift the immutable flag of real (open as fd), label it (p, in the
    run's mounts), set the flag again; whether it is labelled. Noted first
    in IMMUTABLE: a run that dies in between, or a flag that cannot be set
    again (an I/O error), leaves the note, and the next run sets it."""
    note = os.path.join(args.state, IMMUTABLE)
    st = os.fstat(fd)
    write(note, f"{st.st_dev} {st.st_ino} {real}\n", sync=True)
    try:
        flags = selinux_lib.get_flags_fd(fd)
        selinux_lib.set_flags_fd(fd, flags & ~selinux_lib.FS_IMMUTABLE_FL)
    except OSError:
        os.unlink(note)
        return False
    try:
        code, lines = setfiles(args, args.file_contexts, p, excludes, 1, detach, bind, force)
    finally:
        try:
            selinux_lib.set_flags_fd(fd, flags)
            os.unlink(note)
        except OSError as e:
            print(shown(f"SELinux: {real}: cannot make it immutable again: {e}"), file=sys.stderr)
    # (setfiles -C 3.11 exits 0 also when the one file failed: append-only)
    return code == 0 and not [x for x in lines if x.strip() and not EXCLUDE_WARNING.match(x)]


def restore_immutable(args):
    """A run that died with an immutable flag lifted: set it again, on the
    same file (not on another a user has put at its path). The note stays
    while that fails."""
    note = os.path.join(args.state, IMMUTABLE)
    try:
        with open(note, encoding="utf-8", errors="surrogateescape") as f:
            dev, ino, real = f.read().rstrip("\n").split(" ", 2)
        dev, ino = int(dev), int(ino)
    except FileNotFoundError:
        return  # skip-ok: no note: nothing to restore
    except ValueError:
        os.unlink(note)
        return
    try:
        fd = open_flags(real)
    except OSError:
        fd = None
    if fd is not None:
        try:
            st = os.fstat(fd)
            if (st.st_dev, st.st_ino) == (dev, ino):
                print(shown(f"  {real}: immutable again (a run before died with the flag lifted)"))
                flags = selinux_lib.get_flags_fd(fd)
                selinux_lib.set_flags_fd(fd, flags | selinux_lib.FS_IMMUTABLE_FL)
        except OSError as e:
            print(shown(f"SELinux: {real}: cannot make it immutable again: {e}"), file=sys.stderr)
            return
        finally:
            os.close(fd)
    os.unlink(note)


def label_state(args):
    """What this pass wrote after its walk (the record, the lists) was
    created without a policy, so without a label: give it that of the state
    directory, which is what the file contexts say for all of it."""
    try:
        ctx = os.getxattr(args.state, "security.selinux")
    except OSError:
        return  # skip-ok: no label on the state directory: nothing to copy
    for top, dirs, files in os.walk(args.state):
        for name in dirs + files:
            p = os.path.join(top, name)
            try:
                os.getxattr(p, "security.selinux", follow_symlinks=False)
            except OSError:
                try:
                    os.setxattr(p, "security.selinux", ctx, follow_symlinks=False)
                except OSError:
                    pass  # skip-ok: best effort: the state stays readable to root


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
    write(os.path.join(tmp, "binds"), json.dumps(sorted(binds)) + "\n")
    old = applied + ".old"
    shutil.rmtree(old, ignore_errors=True)
    if os.path.exists(applied):
        os.rename(applied, old)
    os.rename(tmp, applied)
    shutil.rmtree(old, ignore_errors=True)
    os.sync()


def recorded_binds(applied):
    """The bind mounts record() kept: a JSON list of [source, target]; or,
    as versions before kept them, lines of SOURCE=TARGET."""
    try:
        with open(os.path.join(applied, "binds"), errors="surrogateescape") as f:
            text = f.read()
    except FileNotFoundError:
        return set()
    if text.startswith("["):
        binds = damaged(os.path.join(applied, "binds"), text, list)
        if binds is None or not all(isinstance(b, list) and len(b) == 2 for b in binds):
            return set()
        return {tuple(b) for b in binds}
    return {tuple(x.split("=", 1)) for x in text.split("\n") if "=" in x}


def damaged(path, text, kind):
    """The JSON text of the record path, if it is a kind (list, dict); else
    None, and said so: cut off by a power failure, it is taken as not there
    (the next pass writes it anew)."""
    try:
        value = json.loads(text)
    except ValueError as e:
        value, why = None, e
    else:
        why = f"not a {kind.__name__}"
    if isinstance(value, kind):
        return value
    print(shown(f"SELinux: {path} is damaged ({why}), taken as not there"), file=sys.stderr)
    return None


def load(path, kind):
    """The record path (JSON of a kind, list or dict); None when it is not
    there or damaged (damaged())"""
    try:
        with open(path, errors="surrogateescape") as f:
            text = f.read()
    except FileNotFoundError:
        return None  # skip-ok: not there: None, as documented
    return damaged(path, text, kind)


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
    """tree_key of every mount, those made later included, that stores labels"""
    # (not one mounted read-only: --late walks it once it is not)
    return {
        tree_key(m)
        for m in mounts + later_mounts(mounts, binds)
        if m.fstype in LABELLED and m.fixed not in (READ_ONLY, READ_ONLY_FS)
    }


def record_trees(args, mounts, binds):
    """What the initrd has walked (and the system has not yet: --late)"""
    path = os.path.join(args.state, "relabelled-mounts")
    write(path, json.dumps(sorted(trees(mounts, binds)), indent=0) + "\n")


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
    if not os.path.exists(done_file):
        return 0  # made by the initrd: not this module's at that boot
    # (damaged: none walked, all of them again)
    done = {x for x in load(done_file, list) or () if isinstance(x, str)}
    later = {}

    def new(m):
        if m not in later:
            later[m] = m.path != "/" and tree_key(m) not in done
        return later[m]

    skipped = []
    planned = plan(mounts, binds=binds, subvols=subvols, keep=new, skipped=skipped)
    walks = [w for w in (prepare(w, problems) for w in planned) if w is not None]
    # (the full pass in the initrd was asked for with -F)
    force = os.path.exists(os.path.join(args.state, LATE_FORCE))
    for path, why in skipped:
        print(shown(f"{path}: {why}"))
    runs = []
    for walk in walks:
        path, excludes, _, source = walk
        parts = split(path, excludes, cpus, source)
        print(shown(f"relabelling {path}" + "".join(f" -e {e}" for e in excludes)))
        runs += [(walk, d, ex, force) for d, ex in parts]
    changed = load(roots_file, dict)
    prepared, left_out = [], []
    if changed is not None:
        initrd = {x for x in changed.get("mounts", ()) if isinstance(x, str)}

        def missed(m):
            return m.path != "/" and tree_key(m) not in initrd and not new(m)

        held = plan(mounts, binds=binds, subvols=subvols, keep=missed, skipped=left_out)
        prepared = [w for w in (prepare(w, problems) for w in held) if w is not None]
        roots = [x for x in changed.get("roots", ()) if isinstance(x, str)]
        for walk, d, excludes in since_runs(prepared, roots, left_out):
            path, _, _, source = walk
            if reachable(source + d[len(path) :] if source else d):
                print(shown(f"file contexts changed: relabelling {d}"))
                runs.append((walk, d, excludes, False))
    if runs and not force:
        runs = forced(runs, walks + prepared, system_paths(args), skipped + left_out)
    if not runs and not problems:
        went_through = True
    else:
        went_through = execute(args, runs, cpus, full=False, problems=problems)
    went_through = (
        appeared(args, mounts, binds, planned, cpus, problems, keep=new, force=force)
        and went_through
    )
    # once, whether it went through or not (it is not repeated at every
    # boot); a full pass asked for (touch /var/lib/selinux/autorelabel) walks them again
    write(done_file, json.dumps(sorted(done | trees(mounts, binds)), indent=0) + "\n")
    for used in (roots_file, os.path.join(args.state, LATE_FORCE)):
        if os.path.exists(used):
            os.unlink(used)
    if not went_through:
        msg = (
            "SELinux: relabelling the file systems mounted after the initrd ("
            + (" ".join(sorted({w[0] for w, _, _, _ in runs})) or "btrfs subvolumes made meanwhile")
            + ") failed. Not trying again (touch /var/lib/selinux/autorelabel and reboot to)"
        )
        print(shown(msg), file=sys.stderr)
        # the logins of root and wheel say so, as after a full pass given up
        write(os.path.join(args.state, "relabel-gave-up"), msg + "\n")
    label_state(args)
    if not went_through:
        return 1
    return still_given_up(args)


def still_given_up(args):
    """1, and what relabel-gave-up says, while it is there; else 0"""
    try:
        with open(os.path.join(args.state, "relabel-gave-up"), errors="replace") as f:
            print(shown(f.read().strip()), file=sys.stderr)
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
        record_trees(args, mounts, binds)
        label_state(args)
    if not os.path.isdir(applied):
        # an installation from before this was kept: the last full pass is
        # taken as having applied what is in use now
        record(args, binds)
        label_state(args)
        print("SELinux: recorded the file contexts in use, for later changes")
        return 0
    old = read_contexts(applied)
    new = read_contexts(os.path.dirname(args.file_contexts))
    roots, broad = changed_roots(old, new)
    old_binds = recorded_binds(applied)
    new_sources = {a for a, b in binds if (a, b) not in old_binds}
    if not roots and not broad and not new_sources:
        print("file contexts unchanged")
        return 0

    runs, too_many = [], False
    problems = [] if problems is None else problems
    prepared = [w for w in (prepare(w, problems) for w in walks) if w is not None]
    if roots:
        for walk, d, excludes in since_runs(prepared, roots, skipped):
            path, _, _, source = walk
            if reachable(source + d[len(path) :] if source else d):
                runs.append((walk, d, excludes, False))
        # of what exists: a new Fedora release changes some hundred specs,
        # most of them of programs that are not here. (Not the walks below
        # them: a user can make btrfs subvolumes, each a walk of its own.)
        there = [r for r in roots if any(under(run[1], r) for run in runs)]
        too_many = len(there) > MAX_ROOTS
        if too_many:
            broad.append(f"({len(there)} directories)")
            runs = []
        walked = " ".join(r[1] for r in runs) or "nothing here"
        print(shown(f"file contexts changed: relabelling {walked}"))
    # (not when they are too many: left to a full pass, as here)
    if roots and initrd and not too_many:
        # and in what the system mounts only later, there (--late)
        late_roots = os.path.join(args.state, "relabel-late-roots")
        known = (load(late_roots, dict) or {}).get("roots", [])
        known = [x for x in known if isinstance(x, str)] if isinstance(known, list) else []
        changed = {"roots": sorted(set(known + roots)), "mounts": sorted(trees(mounts, binds))}
        write(late_roots, json.dumps(changed, indent=0) + "\n")
    for walk in prepared:
        path, excludes, _, source = walk
        if source in new_sources:
            # never labelled where it is used: all of it
            print(shown(f"a new bind mount: relabelling {path} (from {source})"))
            runs += [(walk, d, ex, False) for d, ex in split(path, excludes, cpus, source)]
    if runs:
        runs = forced(runs, prepared, system_paths(args), skipped)
    went_through = execute(args, runs, cpus, full=False, problems=problems)

    if broad:
        known = []
        if os.path.exists(pending):
            with open(pending, errors="surrogateescape") as f:
                known = f.read().split("\n")
        write(pending, "".join(f"{x}\n" for x in dict.fromkeys(known + broad) if x))
        print(
            "SELinux: the file contexts changed for "
            + ", ".join(broad[:5])
            + (f" and {len(broad) - 5} more" if len(broad) > 5 else "")
            + ", which can match too much to relabel at every switch or boot:"
            " to apply it, touch /var/lib/selinux/autorelabel and reboot",
            file=sys.stderr,
        )
    if went_through:
        record(args, binds)
    label_state(args)
    if not went_through:
        # a live switch fails on it; at boot it is only logged
        print("setfiles failed: nothing recorded, the next switch or boot tries again")
        return 1
    print(f"relabelled what changed in {time.time() - t0:.0f} s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
