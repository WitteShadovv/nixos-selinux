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
     shows a directory above (a bind mount of / below /).
   Bind mounts that the system makes only after the initrd (--bind; with
   impermanence, every persisted directory but those needed for boot) are
   made for their run, in its namespace, so that their files too are
   labelled at the path where they are used.
   A mount of a tree that another mount already shows in full is not run
   twice. Where two mounts show the same files, the deeper directory of the
   file system wins (a bind mount's target, as with impermanence: /var/log,
   not /persistent/var/log).
2. Run setfiles. A file that refuses its label because it is immutable
   (chattr +i: NixOS' /var/empty, also a stray copy below a persistent volume)
   gets the flag lifted for the moment.
3. Mark the pass done (/var/lib/selinux/.relabelled) when setfiles went
   through: files it could still not label are listed in
   /var/lib/selinux/relabel-failures and show up as denials, which is far
   better than repeating the whole pass on every boot. When setfiles itself
   failed, the next boot tries again, three times at most.
"""

import argparse
import ctypes
import os
import re
import subprocess
import sys
import time

# file systems that store labels; a tmpfs only as the root (impermanence)
LABELLED = {"ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "bcachefs", "zfs", "jfs"}
# never walked
BASE_EXCLUDES = ("/proc", "/sys", "/dev", "/run")
ATTEMPTS = 3
# setfiles' messages about one file (or harmless); anything else means it
# did not go through. They start with the program's path.
PREFIX = r"^(?:\S*setfiles: )?"
PER_FILE = re.compile(
    PREFIX + r"(Could not set context for |Could not read directory |Could not stat |lstat\("
    r"|open\(|Could not set digest on |Path name too long|conflicting specifications for "
    r"|treating conflicting specifications|\s+from: |Can't stat exclude path )"
)
NOT_SET = re.compile(PREFIX + r"Could not set context for (.*):  ([^:]*)$")


class Mount:
    def __init__(self, dev, root, path, fstype, source=None):
        self.dev = dev  # major:minor of the file system
        self.root = root  # the directory of that file system that is mounted
        self.path = path  # where (inside the system being booted)
        self.fstype = fstype
        # a bind mount the system makes later, from this path: not mounted yet
        self.source = source

    def __repr__(self):
        return f"Mount({self.dev} {self.root} at {self.path}, {self.fstype})"


def unescape(s):
    # mountinfo writes space, tab, newline and backslash as \ooo
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), s)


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
        rel = path[len(sysroot) :] or "/"
        found.pop(rel, None)  # a later mount on the same point hides the earlier
        found[rel] = Mount(f[2], unescape(f[3]), rel, f[sep + 1])
    return list(found.values())


def plan(mounts, store="/nix/store", binds=()):
    """[(path, [excludes], [to detach], bind source or None)]: what to walk,
    what each walk leaves out, and how. binds: (source, target) of bind
    mounts that are made later."""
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

    # The later bind mounts, as the mounts they will be.
    later = []
    for source, target in binds:
        if any(m.path == target for m in mounts):
            continue  # mounted already
        src = max(
            (m for m in mounts if under(source, m.path)),
            key=lambda m: len(m.path),
            default=None,
        )
        # the source on a file system the initrd has not mounted (it then
        # looks like a directory of the root, a tmpfs one even): not here yet
        if src is None or src.fstype not in LABELLED:
            continue
        rest = source[len(src.path) :] if src.path != "/" else source
        later.append(Mount(src.dev, join(src.root, rest or "/"), target, src.fstype, source))
    mounts = mounts + later

    walks = []
    for m in mounts:
        if m.fstype not in LABELLED and not (m.fstype == "tmpfs" and m.path == "/"):
            continue
        if is_store(m):
            continue
        # (a later bind mount onto /run is labelled where it will be: systemd
        # relabels /run, but does not cross into mounts)
        if m.source is None and any(under(m.path, e) for e in BASE_EXCLUDES):
            continue
        # the same tree mounted twice: walked once
        if any(w.dev == m.dev and w.root == m.root for w in walks):
            continue
        walks.append(m)

    result = []
    for w in walks:
        excludes = [e for e in (*BASE_EXCLUDES, store) if under(e, w.path) and e != w.path]
        detach = []
        for o in mounts:
            if o is w or o.dev != w.dev:
                continue
            # another mount of this file system below this one: setfiles would
            # cross into it
            if o.path != w.path and under(o.path, w.path):
                excludes.append(o.path)
                if o.source is None:
                    detach.append(o.path)
        # where other trees of this file system (walked themselves, or the
        # store) lie inside this one
        inner = [(o.dev, o.root) for o in walks if o is not w] + stores
        for dev, root in inner:
            if dev == w.dev and root != w.root and under(root, w.root):
                excludes.append(join(w.path, root[len(w.root) :] if w.root != "/" else root))
        # deepest first
        detach = sorted(set(detach), key=lambda d: -d.count("/"))
        result.append((w.path, sorted(set(excludes)), detach, w.source))
    return result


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
    r = subprocess.run([lsattr, "-d", path], capture_output=True, text=True)
    return r.returncode == 0 and "i" in r.stdout.split(" ", 1)[0]


def setfiles(args, fc, path, excludes, threads, detach=(), bind=None):
    def cmd(excludes):
        # -A: no table of every file labelled (only good for warnings about
        # hard links with conflicting labels), which takes memory by the file
        c = [args.setfiles, "-F", "-q", "-A", "-T", str(threads)]
        for e in excludes:
            c += ["-e", e]
        return c + [fc, path]

    run = dict(stderr=subprocess.PIPE, text=True, errors="surrogateescape")
    try:
        # what lies below a detached mount is not there to exclude (setfiles
        # would warn)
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
    lines = [line for line in r.stderr.splitlines() if line.strip()]
    for line in lines:
        print(line, file=sys.stderr)
    return r.returncode, lines


def write(path, text):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", errors="surrogateescape") as f:
        f.write(text)
    os.replace(tmp, path)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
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
    args = ap.parse_args()

    binds = [tuple(b.split("=", 1)) for b in args.bind]
    walks = plan(parse_mountinfo(sys.stdin.read(), args.sysroot), binds=binds)
    if args.plan:
        for path, excludes, detach, source in walks:
            print(
                path,
                *([f"(from {source})"] if source else []),
                *(f"-e {e}" for e in excludes),
                *(f"-d {d}" for d in detach),
            )
        return 0

    t0 = time.time()
    os.makedirs(args.state, exist_ok=True)
    marker = os.path.join(args.state, ".relabelling")
    attempts_file = os.path.join(args.state, ".relabel-attempts")
    failures_file = os.path.join(args.state, "relabel-failures")
    # Created first, so that it gets labelled like everything else; renamed
    # when the pass is through.
    write(marker, "")
    # (setfiles' own count reads /sys, which the chroot lacks)
    threads = len(os.sched_getaffinity(0))

    went_through = True
    failed = []
    for path, excludes, detach, source in walks:
        # (setfiles warns about one that does not exist: a deleted bind source)
        excludes = [e for e in excludes if os.path.lexists(e)]
        bind = None
        if source:
            if not os.path.lexists(source):
                continue
            bind = (source, path)
            # what the mount goes on (on a tmpfs root, often not there yet)
            if not os.path.lexists(path):
                if os.path.isdir(source):
                    os.makedirs(path, exist_ok=True)
                else:
                    os.makedirs(os.path.dirname(path), exist_ok=True)
                    open(path, "a").close()
        t = time.time()
        print(
            f"relabelling {path}"
            + (f" (from {source})" if source else "")
            + "".join(f" -e {e}" for e in excludes)
        )
        code, lines = setfiles(args, args.file_contexts, path, excludes, threads, detach, bind)
        print(f"  {path}: {time.time() - t:.0f} s")
        if code != 0 and (not lines or not all(PER_FILE.match(x) for x in lines)):
            went_through = False
        for line in lines:
            m = NOT_SET.match(line)
            if not m:
                continue
            p, why = m.groups()
            # where that file is outside the run's own mounts
            real = source + p[len(path) :] if source else p
            if why == "Operation not permitted" and lsattr_immutable(args.lsattr, real):
                # immutable refuses a label too; lift the flag for the moment
                if subprocess.run([args.chattr, "-i", real]).returncode == 0:
                    try:
                        code, _ = setfiles(args, args.file_contexts, p, excludes, 1, detach, bind)
                    finally:
                        subprocess.run([args.chattr, "+i", real])
                    if code == 0:
                        print(f"  {p}: immutable, labelled with the flag lifted")
                        continue
            failed.append(f"{p}: {why}")

    if failed:
        write(failures_file, "".join(f + "\n" for f in failed))
        print(
            f"SELinux: {len(failed)} files could not be labelled (listed in {failures_file})",
            file=sys.stderr,
        )
    elif os.path.exists(failures_file):
        os.unlink(failures_file)

    attempts = 0
    if os.path.exists(attempts_file):
        with open(attempts_file) as f:
            attempts = int(f.read().strip() or 0)
    attempts += 1
    if went_through or attempts >= ATTEMPTS:
        if not went_through:
            print(
                f"SELinux: the one-off relabel failed {attempts} times; not trying again"
                " (touch /.autorelabel to)",
                file=sys.stderr,
            )
        os.replace(marker, os.path.join(args.state, ".relabelled"))
        for done in (attempts_file, "/.autorelabel"):
            if os.path.exists(done):
                os.unlink(done)
        print(f"relabelled in {time.time() - t0:.0f} s")
        return 0
    write(attempts_file, f"{attempts}\n")
    print(
        "SELinux: the one-off relabel failed; it will run again on the next boot",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
