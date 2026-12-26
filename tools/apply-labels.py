#!/usr/bin/env python3
"""Apply SELinux labels to the Nix store from a build-time manifest.

Works without a loaded policy and without libselinux: it only reads and writes
the `security.selinux` xattr. That matters because on NixOS it has to run from
the initrd, before the policy of the generation being booted is loaded.

What it does, in order:

1. Bulk default: every top-level store entry that carries no label at all is
   labelled recursively with the store default context. (Store paths created
   while SELinux is active inherit the default from /nix/store automatically,
   so on a running system this finds nothing and costs one lgetxattr per
   store path.)

   With two tiers (--untrusted-context) the store has two defaults. A path that
   Nix creates is born with the untrusted one, inherited from /nix/store. The
   paths listed as trusted (the closure of the system being activated) are
   raised to the default context here, recursively, the first time a system
   that contains them is activated. Nothing is ever lowered again: a path that
   an activated system contained stays trusted. The exception is a change of
   mode: on the first boot with two tiers after one without (recorded in
   --tiers-state; only with --allow-lower, which the initrd passes: a live
   switch would lower the programs of the system still running), every path
   outside the trusted ones that carries the default is lowered to the
   untrusted context, except a file that is one inode with a file of a
   trusted path (the optimiser's doing). With one tier, a path with the untrusted type is raised
   to the default (it was labelled under two tiers).
2. Stale specials: files that an earlier run gave a non-default label, and that
   the current manifest no longer mentions, are reset to the default. Without
   this a rollback to a policy that lacks a type would leave files with a
   context the kernel treats as unlabeled. (So a file on record that reads as
   unlabeled is reset too: the loaded policy no longer knows its type.)
   Not with --add-only (selinux-pre-switch: the closure of a system that is
   about to be switched to, or booted at the next boot, is labelled while the
   running system goes on running from its own labels). Then nothing is reset
   and the record keeps what it had besides what this run applied; the next
   run without it (the activation, the next boot) resets what is stale.
   Nor what a system still in use labels (--in-use, with its manifest): during
   a switch the one switched from, whose user units Home Manager stops only
   after the activation, and until the next boot the booted one, whose kernel
   loads its modules. These stay on record, with their entries in
   /nix/store/.links, and the first run after that resets them. They are
   reset at once if the loaded policy does not know their label, or if they
   are in the closure of the system being labelled, themselves or as one
   inode with a file of it, which wants the default for them.
   A path on record that is one inode with a path of the manifest has that
   one's label (step 3) and stays on record.
3. Specials: every manifest entry is compared with what is on disk and fixed if
   it differs.
4. Canonical copies (--register-links): every specially labelled regular file
   is entered into /nix/store/.links under the hash of its contents, which is
   what `nix-store --optimise` would do with it. The optimiser replaces
   identical files by hard links to whichever of them it entered there first.
   Without this step that can be a copy somebody else put into the store, and
   the special file would then carry the copy's label; with it, the copy
   becomes a link to the special file. If a copy is already the canonical one,
   the special file is linked to it now and the label goes onto the shared
   inode. With two tiers the same is done, during step 1, for every regular
   file of a trusted path.

A context that the loaded policy does not know is deferred. The manifest of
a generation whose policy brings new types is applied before that policy is
loaded (selinux-pre-switch, with two tiers), and the kernel refuses such a
context (EINVAL). Each special context is checked with the kernel before it is
set (or, where that cannot be asked, the refusal counts). The path keeps the
label it has (for a path new to the store the one it was born with, with two
tiers the untrusted one), is not recorded as applied (a label an earlier run
gave it stays on record), and gets its label from the next run after that
policy is loaded: the activation of the generation, or its next boot (in the
initrd, before any policy is loaded, every context is accepted). Every
manifest context is one of that generation's policy (checked when the manifest
is built), so a refusal of a context that the loaded policy does know, or one
without a loaded policy, is still an error.

A path that cannot be read or labelled (a damaged file system, a full disk)
is reported and left out; the run goes on, so that one such file does not
keep init and sshd from their types, and exits 1. Its store path is walked
again by the next run (the record's .redo file).

The records (--state, --tiers-state) are files on disk that root acts on: an
entry reached through a symbolic link out of the store is dropped, and the
reset of step 2 never raises a path that has the untrusted type.

Idempotent; a second run performs only reads.
"""

import argparse
import errno
import hashlib
import os
import re
import stat
import struct
import sys
import time

# the shared helpers (selinux_lib.py, next to this file); no bytecode cache,
# which would be written into the tool's store path
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import selinux_lib  # noqa: E402
from selinux_lib import ctx_type as type_of  # noqa: E402

XATTR = "security.selinux"
SELINUXFS = "/sys/fs/selinux"


# Without a loaded policy a file that was never labelled has no xattr (ENODATA).
# With a policy loaded the kernel answers the same question with a synthesized
# "unlabeled_t" context instead, so both mean "not labelled yet".
UNLABELED_TYPES = {"unlabeled_t", "file_t"}


def getcon(path):
    try:
        # (replace: a damaged file system can hold any bytes here; such a
        # label is neither tier's, so the path is repaired)
        raw = os.getxattr(path, XATTR, follow_symlinks=False)
        ctx = raw.rstrip(b"\0").decode(errors="replace")
    except OSError as e:
        if e.errno in (errno.ENODATA, errno.ENOTSUP):
            return None
        raise
    parts = ctx.split(":")
    if len(parts) > 2 and parts[2] in UNLABELED_TYPES:
        return None
    return ctx


def setcon(path, ctx):
    os.setxattr(path, XATTR, ctx.encode(), follow_symlinks=False)


def policy_knows(ctx):
    """Whether the loaded policy knows ctx, asked the way libselinux asks it
    (security_check_context): True or False, or None where it cannot be asked
    (no policy loaded, or not permitted)."""
    try:
        fd = os.open(os.path.join(SELINUXFS, "context"), os.O_RDWR)
    except OSError:
        return None  # skip-ok: no policy loaded, or not permitted: None says so to the caller
    try:
        os.write(fd, ctx.encode() + b"\0")
        return True
    except OSError as e:
        return False if e.errno == errno.EINVAL else None
    finally:
        os.close(fd)


def _nar_str(b):
    return struct.pack("<Q", len(b)) + b + b"\0" * (-len(b) % 8)


def links_name(path, st):
    """Name of a regular file's entry in /nix/store/.links: the SHA-256 of its
    NAR serialisation (contents and executable bit) in Nix's base-32."""
    h = hashlib.sha256()
    h.update(_nar_str(b"nix-archive-1") + _nar_str(b"(") + _nar_str(b"type") + _nar_str(b"regular"))
    if st.st_mode & stat.S_IXUSR:
        h.update(_nar_str(b"executable") + _nar_str(b""))
    h.update(_nar_str(b"contents") + struct.pack("<Q", st.st_size))
    n = 0
    with open(path, "rb") as f:
        while True:
            block = f.read(1 << 20)
            if not block:
                break
            n += len(block)
            h.update(block)
    if n != st.st_size:
        raise OSError(errno.EIO, "size changed while hashing", path)
    h.update(b"\0" * (-n % 8) + _nar_str(b")"))
    digest = h.digest()
    # the alphabet of Nix base32 (not a secret)
    chars = "0123456789abcdfghijklmnpqrsvwxyz"  # pragma: allowlist secret
    out = []
    for i in range((len(digest) * 8 - 1) // 5, -1, -1):
        j, k = divmod(i * 5, 8)
        c = (digest[j] >> k) | ((digest[j + 1] << (8 - k)) if j + 1 < len(digest) else 0)
        out.append(chars[c & 0x1F])
    return "".join(out)


def write_state(path, text):
    """Replace a state file, but only if its content changes, and give the new
    file the label of the directory it is in. (The tool often runs before any
    policy is loaded, where a new file gets no label at all.)"""
    try:
        with open(path, encoding="utf-8", errors="surrogateescape") as f:
            if f.read() == text:
                return
    except FileNotFoundError:
        pass  # skip-ok: no file yet: write it
    os.makedirs(os.path.dirname(path), exist_ok=True)
    # on disk before it replaces the old one (a crash must not leave a name
    # with no contents)
    selinux_lib.write_state(path, text, sync=True)
    ctx = getcon(os.path.dirname(path))
    if ctx is not None and getcon(path) != ctx:
        setcon(path, ctx)


INODE = re.compile(r"[0-9]+")
# the version in a store path's name, and what follows it
VERSION = re.compile(r"-[0-9].*")
# canonicalise()'s temporary link, in the store itself (as Nix makes its own)
TMP_LINK = ".tmp-selinux-link-"


def read_record(path, store, key=selinux_lib.CONTEXT):
    """The manifest, or a record this tool keeps in its format: a line that is
    not well formed is dropped with a warning (one written before the format
    was checked may have one), so its path is never acted on."""
    entries, bad = selinux_lib.read_manifest(path, store, key)
    for b in bad:
        print(f"warning: {b}; dropped", file=sys.stderr)
    return entries


# path -> why it could not be read or labelled (a damaged file system, a full
# disk). One such path must not keep init, sshd and login from their types:
# the run goes on without it, says so, exits 1, and the next run tries again.
errors = {}
# every failure, also one more of a path already in errors (step 1 counts
# them per store path)
failures = [0]


def failed(path, e):
    failures[0] += 1
    if path not in errors:
        errors[path] = e.strerror or str(e)
        if len(errors) <= 20:
            print(f"{path}: {errors[path]}", file=sys.stderr)


_below = {}  # directory -> below()'s answer


def below(store, path):
    """Whether path (a record entry: below store, normalised) is reached
    without leaving the store by a symbolic link on the way: the record is
    a file on disk, and root acts on what it names."""
    parent = os.path.dirname(path)
    if parent not in _below:
        real = os.path.realpath(store) + parent[len(store) :]
        _below[parent] = os.path.realpath(parent) == real
    return _below[parent]


def walk(top):
    """Yield every path below top (not top itself), without following symlinks.
    A directory that is gone (the garbage collector got there first) is
    skipped: what no longer exists needs no label. One that cannot be read
    is reported (failed) and skipped."""
    stack = [top]
    while stack:
        d = stack.pop()
        try:
            it = os.scandir(d)
        except (NotADirectoryError, FileNotFoundError):
            continue  # skip-ok: collected meanwhile: no label needed
        except OSError as e:
            failed(d, e)
            continue
        with it:
            while True:
                try:
                    entry = next(it, None)
                    if entry is None:
                        break
                    is_dir = entry.is_dir(follow_symlinks=False)
                except OSError as e:
                    failed(d, e)
                    break
                yield entry.path
                if is_dir:
                    stack.append(entry.path)


def main():
    ap = argparse.ArgumentParser(
        prog="apply-labels",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("--manifest")
    ap.add_argument("--default-context")
    ap.add_argument(
        "--untrusted-context",
        help="two tiers: context of /nix/store itself and of every store path that is not trusted",
    )
    ap.add_argument(
        "--trusted-paths",
        metavar="FILE",
        help="file listing the closure of the system, one top-level store path per line: "
        "the trusted paths, with two tiers",
    )
    ap.add_argument(
        "--in-use",
        action="append",
        default=[],
        metavar="MANIFEST",
        help="the label manifest of a system still in use, whose labels stay (step 2 above)",
    )
    ap.add_argument(
        "--trust",
        action="append",
        default=[],
        metavar="PATH",
        help="two tiers: one more trusted top-level store path",
    )
    ap.add_argument(
        "--untrusted-type",
        default="nix_store_t",
        help="the untrusted tier's type, also known with one tier (where it is raised)",
    )
    ap.add_argument(
        "--tiers-state",
        default="/nix/var/nix/selinux/tiers",
        help="record of the tier mode of the last run ('one' or 'two')",
    )
    ap.add_argument(
        "--allow-lower",
        action="store_true",
        help="two tiers: lower what one tier labelled as installed software, if the "
        "mode changed (at boot, before anything of the store runs)",
    )
    ap.add_argument(
        "--add-only",
        action="store_true",
        help="reset no label and keep the record of earlier runs (step 2 above)",
    )
    ap.add_argument("--store", default="/nix/store")
    ap.add_argument(
        "--state",
        default="/nix/var/nix/selinux/applied",
        help="record of non-default labels this tool has applied",
    )
    ap.add_argument(
        "--alias",
        action="append",
        default=[],
        metavar="PATH=LIKE",
        help="give PATH the manifest label of LIKE (e.g. <toplevel>/init = the systemd binary)",
    )
    ap.add_argument(
        "--force", action="store_true", help="relabel every store path, not only unlabelled ones"
    )
    ap.add_argument(
        "--deep",
        action="store_true",
        help="two tiers: look at every entry of every trusted path, not only at paths whose "
        "top-level entry says they are new (after `nix-store --optimise`, which can replace "
        "a file of a trusted path by a hard link to an identical untrusted one)",
    )
    ap.add_argument(
        "--register-links",
        action="store_true",
        help="make every specially labelled regular file the store optimiser's canonical copy "
        "of its contents (see step 4 above)",
    )
    ap.add_argument(
        "--hash-file", metavar="PATH", help="print PATH's name in /nix/store/.links and exit"
    )
    ap.add_argument("--dry-run", "-n", action="store_true")
    ap.add_argument("--verbose", "-v", action="store_true")
    args = ap.parse_args()
    # a store file's name may be bytes that are not UTF-8 (--verbose prints it)
    sys.stdout.reconfigure(errors="backslashreplace")
    sys.stderr.reconfigure(errors="backslashreplace")

    if args.hash_file:
        print(links_name(args.hash_file, os.lstat(args.hash_file)))
        return 0
    if not args.manifest or not args.default_context:
        ap.error("--manifest and --default-context are required")

    t0 = time.time()
    default = args.default_context
    # A line that is not well formed (selinux_lib.py) is dropped with a
    # warning and the rest is applied. compute-labels.py writes no such line
    # now, but one from before it checked names may (selinux-pre-switch runs
    # this labeller on the manifest of the system switched to, which can be
    # an old generation). Dropping a line is no less safe than refusing the
    # manifest: its path keeps the store default. Refusing would block the
    # switch, or a boot's labelling.
    manifest = selinux_lib.with_aliases(read_record(args.manifest, args.store), args.alias)

    two_tier = args.untrusted_context is not None
    untrusted = args.untrusted_context
    untrusted_type = type_of(untrusted) if two_tier else args.untrusted_type
    default_type = type_of(default)
    # Entering two tiers: what one tier labelled as installed software is
    # lowered once, unless the closure being activated contains it.
    previous_mode = None
    if os.path.exists(args.tiers_state):
        # (replace: a damaged record is no mode, and the run goes on)
        with open(args.tiers_state, encoding="utf-8", errors="replace") as f:
            previous_mode = f.read().strip() or None
    lower = two_tier and previous_mode != "two" and args.allow_lower
    # "two" is recorded once what it implies is done; "one" before the first
    # path is raised (below)
    record_mode = "two" if two_tier and (lower or previous_mode == "two") else None
    # (with one tier only to know what is in the closure)
    trusted = set(args.trust)
    if args.trusted_paths:
        with open(args.trusted_paths, encoding="utf-8", errors="surrogateescape") as f:
            trusted.update(line.rstrip("\n") for line in f if line.strip())

    stats = dict(
        store_paths=0,
        bulk_paths=0,
        bulk_files=0,
        specials=len(manifest),
        special_set=0,
        special_missing=0,
        stale_reset=0,
        in_use_kept=0,
        hardlink_conflicts=0,
        empty_skipped=0,
        deferred=0,
    )
    stats.update(raised_paths=0, lowered_paths=0, repaired_paths=0, deep_paths=0)
    if two_tier:
        stats.update(trusted=len(trusted))

    # path -> its context, which the loaded policy does not know (see the top)
    deferred = {}
    known = {}

    def knows(ctx):
        """Whether the loaded policy knows ctx, or cannot be asked."""
        if ctx not in known:
            # (the store's own contexts need no asking)
            known[ctx] = True if ctx in (default, untrusted) else policy_knows(ctx)
        return known[ctx] is not False

    def set_label(path, ctx):
        """Label path; False if deferred (then in `deferred`) or if the path is
        gone (collected meanwhile)."""
        if args.verbose:
            print(f"{path}: {getcon(path)} -> {ctx}")
        if args.dry_run:
            return True
        # Asked first: the kernel refuses an unknown context only after an
        # audited check of mac_admin (which would force it in unmapped).
        if not knows(ctx):
            deferred[path] = ctx
            return False
        try:
            setcon(path, ctx)
        except FileNotFoundError:
            return False  # collected meanwhile: no label needed
        except OSError as e:
            # Where the policy could not be asked, the refusal is the answer
            # while one is loaded: for this attribute EINVAL means just that.
            # Without a loaded policy every context is accepted.
            # A store that is not writable, or a caller that may not
            # label, fails for every path: that stops the run. Anything else
            # (also a context the policy says it knows, refused) is this
            # path's failure, not the run's.
            if e.errno in (errno.EROFS, errno.EACCES, errno.EPERM):
                raise
            if not (
                e.errno == errno.EINVAL
                and known[ctx] is None
                and os.path.exists(os.path.join(SELINUXFS, "enforce"))
            ):
                failed(path, e)
                return False
            deferred[path] = ctx
            return False
        return True

    def save(path, text):
        try:
            write_state(path, text)
        except OSError as e:
            failed(path, e)

    # One tier: on record before the first path is raised. A run that is cut
    # off has raised some, which the next boot with two tiers has to lower.
    # If that cannot be written, nothing is raised in this run.
    may_raise = True
    if not two_tier and not args.dry_run:
        n = failures[0]
        save(args.tiers_state, "one\n")
        may_raise = failures[0] == n

    links = os.path.join(args.store, ".links")
    register = args.register_links and not args.dry_run
    if register:
        try:
            os.makedirs(links, exist_ok=True)
            # left by a run that was killed (one runs at a time: flock)
            for name in os.listdir(args.store):
                if name.startswith(TMP_LINK):
                    os.unlink(os.path.join(args.store, name))
        except OSError as e:
            failed(links, e)
            register = False
    if register:
        stats.update(links_checked=0, links_made=0, links_adopted=0)

    def canonicalise(p, st):
        """Make regular file p the optimiser's canonical copy of its contents,
        or a link to the copy that already is. Returns p's inode afterwards,
        or None if nothing could be done. The caller looks after the label."""
        stats["links_checked"] += 1
        try:
            entry = os.path.join(links, links_name(p, st))
            try:
                os.link(p, entry, follow_symlinks=False)
                stats["links_made"] += 1
                return st.st_ino
            except FileExistsError:
                est = os.lstat(entry)
                if est.st_ino == st.st_ino:
                    return st.st_ino
                if est.st_size != st.st_size or not stat.S_ISREG(est.st_mode):
                    # a corrupt entry; Nix deals with those itself
                    print(f"warning: {entry} does not look like {p}; left alone", file=sys.stderr)
                    return None
                # Do what the optimiser would do sooner or later, and as it
                # does: the temporary link in the store itself, not in the
                # package, and the directory's time (Nix's 1) kept.
                parent = os.path.dirname(p)
                pst = os.lstat(parent)
                tmp = os.path.join(args.store, f"{TMP_LINK}{os.getpid()}")
                os.link(entry, tmp, follow_symlinks=False)
                try:
                    os.replace(tmp, p)
                finally:
                    if os.path.lexists(tmp):
                        os.unlink(tmp)
                stats["links_adopted"] += 1
                try:
                    os.utime(parent, ns=(pst.st_atime_ns, pst.st_mtime_ns), follow_symlinks=False)
                except OSError as e:
                    failed(parent, e)  # (p is the link all the same)
                return est.st_ino
        except OSError as e:
            print(f"warning: cannot enter {p} into {links}: {e}", file=sys.stderr)
            return None

    # labels applied by earlier runs (step 2)
    old = {}
    if os.path.exists(args.state):
        old = read_record(args.state, args.store)
    # (a line that names a path through a link out of the store is no entry)
    for p in [p for p in old if not below(args.store, p)]:
        print(f"warning: {args.state}: {p} is not in {args.store}; dropped", file=sys.stderr)
        del old[p]

    def save_record(entries):
        save(args.state, "".join(f"{ctx}\t{p}\n" for p, ctx in sorted(entries.items())))

    # The manifest's paths go on record before the first label is set: a run
    # that is cut off leaves none that a later run does not know of. (The
    # record names paths to look at. Step 2 goes by the label a path has.)
    # The end of the run writes what it really did.
    if not args.dry_run and not manifest.keys() <= old.keys():
        save_record({**manifest, **old})
    # paths on record that a system still in use labels (step 2)
    in_use = set()
    for m in args.in_use:
        try:
            in_use.update(p for p in read_record(m, args.store) if p in old)
        except OSError as e:
            # (no reason not to label the system: its labels are reset)
            print(f"warning: {m}: {e.strerror}; its labels are not kept", file=sys.stderr)
    # Step 1 leaves alone what has a label of its own: the manifest's paths,
    # and with --add-only or --in-use also those of the record that still
    # carry the recorded label (the running system's, which a raising or a
    # repair would otherwise reset to the default).
    own = set(manifest)
    for p in old if args.add_only else in_use:
        try:
            if getcon(p) == old[p]:
                own.add(p)
        except FileNotFoundError:
            pass  # skip-ok: collected meanwhile
        except OSError as e:
            failed(p, e)
    # The labels of these are steps 2's and 3's to set, also where another
    # path has them: a user's copy that the optimiser made one inode with a
    # daemon's program carries its label, and to repair the copy would take
    # the daemon's away.
    own_labels = {*old.values(), *manifest.values()}
    own_inodes = set()
    manifest_inodes = set()  # (step 2 leaves these to step 3)
    for p in (*old, *manifest):
        try:
            st = os.lstat(p)
        except FileNotFoundError:
            continue  # skip-ok: collected meanwhile, or not built
        except OSError as e:
            failed(p, e)
            continue
        own_inodes.add((st.st_dev, st.st_ino))
        if p in manifest:
            manifest_inodes.add((st.st_dev, st.st_ino))

    def top_of(p):
        return args.store + "/" + p[len(args.store) + 1 :].split("/", 1)[0]

    def foreign(p, ctx):
        """Whether ctx, the label of p, is neither tier's nor one this tool
        gave the inode (something else labelled it: a repair is due)."""
        if ctx is None or type_of(ctx) in (default_type, untrusted_type):
            return False
        if ctx not in own_labels:
            return True
        st = os.lstat(p)
        return (st.st_dev, st.st_ino) not in own_inodes

    def package(top):
        """The name of a top-level store path, without hash and version."""
        return VERSION.sub("", os.path.basename(top).split("-", 1)[-1])

    entries = {}  # inode -> its entry in .links, or None (those looked up)

    def in_links(p, make=False):
        """The entry in .links of p's inode, or None if it has none. (Looked
        up, not taken from step 4's record: .links may have been deleted
        since.) With make, p is entered if its contents have no entry."""
        try:
            st = os.lstat(p)
            inode = (st.st_dev, st.st_ino)
            if inode not in entries or (make and entries[inode] is None):
                entries[inode] = None
                if stat.S_ISREG(st.st_mode) and st.st_size > 0 and (st.st_nlink > 1 or make):
                    entry = os.path.join(links, links_name(p, st))
                    if make and not os.path.lexists(entry):
                        os.link(p, entry, follow_symlinks=False)
                    if os.lstat(entry).st_ino == st.st_ino:
                        entries[inode] = entry
            return entries[inode]
        except OSError:
            return None  # skip-ok: not known to be there: the link is looked for

    def in_closure(paths):
        """Those of paths that are in the closure of the system, themselves or
        as one inode with another file of it (the optimiser's doing).

        The closure is walked only if the link count says that an inode has a
        name nobody knows of. Most names of it are the same file in another
        store path of the same package, or its entry in .links."""
        found = set()
        inodes = {}  # inode -> its paths among `paths`
        unknown = {}  # inode -> how many of its names are not known
        for p in paths:
            try:
                st = os.lstat(p)
            except OSError:
                continue  # skip-ok: gone, or step 2 says why it cannot be read
            inode = (st.st_dev, st.st_ino)
            inodes.setdefault(inode, []).append(p)
            unknown[inode] = st.st_nlink - len(inodes[inode])
        same = {}  # package -> its store paths
        for top in tops if any(unknown.values()) else ():
            same.setdefault(package(top), []).append(top)
        for inode, names in inodes.items():
            if any(top_of(p) in trusted for p in names):
                found.update(names)
                continue
            if unknown[inode] and in_links(names[0]):
                unknown[inode] -= 1
            seen = set(names)
            for p in names:
                top = top_of(p)
                for other in same.get(package(top), ()):
                    if not unknown[inode]:
                        break
                    q = other + p[len(top) :]
                    try:
                        st = os.lstat(q)
                    except OSError:
                        continue  # skip-ok: this one has no such file
                    if (st.st_dev, st.st_ino) == inode and q not in seen:
                        seen.add(q)
                        unknown[inode] -= 1
                        if other in trusted:
                            found.update(names)
        left = {i: names for i, names in inodes.items() if unknown[i] and names[0] not in found}
        for top in trusted:
            for p in (top, *walk(top)) if left else ():
                try:
                    st = os.lstat(p)
                except OSError:
                    continue  # skip-ok: gone, or step 1 or 3 says why
                found.update(left.pop((st.st_dev, st.st_ino), ()))
                if not left:
                    break
        return found

    # Store paths with entries an earlier run had to leave out: walked again.
    redo_state = args.state + ".redo"
    redo = set()
    try:
        with open(redo_state, encoding="utf-8", errors="surrogateescape", newline="\n") as f:
            redo = {line[:-1] for line in f if line.endswith("\n")}
    except FileNotFoundError:
        pass  # skip-ok: nothing left out
    except OSError as e:
        failed(redo_state, e)
    redo = {
        p
        for p in redo
        if selinux_lib.safe_path(p, args.store) and "/" not in p[len(args.store) + 1 :]
    }
    again = set()

    # 1. bulk default for unlabelled (or all, with --force) store paths, and
    #    raising of newly trusted ones
    with os.scandir(args.store) as it:
        tops = [e.path for e in it if e.name != ".links"]
    if two_tier:
        # Untrusted paths first: where the optimiser has hard-linked a file
        # across the tiers, the trusted label must be the one that stays (the
        # contents are identical, so nothing is given away).
        tops.sort(key=lambda p: p in trusted)
    # Lowering leaves alone a file that is one inode with a file of a trusted
    # path (the optimiser made it so): that file's label must stay, and its
    # contents are that file's anyway. A link to the file's own entry in
    # .links or to another untrusted file is no reason to keep it.
    trusted_inodes = set()
    lower_failed = False
    if lower:
        n = failures[0]
        for top in trusted:
            for p in (top, *walk(top)):
                try:
                    st = os.lstat(p)
                except FileNotFoundError:
                    continue  # skip-ok: collected meanwhile
                except OSError as e:
                    failed(p, e)
                    continue
                if not stat.S_ISDIR(st.st_mode) and st.st_nlink > 1:
                    trusted_inodes.add((st.st_dev, st.st_ino))
        if failures[0] > n:
            # a file of the system missed here could be lowered: not this run
            lower = False
            lower_failed = True
    for top in tops:
        stats["store_paths"] += 1
        is_trusted = two_tier and top in trusted
        want = untrusted if two_tier and not is_trusted else default
        before = failures[0]
        try:
            cur = getcon(top)
            # Neither tier's type nor this tool's: something else has
            # labelled the path (a relabel of the file system through another
            # way to the store, by file contexts that know nothing of it:
            # default_t). Its contents are suspect as well.
            repair = top not in own and foreign(top, cur)
        except FileNotFoundError:
            continue  # skip-ok: collected meanwhile
        except OSError as e:
            failed(top, e)
            again.add(top)
            continue
        # trusted (all paths are, with one tier) but labelled untrusted
        raise_ = (
            (is_trusted or (not two_tier and may_raise))
            and cur is not None
            and type_of(cur) == untrusted_type
        )
        # (also a top that has the untrusted label: a run on the way to one
        # tier that was cut off raised entries of it, not yet the top)
        lower_ = (
            lower
            and not is_trusted
            and cur is not None
            and type_of(cur) in (default_type, untrusted_type)
        )
        # left out in part by an earlier run: walked again, entries of a
        # wrong type as in a repair
        retry = top in redo
        deep = (is_trusted and args.deep) or retry
        if not (args.force or cur is None or raise_ or lower_ or repair or deep):
            continue
        if repair:
            stats["repaired_paths"] += 1
        if args.force or cur is None or raise_ or lower_ or repair:
            stats["bulk_paths"] += 1
        else:
            stats["deep_paths"] += 1
        if raise_:
            stats["raised_paths"] += 1
        if lower_:
            stats["lowered_paths"] += 1
        # inode -> its link count and the names found below top, of files with
        # several links
        several = {}
        for p in walk(top):
            if p in own:
                continue
            try:
                if register and is_trusted:
                    # With two tiers every regular file of a trusted path is made
                    # canonical, so that the optimiser can never swap it for an
                    # identical file of the other tier. (A file with a link
                    # outside the path has been through the optimiser already;
                    # one whose links are all here was built that way: below.)
                    st = os.lstat(p)
                    if stat.S_ISREG(st.st_mode) and st.st_size > 0:
                        if st.st_nlink == 1:
                            canonicalise(p, st)
                        else:
                            several.setdefault(st.st_ino, (st.st_nlink, []))[1].append(p)
                c = getcon(p)
                if lower_:
                    lst = os.lstat(p)
                    shared = (lst.st_dev, lst.st_ino) in trusted_inodes
                else:
                    shared = False
                fix = (repair or retry) and foreign(p, c)
            except FileNotFoundError:
                continue  # skip-ok: collected meanwhile
            except OSError as e:
                failed(p, e)
                continue
            # An entry of a trusted path can carry the untrusted label although
            # the path itself is done: it is a hard link to a file that an
            # untrusted path got labelled through.
            if (
                c is None
                or (args.force and c != want)
                or ((is_trusted or not two_tier) and type_of(c) == untrusted_type)
                or fix
                or (lower_ and not shared and type_of(c) == default_type)
            ):
                set_label(p, want)
                stats["bulk_files"] += 1
        for nlink, names in several.values():
            if nlink != len(names):
                continue
            try:
                for p in names:
                    st = os.lstat(p)
                    if canonicalise(p, st) in (None, st.st_ino):
                        break  # (the other names are this inode's)
                    # p is a link to another copy now, which may be untrusted
                    c = getcon(p)
                    if c is None or type_of(c) == untrusted_type:
                        set_label(p, want)
                        stats["bulk_files"] += 1
            except FileNotFoundError:
                continue  # skip-ok: collected meanwhile
            except OSError as e:
                failed(names[0], e)
        if failures[0] > before:
            again.add(top)
            if lower_:
                lower_failed = True
                continue  # keeps its label, and is lowered again at the next boot
        # top-level last: its label is the "this path has been done" marker
        # (also with entries left out: no domain could enter it without one;
        # those are walked again, from redo_state)
        # (a single-file path that is one inode with a trusted file is shared
        # like an entry above)
        if lower_:
            try:
                tst = os.lstat(top)
            except FileNotFoundError:
                continue  # skip-ok: collected meanwhile
            except OSError as e:
                failed(top, e)
                again.add(top)
                continue
            if (tst.st_dev, tst.st_ino) in trusted_inodes:
                continue
        # Only for a reason of the tiers or a repair: a label of this tool's
        # (one a copy shares with a path of the manifest, say) is not the
        # top's to take away.
        if (
            top not in own
            and cur != want
            and (cur is None or raise_ or lower_ or repair or args.force)
        ):
            if not set_label(top, want) and top in errors:
                again.add(top)
            stats["bulk_files"] += 1
    # New store paths inherit the label of /nix/store.
    born = untrusted if two_tier else default
    for extra in (args.store, os.path.join(args.store, ".links")):
        try:
            if os.path.lexists(extra) and type_of(getcon(extra)) != type_of(born):
                set_label(extra, born)
        except OSError as e:
            failed(extra, e)

    # 2. reset specials applied earlier that the current manifest no longer wants
    stale = {}  # path -> its inode
    in_use_now = set()  # those that keep their label if the system does not have them
    twins = set()  # those that are one inode with a path of the manifest
    for p in old:
        # (a path step 1 could not label is left as it is)
        if p in manifest or args.add_only or p in errors:
            continue
        try:
            cur = getcon(p)
            st = os.lstat(p)
        except FileNotFoundError:
            continue  # skip-ok: collected meanwhile: nothing to reset
        except OSError as e:
            failed(p, e)
            continue
        # None: the loaded policy no longer knows the type this tool gave it
        # (a switch back to a policy without it), which reads as unlabeled.
        # Not only the label on record: a run that was cut off may have given
        # it another. Never from the untrusted type to the trusted: raising is
        # step 1's, for the paths of the closure.
        # One inode with a path of the manifest: its label is step 3's. It
        # stays on record: a later system may have neither path, and then the
        # label is this one's, too.
        if (st.st_dev, st.st_ino) in manifest_inodes:
            twins.add(p)
            continue
        if cur is not None and type_of(cur) in (default_type, untrusted_type):
            continue
        stale[p] = (st.st_dev, st.st_ino)
        if os.path.dirname(p) == links:
            entries[stale[p]] = p
        if p in in_use and cur is not None and knows(cur):
            in_use_now.add(p)
    # One inode has one label: all its paths on record keep it, and stay on
    # record, so that the label is reset whichever of them is still there then.
    kept_inodes = {stale[p] for p in in_use_now - in_closure(in_use_now)}
    kept = {p for p, inode in stale.items() if inode in kept_inodes}
    stats["in_use_kept"] = sum(os.path.dirname(p) != links for p in kept)
    # The optimiser may have given the inode more names, or do so later, and
    # those can outlive the system in use. It does that through .links, and Nix
    # keeps an entry there for as long as the inode has another name. So the
    # entry goes on record, too (made here if there is none, as in step 4).
    if not args.dry_run:
        for p in sorted(kept):
            entry = in_links(p, make=register)
            if entry is not None and entry not in kept:
                kept.add(entry)
                old[entry] = old[p]
    stay = old.keys() if args.add_only else kept | twins  # on record
    for p in stale:
        if p not in kept and set_label(p, default):
            stats["stale_reset"] += 1

    # 3. apply specials
    for p, ctx in manifest.items():
        try:
            cur = getcon(p)
        except FileNotFoundError:
            stats["special_missing"] += 1
            continue
        except OSError as e:
            failed(p, e)
            continue
        if cur == ctx:
            continue
        try:
            st = os.lstat(p)
        except FileNotFoundError:
            continue  # skip-ok: collected meanwhile
        except OSError as e:
            failed(p, e)
            continue
        if stat.S_ISREG(st.st_mode) and st.st_size == 0:
            # `nix-store --optimise` hard-links files by content with no size
            # threshold, so every empty file in an optimised store is one inode.
            # A special label on one of them would become the label of all.
            stats["empty_skipped"] += 1
            if cur is None:
                set_label(p, default)
            continue
        if not set_label(p, ctx):
            continue
        stats["special_set"] += 1
        # Not ours and neither tier's label: most likely a hard link shared
        # with a path that wants a different label. (A file new to the store
        # has the label it was born with, with two tiers the untrusted one,
        # and the optimiser may have linked it to its entry in .links.)
        if (
            cur is not None
            and type_of(cur) not in (default_type, untrusted_type)
            and p not in old
            and stat.S_ISREG(st.st_mode)
            and st.st_nlink > 1
        ):
            stats["hardlink_conflicts"] += 1
            print(
                f"warning: {p} (nlink={st.st_nlink}) was {cur}, wanted {ctx}; "
                f"hard link shared with a differently labelled path",
                file=sys.stderr,
            )

    # 4. make the special files the optimiser's canonical copies
    if register:
        reg_state = args.state + ".links"
        registered = {}
        if os.path.exists(reg_state):
            registered = {
                p: int(ino) for p, ino in read_record(reg_state, args.store, INODE).items()
            }
        now = {
            p: ino
            for p, ino in registered.items()
            if p not in manifest and (args.add_only or p in stay)
        }
        for p, ctx in manifest.items():
            if p in deferred or p in errors:
                continue  # entered once it has its label
            try:
                st = os.lstat(p)
            except FileNotFoundError:
                continue  # skip-ok: collected meanwhile: nothing to register
            except OSError as e:
                failed(p, e)
                continue
            if not stat.S_ISREG(st.st_mode) or st.st_size == 0:
                continue
            if registered.get(p) == st.st_ino and st.st_nlink > 1:
                now[p] = st.st_ino  # still the inode that was entered
                continue
            ino = canonicalise(p, st)
            if ino is None:
                continue
            try:
                if ino != st.st_ino and getcon(p) != ctx:
                    # p is now a link to a copy that was canonical before; the
                    # label goes onto the inode both share
                    set_label(p, ctx)
            except OSError as e:
                failed(p, e)
                continue
            now[p] = ino
        save(reg_state, "".join(f"{ino}\t{p}\n" for p, ino in sorted(now.items())))

    if not args.dry_run:
        # A deferred path is not done, so not recorded as applied; the label
        # an earlier run gave it stays on record while the path still has it,
        # for step 2 of a later run to reset.
        # The same for what failed, here or in step 2 (kept on record: it is
        # reset or labelled by a later run).
        applied = {p: ctx for p, ctx in manifest.items() if p not in deferred and p not in errors}
        for p in (*deferred, *errors):
            if p not in old:
                continue
            try:
                if p in errors or getcon(p) == old[p]:
                    applied[p] = old[p]
            except OSError:
                applied[p] = old[p]
        applied.update((p, ctx) for p, ctx in old.items() if p not in manifest and p in stay)
        save_record(applied)
        if again or redo:
            if args.add_only:
                # (it leaves the running system's own labels alone: done
                # by the next run without --add-only)
                again |= redo & set(tops)
            save(redo_state, "".join(f"{p}\n" for p in sorted(again)))
        # "two" only once a lowering is done in full (it is done again)
        if record_mode is not None and not lower_failed:
            save(args.tiers_state, record_mode + "\n")

    stats["deferred"] = len(deferred)
    stats["seconds"] = round(time.time() - t0, 2)
    print("selinux-apply-labels: " + " ".join(f"{k}={v}" for k, v in stats.items()))
    if deferred:
        types = sorted({type_of(c) for c in deferred.values()})
        print(
            f"selinux-apply-labels: {len(deferred)} path(s) deferred: the loaded policy "
            f"does not know {', '.join(types)}; they are labelled once the policy that "
            "does is loaded (the generation's activation, or its next boot)",
            file=sys.stderr,
        )
    if errors:
        print(
            f"selinux-apply-labels: {len(errors)} path(s) could not be read, labelled or "
            "written (a full disk, a damaged file system?); the next run tries them again",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
