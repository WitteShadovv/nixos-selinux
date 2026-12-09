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
   untrusted context. With one tier, a path with the untrusted type is raised
   to the default (it was labelled under two tiers).
2. Stale specials: files that an earlier run gave a non-default label, and that
   the current manifest no longer mentions, are reset to the default. Without
   this a rollback to a policy that lacks a type would leave files with a
   context the kernel treats as unlabeled.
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

Idempotent; a second run performs only reads.
"""

import argparse
import errno
import hashlib
import os
import stat
import struct
import sys
import time

XATTR = "security.selinux"


# Without a loaded policy a file that was never labelled has no xattr (ENODATA).
# With a policy loaded the kernel answers the same question with a synthesized
# "unlabeled_t" context instead, so both mean "not labelled yet".
UNLABELED_TYPES = {"unlabeled_t", "file_t"}


def getcon(path):
    try:
        ctx = os.getxattr(path, XATTR, follow_symlinks=False).rstrip(b"\0").decode()
    except OSError as e:
        if e.errno in (errno.ENODATA, errno.ENOTSUP):
            return None
        raise
    parts = ctx.split(":")
    if len(parts) > 2 and parts[2] in UNLABELED_TYPES:
        return None
    return ctx


def type_of(ctx):
    parts = ctx.split(":") if ctx else []
    return parts[2] if len(parts) > 2 else None


def setcon(path, ctx):
    os.setxattr(path, XATTR, ctx.encode(), follow_symlinks=False)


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
        pass
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", errors="surrogateescape") as f:
        f.write(text)
    os.replace(tmp, path)
    ctx = getcon(os.path.dirname(path))
    if ctx is not None and getcon(path) != ctx:
        setcon(path, ctx)


def read_manifest(path):
    """ctx \\t path per line -> dict path -> ctx"""
    m = {}
    with open(path, encoding="utf-8", errors="surrogateescape") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            ctx, p = line.split("\t", 1)
            m[p] = ctx
    return m


def walk(top):
    """Yield every path below top (not top itself), without following symlinks.
    A directory that is gone (the garbage collector got there first) is
    skipped: what no longer exists needs no label."""
    stack = [top]
    while stack:
        d = stack.pop()
        try:
            it = os.scandir(d)
        except (NotADirectoryError, FileNotFoundError):
            continue
        with it:
            for e in it:
                yield e.path
                if e.is_dir(follow_symlinks=False):
                    stack.append(e.path)


def main():
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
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
        help="two tiers: file listing the trusted top-level store paths, one per line",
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

    if args.hash_file:
        print(links_name(args.hash_file, os.lstat(args.hash_file)))
        return
    if not args.manifest or not args.default_context:
        ap.error("--manifest and --default-context are required")

    t0 = time.time()
    default = args.default_context
    manifest = read_manifest(args.manifest)
    for a in args.alias:
        path, like = a.split("=", 1)
        if like in manifest:
            manifest[path] = manifest[like]

    two_tier = args.untrusted_context is not None
    untrusted = args.untrusted_context
    untrusted_type = type_of(untrusted) if two_tier else args.untrusted_type
    default_type = type_of(default)
    # Entering two tiers: what one tier labelled as installed software is
    # lowered once, unless the closure being activated contains it.
    previous_mode = None
    if os.path.exists(args.tiers_state):
        with open(args.tiers_state, encoding="utf-8") as f:
            previous_mode = f.read().strip() or None
    lower = two_tier and previous_mode != "two" and args.allow_lower
    # the mode is recorded once what it implies is done
    record_mode = "two" if two_tier and (lower or previous_mode == "two") else None
    if not two_tier:
        record_mode = "one"
    trusted = set(args.trust)
    if two_tier and args.trusted_paths:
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
        hardlink_conflicts=0,
        empty_skipped=0,
    )
    stats.update(raised_paths=0, lowered_paths=0, repaired_paths=0, deep_paths=0)
    if two_tier:
        stats.update(trusted=len(trusted))

    def set_label(path, ctx):
        if args.verbose:
            print(f"{path}: {getcon(path)} -> {ctx}")
        if not args.dry_run:
            setcon(path, ctx)

    links = os.path.join(args.store, ".links")
    register = args.register_links and not args.dry_run
    if register:
        os.makedirs(links, exist_ok=True)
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
                # Do what the optimiser would do sooner or later.
                tmp = os.path.join(os.path.dirname(p), f".tmp-selinux-link-{os.getpid()}")
                os.link(entry, tmp, follow_symlinks=False)
                os.replace(tmp, p)
                stats["links_adopted"] += 1
                return est.st_ino
        except OSError as e:
            print(f"warning: cannot enter {p} into {links}: {e}", file=sys.stderr)
            return None

    # 1. bulk default for unlabelled (or all, with --force) store paths, and
    #    raising of newly trusted ones
    with os.scandir(args.store) as it:
        tops = [e.path for e in it if e.name != ".links"]
    if two_tier:
        # Untrusted paths first: where the optimiser has hard-linked a file
        # across the tiers, the trusted label must be the one that stays (the
        # contents are identical, so nothing is given away).
        tops.sort(key=lambda p: p in trusted)
    for top in tops:
        stats["store_paths"] += 1
        is_trusted = two_tier and top in trusted
        want = untrusted if two_tier and not is_trusted else default
        try:
            cur = getcon(top)
        except FileNotFoundError:
            continue  # collected meanwhile
        # trusted (all paths are, with one tier) but labelled untrusted
        raise_ = (is_trusted or not two_tier) and cur is not None and type_of(cur) == untrusted_type
        lower_ = lower and not is_trusted and cur is not None and type_of(cur) == default_type
        # Neither tier's type: something else has labelled the path (a relabel
        # of the file system through another way to the store, by file
        # contexts that know nothing of it: default_t). Its contents are
        # suspect as well.
        repair = (
            cur is not None
            and top not in manifest
            and type_of(cur) not in (default_type, untrusted_type)
        )
        deep = is_trusted and args.deep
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
        for p in walk(top):
            if p in manifest:
                continue
            try:
                if register and is_trusted:
                    # With two tiers every regular file of a trusted path is made
                    # canonical, so that the optimiser can never swap it for an
                    # identical file of the other tier. (A file with more than one
                    # link has been through the optimiser already.)
                    st = os.lstat(p)
                    if stat.S_ISREG(st.st_mode) and st.st_size > 0 and st.st_nlink == 1:
                        canonicalise(p, st)
                c = getcon(p)
                # Lowering leaves a file with more than one link alone: it may
                # be the same inode as a trusted path's file (the optimiser),
                # whose label must stay; its contents are that file's anyway.
                if lower_:
                    lst = os.lstat(p)
                    shared = not stat.S_ISDIR(lst.st_mode) and lst.st_nlink > 1
                else:
                    shared = False
            except FileNotFoundError:
                continue  # collected meanwhile
            # An entry of a trusted path can carry the untrusted label although
            # the path itself is done: it is a hard link to a file that an
            # untrusted path got labelled through.
            if (
                c is None
                or (args.force and c != want)
                or ((is_trusted or not two_tier) and type_of(c) == untrusted_type)
                or (repair and type_of(c) not in (default_type, untrusted_type))
                or (lower_ and not shared and type_of(c) == default_type)
            ):
                set_label(p, want)
                stats["bulk_files"] += 1
        # top-level last: its label is the "this path has been done" marker
        if top not in manifest and (cur is None or type_of(cur) != type_of(want)):
            set_label(top, want)
            stats["bulk_files"] += 1
    # New store paths inherit the label of /nix/store.
    born = untrusted if two_tier else default
    for extra in (args.store, os.path.join(args.store, ".links")):
        if os.path.lexists(extra) and type_of(getcon(extra)) != type_of(born):
            set_label(extra, born)

    # 2. reset specials applied earlier that the current manifest no longer wants
    old = {}
    if os.path.exists(args.state):
        old = read_manifest(args.state)
    for p, ctx in old.items():
        if p in manifest:
            continue
        try:
            cur = getcon(p)
        except FileNotFoundError:
            continue
        if cur == ctx:
            set_label(p, default)
            stats["stale_reset"] += 1

    # 3. apply specials
    for p, ctx in manifest.items():
        try:
            cur = getcon(p)
        except FileNotFoundError:
            stats["special_missing"] += 1
            continue
        if cur == ctx:
            continue
        st = os.lstat(p)
        if stat.S_ISREG(st.st_mode) and st.st_size == 0:
            # `nix-store --optimise` hard-links files by content with no size
            # threshold, so every empty file in an optimised store is one inode.
            # A special label on one of them would become the label of all.
            stats["empty_skipped"] += 1
            if cur is None:
                set_label(p, default)
            continue
        if cur is not None and cur != default and p not in old:
            # Not ours and not default: most likely a hard link shared with a
            # path that wants a different label.
            if stat.S_ISREG(st.st_mode) and st.st_nlink > 1:
                stats["hardlink_conflicts"] += 1
                print(
                    f"warning: {p} (nlink={st.st_nlink}) is {cur}, wanted {ctx}; "
                    f"hard link shared with a differently labelled path",
                    file=sys.stderr,
                )
        set_label(p, ctx)
        stats["special_set"] += 1

    # 4. make the special files the optimiser's canonical copies
    if register:
        reg_state = args.state + ".links"
        registered = {}
        if os.path.exists(reg_state):
            with open(reg_state, encoding="utf-8", errors="surrogateescape") as f:
                for line in f:
                    ino, p = line.rstrip("\n").split("\t", 1)
                    registered[p] = int(ino)
        now = {}
        for p, ctx in manifest.items():
            try:
                st = os.lstat(p)
            except FileNotFoundError:
                continue
            if not stat.S_ISREG(st.st_mode) or st.st_size == 0:
                continue
            if registered.get(p) == st.st_ino and st.st_nlink > 1:
                now[p] = st.st_ino  # still the inode that was entered
                continue
            ino = canonicalise(p, st)
            if ino is None:
                continue
            if ino != st.st_ino and getcon(p) != ctx:
                # p is now a link to a copy that was canonical before; the
                # label goes onto the inode both share
                set_label(p, ctx)
            now[p] = ino
        write_state(reg_state, "".join(f"{ino}\t{p}\n" for p, ino in sorted(now.items())))

    if not args.dry_run:
        write_state(args.state, "".join(f"{ctx}\t{p}\n" for p, ctx in sorted(manifest.items())))
        if record_mode is not None:
            write_state(args.tiers_state, record_mode + "\n")

    stats["seconds"] = round(time.time() - t0, 2)
    print("selinux-apply-labels: " + " ".join(f"{k}={v}" for k, v in stats.items()))


if __name__ == "__main__":
    main()
