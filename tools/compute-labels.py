#!/usr/bin/env python3
"""Compute SELinux labels for Nix store paths from an *unmodified* upstream
file_contexts, by translating every store file to its FHS-equivalent path and
asking the real libselinux (via ctypes) what that path would be labelled.

Core idea ("a store path is a little /usr"):

    /nix/store/<hash>-pkg/bin/sshd      ->  /usr/bin/sshd
    /nix/store/<hash>-pkg/etc/foo.conf  ->  /etc/foo.conf
    /nix/store/<hash>-pkg/lib/x.so      ->  /usr/lib/x.so

plus explicit equivalences that the NixOS module system knows about, e.g.

    /nix/store/<hash>-unit-sshd.service/sshd.service -> /usr/lib/systemd/system/sshd.service
    /nix/store/<hash>-sshd_config                    -> /etc/ssh/sshd_config

This needs no SELinux support in the running kernel and no privileges, so it can
run inside a Nix build.

Output: a manifest (selinux_lib.py) of every file whose label differs from
the store default, plus a summary on stdout. A file whose name has a control
character or a byte that is not UTF-8 keeps the store default: its name could
not be written as one line of the manifest.
"""

import argparse
import collections
import json
import os
import re
import stat
import sys
import time

# the shared helpers (selinux_lib.py, next to this file); no bytecode cache,
# which would be written into the tool's store path
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import selinux_lib  # noqa: E402
from selinux_lib import STORE, FileContexts, ctx_type, pname  # noqa: E402


def top_of(path):
    """/nix/store/<hash>-name[/...] -> /nix/store/<hash>-name"""
    return selinux_lib.store_top(path, STORE)


class Equivalences:
    """Explicit 'this store path is that FHS path' statements from the NixOS
    module system. Keys may be a store path or any path below one; the longest
    matching key wins.

    A statement is about content. If the path it names is, or goes through, a
    symbolic link (a package whose bin/ is assembled from links into its
    components, nixpkgs' sbin -> bin, an /etc entry pointing into a package), it
    also holds for what the link resolves to."""

    def __init__(self, pairs):
        """pairs: [(path, fhs)]"""
        self.by_top = collections.defaultdict(list)
        for key, fhs in pairs:
            key = key.rstrip("/")
            if not key.startswith(STORE + "/"):
                continue
            fhs = fhs.rstrip("/") or "/"
            self.by_top[top_of(key)].append((key, fhs))
            real = os.path.realpath(key)
            if real != key and real.startswith(STORE + "/") and os.path.lexists(real):
                self.by_top[top_of(real)].append((real, fhs))
        for lst in self.by_top.values():
            lst.sort(key=lambda kv: -len(kv[0]))

    def lookup(self, top, path):
        for key, fhs in self.by_top.get(top, ()):
            if path == key:
                return fhs
            if path.startswith(key + "/"):
                return (fhs if fhs != "/" else "") + path[len(key) :]
        return None


UNIT_DIRS = (("/share/systemd/user", "/lib/systemd/user"),)

# A unit file alone at the top of its store path: what Home Manager builds for
# each user unit (<hash>-foo.service/foo.service), linked from
# ~/.config/systemd/user. Fedora labels that directory, and /usr/lib/systemd/user,
# as unit files (systemd_unit_file_t); the user manager checks a login's
# start, stop and status against the label of the file the link resolves to.
# NixOS' own units are named by the module (equivalences), which wins.
UNIT_SUFFIXES = (".service .socket .timer .target .path .mount .automount .swap .slice").split()

# A package's SysV init scripts (etc/init.d, etc/rc.d/init.d, etc/rc.d/rc*).
# NixOS never runs them (its systemd has no SysV generator, and nothing links
# them into /etc), and Fedora's packages delete them or do not ship them.
# Looked up as /etc/..., each would be initrc_exec_t or a
# <service>_initrc_exec_t, which confined domains (NetworkManager_t, dhcpc_t,
# ...) may run to enter initrc_t, which is unconfined: a way out that a Fedora
# system does not have. Looked up as /usr/share/etc/... they are plain files
# (not /usr/etc, which Fedora's file_contexts.subs_dist makes /etc).
INIT_DIRS = ("/etc/init.d", "/etc/rc.d")


def fhs_path(rel, top_is_dir, top_exec):
    """Translate a path relative to a store path root into its FHS equivalent,
    using only the generic rule "a store path is a little /usr".

    rel is "" for the store path itself, else starts with "/".
    """
    if rel == "":
        if top_is_dir:
            return "/usr"
        # A single-file store path (writeShellScript, writeText, ...). It has no
        # FHS shape; classify by the exec bit, which is the only thing we know.
        return "/usr/bin/nix-store-file" if top_exec else "/usr/share/nix-store-file"
    if any(rel == d or rel.startswith(d + "/") for d in INIT_DIRS):
        return "/usr/share" + rel
    if rel == "/etc" or rel.startswith("/etc/"):
        return rel
    if rel.count("/") == 1 and rel.endswith(tuple(UNIT_SUFFIXES)):
        return "/usr/lib/systemd/user" + rel
    # systemd also looks for user units in $XDG_DATA_DIRS/systemd/user, and
    # some packages install theirs there (GNOME's); a distribution installs
    # them in /usr/lib/systemd/user, which is what its file contexts name
    for share, lib in UNIT_DIRS:
        if rel == share or rel.startswith(share + "/"):
            return "/usr" + lib + rel[len(share) :]
    return "/usr" + rel


def walk(top):
    """Yield (path, lstat) for top and everything below it, without following links."""
    st = os.lstat(top)
    yield top, st
    if not stat.S_ISDIR(st.st_mode):
        return
    stack = [top]
    while stack:
        d = stack.pop()
        try:
            it = os.scandir(d)
        except OSError as e:
            print(f"warning: cannot read {d}: {e}", file=sys.stderr)
            continue
        with it:
            for e in it:
                st = e.stat(follow_symlinks=False)
                yield e.path, st
                if stat.S_ISDIR(st.st_mode):
                    stack.append(e.path)


SHELLS = {"sh", "bash", "dash"}


def unit_start_scripts(units_dir, script_fhs, programs=()):
    """Store paths that hold nothing but one shell script which a unit runs as
    ExecStart= (NixOS' own `script =` wrappers are declared by the module; this
    finds the ones a module builds by hand, e.g. with writeShellScript). Such a
    script is labelled as the module labels a unit's script: [script,
    script_fhs], the shell. Not for the units in `programs`, whose script is a
    program (the module's programScripts, and units that run as a login user)."""
    found = {}
    for name in sorted(os.listdir(units_dir)):
        path = os.path.join(units_dir, name)
        if not name.endswith(".service") or not os.path.isfile(path) or name in programs:
            continue
        with open(path, errors="replace") as f:
            for line in f:
                m = re.match(r"\s*ExecStart\s*=(.*)", line)
                prog = selinux_lib.exec_program(m.group(1))[0] if m else None
                if not prog or not prog.startswith("/"):
                    continue
                prog = os.path.realpath(prog)
                if not prog.startswith(STORE + "/") or not os.path.isfile(prog):
                    continue
                top = top_of(prog)
                files = (
                    [os.path.join(d, f) for d, _, fs in os.walk(top) for f in fs]
                    if os.path.isdir(top)
                    else [top]
                )
                if files != [prog]:
                    continue
                with open(prog, "rb") as s:
                    head = s.readline(256)
                words = head[2:].split() if head.startswith(b"#!") else []
                if words and os.path.basename(words[0].decode(errors="replace")) in SHELLS:
                    found[prog] = script_fhs
    return sorted(found.items())


ASSIGNMENT = re.compile(r"\s*(export\s+)?[A-Za-z_][A-Za-z0-9_]*=")
NO_COMMAND = re.compile(r"\s*(#.*)?$|\s*(set|unset|shift)(\s|$)")
EXEC = re.compile(r"""\s*exec\s+(?:-a\s+\S+\s+)?["']?(/[^"'\s]+)["']?(\s|$)""")


def launcher_target(path, st):
    """If `path` is a shell script that does nothing but set variables and exec
    one absolute path (nixpkgs' wrapper scripts: makeWrapper, writeShellScript
    in front of a setuid wrapper), that path; otherwise None."""
    if not stat.S_ISREG(st.st_mode) or not st.st_mode & 0o111 or st.st_size > 4096:
        return None
    try:
        with open(path, "rb") as f:
            data = f.read(4097)
    except OSError:
        return None  # skip-ok: unreadable: not a wrapper script, labelled as a file
    if not data.startswith(b"#!"):
        return None
    lines = data.decode(errors="replace").splitlines()
    words = lines[0][2:].split()
    if not words or os.path.basename(words[0]) not in SHELLS:
        return None
    target = None
    for line in lines[1:]:
        if NO_COMMAND.match(line) or ASSIGNMENT.match(line):
            continue
        m = EXEC.match(line)
        if m is None or target is not None:
            return None
        target = m.group(1)
    return target


# Programs whose upstream type carries privilege: running under it lets a
# program change passwords, mount, load policy or log anyone in. Their types are
# read off file_contexts (where upstream installs them), not written down here;
# every type with "shadow" in its name joins them.
HIGH_PRIVILEGE_PROGRAMS = (
    "passwd chpasswd chage su sudo unix_chkpwd mount umount sshd login setfiles "
    "restorecon load_policy semanage semodule useradd usermod groupadd newrole run_init"
).split()


def high_privilege_types(lab, default_type):
    """{type: [program names]} for HIGH_PRIVILEGE_PROGRAMS, looked up where
    upstream installs them"""
    found = collections.defaultdict(list)
    for name in HIGH_PRIVILEGE_PROGRAMS:
        for d in ("/usr/bin/", "/usr/sbin/"):
            t = ctx_type(lab.lookup(d + name, stat.S_IFREG))
            if t and t not in (default_type, "bin_t"):
                found[t].append(name)
                break
    return found


class Labeller:
    """The label of each store file: the decision the walk makes, apart from
    the walk (tests/compute-labels.py asks it with a fake lookup).

    lab: lookup(fhs path, mode) -> context or None (selinux_lib.FileContexts);
    equiv: Equivalences; keep: the types a regular file keeps in uniform
    mode; wrappers: {setuid wrapper: the store program it runs}."""

    def __init__(self, lab, equiv, keep, default_type, mode="uniform", wrappers=None):
        self.lab = lab
        self.equiv = equiv
        self.keep = keep
        self.mode = mode
        self.default_type = default_type
        self.default_ctx = f"system_u:object_r:{default_type}:s0"
        self.wrappers = wrappers or {}

    def decide(self, top, top_is_dir, top_exec, path, mode):
        """(context, whether libselinux had no entry, the upstream type folded
        into the default or None) for one store entry, by its path alone"""
        fhs = self.equiv.lookup(top, path)
        if fhs is None:
            fhs = fhs_path(path[len(top) :], top_is_dir, top_exec)
        if self.mode == "uniform" and not stat.S_ISREG(mode):
            # A directory or symlink in an immutable, world-readable store
            # carries no information worth a type of its own, and giving it one
            # only creates search/read denials for domains that never expected
            # to traverse that type.
            ctx = self.default_ctx
        else:
            ctx = self.lab.lookup(fhs, mode)
        unmatched = ctx is None
        if unmatched:
            ctx = self.default_ctx
        folded = None
        if self.mode == "uniform" and ctx_type(ctx) not in self.keep:
            folded = ctx_type(ctx)
            ctx = self.default_ctx
        return ctx, unmatched, folded

    def type_of(self, path):
        """The type a store file gets by decide(); None if unknown."""
        path = os.path.realpath(self.wrappers.get(path, path))
        if not path.startswith(STORE + "/"):
            return None
        top = top_of(path)
        try:
            tst, st = os.lstat(top), os.lstat(path)
        except OSError:
            return None  # skip-ok: not in the store (or collected): unknown, as documented
        ctx = self.decide(
            top, stat.S_ISDIR(tst.st_mode), bool(tst.st_mode & 0o111), path, st.st_mode
        )
        return ctx_type(ctx[0])

    def label(self, top, top_is_dir, top_exec, path, st):
        """(context, unmatched, why it was left at the default or None) of one
        store entry: decide(), then two exceptions.

        A launcher script found where upstream has a program with a domain of
        its own (nixpkgs puts one in front of a setuid wrapper, or of the real
        program) would enter that domain itself, and the program it then runs
        could not be run from within it (execute_no_trans is not granted on
        entrypoints). When the program it runs carries the same type, the
        launcher is plain store content and the domain is entered there,
        where upstream enters it ("launcher"). A launcher whose target is
        generic (makeWrapper's .foo-wrapped) keeps its type: it is then the
        only place the domain can be entered.

        A path whose name cannot be a manifest line keeps the default
        ("unsafe")."""
        ctx, unmatched, _folded = self.decide(top, top_is_dir, top_exec, path, st.st_mode)
        if ctx != self.default_ctx:
            target = launcher_target(path, st)
            if target is not None and self.type_of(target) == ctx_type(ctx):
                return self.default_ctx, unmatched, "launcher"
            if not selinux_lib.safe_path(path, STORE):
                return self.default_ctx, unmatched, "unsafe"
        return ctx, unmatched, None


def main():
    ap = argparse.ArgumentParser(
        prog="compute-labels",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("--libselinux", required=True, help="path to libselinux.so.1")
    ap.add_argument(
        "--file-contexts",
        required=True,
        help="upstream file_contexts (its .subs_dist/.subs siblings are honoured)",
    )
    ap.add_argument(
        "--store-paths",
        required=True,
        help="file with one store path per line (closureInfo's store-paths)",
    )
    ap.add_argument("--equiv", help="JSON object: store path -> FHS path it is equivalent to")
    ap.add_argument(
        "--mode",
        choices=["faithful", "uniform"],
        default="uniform",
        help="faithful: every entry gets exactly what upstream would give the FHS path. "
        "uniform: directories, symlinks and plain data get --default-type, and a "
        "regular file keeps its upstream type only if that type is in --keep-types",
    )
    ap.add_argument("--default-type", default="bin_t")
    ap.add_argument(
        "--keep-types",
        help="file with one type per line: the types that have a functional role "
        "(entrypoints, unit files, kernel modules), used by uniform mode",
    )
    ap.add_argument(
        "--manifest-tsv", help="write manifest of non-default labels here (context<TAB>path)"
    )
    ap.add_argument("--stats", help="also write the summary to this file")
    ap.add_argument(
        "--collisions",
        help="write the store files that got a high-privilege type by their name here "
        "(type, pname, COLLISION if packages of different names got it, path)",
    )
    ap.add_argument(
        "--units",
        help="system units directory: single-script ExecStart= programs are labelled as "
        "--unit-script-fhs",
    )
    ap.add_argument(
        "--unit-script-fhs",
        default="/usr/bin/bash",
        help="the FHS path a unit's shell script is labelled as (the shell)",
    )
    ap.add_argument(
        "--program-unit",
        action="append",
        default=[],
        help="a unit (name.service) whose ExecStart= script is a program, not an init script",
    )
    ap.add_argument(
        "--wrappers",
        help="JSON object: setuid wrapper path (/run/wrappers/bin/x) -> the store "
        "program it runs, so that a launcher script's target can be resolved",
    )
    args = ap.parse_args()

    lab = FileContexts(args.libselinux, args.file_contexts)
    out = []  # the summary
    pairs = json.load(open(args.equiv)) if args.equiv else []
    pairs = list(pairs.items()) if isinstance(pairs, dict) else list(pairs)
    if args.units:
        extra = unit_start_scripts(args.units, args.unit_script_fhs, set(args.program_unit))
        out.append(f"unit start scripts labelled as the shell: {len(extra)}")
        pairs += extra
    equiv = Equivalences(pairs)
    keep = set()
    if args.keep_types:
        keep = {t.strip() for t in open(args.keep_types) if t.strip() and not t.startswith("#")}
    elif args.mode == "uniform":
        sys.exit("uniform mode needs --keep-types")
    wrappers = json.load(open(args.wrappers)) if args.wrappers else {}
    labeller = Labeller(lab, equiv, keep, args.default_type, args.mode, wrappers)
    default_ctx = labeller.default_ctx

    paths = [p.strip() for p in open(args.store_paths) if p.strip()]
    t0 = time.time()

    types = set()
    special = []  # (path, ctx)
    nolabel = nfiles = launchers = 0
    unsafe = []  # paths left at the default: their names cannot be manifest lines
    high = high_privilege_types(lab, args.default_type)
    named_high = []  # (type, pname, path)

    for top in paths:
        try:
            tst = os.lstat(top)
        except FileNotFoundError:
            print(f"warning: {top} missing", file=sys.stderr)
            continue
        top_is_dir = stat.S_ISDIR(tst.st_mode)
        top_exec = bool(tst.st_mode & 0o111)
        for path, st in walk(top):
            nfiles += 1
            ctx, unmatched, why = labeller.label(top, top_is_dir, top_exec, path, st)
            nolabel += unmatched
            launchers += why == "launcher"
            if why == "unsafe":
                unsafe.append(path)
            t = ctx_type(ctx)
            if (t in high or "shadow" in t) and equiv.lookup(top, path) is None:
                # no module said what this file is: the type came from its name
                named_high.append((t, pname(top), path))
            types.add(t)
            if ctx != default_ctx:
                special.append((path, ctx))

    dt = time.time() - t0
    out.append(
        f"mode={args.mode} default={args.default_type} store_paths={len(paths)} entries={nfiles} "
        f"time={dt:.1f}s lookups_cached={len(lab.cache)}"
    )
    out.append(f"entries with no fc match (got default): {nolabel}")
    out.append(f"launcher scripts left to their target's transition: {launchers}")
    out.append(f"names that cannot be manifest lines (left at the default): {len(unsafe)}")
    for path in unsafe[:20]:
        print(f"warning: left at the default, name not writable: {path!r}", file=sys.stderr)
    out.append(
        f"entries needing a non-default label: {len(special)} "
        f"({100.0 * len(special) / max(nfiles, 1):.2f}%)"
    )
    out.append(f"distinct types: {len(types)}")

    # A report, not a gate: a second package that ships a program of the same
    # name (a fake passwd, a mount from another suite) gets the same privilege.
    pnames = collections.defaultdict(set)
    for t, pn, _path in named_high:
        pnames[t].add(pn)
    clashing = sorted(t for t, s in pnames.items() if len(s) > 1)
    out.append(
        f"high-privilege types given by name: {len(named_high)} entries, "
        f"{len(clashing)} given to packages of different names"
    )
    for t in clashing:
        out.append(f"   {t}: {' '.join(sorted(pnames[t]))}")
    text = "".join(x + "\n" for x in out)
    sys.stdout.write(text)
    if args.stats:
        with open(args.stats, "w") as f:
            f.write(text)
    if args.collisions:
        with open(args.collisions, "w", encoding="utf-8", errors="surrogateescape") as f:
            f.write("# type\tpname\tcollision\tpath\n")
            f.write(
                "# types: "
                + " ".join(f"{t}({','.join(n)})" for t, n in sorted(high.items()))
                + " and every *shadow* type\n"
            )
            for t, pn, path in sorted(named_high):
                flag = "COLLISION" if len(pnames[t]) > 1 else "-"
                f.write(f"{t}\t{pn}\t{flag}\t{path}\n")

    if args.manifest_tsv:
        with open(args.manifest_tsv, "w", encoding="utf-8", errors="surrogateescape") as f:
            for path, ctx in sorted(special):
                f.write(selinux_lib.manifest_line(ctx, path, STORE))


if __name__ == "__main__":
    main()
