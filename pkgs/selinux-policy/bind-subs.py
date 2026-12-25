"""Aliases for bind mounts, as lines of file_contexts.subs.

Usage: bind-subs.py FILE_CONTEXTS BINDS NOT_AT

BINDS is a JSON list of [source, mount point]. All paths of a bind mount show
the same files, so a lookup by any of them must give the same label. This prints
"<path> <the path it is labelled as>" for every path but the one the policy
knows best: the mount point of a persisted directory (/persist/home -> /home),
the source of a standard directory shown a second time somewhere else
(/export/home -> /home).

file_contexts.subs beside FILE_CONTEXTS holds the aliases that are there already
(pathAliases, and those the policy build derives). They win: they are followed,
and none is replaced.

file_contexts.subs cannot name a path with a blank in it. The mount points with
one whose files are labelled as another path go to NOT_AT, a JSON list, so that
relabel.py labels those files at the other path.
"""

import json
import os
import re
import subprocess
import sys

# Types that say nothing about what a directory holds (None: no label) ...
UNKNOWN = {None, "default_t", "root_t", "usr_t", "var_t", "mnt_t", "tmp_t"}
# ... and those that only say which part of the system it belongs to
GENERIC = {
    "etc_t",
    "etc_runtime_t",
    "var_cache_t",
    "var_lib_t",
    "var_lock_t",
    "var_log_t",
    "var_run_t",
    "var_spool_t",
}
HOME = "user_home_dir_t"
# what file_contexts.subs cannot hold (`*` is a wildcard to newer versions of
# libselinux)
UNNAMEABLE = re.compile(r"[\s*]")


def under(path, top):
    return path == top or path.startswith(top + "/")


def sibling(path):
    """a path next to it that no policy names"""
    return os.path.join(os.path.dirname(path), "no0such0name")


def nameable(path):
    """path as file_contexts.subs can have it on the right"""
    return UNNAMEABLE.sub("_", path)


class Policy:
    """What the file contexts say of paths. A path is looked up as a directory
    and as a file: whether a bind mount shows one or the other is not known
    here."""

    def __init__(self, file_contexts):
        self.file_contexts = file_contexts
        self.specs = []
        for name in (file_contexts, file_contexts + ".homedirs", file_contexts + ".local"):
            if os.path.exists(name):
                with open(name) as f:
                    self.specs += [line for line in f if line.startswith("/")]
        self.found = {}

    def look_up(self, paths):
        """Look up paths, in one go: each matchpathcon loads the policy's
        file contexts."""
        paths = [p for p in dict.fromkeys(paths) if p not in self.found]
        if not paths:
            return
        types = []
        for mode in ("dir", "file"):
            out = subprocess.run(
                ["matchpathcon", "-n", "-m", mode, "-f", self.file_contexts, *paths],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.splitlines()
            types.append([(line.split(":") + [None] * 3)[2] for line in out])
        self.found.update(zip(paths, zip(*types, strict=True), strict=True))

    def types(self, path):
        self.look_up([path])
        return self.found[path]

    def level(self, path):
        """0: the policy does not know it, 1: which part of the system it is in,
        2: what it holds"""
        directory, file = self.types(path)
        # (a type for just any file there says nothing of this one)
        types = {directory, file if file != self.types(sibling(path))[1] else directory}
        return max(0 if t in UNKNOWN else 1 if t in GENERIC else 2 for t in types)

    def names_below(self, path):
        """whether the policy names something below it"""
        prefix = re.sub(r"([.^$*+?()[\]{}|\\])", r"\\\1", path) + "/"
        return any(spec.startswith(prefix) for spec in self.specs)

    def stands_out(self, path):
        """whether the policy means this path, not all paths next to it"""
        types = self.types(path)
        return HOME in types or types != self.types(sibling(path)) or self.names_below(path)

    def rank(self, path):
        return self.stands_out(path), self.level(path), self.names_below(path)


class Binds:
    def __init__(self, binds):
        self.source = {target: source for source, target in binds}
        # The mounts that hide their own source (/home/disk/home at /home): there
        # only the two paths themselves are names of the same directory. Names
        # found below them would go on for ever.
        self.hiding = {t for t in self.source if self.hides_source(t)}

    def holding(self, path):
        """the mount point path is below, or is, or None"""
        return max((t for t in self.source if under(path, t)), key=len, default=None)

    def hides_source(self, target):
        source = self.source[target]
        for _ in self.source:
            at = self.holding(source)
            if at is None:
                return False
            if at == target:
                return True
            source = self.source[at] + source[len(at) :]
        return True

    def names(self, path):
        """All paths that show what is at path, itself first. A bind mount shows
        its source, but not what is mounted below that."""
        found = [path]
        for name in found:
            at = self.holding(name)
            for target, source in self.source.items():
                if target in self.hiding:
                    other = {source: target, target: source}.get(name)
                elif target == at:
                    other = source + name[len(target) :]
                    if self.holding(other) != self.holding(source):
                        other = None
                elif under(name, source) and self.holding(source) == at:
                    other = target + name[len(source) :]
                    if self.holding(other) != target:
                        other = None
                else:
                    other = None
                if other is not None and other not in found:
                    found.append(other)
        return found


def best(names, binds, policy):
    """The one of names whose labels their files get. None if the policy knows
    several mount points equally well."""
    # not <prefix><name>, a persisted directory or a view of a standard one (an
    # export, a chroot)
    names = [
        path
        for path in names
        if not any(
            path != n and path.endswith(n) and (policy.stands_out(n) or policy.level(n) > 0)
            for n in names
        )
    ]
    top = max(map(policy.rank, names))
    names = [n for n in names if policy.rank(n) == top]
    # equally good: the mount point, where the files are used, and of a mount
    # made from another one the first
    targets = [n for n in names if n in binds.source]
    names = [n for n in targets if binds.source[n] not in targets] or names
    return names[0] if len(names) == 1 else None


def follow(path, aliases):
    """path as libselinux looks it up: the deepest alias, once"""
    alias = max((a for a in aliases if under(path, a)), key=len, default=None)
    if alias is None:
        return path
    return aliases[alias].rstrip("/") + path[len(alias) :] or "/"


def bind_aliases(binds, declared, policy):
    """({path: the path it is labelled as}, [mount points not to label at]) for
    binds, [(source, mount point)]. declared: {path: path}."""
    mounts = Binds(binds)
    paths = sorted({p for b in binds for p in b}, key=lambda p: (len(p), p))
    classes, seen = [], set()
    # (an alias inside a mount, /var/lib/cups with all of /var persisted, is
    # one for every path of that directory)
    for path in [*paths, *sorted(declared)]:
        if path not in seen:
            classes.append(mounts.names(path))
            seen.update(classes[-1])
    policy.look_up(f(p) for c in classes for p in c for f in (str, sibling, nameable))

    wanted = {}
    for names in classes:
        own = [n for n in names if n in declared]
        name = own[0] if own else best(names, mounts, policy)
        if name is not None:
            wanted |= dict.fromkeys(names, follow(name, declared))

    found, not_at = {}, []
    for name, original in wanted.items():
        above = declared | {n: o for n, o in wanted.items() if n != o and n != name}
        if name in declared:
            continue
        # no line for what an alias above it says already, unless it is a
        # mount's own path
        if follow(name, above) == original and (name == original or name not in paths):
            continue
        stand_in = nameable(original)
        if not UNNAMEABLE.search(name) and policy.types(stand_in) == policy.types(original):
            found[name] = stand_in
        elif name in mounts.source and name != original:
            not_at.append(name)
    return found, not_at


def main():
    file_contexts, binds_file, not_at_file = sys.argv[1:]
    with open(file_contexts + ".subs") as f:
        lines = [line.split() for line in f]
    declared = {f[0]: f[1] for f in lines if len(f) >= 2}
    with open(binds_file) as f:
        binds = [tuple(b) for b in json.load(f)]
    found, not_at = bind_aliases(binds, declared, Policy(file_contexts))
    for path, original in sorted(found.items()):
        print(path, original)
    with open(not_at_file, "w") as f:
        json.dump(sorted(not_at), f)


if __name__ == "__main__":
    main()
