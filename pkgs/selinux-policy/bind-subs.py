"""Aliases for bind mounts, as lines of file_contexts.subs.

Usage: bind-subs.py FILE_CONTEXTS MOUNTS NOT_AT

MOUNTS is JSON: {"binds": [[source, mount point, with the mounts below it]],
"homes": [the declared users' home directories]}. All paths of a bind mount
show the same files, so a lookup by any of them must give the same label. This
prints "<path> <the path it is labelled as>" for every path but one:
- the home, where users' homes are shown (/export/home -> /home, whatever the
  policy says of the other place), so that no service reads them;
- else the path the policy knows best: the mount point of a persisted directory
  (/persist/var/log -> /var/log), the source of a standard directory shown a
  second time (/srv/logs -> /var/log).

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
HOME_ROOT = "home_root_t"
# what file_contexts.subs cannot hold (`*` is a wildcard to newer versions of
# libselinux)
UNNAMEABLE = re.compile(r"[\s*]")


def under(path, top):
    return path == top or path.startswith(top + "/")


def sibling(path):
    """a path next to it that no policy names"""
    return os.path.join(os.path.dirname(path), "no0such0name")


def upwards(path):
    """path and the directories above it, but /"""
    parts = path.split("/")[1:]
    return ["/" + "/".join(parts[:n]) for n in range(len(parts), 0, -1)]


def nameable(path):
    """path as file_contexts.subs can have it on the right"""
    return UNNAMEABLE.sub("_", path)


class Policy:
    """What the file contexts say of paths. A path is looked up as a directory
    and as a file: whether a bind mount shows one or the other is not known
    here. homes: the declared home directories."""

    def __init__(self, file_contexts):
        self.file_contexts = file_contexts
        self.homes = []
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

    def holds_home(self, path):
        """whether it is a declared home or has one below it"""
        return any(under(home, path) for home in self.homes)

    def is_home(self, path):
        """whether the policy takes it for a home, or for the directory of all"""
        return path == "/root" or self.types(path)[0] in (HOME, HOME_ROOT)

    def nobodys(self, path):
        """whether it is in a home of the policy's (/home/<name>) that no
        declared user has: that of a user the configuration does not know, or
        any directory of a big disk mounted at /home"""
        return any(self.types(p)[0] == HOME for p in upwards(path)) and not any(
            under(path, home) and self.types(home)[0] != HOME_ROOT for home in self.homes
        )

    def level(self, path):
        """0: the policy does not know it, 1: which part of the system it is
        in, 2: what it holds"""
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
        return self.types(path) != self.types(sibling(path)) or self.names_below(path)


class Binds:
    def __init__(self, binds):
        self.source = {target: source for source, target, _ in binds}
        # those that show what is mounted below their source too (rbind)
        self.recursive = {target for _, target, recursive in binds if recursive}
        # The mounts that hide their own source (/home/disk/home at /home): there
        # only the two paths themselves are names of the same directory. Names
        # found below them would go on for ever.
        self.hiding = {t for t in self.source if self.hides_source(t)}

    def holding(self, path):
        """the mount point path is below, or is, or None"""
        return max((t for t in self.source if under(path, t)), key=len, default=None)

    def behind(self, name):
        """the paths name shows the files of: by way of the mount it is on, of
        the one that path is on, and so on"""
        found = []
        for _ in self.source:
            at = self.holding(name)
            if at is None:
                break
            name = self.source[at] + name[len(at) :]
            found.append(name)
        return found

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

    def through(self, name, target):
        """The path that shows what is at name by way of the mount at target,
        or None. A bind mount shows its source, but what is mounted below that
        only if it is recursive."""
        source, at = self.source[target], self.holding(name)
        if target in self.hiding:
            return {source: target, target: source}.get(name)
        if target == at:
            other = source + name[len(target) :]
            on = self.holding(other)
            return other if on == self.holding(source) or self.shows(target, on) else None
        if under(name, source) and (self.holding(source) == at or self.shows(target, at)):
            other = target + name[len(source) :]
            return other if self.holding(other) == target else None
        return None

    def shows(self, target, mount):
        """whether the mount at target shows another one that is below its
        source (never itself)"""
        return (
            target in self.recursive
            and mount is not None
            and under(mount, self.source[target])
            and not under(mount, target)
        )

    def names(self, path):
        """All paths that show what is at path, itself first."""
        found = [path]
        # by way of each mount once: two that show each other's source would
        # go on for ever
        used = {path: frozenset()}
        for name in found:
            for target in self.source:
                other = None if target in used[name] else self.through(name, target)
                if other is not None and other not in used:
                    found.append(other)
                    used[other] = used[name] | {target}
        return found


def is_view(name, binds, policy):
    """whether name is below a mount point that is labelled as a directory of
    the system mounted there (/var/lib at /home/state): only another view of
    what is in it"""
    at = binds.holding(name)
    return (
        at not in (None, name)
        and not policy.holds_home(at)
        and not policy.stands_out(at)
        and any(policy.stands_out(p) for p in binds.behind(at))
    )


def best(names, binds, policy):
    """The one of names whose labels their files get. None if the policy knows
    several mount points equally well."""
    names = [n for n in names if not is_view(n, binds, policy)] or names
    behind = {n: set(binds.behind(n)) for n in names}
    # users' homes are labelled as homes, whatever the policy knows the other
    # path for: a service that may read /var/ftp may not read them there
    held = {n for n in names if policy.holds_home(n)}
    if held:
        # (a home below the mount point is hidden by the mount: with /home at
        # /var/www, one in /var/www/x does not count)
        names = (
            [n for n in names if n in held and policy.is_home(n)]
            or [n for n in names if policy.is_home(n) or (n in held and not behind[n] & held)]
            or [n for n in names if n in held]
        )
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
    # What is below /home but no declared home (nobodys) can be anything: a
    # directory of the system wins (/home/log at /var/log). Not one it is
    # mounted from: with /var/lib/homes/bob at /home/bob, it is bob's home.
    system = {n for n in names if policy.level(n) > 0 and not policy.nobodys(n)}

    def rank(name):
        low = policy.nobodys(name) and system - behind[name]
        return policy.stands_out(name), 0 if low else policy.level(name), policy.names_below(name)

    top = max(map(rank, names))
    names = [n for n in names if rank(n) == top]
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


def bind_aliases(binds, declared, policy, homes=()):
    """({path: the path it is labelled as}, [mount points not to label at]) for
    binds, [(source, mount point, recursive)]. declared: {path: path}. homes:
    the declared home directories, besides /home and /root."""
    policy.homes = ["/home", "/root", *homes]
    mounts = Binds(binds)
    paths = sorted({p for b in binds for p in b[:2]}, key=lambda p: (len(p), p))
    classes, seen = [], set()
    # (an alias inside a mount, /var/lib/cups with all of /var persisted, is
    # one for every path of that directory)
    for path in [*paths, *sorted(declared)]:
        if path not in seen:
            classes.append(mounts.names(path))
            seen.update(classes[-1])
    every = [p for c in classes for p in c]
    policy.look_up(p for path in every for p in (*upwards(path), sibling(path), nameable(path)))
    policy.look_up(policy.homes)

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
    file_contexts, mounts_file, not_at_file = sys.argv[1:]
    with open(file_contexts + ".subs") as f:
        lines = [line.split() for line in f]
    declared = {f[0]: f[1] for f in lines if len(f) >= 2}
    with open(mounts_file) as f:
        mounts = json.load(f)
    found, not_at = bind_aliases(mounts["binds"], declared, Policy(file_contexts), mounts["homes"])
    for path, original in sorted(found.items()):
        print(path, original)
    with open(not_at_file, "w") as f:
        json.dump(sorted(not_at), f)


if __name__ == "__main__":
    main()
