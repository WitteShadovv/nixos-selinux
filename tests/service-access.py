#!/usr/bin/env python3
"""May each service use the directories and files that it has on NixOS?

usage: service-access.py REPORT.json ETC POLICY FILE_CONTEXTS LIBSELINUX [KNOWN]

Fedora's policy gives a service what it needs under the names Fedora has. Where
nixpkgs has another name, the service is refused, and mostly fails to start.
This asks the policy, for every service that the domain prediction
(tools/predict-domains.py) puts in a confining domain:

  own    RuntimeDirectory=, StateDirectory=, CacheDirectory=, LogsDirectory=:
         may it create files there, and write those that a relabel has labelled?
         If the policy has a type for it, may the service at least read it?
  path   what the unit, its scripts and the configuration written for it name
         in /var, /run, /srv or a place of its own: if the policy has no type
         for it, may the service create it?
  setup  what a script sets up there before the start: may the service read it?
  link   what a script of the unit writes as root, by a name that the module
         looks up as another one (file_contexts.subs): is the service unable to
         put a link there? The script would follow it to any file.

Only what NixOS writes counts. A package's own unit file says the same on
Fedora. Nothing is started, so this does not see what only the program knows:
its sockets, its ports and paths built into it. The VM test service-paths does.
KNOWN lists what is fine as it is, one per line: `kind unit path  # why`. A line
whose check passes now fails too.
"""

import collections
import importlib.util
import json
import os
import re
import sys

OWN = {
    "RuntimeDirectory": "/run",
    "StateDirectory": "/var/lib",
    "CacheDirectory": "/var/cache",
    "LogsDirectory": "/var/log",
}
YES = ("yes", "true", "1", "on")
NAMES = ("Environment", "EnvironmentFile", "PIDFile", "WorkingDirectory", "ReadWritePaths")
DIR, FILE = 0o040000, 0o100000
# What says nothing about a service: the types of the places themselves
GENERIC = set(
    "var_t var_lib_t var_log_t var_run_t var_spool_t var_lock_t system_db_t default_t root_t"
    " init_var_run_t init_var_lib_t usr_t".split()
)
# Places of the system, not of a service
SYSTEM = re.compile(
    r"/(nix|etc|bin|usr|lib|lib64|dev|proc|sys|boot|root|home|tmp|opt|build|homeless-shelter)(/|$)"
    r"|/(run|var|srv|var/(lib|log|cache|spool|run|lock|db)|run/(lock|log|nscd)|(var|run)/lock/subsys)$"
    r"|/(var/empty|var/tmp|run/(wrappers|current-system|booted-system|systemd|dbus|keys|user|opengl-driver))(/|$)"
    # (names of D-Bus objects)
    r"|/(org|com|net|io)/"
)
PLACE = re.compile(r"/(var|run|srv)/")
PATH = re.compile(r"(?<![\w./@%*?\]}<>:-])(/[a-z][\w.@+-]+(?:/[\w.@+-]+)*)")
# What writes to a file, or changes its mode or owner, through a link in its
# place. Not what replaces the link or fails: install, mkdir, rm.
FOLLOWS = re.compile(
    r""">\s*["']?/(?!dev/)|(^|[/\s;&|(+!-])(touch|chmod|chown|chgrp|tee|truncate|cp|dd)\s"""
)
STORE_REF = re.compile(r"/nix/store/[0-9a-z]{32}-[A-Za-z0-9+._?=-]+(?:/[A-Za-z0-9+._@=,:-]+)*")


def module(name):
    path = os.path.join(os.environ.get("TOOLS", "tools"), name)
    spec = importlib.util.spec_from_file_location(name.replace("-", "_").removesuffix(".py"), path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


pd = module("predict-domains.py")


class Rules:
    """Which domain may do what, with the policy's booleans as they are"""

    names = pd.Policy.names

    def __init__(self, path):
        import setools

        self.p = setools.SELinuxPolicy(path)
        # One pass over the policy, by class and by source and target as
        # written, a type or an attribute (see Policy in predict-domains.py).
        self.allow = collections.defaultdict(set)
        self.trans = collections.defaultdict(dict)
        self._names = {}
        for r in setools.TERuleQuery(
            self.p,
            ruletype=["allow", "type_transition"],
            tclass=["dir", "file", "sock_file", "lnk_file"],
        ).results():
            try:
                if r.conditional.evaluate() != r.conditional_block:
                    continue
            except AttributeError:
                pass  # not conditional
            key = str(r.tclass), str(r.source), str(r.target)
            if str(r.ruletype) == "allow":
                self.allow[key] |= r.perms
            else:
                try:
                    name = r.filename
                except (AttributeError, setools.exception.TERuleNoFilename):
                    name = None
                self.trans[key][name] = str(r.default)

    def pairs(self, source, target):
        return ((s, t) for s in self.names(source) for t in self.names(target))

    def may(self, source, target, tclass, *perms):
        rules = (self.allow.get((tclass, *pair), ()) for pair in self.pairs(source, target))
        return set(perms) <= set().union(*rules)

    def creates(self, domain, parent, tclass, name=None):
        """May `domain` create `name` in a directory labelled `parent`, and use it?"""
        rules = [self.trans.get((tclass, *pair), {}) for pair in self.pairs(domain, parent)]
        t = next((r[n] for n in (name, None) for r in rules if n in r), parent)
        return self.may(domain, parent, "dir", "search", "write", "add_name") and any(
            self.may(domain, t, tclass, "create", p) for p in ("write", "append")
        )

    def links(self, domain, parent):
        """May `domain` put a link, of any type, in the place of something there?"""
        names = self.names(domain)
        return self.may(domain, parent, "dir", "write", "add_name", "remove_name") and any(
            tclass == "lnk_file" and source in names and "create" in perms
            for (tclass, source, _), perms in self.allow.items()
        )


class Units:
    """What NixOS wrote in the units of a system, read through predict-domains.py"""

    def __init__(self, etc):
        self.etc, self.dir = etc, os.path.join(etc, "systemd/system")

    def settings(self, unit):
        """[(key, value)] of the unit's files, with the specifiers of its name"""
        found = pd.load(self.dir, unit)
        for fn in found[1] if found else ():
            if "-unit-" not in os.path.realpath(fn).split("/")[3]:
                continue
            with open(fn, errors="replace") as f:
                for line in pd.joined(f):
                    m = re.match(r"\s*(\w+)\s*=\s*(.*)", line)
                    if m:
                        value = pd.substitute(m.group(2).strip(), pd.specifiers(unit))
                        yield m.group(1), value.replace("%t", "/run").replace("%S", "/var/lib")

    def own(self, unit):
        """{path: its name for the service} of the directories systemd makes for
        it. With DynamicUser= the second is a link to the first."""
        found, dynamic = {k: [] for k in OWN}, False
        for key, value in self.settings(unit):
            if key == "DynamicUser":
                dynamic = value.lower() in YES
            elif key in OWN:
                # an empty value starts the list again
                found[key] = [*found[key], *value.split()] if value else []
        own = {}
        for key, entries in found.items():
            for entry in entries:
                name = entry.partition(":")[0]
                private = "/private" if dynamic and key != "RuntimeDirectory" else ""
                own[f"{OWN[key]}{private}/{name}"] = f"{OWN[key]}/{name}"
        return own

    def text(self, ref):
        """The text of a file that was written for this system: alone in its
        store path, or a unit's script; not what a package ships"""
        if ref.startswith("/etc/"):
            ref = os.path.join(self.etc, ref[len("/etc/") :])
        real = os.path.realpath(ref)
        if not real.startswith("/nix/store/") or (
            real.count("/") > 3 and "-unit-script-" not in real
        ):
            return ""
        try:
            if os.path.getsize(real) > 1 << 19:
                return ""
            with open(real, "rb") as f:
                data = f.read()
        except OSError:
            return ""  # skip-ok: a directory, or not there: nothing to read
        return "" if b"\0" in data else data.decode(errors="replace")

    def written(self, unit):
        """The paths that root writes by name in the unit's commands and scripts"""
        settings = list(self.settings(unit))
        last = dict(settings)
        root = last.get("User") in (None, "", "0", "root")
        root = root and last.get("DynamicUser", "").lower() not in YES
        for key, value in settings:
            if key.startswith("Exec") and (root or re.match(r"[-@:|]*[+!]", value)):
                for text in (value, *map(self.text, STORE_REF.findall(value))):
                    for line in text.split("\n"):
                        line = re.sub(STORE_REF, lambda m: os.path.basename(m[0]), line)
                        if FOLLOWS.search(line):
                            yield from PATH.findall(line)

    def named(self, unit):
        """{path: whether something sets it up before the start} of what the unit,
        its scripts and its configuration name"""
        found = {}

        def look(text, setup, depth, seen, commands=True):
            text = "\n".join(x for x in text.split("\n") if not re.match(r"\s*[#;]", x))
            for m in PATH.finditer(re.sub(STORE_REF, " ", text)):
                path = os.path.normpath(m.group(1)).replace("/var/run/", "/run/")
                # (in a configuration file /static may well be part of a URL)
                if not SYSTEM.match(path) and (commands or PLACE.match(path)):
                    found[path] = found.get(path, False) or setup
            if depth:
                refs = STORE_REF.findall(text) + re.findall(r"/etc/[\w./@+-]+", text)
                for ref in sorted({*refs} - seen):
                    seen.add(ref)
                    look(self.text(ref), setup, depth - 1, seen, "-unit-script-" in ref)

        for key, value in self.settings(unit):
            if key.startswith("Exec") or key in NAMES:
                look(value, key in ("ExecStartPre", "ExecCondition"), 2, set())
        for path, link in self.own(unit).items():
            for p in [p for p in found if p != path and (p + "/").startswith(link + "/")]:
                found[path + p[len(link) :]] = found.pop(p)
        return found


def main():
    report, etc, policy, contexts, libselinux, *rest = sys.argv[1:]
    known = {}
    for line in open(rest[0]) if rest else ():
        if what := line.partition("#")[0].split():
            known[tuple(what)] = False
    fc = pd.selinux_lib.FileContexts(libselinux, contexts)
    rules = Rules(policy)
    units = Units(etc)
    with open(contexts + ".subs") as f:
        aliases = tuple(line.split()[0] + "/" for line in f if line.strip())
    open_domains = pd.UNCONFINED | {"unresolved", "init_t", "kernel_t"}
    open_domains |= {str(t) for t in rules.p.types() if t.ispermissive}
    with open(report) as f:
        domains = {u: r["domain"] for u, r in sorted(json.load(f).items())}
    domains = {u: d for u, d in domains.items() if d not in open_domains}
    done, bad, passed = collections.Counter(), [], set()

    def label(path, mode=DIR):
        ctx = fc.lookup(path, mode)
        # (<<none>>: a relabel leaves it with what it was created with)
        parent = os.path.dirname(path)
        return pd.ctx_type(ctx) if ctx else "default_t" if parent == path else label(parent)

    def check(kind, unit, path, fine, why):
        done[kind] += 1
        if fine:
            passed.add((kind, unit, path))
        elif (kind, unit, path) in known:
            known[kind, unit, path] = True
        else:
            bad.append(f"{kind} {unit} {path}  # {domains[unit]} may {why} ({label(path)})")

    def writes(domain, path):
        """whether `domain` may use files in the directory, new and relabelled ones"""
        f = label(path + "/x", FILE)
        old = any(rules.may(domain, f, "file", "open", p) for p in ("write", "append"))
        return rules.creates(domain, label(path), "file") and (old or path.startswith("/run/"))

    def usable(domain, path):
        """whether `domain` may create the path, as a directory's file or in its directory"""
        parent, base = label(os.path.dirname(path)), os.path.basename(path)
        return writes(domain, path) or any(
            rules.creates(domain, parent, c, base) for c in ("file", "sock_file", "dir")
        )

    def readable(domain, path, directory):
        """whether `domain` may enter the directory and read the path in it"""
        d = label(path)
        return rules.may(domain, label(directory), "dir", "search") and (
            rules.may(domain, label(path, FILE), "file", "open", "read")
            or (d not in GENERIC and rules.may(domain, d, "dir", "open", "read"))
        )

    for unit, domain in domains.items():
        own = units.own(unit)
        for path in own:
            fine = writes(domain, path) or (
                label(path) not in GENERIC and readable(domain, path, path)
            )
            check("own", unit, path, fine, "not use it")
        for path, setup in sorted(units.named(unit).items()):
            if any((o + "/").startswith(path + "/") for o in own):
                continue
            if label(path) in GENERIC:
                check("path", unit, path, usable(domain, path), "not write it")
            if setup:
                fine = readable(domain, path, os.path.dirname(path))
                check("setup", unit, path, fine, "not read it")
        for path in sorted({*units.written(unit)}):
            up = os.path.dirname(path)
            # (the directory itself too, where that is an alias)
            if (path + "/").startswith(aliases):
                swaps = any(rules.links(domain, label(d)) for d in (up, os.path.dirname(up)))
                check("link", unit, path, not swaps, "put a link there")

    for key, used in known.items():
        # (not one about what this nixpkgs does not have)
        if not used and key in passed:
            bad.append(f"{' '.join(key)}: listed as known, but nothing is refused there now")
    print("\n".join(bad))
    print(
        f"{len(domains)} services in a domain of their own, checked: "
        + ", ".join(f"{n} {k}" for k, n in sorted(done.items())),
        file=sys.stderr,
    )
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
