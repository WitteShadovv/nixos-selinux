#!/usr/bin/env python3
"""selinux-why: what the system can say for certain about an SELinux denial.

Reads AVC and USER_AVC denials (default: this boot's, from
`ausearch -m avc,user_avc,selinux_err,user_selinux_err -ts boot`; --all: every
boot's; or audit records in `ausearch` output, interpreted (-i) or raw, or
audit.log lines, from files or `-` for stdin), groups identical denials with a
count, and prints for each only what it checked:

  label     for a denial on a file: the file (from the record's path=, an
            absolute name=, or the event's PATH and CWD records, accepted only
            when its inode is the one the denial names; without those, found
            by that inode on the file system of the record's dev=, and only
            under the record's name), its label, and the
            label the file contexts give it (the lookup restorecon makes,
            through libselinux). When restorecon would change the label (only
            the type counts, and a customizable type it keeps without -F),
            it says so and whether the policy allows the access to the new
            label. Store paths are labelled from the
            system's label manifest, not the file contexts: there the manifest
            is the reference, and selinux-relabel-store the fix.
  alias     for a file whose label is the one the file contexts give, but a
            generic type they give paths with no entry of their own
            (default_t, var_t, ...): up to 3 security.selinux.pathAliases lines
            that label its directory like a directory tree of the file
            contexts whose type is named after the domain and that the policy
            lets the domain use this way. One per type: a path of the same
            name (mysql), else its shortest; the type that gives the domain the
            least it did not ask for first. Logs, sockets and configuration are
            no example for a directory elsewhere.
  socket    for the socket of a service that runs unconfined: only a port helps.
  port      for name_bind or name_connect on a port no service has
            (unreserved_port_t, ...): a security.selinux.ports line for it,
            with a port type the policy lets the domain bind or connect to
            with the booleans as they are now; the type whose name shares
            most with the domain's first, up to 2 more named. Not for a
            connection that a boolean allows: the port is another program's.
  secret    for a file below /run/secrets, /run/agenix, /run/keys or
            /run/credentials: what works today, not an alias.
  booleans  which booleans, set the other way, would make the loaded policy's
            allow rules grant exactly this access (every permission of the
            denial), and their values now. A boolean is marked broad when a
            rule it turns on is for an attribute (daemon, nsswitch_domain),
            not the domain alone: it allows every domain of that attribute,
            and is named only where neither a port nor a narrower one helps.
  A relabel that is enough is the only advice. --json has everything.
  verdict   when neither a label, an alias, a port nor a boolean changes
            anything: the policy denies this on purpose, or has a gap.
  known     a denial that matches a line of known-denials.txt (next to
            this file; --known): reviewed as harmless, with the reason. The
            checks above still run (--json has them all), only the advice is
            left out.
  stopgap   last, once for all denials, unless the access is allowed now or
            would be with the right label, or the domain is already
            permissive: security.selinux.permissiveDomains for these domains
            alone, in place of the whole system permissive. Not for PID 1;
            for an administrator's login, a build and a container what lets
            one command or that kind of build or container go on instead.

selinux-why nginx: only the denials of the domain the build predicts for
nginx.service, and those of PID 1 starting its programs (for docker, podman,
libvirtd and nix-daemon also those of the containers, guests and builds, which
have domains of their own); first what the build's check found about it. A
first argument that the build's report lists as a service is that service;
every other one is a file (./nginx, too).

Each ends with the next step, and the text ends with one line that counts
the kinds of denial by what fixes them. Reading this boot's log, a status
header comes first: the mode, a relabel pending or given up, and booleans
whose value now is not the one the configuration gives, with the Nix line
that keeps it.

SELINUX_ERR and USER_SELINUX_ERR records are not denials: the policy refused
a context or a transition (an invalid context, a login mapped to a role its
SELinux user may not have, a bad SELinuxContext=, a bounded transition).
They are printed as they were logged, with a count, and not checked;
records that differ only in pid=, uid=, auid= and ses= count as one.

Not root, ausearch cannot read the audit log: it says so and exits 1, rather
than report no denials.

Nothing here is a heuristic: a line is printed only for what a lookup in the
file contexts, on the file or in the policy confirmed. Only the order of the
alias and port candidates is a guess (by their names); the policy confirms
each one. What it cannot check
(a path it cannot find, a type the loaded policy does not have) it says it
cannot check. It never suggests what this module does not support
(setsebool -P, semanage, semodule).

--report prints the same as a Markdown block for a denial report: the
NixOS version, the day of the policy, the status
header, the denials and SELinux errors, in a fence no line can close. Paths
outside /nix/store, the names of files there, this host's name and those of
its users, and every field of an SELinux error but those that say what is
wrong are left out unless --include-paths is given. The nixos-selinux
revision is not on the system (it would make every commit a new system): the
report asks for the one in flake.lock.

--service <unit> reads no audit log. It takes the unit's domain from its
running process (else the build's prediction in
/run/current-system/selinux/domains/report.json) and lists, as the booleans
are now: the port types the domain may bind, with their ports and the
security.selinux.ports line for another port; the file types it may write
with a directory the file contexts give each, and the pathAliases line that
labels a directory of yours like it; the booleans that give it more, with
the line that sets each, marked broad when the rule is for an attribute.

--json prints the same as a list of objects (an object for --service).
tests/selinux-why.py runs the analysis against fake files and a fake policy.
"""

import argparse
import collections
import glob
import itertools
import json
import os
import re
import shlex
import subprocess
import sys
import time

# the shared helpers (selinux_lib.py, next to this file); no bytecode cache,
# which would be written into the tool's store path
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import selinux_lib  # noqa: E402
from selinux_lib import (  # noqa: E402
    HEADER,
    SECONDS,
    denials,
    events,
    fields,
    quoted,
    read_below,
    shown,
)
from selinux_lib import ctx_type as type_of  # noqa: E402

MANIFEST = "/run/current-system/selinux/labels/manifest.tsv"
FINDINGS = "/run/current-system/selinux/domains/report.txt"  # predict-domains.py
UNITS = "/etc/systemd/system"
KNOWN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "known-denials.txt")
SELINUXFS = "/sys/fs/selinux"
FILE_CLASSES = {
    "file",
    "dir",
    "lnk_file",
    "chr_file",
    "blk_file",
    "sock_file",
    "fifo_file",
}
# the most directory entries the search for files by their inode reads in
# one run (Files.search): a denial about a file that is gone costs a walk of
# its whole file system
SEARCH_LIMIT = 2_000_000

AUDITD_PID = "/run/audit/auditd.pid"
VERDICT_POLICY = (
    "no label or boolean allows this; the policy denies it on purpose, or has a gap: report that"
)
# Types that say no more than where a file is: a service's data with one of
# these is in a directory the policy knows nothing of.
UNKNOWN = {"default_t", "mnt_t", "var_t", "var_lib_t", "unlabeled_t"}
# A container reaches the host's files only through volumes.
CONTAINERS = {"container_t", "container_init_t", "container_userns_t"}
# where sops-nix, agenix, NixOS and systemd put secrets: an alias is no answer
# (it would name one generation's directory, /run/secrets.d/7)
SECRETS = ("/run/secrets", "/run/agenix", "/run/keys/", "/run/credentials/")
# What runs in a domain of its own for a service: its containers, guests, builds.
# A denial of one names no service.
STARTS = {
    "container_runtime_t": ("containers", CONTAINERS),
    "virtd_t": ("guests", {"svirt_t", "svirt_tcg_t"}),
    "nix_daemon_t": ("builds", {"nix_build_t"}),
}
HOMES = {"home_root_t", "user_home_dir_t", "user_home_t"}
# Domains with a better way out than being permissive, which would be no
# confinement at all for every such login, build or container
ADMIN = "for one command: sudo -r unconfined_r -t unconfined_t <command>"
USER = (
    "this login is confined on purpose: do it as an administrator, or map that one user"
    " to another SELinux user (security.selinux.logins)"
)
INSTEAD = dict.fromkeys(("staff_t", "sysadm_t"), ADMIN) | dict.fromkeys(
    ("user_t", "guest_t", "xguest_t"), USER
)
INSTEAD |= dict.fromkeys(
    CONTAINERS, "to run this container without confinement: --security-opt label=disable"
)
INSTEAD["nix_build_t"] = (
    "a build may use the store and its build directory. A directory of Nix's sandbox-paths"
    ' (a compiler cache): security.selinux.pathAliases."<directory>" = "/nix/var/nix/builds";'
    " anything else (a GPU, NixOS tests with containers): security.selinux.nixBuildDomain = false;"
)

# the types the file contexts give paths they have no entry of their own for
GENERIC = {
    "default_t",
    "var_t",
    "var_lib_t",
    "etc_t",
    "var_run_t",
    "tmpfs_t",
    "mnt_t",
    "unlabeled_t",
}
# the types the policy gives ports no service has: only these are relabelled
GENERIC_PORTS = {
    "port_t",
    "reserved_port_t",
    "hi_reserved_port_t",
    "unreserved_port_t",
    "ephemeral_port_t",
}
# a socket class: the protocol of security.selinux.ports
PROTOCOLS = {
    "tcp_socket": "tcp",
    "udp_socket": "udp",
    "sctp_socket": "sctp",
    "dccp_socket": "dccp",
}
# what a domain may do to a file beyond reading it: the alias candidates that
# give it the least of these come first
MORE = ("write", "append", "create", "unlink", "rename", "setattr", "execute")
FILE_CONTEXTS = "/etc/selinux/{}/contexts/files/file_contexts"
CUSTOMIZABLE = "customizable_types"  # in contexts/, next to files/
# a file contexts entry for a directory and everything below it, its path
# without regular expression characters (an escaped dot and an optional suffix,
# /var/lib/mysql(-files)?, aside)
TREE = re.compile(r"((?:/(?:[A-Za-z0-9_+,@-]|\\\.)+)+)(?:\([^()]*\)\?)?\(/\.\*\)\?")
# what is below one of these is like nothing elsewhere: a directory for logs or
# sockets is no example for one with data
APART = ("/etc/", "/run/", "/var/cache/", "/var/log/")

# Directories that hold more than one service's data: no alias for these.
SHARED = {"/", "/etc", "/home", "/media", "/mnt", "/root", "/run", "/usr", "/var"} | {
    "/var/cache",
    "/var/lib",
    "/var/log",
}

# what the kernel and programs log when the policy refuses a context or a
# transition (an invalid context, a login mapped to a role its SELinux user
# may not have, a bad SELinuxContext=, a bounded transition): not denials
ERRORS = ("SELINUX_ERR", "USER_SELINUX_ERR")


def nix_string(s):
    """s as a Nix string literal; None when it holds a character a terminal
    would act on (it is shown escaped, and the line would not be the path)."""
    if not s.isprintable():
        return None
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"').replace("${", "\\${") + '"'


def safe(v):
    """v (a result) with every string passed through shown()."""
    if isinstance(v, str):
        return shown(v)
    if isinstance(v, dict):
        return {k: safe(x) for k, x in v.items()}
    if isinstance(v, list):
        return [safe(x) for x in v]
    return v


# fields that differ between records of the same error: the process and session
PER_PROCESS = re.compile(r"(?<!\S)(?:pid|uid|auid|ses)=\S+\s*")


def asked(name):
    """(unit, its predicted domain, the names PID 1 has while it starts one of
    the unit's programs, the build's findings); None: the report lists no
    such service."""
    unit = name if name.endswith(".service") else name + ".service"
    try:
        with open(FINDINGS) as f:
            report = f.read().splitlines()
    except OSError:
        return None
    domain = next((x.split("\t")[1] for x in report if x.startswith(unit + "\t")), None)
    if domain is None:
        return None
    programs = set()
    for u in {unit, re.sub("@.*", "@.service", unit)}:
        for path in glob.glob(f"{UNITS}/{u}") + glob.glob(f"{UNITS}/{u}.d/*.conf"):
            with open(path, errors="replace") as f:
                programs |= set(re.findall(r"""^Exec\w+=[-+!:@|"']*([^\s"']+)""", f.read(), re.M))
    # (15 characters, the kernel's limit)
    comms = {f"({os.path.basename(p)[:13]})" for p in programs}
    return unit, domain, comms, [x for x in report if re.match(rf"[A-Z-]+ {re.escape(unit)}: ", x)]


def part_of(s, domain):
    """s is the domain, or one named after it: sshd_session_t of sshd_t"""
    return s == domain or (s or "").startswith(stem(domain) + "_")


def of_service(d, domain, comms):
    s = type_of(d["scontext"])
    started = s in STARTS.get(domain, ("", ()))[1]
    return part_of(s, domain) or started or (s == "init_t" and d["comm"] in comms)


def selinux_errors(lines):
    """Every SELINUX_ERR and USER_SELINUX_ERR record, those that differ only in
    PER_PROCESS fields together with a count: the first record as it was
    logged, and the types it names."""
    groups = collections.OrderedDict()
    for records in events(lines):
        for rtype, line in records:
            if rtype in ERRORS:
                text = HEADER.sub("", line)
                key = PER_PROCESS.sub("", text)
                if key not in groups:
                    f = fields(text)
                    groups[key] = {
                        "source": type_of(f.get("scontext")),
                        "target": type_of(f.get("tcontext")),
                        "class": f.get("tclass"),
                        "perms": [],
                        "count": 0,
                        "last": 0,
                        "type": rtype,
                        "record": text,
                        "verdict": ["selinux-error"],
                    }
                groups[key]["count"] += 1
                at = SECONDS.search(line)
                groups[key]["last"] = max(groups[key]["last"], int(at[1]) if at else 0)
    return list(groups.values())


# --- the file a denial is about ---------------------------------------------


# Permissions on a directory that the kernel checks for an entry in it: the
# record's name= (and ino=, when the entry exists) are the entry's.
ENTRY_PERMS = {"add_name", "remove_name", "reparent"}


def resolve(d, files):
    """(path, note): the file the denial is about. A path from the record or
    its event's PATH and CWD records is taken when its inode is the one the
    record names; without those, the inode is looked for on the record's
    file system, and taken only under the record's name. path is None when
    it cannot be found; note says why."""
    if d["tclass"] not in FILE_CLASSES:
        return None, None
    entry = d["tclass"] == "dir" and bool(ENTRY_PERMS & set(d["perms"]))
    if entry and d["ino"] is None:
        # an entry that does not exist yet: only the PATH record of its
        # directory says which one
        parents = [n for n, _i, t in d["paths"] if t == "PARENT" and n.startswith("/")]
        if len(parents) == 1 and files.inode(os.path.normpath(parents[0])) is not None:
            return os.path.normpath(parents[0]), f"the directory {d['name']} was to be added to"
        return None, (
            f"the record names only the entry {d['name']} (no PATH record of its directory)"
        )
    path, note = locate(d, files)
    if path and entry:
        return os.path.dirname(path), f"the directory of {path}" + (f"; {note}" if note else "")
    return path, note


def locate(d, files):
    cands = []
    for p in (d["path"], d["name"]):
        if p and p.startswith("/"):
            cands.append(p)
    for name, _inode, _nametype in d["paths"]:
        if name.startswith("/"):
            cands.append(name)
        elif d["cwd"]:
            cands.append(os.path.join(d["cwd"], name))
    if d["name"] and not d["name"].startswith("/") and d["cwd"]:
        cands.append(os.path.join(d["cwd"], d["name"]))
    seen = []
    for p in cands:
        p = os.path.normpath(p)
        if p in seen:
            continue
        seen.append(p)
        ino = files.inode(p)
        if ino is None:
            continue
        if d["ino"] is None:
            # nothing to compare with: only a path the record states itself
            if p in (d["path"], d["name"]):
                return p, "named in the record; it has no inode number to compare"
            continue
        if str(ino) == d["ino"]:
            return p, None
    what = d["path"] or d["name"]
    if d["ino"] is None:
        return None, f"the record names no file it can be found by ({what or 'no name'})"
    # No PATH record (auditd without syscall rules writes none): look for the
    # inode on the file system the record names, and take a file only when its
    # name is the one in the record too (inode numbers are reused, and every
    # tmpfs counts its own).
    name = os.path.basename(what or "") or None
    if name is None:
        return None, f"the record names inode {d['ino']}, but no name to check it by"
    if what.startswith("/") and files.inode(os.path.normpath(what)) is not None:
        return None, f"{what} exists now, but as another file than inode {d['ino']}"
    if d["dev"] is None:
        return None, f"the record names inode {d['ino']}, but no file system"
    found = files.search(int(d["ino"]), d["dev"], name)
    if found is None:
        return None, f"no mounted file system of dev={d['dev']} found"
    hits, complete = found
    good = [p for p, ok in hits if ok]
    if len(good) == 1:
        return good[0], f"found by its inode on dev={d['dev']}"
    if len(good) > 1:
        return None, f"inode {d['ino']} named {name} is on several file systems: {', '.join(good)}"
    note = f"no file with inode {d['ino']} named {name} on dev={d['dev']}"
    if hits:
        note += f" ({', '.join(p for p, _ in hits)} has that inode, under another name)"
    if not complete:
        return None, note + f": not searched to the end (a run reads at most {SEARCH_LIMIT} files)"
    return None, note + ": it is gone, or was renamed"


def retyped(cur, want):
    """What restorecon (without -F) sets: only the type changes, to want's;
    want itself on a file with no label."""
    parts = (cur or "").split(":", 3)
    if len(parts) < 4:
        return want
    parts[2] = type_of(want)
    return ":".join(parts)


def label_facts(d, path, files, policy, values):
    """What the file contexts (or, in the store, the label manifest) say about
    the file's label."""
    cur = files.current(path)
    out = {"current": cur}
    if type_of(cur) and type_of(cur) != type_of(d["tcontext"]):
        out["changed_since"] = d["tcontext"]
    if path == "/nix/store" or not path.startswith("/nix/store/"):
        want = files.expected(path)
        out["expected"] = want
        if want and type_of(want) != type_of(cur):
            if files.customizable(type_of(cur)):
                # restorecon keeps a customizable type; -F resets it all the same
                out["relabel_to"] = want
                out["customizable"] = True
                out["fix"] = f"restorecon -F -v {quoted(path)}"
            else:
                out["relabel_to"] = retyped(cur, want)
                out["fix"] = f"restorecon -v {quoted(path)}"
    else:
        want = files.manifest(path)
        out["manifest"] = want
        if want and type_of(want) != type_of(cur):
            out["relabel_to"] = want
            out["fix"] = "selinux-relabel-store"
    new = out.get("relabel_to")
    if new and policy is not None:
        out["allowed_after"] = policy.allows(
            type_of(d["scontext"]), type_of(new), d["tclass"], d["perms"], values
        )
    return out


# --- the policy ---------------------------------------------------------------


class Rule:
    """An allow rule granting one permission: unconditional (test None), or in
    a branch of a conditional; test(values) says whether that branch is the
    one in effect under these boolean values."""

    def __init__(self, booleans=(), test=None, text="", source=None):
        self.booleans = frozenset(booleans)
        self.test = test
        self.text = text
        self.source = source

    def active(self, values):
        return self.test is None or self.test(values)


class PolicyQuery:
    """The questions this asks of a policy. Subclassed by the setools one
    below and by the fake in tests/selinux-why.py."""

    def has_type(self, name):
        raise NotImplementedError

    def permissive(self, name):
        raise NotImplementedError

    def booleans(self):
        """{name: current value}"""
        raise NotImplementedError

    def rules(self, source, target, tclass, perm):
        """[Rule] of every allow rule granting `perm`"""
        raise NotImplementedError

    def members(self, name):
        """The types of attribute `name`; None when it is not an attribute."""
        raise NotImplementedError

    def port_types(self):
        """Every type with the attribute port_type."""
        raise NotImplementedError

    def prepare(self, classes):
        """Called once with every class that will be asked about."""

    def rules_from(self, source):
        """[(target, class, perms, Rule)] of every allow rule whose source is
        `source` or an attribute it has (selinux-why --service)"""
        raise NotImplementedError

    def portcons(self):
        """[(type, protocol, low, high)] of the policy's port labels"""
        raise NotImplementedError

    def allows(self, source, target, tclass, perms, values):
        if not (self.has_type(source) and self.has_type(target)):
            return False
        return all(
            any(r.active(values) for r in self.rules(source, target, tclass, p)) for p in perms
        )


class SetoolsPolicy(PolicyQuery):
    def __init__(self, path=None, selinuxfs=SELINUXFS):
        import setools

        self.st = setools
        # no path: the policy the kernel has loaded
        try:
            self.p = setools.SELinuxPolicy(path) if path else setools.SELinuxPolicy()
        except (OSError, SyntaxError) as e:  # (its InvalidPolicy is a SyntaxError)
            why = "" if path else " (SELinux is not running: is a reboot due? See sestatus)"
            sys.exit(f"selinux-why: cannot read the policy: {e}{why}")
        self.selinuxfs = None if path else selinuxfs
        self._rules = {}
        self._index = {}  # class -> [(source, target, perms, Rule)]
        self._attrs = {}

    def has_type(self, name):
        try:
            self.p.lookup_type(name)
            return True
        except Exception:
            return False

    def permissive(self, name):
        try:
            return bool(self.p.lookup_type(name).ispermissive)
        except Exception:
            return False

    def members(self, name):
        try:
            return {str(t) for t in self.p.lookup_typeattr(name).expand()}
        except Exception:
            return None

    def port_types(self):
        return sorted(self.members("port_type") or ())

    def booleans(self):
        values = {str(b): bool(b.state) for b in self.p.bools()}
        # the kernel's current values (setsebool since the policy was loaded)
        if self.selinuxfs:
            for name in values:
                try:
                    with open(os.path.join(self.selinuxfs, "booleans", name)) as f:
                        values[name] = f.read().split()[0] == "1"
                except (OSError, IndexError):
                    pass
        return values

    def _rule(self, r):
        """The Rule of a setools allow rule"""
        try:
            cond = r.conditional
        except Exception:
            return Rule(text=str(r), source=str(r.source))
        names = [str(b) for b in cond.booleans]
        block = bool(r.conditional_block)

        def test(values):
            return bool(cond.evaluate(**{n: values[n] for n in names})) == block

        return Rule(names, test, str(r), str(r.source))

    def prepare(self, classes):
        """Index the allow rules of these classes, in one pass over the
        policy: a TERuleQuery is a pass of its own, for every question."""
        classes = set(classes) - set(self._index)
        if not classes:
            return
        for c in classes:
            self._index[c] = []
        for r in self.p.terules():
            if r.ruletype != self.st.TERuletype.allow or str(r.tclass) not in classes:
                continue
            self._index[str(r.tclass)].append(
                (str(r.source), str(r.target), frozenset(str(p) for p in r.perms), self._rule(r))
            )

    def rules_from(self, source):
        names = self._names(source)
        out = []
        for r in self.p.terules():
            if r.ruletype != self.st.TERuletype.allow or str(r.source) not in names:
                continue
            out.append(
                (str(r.target), str(r.tclass), frozenset(str(p) for p in r.perms), self._rule(r))
            )
        return out

    def portcons(self):
        return [
            (str(pc.context.type_), str(pc.protocol), pc.ports.low, pc.ports.high)
            for pc in self.p.portcons()
        ]

    def _names(self, t):
        """A type and every attribute it has: what a rule may name it by."""
        if t not in self._attrs:
            try:
                self._attrs[t] = {t} | {str(a) for a in self.p.lookup_type(t).attributes()}
            except Exception:
                self._attrs[t] = {t}
        return self._attrs[t]

    def rules(self, source, target, tclass, perm):
        key = (source, target, tclass, perm)
        if key not in self._rules:
            self.prepare([tclass])
            src, tgt = self._names(source), self._names(target)
            self._rules[key] = [
                rule
                for s, t, perms, rule in self._index[tclass]
                if perm in perms and s in src and t in tgt
            ]
        return self._rules[key]


def boolean_fixes(policy, source, target, tclass, perms, values, limit=3):
    """The smallest sets of booleans that, each set the other way, make the
    allow rules grant every permission: [{name: new value}]."""
    cands = set()
    for p in perms:
        for r in policy.rules(source, target, tclass, p):
            cands |= r.booleans
    cands = sorted(b for b in cands if b in values)
    if len(cands) > 20:
        limit = min(limit, 2)
    found = []
    for k in range(1, min(limit, len(cands)) + 1):
        for combo in itertools.combinations(cands, k):
            if any(set(f) <= set(combo) for f in found):
                continue
            trial = dict(values)
            for b in combo:
                trial[b] = not values[b]
            if policy.allows(source, target, tclass, perms, trial):
                found.append(combo)
    return [{b: not values[b] for b in combo} for combo in found]


def breadth(policy, source, target, tclass, perms, values, fix):
    """{boolean: [{"source": attribute, "domains": n}]}: the attributes the
    allow rules are for that the booleans of `fix` turn on, other than the
    domain itself."""
    trial = dict(values, **fix)
    out = {b: [] for b in fix}
    for p in perms:
        for r in policy.rules(source, target, tclass, p):
            if r.source in (None, source) or not r.active(trial) or r.active(values):
                continue
            n = policy.members(r.source)
            for b in r.booleans & set(fix):
                if n is not None and not any(x["source"] == r.source for x in out[b]):
                    out[b].append({"source": r.source, "domains": len(n)})
    return out


def stem(domain):
    return domain[:-2] if domain.endswith("_t") else domain


def common(a, b):
    return len(os.path.commonprefix([a, b]))


def port_fixes(policy, g, source, target, values, limit=3):
    """[{port, protocol, type, nix}]: a ports entry for the record's port with
    each port type the domain may bind (connect to) as the booleans are now."""
    perm = next((p for p in ("name_bind", "name_connect") if p in g["perms"]), None)
    proto = PROTOCOLS.get(g["tclass"])
    port = g["port"]
    if target not in GENERIC_PORTS or not perm or not proto or not port:
        return []
    if not re.fullmatch(r"[0-9]{1,5}", port):
        return []
    if int(port) > 65535:
        return []
    found = [
        t
        for t in policy.port_types()
        if t != target and policy.allows(source, t, g["tclass"], [perm], values)
    ]
    found.sort(key=lambda t: (-common(stem(source), t), len(t), t))
    out = []
    for t in found[:limit]:
        entry = f"port = {int(port)}; " + (f'protocol = "{proto}"; ' if proto != "tcp" else "")
        nix = f'security.selinux.ports = [ {{ {entry}type = "{t}"; }} ];'
        out.append({"port": port, "protocol": proto, "type": t, "nix": nix})
    return out


def directory(g):
    """The directory of a denial's file, or the directory it is about."""
    path = g["resolved"]
    return path if not path or g["tclass"] == "dir" else os.path.dirname(path)


def alias_fixes(g, source, target, label, files, policy, values, limit=3):
    """[{path, like, type, nix}]: a path alias for the directory of a file
    the file contexts give a generic type, to a directory tree of the file
    contexts whose type (named after the domain) the domain may use so."""
    path = g["resolved"]
    if (
        target not in GENERIC
        or not path
        or label.get("relabel_to")
        or label.get("changed_since")
        # (below /mnt/<name> and /media/<name> the file contexts give no label)
        or type_of(label.get("expected")) not in (target, None)
    ):
        return []
    where = directory(g)
    key = nix_string(where)
    names = where.split("/")

    def apart(p):
        return next((a for a in APART if p.startswith(a)), None)

    def like(p):  # /var/lib/nextcloud for /tank/nextcloud/data, else the shortest
        return os.path.basename(p) not in names, len(p), p

    entries = files.contexts()
    literal = set()
    trees = []
    for spec, kind, context in entries:
        m = TREE.fullmatch(spec)
        name = m.group(1).replace("\\.", ".") if m else spec.replace("\\.", ".")
        literal.add(name)
        if m and kind in (None, "-d") and type_of(context):
            trees.append((name, type_of(context)))
    # a directory the file contexts name (/etc, /var/lib) is not one to alias
    if key is None or where in literal | SHARED:
        return []
    # one path per type
    best = {}
    for p, t in sorted(set(trees), key=lambda x: like(x[0])):
        if t not in GENERIC and t.startswith(stem(source) + "_") and apart(p) == apart(where):
            best.setdefault(t, p)
    found = [
        t
        for t in best
        if policy.has_type(t) and policy.allows(source, t, g["tclass"], g["perms"], values)
    ]

    # the type that gives the domain the least it did not ask for first
    def more(t):
        extra = [p for p in MORE if p not in g["perms"]]
        return sum(policy.allows(source, t, g["tclass"], [p], values) for p in extra)

    found = [t for t in found if not like(best[t])[0]] or found
    found.sort(key=lambda t: (more(t), like(best[t])))
    return [
        {
            "path": where,
            "like": best[t],
            "type": t,
            "nix": f"security.selinux.pathAliases.{key} = {nix_string(best[t])};",
        }
        for t in found[:limit]
    ]


# --- the files ----------------------------------------------------------------


class Files:
    """The questions this asks of the file system and the file contexts.
    Replaced by a fake in tests/selinux-why.py."""

    mountinfo = "/proc/self/mountinfo"

    def __init__(self, libselinux="libselinux.so.1", manifest=MANIFEST, file_contexts=None):
        self.libselinux = libselinux
        self.manifest_path = manifest
        self.file_contexts = file_contexts
        self._lookup = None
        self._customizable = None
        self._contexts = None
        self._manifest = None
        self._found = {}
        self._searched = 0  # directory entries read by search(), of SEARCH_LIMIT
        self.wanted = set()  # what search() may be asked for, to look for at once

    def inode(self, path):
        try:
            return os.lstat(path).st_ino
        except OSError:
            return None

    def current(self, path):
        try:
            return os.getxattr(path, "security.selinux", follow_symlinks=False).decode().strip("\0")
        except OSError:
            return None

    def fc_path(self):
        """The file_contexts asked: --file-contexts, else that of
        SELINUXTYPE in /etc/selinux/config; None if there is none."""
        if self.file_contexts is None:
            try:
                with open("/etc/selinux/config") as f:
                    conf = dict(line.strip().split("=", 1) for line in f if "=" in line.strip())
                return FILE_CONTEXTS.format(conf.get("SELINUXTYPE", "targeted").strip())
            except (OSError, ValueError):
                return None
        return self.file_contexts

    def expected(self, path):
        """The context the file contexts give the file, for its file type:
        restorecon's lookup (file_contexts.local, .homedirs, .subs included)."""
        try:
            mode = os.lstat(path).st_mode
        except OSError:
            return None
        if self._lookup is None:
            try:
                self._lookup = selinux_lib.FileContexts(self.libselinux, self.fc_path())
            except OSError as e:
                print(f"warning: cannot look up the file contexts: {e}", file=sys.stderr)
                self._lookup = False
        return self._lookup.lookup(path, mode) if self._lookup else None

    def customizable(self, t):
        """Whether t is a customizable type (contexts/customizable_types),
        which restorecon keeps without -F."""
        if self._customizable is None:
            self._customizable = set()
            fc = self.fc_path()
            if fc:
                path = os.path.join(os.path.dirname(os.path.dirname(fc)), CUSTOMIZABLE)
                try:
                    with open(path) as f:
                        self._customizable = {x.strip() for x in f if x.strip()}
                except OSError:
                    pass
        return t in self._customizable

    def contexts(self):
        """[(regular expression, file type or None, context)]: the entries of
        the policy's file contexts."""
        if self._contexts is None:
            self._contexts = []
            path = self.fc_path()
            if path is None:
                return self._contexts
            try:
                with open(path, encoding="utf-8", errors="replace") as f:
                    for line in f:
                        parts = line.split()
                        if len(parts) in (2, 3) and not parts[0].startswith("#"):
                            kind = parts[1] if len(parts) == 3 else None
                            self._contexts.append((parts[0], kind, parts[-1]))
            except OSError:
                pass
        return self._contexts

    def manifest(self, path):
        if self._manifest is None:
            self._manifest = {}
            try:
                self._manifest, bad = selinux_lib.read_manifest(self.manifest_path)
            except OSError:
                bad = []
            for b in bad:
                print(f"warning: {b}; ignored", file=sys.stderr)
        return self._manifest.get(path)

    def mounts(self, dev):
        """The mount points of the file systems a record's dev= names: the
        kernel's name of a block device, or a file system type with no device
        (tmpfs: every tmpfs mount). One mount point per file system, the one
        that shows its root if there is one; None if dev names nothing."""
        majmin = None
        try:
            with open(f"/sys/class/block/{dev}/dev") as f:
                majmin = f.read().strip()
        except OSError:
            pass
        found = {}
        try:
            with open(
                self.mountinfo, encoding="utf-8", errors="surrogateescape", newline="\n"
            ) as f:
                mounts = selinux_lib.parse_mountinfo(f.read())
        except OSError:
            return None
        for m in mounts:
            if majmin:
                ours = m.dev == majmin or m.source == f"/dev/{dev}"
            else:
                ours = m.fstype == dev or m.source == dev
            if ours and (m.dev not in found or (m.root == "/" and found[m.dev][0] != "/")):
                found[m.dev] = (m.root, m.path)
        return [point for _root, point in found.values()] or None

    def search(self, ino, dev, name):
        """([(path, its name is `name`)], whether the search was complete): on
        every file system of `dev`, the first file with inode `ino` (the first
        under that name, if any); None if dev names no mounted file system.
        Breadth first, the store last: it is the biggest directory, and has its
        own labels anyway. All searches of a run together read about
        SEARCH_LIMIT directory entries at most."""
        if (ino, dev, name) not in self._found:
            wants = {(i, n) for i, d, n in self.wanted if d == dev} | {(ino, name)}
            points = self.mounts(dev)
            hits = None if points is None else self.walk(points, wants)
            complete = self._searched < SEARCH_LIMIT
            for i, n in wants:
                self._found[i, dev, n] = hits and (hits[i, n], complete)
        return self._found[ino, dev, name]

    def walk(self, points, wants):
        """search() for all of `wants`, (inode, name), at once: a walk of a
        whole disk takes a while, and what is gone is found by none."""
        names = collections.defaultdict(set)
        for i, n in wants:
            names[i].add(n)
        hits = {w: [] for w in wants}
        for top in points:
            try:
                st = os.lstat(top)
            except OSError:
                continue
            missing, other = set(wants), {}
            for n in names.get(st.st_ino, ()):
                hits[st.st_ino, n].append((top, os.path.basename(top) == n))
                missing.discard((st.st_ino, n))
            queue, later = collections.deque([top]), []
            while missing and (queue or later) and self._searched < SEARCH_LIMIT:
                d = queue.popleft() if queue else later.pop()
                try:
                    entries = list(os.scandir(d))
                except OSError:
                    continue
                self._searched += len(entries)
                for e in entries:
                    try:
                        i = e.inode()
                        for n in names.get(i, ()):
                            if e.name != n:
                                other.setdefault((i, n), e.path)
                            elif (i, n) in missing:
                                hits[i, n].append((e.path, True))
                                missing.discard((i, n))
                        if e.is_dir(follow_symlinks=False):
                            if e.stat(follow_symlinks=False).st_dev == st.st_dev:
                                (later if e.path == "/nix/store" else queue).append(e.path)
                    except OSError:
                        continue
            for w in missing & other.keys():
                hits[w].append((other[w], False))
        return hits


# --- denials reviewed as harmless --------------------------------------------


def read_known(path):
    """[{source, target, class, perms, fields, reason}] of known-denials.txt;
    "*" (None here) matches anything. A line it cannot read is left out, with
    a warning."""
    found = []
    try:
        with open(path, encoding="utf-8") as f:
            lines = f.read().split("\n")
    except OSError:
        return found
    for n, line in enumerate(lines, 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        spec, sep, reason = line.partition(" : ")
        words = spec.split()
        extra = dict(w.split("=", 1) for w in words[4:] if "=" in w)
        if not sep or len(words) < 4 or len(extra) != len(words) - 4:
            print(f"warning: {shown(path)}:{n}: not a known denial; ignored", file=sys.stderr)
            continue
        # the class and the permissions are always named; a comm=, name= or
        # path= only narrows a line that names both types too: a process sets
        # its own comm, so it must never be what makes a denial harmless
        if "*" in words[2:4] or (extra and "*" in words[:2]):
            print(
                f"warning: {shown(path)}:{n}: a known denial names its class and permissions,"
                " and both types when it names a field; ignored",
                file=sys.stderr,
            )
            continue
        any_ = [None if w == "*" else w for w in words[:4]]
        found.append(
            {
                "source": any_[0],
                "target": any_[1],
                "class": any_[2],
                "perms": None if any_[3] is None else set(any_[3].split(",")),
                "fields": extra,
                "reason": reason.strip(),
            }
        )
    return found


def known_reason(g, known):
    """Why the denials of group g are harmless, if a line of `known` matches
    them all: their types, class, every permission, and each field it names
    (comm= must be the command of every one)."""
    s, t = type_of(g["scontext"]), type_of(g["tcontext"])
    for e in known:
        if (
            e["source"] in (None, s)
            and e["target"] in (None, t)
            and e["class"] in (None, g["tclass"])
            and (e["perms"] is None or set(g["perms"]) <= e["perms"])
            and all(
                (g["comms"] and all(c == v for c in g["comms"])) if k == "comm" else g.get(k) == v
                for k, v in e["fields"].items()
            )
        ):
            return e["reason"]
    return None


# --- the analysis -------------------------------------------------------------


def group(found, files):
    """Identical denials (same source and target type, class, permissions and
    file) together, with a count."""
    groups = collections.OrderedDict()
    files.wanted = {
        (int(d["ino"]), d["dev"], os.path.basename(d["path"] or d["name"] or ""))
        for d in found
        if d["tclass"] in FILE_CLASSES and (d["ino"] or "").isdigit()
    }
    for d in found:
        path, note = resolve(d, files)
        ident = path or (d["name"], d["ino"], d["dev"], d["port"])
        key = (
            type_of(d["scontext"]),
            type_of(d["tcontext"]),
            d["tclass"],
            tuple(d["perms"]),
            ident,
        )
        g = groups.get(key)
        if g is None:
            g = groups[key] = dict(d, count=0, comms=[], resolved=path, path_note=note)
            g["permissive_values"] = []
        g["count"] += 1
        g["last"] = max(g.get("last") or 0, d["time"] or 0)
        if d["comm"] and d["comm"] not in g["comms"]:
            g["comms"].append(d["comm"])
        if d["permissive"] is not None and d["permissive"] not in g["permissive_values"]:
            g["permissive_values"].append(d["permissive"])
    return merge_gone(groups)


def merge_gone(groups):
    """The groups, but more than three files that cannot be found, with all
    else the same, as one: a service makes temporary files under a new name
    each, and a week of permissive mode had a page of advice for every one."""
    gone, merged = {}, set()
    for key, g in groups.items():
        if g["resolved"] is None and g["tclass"] in ("file", "dir", "lnk_file"):
            gone.setdefault((*key[:4], os.path.dirname(g["path"] or "")), []).append(g)
    for first, *others in gone.values():
        if len(others) < 3:
            continue
        names = [str(g["path"] or g["name"]) for g in (first, *others[:2])]
        first["path_note"] = f"{len(others) + 1} files, such as {', '.join(names)}"
        for g in others:
            first["count"] += g["count"]
            first["last"] = max(first["last"], g["last"])
            for k in ("comms", "permissive_values"):
                first[k] += [x for x in g[k] if x not in first[k]]
            merged.add(id(g))
    return [g for g in groups.values() if id(g) not in merged]


def foreign_categories(scontext, tcontext):
    """whether a file has categories that the source has not: each
    container has two of its own, and what `:Z` gave it has the same"""

    def categories(context):
        return set(":".join(context.split(":")[4:]).split(",")) - {""}

    return not categories(tcontext) <= categories(scontext)


def explain(g, files, policy, values):
    s, t, c, perms = type_of(g["scontext"]), type_of(g["tcontext"]), g["tclass"], g["perms"]
    r = {
        "source": s,
        "target": t,
        "class": c,
        "perms": perms,
        "count": g["count"],
        "scontext": g["scontext"],
        "tcontext": g["tcontext"],
        "comms": g["comms"],
        "permissive": g["permissive_values"] == ["1"],
        "path": g["resolved"],
        "name": g["name"] or g["path"],
        "port": g["port"],
        "last": g["last"],
        "verdict": [],
    }
    if g["path_note"]:
        r["path_note"] = g["path_note"]
    if g["resolved"]:
        r["label"] = label_facts(g, g["resolved"], files, policy, values)
        if r["label"].get("relabel_to"):
            r["verdict"].append("relabel")
    missing = [x for x in (s, t) if not policy.has_type(x)]
    if missing:
        r["missing_types"] = missing
        r["verdict"].append("unknown-type")
        return r
    if policy.permissive(s):
        r["permissive_domain"] = True
    if (
        s in CONTAINERS
        and t == "container_file_t"
        and foreign_categories(g["scontext"], g["tcontext"])
    ):
        r["verdict"].append("categories")
        return r
    if policy.allows(s, t, c, perms, values):
        r["allowed_now"] = True
        r["verdict"].append("allowed-now")
        return r
    label = r.get("label", {})
    if label.get("changed_since") and "relabel" not in r["verdict"]:
        if policy.allows(s, type_of(label["current"]), c, perms, values):
            r["verdict"].append("fixed")
            return r
    if s in ("staff_t", "user_t") and t in ("nix_var_run_t", "nix_daemon_t"):
        r["verdict"] = ["nix-daemon"]
        return r
    # (PID 1 permissive would be a system without most of SELinux)
    if s in INSTEAD:
        r["instead"] = INSTEAD[s]
    elif not (r["permissive"] or r.get("permissive_domain")) and s != "init_t":
        r["stopgap"] = f'security.selinux.permissiveDomains = [ "{s}" ];'
    fixes = boolean_fixes(policy, s, t, c, perms, values)
    if c in PROTOCOLS:
        r["ports"] = port_fixes(policy, g, s, t, values)
        if fixes and "name_connect" in perms:
            # the port of another program, which would lose its own label
            r["ports"] = []
        if r["ports"]:
            r["verdict"].append("port")
        if g["port"] and "name_bind" in perms and t not in GENERIC_PORTS:
            # another service's: relabelling it would take it from that one
            r["verdict"].append("port-owned")
    if c in FILE_CLASSES:
        r["path_aliases"] = []
        if s == "init_t" and c == "file" and "execute" in perms and t != "nix_store_t":
            if "relabel" not in r["verdict"]:
                r["verdict"].append("start")
        elif s in CONTAINERS and t in UNKNOWN | HOMES:
            r["verdict"].append("volume")
        elif s in CONTAINERS or "relabel" in r["verdict"]:
            pass
        elif c == "sock_file" and t == "var_run_t" and not fixes:
            r["verdict"].append("socket")
        elif (g["resolved"] or "").startswith(SECRETS):
            r["verdict"].append("secret")
        else:
            r["path_aliases"] = alias_fixes(g, s, t, label, files, policy, values)
            if r["path_aliases"]:
                r["verdict"].append("alias")
            elif (
                t in UNKNOWN and s != "nix_build_t" and not fixes and nix_string(directory(g) or "")
            ):
                r["verdict"].append("path")
    if c == "unix_stream_socket" and t in ("unconfined_service_t", "initrc_t") and not fixes:
        if s not in CONTAINERS:
            r["verdict"].append("socket")
    r["booleans"] = []
    for f in fixes:
        broad = breadth(policy, s, t, c, perms, values, f)
        r["booleans"].append(
            {b: {"set": v, "now": values[b], "broad": broad[b]} for b, v in f.items()}
        )
    if fixes:
        r["verdict"].append("boolean")
    if t == "nix_store_t" and "execute" in perms and not r["verdict"] and s not in CONTAINERS:
        r["verdict"].append("store")
    if not r["verdict"]:
        # a file whose label could not be checked: only the booleans are ruled out
        if c in FILE_CLASSES and not g["resolved"]:
            r["verdict"].append("no-boolean")
        else:
            r["verdict"].append("policy")
    return r


def onoff(v):
    return "on" if v else "off"


# what a person calls the object classes, and the permissions on them
KINDS = {"file": "file", "dir": "directory", "lnk_file": "link", "sock_file": "socket"} | {
    "fifo_file": "pipe",
    "chr_file": "device",
    "blk_file": "disk",
}
READ = {"read", "open", "getattr", "search", "map", "lock", "ioctl", "watch", "watch_reads"}
CHANGE = {"write", "append", "create", "unlink", "rename", "link", "setattr", "rmdir", "reparent"}
RUN = {"execute", "execute_no_trans", "entrypoint"}
WORDS = {
    "execmem": "have memory that is writable and executable (a JIT compiler asks for it)",
    "connectto": "connect to a socket of {target}",
    "send_msg": "send a D-Bus message to {target}",
}


def attempt(r):
    """What was tried, in words."""
    perms, name = set(r["perms"]), r["path"] or r["name"]
    entry = r["class"] == "dir" and perms & ENTRY_PERMS
    if r["class"] in KINDS and name and perms <= READ | CHANGE | RUN | ENTRY_PERMS:
        verb = "run" if perms & RUN else "read" if perms <= READ else "change"
        if r["class"] not in ("file", "dir", "lnk_file"):
            verb = "use"
        # (unresolved, the record names only the entry)
        of = "of " if entry and not r["path"] else ""
        return f"{verb} the {KINDS[r['class']]} {of}{name}"
    if r["port"] and r["class"] in PROTOCOLS:
        verb = "listen on" if "name_bind" in perms else "connect to"
        return f"{verb} {PROTOCOLS[r['class']]} port {r['port']}"
    if len(perms) == 1 and perms <= WORDS.keys():
        return WORDS[r["perms"][0]].format(target=r["target"])
    return f"{' '.join(r['perms'])} ({r['class']} of {r['target']})"


def render(r, first_port=True):
    """first_port: no denial before this one named a port to label"""
    r = safe(r)
    last = time.strftime("last at %Y-%m-%d %H:%M; ", time.localtime(r["last"])) if r["last"] else ""
    if r["verdict"] == ["selinux-error"]:
        return (
            f"SELinux error {r['count']}x ({r['type']}): {last}not a denial; the policy refused"
            " a context or a transition. As logged, not checked here:\n"
            f"  {r['record']}"
        )
    # ("(nginx)": systemd's child that is to become nginx)
    comms = ["systemd" if c[0] == "(" and r["source"] == "init_t" else c for c in r["comms"]]
    who = f"{', '.join(dict.fromkeys(comms))} ({r['source']})" if comms else r["source"]
    how = "logged, not refused," if r["permissive"] else "refused"
    if r.get("known"):  # (short: a healthy machine has these at every boot)
        return (
            f"{how} {r['count']}x: {who} may not {attempt(r)}\n"
            f"  {last}known and harmless, nothing to do: {r['known']}"
        )
    lines = [
        f"{how} {r['count']}x: {who} may not {attempt(r)}",
        # (for a search, and a report)
        f"  {last}denied: {r['source']} -> {r['target']} {r['class']} {{ {' '.join(r['perms'])} }}",
    ]
    if r.get("permissive_domain"):
        lines.append(
            f"  {r['source']} is a permissive domain of the policy: not refused until an update of"
            " the policy ends that (the switch says so)"
        )
    if r["class"] in FILE_CLASSES:
        if not r["path"]:
            lines.append(f"  which one is not known: {r.get('path_note', '')}")
        elif r.get("path_note") and not r["path_note"].startswith("found by its inode"):
            lines.append(f"  ({r['path_note']})")
    lab = r.get("label")
    if lab:
        cur = lab["current"] or "no label"
        want = lab.get("manifest", lab.get("expected"))
        if lab.get("changed_since"):
            lines.append(f"  label: {cur} now; it was {lab['changed_since']} at the denial")
        if lab.get("relabel_to"):
            was = type_of(lab["current"])
            why = f"wrong label: {was}", "a file that is moved keeps its old one). To correct it:"
            if was in (None, "unlabeled_t"):
                why = (
                    "no label",
                    "written by a system without SELinux, or restored or rolled back without"
                    " labels: there will be more). For all files: sudo touch"
                    " /var/lib/selinux/autorelabel, and reboot. For this one:",
                )
            lines += [
                f"  => {why[0]}, should be {type_of(lab['relabel_to'])} ({why[1]}",
                f"     sudo {lab['fix']}",
            ]
            if lab.get("allowed_after"):
                # that is all: what follows would give the domain more
                return "\n".join(lines)
            if "allowed_after" in lab:
                lines.append(f"     but {type_of(lab['relabel_to'])} is refused too:")
        elif not want and "manifest" in lab:
            lines.append(
                f"  label: {cur}; a store path the label manifest does not list (it carries"
                " the store's default label; not checked here)"
            )
        elif not want:
            lines.append(f"  label: {cur}; the file contexts give it no label")
    if r.get("missing_types"):
        lines.append(
            f"  {', '.join(r['missing_types'])}: not a type of the loaded policy;"
            " the policy was not consulted"
        )
        lines.append(
            "  => run selinux-why where it was logged, or give that system's policy (--policy)"
        )
        return "\n".join(lines)
    if "categories" in r["verdict"]:
        lines.append(
            "  => this is another container's (its categories are not those of this one). A"
            " volume that several containers use needs `:z`, not `:Z`"
        )
        lines.append("  => nothing to change now; if it comes back, report it (denial report)")
        return "\n".join(lines)
    if r.get("allowed_now"):
        lines.append(
            "  => allowed now: something changed since (a boolean, the policy). Try again. If it"
            " is refused again, report it: a constraint or an ioctl filter"
        )
        return "\n".join(lines)
    if "fixed" in r["verdict"]:
        lines.append("  => with its label of now the policy allows this: try again")
        return "\n".join(lines)
    if "nix-daemon" in r["verdict"]:
        lines.append(
            "  => the Nix daemon is closed to confined logins (what it builds and fetches for them"
            " is not confined as they are). To open it to all of them, for dev shells, nix build"
            " and Home Manager:\n     security.selinux.nixForConfinedLogins = true;"
            "\n     An administrator can run nix through sudo instead"
        )
        return "\n".join(lines)
    if "port-owned" in r["verdict"]:
        lines.append(
            f"  => port {r['port']} is {r['target']}, another service's: use another port."
            " Labelling this one anew (security.selinux.ports) would take it from that service"
        )
    if "volume" in r["verdict"]:
        lines.append(
            "  => a container may use a directory of the host if its volume asks for that: with"
            " `:Z` (this container alone) or `:z` (several), as in ./project:/data:Z"
        )
        where = directory(dict(r, resolved=r["path"], tclass=r["class"])) or "<directory>"
        where = nix_string("<directory>" if where in SHARED or r["target"] in HOMES else where)
        where = where or '"<directory>"'
        lines.append(
            "     That relabels all that is in it: never do it to a whole home or /var/lib. A"
            " directory that services of the host use too (media), or that a tmpfiles rule makes:"
            " no `:Z`, but open it to all containers:"
            f'\n     security.selinux.pathAliases.{where} = "/srv/containers";'
        )
    if "socket" in r["verdict"]:
        lines.append(
            "  => "
            + (
                "if the service behind this socket runs unconfined"
                " (/run/current-system/selinux/domains/unconfined), no"
                if r["class"] == "sock_file"
                else f"{r['target']}: a service the policy does not know. No"
            )
            + f" label or boolean lets {r['source']} connect to it: have it listen on a port"
        )
    if "secret" in r["verdict"]:
        lines.append(
            "  => a secret (sops-nix, agenix, a credential): most confined services may not read"
            " one below /run yet. If the service can take it from its environment, systemd reads"
            " it, which works: serviceConfig.EnvironmentFile"
        )
    if "path" in r["verdict"]:
        where = directory(dict(r, resolved=r["path"], tclass=r["class"])) or "<directory>"
        lines.append(
            f"  => {r['target']}: nothing tells the policy what this is. If it is the"
            " service's data, "
            + (
                f"move it into a directory of its own ({where} holds others' too), and"
                if where in SHARED
                else "name the directory Fedora's policy has for that:"
            )
        )
        if where in SHARED:
            where = "<that directory>"
        lines.append(
            f"     security.selinux.pathAliases.{nix_string(where)} ="
            ' "<such as /var/www, or /home for homes>";'
            "\n     (docs/recipes.md of nixos-selinux has a table of the usual ones)"
        )
    aliases = r.get("path_aliases")
    if aliases:
        a = aliases[0]
        lines.append(
            f"  => the policy does not know this place. If {a['path']} holds the service's data,"
            f" have it labelled like {a['like']} ({a['type']}):"
        )
        lines.append(f"     {a['nix']}")
    ports = r.get("ports")
    if ports:
        p = ports[0]
        lines.append(
            f"  => the policy does not know {p['protocol']} port {p['port']}. Have it labelled"
            f" {p['type']}, which {r['source']} may use:"
        )
        # (one list: a second definition of the option would be an error)
        entry = p["nix"].removeprefix("security.selinux.ports = [ ").removesuffix(" ];")
        lines.append(f"     {p['nix']}" if first_port else f"     in the same list: {entry}")
        if len(ports) > 1:
            lines.append(f"     (or {', '.join(x['type'] for x in ports[1:])})")
    fixes = r.get("booleans", [])
    # one that opens it to every domain only where nothing narrower does it
    narrow = [f for f in fixes if not any(v.get("broad") for v in f.values())]
    for n, fix in enumerate([] if ports else narrow or fixes):
        names = " ".join(f"{b} {onoff(v['set'])}" for b, v in fix.items())
        lines.append(
            f"  {'or' if n else '=>'} a boolean, a switch of the policy, allows it."
            " To try it, until a reboot at most:"
        )
        lines.append(f"     sudo setsebool {names}")
        lines.append("     to keep it, in the configuration:")
        for b, v in fix.items():
            lines.append(f"     security.selinux.booleans.{b} = {str(v['set']).lower()};")
            for a in v.get("broad", []):
                lines.append(
                    f"     careful: this allows it to {a['domains']} domains ({a['source']}),"
                    f" not only to {r['source']}"
                )
        if "nis_enabled" in fix:
            lines.append("     nis_enabled is for NIS: it opens most ports to most services")
        if any(b.endswith(("_export_all_ro", "_export_all_rw", "_full_access")) for b in fix):
            lines.append(
                f"     careful: this opens nearly every file of the system to {r['source']},"
                " not only this one; a label for the directory is safer (README, for servers)"
            )
    if "store" in r["verdict"]:
        lines.append(
            "  => the program belongs to no system that was activated (nix build, nix profile,"
            " nix copy): only logins may run those. Add it to the configuration; for a"
            " service, ExecStart= with its package is enough"
        )
    if "start" in r["verdict"]:
        program = shlex.quote(r["path"] or "<program>")
        lines.append(
            "  => systemd does not start programs from here. Put it into the configuration"
            " (ExecStart= with its package), or have the unit's script start it, unconfined:"
            f'\n     script = "exec {program}";'
        )
    if "policy" in r["verdict"]:
        lines.append(f"  => {VERDICT_POLICY}")
    elif "no-boolean" in r["verdict"]:
        lines.append("  => no boolean allows this; the file's label was not checked")
    logged = r["permissive"] or r.get("permissive_domain")
    if r.get("instead"):
        lines.append(f"  => {r['instead']}")
    elif logged and ("policy" in r["verdict"] or "no-boolean" in r["verdict"]):
        lines.append(
            "  => logged, not refused: nothing breaks now; report it if the service needs this"
        )
    return "\n".join(lines)


def stopgap(results):
    """The last resort, once for all: one line of the configuration, as a
    second definition of the same option would be an error."""
    domains = {
        shown(r["source"])
        for r in results
        if r.get("stopgap") and not r.get("label", {}).get("allowed_after")
    }
    if not domains:
        return ""
    names = " ".join(f'"{d}"' for d in sorted(domains))
    return (
        "Until that is done, or if none of it helps: with this line SELinux refuses"
        f" {' and '.join(sorted(domains))} nothing, and only logs it. The rest stays as it is.\n"
        f"  security.selinux.permissiveDomains = [ {names} ];\n\n"
    )


# what fixes a denial (its verdicts), in the order a summary counts it by
FIXES = (
    ({"known"}, "known and harmless"),
    ({"relabel"}, "fixable by relabel"),
    ({"alias", "path"}, "by alias"),
    ({"port"}, "by port"),
    ({"boolean"}, "by boolean"),
    ({"allowed-now", "fixed"}, "allowed now"),
    (
        {"volume", "start", "store", "secret", "nix-daemon", "port-owned", "categories", "socket"},
        "with its own advice",
    ),
)


def summary(results):
    """One line: the kinds of denial counted by what fixes them."""
    counts = collections.Counter()
    errors = 0
    for r in results:
        if r["verdict"] == ["selinux-error"]:
            errors += 1
            continue
        tags = set(r["verdict"]) | ({"known"} if r.get("known") else set())
        counts[next((text for kinds, text in FIXES if kinds & tags), "unresolved")] += 1
    parts = []
    fixable = False
    for kind in [text for _, text in FIXES] + ["unresolved"]:
        text = kind
        if counts[kind]:
            if text.startswith("by ") and not fixable:
                text = "fixable " + text
            fixable = fixable or text.startswith("fixable")
            parts.append(f"{counts[kind]} {text}")
    n = sum(counts.values())
    line = f"{n} kind{'s' if n != 1 else ''} of denial" + (": " + ", ".join(parts) if parts else "")
    if errors:
        line += f"; {errors} SELinux error{'s' if errors != 1 else ''}"
    return line


def status(root="/", log="this boot"):
    """The status header: lines on the mode, the relabel, and the booleans
    whose value now differs from the configuration's, with the Nix line that
    keeps each. log: which denials were read."""

    def read(path):
        return read_below(root, path)

    out = []
    enforce = read(SELINUXFS + "/enforce")
    want = read("/run/current-system/selinux/mode")
    if enforce is None:
        out.append("SELinux: not active")
    else:
        mode = "enforcing" if enforce == "1" else "permissive"
        line = f"SELinux: {mode}"
        if want and want != mode:
            line += (
                f' (the configuration says {want}; to keep it: security.selinux.mode = "{mode}";)'
            )
        out.append(line)
    state = os.path.join(root, "var/lib/selinux")
    if enforce is not None and (
        not os.path.exists(state + "/.relabelled") or os.path.exists(state + "/autorelabel")
    ):
        # (as the login notice says)
        out.append(
            "relabel: not all files are labelled yet, which gives denials; the next boot does it"
            " (journalctl -b -u selinux-relabel)"
        )
    if os.path.exists(os.path.join(root, "var/lib/selinux/relabel-pending")):
        out.append(
            "relabel: pending for paths too broad to relabel on a switch;"
            " to apply: sudo touch /var/lib/selinux/autorelabel and reboot"
        )
    if os.path.exists(os.path.join(root, "var/lib/selinux/relabel-gave-up")):
        out.append(
            "relabel: failed and not tried again (files may lack labels);"
            " to retry: sudo touch /var/lib/selinux/autorelabel and reboot"
        )
    if os.path.exists(os.path.join(root, "var/lib/selinux/relabel-failures")):
        out.append(
            "relabel: could not label some files (listed in /var/lib/selinux/relabel-failures);"
            " they show up as denials. Once they are fixed, a full relabel clears the list:"
            " sudo touch /var/lib/selinux/autorelabel and reboot"
        )
    out.append(f"audit log: read ({log})")
    conf = read("/run/current-system/selinux/policy/booleans") or ""
    for entry in conf.split("\n"):
        name, _, value = entry.partition("=")
        now = read(f"{SELINUXFS}/booleans/{name}") if name and "/" not in name else None
        if not now or value not in ("0", "1") or now.split()[0] == value:
            continue
        on = now.split()[0] == "1"
        out.append(
            f"boolean {name} is {onoff(on)}, the configuration says {onoff(value == '1')};"
            f" to keep it: security.selinux.booleans.{name} = {str(on).lower()};"
        )
    return [shown(x) for x in out]


def enforcing():
    """whether a denial now is a refusal"""
    try:
        with open(SELINUXFS + "/enforce") as f:
            return f.read().strip() == "1"
    except OSError:
        return False


def auditd_runs():
    try:
        os.stat(AUDITD_PID)
    except FileNotFoundError:
        return False
    except OSError:
        pass  # not root: it is not known
    return True


# --- --report: a block to paste into an issue ------------------------------------

STORE_PREFIX = selinux_lib.STORE + "/"
# an SELinux error's record: a field and its value (up to the next field:
# ausearch -i leaves out the quotes), and the fields that say what is wrong.
# Every other one can name the host, a person or a path.
ERROR_FIELD = re.compile(r"""\b(?!msg=')(\w+)=("[^"]*"|'[^']*'|.*?(?=\s+\w+=|['"]|$))""")
TELLING = re.compile(r"op|seresult|res|result|tclass|sclass|permissive|\w*context")
# an absolute path outside the store, in a record's text
OUTSIDE = re.compile(r"""(?<![\w./-])/(?!nix/store/)[^\s'"]+""")


def private(p):
    """p is a file name a report leaves out: not a store path"""
    return bool(p) and not p.startswith(STORE_PREFIX)


def redact_record(text):
    def field(m):
        return m.group(0) if TELLING.fullmatch(m.group(1)) else f"{m.group(1)}=<left out>"

    return OUTSIDE.sub("<path>", ERROR_FIELD.sub(field, text))


def own_names(root="/"):
    """What a report leaves out wherever it stands, also in a store path
    (nixos-system-<host>-26.11) and a program's name: this host's name and
    the accounts of people."""
    names = {(read_below(root, "/proc/sys/kernel/hostname") or "").split(".")[0]}
    for line in (read_below(root, "/etc/passwd") or "").split("\n"):
        name, _, uid, *_ = line.split(":") + ["", ""]
        if uid.isdigit() and 1000 <= int(uid) < 30000:  # (nixbld1 is 30001)
            names.add(name)
    # (the name of every NixOS that was given none)
    return names - {"", "nixos", "localhost"}


def redact(r, names=()):
    """A result without the paths outside the store, the names of files
    there, `names`, and, of an SELinux error's record, the fields that can
    name the host or a person."""
    r = json.loads(json.dumps(r))  # a copy
    words = "|".join(re.escape(n) for n in sorted(names, key=len, reverse=True))

    def hide(s):
        return re.sub(rf"(?<![A-Za-z0-9])(?:{words})(?![A-Za-z0-9])", "<name>", s) if words else s

    if r["verdict"] == ["selinux-error"]:
        r["record"] = hide(redact_record(r["record"]))
        return r
    # (a USER_AVC record has the program's path)
    comms = [c.strip("\"'") for c in r.get("comms", [])]
    r["comms"] = ["<program>" if c[:1] == "/" and private(c) else hide(c) for c in comms]
    path = r.get("path")
    lab = r.get("label") or {}
    if private(path):
        r["path"] = "<path>"
        if "fix" in lab:
            lab["fix"] = lab["fix"].replace(quoted(path), "<path>")
        for a in r.get("path_aliases") or []:
            a["path"] = "<dir>"
            a["nix"] = f'security.selinux.pathAliases."<dir>" = {nix_string(a["like"])};'
    elif path:
        r["path"] = hide(path)
    if r.get("name"):
        r["name"] = "<name>" if private(r["name"]) else hide(r["name"])
    if r.get("path_note") and (private(path) or private(r.get("name")) or not path):
        r["path_note"] = "how it was looked for is left out (--include-paths shows it)"
    return r


def facts(root="/"):
    """The lines a report starts with: what runs, and its versions."""
    # (not nixos-version: that is system.nixos.label, any text the owner likes)
    release = read_below(root, "/etc/os-release") or ""
    version = re.search(r'^BUILD_ID="?([^"\n]+)', release, re.M)
    return [
        "nixos-selinux: (the revision of the nixos-selinux input in your flake.lock)",
        "NixOS: " + (version[1] if version else "unknown"),
        "policy: Fedora's of "
        + (read_below(root, "/run/current-system/selinux/policy-version") or "unknown"),
    ]


def report(results, head, include_paths=False, names=()):
    """A Markdown block for the issue template: the header lines and the
    denials, in a fence no line of them can close. names: own_names()"""
    if not include_paths:
        results = [redact(r, names) for r in results]
    if not any(x.startswith("relabel:") for x in head):
        head = head + ["relabel: nothing pending"]
    body = [shown(x) for x in head] + [""]
    if results:
        body += [render(r) + "\n" for r in results] + [shown(summary(results))]
    else:
        body.append("no denials and no SELinux errors")
    text = "\n".join(body)
    runs = [len(m) for m in re.findall(r"`+", text)]
    fence = "`" * max([3] + [n + 1 for n in runs])
    note = (
        "Paths outside /nix/store are shown; check them before you post."
        if include_paths
        else "Paths outside /nix/store, file names, host and account names are left out"
        " (selinux-why --report --include-paths keeps the paths). The names of programs, also of"
        " your own scripts, are shown: check them before you post."
    )
    return f"### selinux-why --report\n\n{fence}text\n{text}\n{fence}\n\n{note}\n"


# --- --service: what a service's domain may do, and how to widen it ---------------

REPORT = "/run/current-system/selinux/domains/report.json"
CGROUP = "/sys/fs/cgroup/system.slice"
# what it takes to keep data in a file: many domains may write a type but not
# open it (a file they were handed: /var/spool/at, for every daemon)
KEEP = {"create", "open", "write"}
# rules on these, and recvfrom, are for networks that carry labels (IPsec, CIPSO):
# without one httpd_can_network_connect_db gives the database nothing, httpd a lot
LABELLED_NETWORK = {"association", "peer"}
# the most lines of each list --service prints (--json has them all)
SHOW = 8


def unit_name(name):
    # (a dot alone says nothing: phpfpm-cloud.example.org)
    return name if name.endswith(".service") else name + ".service"


def service_domain(unit, root="/"):
    """(domain, how it is known): the domain the unit's first process runs
    in; when it does not run, the build's prediction; (None, why) when
    neither tells."""
    pids = selinux_lib.units(os.path.join(root, CGROUP.lstrip("/"))).get(unit, [])
    runs = [(selinux_lib.domain_of(os.path.join(root, "proc"), pid), pid) for pid in pids]
    runs = [x for x in runs if x[0]]
    if runs:
        dom, pid = runs[0]
        others = sorted({d for d, _ in runs} - {dom})
        also = f"; others of its processes as {', '.join(others)}" if others else ""
        return dom, f"runs as {dom} (pid {pid}){also}"
    try:
        with open(os.path.join(root, REPORT.lstrip("/"))) as f:
            known = json.load(f)
        # (an instance started by hand is only known as its template)
        pred = known.get(unit) or known.get(re.sub("@.*", "@.service", unit))
    except (OSError, ValueError, AttributeError):
        pred = None
    if isinstance(pred, dict) and isinstance(pred.get("domain"), str):
        return pred["domain"], f"not running; the build predicts {pred['domain']}"
    return None, "not running, and the build's domain report does not list it"


def port_ranges(policy):
    """{type: ["tcp 80", "udp 1024-65535", ...]}"""
    out = collections.defaultdict(list)
    for t, proto, low, high in sorted(policy.portcons(), key=lambda x: (x[0], x[1], x[2])):
        out[t].append(f"{proto} {low}" + (f"-{high}" if high != low else ""))
    return out


def service_access(domain, policy, files, values):
    """What `domain` may do that people commonly need, as the booleans are
    now: {ports: [{type, protocols, ports, nix}], files: [{type, like, data}],
    booleans: [{name, set, broad, nix}]}"""

    def expand(t):
        m = policy.members(t)
        return set(m) if m is not None else {t}

    port_types = set(policy.port_types())
    bind = collections.defaultdict(set)  # port type -> protocols
    meant = set()  # the port types a rule names, not only an attribute of theirs
    may = collections.defaultdict(set)  # file type -> those of KEEP
    widen = {}
    for target, tclass, perms, rule in policy.rules_from(domain):
        if tclass in LABELLED_NETWORK or perms == {"recvfrom"}:
            continue
        if rule.active(values):
            if "name_bind" in perms and tclass in PROTOCOLS:
                meant.add(target)
                for t in expand(target) & port_types:
                    bind[t].add(PROTOCOLS[tclass])
            if tclass == "file" and perms & KEEP:
                for t in expand(target):
                    may[t] |= perms & KEEP
            continue
        for b in sorted(rule.booleans):
            if b not in values or not rule.active(dict(values, **{b: not values[b]})):
                continue
            w = widen.setdefault(b, {"name": b, "set": not values[b], "broad": []})
            n = policy.members(rule.source) if rule.source not in (None, domain) else None
            if n is not None and not any(x["source"] == rule.source for x in w["broad"]):
                w["broad"].append({"source": rule.source, "domains": len(n)})

    write = {t for t, perms in may.items() if perms == KEEP}

    def mine(t):
        return 0 if t.startswith(stem(domain) + "_") else 1

    ranges = port_ranges(policy)
    ports = []

    def rank(t):
        # named after the domain; or meant for it (named_t: dns_port_t, not one
        # of the 240 it may bind for its queries)
        if t in GENERIC_PORTS:
            return 2
        return 0 if not mine(t) else 1 if t in meant else 3

    # then the one with the most protocols, named most like the domain
    # (ssh_port_t for sshd_t), with the most ports (http_port_t before
    # http_cache_port_t)
    order = sorted(
        bind,
        key=lambda t: (
            rank(t),
            -len(bind[t]),
            -common(stem(domain), t),
            -len(ranges[t]),
            t,
        ),
    )
    for t in order:
        protos = sorted(bind[t])
        entry = "port = <port>; " + ('protocol = "udp"; ' if protos == ["udp"] else "")
        ports.append(
            {
                "type": t,
                "protocols": protos,
                "ports": [x for x in ranges.get(t, []) if x.split()[0] in protos],
                "generic": t in GENERIC_PORTS,
                "nix": f'security.selinux.ports = [ {{ {entry}type = "{t}"; }} ];',
            }
        )

    # a directory tree of the file contexts for each type: its shortest path,
    # not one in /etc if there is another (/etc/rt)
    def example(path):
        return path.startswith("/etc/"), len(path), path

    def runtime(t):  # of a service, or its configuration and logs: not its data
        return like[t].startswith(APART) or t.endswith(("_run_t", "_log_t"))

    like = {}
    for spec, kind, context in files.contexts():
        m = TREE.fullmatch(spec)
        t = type_of(context)
        if m and kind in (None, "-d") and t in write and t not in GENERIC:
            path = m.group(1).replace("\\.", ".")
            if t not in like or example(path) < example(like[t]):
                like[t] = path
    written = [
        {"type": t, "like": like[t], "data": not mine(t) and not runtime(t)}
        for t in sorted(like, key=lambda t: (mine(t), runtime(t), example(like[t])))
    ]
    booleans = []
    # the domain's own first: not broad, named after it
    for w in sorted(widen.values(), key=lambda w: (bool(w["broad"]), mine(w["name"]), w["name"])):
        w["nix"] = f"security.selinux.booleans.{w['name']} = {str(w['set']).lower()};"
        booleans.append(w)
    return {"ports": ports, "files": written, "booleans": booleans, "write_types": len(write)}


def service(unit, policy, files, root="/"):
    """The --service result: the unit, its domain and what that may do."""
    unit = unit_name(unit)
    domain, how = service_domain(unit, root)
    r = {"unit": unit, "domain": domain, "how": how}
    if domain is None:
        return r
    if not policy.has_type(domain):
        r["note"] = f"{domain} is not a type of the loaded policy"
        return r
    unconfined = policy.members("unconfined_domain_type") or ()
    if domain in selinux_lib.UNCONFINED or domain in unconfined or domain == "unresolved":
        r["note"] = "not confined: SELinux restricts it little or not at all; nothing to widen"
        return r
    if policy.permissive(domain):
        r["note"] = f"{domain} is a permissive domain: what it does is logged, never refused"
    r.update(service_access(domain, policy, files, policy.booleans()))
    return r


def more(items, n=SHOW):
    return [f"    ({len(items) - n} more: --json lists them)"] if len(items) > n else []


def render_service(r):
    """The --service text: short, each list with the Nix line that widens it."""
    r = safe(r)
    lines = [f"{r['unit']}: {r['how']}"]
    if r.get("note"):
        lines.append(f"  {r['note']}")
    if "ports" not in r:
        return "\n".join(lines)
    d = r["domain"]
    ports = r["ports"]
    lines.append(f"  ports {d} may bind (by port type; a port has one type):")
    for p in ports[:SHOW]:
        nums = ", ".join(p["ports"][:6]) + (", ..." if len(p["ports"]) > 6 else "")
        what = nums or ("/".join(p["protocols"]) + ": no port has this type")
        lines.append(
            f"    {p['type']}: {what}" + (" (ports no service has)" if p["generic"] else "")
        )
    lines += more(ports)
    if not ports:
        lines.append("    none")
    own = next((p for p in ports if not p["generic"]), None)
    if own:
        lines.append(f"  => another port for it: {own['nix']}")
    fs = r["files"]
    lines.append(f"  files {d} may write (by type, a directory the file contexts give it):")
    lines += [f"    {f['type']}: {f['like']}" for f in fs[:SHOW]]
    lines += more(fs)
    if not fs:
        lines.append("    no directory of the file contexts")
    # (nothing for a domain with no data of its own: /var/spool/at is no example)
    if fs and fs[0]["data"]:
        lines.append(
            "  => a directory of yours for its data:"
            f' security.selinux.pathAliases."<dir>" = {nix_string(fs[0]["like"])};'
        )
    bs = r["booleans"]
    lines.append(f"  booleans that give {d} more (each with the line that sets it):")
    for b in bs[:SHOW]:
        broad = "".join(
            f" (broad: the rule is for {a['source']}, {a['domains']} domains)" for a in b["broad"]
        )
        lines.append(f"    {b['nix']}{broad}")
    lines += more(bs)
    if not bs:
        lines.append("    none")
    return "\n".join(lines)


def no_sudo(proc="/proc"):
    """What somebody who may not read the log can know, and do"""
    mine = selinux_lib.domain_of(proc, "self")
    text = (
        "No sudo? Tell the administrator what failed, and when: sudo selinux-why --all has what was"
        " refused, with the time."
    )
    if mine == "unconfined_t":
        text += (
            "\nSELinux does not confine the programs you start (unconfined_t): it is hardly why one"
            " of them fails. It may refuse what a service of the system does for you: printing, a"
            " shared folder, a web page."
        )
    elif mine:
        text += f"\nThis login is confined ({shown(mine)}): what you start may be refused too."
    return text


def read_input(args):
    if not args.files:
        if not auditd_runs():
            if not args.all:
                sys.exit(
                    "selinux-why: auditd does not run, this boot's denials are only in the"
                    " kernel log: sudo journalctl -k -b | sudo selinux-why -"
                )
            print(
                "selinux-why: auditd does not run: what was denied since it stopped is not here,"
                " but in the kernel log: sudo journalctl -k | sudo selinux-why -",
                file=sys.stderr,
            )
        # (--input-logs: not our standard input, where that is a pipe)
        types = "avc,user_avc,selinux_err,user_selinux_err"
        cmd = [args.ausearch, "--input-logs", "-m", types, "--raw"]
        if not args.all:
            cmd += ["-ts", "boot"]
        r = subprocess.run(cmd, capture_output=True, text=True, errors="surrogateescape")
        err = shown(r.stderr.strip())
        # ausearch exits 1 both when nothing matches and when it cannot read
        # the log: only its stderr tells them apart
        if r.returncode == 1 and err in ("", "<no matches>"):
            return r.stdout.split("\n")
        if r.returncode != 0 and "Permission denied" in err:
            sys.exit(
                f"selinux-why: cannot read the audit log: run it with sudo ({err})\n{no_sudo()}"
            )
        if r.returncode != 0:
            sys.exit(f"selinux-why: {' '.join(cmd)} failed: {err}")
        return r.stdout.split("\n")
    lines = []
    for name in args.files:
        try:
            if name == "-":
                text = sys.stdin.read()
            else:
                with open(name, encoding="utf-8", errors="surrogateescape") as f:
                    text = f.read()
        except OSError as e:
            what = e.strerror
            if isinstance(e, FileNotFoundError) and "/" not in name:
                what += f", nor does {FINDINGS} list such a service"
            sys.exit(f"selinux-why: {name}: {what}")
        if text.strip() and not events(text.split("\n")):
            sys.exit(
                f"selinux-why: {name} holds no audit records (ausearch output, audit.log, or"
                " the kernel log's audit lines)"
            )
        lines += text.split("\n")
    return lines


def analyse(lines, files, policy, known=(), unit=None):
    """The results: every group of denials explained, then the SELinux errors;
    with a unit (asked), only what concerns it"""
    values = policy.booleans()
    found, errors = denials(lines), selinux_errors(lines)
    if unit:
        _, domain, comms, _ = unit
        found = [d for d in found if of_service(d, domain, comms)]
        errors = [e for e in errors if f":{domain}:" in e["record"] or part_of(e["source"], domain)]
    groups = group(found, files)
    policy.prepare({g["tclass"] for g in groups})
    results = []
    for g in groups:
        r = explain(g, files, policy, values)
        reason = known_reason(dict(g, permissive=str(int("permissive_domain" in r))), known)
        if reason:
            r["known"] = reason
            r.pop("stopgap", None)
        results.append(r)
    return results + errors


def run(
    lines,
    files,
    policy,
    as_json=False,
    out=sys.stdout,
    one_boot=False,
    unit=None,
    known=(),
    logging=True,
    enforcing=True,
):
    results = analyse(lines, files, policy, known, unit)
    confined = True
    if unit:
        name, domain, _, findings = unit
        free = policy.members("unconfined_domain_type") or ()
        confined = domain not in ("unconfined_service_t", "initrc_t", *free)
        if not as_json:
            about = (
                f"{name}: denials of its domain ({domain}) and those named after it"
                f" ({stem(domain)}_*_t), and of systemd starting it:"
                if confined
                else f"{name} runs in {domain}, where SELinux refuses it nothing. What was refused"
                f" to {STARTS[domain][0]} (which one, the log does not say):"
                if domain in STARTS
                else f"{name} runs in {domain}: SELinux does not confine it. Why it fails is"
                f" more likely in: journalctl -u {name}"
            )
            out.write("\n".join(["the build's check: " + x for x in findings] + [about]) + "\n\n")
    if as_json:
        json.dump(results, out, indent=1)
        out.write("\n")
    elif not results and not logging:
        out.write(
            "no denials in the audit log on disk, but auditd does not run: that says nothing"
            " about what is denied now\n"
        )
    elif not results:
        out.write(
            (
                "no denials and no SELinux errors in this boot."
                " In all boots on record: sudo selinux-why --all\n"
                if one_boot
                else "no denials and no SELinux errors.\n"
            )
            + (
                ""
                if not confined
                # (never: setenforce 1, on a system that is only being tried out)
                else "SELinux is permissive and refuses nothing: what fails now fails for"
                " another reason (owner, mode, the unit's hardening: ProtectHome=,"
                " ProtectSystem=).\n"
                if not enforcing
                else "Is it SELinux at all? sudo setenforce 0, try again, sudo setenforce 1. If"
                " that helped, a dontaudit rule hides the denial, and this shows it:\n"
                "  security.selinux.policy.disableDontaudit = true;\n"
                "If not, look at owner, mode and the unit's own hardening (ProtectHome=,"
                " ProtectSystem=).\n"
            )
        )
    else:
        # (the known ones first: the end is what a terminal shows)
        shown_as = sorted(results, key=lambda r: "known" not in r)
        first = next((r for r in results if r.get("ports") and "known" not in r), None)
        texts = [render(r, first_port=r is first) for r in shown_as]
        out.write("\n\n".join(texts) + "\n\n" + stopgap(results))
        out.write(shown(summary(results)) + "\n")
    return results


EPILOG = """\
examples:
  sudo selinux-why                      this boot's denials, what fixes each
  sudo selinux-why nginx                only what the service nginx was refused
  sudo selinux-why --all                the denials of every boot on record
  sudo selinux-why --report             the same as a block for a denial report
  sudo ausearch -m avc -ts today | selinux-why -
                                        denials from ausearch output
  sudo selinux-why --service nginx      what nginx's domain may bind and write,
                                        and the booleans that give it more

exit status:
  0  the analysis was printed (denials or not)
  1  it could not run: the audit log is not readable (run it with sudo), ausearch
     failed, nothing is on record and auditd does not run, or --service found
     no domain for the unit
  2  a wrong option
"""


def main():
    ap = argparse.ArgumentParser(
        prog="selinux-why",
        description="What a label, a boolean or the policy has to do with SELinux denials.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument(
        "files",
        nargs="*",
        metavar="service|file",
        help="a service (nginx): only what it was refused; or audit records (ausearch output"
        " or audit.log); - for stdin. Default: this boot's denials, from ausearch",
    )
    ap.add_argument(
        "--all", action="store_true", help="the denials of all boots on record, not of this one"
    )
    ap.add_argument("--json", action="store_true", help="print a JSON list")
    ap.add_argument(
        "--report",
        action="store_true",
        help="print a Markdown block to paste into a denial report: versions, mode,"
        " relabel state and the denials, without paths outside /nix/store,"
        " file, host and account names",
    )
    ap.add_argument(
        "--include-paths", action="store_true", help="with --report: keep the paths and names"
    )
    ap.add_argument(
        "--service",
        metavar="UNIT",
        help="what the unit's domain may do (ports, files, booleans) and the Nix line"
        " that widens each; reads no audit log",
    )
    ap.add_argument("--policy", help="a binary policy (default: the one the kernel has loaded)")
    ap.add_argument("--ausearch", default="ausearch", help=argparse.SUPPRESS)
    ap.add_argument("--libselinux", default="libselinux.so.1", help=argparse.SUPPRESS)
    ap.add_argument("--manifest", default=MANIFEST, help=argparse.SUPPRESS)
    ap.add_argument(
        "--file-contexts",
        help="the policy's file_contexts (default: that of SELINUXTYPE in /etc/selinux/config)",
    )
    ap.add_argument("--setools", help=argparse.SUPPRESS)
    ap.add_argument(
        "--known", default=KNOWN, help="denials reviewed as harmless (default: the shipped list)"
    )
    args = ap.parse_args()
    if args.service and (args.files or args.report or args.all):
        ap.error("--service reads no audit records: give it no files, --all or --report")
    if args.report and args.json:
        ap.error("--report and --json: choose one")
    if args.include_paths and not args.report:
        ap.error("--include-paths is for --report")
    if args.setools:
        sys.path.insert(0, args.setools)
    files = Files(args.libselinux, args.manifest, args.file_contexts)
    if args.service:
        r = service(args.service, SetoolsPolicy(args.policy), files)
        if args.json:
            json.dump(r, sys.stdout, indent=1)
            sys.stdout.write("\n")
        else:
            print(render_service(r))
        return 0 if r["domain"] else 1
    sys.stdin.reconfigure(errors="surrogateescape")
    unit = asked(args.files[0]) if args.files else None
    if unit:
        args.files.pop(0)
    lines = read_input(args)
    policy = SetoolsPolicy(args.policy)
    known = read_known(args.known)
    logging = bool(args.files) or auditd_runs()
    log = (
        "the records given"
        if args.files
        else ("all boots on record" if args.all else "this boot")
        + ("" if logging else "; auditd does not run: what is denied now is not in it")
    )
    if args.report:
        results = analyse(lines, files, policy, known, unit)
        head = facts() + status(log=log + ("; one service only" if unit else ""))
        sys.stdout.write(report(results, head, args.include_paths, own_names()))
        return 0
    if not args.files and not args.json:
        print("\n".join(status(log=log)) + "\n")
    found = run(
        lines,
        files,
        policy,
        args.json,
        one_boot=not (args.files or args.all),
        unit=unit,
        known=known,
        logging=logging,
        enforcing=bool(args.files) or enforcing(),
    )
    return 0 if found or logging else 1


if __name__ == "__main__":
    sys.exit(main())
