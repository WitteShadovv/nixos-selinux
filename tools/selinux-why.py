#!/usr/bin/env python3
"""selinux-why: what the system can say for certain about an SELinux denial.

Reads AVC and USER_AVC denials (default: this boot's, from
`ausearch -m avc,user_avc,selinux_err,user_selinux_err -ts boot`; --all: those
of every boot in the audit log; or audit records in `ausearch` output,
interpreted (-i) or raw, or audit.log lines, from files or `-` for stdin),
groups identical denials with a count, and prints for each only what it
checked:

  label     for a denial on a file: the file (from the record's path=, an
            absolute name=, or the event's PATH and CWD records, accepted only
            when its inode is the one the denial names, and it is not on
            another file system than the record's dev=; without those, found
            by that inode on the file system of the record's dev=, and only
            under the record's name), its label, and the
            label the file contexts give it (the lookup restorecon makes,
            through libselinux). When restorecon would change the label (only
            the type counts, and a customizable type it keeps without -F),
            it says so and whether the policy allows the access to the new
            label; not on a file system that keeps no labels (vfat, NFS, a
            mount with context=), where the mount gives the label. If the file
            got another label since the denial, all below goes by the one it has
            now, or gets from that relabel. Store paths are labelled from the
            system's label manifest, not the file contexts: there the manifest
            is the reference, and selinux-relabel-store the fix.
  alias     for a file whose label is the one the file contexts give, but a
            generic type they give paths with no entry of their own
            (default_t, var_t, ...): up to 3 security.selinux.pathAliases lines
            that label its directory like a directory tree of the file
            contexts whose type is named after the domain and that the policy
            lets the domain use this way. One per type: a path with a name the
            file's has too (mysql), else its shortest; the type that gives the
            domain the least it did not ask for first. Logs, sockets, caches
            and configuration are no example for a directory elsewhere.
            None for a mount point, a top-level directory, a copy of a
            system directory (/persist/etc) or of another domain's, a home,
            or a name that says keys or secrets.
  port      for name_bind or name_connect on a port no service has
            (unreserved_port_t, ...): a security.selinux.ports line for it,
            with a port type the policy lets the domain bind or connect to
            with the booleans as they are now; the type whose name shares
            most with the domain's first, up to 2 more named. To connect,
            only types named after the domain, and none for an ephemeral
            port: any program can listen there, and every domain that may
            connect to the type could then reach it.
  booleans  which booleans, set the other way, would make the loaded policy's
            allow rules grant exactly this access (every permission of the
            denial), and their values now. A boolean is marked broad when a
            rule it turns on is for an attribute (daemon, nsswitch_domain),
            not the domain alone: it allows every domain of that attribute;
            or when the rule's target is an attribute of several types
            (port_type), not the denied type alone: it allows every one of
            them. The narrowest boolean comes first.
  option    a denial an option of this module decides (a confined login
            connecting to the Nix daemon: nixForConfinedLogins): that option,
            in place of the verdict and the stopgap.
  advice    a situation with an answer of its own, not "on purpose": a
            container and a file of the host (volumes), or one with another
            container's categories; systemd refused a program outside the
            store; a program of no activated system; the socket of a service
            that runs unconfined; a secret, by its label or below /run.
  verdict   when none of these changes anything: the policy denies this on
            purpose, or it lacks a rule (docs/recipes.md, "A rule of your own").
  stopgap   last, unless the access is allowed now or the domain is already
            permissive: security.selinux.permissiveDomains for this domain
            alone, in place of the whole system permissive. Not for PID 1;
            for an administrator's login, a container and a build what lets one
            command, one container or builds go on instead.

  known     a denial that matches a line of known-denials.txt (next to
            this file; --known): reviewed as harmless, with the reason. The
            checks above still run (--json has them all), only the advice is
            left out. These come first, in two lines each: the end is what a
            terminal shows.

The text has one entry for the denials of one kind: the same domain, type and
class, with the same answer. It names a few of the files and programs and says
how many more there are, and gives one restorecon for each directory. Of a file
that is gone it says only that. --json has every denial and every file, and how
each was looked for.

Each entry ends with the next step, and the text ends with one line that counts
the kinds of denial by what fixes them. If files in a home are labelled
default_t, a line before it has the one command that fixes the home. Reading
this boot's log, a status header comes first: the mode, a relabel pending or
given up, and booleans whose value now is not the one the configuration gives,
with the Nix line that keeps it.

SELINUX_ERR and USER_SELINUX_ERR records are not denials: the policy refused
a context or a transition (an invalid context, a login mapped to a role its
SELinux user may not have, a bad SELinuxContext=, a bounded transition).
They are printed as they were logged, with a count, and not checked;
records that differ only in pid=, uid=, auid= and ses= count as one, with
the time of the last.

A USER_AVC record that fills libselinux' 1024 bytes (systemd writes the
caller's command line into it as it is) may have lost its contexts, or end
with the caller's: it is printed as logged too, as "a record cut off", and
counted as unresolved, and so is a record whose contexts cannot be read; in
ausearch -i output, so is every one with a command line or path (-i rewrites
them). Of every denial the contexts are the last in the record, and of a
USER_AVC nothing before them is taken.

Not root, ausearch cannot read the audit log: it says so and exits 1, rather
than report no denials, and says what somebody without sudo can do. Without
auditd there is no audit log: it says where the denials are, and exits 1. The
same for input that is not audit records, or not all of it (the kernel log, a
compressed log, nothing from a failed ausearch): what it did not read it says.

Nothing here is a heuristic: a line is printed only for what a lookup in the
file contexts, on the file or in the policy confirmed. Only the order of the
alias and port candidates is a guess (by their names); the policy confirms
each one. What it cannot check
(a path it cannot find, a type the loaded policy does not have) it says it
cannot check. It never suggests what this module does not support
(setsebool -P, semanage, semodule).

--report prints the same as a Markdown block for a denial report: the
NixOS version, the policy, the status
header, the denials and SELinux errors, in a fence no line can close. Unless
--include-paths is given, it has only what is known to be public: no path
but in the packages of this system's programs, none that names this host or a
user, no names of files, of a
command only a program this system has (its services' and system-wide ones),
of an SELinux error the operation, result, class and contexts, and of a
record cut off only the permissions. The nixos-selinux revision is not on
the system (it would make every commit a new system): the report asks for the
one in flake.lock.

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
import array
import collections
import errno
import hashlib
import itertools
import json
import os
import re
import shlex
import stat
import subprocess
import sys
import threading
import time
from functools import partial

# the shared helpers (selinux_lib.py, next to this file); no bytecode cache,
# which would be written into the tool's store path
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import selinux_lib  # noqa: E402
from selinux_lib import (  # noqa: E402, F401 (tests)
    EVENT,
    HEADER,
    RAW,
    TYPE,
    Lines,
    denials,
    events,
    fields,
    shown,
)
from selinux_lib import ctx_type as type_of  # noqa: E402

MANIFEST = "/run/current-system/selinux/labels/manifest.tsv"
AUDITD_PID = "/run/audit/auditd.pid"
KNOWN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "known-denials.txt")
SELINUXFS = "/sys/fs/selinux"
# there on the boot that labelled the files for the first time
FIRST_BOOT = "/run/selinux-first-boot"
# there when this boot could not label the store
LABEL_FAILED = "/run/selinux-label-failed"
PROC_STAT = "/proc/stat"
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
# its whole file system, once for all of them
SEARCH_LIMIT = 2_000_000
# the most entries with the same types and class the text shows (one for each
# port, say), and the most files, programs and directories it names in one: a
# user can have as many refused as they like. --json has them all
SHOW_ALIKE = 10
SHOW_FEW = 3

VERDICT_POLICY = (
    "no label or boolean allows this. The policy denies it on purpose"
    ' (or lacks a rule: docs/recipes.md, "A rule of your own")'
)

# A denial this module's own option decides, by (source, target, class,
# permission): what to say instead of the policy verdict and the stopgap.
OPTIONS = {
    (s, "nix_daemon_t", "unix_stream_socket", "connectto"): (
        "confined logins may not use the Nix daemon (Nix says: cannot connect to"
        " socket at '/nix/var/nix/daemon-socket/socket': Permission denied)."
        " Run nix through sudo, or set security.selinux.nixForConfinedLogins = true"
        " (which undoes much of their confinement)"
    )
    for s in ("user_t", "staff_t")
} | {
    (s, "nix_db_t", tclass, perm): (
        "confined logins read Nix's database only where they may use the Nix daemon."
        " Run the command through sudo, or set security.selinux.nixForConfinedLogins = true"
        " (which undoes much of their confinement)"
    )
    for s in ("user_t", "staff_t")
    for tclass, perm in (("dir", "search"), ("dir", "read"), ("file", "read"), ("file", "map"))
}

# A container reaches the host's files only through volumes.
CONTAINERS = {"container_t", "container_init_t", "container_userns_t"}
HOMES = {"home_root_t", "user_home_dir_t", "user_home_t"}

# Domains with a better way out than being permissive, which would be no
# confinement at all for every such login, container or build
INSTEAD = {
    **dict.fromkeys(
        ("staff_t", "sysadm_t"), "for one command: sudo -r unconfined_r -t unconfined_t <command>"
    ),
    **dict.fromkeys(
        CONTAINERS, "to run this container without confinement: --security-opt label=disable"
    ),
    "nix_build_t": "a build may use the store and its build directory. For builds that need more"
    " (a GPU, a compiler cache): security.selinux.nixBuildDomain = false;",
}

# The types that secretReaders decides on: the secrets of sops-nix and agenix,
# whatever their directory, and the keys of security.acme (tests/selinux-why.py
# compares them with the module's rules); what the domains in that list may do
# with them; and where secrets lie that may have neither
SECRET_TYPES = {"nixos_secret_t", "nixos_acme_key_t"}
READ_SECRET = {"getattr", "ioctl", "lock", "map", "open", "read", "search"}
SECRET_PATHS = ("/run/secrets.d/", "/run/agenix.d/", "/run/secrets/", "/run/agenix/")
SECRET_PATHS += ("/run/keys/", "/run/credentials/")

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
# directories many services and users share: a copy of one on another file system
# (/persist/etc) is no directory of one service's data either
SHARED = ("/etc", "/home", "/root", "/run", "/srv", "/opt", "/usr")
SHARED += ("/var", "/var/lib", "/var/log", "/var/cache")
# ... nor is one of keys, secrets or a home, or what is in a copy of /etc
PRIVATE = re.compile(
    r"(?i)[^/]/etc(?:/|$)|/(?:root|home)(?:/|$)|/\.|/keys?(?:/|$)"
    r"|secret|private|passw|credential|vault|agenix|sops|gnupg|ssh|backup"
    r"|(?<![a-z])(?:acme|pki|certs?|tokens?|wireguard|iwd|tailscale|step-ca|bitwarden_rs)(?![a-z])"
)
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
# without regular expression characters (an escaped dot aside, and an optional
# end of the name: /var/lib/mysql(-files)?)
TREE = re.compile(r"((?:/(?:[A-Za-z0-9_+,@-]|\\\.)+)+)(?:\([^()/]*\)\?)?\(/\.\*\)\?")
# what is below one of these is like nothing elsewhere: a directory for logs or
# sockets is no example for one with data
APART = ("/etc/", "/run/", "/var/cache/", "/var/log/")

# what the kernel and programs log when the policy refuses a context or a
# transition (an invalid context, a login mapped to a role its SELinux user
# may not have, a bad SELinuxContext=, a bounded transition): not denials
ERRORS = ("SELINUX_ERR", "USER_SELINUX_ERR")
# (their numbers, where a tool does not know the name: linux/audit.h, libaudit.h)
ERROR_NUMBERS = {"1401": "SELINUX_ERR", "1122": "USER_SELINUX_ERR"}


def error_type(line):
    """Which of ERRORS a record is, however its type is written; None if none"""
    m = re.match(r"(?:node=\S+\s+)?type=(?:UNKNOWN\[)?(\w+)", line)
    t = m.group(1).upper() if m else ""
    t = ERROR_NUMBERS.get(t, t)
    return t if t in ERRORS else None


def quoted(path):
    """path as one shell word, safe to paste: bash's $'...' when it has
    characters shown() escapes."""
    if path.isprintable():
        return shlex.quote(path)
    return "$'" + shown(path.replace("\\", "\\\\").replace("'", "\\'")) + "'"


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


def when(line):
    """The time in a record's header, for people: "" when it has none"""
    at = EVENT.search(line)[1]
    if not RAW.fullmatch(at):
        return at.rpartition(".")[0]  # (ausearch -i: a date, as the locale has it)
    try:
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(int(at.partition(".")[0])))
    except (OverflowError, ValueError, OSError):
        return ""  # skip-ok: no time a clock has: shown without one


def selinux_errors(records):
    """The records (SELINUX_ERR and USER_SELINUX_ERR), those that differ only in
    PER_PROCESS fields together with a count and the time of the last: the
    first record as it was logged, and the types it names."""
    groups = collections.OrderedDict()
    for line in records:
        text = re.sub(r"^.*?msg=audit\([^)]*\)\s*:\s*", "", line)
        key = PER_PROCESS.sub("", text)
        if key not in groups:
            f = fields(text)
            groups[key] = {
                "source": type_of(f.get("scontext")),
                "target": type_of(f.get("tcontext")),
                "class": f.get("tclass"),
                "perms": [],
                "count": 0,
                "type": error_type(line),
                "record": text,
                "verdict": ["selinux-error"],
            }
        groups[key]["count"] += 1
        groups[key]["last"] = when(line)
    return list(groups.values())


def cut_off(records):
    """The records denials() could not take (cut off: they may not
    say who was denied), as logged, those that differ only in PER_PROCESS
    fields together with a count. Not left out: no denials would read as
    leave to enforce."""
    groups = collections.OrderedDict()
    for line in records:
        text = HEADER.sub("", line)
        key = PER_PROCESS.sub("", text)
        if key not in groups:
            groups[key] = {"source": None, "target": None, "class": None, "perms": []}
            groups[key] |= {
                "count": 0,
                "type": TYPE.search(line).group(1),
                "record": text,
                "verdict": ["cut-off"],
            }
        groups[key]["count"] += 1
    return list(groups.values())


# results that are a record as it was logged, not a denial explained
AS_LOGGED = (["selinux-error"], ["cut-off"])


# --- the file a denial is about ---------------------------------------------


# How a note of locate() ends for a file that is not there any more, and for one
# whose name another file has now
GONE = re.compile(r"it is gone, or was renamed$")
REPLACED = re.compile(r"exists now, but as another file than inode \d+$")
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
    if d["name"] == "/" and not d["path"] and d["dev"] and d["ino"]:
        # (how the kernel names the root of any file system)
        roots = files.mounts(d["dev"])
        if roots is None:
            return None, (
                f"the record names the root of dev={d['dev']}: no mounted file system of that"
                " name found"
            )
        good = [p for p in roots if str(files.inode(p)) == d["ino"]]
        if len(good) == 1:
            return good[0], None
        return None, (
            f"the record names the root of dev={d['dev']}, inode {d['ino']}:"
            f" {', '.join(good) or 'no mount point has it'}"
        )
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
    elsewhere = None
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
                return p, "named in the record, which has no inode number to compare"
            continue
        if str(ino) == d["ino"]:
            if not files.elsewhere(p, d["dev"]):
                return p, None
            elsewhere = p
    if elsewhere:
        return None, (
            f"{elsewhere} here is on another file system than dev={d['dev']} (a service can have"
            " mounts of its own)"
        )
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
        return None, note + (
            ": not searched to the end (a directory could not be read,"
            f" or the run read its most, {SEARCH_LIMIT} files)"
        )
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
        if want is None and files.no_contexts:
            out["unread"] = "file contexts"
        mount = files.unlabelled(path)
        if mount and type_of(want) != type_of(cur):
            out["mount"] = mount
        elif want and type_of(want) != type_of(cur):
            if files.customizable(type_of(cur)):
                # restorecon keeps a customizable type; -F resets it all the same
                # (the path escaped: restorecon globs it)
                out["relabel_to"] = want
                out["customizable"] = True
                out["fix"] = f"restorecon -F -v {quoted(selinux_lib.setfiles_path(path))}"
            else:
                out["relabel_to"] = retyped(cur, want)
                out["fix"] = f"restorecon -v {quoted(selinux_lib.setfiles_path(path))}"
    else:
        want = files.manifest(path)
        out["manifest"] = want
        if files.no_manifest:
            out["unread"] = "label manifest"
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

    def __init__(self, booleans=(), test=None, text="", source=None, target=None):
        self.booleans = frozenset(booleans)
        self.test = test
        self.text = text
        self.source = source
        self.target = target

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
        # (its InvalidPolicy is a SyntaxError; older ones raise RuntimeError)
        except (OSError, SyntaxError, RuntimeError) as e:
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
            return None  # skip-ok: no such attribute in the policy

    def port_types(self):
        return sorted(self.members("port_type") or ())

    def booleans(self):
        values = {str(b): bool(b.state) for b in self.p.bools()}
        # the kernel's current values (setsebool since the policy was loaded)
        if self.selinuxfs:
            unread = []
            for name in values:
                try:
                    with open(os.path.join(self.selinuxfs, "booleans", name)) as f:
                        values[name] = f.read().split()[0] == "1"
                except (OSError, IndexError):
                    unread.append(name)
            if unread:
                print(
                    f"warning: cannot read the running value of {len(unread)} booleans"
                    f" ({', '.join(unread[:5])}{', ...' if len(unread) > 5 else ''}):"
                    " their values here are the policy's defaults",
                    file=sys.stderr,
                )
        return values

    def _rule(self, r):
        """The Rule of a setools allow rule"""
        try:
            cond = r.conditional
        except Exception:
            return Rule(text=str(r), source=str(r.source), target=str(r.target))
        names = [str(b) for b in cond.booleans]
        block = bool(r.conditional_block)

        def test(values):
            return bool(cond.evaluate(**{n: values[n] for n in names})) == block

        return Rule(names, test, str(r), str(r.source), str(r.target))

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


def rule_breadth(policy, rule, source, target):
    """What makes an allow rule broad: [{"source": attribute, "domains": n}]
    when it is for an attribute of domains, not `source` alone, and
    [{"target": attribute, "types": n}] when it is for an attribute of more
    than one type, not `target` alone (httpd_can_network_connect: every
    port type, where httpd_can_network_relay names a few)."""
    out = []
    if rule.source not in (None, source):
        n = policy.members(rule.source)
        if n is not None:
            out.append({"source": rule.source, "domains": len(n)})
    if rule.target not in (None, target, "self"):
        n = policy.members(rule.target)
        if n is not None and len(n) > 1:
            out.append({"target": rule.target, "types": len(n)})
    return out


def breadth(policy, source, target, tclass, perms, values, fix):
    """{boolean: [what makes it broad (rule_breadth)]}: of the allow rules the
    booleans of `fix` turn on."""
    trial = dict(values, **fix)
    out = {b: [] for b in fix}
    for p in perms:
        for r in policy.rules(source, target, tclass, p):
            if not r.active(trial) or r.active(values):
                continue
            for b in r.booleans & set(fix):
                out[b] += [x for x in rule_breadth(policy, r, source, target) if x not in out[b]]
    return out


def width(broad):
    """How much more a broad boolean allows than asked for, to list the
    narrow ones first: the domains times the types its rules cover."""
    return sum(x.get("domains", 1) * x.get("types", 1) for x in broad)


def stem(domain):
    return domain[:-2] if domain.endswith("_t") else domain


def common(a, b):
    return len(os.path.commonprefix([a, b]))


def namesake(source, port_type):
    """Whether a port type is named after the domain: http_cache_port_t and
    httpd_t, ssh_port_t and sshd_t"""
    word = port_type.split("_")[0]
    return len(word) > 2 and stem(source).startswith(word)


def once(memo, key, f):
    """f(), or what it gave for this key before: a log can hold thousands of
    denials that differ in a name only"""
    if key not in memo:
        memo[key] = f()
    return memo[key]


def port_fixes(policy, g, source, target, values, memo, limit=3):
    """[{port, protocol, type, nix}]: a ports entry for the record's port with
    each port type the domain may bind (connect to) as the booleans are now;
    those named after the domain only, if there are any or it connects."""
    perm = next((p for p in ("name_bind", "name_connect") if p in g["perms"]), None)
    proto = PROTOCOLS.get(g["tclass"])
    port = g["src"] if perm == "name_bind" else g["dest"]
    if target not in GENERIC_PORTS or not perm or not proto or not port:
        return []
    if not re.fullmatch(r"[0-9]{1,5}", port):
        return []
    if int(port) > 65535 or (perm == "name_connect" and target == "ephemeral_port_t"):
        return []

    def types():
        found = [
            t
            for t in policy.port_types()
            if t != target and policy.allows(source, t, g["tclass"], [perm], values)
        ]
        named = [t for t in found if namesake(source, t)]
        if named or perm == "name_connect":
            found = named
        return sorted(found, key=lambda t: (-common(stem(source), t), len(t), t))

    found = once(memo, ("ports", source, target, g["tclass"], perm), types)
    out = []
    for t in found[:limit]:
        entry = f"port = {int(port)}; " + (f'protocol = "{proto}"; ' if proto != "tcp" else "")
        nix = f'security.selinux.ports = [ {{ {entry}type = "{t}"; }} ];'
        out.append({"port": port, "protocol": proto, "type": t, "nix": nix})
    return out


def alias_fixes(g, source, target, label, files, policy, values, memo, limit=3):
    """[{path, like, type, nix}]: a path alias for the directory of a file
    the file contexts give a generic type, to a directory tree of the file
    contexts whose type (named after the domain) the domain may use so."""
    path = g["resolved"]
    if (
        target not in GENERIC
        or not path
        or label.get("relabel_to")
        or label.get("mount")
        # (below /mnt/<name> and /media/<name> the file contexts give no label)
        or type_of(label.get("expected")) not in (target, None)
    ):
        return []
    where = path if g["tclass"] == "dir" else os.path.dirname(path)
    key = nix_string(where)
    names = where.split("/")

    def apart(p):
        return next((a for a in APART if p.startswith(a)), None)

    def rank(p):  # /var/lib/nextcloud for /tank/nextcloud/data, else the shortest
        return os.path.basename(p) not in names, len(p), p

    def entries():
        literal = set()
        trees = set()
        for spec, kind, context in files.contexts():
            m = TREE.fullmatch(spec)
            name = m.group(1).replace("\\.", ".") if m else spec.replace("\\.", ".")
            literal.add(name)
            t = type_of(context)
            if m and kind in (None, "-d") and t and t not in GENERIC:
                trees.add((name, t))
        return literal, trees

    literal, trees = once(memo, "entries", entries)
    # a directory the file contexts name (/etc, /var/lib) is not one to alias
    if key is None or where in literal or where == "/":
        return []
    # one path per type
    best = {}
    own = [x for x in trees if x[1].startswith(stem(source) + "_") and apart(x[0]) == apart(where)]
    for like, t in sorted(own, key=lambda x: rank(x[0])):
        best.setdefault(t, like)

    def allowed(t):
        return policy.has_type(t) and policy.allows(source, t, g["tclass"], g["perms"], values)

    # the type that gives the domain the least it did not ask for first
    def extra(t):
        perms = [p for p in MORE if p not in g["perms"]]
        return sum(policy.allows(source, t, g["tclass"], [p], values) for p in perms)

    def ask(f, t):
        return once(memo, (f.__name__, source, t, g["tclass"], *g["perms"]), lambda: f(t))

    found = [t for t in best if ask(allowed, t)]
    found = [t for t in found if not rank(best[t])[0]] or found
    found.sort(key=lambda t: (ask(extra, t), rank(best[t])))
    return [
        {
            "path": where,
            "like": best[t],
            "type": t,
            "nix": f"security.selinux.pathAliases.{key} = {nix_string(best[t])};",
        }
        for t in found[:limit]
    ]


def shared(path, source, files):
    """Whether a directory can hold more than one service's data: a top-level
    directory, a mount point, a copy of a SHARED one, PRIVATE data, or a copy
    of what the file contexts give another domain (/persist/var/lib/pgsql)"""
    if path.count("/") < 2 or files.is_mount(path):
        return True
    if path.endswith(SHARED) or PRIVATE.search(path):
        return True
    # what the file contexts give each copied path in its usual place, as
    # libselinux says it (their entries are regular expressions)
    for m in re.finditer(r"(?<=[^/])/(?:var|run|srv|opt|usr)(?=/)", path):
        t = type_of(files.usual(path[m.start() :]))
        if t is None or (t not in GENERIC and not t.startswith(stem(source) + "_")):
            return True
    return False


# --- the files ----------------------------------------------------------------


class Files:
    """The questions this asks of the file system and the file contexts.
    Replaced by a fake in tests/selinux-why.py."""

    mountinfo = "/proc/self/mountinfo"
    # set when a lookup found neither: its answers are none then
    no_contexts = no_manifest = False

    def __init__(self, libselinux="libselinux.so.1", manifest=MANIFEST, file_contexts=None):
        self.libselinux = libselinux
        self.manifest_path = manifest
        self.file_contexts = file_contexts
        self._lookup = None
        self._customizable = None
        self._contexts = None
        self._manifest = None
        self._mounts = None
        self._points = {}  # dev=: mounts() of it
        self._wanted = frozenset()
        self._walks = {}  # mount point: Walk
        self._searched = 0  # directory entries read by search(), of SEARCH_LIMIT

    def inode(self, path):
        try:
            return os.lstat(path).st_ino
        except (OSError, ValueError):  # (ValueError: a NUL in the path)
            return None  # skip-ok: no such file: the callers say so

    def current(self, path):
        try:
            label = os.getxattr(path, "security.selinux", follow_symlinks=False)
            # (replace: a damaged file system can have anything here)
            return label.decode(errors="replace").strip("\0")
        except OSError as e:
            if e.errno not in (errno.ENODATA, errno.EOPNOTSUPP):
                raise
            return None  # (no label: shown as current: null)

    def fc_path(self):
        """The file_contexts asked: --file-contexts, else that of
        SELINUXTYPE in /etc/selinux/config; None if there is none."""
        if self.file_contexts is None:
            try:
                with open("/etc/selinux/config") as f:
                    conf = dict(line.strip().split("=", 1) for line in f if "=" in line.strip())
                return FILE_CONTEXTS.format(conf.get("SELINUXTYPE", "targeted").strip())
            except (OSError, ValueError):
                return None  # skip-ok: libselinux's default file contexts, and contexts() warns
        return self.file_contexts

    def expected(self, path):
        """The context the file contexts give the file, for its file type:
        restorecon's lookup (file_contexts.local, .homedirs, .subs included)."""
        try:
            mode = os.lstat(path).st_mode
        except OSError:
            return None  # skip-ok: no such file: nothing is expected of it
        return self.lookup(path, mode)

    def usual(self, path):
        """The context the file contexts give a directory of this name, whether
        there is one or not; None if there is none, or it cannot be looked up"""
        return self.lookup(path, stat.S_IFDIR)

    def lookup(self, path, mode):
        if self._lookup is None:
            try:
                self._lookup = selinux_lib.FileContexts(self.libselinux, self.fc_path())
            except OSError as e:
                print(f"warning: cannot look up the file contexts: {e}", file=sys.stderr)
                self.no_contexts = True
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
                except OSError as e:
                    print(f"warning: cannot read {path}: {e.strerror}", file=sys.stderr)
        return t in self._customizable

    def contexts(self):
        """[(regular expression, file type or None, context)]: the entries of
        the policy's file contexts."""
        if self._contexts is None:
            self._contexts = []
            path = self.fc_path()
            if path is None:
                print("warning: no file contexts found (/etc/selinux/config)", file=sys.stderr)
                return self._contexts
            try:
                with open(path, encoding="utf-8", errors="replace") as f:
                    for line in f:
                        parts = line.split()
                        if len(parts) in (2, 3) and not parts[0].startswith("#"):
                            kind = parts[1] if len(parts) == 3 else None
                            self._contexts.append((parts[0], kind, parts[-1]))
            except OSError as e:
                print(f"warning: cannot read {path}: {e.strerror}", file=sys.stderr)
        return self._contexts

    def manifest(self, path):
        if self._manifest is None:
            self._manifest = {}
            try:
                self._manifest, bad = selinux_lib.read_manifest(self.manifest_path)
            except OSError as e:
                bad = [f"cannot read the label manifest: {e}"]
                self.no_manifest = True
            for b in bad:
                print(f"warning: {shown(b)}, ignored", file=sys.stderr)
        return self._manifest.get(path)

    def mount_table(self):
        """[Mountinfo]; None if it cannot be read"""
        if self._mounts is None:
            try:
                with open(
                    self.mountinfo, encoding="utf-8", errors="surrogateescape", newline="\n"
                ) as f:
                    self._mounts = selinux_lib.parse_mountinfo(f.read())
            except OSError:
                return None  # skip-ok: the callers say what they do not know then
        return self._mounts

    def is_mount(self, path):
        """Whether path is a mount point, a bind mount's too; also if that is
        not known"""
        mounts = self.mount_table()
        return mounts is None or any(m.path == path for m in mounts)

    def block_device(self, dev):
        """major:minor of the block device dev; None if there is none"""
        try:
            with open(f"/sys/class/block/{dev}/dev") as f:
                return f.read().strip()
        except OSError:
            return None  # skip-ok: no block device: dev is a file system type (tmpfs)

    def number(self, source):
        """major:minor of a mount's source in /dev; None for any other"""
        if not source.startswith("/dev/"):
            return None
        try:
            n = os.stat(source).st_rdev
        except OSError:
            return None  # skip-ok: then the mount's own number has to match
        return f"{os.major(n)}:{os.minor(n)}"

    def mount_of(self, path):
        """The Mountinfo path is on (the last one mounted there); None if not known"""
        best = None
        for m in self.mount_table() or ():
            below = m.path == "/" or path == m.path or path.startswith(m.path + "/")
            if below and (best is None or len(m.path) >= len(best.path)):
                best = m
        return best

    def unlabelled(self, path):
        """The type of the file system path is on when it keeps no labels (the
        kernel says seclabel for one that does); None if it does, or not known"""
        m = self.mount_of(path)
        if m is None or "seclabel" in m.options.split(","):
            return None
        # (no mount has it when SELinux is off)
        labels = any("seclabel" in x.options.split(",") for x in self.mount_table())
        return m.fstype if labels else None

    def elsewhere(self, path, dev):
        """Whether path is, for certain, on another file system than the
        record's dev= names"""
        m = self.mount_of(path)
        if dev is None or m is None:
            return False
        majmin = self.block_device(dev)
        if majmin:
            # (btrfs has a number of its own, and one of several devices)
            return m.fstype != "btrfs" and m.dev != majmin
        types = {x.fstype for x in self.mount_table()}
        return dev in types and dev not in (m.fstype, m.source)

    def mounts(self, dev):
        """The mount points of the file systems a record's dev= names: the
        kernel's name of a block device, or a file system type with no device
        (tmpfs: every tmpfs mount). One mount point per file system, the one
        that shows its root if there is one; None if dev names nothing."""
        majmin = self.block_device(dev)
        found = {}
        for m in self.mount_table() or ():
            if majmin:
                # (btrfs: by its source, which can be /dev/mapper/<name>)
                ours = majmin in (m.dev, self.number(m.source)) or m.source == f"/dev/{dev}"
            else:
                ours = m.fstype == dev or m.source == dev
            if ours and (m.dev not in found or (m.root == "/" and found[m.dev][0] != "/")):
                found[m.dev] = (m.root, m.path)
        return [point for _root, point in found.values()] or None

    def look_for(self, inodes):
        """The inodes search() will be asked for, so that it reads each file
        system once for all of them."""
        self._wanted = frozenset(inodes)
        self._walks = {}

    def search(self, ino, dev, name):
        """([(path, its name is `name`)], whether the search was complete): on
        every file system of `dev`, the first file with inode `ino` (the first
        under that name, if any); None if dev names no mounted file system."""
        points = once(self._points, dev, lambda: self.mounts(dev))
        if points is None:
            return None
        if ino not in self._wanted:
            self.look_for(self._wanted | {ino})
        hits = []
        complete = True
        for top in points:
            if top not in self._walks:
                self._walks[top] = Walk(top, self._wanted)
            walk = self._walks[top]
            while (named := walk.named(ino, name)) is None and walk.left():
                if self._searched >= SEARCH_LIMIT:
                    break
                self._searched += walk.step()
            if named:
                hits.append((named, True))
                continue
            complete = complete and walk.complete and not walk.left()
            if ino in walk.seen:
                hits.append((walk.seen[ino][0], False))
        return hits, complete


class Walk:
    """One file system, read directory by directory, and the paths seen in it
    that have a wanted inode. Breadth first, the store last: it is the biggest
    directory, and has its own labels anyway. All walks of a run together read
    at most SEARCH_LIMIT directory entries (Files.search)."""

    def __init__(self, top, wanted):
        self.wanted = wanted
        self.seen = {}  # inode: the paths that have it, in the order found
        self.complete = True  # False: something could not be read
        self.queue, self.later = collections.deque(), []
        try:
            st = os.lstat(top)
        except OSError:
            self.complete = False  # the caller says: not searched to the end
            return
        self.dev = st.st_dev
        self.note(st.st_ino, top)
        self.queue.append(top)

    def note(self, ino, path):
        if ino in self.wanted:
            self.seen.setdefault(ino, []).append(path)

    def named(self, ino, name):
        return next((p for p in self.seen.get(ino, ()) if os.path.basename(p) == name), None)

    def left(self):
        return bool(self.queue or self.later)

    def step(self):
        """Reads the next directory: the number of its entries."""
        d = self.queue.popleft() if self.queue else self.later.pop()
        try:
            entries = list(os.scandir(d))
        except FileNotFoundError:
            return 0  # skip-ok: removed since its parent was read, with all in it
        except OSError:
            self.complete = False  # the caller says: not searched to the end
            return 0
        for e in entries:
            try:
                self.note(e.inode(), e.path)
                if e.is_dir(follow_symlinks=False):
                    if e.stat(follow_symlinks=False).st_dev == self.dev:
                        (self.later if e.path == "/nix/store" else self.queue).append(e.path)
            except OSError:
                continue  # skip-ok: removed while it was read
        return len(entries)


# --- denials reviewed as harmless --------------------------------------------


def read_known(path):
    """[{source, target, class, perms, fields, reason}] of known-denials.txt;
    "*" (None here) matches anything. A line it cannot read is left out, with
    a warning."""
    found = []
    try:
        with open(path, encoding="utf-8", errors="surrogateescape") as f:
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
            print(f"warning: {shown(path)}:{n}: not a known denial, ignored", file=sys.stderr)
            continue
        # the class and the permissions are always named; a comm=, name= or
        # path= only narrows a line that names both types too: a process sets
        # its own comm, so it must never be what makes a denial harmless
        if "*" in words[2:4] or (extra and "*" in words[:2]):
            print(
                f"warning: {shown(path)}:{n}: a known denial names its class and permissions,"
                " and both types when it names a field. Ignored",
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


def known_for(source, target, tclass, perms, known):
    """Those of `known` that are for these types, class and all permissions"""
    return [
        e
        for e in known
        if e["source"] in (None, source)
        and e["target"] in (None, target)
        and e["class"] in (None, tclass)
        and (e["perms"] is None or set(perms) <= e["perms"])
    ]


def known_reason(g, known):
    """Why the denials of group g are harmless, if a line of `known` (those
    known_for them) matches them all: each field it names (comm= must be the
    command of every one)."""
    for e in known:
        if all(
            (g["comms"] and all(c == v for c in g["comms"])) if k == "comm" else g.get(k) == v
            for k, v in e["fields"].items()
        ):
            return e["reason"]
    return None


# --- the analysis -------------------------------------------------------------


def digest(*what):
    """A short stand-in for what, to tell it from others"""
    return hashlib.blake2b(ascii(what).encode(), digest_size=16).digest()


class Groups:
    """Identical denials (same source and target type, class, permissions and
    file) together, with a count. A log can hold hundreds of thousands that
    differ in a name only, so of each group this keeps the first denial,
    compressed, and what differs between its denials. A group is a number: 0
    is the first."""

    def __init__(self, found, files, known=()):
        numbers = {}  # digest of what is the same: the group
        self.first = Lines()  # the first denial of each group, as JSON
        self.counts = array.array("Q")
        # (comm, permissive) of each group's first denial, and of the others,
        # in order, where they have another
        self.said = []
        self.also = {}
        self.classes = set()
        # the groups that `known` can say something of, with what may match
        self.known = {}
        # for a file that cannot be found: a number that all of its directory
        # have, with all else the same; -1 for any other group
        self.like = array.array("q")
        likes = {}
        fits = {}
        alike = {}
        for d in found:
            path, note = resolve(d, files)
            # (socket:[7]: the number is the kernel's)
            said = re.sub(r"^(\w+:)\[\d+\]$", r"\1", d["path"] or "")
            ident = path or (d["name"], d["ino"], d["dev"], said)
            if d["tclass"] in PROTOCOLS:
                ident = (ident, d["src"], d["dest"])
            what = (type_of(d["scontext"]), type_of(d["tcontext"]), d["tclass"], tuple(d["perms"]))
            key = digest(what, ident)
            n = numbers.setdefault(key, len(self.counts))
            says = (d["comm"], d["permissive"])
            says = alike.setdefault(says, says)
            if n == len(self.counts):
                self.first.append(json.dumps(dict(d, resolved=path, path_note=note)))
                self.counts.append(0)
                self.said.append(says)
                self.classes.add(d["tclass"])
                if what not in fits:
                    fits[what] = known_for(*what, known)
                if fits[what]:
                    self.known[n] = fits[what]
                gone = path is None and d["tclass"] in ("file", "dir", "lnk_file")
                again = bool(REPLACED.search(note or ""))
                key = digest(what, os.path.dirname(d["path"] or ""), again) if gone else None
                self.like.append(likes.setdefault(key, len(likes)) if gone else -1)
            elif says != self.said[n]:
                self.also.setdefault(n, {})[says] = None
            self.counts[n] += 1

    def group(self, text, numbers):
        """The denial text (one of self.first), with the count, the commands
        and the permissive= values of the groups `numbers`"""
        says = [x for n in numbers for x in (self.said[n], *self.also.get(n, ()))]
        return dict(
            json.loads(text),
            count=sum(self.counts[n] for n in numbers),
            comms=list(dict.fromkeys(comm for comm, _ in says if comm)),
            permissive_values=list(dict.fromkeys(p for _, p in says if p is not None)),
        )


def merged(groups):
    """(group, why it is harmless or None) for each of `groups` (Groups), in
    their order. More than three files that cannot be found, with all else the
    same, are one: a service that makes temporary files under a new name each
    would have a page for every one."""
    # (each file for itself, before several are one: one name that is known
    # says nothing of the others)
    harmless = {}
    if groups.known:
        for n, text in enumerate(groups.first):
            if n in groups.known:
                harmless[n] = known_reason(groups.group(text, [n]), groups.known[n])
    sizes = array.array("Q", bytes(8 * len(groups.like)))
    for n, i in enumerate(groups.like):
        if i >= 0 and not harmless.get(n):
            sizes[i] += 1
    members = {i: array.array("Q") for i, size in enumerate(sizes) if size > 3}
    for n, i in enumerate(groups.like):
        if i in members and not harmless.get(n):
            members[i].append(n)
    names = dict.fromkeys(n for them in members.values() for n in them[:3])
    if names:
        for n, text in enumerate(groups.first):
            if n in names:
                d = json.loads(text)
                names[n] = str(d["path"] or d["name"])
    for n, text in enumerate(groups.first):
        them = members.get(groups.like[n])
        if them is None or harmless.get(n):
            yield groups.group(text, [n]), harmless.get(n)
        elif them[0] == n:
            g = groups.group(text, them)
            g["names"] = [names[x] for x in them[:3]]
            such = f"{len(them)} files, such as {', '.join(g['names'])}"
            g |= {"files": len(them), "path_note": f"{such}. The first: {g['path_note']}"}
            yield g, None


def categories(context):
    """The categories a context's (high) level has, as numbers"""
    level = ":".join(context.split(":")[3:]).rpartition("-")[2]
    found = set()
    for low, high in re.findall(r"c(\d{1,4})(?:\.c(\d{1,4}))?", level):
        found |= set(range(int(low), int(high or low) + 1))
    return found


def situation(g, policy, label, fixes, values):
    """(verdict, facts for the result) of a denial with an answer of its own,
    whatever the booleans say; (None, {}) else"""
    s, t, c = type_of(g["scontext"]), type_of(g["tcontext"]), g["tclass"]
    path = g["resolved"] or ""
    if label.get("allowed_after"):
        return None, {}
    if s in CONTAINERS:
        volume = c in FILE_CLASSES and t in GENERIC | HOMES
        return ("volume", {}) if volume else (None, {})
    if s == "init_t" and c == "file" and "execute" in g["perms"] and t != "nix_store_t":
        if label.get("relabel_to"):
            return None, {}
        # (the path as one shell word, in a Nix string)
        return "start", {"script": nix_string(f"exec {quoted(path)}") if path else None}
    now = type_of(label.get("relabel_to")) or t
    if c in FILE_CLASSES and now in SECRET_TYPES:
        if not READ_SECRET.issuperset(g["perms"]):
            return None, {}
        if not policy.allows(s, now, c, g["perms"], values):
            # (an entry for a login, a virtual machine or a build would be one
            # for every program in it)
            if s == "nix_build_t" or any(
                s in (policy.members(a) or ()) for a in ("userdomain", "virt_domain")
            ):
                return "secret", {"secrets": None, "one_secret": True}
            line = f'options.security.selinux.secretReaders.default ++ [ "{s}" ];'
            return "secret", {"secrets": f"security.selinux.secretReaders = {line}"}
    if c in FILE_CLASSES and path.startswith(SECRET_PATHS) and t != "cert_t":
        return "secret", {"secrets": None}
    if not fixes and (
        (c == "sock_file" and t == "var_run_t")
        or (c == "unix_stream_socket" and t in ("unconfined_service_t", "initrc_t"))
    ):
        return "socket", {}
    return None, {}


def booleans(policy, g, values):
    """[{boolean: {set, now, broad}}]: boolean_fixes() for a group of denials,
    the narrowest first: a boolean for this domain and this type before one
    for every port type or every daemon"""
    asks = (type_of(g["scontext"]), type_of(g["tcontext"]), g["tclass"], g["perms"], values)
    out = []
    for f in boolean_fixes(policy, *asks):
        broad = breadth(policy, *asks, f)
        out.append({b: {"set": v, "now": values[b], "broad": broad[b]} for b, v in f.items()})
    return sorted(out, key=lambda f: (width([x for v in f.values() for x in v["broad"]]), len(f)))


def explain(g, files, policy, values, memo):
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
        "verdict": [],
    }
    if g["path_note"]:
        r["path_note"] = g["path_note"]
        replaced = bool(REPLACED.search(g["path_note"]))
        if replaced or GONE.search(g["path_note"]):
            r["gone"] = g.get("files", 1)
            r |= {"replaced": True} if replaced else {}
            r |= {"names": g["names"]} if "names" in g else {}
    since = False
    if g["resolved"]:
        try:
            label = r["label"] = label_facts(g, g["resolved"], files, policy, values)
        except OSError as e:
            # (gone by now, or not for us to read: the record is all there is)
            r["path_note"] = f"its label cannot be read: {e.strerror}"
            if e.errno == errno.ENOENT:
                r |= {"gone": 1, "path": None}
            g = dict(g, resolved=None)
        else:
            if label.get("relabel_to"):
                r["verdict"].append("relabel")
            since = "changed_since" in label
            if since:
                g = dict(g, tcontext=label.get("relabel_to") or label["current"])
                t = r["target_now"] = type_of(g["tcontext"])
    missing = [x for x in (s, t) if not once(memo, ("type", x), partial(policy.has_type, x))]
    if missing:
        r["missing_types"] = missing
        r["verdict"].append("unknown-type")
        return r
    if once(memo, ("permissive", s), lambda: policy.permissive(s)):
        r["permissive_domain"] = True
    if once(memo, ("now", s, t, c, *perms), lambda: policy.allows(s, t, c, perms, values)):
        # (each container has two categories of its own, and what `:Z` gave it
        # has the same)
        if (
            s in CONTAINERS
            and t == "container_file_t"
            and not categories(g["tcontext"]) <= categories(g["scontext"])
        ):
            r["verdict"].append("categories")
            return r
        if since:
            r["verdict"] = r["verdict"] or ["relabelled-since"]
            return r
        r["allowed_now"] = True
        r["verdict"].append("allowed-now")
        return r
    option = next((OPTIONS[s, t, c, p] for p in perms if (s, t, c, p) in OPTIONS), None)
    if option:
        r["option"] = option
        r["verdict"].append("option")
    elif not (r["permissive"] or r.get("permissive_domain")):
        if s in INSTEAD:
            r["instead"] = INSTEAD[s]
        elif s != "init_t":  # (that would be a system without most of SELinux)
            r["stopgap"] = f'security.selinux.permissiveDomains = [ "{s}" ];'
    fixes = once(memo, ("booleans", s, t, c, *perms), lambda: booleans(policy, g, values))
    verdict, about = situation(g, policy, r.get("label", {}), fixes, values)
    if verdict:
        r["verdict"].append(verdict)
        r |= about
    if c in FILE_CLASSES:
        r["path_aliases"] = []
    if c in FILE_CLASSES and not verdict and s not in CONTAINERS:
        r["path_aliases"] = alias_fixes(g, s, t, r.get("label", {}), files, policy, values, memo)
        if r["path_aliases"] and shared(r["path_aliases"][0]["path"], s, files):
            r["alias_too_wide"] = r["path_aliases"][0]["path"]
            r["path_aliases"] = []
        if r["path_aliases"]:
            r["verdict"].append("alias")
    if c in PROTOCOLS:
        r["ports"] = port_fixes(policy, g, s, t, values, memo)
        if r["ports"]:
            r["verdict"].append("port")
    r["booleans"] = fixes
    if fixes:
        r["verdict"].append("boolean")
    unread = r.get("label", {}).get("unread")
    if t == "nix_store_t" and "execute" in perms and not r["verdict"] and s not in CONTAINERS:
        r["verdict"] += [] if unread else ["store"]
    if not r["verdict"]:
        # a file whose label could not be checked: only the booleans are ruled out
        if c in FILE_CLASSES and (not g["resolved"] or unread):
            r["verdict"].append("no-boolean")
        else:
            r["verdict"].append("policy")
    return r


def onoff(v):
    return "on" if v else "off"


def some(first, n):
    """The first of n things, and how many more there are"""
    return ", ".join(first) + (f" and {n - len(first)} more" if n > len(first) else "")


def render(r, told=None):
    """A result, or the Entry.result() of several, as text. told: what the text
    says only once, as far as it has been said (a set, this adds to it)"""
    r = safe(r)
    told = set() if told is None else told

    def first(what):
        new = what not in told
        told.add(what)
        return new

    if r["verdict"] == ["selinux-error"]:
        last = f"last at {r['last']}, " if r["last"] else ""
        return (
            f"SELinux error {r['count']}x ({r['type']}): {last}not a denial. The policy refused"
            " a context or a transition. As logged, not checked here:\n"
            f"  {r['record']}"
        )
    if r["verdict"] == ["cut-off"] and r["type"] != "USER_AVC":
        return (
            f"denied {r['count']}x, a record cut off ({r['type']}): its contexts cannot be read"
            " (the record is damaged, or has ssid= or tsid= for a context the kernel did not know)."
            " As logged, not checked here:\n"
            f"  {r['record']}"
        )
    if r["verdict"] == ["cut-off"]:
        return (
            f"denied {r['count']}x, a record cut off ({r['type']}): what the caller wrote"
            " into it (a command line) filled it, or ausearch -i rewrote that, so it may not"
            " say who was denied, or say it wrong (ausearch --raw output is read as logged)."
            " As logged, not checked here:\n"
            f"  {r['record']}"
        )
    perms = " ".join(r["perms"])
    target = r.get("target_now", r["target"])  # what the advice is for
    lines = [
        f"denied {r['count']}x: {r['source']} -> {r['target']} {r['class']} {{ {perms} }}"
        + (f" (by {some(r['comms'], r.get('programs', 0))})" if r["comms"] else "")
    ]
    several = r.get("examples", [])  # (of an entry with one file: none)
    if r.get("known"):  # (short: a healthy machine has these at every boot)
        named = several or [r["path"]] * bool(r["path"])
        about = f" ({some(named, r.get('files', 1))})" if named else ""
        about = about if r["class"] in FILE_CLASSES else ""
        return f"{lines[0]}\n  known and harmless, nothing to do: {r['known']}{about}"
    if r.get("permissive_domain"):
        lines.append(f"  logged, never refused: {r['source']} is a permissive domain of the policy")
    elif r["permissive"]:
        lines.append("  logged, not refused (permissive=1)")
    if r.get("gone"):
        named = several or [r["name"]] * bool(r["name"])
        n = r.get("files", r["gone"])
        # (a program that replaces its file at each write will be refused again)
        how = "replaced by another file since" if r.get("replaced") else None
        lines.append(f"  {how or 'gone now, renamed or replaced'}: {some(named, n)}")
        if r["verdict"] == ["no-boolean"] and not r.get("replaced"):
            lines.append("  => no boolean allows this, and its label cannot be checked any more")
            return "\n".join(lines)
    elif several:
        what = "files" if r["class"] in FILE_CLASSES else "at"
        what += "" if r["path"] or what == "at" else " that cannot be found"
        lines.append(f"  {what}: {some(several, r['files'])}")
    elif r["class"] in FILE_CLASSES:
        if r["path"]:
            lines.append(f"  file: {r['path']}")
        else:
            note = r.get("path_note", "")
            said = f"; the record says {r['name']}" if r["name"] and r["name"] not in note else ""
            lines.append(f"  file: cannot resolve the path; {note}{said}")
    elif r["name"]:
        lines.append(f"  at: {r['name']}")
    if r.get("path_note") and r["path"] and not several:
        lines.append(f"    ({r['path_note']})")
    lab = r.get("label")
    if lab:
        cur = lab["current"] or "no label"
        ref = "the label manifest gives" if "manifest" in lab else "the file contexts give"
        want = lab.get("manifest", lab.get("expected"))
        if lab.get("changed_since"):
            lines.append(f"  label: {cur} now, was {lab['changed_since']} at the denial")
        if lab.get("relabel_to"):
            how = ""
            if lab.get("customizable"):
                how = f" ({type_of(cur)} is a customizable type, which plain restorecon keeps)"
            fixes, n = r.get("fixes") or [lab["fix"]], r.get("fixes_all", 1)
            run = f" {fixes[0]}" if n == 1 else "\n     ".join(["", *fixes])
            run += f"\n     and {n - len(fixes)} more (--json has them all)" * (n > len(fixes))
            lines.append(
                f"  label: {cur}; {ref} {lab['relabel_to']}{how}"
                f"\n  => relabel would change it to {lab['relabel_to']}: run{run}"
            )
            if "allowed_after" in lab:
                lines.append(
                    "     with that label the policy allows this access"
                    if lab["allowed_after"]
                    else f"     the policy denies this access to {type_of(lab['relabel_to'])} too"
                )
        elif lab.get("unread"):
            lines.append(f"  label: {cur} (the {lab['unread']} could not be read: not compared)")
        elif lab.get("mount"):
            lines.append(
                f"  label: {cur}. Its file system ({lab['mount']}) keeps no labels of its own, or"
                " is mounted with one for all. The mount gives it, and only its options can"
                " change it (context=)"
            )
        elif want:
            lines.append(f"  label: {cur}, what {ref} it")
        elif "manifest" in lab:
            lines.append(
                f"  label: {cur}; a store path the label manifest does not list. It carries"
                " the store's default label (not checked here)"
            )
        else:
            lines.append(f"  label: {cur}; the file contexts give it no label")
    if r.get("missing_types"):
        lines.append(
            f"  {', '.join(r['missing_types'])}: not a type of the loaded policy,"
            " so the policy was not consulted"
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
        return "\n".join(lines)
    if "relabelled-since" in r["verdict"]:
        lines.append(
            f"  this label came after the denial: the policy allows this access to {target}"
        )
        lines.append(
            "  => nothing left to do, but a service that failed on it needs a restart. If it is"
            " refused again, that denial says why"
        )
        return "\n".join(lines)
    if r.get("allowed_now"):
        lines.append(
            "  the loaded policy's allow rules grant this with the booleans as they are now:"
            " the denial was not for a missing allow rule (a constraint, an ioctl command"
            " filter, or a boolean or policy that has changed since)"
        )
        lines.append("  => nothing to change now. If it comes back, report it (denial report)")
        return "\n".join(lines)
    if "volume" in r["verdict"]:
        lines += [
            "  => a container may use a directory of the host if its volume asks for that: with"
            " `:Z` (this container alone) or `:z` (several), as in ./project:/data:Z",
            "     That relabels all that is in it: never do it to a home or /var/lib. A directory"
            " that services of the host use too, or that a tmpfiles rule makes (which resets"
            " `:Z`): open it to all containers instead:",
            '     security.selinux.pathAliases."<directory>" = "/srv/containers";',
        ]
    if "start" in r["verdict"]:
        lines.append(
            "  => systemd does not start programs from here. Put it into the configuration"
            " (ExecStart= with its package), or have the unit's script start it, unconfined"
            + (f":\n     script = {r['script']};" if r["script"] else "")
        )
    if "secret" in r["verdict"]:
        if r["secrets"]:
            lines += [
                "  => security.selinux.secretReaders decides who may read this secret, and"
                f" {r['source']} is not in it. If the file holds variables, have systemd read it"
                " for the service (EnvironmentFile=). Else add the domain to your list. It may then"
                " read every secret and ACME key whose owner and mode allow it (docs/recipes.md)."
                " Without a list of your own:",
                f"     {r['secrets']}",
            ]
        elif r.get("one_secret"):
            lines.append(
                f"  => a secret, and {r['source']} may read none of them. If it needs this one,"
                " label this one secret with a line in security.selinux.policy.extraFileContexts"
                " (docs/recipes.md, Secrets)"
            )
        else:
            lines.append(
                "  => a secret: most confined services may not read one below /run without a label"
                " for it (docs/recipes.md). Have systemd read it for the service"
                " (EnvironmentFile=)"
            )
    if "socket" in r["verdict"]:
        who = (
            "if the service behind this socket runs unconfined (sudo selinux-why --service"
            " <unit>), no"
            if r["class"] == "sock_file"
            else f"{target}: a service without a domain of its own. No"
        )
        lines.append(
            f"  => {who} label or boolean lets {r['source']} connect to it: have it listen on a"
            " port"
        )
    if "store" in r["verdict"]:
        lines.append(
            "  => the program belongs to no system that was activated (nix build, nix profile,"
            " nix copy): only logins may run those. Add it to the configuration. For a service,"
            " ExecStart= with its package is enough"
        )
    aliases = r.get("path_aliases")
    if aliases:
        lines.append(
            "  => the file contexts have no entry of its own for this path."
            f" If {aliases[0]['path']} holds the service's data, label it like a path whose type"
            f" {r['source']} may {' '.join(r['perms'])} (pick the one that fits), then switch:"
        )
        lines += [f"     {a['nix']}  ({a['type']})" for a in aliases]
        lines.append(
            f"     everything below {aliases[0]['path']} gets this label:"
            " nothing else may be in there"
        )
    if r.get("alias_too_wide"):
        lines.append(
            f"  => {target} is the type the file contexts give paths they have no entry for."
            f" An alias would relabel all that is below it, so no alias for {r['alias_too_wide']}"
            f" itself: put the data of {r['source']} in a directory of its own, and alias that"
            " (security.selinux.pathAliases)"
        )
    if "name_connect" in r["perms"]:
        lines.append(
            f"  => if {r['source']} is not meant to connect there, this can be an attack (a"
            " service taken over calls out): find out what it is before you allow it"
        )
    ports = r.get("ports")
    if ports:
        p = ports[0]
        lines.append(
            f"  => {p['protocol']} port {p['port']} is {target}: label it with a type"
            f" {r['source']} may {' '.join(r['perms'])}:"
        )
        # (one list: a second definition of the option is an error)
        entry = p["nix"].removeprefix("security.selinux.ports = [ ").removesuffix(" ];")
        lines.append(f"     {p['nix']}" if first("ports") else f"     in the same list: {entry}")
        if len(ports) > 1:
            lines.append(f"     (or {', '.join(x['type'] for x in ports[1:])})")
    for fix in r.get("booleans", []):
        names = " ".join(f"{b} {onoff(v['set'])}" for b, v in fix.items())
        now = ", ".join(f"{b} is {onoff(v['now'])}" for b, v in fix.items())
        keep = "; ".join(
            f"security.selinux.booleans.{b} = {str(v['set']).lower()}" for b, v in fix.items()
        )
        lines.append(f"  => setsebool {names} would allow this (now {now})")
        for v in fix.values():
            for a in v.get("broad", []):
                if "source" in a:
                    lines.append(
                        f"     broad: the rule is for {a['source']} ({a['domains']} domains),"
                        f" not only {r['source']}"
                    )
                else:
                    lines.append(
                        f"     broad: it allows {' '.join(r['perms'])} to every type of"
                        f" {a['target']} ({a['types']} types), not only {target}"
                    )
        lines.append(
            "     until the next boot, or a switch that changes its value or default."
            f" To keep it: {keep}"
        )
    if r.get("option"):
        lines.append(f"  => {r['option']}")
    if "policy" in r["verdict"] and not r.get("alias_too_wide"):
        lines.append(f"  => {VERDICT_POLICY}")
    elif "no-boolean" in r["verdict"]:
        lines.append("  => no boolean allows this. The file's label was not checked")
    elif "booleans" in r and not r["booleans"]:
        lines.append("  booleans: none would allow this")
    if "policy" in r["verdict"] or "no-boolean" in r["verdict"]:
        if r["permissive"] or r.get("permissive_domain"):
            if first("logged"):
                lines.append(
                    "  => logged, not refused: nothing breaks now. Report it if the service"
                    " needs this"
                )
        elif r["source"] == "init_t":
            lines.append(
                "  => refused to systemd itself. Report it if a unit fails or lacks something"
            )
    if r.get("instead"):
        lines.append(f"  => {r['instead']}")
    if r.get("stopgap"):
        lines.append(f"  => stopgap: {r['stopgap']}")
        if first("stopgap"):
            lines.append(
                "     only that domain is then refused nothing (what it does is still logged)."
                " The rest stays enforcing"
            )
    return "\n".join(lines)


def cause(r):
    """What the denials of one entry of the text have in common: who was
    refused what kind of thing, and what fixes it. The files, the programs and
    the permissions can differ."""
    if r["verdict"] in AS_LOGGED:
        return repr([r["verdict"], r["type"], r["record"]])
    same = [r.get(k) for k in ("verdict", "known", "source", "target", "class")]
    if r.get("known"):
        return repr(same)
    lab = r.get("label") or {}
    return repr(
        same
        + [r.get(k) for k in ("permissive", "permissive_domain", "alias_too_wide", "secrets")]
        + [r["path"] is None, bool(r.get("gone")), r.get("replaced"), "manifest" in lab]
        + [type_of(lab.get(k)) for k in ("current", "changed_since", "relabel_to")]
        + [lab.get(k) for k in ("customizable", "allowed_after", "unread", "mount")]
        + [[x["nix"] for x in r.get(k) or ()] for k in ("path_aliases", "ports")]
        + [[(b, v["set"]) for b, v in f.items()] for f in r.get("booleans") or ()]
    )


class Few:
    """The first SHOW_FEW of many different things, and how many there are"""

    def __init__(self):
        self.first, self.seen = [], set()

    def add(self, x):
        """Whether x is a new one"""
        new = x is not None and hash(x) not in self.seen
        if new:
            self.seen.add(hash(x))
            self.first += [x] * (len(self.first) < SHOW_FEW)
        return new


class Entry:
    """One entry of the text: the results that have the same cause()"""

    def __init__(self, r):
        self.r = dict(r, count=0)
        self.perms, self.comms, self.files = {}, Few(), Few()
        self.unnamed = 0  # files that are gone, but those a result names
        self.wrong = {}  # directory: [how many files in it to relabel, the first, its fix]

    def add(self, r, home=None):
        """home: the home r's file is in, if all in there is to be relabelled"""
        self.r["count"] += r["count"]
        self.perms |= dict.fromkeys(r["perms"])
        for c in r.get("comms", ()):
            self.comms.add(c)
        path, fix = r.get("path"), (r.get("label") or {}).get("fix")
        names = r.get("names") or [path or r.get("name")]
        self.unnamed += r.get("gone", 1) - len(names)
        if not any([self.files.add(x) for x in names]) or not fix:
            return
        top = home or os.path.dirname(path)
        # (-F takes a type somebody chose from every file, the store has a
        # manifest of its own, and in a directory of many services -R takes long
        # and undoes every chcon: none of them for a whole directory)
        if r["label"].get("customizable") or top in ("/", "/nix", *SHARED):
            top = path
        if not fix.startswith("restorecon"):
            top = fix
        these = self.wrong.setdefault(top, [0, path, fix])
        these[0] += 2 if home else 1

    def fixes(self):
        """The commands that relabel its files: one for each directory, but for
        none that is below another's"""
        whole = {top for top, (n, _, _) in self.wrong.items() if n > 1}
        out = []
        for top, (_n, path, fix) in self.wrong.items():
            at = top if top in whole else path
            above = {at[:i] for i, c in enumerate(at) if c == "/"}
            if above & whole or (top not in whole and path in whole):
                continue
            if top in whole and fix.startswith("restorecon"):
                fix = f"restorecon -Rv {quoted(selinux_lib.setfiles_path(top))}"
            out.append(fix)
        return out

    def result(self):
        """The entry as a result: the first one's, with what they have together"""
        if self.r["verdict"] in AS_LOGGED:
            return self.r
        r = dict(self.r, perms=list(self.perms), comms=self.comms.first)
        r["programs"] = len(self.comms.seen)
        n = len(self.files.seen) + self.unnamed
        if n > 1:
            r |= {"files": n, "examples": self.files.first}
        fixes = self.fixes()
        return r | {"fixes": fixes[:SHOW_FEW], "fixes_all": len(fixes)} if fixes else r


def render_all(results, homes=(), hide=None):
    """(the results as text, one for each cause(), the lines to end with).
    The known and harmless denials come first, so that the end, which a
    terminal shows, is what somebody has to look at. Of the entries alike in
    all but the answer (a line for each port) the first SHOW_ALIKE, and how
    many more there are. homes: the directories of people; hide: what leaves
    out of an entry what a report must not have (redact())."""
    entries = {}  # cause: Entry
    alike = {}  # types and class: [the causes, the kinds of those not shown, the first of them]
    total = collections.Counter()
    lost = {}  # the homes with files that have no label of a home
    for r in results:
        key, path = cause(r), r.get("path") or ""
        lab = r.get("label") or {}
        home = None
        if type_of(lab.get("current")) == "default_t" and lab.get("relabel_to"):
            home = next((h for h in homes if path == h or path.startswith(h + "/")), None)
            lost |= {home: None} if home else {}
        if key not in entries:
            same = ("verdict", "known", "source", "target", "class")
            same = ("verdict", "type") if r["verdict"] in AS_LOGGED else same
            these = alike.setdefault(repr([r.get(k) for k in same]), [set(), None, None])
            if hash(key) in these[0]:
                continue
            these[0].add(hash(key))
            total[kind(r)] += 1
            if len(these[0]) > SHOW_ALIKE:
                these[1] = these[1] or collections.Counter()
                these[1][kind(r)] += 1
                these[2] = these[2] or safe(r)
                continue
            entries[key] = Entry(r)
        entries[key].add(r, home)
    texts, told = [], set()
    for e in sorted(entries.values(), key=lambda e: not e.r.get("known")):
        r = e.result()
        texts.append(render(hide(r) if hide else r, told))
    for causes, rest, r in alike.values():
        if r:
            if r["verdict"] == ["selinux-error"]:
                what = f" SELinux errors ({r['type']})"
            elif r["verdict"] == ["cut-off"]:
                what = f" records cut off ({r['type']})"
            else:
                what = f": {r['source']} -> {r['target']} {r['class']}"
                what += f", {summary(rest).partition(': ')[2]}"
            texts.append(f"and {len(causes) - SHOW_ALIKE} more{what}; --json has them all")
    end = [shown(summary(total))]
    if lost:
        where = ["<home>"] if hide else [shown(quoted(h)) for h in lost]
        end.insert(
            0,
            f"files in {', '.join(where)} are labelled default_t, which confined programs may not"
            f" use. To fix them all: sudo restorecon -Rv {' '.join(where)}",
        )
    return texts, end


# what fixes a denial, in the order a summary counts it by
FIXES = (
    ({"known"}, "known and harmless"),
    ({"relabel"}, "fixable by relabel"),
    ({"alias"}, "by alias"),
    ({"port"}, "by port"),
    ({"boolean"}, "by boolean"),
    ({"option"}, "by option"),
    ({"allowed-now", "relabelled-since"}, "allowed now"),
    ({"volume", "categories", "start", "secret", "socket", "store"}, "with advice of its own"),
    ({"unresolved"}, "unresolved"),
)


def kind(r):
    """What summary() counts a result as: the text of FIXES, None for an SELinux error"""
    if r["verdict"] == ["selinux-error"]:
        return None
    tags = set(r["verdict"]) | ({"known"} if r.get("known") else set())
    return next((text for fix, text in FIXES if fix & tags), "unresolved")


def summary(counts):
    """One line: how many results there are of each kind() (a Counter)."""
    parts = []
    fixable = False
    for _, what in FIXES:
        if counts[what]:
            text = f"fixable {what}" if what.startswith("by ") and not fixable else what
            fixable = fixable or text.startswith("fixable")
            parts.append(f"{counts[what]} {text}")
    errors = counts[None]
    n = sum(counts.values()) - errors
    line = f"{n} kind{'s' if n != 1 else ''} of denial" + (": " + ", ".join(parts) if parts else "")
    if errors:
        line += f"; {errors} SELinux error{'s' if errors != 1 else ''}"
    return line


def read_below(root, path):
    """The text of path below root, stripped; None when it cannot be read."""
    try:
        with open(os.path.join(root, path.lstrip("/")), errors="surrogateescape") as f:
            return f.read().strip()
    except OSError:
        return None  # skip-ok: the callers tell a missing file from one they cannot read


def status(root="/", boot=True, every=False):
    """The status header: lines on the mode, the relabel, and the booleans
    whose value now differs from the configuration's, with the Nix line that
    keeps each. boot: the denials are this boot's, from the audit log; every:
    every boot's."""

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
        first = os.path.lexists(os.path.join(root, FIRST_BOOT.lstrip("/")))
        if first and (mode, want) == ("permissive", "enforcing"):
            line += (
                " on this boot, which labelled the files for the first time. The next boot enforces"
            )
        elif want and want != mode:
            back = int(want == "enforcing")
            line += (
                f" (the configuration says {want}. To go back: sudo setenforce {back}."
                f' To keep it: security.selinux.mode = "{mode}";)'
            )
        out.append(line)
    if os.path.exists(os.path.join(root, "var/lib/selinux/relabel-pending")):
        out.append(
            "relabel: pending for paths too broad to relabel on a switch."
            " To apply: sudo touch /var/lib/selinux/autorelabel and reboot"
        )
    state = os.path.join(root, "var/lib/selinux")
    # (asked for already: the next boot does it)
    asked = os.path.exists(os.path.join(state, "autorelabel"))
    if os.path.exists(os.path.join(state, "relabel-gave-up")) and not asked:
        out.append(
            "relabel: failed and not tried again (files may lack labels)."
            " To retry: sudo touch /var/lib/selinux/autorelabel and reboot"
        )
    if asked:
        out.append(
            "relabel: asked for, and runs at the next boot (files may lack labels until then)"
        )
    # (a directory only root may look into: no marker is seen without that)
    if enforce is not None and os.access(state, os.X_OK):
        if not os.path.exists(os.path.join(state, ".relabelled")):
            out.append(
                "relabel: no full relabel has gone through yet (files may lack labels)."
                " The next boot tries again. To see why:"
                " sudo journalctl -b -u selinux-relabel -u selinux-relabel-mounts"
            )
    if os.path.exists(os.path.join(root, LABEL_FAILED.lstrip("/"))):
        out.append(
            "relabel: labelling the store failed on this boot (programs may lack labels)."
            " To see why: sudo journalctl -b -u selinux-label"
        )
    if os.path.exists(os.path.join(root, "var/lib/selinux/relabel-failures")):
        # the wording of the login notice (modules/selinux.nix)
        out.append(
            "relabel: could not label some files (listed in /var/lib/selinux/relabel-failures)."
            " They show up as denials. Once they are fixed, a full relabel clears the list:"
            " sudo touch /var/lib/selinux/autorelabel and reboot"
        )
    if boot:
        out.append(f"audit log: read ({'every' if every else 'this'} boot's denials)")
    conf = read("/run/current-system/selinux/policy/booleans")
    if conf is None and enforce is not None:
        out.append("booleans: no list of the configured ones: not compared")
    unread = []
    for entry in (conf or "").split("\n"):
        name, _, value = entry.partition("=")
        if not name or "/" in name or value not in ("0", "1"):
            continue
        running = f"{SELINUXFS}/booleans/{name}"
        now = read(running)
        if now is None and os.path.lexists(os.path.join(root, running.lstrip("/"))):
            unread.append(name)
        if not now or now.split()[0] == value:
            continue
        on = now.split()[0] == "1"
        out.append(
            f"boolean {name} is {onoff(on)}, the configuration says {onoff(value == '1')}."
            f" To go back: sudo setsebool {name} {onoff(value == '1')}."
            f" To keep it: security.selinux.booleans.{name} = {str(on).lower()};"
        )
    if unread:
        out.append(
            f"booleans: cannot read the running value of {len(unread)}"
            f" ({', '.join(unread[:5])}{', ...' if len(unread) > 5 else ''}): not compared"
        )
    return [shown(x) for x in out]


# --- --report: a block to paste into an issue ------------------------------------

STORE_PREFIX = selinux_lib.STORE + "/"
# the fields of an SELinux error's record a report shows, by what they may
# hold. All else in a record can be a name, a path or a command line
ERROR_FIELDS = re.compile(
    r"(?<![^\s'])(?:op=(?:security_[a-z_]+|set[a-z]*con|setxattr|fscreate|[a-z]*transition|pam_selinux)"
    r"|(?:res|result|seresult)=(?:success|failed|denied|yes|no|[01])"
    r"|[st]class=[a-z0-9_]+|permissive=[01]"
    r"|[a-z_-]*context=(?P<q>\"?)\w+:\w+:\w+(?::[sc0-9.,:-]+)?(?P=q))(?=[\s']|$)"
)
# the fields of a result a report shows as they are: types, contexts, numbers
# and the text of this tool
PUBLIC = (
    ("source", "target", "target_now", "class", "perms", "count", "last", "permissive")
    + ("scontext", "tcontext")
    + ("verdict", "missing_types", "allowed_now", "permissive_domain", "option", "stopgap")
    + ("ports", "booleans", "known", "type", "instead", "secrets")
    + ("gone", "replaced", "files", "programs", "fixes_all")
)


def people(root="/"):
    """{account name: home} of the people on this system"""
    found = {}
    for line in (read_below(root, "/etc/passwd") or "").split("\n"):
        f = line.split(":")
        # (a person: by the home, the number, or a login shell; postgres and git
        # have one too, but their home is a service's)
        if len(f) > 6 and f[2].isdecimal() and f[2] != "0" and not re.match("nixbld|nobody", f[0]):
            shell = os.path.basename(f[6]) not in ("nologin", "false", "")
            shell = shell and not f[5].startswith(("/var/", "/run/"))
            if f[5].startswith("/home/") or shell or 1000 <= int(f[2]) < 30000:
                found[f[0]] = f[5]
    return found


def homes(root="/"):
    """The homes of people(): no directory that has more than one person's files"""
    return [h for h in people(root).values() if h.startswith("/") and h not in ("/", *SHARED)]


def own_names(root="/"):
    """A pattern for the names of this host and of the people on it, which a
    store path can hold (nixos-system-<host>)"""
    names = {read_below(root, "/proc/sys/kernel/hostname"), read_below(root, "/etc/hostname")}
    names |= set(people(root))
    names = [re.escape(n) for n in names - {None, "", "nixos", "localhost"}]
    return re.compile(rf"(?i)(?<![a-z0-9])(?:{'|'.join(names)})(?![a-z0-9])" if names else "(?!)")


def programs(root="/"):
    """(command names, store packages) of this system's programs: those its
    services start and those in its path; the names as the kernel cuts them"""
    path = os.path.join(root, "run/current-system/sw/bin")
    found = {}
    try:
        for name in os.listdir(path):
            found[name] = os.path.realpath(os.path.join(path, name))
    except OSError:
        pass  # skip-ok: no such directory: the report leaves out more names
    try:
        with open(os.path.join(root, REPORT.lstrip("/"))) as f:
            units = json.load(f).values()
        for u in units:
            if u and "program" in u:
                found[os.path.basename(str(u["program"]))] = str(u["program"])
    except (OSError, ValueError, AttributeError, TypeError):
        pass  # skip-ok: no such list: the report leaves out more names
    tops = {selinux_lib.store_top(p) for p in found.values() if p.startswith(STORE_PREFIX)}
    return {n[:15] for n in found}, tops


STORED = STORE_PREFIX + "<path>"


def redact_record(r):
    if r["verdict"] == ["cut-off"]:
        # (the contexts can be the caller's text too)
        m = re.search(r"avc:\s+denied\s+\{[a-z_ ]*\}", r["record"])
        return (m.group(0) + " " if m else "") + "<left out>"
    return " ".join([m.group(0) for m in ERROR_FIELDS.finditer(r["record"])] + ["<left out>"])


def redact(r, own=re.compile("(?!)"), known_programs=frozenset(), tops=frozenset()):
    """What of a result is known to be public (see PUBLIC): not the paths
    outside the store, or in a package that has none of the system's programs
    (tops; a document can be in the store too), the names of files, or a
    command that is no program of this system."""
    if r["verdict"] in AS_LOGGED:
        return {k: v for k, v in r.items() if k in PUBLIC} | {"record": redact_record(r)}

    def public(p):
        # (a record can name /nix/store/../../home)
        if not p.startswith(STORE_PREFIX) or os.path.normpath(p) != p or own.search(p):
            return False
        return selinux_lib.store_top(p) in tops

    def stored(p):
        return p.startswith(STORE_PREFIX) and os.path.normpath(p).startswith(STORE_PREFIX)

    out = {k: v for k, v in r.items() if k in PUBLIC}
    out["comms"] = sorted(
        {
            c if public(c) or (c in known_programs and not own.search(c)) else "<program>"
            for c in r.get("comms", [])
        }
    )
    path, name = r.get("path"), r.get("name")
    out["path"] = path and (path if public(path) else STORED if stored(path) else "<path>")
    out["name"] = name and (name if public(name) else "<name>")
    if r.get("path_note"):
        out["path_note"] = "how it was looked for is left out (--include-paths shows it)"
    if r.get("examples"):
        private = "<path>" if path else "<name>"
        shows = [p if public(p) else STORED if stored(p) else private for p in r["examples"]]
        out["examples"] = list(dict.fromkeys(shows))

    def command(fix):
        words = re.match(r"restorecon(?: -\w+)+ ", fix)
        return words[0] + "<path>" if words and not public(path) else fix

    if r.get("label"):
        lab = out["label"] = dict(r["label"])
        lab |= {"fix": command(lab["fix"])} if "fix" in lab else {}
    if r.get("fixes"):
        out["fixes"] = list(dict.fromkeys(command(x) for x in r["fixes"]))
    if "script" in r:  # (it has the path)
        out["script"] = None
    if r.get("alias_too_wide"):
        out["alias_too_wide"] = "<dir>"
    out["path_aliases"] = [
        {
            "path": "<dir>",
            "like": a["like"],
            "type": a["type"],
            "nix": f'security.selinux.pathAliases."<dir>" = {nix_string(a["like"])};',
        }
        for a in r.get("path_aliases") or []
    ]
    return out


def facts(root="/"):
    """The lines a report starts with: what runs, and its versions."""
    conf = read_below(root, "/etc/selinux/config") or ""
    stype = next(
        (x.split("=", 1)[1].strip() for x in conf.splitlines() if x.startswith("SELINUXTYPE=")),
        "unknown",
    )
    # (not nixos-version, system.nixos.label: it can hold any name)
    build = re.search(
        r'^BUILD_ID="?([\w.]+)"?$', read_below(root, "/etc/os-release") or "", re.MULTILINE
    )
    return [
        "nixos-selinux: (the revision of the nixos-selinux input in your flake.lock)",
        "NixOS: " + (build.group(1) if build else "unknown"),
        f"policy: fedora (SELINUXTYPE={stype})",
    ]


def report(results, head, include_paths=False, root="/", notes=(), homes=()):
    """A Markdown block for the issue template: the header lines and the
    denials, in a fence no line of them can close."""
    hide = None
    if not include_paths:
        own = own_names(root)
        known_programs, tops = programs(root)
        hide = partial(redact, own=own, known_programs=known_programs, tops=tops)
    if not any(x.startswith("relabel:") for x in head):
        head = head + ["relabel: nothing pending"]
    body = [shown(x) for x in head] + [""]
    texts, end = render_all(results, homes, hide)
    if texts:
        body += [text + "\n" for text in texts] + end
    elif not notes:
        body.append("no denials and no SELinux errors")
    # (without the names of the files)
    body += [f"part of the input was not read: {what}" for _where, what in notes]
    text = "\n".join(body)
    runs = [len(m) for m in re.findall(r"`+", text)]
    fence = "`" * max([3] + [n + 1 for n in runs])
    note = (
        "Paths outside /nix/store are shown. Check them before you post."
        if include_paths
        else "Paths but those of this system's programs, file names, host and account names, and"
        " commands that are no program of this system are left out"
        " (selinux-why --report --include-paths keeps the paths and names)."
    )
    return f"### selinux-why --report\n\n{fence}text\n{text}\n{fence}\n\n{note}\n"


# --- --service: what a service's domain may do, and how to widen it ---------------

REPORT = "/run/current-system/selinux/domains/report.json"
CGROUP = "/sys/fs/cgroup"
# the most lines of each list --service prints (--json has them all)
SHOW = 8


# what a service needs to keep data of its own in files of a type
KEEP = {"create", "open", "write"}
# rules on these, and recvfrom, are for networks that carry labels (IPsec,
# CIPSO): on any other they give nothing
LABELLED_NETWORK = {"association", "peer"}


def unit_name(name):
    # (a dot alone says nothing: phpfpm-cloud.example.org)
    return name if name.endswith(".service") else name + ".service"


def service_domain(unit, root="/"):
    """(domain, how it is known): the domain the unit's first process runs
    in; when it does not run, the build's prediction; (None, why) when
    neither tells."""
    pids = selinux_lib.units(os.path.join(root, CGROUP.lstrip("/"))).get(unit, [])
    proc = os.path.join(root, "proc")
    unread = None  # a pid that runs, but whose domain cannot be read
    runs = []
    for pid in pids:
        dom = selinux_lib.domain_of(proc, pid)
        if dom:
            runs.append((dom, pid))
        elif os.path.lexists(os.path.join(proc, str(pid), "attr", "current")):
            unread = unread or pid
    if runs:
        dom, pid = runs[0]
        others = sorted({d for d, _ in runs} - {dom})
        also = f", others of its processes as {', '.join(others)}" if others else ""
        return dom, f"runs as {dom} (pid {pid}){also}"
    try:
        with open(os.path.join(root, REPORT.lstrip("/"))) as f:
            known = json.load(f)
        # (an instance started by hand is only known as its template)
        pred = known.get(unit) or known.get(re.sub("@.*", "@.service", unit))
    except (OSError, ValueError, AttributeError):
        pred = None
    how = f"pid {unread} runs, but its domain cannot be read" if unread else "not running"
    if isinstance(pred, dict) and isinstance(pred.get("domain"), str):
        return pred["domain"], f"{how}, the build predicts {pred['domain']}"
    return None, f"{how}, and the build's domain report does not list it"


def port_ranges(policy):
    """{type: ["tcp 80", "udp 1024-65535", ...]}"""
    out = collections.defaultdict(list)
    for t, proto, low, high in sorted(policy.portcons(), key=lambda x: (x[0], x[1], x[2])):
        out[t].append(f"{proto} {low}" + (f"-{high}" if high != low else ""))
    return out


def service_access(domain, policy, files, values, unit=None):
    """What `domain` may do that people commonly need, as the booleans are
    now: {ports: [{type, protocols, ports, nix}], files: [{type, like}],
    booleans: [{name, set, broad, nix}]}. The types and paths most like the
    domain or the unit come first."""

    def expand(t):
        m = policy.members(t)
        return set(m) if m is not None else {t}

    port_types = set(policy.port_types())
    bind = collections.defaultdict(set)  # port type -> protocols
    direct = set()  # port types a rule names itself, not through an attribute
    may = collections.defaultdict(set)  # file type -> those of KEEP
    widen = {}
    for target, tclass, perms, rule in policy.rules_from(domain):
        if tclass in LABELLED_NETWORK or perms == {"recvfrom"}:
            continue
        if rule.active(values):
            if "name_bind" in perms and tclass in PROTOCOLS:
                for t in expand(target) & port_types:
                    bind[t].add(PROTOCOLS[tclass])
                if target in port_types:
                    direct.add(target)
            if tclass == "file" and perms & KEEP:
                for t in expand(target):
                    may[t] |= perms & KEEP
            continue
        for b in sorted(rule.booleans):
            if b not in values or not rule.active(dict(values, **{b: not values[b]})):
                continue
            w = widen.setdefault(b, {"name": b, "set": not values[b], "broad": []})
            w["broad"] += [
                x for x in rule_breadth(policy, rule, domain, None) if x not in w["broad"]
            ]

    write = {t for t, perms in may.items() if perms == KEEP}

    def mine(t):
        return 0 if t.startswith(stem(domain) + "_") else 1

    ranges = port_ranges(policy)
    ports = []

    # the type named most like the domain first (ssh_port_t for sshd_t; a
    # shared start of 3 letters or more), then those a rule of the domain
    # names itself before those it has through an attribute (often other
    # services' ports), then the one with the most ports (http_port_t before
    # http_cache_port_t)
    def like_domain(t):
        n = common(stem(domain), t)
        return n if n >= 3 else 0

    order = sorted(
        bind,
        key=lambda t: (t in GENERIC_PORTS, -like_domain(t), t not in direct, -len(ranges[t]), t),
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
    # a directory tree of the file contexts for each type: one that names the
    # domain or the unit (/var/lib/nginx for httpd_t in nginx.service), else
    # one for data (below /var or /srv), else any; the shortest of them
    names = {stem(domain)} | ({unit.removesuffix(".service")} if unit else set())

    def rank(path):
        parts = path.strip("/").split("/")
        return (not names & set(parts), parts[0] not in ("var", "srv"), len(path), path)

    like = {}
    for spec, kind, context in files.contexts():
        m = TREE.fullmatch(spec)
        t = type_of(context)
        if m and kind in (None, "-d") and t in write and t not in GENERIC:
            path = m.group(1).replace("\\.", ".")
            if t not in like or rank(path) < rank(like[t]):
                like[t] = path
    written = [
        {"type": t, "like": like[t]} for t in sorted(like, key=lambda t: (mine(t), rank(like[t])))
    ]
    booleans = []
    # the domain's own first: not broad, named after it
    for w in sorted(widen.values(), key=lambda w: (width(w["broad"]), mine(w["name"]), w["name"])):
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
        r["note"] = "not confined: SELinux restricts it little or not at all. Nothing to widen"
        return r
    if policy.permissive(domain):
        r["note"] = f"{domain} is a permissive domain: what it does is logged, never refused"
    r.update(service_access(domain, policy, files, policy.booleans(), unit))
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
    lines.append(f"  ports {d} may bind (by port type, and a port has one type):")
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
    if fs:
        lines.append(
            "  => a directory of yours labelled like one of them:"
            f' security.selinux.pathAliases."<dir>" = {nix_string(fs[0]["like"]) or "..."};'
        )
    bs = r["booleans"]
    lines.append(f"  booleans that give {d} more (each with the line that sets it):")
    for b in bs[:SHOW]:
        broad = "".join(
            f" (broad: the rule is for {a['source']}, {a['domains']} domains)"
            if "source" in a
            else f" (broad: to every type of {a['target']}, {a['types']} types)"
            for a in b["broad"]
        )
        lines.append(f"    {b['nix']}{broad}")
    lines += more(bs)
    if not bs:
        lines.append("    none")
    return "\n".join(lines)


def no_sudo(proc="/proc"):
    """What somebody who may not read the audit log can know, and do"""
    mine = selinux_lib.domain_of(proc, "self")
    text = (
        "No sudo? Tell the administrator what failed, and when: sudo selinux-why --all has what"
        " was refused."
    )
    if mine == "unconfined_t":
        text += (
            "\nSELinux does not confine the programs you start (unconfined_t), so it is hardly why"
            " one of them fails. It may refuse what a system service does for you: printing, a"
            " shared folder, a web page."
        )
    elif mine:
        text += f"\nThis login is confined ({shown(mine)}): what you start may be refused too."
    return text


def skipped(text, all_boots):
    """(records, note): what ausearch (--debug) says it skipped, this boot's
    only unless all_boots. It leaves out a whole event for one record it
    cannot read, and names that record only: the SELinux ones among them are
    denials, and in any other event there can be some"""
    out, serials = [], []
    boot = re.search(r"^btime (\d+)$", read_below("/", PROC_STAT) or "", re.MULTILINE)
    for m in re.finditer(r"^Malformed event skipped, rc=\d+\. (.*)$", text, re.MULTILINE):
        line = m.group(1)
        t, at = TYPE.search(line), re.search(r"msg=audit\((\d+)\.\d+:(\d+)", line)
        if not all_boots and boot and at and int(at.group(1)) < int(boot.group(1)):
            continue
        serials.append(at.group(2) if at else "?")
        if (t and t.group(1) in ("AVC", "USER_AVC")) or error_type(line):
            out.append(line)
    if not serials:
        return out, []
    n = len(serials)
    note = (
        f"{n} event{'s' if n > 1 else ''} that ausearch cannot read (other denials can be in"
        f" {'them' if n > 1 else 'it'}: sudo grep -h ':{serials[0]})' /var/log/audit/audit.log*"
        f"{', and so on' if n > 1 else ''})"
    )
    return out, [("the audit log", note)]


def unread(lines, given=True):
    """What of the input is no audit record, in words; None if all is"""
    some = stray = 0
    kernel = ""
    for x in lines:
        some += bool(x.strip())
        if selinux_lib.no_record(x):
            stray += 1
            if re.search(r"avc:\s+denied", x):
                kernel = " (denials as the kernel log has them: ausearch --raw gives the records)"
    if not some and given:
        return "nothing in it (ausearch found nothing, or failed: sudo selinux-why tells which)"
    if given and stray == some:
        return f"no audit records in it{kernel}"
    if stray:
        what = "line that is no audit record" if stray == 1 else "lines that are no audit records"
        return f"{stray} {what}{kernel}"
    return None


def kept(source, lines):
    """The lines of source, a file of bytes, each also put into lines. (Only a
    line feed ends one: a carriage return, which a command line in a record can
    hold as it is, ends no line.)"""
    for raw in source:
        line = raw.decode("utf-8", "surrogateescape").removesuffix("\n")
        lines.append(line)
        yield line


def read_input(args):
    """(lines, [(where, what was not read)])"""
    lines = Lines()
    if not args.files:
        notes = []
        if not os.path.exists(AUDITD_PID):
            text = (
                "auditd does not run, so this boot's denials are only in the kernel's log"
                " (sudo journalctl -k -b -g 'avc: .*denied')"
            )
            notes.append(("the audit log", text))
        types = "avc,user_avc,selinux_err,user_selinux_err"
        # (--input-logs: else ausearch reads our standard input where that is
        # no terminal, under cron or in a pipe, and finds no denials there)
        cmd = [args.ausearch, "--input-logs", "--debug", "-m", types, "--raw"]
        if not args.all:
            cmd += ["-ts", "boot"]
        with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as r:
            # (both at once: it waits when one of them is full)
            stderr = []
            reader = threading.Thread(target=lambda: stderr.append(r.stderr.read()))
            reader.start()
            for _ in kept(r.stdout, lines):
                pass
            reader.join()
        said = stderr[0].decode(errors="surrogateescape")
        lost, left_out = skipped(said, args.all)
        notes += left_out
        said = re.sub(r"(?m)^Malformed event skipped.*\n?", "", said)
        # (record types it has no parser for, such as IMA's: no denials)
        said = re.sub(r"(?m)^Unparsed type:\d+\n - skipped\n?", "", said)
        err = shown(said.strip())
        # ausearch exits 1 both when nothing matches and when it cannot read
        # the log: only its stderr tells them apart
        if r.returncode == 1 and err in ("", "<no matches>"):
            return lost, notes
        if r.returncode != 0 and "Permission denied" in err:
            sys.exit(
                f"selinux-why: cannot read the audit log: run it with sudo ({err})\n{no_sudo()}"
            )
        if r.returncode != 0:
            sys.exit(f"selinux-why: {' '.join(cmd)} failed: {err}")
        if err:
            print(f"ausearch: {err}", file=sys.stderr)
        for x in lost:
            lines.append(x)
        note = unread(lines, given=False)
        return lines, notes + ([("the audit log", note)] if note else [])
    notes = []
    for name in args.files:
        if name == "-":
            note = unread(kept(sys.stdin.buffer, lines))
        else:
            try:
                with open(name, "rb") as f:
                    note = unread(kept(f, lines))
            except OSError as e:
                sys.exit(f"selinux-why: cannot read {shown(name)}: {e.strerror}")
        if note:
            notes.append(("standard input" if name == "-" else name, note))
    return lines, notes


def analyse(lines, files, policy, known=()):
    """The results, one after another: every group of denials explained, then
    the SELinux errors."""
    values = policy.booleans()
    cut, errors, found, inodes = Lines(), Lines(), Lines(), set()
    for event in events(lines):
        for d in denials(event, cut):
            found.append(json.dumps(d))
            if d["ino"]:
                inodes.add(int(d["ino"]))
        for rtype, line in event:
            if rtype != "AVC" and error_type(line):
                errors.append(line)
    files.look_for(inodes)
    del inodes
    groups = Groups(map(json.loads, found), files, known)
    del found
    policy.prepare(groups.classes)
    memo = {}
    for g, harmless in merged(groups):
        r = explain(g, files, policy, values, memo)
        if harmless:
            r["known"] = harmless
            r.pop("stopgap", None)
            r.pop("instead", None)
        yield r
    yield from cut_off(cut)
    yield from selinux_errors(errors)


def write(results, as_json=False, out=sys.stdout, one_boot=False, notes=(), homes=()):
    """one_boot: the results are of this boot's records, from the audit log;
    notes: what of the input was not read; homes: homes()"""
    if as_json:
        # (as json.dump writes the list, one result at a time)
        some = False
        for r in results:
            out.write((",\n" if some else "[\n") + json.dumps([r], indent=1)[2:-2])
            some = True
        out.write("\n]\n" if some else "[]\n")
        return
    texts, end = render_all(results, homes)
    if texts:
        out.write("\n\n".join([*texts, "\n".join(end)]) + "\n")
    elif notes:
        out.write(
            "nothing found in what was read, but part of the input was not read (see above)\n"
        )
    else:
        out.write(
            f"no denials and no SELinux errors{' in this boot' if one_boot else ''}."
            f"{' In every boot of the audit log: sudo selinux-why --all.' if one_boot else ''}"
            " Denials that dontaudit rules hide are not logged:"
            " security.selinux.policy.disableDontaudit = true links the policy without them.\n"
        )


EPILOG = """\
examples:
  sudo selinux-why                      this boot's denials, what fixes each
  sudo selinux-why --all                the denials of every boot in the audit log
  sudo selinux-why --json               each denial and file on its own, as JSON
  sudo selinux-why --report             the same as a block for a denial report
  sudo ausearch -m avc,user_avc,selinux_err,user_selinux_err -ts today --raw | selinux-why -
                                        denials from ausearch output (the kernel's,
                                        systemd's and D-Bus', and refused logins)
  sudo selinux-why --service nginx      what nginx's domain may bind and write,
                                        and the booleans that give it more

exit status:
  0  the analysis was printed (denials or not)
  1  it could not run: the audit log is not readable (run it with sudo), ausearch
     failed, --service found no domain for the unit, or (part of) the input
     is not audit records (stderr says which)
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
        help="audit records (ausearch output or audit.log); - for stdin."
        " Default: this boot's denials, from ausearch",
    )
    ap.add_argument("--all", action="store_true", help="the denials of every boot in the audit log")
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
        " that widens each. Reads no audit log",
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
    if args.service and (args.files or args.report):
        ap.error("--service reads no audit records: give it neither files nor --report")
    if args.all and (args.files or args.service):
        ap.error("--all is for the audit log: give it neither files nor --service")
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
    lines, notes = read_input(args)
    for where, what in notes:
        print(f"selinux-why: {shown(where)}: {what}: not read", file=sys.stderr)
    policy = SetoolsPolicy(args.policy)
    results = analyse(lines, files, policy, read_known(args.known))
    if args.report:
        head = facts() + status(boot=not args.files, every=args.all)
        if args.files:
            head.append("denials: from the records given, not this boot's log")
        sys.stdout.write(report(results, head, args.include_paths, notes=notes, homes=homes()))
        return 1 if notes else 0
    if not args.files and not args.json:
        print("\n".join(status(every=args.all)) + "\n")
    one_boot = not args.files and not args.all
    write(results, args.json, one_boot=one_boot, notes=notes, homes=homes())
    return 1 if notes else 0


if __name__ == "__main__":
    sys.exit(main())
