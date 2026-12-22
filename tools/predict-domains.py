#!/usr/bin/env python3
"""Predict, at build time, the SELinux domain every system service will run in,
and warn where the result differs from what the upstream policy intends.

Inputs are what the system build already has: the systemd units, the label
manifest computed by compute-labels.py, and the linked policy. Nothing is
booted. The prediction follows the kernel's rules for exec:

  * the new domain is chosen by the label of the file that is executed (after
    symbolic links are resolved), by `type_transition <domain> <type>:process`;
    with no such rule the process stays in its domain;
  * a script is executed by its interpreter in the domain chosen for the
    *script*; the interpreter needs only `execute` permission there;
  * a script that runs further programs is followed one level: every store
    program its text names is a candidate for the next exec.

Warnings:

  UNCONFINED  the unit names a program that the upstream policy starts in a
              daemon domain of its own (a type_transition from init_t or
              initrc_t exists for its type), but in the chain predicted here
              it does not leave an unconfined domain. The daemon would run
              unconfined, silently.
              (Found the hard way with atd: log §13.)
  MISPLACED   the service runs unconfined and its program carries no telling
              label, but a program of that name installed where distributions
              put daemons (/usr/sbin, /usr/libexec/<package>, ...) would be an
              entrypoint upstream starts in a daemon domain. The equivalence
              that fixes it is printed (roadmap C2).
  STATE       a confined service declares a directory (StateDirectory= and the
              like) that has a label its domain may not write to: NixOS names
              it differently from upstream. The alias that fixes it is printed.
  DENIED      a step of the chain is not allowed (execute or transition): the
              service would fail to start under enforcement.

A unit that runs as a login (--login-unit: the module gives the units of
login users that run only their own scripts a PAM session with pam_selinux)
enters the domain the policy gives that login from init_t (contexts/users),
whatever the file's type: it is checked for that transition and entrypoint
only, and reported in that domain; what it runs, it runs as the user would.

A template unit (foo@.service) is checked for every instance the system
names (a .wants/ link, Wants=, a timer's Unit=, ...), with the instance's
specifiers (%i, %I, %n, ...) expanded and the drop-ins of both applied, and
reported under the instance's name (getty@tty1.service); a template with no
instance named at build time (a socket with Accept=yes) is not checked.

Limits: programs named through environment variables, shell indirection or
paths outside the store are not followed; only the first ExecStart= is considered
for the daemon domain (the others and ExecStartPre= and friends are checked for
DENIED only).
"""

import argparse
import collections
import json
import os
import re
import sys

# the shared helpers (selinux_lib.py, next to this file); no bytecode cache,
# which would be written into the tool's store path
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import selinux_lib  # noqa: E402
from selinux_lib import STORE, UNCONFINED, ctx_type  # noqa: E402

STORE_REF = re.compile(r"/nix/store/[0-9a-z]{32}-[A-Za-z0-9+._?=-]+(?:/[A-Za-z0-9+._@=,:-]+)*")
# The warnings that are problems (written to `problems`; a switch shows them),
# and whether they stop the build (--fail). MISPLACED: a daemon Fedora
# confines, installed where nothing gives its program the label. STATE: the
# right domain, but its own directory has a label it may not write to. OUTSIDE:
# a program that systemd may not start where it is (or a link into the store,
# which it may). The rest (UNRESOLVED, UPSTREAM-POLICY) is only in the report.
PROBLEMS = {
    "UNCONFINED": True,
    "DENIED": True,
    "MISPLACED": True,
    "STATE": False,
    "OUTSIDE": False,
}
# the domains of services that run unconfined, listed in `unconfined`, with those
# to which the policy itself allows everything (docker's, libvirtd's, cron's)
UNCONFINED_SERVICE = {"unconfined_service_t", "initrc_t"}


CLASSES = {"file", "dir", "process"}  # of the questions asked below


class Policy:
    def __init__(self, path):
        import setools

        self.setools = setools
        self.p = setools.SELinuxPolicy(path)
        self.trans = collections.defaultdict(dict)  # source -> target -> default
        self.daemon_entry = collections.defaultdict(
            set
        )  # exec type -> {domain} from init_t/initrc_t
        self._allow = collections.defaultdict(set)
        # one pass over the rules for all questions; a query of setools makes one each
        allow, transition = setools.TERuletype.allow, setools.TERuletype.type_transition
        for r in self.p.terules():
            tclass = str(r.tclass)
            if r.ruletype == allow:
                if tclass in CLASSES and r.enabled():  # (not under a boolean that is off)
                    self._allow[str(r.source), str(r.target), tclass] |= r.perms
            elif r.ruletype == transition and tclass == "process":
                for s in r.source.expand():
                    for t in r.target.expand():
                        self.trans[str(s)][str(t)] = str(r.default)
                        if str(s) in ("init_t", "initrc_t"):
                            self.daemon_entry[str(t)].add(str(r.default))
        self._names = {}
        everything = self.p.lookup_typeattr("unconfined_domain_type").expand()
        self.free = UNCONFINED_SERVICE | {str(t) for t in everything}

    def names(self, t):
        """A type and its attributes: what a rule may name it by"""
        if t not in self._names:
            self._names[t] = [t, *(str(a) for a in self.p.lookup_type(t).attributes())]
        return self._names[t]

    def has_type(self, t):
        try:
            return bool(self.names(t))
        except Exception:  # (setools' InvalidType)
            return False

    def allowed(self, source, target, tclass, perms):
        granted = set()
        for s in self.names(source):
            for t in self.names(target):
                granted |= self._allow.get((s, t, tclass), set())
        return set(perms) <= granted

    def exec_(self, domain, ftype):
        """Domain after `domain` executes a file of type `ftype`, and a list of
        problems (missing permissions)."""
        problems = []
        if not self.allowed(domain, ftype, "file", ["execute"]):
            problems.append(f"{domain} may not execute {ftype}")
        new = self.trans.get(domain, {}).get(ftype)
        if new is None:
            if not problems and not self.allowed(domain, ftype, "file", ["execute_no_trans"]):
                problems.append(f"{domain} may not execute {ftype} without a transition")
            return domain, problems
        if not self.allowed(domain, new, "process", ["transition"]):
            problems.append(f"{domain} may not transition to {new}")
        if not self.allowed(new, ftype, "file", ["entrypoint"]):
            problems.append(f"{ftype} is not an entrypoint of {new}")
        return new, problems

    def enter(self, domain, new, ftype):
        """Problems with `domain` executing a file of type `ftype` into `new`, a
        domain it asked for (setexeccon: pam_selinux, SELinuxContext=), not
        one a type_transition chose."""
        problems = []
        if not self.allowed(domain, ftype, "file", ["execute"]):
            problems.append(f"{domain} may not execute {ftype}")
        if not self.allowed(domain, new, "process", ["transition"]):
            problems.append(f"{domain} may not transition to {new}")
        if not self.allowed(new, ftype, "file", ["entrypoint"]):
            problems.append(f"{ftype} is not an entrypoint of {new}")
        return problems


def login_domain(user_contexts, seuser, source="init_t"):
    """The domain pam_selinux gives a login of SELinux user `seuser` from
    `source`: the first context of the line for it in contexts/users/<seuser>,
    else in contexts/default_contexts. None if neither has one."""
    for path in (
        os.path.join(user_contexts, seuser),
        os.path.join(os.path.dirname(user_contexts), "default_contexts"),
    ):
        try:
            lines = open(path).read().splitlines()
        except OSError:
            continue
        for line in lines:
            fields = line.split("#")[0].split()
            if len(fields) > 1 and fields[0].split(":")[1:2] == [source]:
                return fields[1].split(":")[1]
    return None


class Labels:
    def __init__(self, manifest, default_type):
        self.default = default_type
        entries, bad = selinux_lib.read_manifest(manifest)
        if bad:
            print("\n".join(bad), file=sys.stderr)
            sys.exit(f"{manifest} is not a valid label manifest")
        self.by_path = {path: ctx_type(ctx) for path, ctx in entries.items()}

    def type_of(self, path):
        return self.by_path.get(path, self.default)


SEARCH = []  # directories systemd searches for a program named without a path


def resolve(path, sw):
    """Store path of what executing `path` runs, or None."""
    if "/" not in path:
        for d in SEARCH:
            if os.path.isfile(os.path.join(d, path)):
                path = os.path.join(d, path)
                break
        else:
            return None
    if path.startswith("/run/current-system/sw/") and sw:
        path = sw + path[len("/run/current-system/sw") :]
    elif sw and (path.startswith("/bin/") or path.startswith("/usr/bin/")):
        # /bin/sh and /usr/bin/env are the only entries there; both are sw's
        path = sw + "/bin/" + os.path.basename(path)
    if not path.startswith(STORE + "/"):
        return None
    real = os.path.realpath(path)
    return real if os.path.isfile(real) else None


def interpreter(path):
    try:
        with open(path, "rb") as f:
            head = f.read(256)
    except OSError:
        return None
    if not head.startswith(b"#!"):
        return None
    words = head[2:].split(b"\n", 1)[0].split()
    return words[0].decode(errors="replace") if words else None


# what may stand in front of a command, itself a command or not
SHELL_WORDS = set("if then else elif while until do exec eval ! { (".split())


def store_programs(path, unit_path=()):
    """Executable store files a script runs, in the order it names them last:
    those its text names by store path, and the command word of each line
    looked up in the unit's PATH."""
    try:
        with open(path, "rb") as f:
            text = f.read(1 << 20).decode(errors="replace")
    except OSError:
        return []
    cands = []
    for line in text.split("\n")[1:]:
        cands += STORE_REF.findall(line)
        words = line.strip().split()
        while words and (words[0] in SHELL_WORDS or "=" in words[0]):
            words = words[1:]
        if words and re.fullmatch(r"[A-Za-z0-9_.+-]+", words[0]):
            for d in unit_path:
                if os.path.isfile(os.path.join(d, words[0])):
                    cands.append(os.path.join(d, words[0]))
                    break
    out = []
    for ref in reversed(cands):
        real = os.path.realpath(ref)
        if os.path.isfile(real) and os.access(real, os.X_OK) and real != os.path.realpath(path):
            out.append(real)
    return list(dict.fromkeys(out))[::-1]


def unescape(s):
    """systemd's unit_name_unescape: "-" stands for "/", \\xNN for a byte."""
    out = bytearray()
    b = s.encode()
    i = 0
    while i < len(b):
        if b[i : i + 1] == b"-":
            out += b"/"
            i += 1
        elif b[i : i + 2] == b"\\x" and re.fullmatch(rb"[0-9a-fA-F]{2}", b[i + 2 : i + 4]):
            out.append(int(b[i + 2 : i + 4], 16))
            i += 4
        else:
            out += b[i : i + 1]
            i += 1
    return out.decode(errors="replace")


def specifiers(name):
    """The specifiers (systemd.unit(5)) that a unit's name alone determines;
    the others (%H, %t, ...) are left in place."""
    stem = name.rsplit(".", 1)[0]
    prefix, _, inst = stem.partition("@")
    last = prefix.rsplit("-", 1)[-1]
    return {
        "n": name,
        "N": stem,
        "p": prefix,
        "P": unescape(prefix),
        "i": inst,
        "I": unescape(inst),
        "j": last,
        "J": unescape(last),
        "f": "/" + unescape(inst or prefix),
        "%": "%",
    }


def substitute(text, spec):
    return re.sub(r"%(.)", lambda m: spec.get(m.group(1), m.group(0)), text)


def template_of(name):
    """foo@bar.service -> foo@.service; None for a unit that is no instance."""
    stem, dot, suffix = name.rpartition(".")
    prefix, at, inst = stem.partition("@")
    return f"{prefix}@{dot}{suffix}" if at and inst else None


def load(units_dir, name):
    """(name systemd shows, files in order) for the unit `name`, an instance
    or a template, or None if it has no unit file. An instance without a file
    of its own uses its template's; an alias (autovt@.service ->
    getty@.service) loads as the unit it links to; the drop-ins of the
    template and of the instance, under every name, apply by file name (the
    instance's win a tie)."""
    template = template_of(name)
    inst = name.rpartition(".")[0].partition("@")[2]
    path = os.path.join(units_dir, name)
    if not os.path.lexists(path) and template:
        path = os.path.join(units_dir, template)
    real = os.path.realpath(path)
    if not os.path.isfile(real):
        return None  # no such unit, masked, or a dangling link
    base = os.path.basename(real)
    canon = name
    if base.endswith(name[name.rfind(".") :]):
        # (of an alias, the unit it links to)
        canon = base.replace("@.", f"@{inst}.", 1)
    dropins = {}
    for n in dict.fromkeys([template, template_of(canon), name, canon]):
        d = os.path.join(units_dir, f"{n}.d")
        if n and os.path.isdir(d):
            for c in os.listdir(d):
                if c.endswith(".conf") and os.path.isfile(os.path.join(d, c)):
                    dropins[c] = os.path.join(d, c)
    return canon, [real] + [dropins[c] for c in sorted(dropins)]


DEPENDENCY = re.compile(
    r"\s*(?:Wants|Requires|Requisite|BindsTo|Upholds|OnFailure|OnSuccess|Unit|Service)\s*=(.*)"
)


def references(files, spec):
    """The units these unit files pull in or start, specifiers expanded."""
    out = []
    for fn in files:
        try:
            with open(fn, errors="replace") as f:
                lines = f.readlines()
        except OSError:
            continue
        for line in lines:
            m = DEPENDENCY.match(line)
            if m:
                out += substitute(m.group(1), spec).split()
    return out


def default_instance(units_dir, template):
    found = load(units_dir, template)
    inst = None
    for fn in found[1] if found else []:
        with open(fn, errors="replace") as f:
            for line in f:
                m = re.match(r"\s*DefaultInstance\s*=\s*(\S*)", line)
                if m:
                    inst = m.group(1) or None
    return inst


def instances(units_dir):
    """{name systemd shows: files} of every instance of a template service
    (foo@bar.service) the system names: a unit file of its own, an entry in a
    .wants/, .requires/ or .upholds/ directory (a template there gets its
    DefaultInstance=), or a dependency of a unit (Wants=, Requires=,
    OnFailure=, a timer's Unit=, ...; followed through the instances found).
    A template no instance of which is named is not here: its instances are
    only known at runtime (a socket with Accept=yes, `systemctl start foo@x`)."""
    todo = []
    for entry in sorted(os.listdir(units_dir)):
        path = os.path.join(units_dir, entry)
        if entry.endswith((".wants", ".requires", ".upholds")) and os.path.isdir(path):
            for ref in sorted(os.listdir(path)):
                if "@." in ref:
                    inst = default_instance(units_dir, ref)
                    if inst is None:
                        continue
                    ref = ref.replace("@.", f"@{inst}.", 1)
                todo.append(ref)
        elif entry.endswith(".d") and os.path.isdir(path):
            unit = entry[: -len(".d")]
            if "@." not in unit:  # a template's are read with each instance
                confs = [os.path.join(path, c) for c in sorted(os.listdir(path))]
                todo += references([c for c in confs if c.endswith(".conf")], specifiers(unit))
        elif "@." not in entry and os.path.isfile(path):
            todo += references([path], specifiers(entry))
            if template_of(entry):
                todo.append(entry)
    found = {}
    seen = set()
    while todo:
        name = todo.pop()
        if name in seen or template_of(name) is None:
            continue
        seen.add(name)
        unit = load(units_dir, name)
        if unit is None:
            continue
        canon, files = unit
        todo += references(files, specifiers(canon))
        stem, _, suffix = canon.rpartition(".")
        if suffix in ("timer", "path", "socket"):
            todo.append(stem + ".service")  # the unit it starts by default
        elif suffix == "service":
            found.setdefault(canon, files)
    return found


def parse_unit(files, spec):
    """ExecStart= and the other Exec*= lines of a unit, drop-ins applied in
    order, the directories of its PATH= (under the key "PATH") and the type
    of its SELinuxContext= (under "CONTEXT", if it has one, with the - that
    has systemd ignore a wrong one); specifiers expanded by `spec`."""
    execs = collections.defaultdict(list)
    for fn in files:
        with open(fn, errors="replace") as f:
            for line in f:
                line = substitute(line, spec)
                m = re.match(r'\s*Environment\s*=\s*"?PATH=([^"\s]*)', line)
                if m:
                    execs["PATH"] = [d for d in m.group(1).split(":") if d]
                    continue
                m = re.match(r"\s*SELinuxContext\s*=\s*(-?)(\S*)", line)
                if m:
                    execs["CONTEXT"] = [(t, m[1]) for t in m[2].split(":")[2:3]]
                    continue
                m = re.match(
                    r"\s*(Exec(?:Condition|Start|StartPre|StartPost|Reload|Stop|StopPost))"
                    r"\s*=\s*(.*)",
                    line,
                )
                if not m:
                    continue
                key, val = m.group(1), m.group(2).strip()
                if not val:
                    execs[key] = []
                else:
                    execs[key].append(val)
    return execs


DIRECTORIES = {
    "StateDirectory": "/var/lib",
    "RuntimeDirectory": "/run",
    "CacheDirectory": "/var/cache",
    "LogsDirectory": "/var/log",
}


def directories(files, spec):
    """The directories systemd makes for a unit (StateDirectory= and the like),
    and those it may write to (ReadWritePaths=, where nixpkgs' modules name a
    database's directory on another disk)"""
    found = {key: [] for key in [*DIRECTORIES, "ReadWritePaths"]}
    private, kept = "", False
    for fn in files:
        with open(fn, errors="replace") as f:
            for line in f:
                key, sep, val = substitute(line, spec).strip().partition("=")
                key, val = key.strip(), val.strip()
                if sep and key == "DynamicUser":
                    private = "/private" if val.lower() in ("yes", "true", "on", "1") else ""
                elif sep and key == "RuntimeDirectoryPreserve":
                    kept = val.lower() in ("yes", "true", "on", "1", "restart")
                elif sep and key in found:
                    # (NAME or NAME:SYMLINK; an empty value resets)
                    names = [v.strip("'\"").split(":")[0] for v in val.split()]
                    found[key] = found[key] + names if names else []
    others = [p.lstrip("-+").rstrip("/") for p in found.pop("ReadWritePaths")]
    # (the one below /run is private only if it outlives the service)
    below = {k: d + ("" if d == "/run" and not kept else private) for k, d in DIRECTORIES.items()}
    return [f"{below[k]}/{n}" for k, names in found.items() for n in names] + [
        p for p in others if p.startswith("/") and not p.startswith(("/dev/", "/proc/", "/sys/"))
    ]


# the types of directories nobody in particular owns
NOBODYS = {"var_lib_t", "var_t", "var_run_t", "var_log_t", "default_t", "mnt_t"}


def state_problems(pol, names, domain, dirs, unit=""):
    """What a service in `domain` may not write to of its own directories"""

    def writes(path):
        # (the file contexts leave out what is mounted below /mnt and /media)
        ftype = names.type_of(path, 0o040000)
        ftype = ftype or ("mnt_t" if path.startswith(("/mnt/", "/media/")) else None)
        return ftype, not ftype or pol.allowed(domain, ftype, "dir", ["write", "add_name"])

    for path in dirs:
        ftype, ok = writes(path)
        # (a type of its own that the service may only read is meant so:
        # sssd's conf.d)
        if ok or ftype not in NOBODYS:
            continue
        # it only holds one that has a label (usbguard's IPCAccessControl.d)
        if any(d.startswith(f"{path}/") and writes(d)[0] not in NOBODYS for d in dirs):
            continue
        # DynamicUser= has it below private/, and one instance of several,
        # redis-lab, is what upstream calls redis
        public = path.replace("/private/", "/", 1)
        general = os.path.join(
            os.path.dirname(public), re.split("[-@.]", os.path.basename(public))[0]
        )
        # a database on another disk (/tank/db of mysql.service)
        usual = f"/var/lib/{re.split('[-@.]', unit)[0]}"
        known = next((p for p in (public, general, usual) if p != path and writes(p)[1]), None)
        yield f"{domain} may not write to {path} ({ftype}); " + (
            f'suggested: security.selinux.pathAliases."{path}" = "{known}";'
            if known
            else "Fedora's policy has no directory of that name. If the service fails:"
            " sudo selinux-why, and please report it"
        )


def packaged(prog):
    """A program as one writes it in a configuration: a store path's hash changes with
    every update, and a switch would take the finding for a new one"""
    if not prog.startswith(STORE + "/"):
        return prog
    _, slash, inside = prog.removeprefix(STORE + "/").partition("/")
    return "${pkgs.<package>}" + slash + inside


def program_of(cmdline):
    # strip systemd's special prefixes: @ - : + ! !!, and quotes
    cmd = cmdline.lstrip("@-:+!")
    words = cmd.split()
    return words[0].strip("'\"") if words else None


def privileged(cmdline):
    # (+: systemd gives such a line no context)
    return "+" in cmdline[: cmdline.find("/")]


class NameLookup:
    """Where would upstream have put a program of this name? Looks the name up
    in the places distributions install daemons, in the policy's own
    file_contexts, through the real libselinux (as compute-labels does)."""

    def __init__(self, libselinux, file_contexts):
        self.fc = selinux_lib.FileContexts(libselinux, file_contexts)

    def type_of(self, path, mode=0o100000):
        return ctx_type(self.fc.lookup(path, mode))

    @staticmethod
    def candidates(prog):
        base = os.path.basename(prog)
        # <hash>-name-1.2.3 -> name
        in_store = prog.startswith(STORE + "/")
        pkg = selinux_lib.pname(selinux_lib.store_top(prog, STORE)) if in_store else ""
        names = [base] + (
            [base[1 : -len("-wrapped")]]
            if base.startswith(".") and base.endswith("-wrapped")
            else []
        )
        for n in names:
            yield from (f"/usr/sbin/{n}", f"/usr/bin/{n}", f"/usr/libexec/{n}")
            if pkg:
                yield from (f"/usr/libexec/{pkg}/{n}", f"/usr/lib/{pkg}/{n}")


def chain(pol, labels, start_domain, path, sw, depth=0, unit_path=(), forced=None):
    """Follow exec of `path` from `start_domain`: list of (domain, problems,
    program) along the way, the first entry being `path` itself. With
    `forced`, that first exec enters the domain asked for (a login's)."""
    steps = []
    real = resolve(path, sw)
    if real is None:
        return [("unresolved", [], path, None)]
    ftype = labels.type_of(real)
    if forced:
        dom, problems = forced, pol.enter(start_domain, forced, ftype)
    else:
        dom, problems = pol.exec_(start_domain, ftype)
    interp = interpreter(real)
    if interp:
        ireal = resolve(interp, sw)
        if ireal:
            itype = labels.type_of(ireal)
            if not pol.allowed(dom, itype, "file", ["execute"]):
                problems.append(f"{dom} may not execute its interpreter ({itype})")
    steps.append((dom, problems, real, ftype))
    if interp and depth < 1:
        # the domain the script runs in tries each program it names
        for prog in store_programs(real, unit_path):
            steps.extend(chain(pol, labels, dom, prog, sw, depth + 1, unit_path))
    return steps


def predict(
    pol, labels, units_dir, sw=None, names=None, ignore=(), login_units=(), user_contexts=""
):
    """(results, warnings) for every service of units_dir: results {unit:
    {program, type, domain, chain, intended, problems[, login]}}, warnings
    ["KIND unit: why"]. login_units: {unit: SELinux user}."""
    login_units = dict(login_units)
    units = {}
    for name in sorted(os.listdir(units_dir)):
        if not name.endswith(".service") or "@" in name:
            continue
        unit = load(units_dir, name)
        if unit:
            units[name] = unit[1]
    # Template units, through their instances, each under the name systemd
    # (and selinux-audit) shows; a template alone is never started.
    units = dict(sorted({**units, **instances(units_dir)}.items()))

    results = {}
    warnings = []
    # every domain the policy starts some daemon in
    daemon_domains = set().union(*pol.daemon_entry.values()) - UNCONFINED
    for name, files in units.items():
        execs = parse_unit(files, specifiers(name))
        if not execs.get("ExecStart"):
            continue
        main_prog = program_of(execs["ExecStart"][0])
        upath = execs.pop("PATH", [])
        # SELinuxContext= is asked for as a login's context is
        asked, optional = (execs.pop("CONTEXT", None) or [(None, "")])[0]
        unknown = asked if asked and not pol.has_type(asked) else None
        if unknown:
            asked = None
        # A unit that runs as a login (the module's loginContextUnits): its
        # commands enter the domain the policy gives that login from init_t.
        seuser = login_units.get(name)
        forced = login_domain(user_contexts, seuser) if seuser else asked
        want = None if privileged(execs["ExecStart"][0]) and not seuser else forced
        steps = chain(pol, labels, "init_t", main_prog, sw, unit_path=upath, forced=want)
        # the daemon domain: the last confined domain reached, else the first
        # step's; a login's own domain, whatever it runs
        confined = [s for s in steps if s[0] not in UNCONFINED]
        domain = confined[-1][0] if confined and not seuser else steps[0][0]
        problems = [p for s in steps[:1] for p in s[1]]
        if problems and not want and not pol.allowed("init_t", steps[0][3], "file", ["execute"]):
            problems[0] += "; have the unit's script start it:"
            problems[0] += f' script = "exec {packaged(steps[0][2])} ...";'
        if unknown and not optional and not seuser:
            problems.append(f"SELinuxContext=: the policy has no type {unknown}")
        if seuser and not forced:
            problems.append(f"the policy has no context for {seuser} from init_t")
        # what upstream would have started this unit's programs as (not for a
        # login: what it runs, it runs as that user would)
        intended = set()
        missed = {}  # the unconfined domain that one of them runs in -> upstream's
        for dom, _, _prog, ftype in steps if not seuser else []:
            upstream = pol.daemon_entry.get(ftype, set()) - UNCONFINED
            intended |= upstream
            if upstream and dom in UNCONFINED:
                missed.setdefault(dom, set()).update(upstream)
        for key, lines in execs.items():
            # (the first ExecStart= is the one above; a oneshot can have more)
            for line in lines[key == "ExecStart" :]:
                if re.match("[@:+!]*-", line):
                    continue  # systemd goes on without it (lxcfs' fusermount -u)
                p = program_of(line)
                want = None if privileged(line) and not seuser else forced
                st = chain(pol, labels, "init_t", p, sw, unit_path=upath, forced=want)
                problems += [f"{key}: {x}" for x in st[0][1]]
        results[name] = {
            "program": steps[0][2],
            "type": steps[0][3],
            "domain": domain,
            "chain": [(s[0], s[3]) for s in steps[:6]],
            "intended": sorted(intended),
            "problems": problems,
        }
        if seuser:
            results[name]["login"] = seuser
        if name in ignore or template_of(name) in ignore:
            continue
        before = len(warnings)
        for dom, upstream in missed.items():
            warnings.append(
                f"UNCONFINED {name}: runs unconfined ({dom}), though Fedora confines a program"
                f" that it names ({', '.join(sorted(upstream))})"
            )
        for p in problems:
            warnings.append(f"DENIED {name}: {p}")
        # (the unit's own program: a tool its script runs has its own files)
        if names and not seuser and steps[0][0] not in UNCONFINED | {"unresolved"}:
            for p in state_problems(pol, names, domain, directories(files, specifiers(name)), name):
                warnings.append(f"STATE {name}: {p}")
        # Unconfined, and the label gives no hint: would upstream have
        # confined a program of this name, installed where it installs them?
        if names and not seuser and domain in UNCONFINED | {"unresolved"} and not intended:
            # only the unit's own program: what a setup script runs is no daemon
            # (a link to it may have the name the policy knows; one that does
            # not exist is UNRESOLVED, whatever its name)
            prog = steps[0][2]
            known = [
                p
                for p in (prog, main_prog)
                if (p or "").startswith(STORE + "/") and os.path.exists(p)
            ]
            for cand in (c for p in known for c in NameLookup.candidates(p)):
                ctype = names.type_of(cand)
                want = pol.daemon_entry.get(ctype, set()) - UNCONFINED
                if want:
                    warnings.append(
                        f"MISPLACED {name}: runs unconfined, though Fedora confines"
                        f" {os.path.basename(cand)} ({', '.join(sorted(want))}): the policy does"
                        " not know it where it is; suggested: security.selinux.fhsEquivalents ="
                        f' [ {{ path = "{packaged(prog)}"; fhs = "{cand}"; }} ];'
                    )
                    break
        # Nothing above fired. Two more things a reader must not mistake for
        # "fine": a program the check could not find at all, and a service
        # running unconfined although the policy has a daemon domain of the
        # service's own name (rabbitmq_t, tomcat_t, ...), installed somewhere
        # neither the label nor the name lookup knows about.
        if len(warnings) == before:
            prog = steps[0][2]
            ftype = names.type_of(prog) if names and prog and prog.startswith("/") else None
            if (
                domain == "unresolved"
                and ftype
                and not re.search("[%$]", prog)
                and not pol.allowed("init_t", ftype, "file", ["execute"])
            ):
                warnings.append(
                    f"OUTSIDE {name}: systemd may not start {prog} ({ftype}), unless it is a link"
                    " to a program of the configuration (microvm.nix' declared machines). Put the"
                    " program into the configuration, or have the unit's script start it:"
                    f' script = "exec {prog}";'
                )
            elif domain == "unresolved":
                warnings.append(
                    f"UNRESOLVED {name}: {steps[0][2]} not found at build time;"
                    " its domain is unknown"
                )
            elif domain in UNCONFINED and not seuser:
                base = name[: -len(".service")].partition("@")[0]
                for cand in (f"{base}_t", f"{base.rstrip('d')}_t", f"{base}d_t"):
                    if cand in daemon_domains:
                        warnings.append(
                            f"UPSTREAM-POLICY {name}: runs as {domain}, but the policy has a"
                            f" daemon domain {cand}; its program is installed where the check"
                            " does not recognise it"
                        )
                        break
    return results, warnings


def main():
    ap = argparse.ArgumentParser(prog="predict-domains")
    ap.add_argument("--policy", required=True)
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--default-type", required=True)
    ap.add_argument("--units", required=True, help="directory of system units (etc/systemd/system)")
    ap.add_argument("--sw", default=None, help="store path of /run/current-system/sw")
    ap.add_argument(
        "--search",
        action="append",
        default=[],
        help="directory systemd searches for programs named without a path",
    )
    ap.add_argument(
        "--report",
        required=True,
        help="the text report; `problems` (PROBLEMS) and `unconfined` (the services that run"
        " unconfined) are written next to it",
    )
    ap.add_argument("--json", default=None)
    ap.add_argument("--fail", action="store_true", help="exit 1 when a problem stops the build")
    ap.add_argument(
        "--ignore", action="append", default=[], help="unit names whose warnings are expected"
    )
    ap.add_argument("--libselinux", help="for the name lookup of unconfined programs")
    ap.add_argument("--file-contexts", help="for the name lookup of unconfined programs")
    ap.add_argument(
        "--login-unit",
        action="append",
        default=[],
        help="NAME.service=SEUSER: a unit that runs as a login of that SELinux user (pam_selinux)",
    )
    ap.add_argument("--user-contexts", help="the policy's contexts/users directory")
    args = ap.parse_args()

    SEARCH.extend(args.search + ([args.sw + "/bin"] if args.sw else []))
    names = (
        NameLookup(args.libselinux, args.file_contexts)
        if args.libselinux and args.file_contexts
        else None
    )
    policy = Policy(args.policy)
    results, warnings = predict(
        policy,
        Labels(args.manifest, args.default_type),
        args.units,
        sw=args.sw,
        names=names,
        ignore=args.ignore,
        login_units=[u.split("=", 1) for u in args.login_unit],
        user_contexts=args.user_contexts,
    )

    by_domain = collections.Counter(r["domain"] for r in results.values())
    with open(args.report, "w") as f:
        f.write(
            f"# {len(results)} services (template units by the instances the system names);"
            " predicted domains:\n"
        )
        for d, n in by_domain.most_common():
            f.write(f"#   {n:4d}  {d}\n")
        f.write(f"# {len(warnings)} warnings\n")
        for w in warnings:
            f.write(w + "\n")
        f.write("\n")
        for name, r in sorted(results.items()):
            f.write(f"{name}\t{r['domain']}\t{r['type']}\t{r['program']}\n")
    if args.json:
        with open(args.json, "w") as f:
            json.dump(results, f, indent=1, sort_keys=True)
    out = os.path.dirname(args.report)
    problems = [w for w in warnings if w.split(" ", 1)[0] in PROBLEMS]
    with open(os.path.join(out, "problems"), "w") as f:
        f.writelines(w + "\n" for w in problems)
    # Information, not a problem: every service that runs unconfined
    unconfined = [
        f"{name}\t{r['domain']}\t{r['type']}\t{r['program']}\n"
        for name, r in sorted(results.items())
        if r["domain"] in policy.free
    ]
    with open(os.path.join(out, "unconfined"), "w") as f:
        f.writelines(unconfined)
    stop = [w for w in problems if PROBLEMS[w.split(" ", 1)[0]]]
    if args.fail and stop:
        # (the way on last: Nix shows the end of the log)
        units = sorted({w.split(" ", 2)[1].removesuffix(":") for w in stop})
        quoted = " ".join('"' + u.replace("\\", "\\\\") + '"' for u in units)
        print(
            "SELinux: services that would be refused (DENIED), or run unconfined although"
            " Fedora confines them:",
            "",
            *stop,
            "",
            "Take the suggestion, if there is one. Or accept them as they are: a DENIED one may"
            " then not start (when enforcing), the others run without SELinux' protection:",
            f"  security.selinux.checks.ignoreUnits = [ {quoted} ];",
            sep="\n",
            file=sys.stderr,
        )
        return 1
    print(
        f"SELinux: {len(unconfined)} services run unconfined, as without it (Fedora has no"
        f" policy for them, or one that allows everything): {out}/unconfined"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
