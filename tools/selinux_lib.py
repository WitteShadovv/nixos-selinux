"""What the tools share: contexts, store paths, the label manifest, file
contexts (lookups through libselinux, and the text of the context files),
/proc/self/mountinfo, state files and audit records.

Each tool loads it from its own directory (in the store, the tool and this
file are one store path, lib.fileset.toSource in modules/selinux.nix):

    sys.dont_write_bytecode = True
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import selinux_lib

The label manifest: one line per store file whose label differs from the
store default,

    <context> TAB <path> NEWLINE

compute-labels.py writes it; apply-labels.py (also for its record of what it
applied), image-file-contexts.py, selinux-why.py and predict-domains.py read
it. A file name can hold any byte but `/` and NUL, so a name may itself look
like a line break and the fields of another entry. Therefore:

- A path that has a control character, a line or paragraph separator, or a
  byte that is not UTF-8 is never written: the file keeps the store default.
- A reader takes a line only if it has exactly two fields, the context is a
  plain SELinux context (CONTEXT) and the path is an absolute, normalised path
  below the store with none of those characters. Every other line is rejected:
  a build-time caller says so and fails; apply-labels.py and selinux-why.py,
  which run on a machine, warn and drop the line.
"""

import collections
import ctypes
import os
import re
import shlex
import stat
import sys

STORE = "/nix/store"

# Domains that mean "not confined": what upstream gives a service it has no
# policy for, the init script domain, PID 1 itself and the kernel's.
UNCONFINED = frozenset({"unconfined_service_t", "initrc_t", "init_t", "unconfined_t", "kernel_t"})


def ctx_type(ctx):
    """The type of user:role:type:level (the level may hold ':'); None for
    anything with fewer fields."""
    parts = (ctx or "").split(":")
    return parts[2] if len(parts) >= 3 else None


def store_top(path, store=STORE):
    """/nix/store/<hash>-name[/...] -> /nix/store/<hash>-name"""
    rest = path[len(store) + 1 :]
    return store + "/" + rest.split("/", 1)[0]


def pname(top):
    """The package name of a store path, split off as builtins.parseDrvName
    does: the version starts at the first dash not followed by a letter."""
    name = os.path.basename(top).split("-", 1)[-1]
    m = re.match(r"(.*?)-[^a-zA-Z]", name)
    return m.group(1) if m else name


def shown(s):
    """s with every character a terminal acts on or cannot show (a control or
    format character, a byte that is not UTF-8) as \\xNN: file and program
    names are chosen by whoever made them."""
    return "".join(
        c
        if c.isprintable()
        else "".join(f"\\x{b:02x}" for b in c.encode("utf-8", "surrogateescape"))
        for c in s
    )


def quoted(path):
    """path as one shell word, safe to paste: bash's $'...' when it has
    characters shown() escapes."""
    if path.isprintable():
        return shlex.quote(path)
    return "$'" + shown(path.replace("\\", "\\\\").replace("'", "\\'")) + "'"


# --- the label manifest --------------------------------------------------------

# user:role:type:level, with an optional range and categories (s0-s0:c0.c1023)
CONTEXT = re.compile(
    r"[A-Za-z0-9_]+:[A-Za-z0-9_]+:[A-Za-z0-9_]+:s[0-9]+(?:-s[0-9]+)?(?::c[0-9]+(?:[.,]c[0-9]+)*)?"
)
# C0 and C1 control characters, DEL, the line and paragraph separators, and the
# lone surrogates that stand for bytes that are not UTF-8 (surrogateescape)
UNSAFE = re.compile("[\x00-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff]")


def safe_path(path, store=STORE):
    """Whether path can be an entry: below store, normalised, nothing UNSAFE."""
    root = store.rstrip("/") + "/"
    if not path.startswith(root) or UNSAFE.search(path):
        return False
    return all(c not in ("", ".", "..") for c in path[len(root) :].split("/"))


def manifest_line(ctx, path, store=STORE):
    """One manifest line; ValueError if a reader would reject it."""
    if not CONTEXT.fullmatch(ctx) or not safe_path(path, store):
        raise ValueError(f"not a manifest entry: {ctx!r} {path!r}")
    return f"{ctx}\t{path}\n"


def read_manifest(path, store=STORE, key=CONTEXT):
    """({path: first field}, [rejected lines, described]) of a file in this
    format. key is the pattern of the first field (apply-labels.py also keeps
    inode numbers in it)."""
    entries, bad = {}, []
    # newline="\n": only a line feed ends a line (not \r, as by default)
    with open(path, encoding="utf-8", errors="surrogateescape", newline="\n") as f:
        for n, text in enumerate(f, 1):
            fields = text.removesuffix("\n").split("\t")
            if (
                text.endswith("\n")
                and len(fields) == 2
                and key.fullmatch(fields[0])
                and safe_path(fields[1], store)
            ):
                entries[fields[1]] = fields[0]
            else:
                bad.append(f"{path}:{n}: rejected line {text!r}")
    return entries, bad


def with_aliases(manifest, aliases):
    """manifest with each PATH=LIKE of aliases given LIKE's entry, if it has one."""
    for a in aliases:
        path, like = a.split("=", 1)
        if like in manifest:
            manifest[path] = manifest[like]
    return manifest


# --- file contexts: lookups ------------------------------------------------------


class _Opt(ctypes.Structure):
    _fields_ = [("type", ctypes.c_int), ("value", ctypes.c_char_p)]


class FileContexts:
    """selabel_open()/selabel_lookup_raw() of libselinux, through ctypes: the
    lookup restorecon and setfiles make, file_contexts.local, .homedirs and
    .subs included. file_contexts None: the loaded policy's."""

    def __init__(self, libselinux, file_contexts=None):
        self.lib = ctypes.CDLL(libselinux, use_errno=True)
        self.lib.selabel_open.restype = ctypes.c_void_p
        self.lib.selabel_open.argtypes = [ctypes.c_uint, ctypes.POINTER(_Opt), ctypes.c_uint]
        self.lib.selabel_lookup_raw.restype = ctypes.c_int
        self.lib.selabel_lookup_raw.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.c_char_p,
            ctypes.c_int,
        ]
        self.lib.freecon.argtypes = [ctypes.c_void_p]
        self.lib.freecon.restype = None
        # SELABEL_CTX_FILE, SELABEL_OPT_PATH
        if file_contexts is None:
            self.hnd = self.lib.selabel_open(0, None, 0)
        else:
            opts = (_Opt * 1)(_Opt(3, os.fsencode(file_contexts)))
            self.hnd = self.lib.selabel_open(0, opts, 1)
        if not self.hnd:
            raise OSError(ctypes.get_errno(), f"selabel_open({file_contexts}) failed")
        self.cache = {}

    def lookup(self, path, mode):
        """The context for path (str or bytes) with the file type of mode, or
        None (no entry, or <<none>>)."""
        key = (path, stat.S_IFMT(mode))
        if key in self.cache:
            return self.cache[key]
        raw = path if isinstance(path, bytes) else path.encode("utf-8", "surrogateescape")
        con = ctypes.c_void_p()
        res = None
        if self.lib.selabel_lookup_raw(self.hnd, ctypes.byref(con), raw, key[1]) == 0:
            if con.value:
                res = ctypes.string_at(con.value).decode()
                self.lib.freecon(con)
        self.cache[key] = res
        return res


# --- file contexts: the text -------------------------------------------------------

# the context files a change of the file contexts is read from (contexts/files/)
CONTEXT_FILES = (
    "file_contexts",
    "file_contexts.homedirs",
    "file_contexts.local",
    "file_contexts.subs",
    "file_contexts.subs_dist",
)
# a changed spec below one of these, or more directories to walk than
# MAX_ROOTS, is too much for a boot (a stall of minutes): a full pass is asked for
BROAD = {"/", "/home", "/var", "/var/lib", "/nix", "/srv", "/mnt", "/media", "/opt"}
MAX_ROOTS = 50
METACHARS = set(".*+?[]()|^${}")


def under(path, top):
    """path is top or lies below it"""
    return top == "/" or path == top or path.startswith(top + "/")


def join(top, rest):
    """top/rest, for rest an absolute path"""
    return top.rstrip("/") + rest if rest != "/" else top


def spec_root(regex):
    """The directory below which a file contexts regex can match: its
    literal prefix, cut back to a whole path component. None for a regex
    that matches nothing absolute."""
    prefix, i, stop = "", 0, None
    while i < len(regex):
        c = regex[i]
        if c == "\\":
            nxt = regex[i + 1 : i + 2]
            if not nxt or nxt.isalnum():  # \d, \s, \w...: a class
                stop = c
                break
            prefix += nxt
            i += 2
            continue
        if c in METACHARS:
            stop = c
            break
        prefix += c
        i += 1
    if not prefix.startswith("/"):
        return None
    if stop is None:
        return prefix  # an exact path
    # "x(/.*)?" and "x/...": x is a whole component; otherwise its directory
    if prefix.endswith("/"):
        return prefix.rstrip("/") or "/"
    if stop == "(" and regex[i + 1 : i + 2] == "/":
        return prefix
    return prefix.rsplit("/", 1)[0] or "/"


def parse_specs(text):
    """{(regex, file type): context} of file_contexts text"""
    specs = {}
    for line in text.splitlines():
        f = line.split()
        if not f or f[0].startswith("#"):
            continue
        if len(f) == 2:
            specs[(f[0], "")] = f[1]
        elif len(f) >= 3:
            specs[(f[0], f[1])] = f[2]
    return specs


def parse_subs(text):
    """[(alias, original)] of file_contexts.subs text"""
    subs = []
    for line in text.splitlines():
        f = line.split()
        if len(f) == 2 and not f[0].startswith("#"):
            subs.append((f[0], f[1]))
    return subs


def read_contexts(directory):
    """{name: text} of the context files there (missing ones empty)"""
    out = {}
    for name in CONTEXT_FILES:
        try:
            with open(
                os.path.join(directory, name), encoding="utf-8", errors="surrogateescape"
            ) as f:
                out[name] = f.read()
        except FileNotFoundError:
            out[name] = ""
    return out


def changed_roots(old, new):
    """(roots, broad specs): the directories whose labels a change from the
    old context files to the new ones can affect, and the changed specs
    that are too broad to walk on their own (relabel.py --since, and what
    policy-diff.py says machines will do)"""
    roots, broad = set(), []
    for name in ("file_contexts", "file_contexts.homedirs", "file_contexts.local"):
        a, b = parse_specs(old.get(name, "")), parse_specs(new.get(name, ""))
        for key in set(a) | set(b):
            if a.get(key) == b.get(key):
                continue
            r = spec_root(key[0])
            if r is None:
                continue
            if r in BROAD:
                broad.append(key[0])
            else:
                roots.add(r)
        # the same specs in another order: of two that match a file equally
        # well the last one wins, and which files that is cannot be told
        same = [k for k in a if k in b and a[k] == b[k]]
        if same != [k for k in b if k in a and a[k] == b[k]]:
            broad.append(f"(the order of {name})")
    old_subs = set(
        parse_subs(
            old.get("file_contexts.subs", "") + "\n" + old.get("file_contexts.subs_dist", "")
        )
    )
    new_subs = set(
        parse_subs(
            new.get("file_contexts.subs", "") + "\n" + new.get("file_contexts.subs_dist", "")
        )
    )
    # a changed alias: the files below the alias take other labels (those of
    # the directory it stands for, or their own again); the directory it
    # stands for keeps its own (Fedora's /var/named/chroot/var = /var must not
    # make /var a root). Not an alias with a wildcard: it names no directory.
    for alias, _orig in old_subs ^ new_subs:
        if not any(c in alias for c in "*?["):
            (broad.append(alias) if alias in BROAD else roots.add(alias))
    # an alias of a changed directory: its files take that directory's labels.
    # Once, from the directories the specs name (an alias of an alias is in
    # the list itself); not for an alias with a wildcard (Fedora's aliases of
    # / for systemd-sysext images, /etc/extensions/* and others): it names no
    # directory there is.
    for r in list(roots):
        for alias, orig in new_subs:
            if any(c in alias for c in "*?["):
                continue
            if under(r, orig):
                roots.add(join(alias, r[len(orig) :] or "/") if orig != "/" else alias + r)
            elif under(orig, r):
                roots.add(alias)
    # the outermost only
    roots = {r for r in roots if not any(o != r and under(r, o) for o in roots)}
    return sorted(roots), broad


# --- /proc/self/mountinfo ----------------------------------------------------------

# (options: the mount's; super: the file system's, its paths still escaped)
Mountinfo = collections.namedtuple("Mountinfo", "dev root path options fstype source super")


def unescape(field):
    """A mountinfo field as a file name: the kernel writes space, tab, newline
    and backslash as \\ooo, every other byte as it is (non-ASCII and bytes
    that are not UTF-8 included: surrogateescape)."""
    raw = os.fsencode(field)
    return os.fsdecode(re.sub(rb"\\([0-7]{3})", lambda m: bytes([int(m.group(1), 8)]), raw))


def parse_mountinfo(text):
    """[Mountinfo] of mountinfo text (str, surrogateescape-decoded, its line
    ends as they are), in order"""
    out = []
    # (not splitlines() and split(): what else they split at, U+00A0 or a
    # carriage return, is part of a mount point, which a user can choose)
    for line in text.split("\n"):
        f = line.split(" ")
        if "-" not in f[6:]:
            continue
        sep = f.index("-", 6)
        fstype, source, options, *_ = f[sep + 1 : sep + 4] + ["", "", ""]
        names = map(unescape, (f[2], f[3], f[4], f[5], fstype, source))
        out.append(Mountinfo(*names, options))
    return out


# --- services and their processes ---------------------------------------------


def read_below(root, path):
    """The text of path below root, stripped; None when it cannot be read."""
    try:
        with open(os.path.join(root, path.lstrip("/")), errors="surrogateescape") as f:
            return f.read().strip()
    except OSError:
        return None


def units(cgroot):
    """{unit: [pid, ...]} for every service below cgroot, nested slices
    included. A unit's processes are those of its cgroup and of every cgroup
    below it (a unit may delegate sub-cgroups)."""
    found = {}
    for dirpath, dirnames, _ in os.walk(cgroot):
        dirnames.sort()
        name = os.path.basename(dirpath)
        if not name.endswith(".service"):
            continue
        pids = []
        for sub, subdirs, _ in os.walk(dirpath):
            subdirs.sort()
            try:
                with open(os.path.join(sub, "cgroup.procs")) as f:
                    pids += [int(p) for p in f.read().split()]
            except OSError:
                pass  # the cgroup went away meanwhile
        # walk no further below a service: its sub-cgroups are its own
        dirnames.clear()
        if pids:
            found[name] = sorted(pids)
    return found


def domain_of(proc, pid):
    """The type of a process's context, or None if it is gone."""
    try:
        with open(os.path.join(proc, str(pid), "attr", "current")) as f:
            ctx = f.read().strip("\0\n ")
    except OSError:
        return None
    return ctx_type(ctx) or ctx


# --- state files -----------------------------------------------------------------


def write_state(path, text, sync=False):
    """Replace a state file atomically (a .tmp next to it, renamed); with
    sync, on disk before this returns."""
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", errors="surrogateescape") as f:
        f.write(text)
        if sync:
            f.flush()
            os.fsync(f.fileno())
    os.replace(tmp, path)
    if sync:
        fd = os.open(os.path.dirname(path) or ".", os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


# --- audit records -----------------------------------------------------------------

FIELD = re.compile(r"""(\w+)=("[^"]*"|'[^']*'|\S+)""")
DENIED = re.compile(r"avc:\s+denied\s+\{([^}]*)\}\s+for\s+(.*)")
EVENT = re.compile(r"(?:msg=)?audit\(([^)]*)\)")
SECONDS = re.compile(r"\baudit\((\d+)\.\d+:")
# (in the kernel log: "audit: type=1400 audit(...): avc: ...")
TYPE = re.compile(r"(?:^(?:node=\S+\s+)?|\baudit: )type=(\w+)")
KERNEL_TYPES = {"1400": "AVC", "1107": "USER_AVC", "1302": "PATH", "1307": "CWD"} | {
    "1401": "SELINUX_ERR",
    "1108": "USER_SELINUX_ERR",
}
HEADER = re.compile(r"^.*?type=\w+\s+(?:msg=)?audit\([^)]*\)\s*:\s*")
# USER_AVC: the contexts come last, and before them systemd writes the command
# line of the refused caller as it is (cmdline="..."): it can hold contexts too
USER_AVC = re.compile(r"(?:(.*)\s)?(scontext=\S+ tcontext=\S+ tclass=.*)")
# libselinux' buffer for all of that (AVC_AUDIT_BUFSIZE, with a final 0): in a
# record that fills it, the contexts can be cut off, and others be the last
USER_AVC_MAX = 1024 - 1
# The kernel log has as much of a whole record (printk), from "audit: type=" on
KERNEL_LOG = re.compile(r"\baudit: type=")
# fields auditd writes quoted, or in hex when the value holds characters that
# would break the record (a space, a quote); other values are written as they are
UNTRUSTED = {"name", "path", "cwd", "comm", "exe"}


def unhex(k, v):
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        return v[1:-1]
    if k in UNTRUSTED and v and len(v) % 2 == 0 and re.fullmatch(r"[0-9A-F]+", v):
        try:
            return bytes.fromhex(v).decode("utf-8", "surrogateescape")
        except ValueError:
            pass
    return v


def fields(text, interpreted=False):
    out = {}
    for k, v in FIELD.findall(text):
        # (ausearch -i has decoded the names, and writes them without quotes)
        out.setdefault(k, v.strip("\"'") if interpreted else unhex(k, v))
    return out


def events(lines):
    """[[record, ...], ...]: the records of one audit event (same
    msg=audit(<time>:<serial>)) together, in the order they first appear.
    A record is (type, line)."""
    grouped = collections.OrderedDict()
    for n, line in enumerate(lines):
        # auditd appends its enriched fields (names for the IDs) after a 0x1d
        # byte: nothing here reads them, and they would tell records apart
        # (one inside msg='...' is of a command line, see USER_AVC)
        head, _, enriched = line.rpartition("\x1d")
        line = (head if head and "'" not in enriched else line).rstrip("\n")
        m = EVENT.search(line)
        t = TYPE.search(line)
        if not m or not t:
            continue
        key = m.group(1) or f"line {n}"
        kind = KERNEL_TYPES.get(t.group(1), t.group(1))
        grouped.setdefault(key, []).append((kind, line))
    return list(grouped.values())


def denials(lines):
    """Every AVC and USER_AVC denial: a dict of the denial's fields and the file hints of its
    event (PATH records, CWD)."""
    found = []
    for records in events(lines):
        paths = []
        cwd = None
        # (ausearch -i writes a date where the record has seconds, as the
        # locale has it: 12/22/2026, 22.12.2026, 2026-12-22)
        seconds = SECONDS.search(records[0][1])
        interpreted = seconds is None
        for rtype, line in records:
            if rtype == "PATH":
                f = fields(EVENT.sub("", line), interpreted)
                if "name" in f:
                    paths.append((f["name"], f.get("inode"), f.get("nametype")))
            elif rtype == "CWD":
                cwd = fields(EVENT.sub("", line), interpreted).get("cwd")
        for rtype, line in records:
            if rtype not in ("AVC", "USER_AVC"):
                continue
            m = DENIED.search(line)
            if not m:
                continue
            text = m.group(2).rstrip("'\"")
            if rtype == "USER_AVC":
                said = line[m.start() :].rpartition(" exe=")[0] or line[m.start() :]
                last = USER_AVC.match(text)
                # (ausearch -i has put names for numbers, and left out quotes)
                size = len(os.fsencode(said)) + (64 if interpreted else 0)
                logged = KERNEL_LOG.search(line)
                if logged and not line.startswith(("type=", "node=")):
                    size = max(size, len(os.fsencode(line[logged.start() :])))
                if size >= USER_AVC_MAX or not last:
                    who = f"audit({EVENT.search(line).group(1)})"
                    print(f"warning: {who}: cut off, does not say who was denied", file=sys.stderr)
                    continue
                text = (last.group(1) or "").split(" cmdline=")[0] + " " + last.group(2)
            f = fields(text, interpreted)
            # (a number and a name, or not what the kernel writes)
            if not re.fullmatch("[0-9]+", f.get("ino", "")):
                f.pop("ino", None)
            if "/" in f.get("dev", ""):
                del f["dev"]
            perms = m.group(1).split()
            # (the kernel's src= is the port bound, dest= the one connected to)
            port = f.get("src") if "name_bind" in perms else None
            port = f.get("dest") if "name_connect" in perms else port
            if "scontext" not in f or "tcontext" not in f or "tclass" not in f:
                continue
            found.append(
                {
                    "perms": sorted(perms),
                    "port": port,
                    "time": int(seconds.group(1)) if seconds else None,
                    "scontext": f["scontext"],
                    "tcontext": f["tcontext"],
                    "tclass": f["tclass"],
                    "permissive": f.get("permissive"),
                    "comm": f.get("comm") or f.get("exe"),
                    "name": f.get("name"),
                    "path": f.get("path"),
                    "ino": f.get("ino"),
                    "dev": f.get("dev"),
                    "paths": paths,
                    "cwd": cwd,
                    "user": rtype == "USER_AVC",
                }
            )
    return found
