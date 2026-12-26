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
import errno
import fcntl
import itertools
import operator
import os
import re
import stat
import struct
import sys
import zlib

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


_WORD = re.compile(r"""\s*((?:"[^"]*"|'[^']*'|[^\s"'])+)""")


def exec_program(command):
    """(program, whether a shell runs it) of an Exec*= line's value, as systemd
    reads it: the first word, its quotes removed (nixpkgs' escapeSystemdExecArgs
    quotes every word), then the prefixes, which may be inside the quotes. With
    `|` the shell of User= starts the program (`sh -c`), or alone is the
    program. The program is None if there is none."""
    m = _WORD.match(command)
    word = re.sub("[\"']", "", m.group(1)) if m else ""
    program = word.lstrip("-@:+!|")
    shell = "|" in word[: len(word) - len(program)]
    return program or ("sh" if shell else None), shell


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
# MAX_ROOTS (of those a machine has: relabel.py --since), is too much for a
# boot (a stall of minutes): a full pass is asked for
BROAD = {"/", "/home", "/var", "/var/lib", "/nix", "/srv", "/mnt", "/media", "/opt"}
MAX_ROOTS = 50
METACHARS = set(".*+?[]()|^${}")


# setfiles and restorecon (policycoreutils' process_glob) glob every path
# they are given, on the command line and in -f input: braces (across `/`,
# with `..`), `*`, `?`, `[...]`, a leading `~`. A name a user or a service
# chose could point the walk at another tree, or hide one. With a backslash
# before each of these they take the literal path (exclusions, -e, are not
# globbed). tools/setfiles-escape.sh is the same for the shell scripts.
# setfiles calls no setlocale: glob takes every 0x5c byte for a backslash,
# also the second byte of a BIG5 or GBK character. So this works on bytes.
GLOB = re.compile(rb"([\\*?\[\]{}~])")


def setfiles_path(path):
    """path as setfiles and restorecon must be given it to take it literally"""
    return os.fsdecode(GLOB.sub(rb"\\\1", os.fsencode(path)))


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
    """[(alias, original)] of file_contexts.subs text, as libselinux reads it:
    the first two words of a line, whatever follows them"""
    subs = []
    for line in text.splitlines():
        f = line.split()
        if len(f) >= 2 and not f[0].startswith("#"):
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

Mountinfo = collections.namedtuple("Mountinfo", "dev root path fstype source options")


def _unescape(field):
    """A mountinfo field as a file name: the kernel writes space, tab, newline
    and backslash as \\ooo, every other byte as it is (non-ASCII and bytes
    that are not UTF-8 included: surrogateescape)."""
    raw = os.fsencode(field)
    return os.fsdecode(re.sub(rb"\\([0-7]{3})", lambda m: bytes([int(m.group(1), 8)]), raw))


def mountinfo_fields(text):
    """The fields of each line of mountinfo text (str, surrogateescape-decoded,
    its line ends as they are) that has the "-" separator, in order. Split at
    "\\n" and " " only, where the kernel escapes: whoever names a mount point
    (a file system label, say) can put in it what else splitlines() and split()
    split at (U+00A0, U+2028, a carriage return), and so forge a line."""
    for line in text.split("\n"):
        f = line.split(" ")
        if "-" in f[6:]:
            yield f


def parse_mountinfo(text):
    """[Mountinfo] of mountinfo text (see mountinfo_fields), in order"""
    out = []
    for f in mountinfo_fields(text):
        sep = f.index("-", 6)
        rest = f[sep + 1 : sep + 4] + ["", "", ""]
        out.append(Mountinfo(*map(_unescape, (f[2], f[3], f[4], *rest[:3]))))
    return out


# --- services and their processes ---------------------------------------------


def units(cgroot, unread=None):
    """{unit: [pid, ...]} for every service below cgroot, nested slices
    included. A unit's processes are those of its cgroup and of every cgroup
    below it (a unit may delegate sub-cgroups). The cgroups it cannot read
    (cgroot itself also if there is none) go into the list unread; one that
    went away meanwhile does not."""
    found = {}

    def failed(e):
        # (a threaded cgroup lists its processes in the one above it)
        gone = e.errno in (errno.ENOENT, errno.ENODEV, errno.EOPNOTSUPP)
        if unread is not None and (not gone or e.filename == cgroot):
            unread.append(e.filename)

    for dirpath, dirnames, _ in os.walk(cgroot, onerror=failed):
        # a unit is in slices only: below a scope or a service, a container or
        # a service of its own names cgroups as it likes
        dirnames[:] = sorted(d for d in dirnames if d.endswith((".slice", ".service")))
        name = os.path.basename(dirpath)
        if not name.endswith(".service"):
            continue
        pids = []
        for sub, subdirs, _ in os.walk(dirpath, onerror=failed):
            subdirs.sort()
            try:
                with open(os.path.join(sub, "cgroup.procs")) as f:
                    pids += [int(p) for p in f.read().split()]
            except OSError as e:
                failed(e)
        # walk no further below a service: its sub-cgroups are its own
        dirnames.clear()
        if pids:
            found[name] = sorted(found.get(name, []) + pids)
    return found


def domain_of(proc, pid):
    """The type of a process's context, or None if it is gone."""
    try:
        with open(os.path.join(proc, str(pid), "attr", "current")) as f:
            ctx = f.read().strip("\0\n ")
    except OSError:
        return None  # skip-ok: gone, or refused (selinux-audit tells them apart)
    return ctx_type(ctx) or ctx


# --- state files -----------------------------------------------------------------


def write_state(path, text, sync=False):
    """Replace a state file atomically (a .tmp next to it, renamed); with
    sync, on disk before this returns. Readable by root only (relabel-failures
    names files in private homes); a link at the .tmp is not followed."""
    tmp = path + ".tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(tmp, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)  # (a .tmp left by a run before)
    except BaseException:
        os.close(fd)
        raise
    with open(fd, "w", encoding="utf-8", errors="surrogateescape") as f:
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


# --- paths others may control ---------------------------------------------------
#
# Root working on a path where a user can put a symbolic link (a persisted
# directory of theirs, their home) must not follow it: each name is opened
# on its own, below the one before. A link is followed only if root owns it
# and every directory walked to it is root_only (no user could have put it
# there, nor moved a directory of root's with it below a path of theirs):
# impermanence setups have /persist -> /nix/persist or /home -> /persist/home.

ELOOP, EINVAL = 40, 22
MAX_LINKS = 40  # as the kernel


def root_only(directory):
    """Whether only root can change what is in directory (stat): root's, and
    no one else can write it, or only add to it (sticky: /tmp, a tmpfs /)"""
    mode = directory.st_mode
    return directory.st_uid == 0 and (not mode & 0o022 or bool(mode & stat.S_ISVTX))


def open_nofollow(path, parent=False):
    """An O_PATH descriptor of path (with parent, of the directory it is in,
    and its last name, not followed: (fd, name)), opened a name at a time
    from /, through no symbolic link but root's in root_only directories:
    OSError ELOOP if one is another's, or there are more than MAX_LINKS
    (as any other error)."""
    names = [n for n in path.split("/") if n not in ("", ".")]
    if ".." in names or (parent and not names):
        raise OSError(EINVAL, f"{path}: not a plain path")
    last = names.pop() if parent else None
    root = os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC
    fd, links = os.open("/", root), 0
    try:
        walked, safe = [], root_only(os.fstat(fd))
        while names:
            name = names.pop(0)
            below = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            # (O_PATH | O_NOFOLLOW opens a link itself)
            try:
                st = os.fstat(below)
                link = stat.S_ISLNK(st.st_mode)
                trusted = link and safe and st.st_uid == 0
                # read from the link that was looked at
                target = os.readlink("", dir_fd=below) if trusted else None
            except BaseException:
                os.close(below)
                raise
            if not link:
                fd, below = below, fd
                os.close(below)
                walked.append(name)
                safe = safe and root_only(st)
                continue
            os.close(below)
            links += 1
            if not trusted:
                raise OSError(ELOOP, f"{path}: reached through a symbolic link not root's")
            if links > MAX_LINKS:
                raise OSError(ELOOP, f"{path}: too many symbolic links")
            # The rest from / again, with '..' taken away by name (what was
            # walked holds no link). Not as the kernel would for a link whose
            # target holds a link and then '..': root's links have none such.
            full = os.path.normpath(os.path.join("/", *walked, target))
            names = [n for n in full.split("/") if n] + names
            fd, below = os.open("/", root), fd
            os.close(below)
            walked, safe = [], root_only(os.fstat(fd))
        return (fd, last) if parent else fd
    except BaseException:
        os.close(fd)
        raise


def open_flags(path):
    """A descriptor of path, a regular file or directory, that its inode
    flags (chattr) can be read and set through, or None if it is something
    else (a fifo, a device, a link); OSError ELOOP if it is reached through
    a link."""
    parent, name = open_nofollow(path, parent=True)
    try:
        st = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
            return None
        flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_NOCTTY | os.O_CLOEXEC
        fd = os.open(name, flags, dir_fd=parent)
    finally:
        os.close(parent)
    got = os.fstat(fd)
    if (got.st_dev, got.st_ino) != (st.st_dev, st.st_ino):
        os.close(fd)  # swapped in between
        return None
    return fd


# linux/fs.h (the size in their numbers is a long's: 64-bit only), as chattr
FS_IOC_GETFLAGS, FS_IOC_SETFLAGS = 0x80086601, 0x40086602
FS_IMMUTABLE_FL = 0x10


def get_flags_fd(fd):
    buf = bytearray(8)
    fcntl.ioctl(fd, FS_IOC_GETFLAGS, buf)
    return struct.unpack_from("i", buf)[0]


def set_flags_fd(fd, flags):
    buf = bytearray(8)
    struct.pack_into("i", buf, 0, flags)
    fcntl.ioctl(fd, FS_IOC_SETFLAGS, buf)


# open_tree(2) and move_mount(2): the same numbers on every architecture
OPEN_TREE, MOVE_MOUNT = 428, 429
OPEN_TREE_CLONE, AT_EMPTY_PATH = 1, 0x1000
MOVE_MOUNT_F_EMPTY_PATH, MOVE_MOUNT_T_EMPTY_PATH = 0x4, 0x40


def bind_fd(source, target, syscall):
    """Bind mount the tree of descriptor source onto descriptor target (both
    from open_nofollow): what was opened, with nothing to swap in between,
    and without /proc (the initrd's chroot has none). syscall: libc's,
    looked up before a fork."""

    def call(r):
        if r < 0:
            e = ctypes.get_errno()
            raise OSError(e, os.strerror(e))
        return r

    tree = call(syscall(OPEN_TREE, source, b"", OPEN_TREE_CLONE | AT_EMPTY_PATH))
    try:
        flags = MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH
        call(syscall(MOVE_MOUNT, tree, b"", target, b"", flags))
    finally:
        os.close(tree)


# --- audit records -----------------------------------------------------------------

FIELD = re.compile(r"""(\w+)=("[^"]*"|'[^']*'|\S+)""")
DENIED = re.compile(r"avc:\s+denied\s+\{([^}]*)\}\s+for\s+(.*)")
NO_DENIAL = re.compile(r"avc:\s+granted\s")
# a denial in a record of a type written another way (type=1400, UNKNOWN[1107])
OTHER_AVC = re.compile(
    r"(?i)^(?:node=\S+\s+)?type=(?:(?:unknown\[)?\d+\]?|avc|user_avc)\s+msg=audit\([^)]*\)\s*:"
    r"\s*(?:avc:|.*?msg='avc:)\s+denied"
)
HALF = re.compile(r"avc:\s+denied")
EVENT = re.compile(r"msg=audit\(([^)]*)\)")
TYPE = re.compile(r"^(?:node=\S+\s+)?type=(\w+)")
HEADER = re.compile(r"^(?:node=\S+\s+)?type=\w+\s+msg=audit\([^)]*\)\s*:\s*")
# a raw record's time is seconds; ausearch -i writes a date there, as the
# locale has it (12/22/2026, 22.12.2026, 2026-12-22), and names as they are
RAW = re.compile(r"\d+\.\d+:\d+")
# The contexts come last in a denial. Before them, the kernel writes names
# (quoted or in hex in a raw record, as they are in ausearch -i output), and
# systemd writes the path and command line of the refused caller as they are
# (path="...", cmdline="..."): any of these can hold contexts and fields too
LAST = re.compile(r"(?:(.*)\s)?(scontext=\S+ tcontext=\S+ tclass=.*)")
# what a USER_AVC holds of the caller's choice
CALLER = re.compile(r"(?<!\S)(?:path|cmdline)=")
# libselinux' buffer for all of that (AVC_AUDIT_BUFSIZE, with a final 0): in a
# record that fills it, the contexts can be cut off, and others be the last
USER_AVC_MAX = 1024 - 1
# fields auditd writes quoted, or in hex when the value holds characters that
# would break the record (a space, a quote); other values are written as they are
UNTRUSTED = {"name", "path", "cwd", "comm", "exe"}
# the fields of a denial before its contexts, and of a PATH record, in the
# order the kernel writes them (named_fields)
AVC_ORDER = (
    "pid comm capability kmod path name dev ino ioctlcmd"
    " laddr lport faddr fport saddr src daddr dest netif"
).split()
# classes that have no file and no port, and the fields of those
NO_OBJECT = re.compile(
    r"process2?|cap(ability)?2?(_userns)?|key|bpf|perf_event|ipc|sem|msgq?|shm|security"
)
OBJECT = {"path", "name", "dev", "ino", "src", "dest", "kmod"}
PATH_ORDER = (
    "item name inode dev mode ouid ogid rdev obj objtype nametype"
    " cap_fp cap_fi cap_fe cap_fver cap_frootid"
).split()


def unhex(k, v):
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        return v[1:-1]
    if k in UNTRUSTED and v and len(v) % 2 == 0 and re.fullmatch(r"[0-9A-F]+", v):
        try:
            return bytes.fromhex(v).decode("utf-8", "surrogateescape")
        except ValueError:
            pass  # skip-ok: not hex: the value as it is
    return v


def fields(text, interpreted=False):
    out = {}
    for k, v in FIELD.findall(text):
        # (ausearch -i has decoded the names, and writes them without quotes)
        out.setdefault(k, v.strip("\"'") if interpreted else unhex(k, v))
    return out


def named_fields(text, order):
    """The fields of a record in ausearch -i, which writes names decoded and
    without quotes, so that one can hold spaces and fields of its own: a value
    goes up to the next field. Only when the fields are those the kernel
    writes (`order`), in its order, each once; else {}: which of them a name
    holds is not to be told."""
    at = list(re.finditer(r"(?:^|\s)([\w-]+)=", text))
    keys = [m.group(1) for m in at]
    left = iter(order)
    if not all(k in left for k in keys):
        return {}
    ends = [m.start() for m in at[1:]] + [len(text)]
    values = [text[m.end() : end].rstrip(" ") for m, end in zip(at, ends, strict=True)]
    return {k: v if k in UNTRUSTED else v.strip("\"'") for k, v in zip(keys, values, strict=True)}


class Lines:
    """Lines of text (without line feeds) in memory, compressed: a log of audit
    records shrinks to a small part of its size. Read as often as needed."""

    PART = 1 << 20  # characters compressed together

    def __init__(self):
        self.parts, self.last, self.size = [], [], 0

    def append(self, line):
        self.last.append(line)
        self.size += len(line) + 1
        if self.size >= self.PART:
            text = "\n".join(self.last).encode("utf-8", "surrogateescape")
            self.parts.append(zlib.compress(text, 1))
            self.last, self.size = [], 0

    def __iter__(self):
        for part in self.parts:
            yield from zlib.decompress(part).decode("utf-8", "surrogateescape").split("\n")
        yield from self.last


def records(lines):
    """(event, type, line) of every audit record. The event is what its
    msg=audit(<time>:<serial>) says."""
    for n, line in enumerate(lines):
        # auditd appends its enriched fields (names for the IDs) after a 0x1d
        # byte: nothing here reads them, and they would tell records apart
        # (one inside msg='...' is of a command line, see USER_AVC)
        head, _, enriched = line.rpartition("\x1d")
        line = (head if head and "'" not in enriched else line).rstrip("\n")
        m = EVENT.search(line)
        t = TYPE.search(line)
        if m and t:
            yield m.group(1) or f"line {n}", t.group(1), line


def events(lines):
    """[record, ...] for each audit event: its records (same
    msg=audit(<time>:<serial>)) together, in the order the events first appear.
    A record is (type, line). lines (a list or Lines) is read up to three
    times, so that only events with others between their records are held."""
    # A bit for each event, by its hash. Two events with the same bit do no
    # harm: the second is held too.
    seen = bytearray(1 << 23)
    held = {}
    for event, _ in itertools.groupby(records(lines), key=operator.itemgetter(0)):
        at, bit = divmod(hash(event) % (8 * len(seen)), 8)
        if seen[at] >> bit & 1:
            held[event] = []
        seen[at] |= 1 << bit
    del seen
    if held:
        for event, rtype, line in records(lines):
            if event in held:
                held[event].append((rtype, line))
    for event, found in itertools.groupby(records(lines), key=operator.itemgetter(0)):
        if event not in held:
            yield [(rtype, line) for _, rtype, line in found]
        elif held[event]:
            yield held[event]
            held[event] = None


def no_record(line):
    """Whether a line has text that records() takes no record from, and is
    not what ausearch writes between events"""
    return bool(
        line.strip()
        and not (EVENT.search(line) and TYPE.search(line))
        and not re.match(r"----\s*$|time->", line)
    )


def denials(event, cut=None):
    """Every AVC and USER_AVC denial of an event (one of events()): a dict of
    the denial's fields and the file hints of the event (PATH records, CWD).
    A USER_AVC record that may be cut off (see USER_AVC_MAX), or any whose
    contexts cannot be read, says not who was denied: it is no denial here,
    but appended to `cut` (a list or Lines) as logged (without: a warning)."""

    def unread(line):
        if cut is None:
            who = f"audit({EVENT.search(line).group(1)})"
            print(f"warning: {who}: cut off, does not say who was denied", file=sys.stderr)
        else:
            cut.append(line)

    paths = []
    cwd = None
    # (the header's time; the record's text can hold others)
    interpreted = not RAW.fullmatch(EVENT.search(event[0][1]).group(1))
    for rtype, line in event:
        # (only the header's msg=audit(...): a name can hold one too)
        text = HEADER.sub("", line)
        if rtype == "PATH":
            f = fields(EVENT.sub("", line, count=1), interpreted)
            if interpreted:
                f = named_fields(text, PATH_ORDER)
            if "name" in f:
                paths.append((f["name"], f.get("inode"), f.get("nametype")))
        elif rtype == "CWD":
            cwd = fields(EVENT.sub("", line, count=1), interpreted).get("cwd")
            if interpreted and text.startswith("cwd="):
                cwd = text[4:].rstrip(" ")  # (its only field)
    for rtype, line in event:
        if rtype not in ("AVC", "USER_AVC"):
            if OTHER_AVC.match(line):
                unread(line)
            continue
        m = DENIED.search(line)
        if not m:
            # (dbus and systemd log other notices as USER_AVC too)
            if not NO_DENIAL.search(line) if rtype == "AVC" else HALF.search(line):
                unread(line)
            continue
        last = LAST.match(m.group(2).rstrip("'\""))
        if rtype == "USER_AVC":
            said = line[m.start() :].rpartition(" exe=")[0] or line[m.start() :]
            # (ausearch -i writes the record shorter than it was logged:
            # what the caller wrote can no longer be measured)
            caller = interpreted and last and CALLER.search(last.group(1) or "")
            if not last or caller or len(os.fsencode(said)) >= USER_AVC_MAX:
                unread(line)
                continue
            # only the contexts, and what libaudit writes after the message
            f = fields(last.group(2), interpreted)
        elif last:
            # the fields of the names, and the contexts over any they hold
            text = (last.group(1) or "").strip(" ")
            f = named_fields(text, AVC_ORDER) if interpreted else fields(text)
            if interpreted and "path" in f and "name" in f:
                f = {}  # (the kernel writes one of them: the other is comm's)
            if interpreted and {"create", "add_name"} & set(m.group(1).split()):
                # (what is to be made has no inode yet: a name's own)
                f.pop("ino", None)
            tail = fields(last.group(2), interpreted)
            tclass = tail.get("tclass", "")
            # the kernel writes the device beside a file's name, but for
            # a socket's: another one is of comm's making
            loose = {"path", "name"} & set(f) and "dev" not in f
            loose = loose and not tclass.startswith("unix_")
            if interpreted and (loose or NO_OBJECT.fullmatch(tclass) and OBJECT & set(f)):
                f = {}
            f |= tail
        else:
            unread(line)
            continue
        if not (f.get("tclass") and ctx_type(f["scontext"]) and ctx_type(f["tcontext"])):
            unread(line)
            continue
        # (a number and a name, or not what the kernel writes)
        if not re.fullmatch("[0-9]+", f.get("ino", "")):
            f.pop("ino", None)
        if "/" in f.get("dev", ""):
            del f["dev"]
        yield {
            "perms": sorted(m.group(1).split()),
            "scontext": f["scontext"],
            "tcontext": f["tcontext"],
            "tclass": f["tclass"],
            "permissive": f.get("permissive"),
            "comm": f.get("comm") or f.get("exe"),
            "name": f.get("name"),
            "path": f.get("path"),
            "ino": f.get("ino"),
            "dev": f.get("dev"),
            "src": f.get("src"),
            "dest": f.get("dest"),
            "paths": paths,
            "cwd": cwd,
            "user": rtype == "USER_AVC",
        }
