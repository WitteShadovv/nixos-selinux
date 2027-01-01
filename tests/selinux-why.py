"""What tools/selinux-why.py says about denials, with fake files, file contexts
and policy: python3 -I tests/selinux-why.py tools/selinux-why.py   (just test-applier)"""

import argparse
import collections
import contextlib
import errno
import importlib.util
import io
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import time
import tracemalloc

spec = importlib.util.spec_from_file_location("why", sys.argv[1])
why = importlib.util.module_from_spec(spec)
spec.loader.exec_module(why)

# the module's own files, for what the tool has to know of them
MODULE = ""
for top, _, names in os.walk(os.path.join(os.path.dirname(__file__), "..", "modules")):
    for name in names:
        with open(os.path.join(top, name)) as f:
            MODULE += f.read()

# every option the tool's texts name is one of the module (a renamed one would
# be advice that does not evaluate)
OPTIONS = set()
group = ""
declared = re.search(r"^  options\.security\.selinux = \{\n(.*?)^  \};", MODULE, re.M | re.S)
for line in declared[1].split("\n"):
    m = re.match(r"( {4}| {6})(\w+) = (?:(mkOption|mkEnableOption)\b|\{$)", line)
    if m and len(m[1]) == 4:
        group = "" if m[3] else m[2] + "."
    if m and m[3]:
        OPTIONS.add((group if len(m[1]) == 6 else "") + m[2])
assert {"enable", "ports", "policy.extraRules", "store.trust"} <= OPTIONS, OPTIONS
tools = os.path.dirname(os.path.abspath(sys.argv[1]))
named = set()
for name in ("selinux-why.py", "selinux_lib.py", "known-denials.txt"):
    with open(os.path.join(tools, name)) as f:
        named |= set(re.findall(r"security\.selinux\.([A-Za-z]+(?:\.[A-Za-z]+)*)", f.read()))
# (booleans.<name>, secretReaders.default: below an option)
wrong = {n for n in named if not any((n + ".").startswith(o + ".") for o in OPTIONS)}
assert len(named) > 5 and not wrong, f"no options of the module: {sorted(wrong)}"
print(f"ok   the {len(named)} options the texts name are the module's")


def ctx(t, user="system_u", role="object_r"):
    return f"{user}:{role}:{t}:s0"


class FakeFiles(why.Files):
    """files: {path: (inode, current type (":level" after it if it is not s0),
    file contexts' type)}; manifest:
    {store path: type}; fs: {dev: [[(path, inode)] of one file system, ...]},
    what search() walks (default: every file of `files` on one file system
    "vda"); customizable: the customizable types"""

    def __init__(
        self,
        files=None,
        manifest=None,
        fs=None,
        contexts=None,
        customizable=("httpd_user_content_t",),
    ):
        self.files = files or {}
        self.custom = set(customizable)
        self.fc = contexts or []
        self.mani = manifest or {}
        self.fs = fs if fs is not None else {"vda": [[(p, f[0]) for p, f in self.files.items()]]}
        self.searched = []
        self.points = {"/"}
        self._mounts = []
        self.other = "default_t"  # what the file contexts give any other path

    def is_mount(self, path):
        return path in self.points

    def search(self, ino, dev, name):
        self.searched.append((ino, dev, name))
        if dev not in self.fs:
            return None
        hits = []
        for one in self.fs[dev]:
            found = [p for p, i in one if i == ino]
            named = [p for p in found if p.rsplit("/", 1)[-1] == name]
            if named:
                hits.append((named[0], True))
            elif found:
                hits.append((found[0], False))
        return hits, True

    def inode(self, path):
        return self.files[path][0] if path in self.files else None

    def current(self, path):
        t, _, level = self.files[path][1].partition(":")
        return ctx(t).removesuffix("s0") + (level or "s0")

    def expected(self, path):
        t = self.files[path][2]
        return ctx(t) if t else None

    def usual(self, path):
        hits = [(len(spec), t) for spec, _, t in self.fc if re.fullmatch(spec, path)]
        return ctx(max(hits)[1]) if hits else self.other and ctx(self.other)

    def customizable(self, t):
        return t in self.custom

    def manifest(self, path):
        t = self.mani.get(path)
        return ctx(t) if t else None

    def contexts(self):
        return [(spec, kind, ctx(t)) for spec, kind, t in self.fc]


class FakePolicy(why.PolicyQuery):
    """allow: [(source, target, class, perm, condition or None)] where a
    condition is (booleans, function of their values) for the true branch;
    a source or target may be an attribute of attrs: {attribute: {type}}.
    ports: the types with the attribute port_type."""

    def __init__(
        self, allow, booleans=None, types=None, permissive=(), attrs=None, ports=(), portcons=()
    ):
        self.allow = allow
        self.pcons = list(portcons)
        self.values = booleans or {}
        self.types = types
        self.perm = set(permissive)
        self.attrs = attrs or {}
        self.ports = list(ports)

    def members(self, name):
        return set(self.attrs[name]) if name in self.attrs else None

    def port_types(self):
        return list(self.ports)

    def _is(self, t, name):
        return t == name or t in self.attrs.get(name, ())

    def has_type(self, name):
        return self.types is None or name in self.types

    def permissive(self, name):
        return name in self.perm

    def booleans(self):
        return dict(self.values)

    @staticmethod
    def _rule(s, t, cond):
        if cond is None:
            return why.Rule(source=s, target=t)
        names, fn = cond
        return why.Rule(names, lambda v: fn(*[v[n] for n in names]), source=s, target=t)

    def rules(self, source, target, tclass, perm):
        return [
            self._rule(s, t, cond)
            for s, t, c, p, cond in self.allow
            if (c, p) == (tclass, perm) and self._is(source, s) and self._is(target, t)
        ]

    def rules_from(self, source):
        return [
            (t, c, frozenset([p]), self._rule(s, t, cond))
            for s, t, c, p, cond in self.allow
            if self._is(source, s)
        ]

    def portcons(self):
        return list(self.pcons)


def avc(serial, perms, s, t, tclass, rest="", sctx=None):
    return (
        f"type=AVC msg=audit(1765530000.100:{serial}): avc:  denied  {{ {perms} }} for "
        f'pid=42 comm="bash" {rest} scontext={sctx or ctx(s, "user_u", "user_r")} '
        f"tcontext={ctx(t)} tclass={tclass} permissive=0"
    )


def run(lines, files, policy, known=(), **kwargs):
    """Prints as the tool does; the results"""
    results = list(why.analyse(lines, files, policy, known))
    why.write(iter(results), **kwargs)
    return results


def summary(*verdicts):
    return why.summary(collections.Counter(why.kind({"verdict": [v]}) for v in verdicts))


def check(name, lines, files, policy, want_text, want_verdicts):
    """want_text: what the text has, or, after a "!", has not"""
    out = io.StringIO()
    results = run(lines, files, policy, out=out)
    text = out.getvalue()
    jout = io.StringIO()
    run(lines, files, policy, as_json=True, out=jout)
    verdicts = [r["verdict"] for r in json.loads(jout.getvalue())]
    missing = [w for w in want_text if (w[1:] in text if w[0] == "!" else w not in text)]
    if missing or verdicts != want_verdicts:
        print(f"FAIL {name}:\n{text}\n  missing {missing}\n  verdicts {verdicts}")
        sys.exit(1)
    print(f"ok   {name}")
    return results


PROBE = "/etc/selinux-lab-probe"

# bob appends to a world-writable file of a system type, twice; the record
# names the file relative to it, the event's PATH record has the full path
probe = []
for serial in (101, 102):
    probe += [
        avc(
            serial, "append", "user_t", "etc_t", "file", 'name="selinux-lab-probe" dev="vda" ino=77'
        ),
        f"type=SYSCALL msg=audit(1765530000.100:{serial}): arch=c000003e syscall=257 success=no",
        f'type=CWD msg=audit(1765530000.100:{serial}): cwd="/home/bob"',
        f'type=PATH msg=audit(1765530000.100:{serial}): item=0 name="/etc/selinux-lab-probe"'
        " inode=77 dev=fd:00 mode=0100666 nametype=NORMAL",
    ]
results = check(
    "a file with the right label, no boolean: the policy denies it",
    probe,
    FakeFiles({PROBE: (77, "etc_t", "etc_t")}),
    FakePolicy([("user_t", "etc_t", "file", "read", None)]),
    [
        "denied 2x: user_t -> etc_t file { append } (by bash)",
        f"file: {PROBE}",
        "label: system_u:object_r:etc_t:s0, what the file contexts give it",
        "!booleans: none",
        "=> no label or boolean allows this. The policy denies it on purpose",
        'stopgap: security.selinux.permissiveDomains = [ "user_t" ];',
    ],
    [["policy"]],
)
assert results[0]["count"] == 2 and results[0]["path"] == PROBE, results
assert results[0]["stopgap"] == 'security.selinux.permissiveDomains = [ "user_t" ];', results

check(
    "a relative name found through the CWD record, a file that lost its label",
    [
        avc(
            200,
            "read",
            "httpd_t",
            "user_home_t",
            "file",
            'name="index.html" dev="vda" ino=5',
            sctx=ctx("httpd_t", "system_u", "system_r"),
        ),
        'type=CWD msg=audit(1765530000.100:200): cwd="/srv/www"',
    ],
    FakeFiles({"/srv/www/index.html": (5, "user_home_t", "httpd_sys_content_t")}),
    FakePolicy([("httpd_t", "httpd_sys_content_t", "file", "read", None)]),
    [
        "file: /srv/www/index.html",
        "=> relabel would change it to system_u:object_r:httpd_sys_content_t:s0:"
        " run restorecon -v /srv/www/index.html",
        "with that label the policy allows this access",
    ],
    [["relabel"]],
)

files = FakeFiles({PROBE: (77, "etc_t", "etc_t")})
results = check(
    "no PATH record (auditd without syscall rules): found by inode and name on dev=",
    [line for line in probe if "type=AVC" in line],
    files,
    FakePolicy([]),
    [f"file: {PROBE}", "(found by its inode on dev=vda)", "=> no label or boolean"],
    [["policy"]],
)
assert results[0]["count"] == 2, results
assert set(files.searched) == {(77, "vda", "selinux-lab-probe")}, files.searched

check(
    "a new directory entry: its directory from the PARENT PATH record",
    [
        avc(210, "add_name", "user_t", "etc_t", "dir", 'name="new" dev="vda"'),
        'type=PATH msg=audit(1765530000.100:210): item=0 name="/etc/" inode=3 nametype=PARENT',
        'type=PATH msg=audit(1765530000.100:210): item=1 name="/etc/new" nametype=CREATE',
    ],
    FakeFiles({"/etc": (3, "etc_t", "etc_t")}),
    FakePolicy([]),
    ["file: /etc\n", "label: system_u:object_r:etc_t:s0, what the file contexts give it"],
    [["policy"]],
)

check(
    "a new directory entry without PATH records: not resolved",
    [avc(211, "add_name", "user_t", "etc_t", "dir", 'name="new" dev="vda"')],
    FakeFiles({"/etc": (3, "etc_t", "etc_t")}),
    FakePolicy([]),
    ["the record names only the entry new", "The file's label was not checked"],
    [["no-boolean"]],
)

check(
    "removing an entry: the record names the entry, the denial is on its directory",
    [avc(212, "remove_name", "user_t", "etc_t", "dir", 'name="old" dev="vda" ino=31')],
    FakeFiles({"/etc": (3, "etc_t", "etc_t"), "/etc/old": (31, "etc_t", "etc_t")}),
    FakePolicy([]),
    ["file: /etc\n", "(the directory of /etc/old; found by its inode on dev=vda)"],
    [["policy"]],
)

check(
    "an inode on several tmpfs: only the one under the record's name",
    [avc(213, "read", "user_t", "tmpfs_t", "file", 'name="lock" dev="tmpfs" ino=9')],
    FakeFiles(
        {"/run/x/lock": (9, "tmpfs_t", "tmpfs_t"), "/dev/shm/y": (9, "tmpfs_t", "")},
        fs={"tmpfs": [[("/run/x/lock", 9)], [("/dev/shm/y", 9)], []]},
    ),
    FakePolicy([]),
    ["file: /run/x/lock"],
    [["policy"]],
)

results = check(
    "the inode under another name, or under the name on two file systems: not taken",
    [
        avc(214, "read", "user_t", "tmpfs_t", "file", 'name="gone" dev="tmpfs" ino=9'),
        avc(215, "read", "user_t", "tmpfs_t", "file", 'name="lock" dev="tmpfs" ino=8'),
    ],
    FakeFiles(
        fs={"tmpfs": [[("/run/a", 9), ("/run/lock", 8)], [("/dev/shm/lock", 8)]]},
    ),
    FakePolicy([]),
    [
        "  gone now, renamed or replaced: gone\n"
        "  => no boolean allows this, and its label cannot be checked any more\n\n",
        "inode 8 named lock is on several file systems: /run/lock, /dev/shm/lock",
    ],
    [["no-boolean"], ["no-boolean"]],
)
assert results[0]["path_note"] == (
    "no file with inode 9 named gone on dev=tmpfs (/run/a has that inode, under another name):"
    " it is gone, or was renamed"
), results

check(
    "a relabel that does not help: the policy denies the new type too",
    [avc(220, "write", "user_t", "tmp_t", "file", 'path="/var/x" dev="vda" ino=9')],
    FakeFiles({"/var/x": (9, "tmp_t", "var_t")}),
    FakePolicy([]),
    [
        "run restorecon -v /var/x",
        "the policy denies this access to var_t too",
        "booleans: none would allow this",
    ],
    [["relabel"]],
)

check(
    "a customizable type: restorecon keeps it, -F resets it",
    [avc(230, "read", "user_t", "httpd_user_content_t", "file", 'path="/home/bob/x" ino=4')],
    FakeFiles({"/home/bob/x": (4, "httpd_user_content_t", "user_home_t")}),
    FakePolicy([("user_t", "user_home_t", "file", "read", None)]),
    ["customizable type, which plain restorecon keeps", "run restorecon -F -v /home/bob/x"],
    [["relabel"]],
)

check(
    "the label changed since the denial and is now right",
    [avc(240, "read", "user_t", "shadow_t", "file", 'path="/etc/motd" ino=8')],
    FakeFiles({"/etc/motd": (8, "etc_t", "etc_t")}),
    FakePolicy([]),
    ["label: system_u:object_r:etc_t:s0 now, was system_u:object_r:shadow_t:s0 at the denial"],
    [["policy"]],
)

http = ctx("httpd_t", "system_u", "system_r")
# the label changed since the denial: the answer goes by the one the file has
LATE = [avc(241, "read", "", "tmpfs_t", "file", 'path="/run/late/x" ino=8', http)]
HTTP_READS = [("httpd_t", "httpd_var_run_t", "file", "read", None)]
SINCE = "this label came after the denial"
check(
    "the label changed since the denial, and the policy allows the access now",
    LATE,
    FakeFiles({"/run/late/x": (8, "httpd_var_run_t", "httpd_var_run_t")}),
    FakePolicy(HTTP_READS),
    [SINCE, "=> nothing left to do", "1 allowed now"]
    + ["!on purpose", "!permissiveDomains", "!missing allow rule"],
    [["relabelled-since"]],
)
check(
    "... but a relabel is still to run: the answer goes by the label from that",
    LATE,
    FakeFiles({"/run/late/x": (8, "httpd_var_run_t", "var_run_t")}),
    FakePolicy(HTTP_READS),
    ["run restorecon", "the policy denies this access to var_run_t too", "!" + SINCE]
    + ["!nothing left"],
    [["relabel"]],
)
check(
    "... and with that one the policy allows the access",
    LATE,
    FakeFiles({"/run/late/x": (8, "var_run_t", "httpd_var_run_t")}),
    FakePolicy(HTTP_READS),
    ["run restorecon", "with that label the policy allows this access", "!" + SINCE],
    [["relabel"]],
)
check(
    "the label changed since the denial, and the policy refuses this one too",
    LATE,
    FakeFiles({"/run/late/x": (8, "nfs_t", "nfs_t")}),
    FakePolicy(
        [("httpd_t", t, "file", "read", (["use_" + t], lambda b: b)) for t in ("nfs_t", "tmpfs_t")],
        {"use_nfs_t": False, "use_tmpfs_t": False},
    ),
    ["was system_u:object_r:tmpfs_t:s0", "booleans.use_nfs_t = true", "!use_tmpfs_t", "!" + SINCE],
    [["boolean"]],
)
results = check(
    "... and it is a generic one: an alias for the directory, by the label it has",
    [avc(242, "read", "", "tmp_t", "file", 'path="/data/site/x" ino=8', http)],
    FakeFiles(
        {"/data/site/x": (8, "default_t", "default_t")},
        contexts=[("/var/www(/.*)?", None, "httpd_sys_content_t")],
    ),
    FakePolicy([("httpd_t", "httpd_sys_content_t", "file", "read", None)]),
    ["httpd_t -> tmp_t file", 'pathAliases."/data/site" = "/var/www";'],
    [["alias"]],
)
check(
    "a file that is gone: only what the log says",
    LATE,
    FakeFiles(),
    FakePolicy(HTTP_READS),
    ["cannot resolve the path", "the record says /run/late/x", "!label:", "!" + SINCE],
    [["no-boolean"]],
)


class Unreadable(FakeFiles):
    """Files whose label cannot be read, for this reason"""

    error = errno.EACCES

    def current(self, path):
        raise OSError(self.error, os.strerror(self.error))


check(
    "a label that cannot be read: only what the log says",
    LATE,
    Unreadable({"/run/late/x": (8, "httpd_var_run_t", "httpd_var_run_t")}),
    FakePolicy(HTTP_READS),
    ["file: /run/late/x", "its label cannot be read: Permission denied", "label was not checked"]
    + ["!  label:", "!restorecon", "!" + SINCE],
    [["no-boolean"]],
)
gone_by_now = Unreadable({"/run/late/x": (8, "httpd_var_run_t", "httpd_var_run_t")})
gone_by_now.error = errno.ENOENT
check(
    "a file that goes while this runs: gone, as one that was gone before",
    LATE,
    gone_by_now,
    FakePolicy(HTTP_READS),
    ["  gone now, renamed or replaced: /run/late/x\n", "!  label:", "!" + SINCE],
    [["no-boolean"]],
)
check(
    "a file that another one with the right label has replaced: not taken for it",
    LATE,
    FakeFiles({"/run/late/x": (9, "httpd_var_run_t", "httpd_var_run_t")}),
    FakePolicy(HTTP_READS),
    ["  replaced by another file since: /run/late/x\n", "The file's label was not checked"]
    + ["stopgap: ", "!  label:", "!" + SINCE],
    [["no-boolean"]],
)
check(
    "changed labels in a directory of many services, a relabel still to run: file by file",
    [
        avc(244, "read", "", "tmpfs_t", "file", f'path="/var/lib/{n}" ino={n}', http)
        for n in range(10, 12)
    ],
    FakeFiles({f"/var/lib/{n}": (n, "var_t", "httpd_var_run_t") for n in range(10, 12)}),
    FakePolicy(HTTP_READS),
    ["restorecon -v /var/lib/10\n", "restorecon -v /var/lib/11\n", "!restorecon -R", "!" + SINCE],
    [["relabel"]] * 2,
)
check(
    "many files whose label came after the denial: one entry",
    [
        avc(243, "read", "", "tmpfs_t", "file", f'path="/run/late/{n}" ino={n}', http)
        for n in range(10, 15)
    ],
    FakeFiles({f"/run/late/{n}": (n, "httpd_var_run_t", "httpd_var_run_t") for n in range(10, 15)}),
    FakePolicy(HTTP_READS),
    ["denied 5x: ", "/run/late/12 and 2 more", SINCE, "1 kind of denial: 1 allowed now"],
    [["relabelled-since"]] * 5,
)
check(
    "booleans that would allow it, with their values now",
    [avc(300, "name_connect", "httpd_t", "postgresql_port_t", "tcp_socket", "dest=5432", http)],
    FakeFiles(),
    FakePolicy(
        [
            (
                "httpd_t",
                "postgresql_port_t",
                "tcp_socket",
                "name_connect",
                (["httpd_can_network_connect_db"], lambda a: a),
            ),
            (
                "httpd_t",
                "postgresql_port_t",
                "tcp_socket",
                "name_connect",
                (["httpd_can_network_connect"], lambda a: a),
            ),
        ],
        {"httpd_can_network_connect_db": False, "httpd_can_network_connect": False, "x": False},
    ),
    [
        "=> setsebool httpd_can_network_connect on would allow this"
        " (now httpd_can_network_connect is off)",
        "=> setsebool httpd_can_network_connect_db on would allow this",
        "security.selinux.booleans.httpd_can_network_connect_db = true",
    ],
    [["boolean"]],
)

check(
    "every permission: a set of booleans, minimal; a condition that wants a boolean off",
    [avc(310, "read write", "user_t", "dosfs_t", "file", 'path="/mnt/a" ino=6')],
    FakeFiles({"/mnt/a": (6, "dosfs_t", "dosfs_t")}),
    FakePolicy(
        [
            ("user_t", "dosfs_t", "file", "read", (["a"], lambda a: a)),
            ("user_t", "dosfs_t", "file", "write", (["a", "b"], lambda a, b: a and not b)),
            ("user_t", "dosfs_t", "file", "write", (["a", "c"], lambda a, c: a and c)),
        ],
        {"a": False, "b": True, "c": False},
    ),
    [
        "=> setsebool a on b off would allow this (now a is off, b is on)",
        "=> setsebool a on c on would allow this",
    ],
    [["boolean"]],
)

check(
    "a D-Bus message in ausearch -i format: no file, the policy denies it",
    [
        "----",
        "type=USER_AVC msg=audit(12/12/2026 10:00:01.123:400) : pid=1 uid=dbus auid=unset "
        "msg='avc:  denied  { send_msg } for msgtype=method_call"
        " interface=org.freedesktop.DBus.Peer"
        " member=Ping dest=:1.20 spid=900 tpid=500 scontext=user_u:user_r:user_t:s0"
        " tcontext=system_u:system_r:systemd_importd_t:s0 tclass=dbus permissive=0"
        " exe=/nix/store/x-dbus-broker/bin/dbus-broker sauid=dbus hostname=? addr=? terminal=?'",
    ],
    FakeFiles(),
    FakePolicy([]),
    ["denied 1x: user_t -> systemd_importd_t dbus { send_msg }", "=> no label or boolean"],
    [["policy"]],
)

check(
    "a file it cannot find: says so, and does not call it on purpose",
    [avc(500, "getattr", "user_t", "etc_t", "file", 'name="gone" dev="vda" ino=1234')],
    FakeFiles(),
    FakePolicy([]),
    [
        "  gone now, renamed or replaced: gone\n",
        "=> no boolean allows this, and its label cannot be checked any more",
    ],
    [["no-boolean"]],
)

check(
    "a path that now names another file is not taken for it",
    [avc(510, "read", "user_t", "etc_t", "file", 'path="/etc/x" ino=10')],
    FakeFiles({"/etc/x": (11, "etc_t", "etc_t")}),
    FakePolicy([]),
    [
        "  replaced by another file since: /etc/x\n",
        "!label: ",
        "=> no boolean allows this. The file's label was not checked",
        'stopgap: security.selinux.permissiveDomains = [ "user_t" ];',
    ],
    [["no-boolean"]],
)

check(
    "hex-encoded name in a raw record",
    [avc(520, "read", "user_t", "etc_t", "file", "path=2F6574632F6120622063 ino=12")],
    FakeFiles({"/etc/a b c": (12, "etc_t", "etc_t")}),
    FakePolicy([]),
    ["file: /etc/a b c"],
    [["policy"]],
)

check(
    "a store path: the label manifest is the reference",
    [
        avc(
            600,
            "execute",
            "init_t",
            "nix_store_t",
            "file",
            'path="/nix/store/aaaa-x/bin/x" ino=2',
            ctx("init_t", "system_u", "system_r"),
        )
    ],
    FakeFiles(
        {"/nix/store/aaaa-x/bin/x": (2, "nix_store_t", None)},
        {"/nix/store/aaaa-x/bin/x": "httpd_exec_t"},
    ),
    FakePolicy([("init_t", "httpd_exec_t", "file", "execute", None)]),
    [
        "the label manifest gives system_u:object_r:httpd_exec_t:s0",
        "run selinux-relabel-store",
        "with that label the policy allows this access",
    ],
    [["relabel"]],
)

check(
    "a store path the manifest does not list: not judged",
    [
        avc(
            610,
            "execute",
            "init_t",
            "nix_store_t",
            "file",
            'path="/nix/store/bbbb-y/bin/y" ino=3',
            ctx("init_t", "system_u", "system_r"),
        )
    ],
    FakeFiles({"/nix/store/bbbb-y/bin/y": (3, "nix_store_t", None)}),
    FakePolicy([]),
    ["a store path the label manifest does not list", "belongs to no system", "Add it to"],
    [["store"]],
)

init = ctx("init_t", "system_u", "system_r")
check(
    "a program of the store that is gone or not resolved: the same advice",
    [avc(620, "execute", "", "nix_store_t", "file", 'name="y" ino=3', init)],
    FakeFiles(),
    FakePolicy([]),
    ["belongs to no system", "!permissiveDomains"],
    [["store"]],
)

# systemd refused a program outside the store: a permissive PID 1 is no
# answer. The path is a file's name: one shell word in one Nix string
for raw, want in (
    ("/srv/app", 'script = "exec /srv/app";'),
    ("/srv/a b", "script = \"exec '/srv/a b'\";"),
    ('/srv/${x}"; y', 'script = "exec \'/srv/\\${x}\\"; y\'";'),
    ("/srv/a\nb", "script = \"exec $'/srv/a\\\\x0ab'\";"),
):
    check(
        f"systemd starting a program outside the store: {raw!r}",
        [
            avc(
                630,
                "execute",
                "",
                "var_t",
                "file",
                f"path={raw.encode().hex().upper()} ino=3",
                init,
            )
        ],
        FakeFiles({raw: (3, "var_t", "var_t")}),
        FakePolicy([]),
        ["systemd does not start programs from here", "!permissiveDomains", "!pathAliases", want],
        [["start"]],
    )
check(
    "any other denial of PID 1: no permissive line either",
    [avc(631, "write", "", "shadow_t", "file", 'path="/x" ino=3', init)],
    FakeFiles({"/x": (3, "shadow_t", "shadow_t")}),
    FakePolicy([]),
    ["denies it on purpose", "!permissiveDomains"],
    [["policy"]],
)

# a volume that another container got with :Z after the denial
for level, verdict in (("s0:c300,c400", "categories"), ("s0:c100,c200", "relabelled-since")):
    check(
        f"a container's volume that was relabelled since to {level}",
        [
            avc(745, "read", "container_t", "var_lib_t", "file", 'path="/data/x" ino=9').replace(
                "container_t:s0", "container_t:s0:c100,c200"
            )
        ],
        FakeFiles({"/data/x": (9, f"container_file_t:{level}", "container_file_t")}),
        FakePolicy([("container_t", "container_file_t", "file", "read", None)]),
        ["another container's", "!nothing left to do"]
        if verdict == "categories"
        else ["nothing left to do", "!another container's"],
        [[verdict]],
    )

# a container reaches the host's files through volumes
for t in ("var_lib_t", "user_home_t"):
    check(
        f"a container's volume without :z ({t})",
        [avc(743, "read", "container_t", t, "file", 'path="/data/x" ino=9')],
        FakeFiles(
            {"/data/x": (9, t, t)},
            contexts=[("/var/lib/container(/.*)?", None, "container_file_t")],
        ),
        FakePolicy([("container_t", "container_file_t", "file", "read", None)]),
        ["if its volume asks for that: with `:Z`", "a tmpfiles rule makes (which resets"]
        + ['security.selinux.pathAliases."<directory>" = "/srv/containers";', '!/data/x" =']
        + ["--security-opt label=disable", "!permissiveDomains"],
        [["volume"]],
    )
# the rule is there, but the file has the categories of another container (:Z)
for level, other, verdict in (
    ("s0:c100,c200", "s0:c300,c400", "categories"),
    ("s0:c100,c200", "s0:c100,c200", "allowed-now"),
    ("s0:c100,c200", "s0", "allowed-now"),
    ("s0-s0:c0.c1023", "s0:c300,c400", "allowed-now"),
):
    check(
        f"a container at {level}, a file at {other}",
        [
            avc(744, "read", "container_t", "container_file_t", "file", 'path="/data/x" ino=9')
            .replace("container_t:s0", f"container_t:{level}")
            .replace("container_file_t:s0", f"container_file_t:{other}")
        ],
        FakeFiles({"/data/x": (9, "container_file_t", "container_file_t")}),
        FakePolicy([("container_t", "container_file_t", "file", "read", None)]),
        ["another container's", "`:z`"] if verdict == "categories" else ["!another container"],
        [[verdict]],
    )

check(
    "a login, a container, a build: another way out than a permissive domain",
    [
        avc(746, "write", "nix_build_t", "var_t", "dir", 'name="ccache" ino=9'),
        avc(747, "connectto", "container_t", "container_runtime_t", "unix_stream_socket"),
        avc(748, "execute", "container_t", "nix_store_t", "file", 'name="sh" ino=9'),
        avc(749, "open", "staff_t", "staff_t", "perf_event"),
    ],
    FakeFiles(),
    FakePolicy([]),
    ["nixBuildDomain = false;", "label=disable", "sudo -r unconfined_r -t unconfined_t <command>"]
    + ["!permissiveDomains", "!ExecStart"],
    [["no-boolean"], ["policy"], ["no-boolean"], ["policy"]],
)

check(
    "allowed by the allow rules as they are now (a constraint, or changed since)",
    [avc(700, "transition", "user_t", "sysadm_t", "process", "")],
    FakeFiles(),
    FakePolicy(
        [("user_t", "sysadm_t", "process", "transition", (["b"], lambda b: b))], {"b": True}
    ),
    ["the denial was not for a missing allow rule"],
    [["allowed-now"]],
)

check(
    "a type the loaded policy does not have",
    [avc(710, "read", "user_t", "gone_t", "file", 'path="/x" ino=1')],
    FakeFiles({"/x": (1, "gone_t", None)}),
    FakePolicy([], types={"user_t"}),
    ["gone_t: not a type of the loaded policy", "the file contexts give it no label"],
    [["unknown-type"]],
)

check(
    "a permissive domain, logged only",
    [
        avc(720, "read", "dhcpc_hook_t", "etc_t", "file", 'path="/etc" ino=3').replace(
            "permissive=0", "permissive=1"
        )
    ],
    FakeFiles({"/etc": (3, "etc_t", "etc_t")}),
    FakePolicy([], permissive={"dhcpc_hook_t"}),
    ["logged, never refused: dhcpc_hook_t is a permissive domain", "!(permissive=1)"],
    [["policy"]],
)

# (no stopgap for either: systemd may not become permissive, a build has a
# better way out)
for source, want in (("init_t", "refused to systemd itself"), ("nix_build_t", "a build may use")):
    for permissive in (False, True):
        out = io.StringIO()
        line = avc(721, "create", source, "var_run_t", "lnk_file", 'name="kea"')
        if permissive:
            line = line.replace("permissive=0", "permissive=1")
        run([line], FakeFiles(), FakePolicy([]), out=out)
        assert ("logged, not refused: nothing breaks" in out.getvalue()) == permissive, (
            out.getvalue()
        )
        assert (want in out.getvalue()) != permissive, out.getvalue()
print("ok   refused to systemd or to a build: not called harmless")

out = io.StringIO()
assert run(["type=SYSCALL msg=audit(1.0:1): x=1", ""], FakeFiles(), FakePolicy([]), out=out) == []
assert "disableDontaudit = true" in out.getvalue(), out.getvalue()
assert "semodule" not in out.getvalue() and "-P" not in out.getvalue()
print("ok   no denials: points to disableDontaudit, not semodule -DB")

# A file name is chosen by whoever made the file. The command it suggests must
# be one shell word for any name, and nothing a terminal acts on may reach it,
# and restorecon must take it literally (it globs: escaped).
for raw in (
    b"/tmp/x; : $(exit 3) `true` 'q' \\b",
    b"/home/u/{..,q}/{..,q}/etc/[ab]*?~",
    b"/tmp/a;b\n$(:)`:`\x1b]0;title\x07\x1b[2J\xff\xe2\x80\xae",
):
    name = raw.decode("utf-8", "surrogateescape")
    files = FakeFiles({name: (13, "tmp_t", "var_t")})
    lines = [avc(800, "read", "user_t", "tmp_t", "file", f"path={raw.hex().upper()} ino=13")]
    out = io.StringIO()
    run(lines, files, FakePolicy([]), out=out)
    text = out.getvalue()
    assert all(line.isprintable() for line in text.split("\n")), text
    cmd = [line for line in text.split("\n") if "=> relabel" in line]
    assert len(cmd) == 1, text
    word = cmd[0].split(": run restorecon -v ", 1)[1]
    jout = io.StringIO()
    run(lines, files, FakePolicy([]), as_json=True, out=jout)
    assert json.loads(jout.getvalue())[0]["label"]["fix"] == f"restorecon -v {word}", jout
    # bash reads the suggested word back as exactly the file's name, escaped
    # for restorecon's glob
    got = subprocess.run(["bash", "-c", f"printf %s {word}"], capture_output=True).stdout
    want = why.selinux_lib.setfiles_path(name).encode("utf-8", "surrogateescape")
    assert got == want, (got, want, word)
print("ok   a hostile file name: one quoted shell word, no control characters shown")

# --- what to write in the configuration ----------------------------------------

pg = ctx("postgresql_t", "system_u", "system_r")
PG_FC = [
    ("/var/lib/pgsql(/.*)?", None, "postgresql_db_t"),
    ("/var/log/postgresql(/.*)?", None, "postgresql_log_t"),
    ("/var/lib/pgsql/.*\\.conf", "--", "postgresql_db_t"),
    ("/usr/bin/postgres", "--", "postgresql_exec_t"),
    ("/tmp(/.*)?", None, "tmp_t"),
    ("/etc(/.*)?", None, "etc_t"),
]
PG_ALLOW = [
    ("postgresql_t", "postgresql_db_t", "file", "write", None),
    ("postgresql_t", "postgresql_log_t", "file", "write", None),
    ("postgresql_t", "tmp_t", "file", "write", None),
    ("postgresql_t", "postgresql_exec_t", "file", "read", None),
]
results = check(
    "moved data: a generic label the file contexts give, a path alias to a type it may use",
    [
        avc(1000, "write", "", "default_t", "file", 'path="/data/pg/PG_VERSION" ino=40', pg),
        avc(1001, "write", "", "etc_t", "file", 'path="/etc/pgfoo" ino=41', pg),
    ],
    FakeFiles(
        {
            "/data/pg/PG_VERSION": (40, "default_t", "default_t"),
            "/etc/pgfoo": (41, "etc_t", "etc_t"),
        },
        contexts=PG_FC,
    ),
    FakePolicy(PG_ALLOW),
    [
        'security.selinux.pathAliases."/data/pg" = "/var/lib/pgsql";',
        '!"/var/log/postgresql"',
        'stopgap: security.selinux.permissiveDomains = [ "postgresql_t" ];',
    ],
    [["alias"], ["policy"]],
)
text = "\n".join(why.render(r) for r in results)
assert '/data/pg" = "/tmp' not in text and "postgresql_exec_t" not in text, text
assert "denies it on purpose" in why.render(results[1]), results[1]
assert "denies it on purpose" not in why.render(results[0]), results[0]
assert "pathAliases" not in why.render(results[1]), results[1]
assert results[0]["path_aliases"][0] == {
    "path": "/data/pg",
    "like": "/var/lib/pgsql",
    "type": "postgresql_db_t",
    "nix": 'security.selinux.pathAliases."/data/pg" = "/var/lib/pgsql";',
}, results[0]

results = check(
    "path aliases: one per type, the one that gives the least beyond the denied access first",
    [avc(1003, "read", "", "var_t", "file", 'path="/srv/site/index.html" ino=43', http)],
    FakeFiles(
        {"/srv/site/index.html": (43, "var_t", "var_t")},
        contexts=[
            ("/var/lib/rt(/.*)?", None, "httpd_sys_rw_content_t"),
            ("/var/www(/.*)?", None, "httpd_sys_content_t"),
            ("/var/www/html(/.*)?", None, "httpd_sys_content_t"),
            ("/srv(/.*)?", None, "var_t"),
        ],
    ),
    FakePolicy(
        [
            ("httpd_t", "httpd_sys_content_t", "file", "read", None),
            ("httpd_t", "httpd_sys_rw_content_t", "file", "read", None),
            ("httpd_t", "httpd_sys_rw_content_t", "file", "write", None),
        ]
    ),
    [
        'security.selinux.pathAliases."/srv/site" = "/var/www";',
        "everything below /srv/site gets this label",
    ],
    [["alias"]],
)
assert [a["like"] for a in results[0]["path_aliases"]] == ["/var/www", "/var/lib/rt"], results

# on another disk, as nixpkgs' services keep their data there: the path with
# the same name, not a directory for logs or sockets with a shorter one
DATA_FC = [
    ("/etc/rt(/.*)?", None, "httpd_sys_rw_content_t"),
    ("/var/lib/dav(/.*)?", None, "httpd_sys_rw_content_t"),
    ("/var/lib/nextcloud(/.*)?", None, "httpd_sys_rw_content_t"),
    ("/var/log/glpi(/.*)?", None, "httpd_log_t"),
    ("/var/lib/mysql(-files|-keyring)?(/.*)?", None, "mysqld_db_t"),
    ("/run/mysql(/.*)?", None, "mysqld_var_run_t"),
    ("/run/samba(/.*)?", None, "smbd_var_run_t"),
]
for s, path, t, expected, like in (
    ("httpd_t", "/tank/nextcloud/data", "default_t", "default_t", "/var/lib/nextcloud"),
    ("mysqld_t", "/tank/mysql", "default_t", "default_t", "/var/lib/mysql"),
    # below /mnt/x the file contexts give no label
    ("mysqld_t", "/mnt/x/mysql", "unlabeled_t", None, "/var/lib/mysql"),
    ("smbd_t", "/tank/media", "default_t", "default_t", None),
):
    files = FakeFiles({path: (44, t, expected)}, contexts=DATA_FC)
    files.expected = lambda p, t=expected: t and ctx(t)
    check(
        f"data on another disk: {path}",
        [avc(1004, "write", "", t, "dir", f'path="{path}" ino=44', ctx(s, role="system_r"))],
        files,
        FakePolicy([(s, x, "dir", "write", None) for _, _, x in DATA_FC]),
        [f'pathAliases."{path}" = "{like}";' if like else "!pathAliases"]
        + ["!/var/log", "!/run/", "!/etc/rt"],
        [["alias"] if like else ["policy"]],
    )

check(
    "the socket of a service that runs unconfined: a port, no alias that cannot help",
    [
        avc(1005, "write", "", "var_run_t", "sock_file", 'path="/run/hedgedoc/s" ino=45', http),
        avc(1006, "connectto", "", "unconfined_service_t", "unix_stream_socket", "", http),
    ],
    FakeFiles(
        {"/run/hedgedoc/s": (45, "var_run_t", "var_run_t")},
        contexts=[("/run/php-fpm(/.*)?", None, "httpd_var_run_t")],
    ),
    FakePolicy([("httpd_t", "httpd_var_run_t", "sock_file", "write", None)]),
    ["have it listen on a port", "!pathAliases", "!on purpose", "2 with advice of its own"],
    [["socket"], ["socket"]],
)

# a secret by its label, wherever it is: who may read those is an option
# (secretReaders). (a custom age.secretsMountPoint, sops-nix' directory, one the
# configuration labels itself; one that has its label only after a relabel;
# one of an old generation, gone since)
setkey = ctx("setkey_t", "system_u", "system_r")
READERS = "security.selinux.secretReaders = options.security.selinux.secretReaders.default ++"
READ_SECRET = [("httpd_t", "nixos_secret_t", "file", p, None) for p in ("read", "open")]
for path, now, want in (
    ("/run/other.d/7/key", "nixos_secret_t", [["secret"]]),
    ("/run/secrets.d/7/key", "nixos_secret_t", [["secret"]]),
    ("/var/lib/secrets/key", "nixos_secret_t", [["secret"]]),
    ("/run/other.d/7/key", "tmpfs_t", [["relabel", "secret"]]),
    (None, "nixos_secret_t", [["secret"]]),
):
    check(
        f"a secret by its label: {path}, {now}",
        [avc(1411, "read open", "", now, "file", f'path="{path or "/x"}" ino=52', setkey)],
        FakeFiles({path: (52, now, "nixos_secret_t")} if path else {}),
        FakePolicy(READ_SECRET + [("setkey_t", "cert_t", "file", "read", None)]),
        [f'{READERS} [ "setkey_t" ];', "EnvironmentFile", "!fileAliases", "!on purpose"],
        want,
    )
# logins, virtual machines and builds run programs of every kind, so the option
# would open all secrets to those: a label for the one file instead
MANY = {"userdomain": {"user_t", "staff_wine_t"}, "virt_domain": {"svirt_t"}}
for who in ("user_t", "staff_wine_t", "svirt_t", "nix_build_t"):
    check(
        f"a secret that {who} reads: a label for this one, never the option",
        [
            avc(1416, "read", "", "nixos_secret_t", "file", 'path="/run/secrets.d/7/key" ino=52', c)
            for c in (ctx(who, "system_u", "system_r"),)
        ],
        FakeFiles({"/run/secrets.d/7/key": (52, "nixos_secret_t", "nixos_secret_t")}),
        FakePolicy(READ_SECRET, attrs=MANY),
        ["label this one secret", "docs/recipes.md", "!secretReaders", "!EnvironmentFile"],
        [["secret"]],
    )
# every type the policy opens to secretReaders (its rules in the module), each
# with that option as the answer
rules = re.findall(r"allow \{ \$\{toString secretReaders\} \} (\w+):", MODULE)
assert len(rules) == MODULE.count("${toString secretReaders}") > 0, "a rule this does not read"
for t in sorted(set(rules)):
    check(
        f"a type that secretReaders decides on: {t}",
        [avc(1414, "read", "", t, "file", 'path="/var/lib/x/key" ino=52', setkey)],
        FakeFiles({"/var/lib/x/key": (52, t, t)}),
        FakePolicy([("httpd_t", t, "file", "read", None)]),
        [f'{READERS} [ "setkey_t" ];', "!on purpose"],
        [["secret"]],
    )
assert set(rules) == why.SECRET_TYPES, (set(rules), why.SECRET_TYPES)
check(
    "a secret that another file has replaced: by the label in the record",
    [avc(1415, "read", "", "nixos_secret_t", "file", 'path="/run/other.d/7/key" ino=52', setkey)],
    FakeFiles({"/run/other.d/7/key": (53, "nixos_secret_t", "nixos_secret_t")}),
    FakePolicy(READ_SECRET),
    ["  replaced by another file since: /run/other.d/7/key\n", f'{READERS} [ "setkey_t" ];']
    + ["stopgap: ", "!on purpose"],
    [["secret"]],
)
check(
    "a secret without its label yet, a domain that may read it: the relabel is all",
    [avc(1412, "read", "", "tmpfs_t", "file", 'path="/run/other.d/7/key" ino=52', http)],
    FakeFiles({"/run/other.d/7/key": (52, "tmpfs_t", "nixos_secret_t")}),
    FakePolicy(READ_SECRET),
    ["with that label the policy allows this access", "!secretReaders", "!EnvironmentFile"],
    [["relabel"]],
)
check(
    "writing a secret: on purpose, secretReaders is for reading",
    [avc(1413, "write", "", "nixos_secret_t", "file", 'path="/run/secrets.d/7/key" ino=52', http)],
    FakeFiles({"/run/secrets.d/7/key": (52, "nixos_secret_t", "nixos_secret_t")}),
    FakePolicy(READ_SECRET),
    ["denies it on purpose", "!secretReaders", "!EnvironmentFile"],
    [["policy"]],
)
# one below /run without that label (labelSecrets = false, systemd's credentials)
for path in ("/run/secrets.d/7/key", "/run/agenix.d/7/key", "/run/credentials/x.service/key"):
    check(
        f"a secret without a label of its own: {path}",
        [avc(1410, "read", "", "tmpfs_t", "file", f'path="{path}" ino=51', http)],
        FakeFiles(
            {path: (51, "tmpfs_t", "tmpfs_t")},
            contexts=[("/run/php-fpm(/.*)?", None, "httpd_var_run_t")],
        ),
        FakePolicy([("httpd_t", t, "file", "read", None) for t in ("httpd_var_run_t", "cert_t")]),
        ["EnvironmentFile", "docs/recipes.md", "!pathAliases", "!fileAliases", "!secretReaders"],
        [["secret"]],
    )

# a service that makes temporary files, each under a new name and gone since
gone = [
    avc(3000 + n, "write", "user_t", "var_lib_t", "file", f'name="tmp.{n}" dev="vda" ino={n}')
    for n in range(500, 700)
]
results = check(
    "many files that are gone are one finding",
    gone + [avc(3900, "read", "user_t", "var_lib_t", "file", 'name="other" dev="vda" ino=9')],
    FakeFiles(),
    FakePolicy([]),
    ["denied 201x: ", "gone now, renamed or replaced: tmp.500, tmp.501, tmp.502 and 198 more"],
    [["no-boolean"], ["no-boolean"]],
)
assert results[0]["path_note"].startswith("200 files, such as tmp.500, tmp.501, tmp.502"), results
# those that another file has replaced stay apart: the program writes them again,
# and is refused again
state = {f"/var/lib/x/{n}": (900 + n, "var_lib_t", "var_lib_t") for n in range(5)}
check(
    "files that are replaced at each write keep the stopgap",
    [
        avc(3910 + n, "write", "user_t", "var_lib_t", "file", f'path="{p}" dev="vda" ino={n}')
        for n, p in enumerate([*state, *(f"/var/lib/x/gone{n}" for n in range(5))])
    ],
    FakeFiles(state),
    FakePolicy([]),
    [
        "  replaced by another file since: /var/lib/x/0, /var/lib/x/1, /var/lib/x/2 and 2 more\n"
        "  => no boolean allows this. The file's label was not checked\n"
        "  => stopgap: ",
        "  gone now, renamed or replaced: /var/lib/x/gone0, /var/lib/x/gone1, /var/lib/x/gone2 and"
        " 2 more\n  => no boolean allows this, and its label cannot be checked any more\n\n",
    ],
    [["no-boolean"], ["no-boolean"]],
)

PRIVATE_NAMES = (
    "acme pki cert certs token tokens wireguard backup backups iwd tailscale step-ca bitwarden_rs"
).split()
# a whole volume, or a copy of a system directory on one: an alias would give
# the service the keys and homes on it too. Said, with no line for it
for path, points in (
    ("/persist/x", ()),
    ("/persist", ()),
    ("/mnt/disk/x", ("/mnt/disk",)),
    ("/persist/etc/x", ()),
    ("/persist/var/lib/x", ()),
    ("/persist/home/x", ()),
    ("/persist/home/alice/x", ()),
    ("/persist/root/x", ()),
    # keys and secrets, and what is another domain's in its usual place
    ("/persist/etc/ssh/x", ()),
    ("/persist/etc/nixos/x", ()),
    ("/persist/home/alice/.ssh/x", ()),
    ("/persist/root/.ssh/x", ()),
    ("/persist/secrets/x", ()),
    ("/persist/var/lib/private/x", ()),
    ("/persist/var/lib/pgsql/x", ()),
    ("/persist/var/lib/pgsql/data/x", ()),
    ("/persist/run/secrets.d/3/x", ()),
    ("/srv/Vault/x", ()),
    # (their entries are regular expressions)
    ("/persist/var/lib/postgresql/16/base.x", ()),
    ("/persist/var/lib/mysql/x", ()),
    ("/persist/opt/x", ()),
    ("/persist/srv/x", ()),
    ("/persist/usr/x", ()),
    *((f"/tank/{name}/data/x", ()) for name in PRIVATE_NAMES),
    # below another mount point: the directory the data is in
    ("/mnt/disk/site/x", ("/mnt/disk",)),
    ("/persist/var/www/x", ()),
):
    tclass = "dir" if path == "/persist" else "file"
    files = FakeFiles(
        {path: (47, "default_t", "default_t")},
        contexts=[
            ("/var/www(/.*)?", None, "httpd_sys_content_t"),
            ("/var/lib/pgsql(/.*)?", None, "postgresql_db_t"),
            ("/var/lib/postgres(ql)?(/.*)?", None, "postgresql_db_t"),
            ("/var/lib/mysql(-files|-keyring)?(/.*)?", None, "mysqld_db_t"),
        ],
    )
    files.points |= set(points)
    out = io.StringIO()
    line = avc(1007, "read", "", "default_t", tclass, f'path="{path}" ino=47', http)
    res = run(
        [line],
        files,
        FakePolicy([("httpd_t", "httpd_sys_content_t", tclass, "read", None)]),
        out=out,
    )
    text = out.getvalue()
    if path in ("/mnt/disk/site/x", "/persist/var/www/x"):
        assert f'pathAliases."{os.path.dirname(path)}" = "/var/www";' in text, text
    else:
        where = path if tclass == "dir" else os.path.dirname(path)
        assert 'pathAliases."' not in text and res[0]["path_aliases"] == [], text
        assert f"no alias for {where} itself" in text and res[0]["verdict"] == ["policy"], text
        assert "directory of its own" in text and "on purpose" not in text, text
# names that only hold such a word are no secret
assert not why.PRIVATE.search("/srv/concert/turkey/pkis"), "a word in a word"
# file contexts that cannot be asked: no alias for a copy
files = FakeFiles({"/persist/var/www/x": (47, "default_t", "default_t")}, contexts=PG_FC)
files.usual = lambda path: None
assert why.shared("/persist/var/www", "httpd_t", files), "not known: no alias"
files = why.Files()
files.mountinfo = "/nonexistent"
assert files.is_mount("/srv/site"), "not known: no alias"
print("ok   a mount point, a top-level directory or a copy of /etc or /home: no alias for it")

# the path is chosen by whoever made it: a Nix string that holds it as it is
for raw, want in (
    ('/data/a"b${x}\\c/f', 'pathAliases."/data/a\\"b\\${x}\\\\c" = "/var/lib/pgsql";'),
    ("/data/a\x1b[2Jb/f", None),
):
    files = FakeFiles({raw: (42, "default_t", "default_t")}, contexts=PG_FC)
    line = avc(
        1002, "write", "", "default_t", "file", f"path={raw.encode().hex().upper()} ino=42", pg
    )
    out = io.StringIO()
    res = run([line], files, FakePolicy(PG_ALLOW), out=out)
    text = out.getvalue()
    assert all(x.isprintable() for x in text.split("\n")), text
    if want:
        assert want in text, text
    else:
        assert "pathAliases" not in text and res[0]["path_aliases"] == [], text
print("ok   a hostile path in a path alias: a Nix string, or no alias")

PORTS = ["http_port_t", "http_cache_port_t", "unreserved_port_t", "ssh_port_t", "dns_port_t"]
NSS = {"nsswitch_domain": {"httpd_t", "sshd_t", "postgresql_t", "named_t"}}
PORT_ALLOW = [
    ("httpd_t", "http_port_t", "tcp_socket", "name_bind", None),
    ("httpd_t", "http_cache_port_t", "tcp_socket", "name_bind", None),
    ("httpd_t", "dns_port_t", "tcp_socket", "name_bind", None),
    ("httpd_t", "dns_port_t", "udp_socket", "name_connect", None),
    (
        "nsswitch_domain",
        "unreserved_port_t",
        "tcp_socket",
        "name_bind",
        (["nis_enabled"], lambda a: a),
    ),
]
results = check(
    "an odd port: a ports entry with a type it may bind; the boolean after it, marked broad",
    [
        avc(1100, "name_bind", "", "unreserved_port_t", "tcp_socket", "src=8888", http),
        avc(1101, "name_connect", "", "unreserved_port_t", "udp_socket", "dest=5353", http),
    ],
    FakeFiles(),
    FakePolicy(PORT_ALLOW, {"nis_enabled": False}, attrs=NSS, ports=PORTS),
    [
        'security.selinux.ports = [ { port = 8888; type = "http_port_t"; } ];',
        "(or http_cache_port_t)",
        "=> setsebool nis_enabled on would allow this",
        "broad: the rule is for nsswitch_domain (4 domains), not only httpd_t",
        "=> if httpd_t is not meant to connect there, this can be an attack",
    ],
    [["port", "boolean"], ["policy"]],
)
text = why.render(results[0])
assert text.index("security.selinux.ports") < text.index("setsebool nis_enabled"), text
assert "ssh_port_t" not in text and "nis_enabled = true" in text, text
# (dns_port_t: it may bind that too, but it is another service's)
assert "dns_port_t" not in text, text
assert results[0]["ports"][0] == {
    "port": "8888",
    "protocol": "tcp",
    "type": "http_port_t",
    "nix": 'security.selinux.ports = [ { port = 8888; type = "http_port_t"; } ];',
}, results[0]
assert "attack" not in text and "dns_port_t" not in why.render(results[1]), results
nis = results[0]["booleans"][0]["nis_enabled"]
assert nis["broad"] == [{"source": "nsswitch_domain", "domains": 4}], nis

# a taken-over service calls out: no line lets it through under the name of
# another service's port, and none at all to a port programs get at random
CALLS = [
    ("httpd_t", p, "tcp_socket", "name_connect", None)
    for p in ("dns_port_t", "ocsp_port_t", "http_port_t")
]
for target, port, allow, nix in (
    ("ephemeral_port_t", 45123, CALLS, None),
    ("unreserved_port_t", 4444, CALLS[:2], None),
    ("unreserved_port_t", 8081, CALLS, '{ port = 8081; type = "http_port_t"; }'),
):
    results = check(
        f"an outgoing connection to {target} {port}: an attack, or a port named after the domain",
        [avc(1110, "name_connect", "", target, "tcp_socket", f"dest={port}", http)],
        FakeFiles(),
        FakePolicy(allow, ports=[*PORTS, "ocsp_port_t", "ephemeral_port_t"]),
        ["=> if httpd_t is not meant to connect there, this can be an attack"],
        [["port"] if nix else ["policy"]],
    )
    text = why.render(results[0])
    assert "dns_port_t" not in text and "ocsp_port_t" not in text, text
    assert (nix in text) if nix else ("selinux.ports" not in text), text

results = check(
    "a boolean whose rule is for an attribute: broad, with how many domains it covers",
    [
        avc(
            1200,
            "connectto",
            "",
            "unconfined_service_t",
            "unix_stream_socket",
            'path="/run/app.sock"',
            http,
        )
    ],
    FakeFiles(),
    FakePolicy(
        [
            (
                "daemon",
                "daemon",
                "unix_stream_socket",
                "connectto",
                (["daemons_enable_cluster_mode"], lambda a: a),
            )
        ],
        {"daemons_enable_cluster_mode": False},
        attrs={"daemon": {"httpd_t", "unconfined_service_t", "sshd_t"}},
    ),
    [
        "=> setsebool daemons_enable_cluster_mode on would allow this",
        "broad: the rule is for daemon (3 domains), not only httpd_t",
        'stopgap: security.selinux.permissiveDomains = [ "httpd_t" ];',
    ],
    [["boolean"]],
)
results = check(
    "a boolean for this domain alone is not broad; a service's port is not relabelled",
    [avc(1300, "name_connect", "httpd_t", "postgresql_port_t", "tcp_socket", "dest=5432", http)],
    FakeFiles(),
    FakePolicy(
        [
            ("httpd_t", "postgresql_port_t", "tcp_socket", "name_connect", (["b"], lambda a: a)),
            ("httpd_t", "http_port_t", "tcp_socket", "name_connect", None),
        ],
        {"b": False},
        ports=["postgresql_port_t", "http_port_t"],
    ),
    ["=> setsebool b on would allow this"],
    [["boolean"]],
)
# a port the policy gives a service's type is that service's: not relabelled
assert "broad" not in why.render(results[0]) and results[0]["ports"] == [], results
assert results[0]["booleans"][0]["b"]["broad"] == [], results

# nginx connecting to a cache port: two booleans allow it. relay's rule is for
# that port type; connect's for an attribute of every port type, so it is
# broad, listed after relay, and says what it allows
PORT_TYPES = {f"p{i}_port_t" for i in range(8)} | {"http_cache_port_t"}
results = check(
    "a boolean whose rule is for an attribute of targets: broad, after the narrow one",
    [avc(1310, "name_connect", "httpd_t", "http_cache_port_t", "tcp_socket", "dest=3128", http)],
    FakeFiles(),
    FakePolicy(
        [
            (
                "httpd_t",
                "port_type",
                "tcp_socket",
                "name_connect",
                (["httpd_can_network_connect"], lambda a: a),
            ),
            (
                "httpd_t",
                "http_cache_port_t",
                "tcp_socket",
                "name_connect",
                (["httpd_can_network_relay"], lambda a: a),
            ),
        ],
        {"httpd_can_network_connect": False, "httpd_can_network_relay": False},
        attrs={"port_type": PORT_TYPES},
        ports=sorted(PORT_TYPES),
    ),
    [
        "=> setsebool httpd_can_network_relay on would allow this",
        "=> setsebool httpd_can_network_connect on would allow this",
        "broad: it allows name_connect to every type of port_type (9 types),"
        " not only http_cache_port_t",
    ],
    [["boolean"]],
)
text = why.render(results[0])
assert text.index("httpd_can_network_relay on") < text.index("httpd_can_network_connect on"), text
assert text.count("broad:") == 1, text
fixes = results[0]["booleans"]
assert [list(f) for f in fixes] == [["httpd_can_network_relay"], ["httpd_can_network_connect"]], (
    fixes
)
assert fixes[0]["httpd_can_network_relay"]["broad"] == [], fixes
assert fixes[1]["httpd_can_network_connect"]["broad"] == [{"target": "port_type", "types": 9}], (
    fixes
)

results = check(
    "an unresolved denial ends with the stopgap for its domain, not the whole system",
    [avc(1400, "read", "", "shadow_t", "file", 'path="/etc/shadow" ino=50', http)],
    FakeFiles({"/etc/shadow": (50, "shadow_t", "shadow_t")}, contexts=PG_FC),
    FakePolicy([]),
    [
        "=> no label or boolean allows this",
        'stopgap: security.selinux.permissiveDomains = [ "httpd_t" ];',
    ],
    [["policy"]],
)
text = why.render(results[0])
assert text.rstrip().split("\n")[-2].lstrip().startswith("=> stopgap"), text
assert 'mode = "permissive"' not in text, text

# a confined login connecting to the Nix daemon: the option that decides it,
# no stopgap that would make the login domain permissive
results = check(
    "a confined login and the Nix daemon: nixForConfinedLogins, or sudo",
    [
        avc(
            230,
            "connectto",
            "staff_t",
            "nix_daemon_t",
            "unix_stream_socket",
            'path="/nix/var/nix/daemon-socket/socket"',
            sctx=ctx("staff_t", "staff_u", "staff_r"),
        )
    ],
    FakeFiles(),
    FakePolicy([]),
    [
        "denied 1x: staff_t -> nix_daemon_t unix_stream_socket { connectto }",
        "=> confined logins may not use the Nix daemon",
        "security.selinux.nixForConfinedLogins = true",
        "through sudo",
        "1 kind of denial: 1 fixable by option",
    ],
    [["option"]],
)
assert "stopgap" not in results[0] and "no label or boolean" not in str(results), results

# ... and one that reads Nix's database, as nh does
results = check(
    "a confined login and the Nix database: the same option",
    [
        avc(
            231,
            "search",
            "staff_t",
            "nix_db_t",
            "dir",
            'name="db" ino=7',
            sctx=ctx("staff_t", "staff_u", "staff_r"),
        )
    ],
    FakeFiles(),
    FakePolicy([]),
    [
        "=> confined logins read Nix's database only where they may use the Nix daemon",
        "security.selinux.nixForConfinedLogins = true",
        "1 kind of denial: 1 fixable by option",
    ],
    [["option"]],
)
assert "stopgap" not in results[0] and "no label or boolean" not in str(results), results

# no stopgap where there is nothing to work around
for verdict_test in ("allowed", "permissive"):
    pol = (
        FakePolicy([("user_t", "x_t", "file", "read", None)])
        if verdict_test == "allowed"
        else FakePolicy([], permissive={"user_t"})
    )
    res = run([avc(1500, "read", "user_t", "x_t", "file", "")], FakeFiles(), pol, out=io.StringIO())
    assert "stopgap" not in res[0], res
print("ok   no stopgap for an access allowed now or a domain already permissive")

# --- reading the audit log ----------------------------------------------------

with tempfile.TemporaryDirectory() as tmp:

    def fake_ausearch(stderr, status):
        """An ausearch that records its arguments and prints only `stderr`."""
        exe = os.path.join(tmp, "ausearch")
        with open(exe, "w") as f:
            f.write(
                f'#!/bin/sh\nprintf "%s\\n" "$@" > {tmp}/argv\n'
                f"printf '%s\\n' {shlex.quote(stderr)} >&2\nexit {status}\n"
            )
        os.chmod(exe, 0o755)
        return argparse.Namespace(all=False, files=[], ausearch=exe)

    # ausearch exits 1 both when nothing matches and when it cannot read the log
    why.AUDITD_PID = sys.argv[1]  # (any file: auditd runs, whatever this machine has)
    got, notes = why.read_input(fake_ausearch("<no matches>", 1))
    assert (list(got), notes) == ([], [])
    print("ok   no matches: nothing to say")
    try:
        why.read_input(
            fake_ausearch("Error opening /var/log/audit/audit.log (Permission denied)", 1)
        )
    except SystemExit as e:
        msg = str(e.code)
        assert isinstance(e.code, str) and "cannot read the audit log" in msg, msg
        assert "sudo" in msg and "No sudo? Tell the administrator" in msg, msg
    else:
        raise AssertionError("an unreadable audit log was taken for no denials")
    print("ok   an unreadable audit log: says to run it with sudo, exits non-zero")

    with contextlib.redirect_stderr(io.StringIO()) as err:
        why.read_input(fake_ausearch("Warning - log 3 is missing\x1b", 0))
    assert err.getvalue() == "ausearch: Warning - log 3 is missing\\x1b\n", err.getvalue()
    print("ok   what ausearch warns of is passed on")

    # whether SELinux can be the reason, for somebody who may not look
    assert "confine" not in why.no_sudo(tmp), why.no_sudo(tmp)
    os.makedirs(os.path.join(tmp, "self/attr"))
    for mine, want in (("unconfined_t", "does not confine"), ("user_t", "confined (user_t)")):
        with open(os.path.join(tmp, "self/attr/current"), "w") as f:
            f.write(f"x_u:x_r:{mine}:s0-s0:c0.c1023\0")
        assert want in why.no_sudo(tmp), (mine, why.no_sudo(tmp))
    print("ok   without sudo: whom to tell, and whether SELinux confines this login")

    # nothing, and no auditd that would have written it down: where to look
    for pid_file, warns in ((sys.argv[1], False), (os.path.join(tmp, "none"), True)):
        why.AUDITD_PID = pid_file
        got, notes = why.read_input(fake_ausearch("<no matches>", 1))
        assert list(got) == [] and ("journalctl -k -b" in str(notes)) == warns, notes
    why.AUDITD_PID = sys.argv[1]
    print("ok   no auditd: says that the denials are in the kernel log")

    # a machine is switched off every evening: "none" is about this boot
    for every in (False, True):
        args = fake_ausearch("<no matches>", 1)
        args.all = every
        why.read_input(args)
        with open(os.path.join(tmp, "argv")) as f:
            assert ("boot" in f.read().split()) == (not every)
    for one_boot in (False, True):
        out = io.StringIO()
        run([""], FakeFiles(), FakePolicy([]), out=out, one_boot=one_boot)
        assert ("in this boot. In every" in out.getvalue()) == one_boot, out.getvalue()
        assert ("sudo selinux-why --all" in out.getvalue()) == one_boot, out.getvalue()
    print("ok   --all: the denials of every boot; without it, none is about this boot")

    # ausearch leaves out a record it cannot read, and says so with --debug only
    damaged = avc(990, "read", "a_t", "b_t", "file").partition(" tcontext=")[0]
    old = damaged.replace("1765530000", "1000000000")
    other = "type=SYSCALL msg=audit(1765530000.100:991): arch=c000003e syscall=257 succ"
    skipped = "\n".join(f"Malformed event skipped, rc=9. {x}" for x in (damaged, old, other))
    skipped += "\nUnparsed type:1807\n - skipped"
    btime = os.path.join(tmp, "stat")
    with open(btime, "w") as f:
        f.write("cpu 1 2\nbtime 1765000000\n")
    why.PROC_STAT = btime
    for status in (0, 1):
        said = io.StringIO()
        with contextlib.redirect_stderr(said):
            got, notes = why.read_input(fake_ausearch(skipped, status))
        assert said.getvalue() == "", said.getvalue()
        # (another type: an intact denial of the same event is left out with it)
        assert [x for x in got if x] == [damaged], got
        assert len(notes) == 1 and "2 events that ausearch cannot read" in notes[0][1], notes
        assert "990)' /var/log/audit/audit.log" in notes[0][1], notes
    with open(os.path.join(tmp, "argv")) as f:
        assert "--debug" in f.read().split()
    print("ok   a record of this boot that ausearch skips is not lost")
    # what it prints that is no record is not passed over
    exe = os.path.join(tmp, "odd")
    with open(exe, "w") as f:
        f.write("#!/bin/sh\necho odd\n")
    os.chmod(exe, 0o755)
    _, notes = why.read_input(argparse.Namespace(all=False, files=[], ausearch=exe))
    assert notes == [("the audit log", "1 line that is no audit record")], notes
    print("ok   output of ausearch that is no record: said")

    # the mount points of a dev=: mountinfo escapes space, tab, newline and
    # backslash as \ooo, and leaves every other byte (UTF-8 or not) as it is
    mountinfo = os.path.join(tmp, "mountinfo")
    with open(mountinfo, "wb") as f:
        f.write(
            b"22 1 0:21 / / rw - ext4 /dev/vda rw\n"
            b"30 22 0:31 / /media/j\xc3\xbcrgen\\040stick rw - tmpfs tmpfs rw\n"
            b"31 22 0:32 / /mnt/a\\134b\xff rw - tmpfs tmpfs rw\n"
            b"32 22 0:33 / /mnt/c\xc2\xa0d\re rw - tmpfs tmpfs rw\n"
        )
    files = why.Files()
    files.mountinfo = mountinfo
    got = files.mounts("tmpfs")
    want = ["/media/jürgen stick", os.fsdecode(b"/mnt/a\\b\xff"), "/mnt/c\u00a0d\re"]
    assert got == want, (got, want)
    print("ok   mount points: \\ooo unescaped, non-ASCII and non-UTF-8 names kept")

    with open(os.path.join(tmp, "argv")) as f:
        argv = f.read().split()
    types = argv[argv.index("-m") + 1].lower().split(",")
    assert {"avc", "user_avc", "selinux_err", "user_selinux_err"} <= set(types), argv
    print("ok   ausearch is asked for SELinux errors too")
    # or it reads our standard input where that is not a terminal (cron, CI,
    # `... | selinux-why`), finds nothing there, and the answer is "no denials"
    assert "--input-logs" in argv, argv
    print("ok   ausearch reads the audit log, not our standard input")

    # a carriage return in a record (a command line systemd wrote as it is) is
    # no line end: it would start a record of the caller's choosing
    forged = "x\rtype=AVC msg=audit(1.0:1): avc:  denied  { read } for scontext=a"
    exe = os.path.join(tmp, "ausearch")
    with open(exe, "w") as f:
        f.write(f"#!/bin/sh\nprintf '%s\\n' {shlex.quote(forged)}; printf '\\377\\n'\n")
    with open(os.path.join(tmp, "log"), "w", newline="") as f:
        f.write(forged + "\n")
    got, _ = why.read_input(argparse.Namespace(all=False, files=[], ausearch=exe))
    assert list(got) == [forged, "\udcff"], list(got)
    got, _ = why.read_input(
        argparse.Namespace(all=False, files=[os.path.join(tmp, "log")], ausearch=exe)
    )
    assert list(got) == [forged], list(got)
    r = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            "import argparse, importlib.util, sys; s = importlib.util.spec_from_file_location"
            "('why', sys.argv[1]); w = importlib.util.module_from_spec(s); s.loader.exec_module(w);"
            " print(ascii(*w.read_input(argparse.Namespace(files=['-']))[0]))",
            sys.argv[1],
        ],
        input=forged.encode() + b"\xff\n",
        capture_output=True,
    )
    assert r.stdout.decode().strip() == ascii(forged + "\udcff"), r
    print("ok   a carriage return or a byte that is no UTF-8 in a record ends no line")

# --- a large log ----------------------------------------------------------------

# a denial for each of many files, as a service writes them that walks a data
# directory: it takes about as much memory as the log, not many times as much
with tempfile.NamedTemporaryFile("w") as f:
    for n in range(40000):
        path = f"/srv/data/customer-{n % 50}/upload-{n * 7919 % 100003:06}.dat"
        f.write(avc(n, "read", "user_t", "var_t", "file", f'path="{path}" dev="sda1" ino={n + 9}'))
        f.write("\n")
    f.flush()
    size = os.path.getsize(f.name)
    tracemalloc.start()
    lines, notes = why.read_input(argparse.Namespace(files=[f.name]))
    counts = [r["count"] for r in why.analyse(lines, FakeFiles(), FakePolicy([]))]
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
assert counts == [800] * 50 and notes == [], (counts, notes)
assert peak < 3 * size, f"{peak} bytes for a log of {size}"
print("ok   a log of many different denials is not held in memory")

# files that are gone, as one finding: what differs between them, in the order
# of the files, however their records are mixed
gone_files = [("a", "x"), ("b", "y"), ("a", "z"), ("c", "x"), ("d", "y"), ("b", "w")]
lines = [
    avc(3000 + i, "read", "user_t", "var_t", "file", f'path="/tmp/{name}" ino={ord(name)}').replace(
        'comm="bash"', f'comm="{comm}"'
    )
    for i, (name, comm) in enumerate(gone_files)
]
(res,) = why.analyse(lines, FakeFiles(), FakePolicy([]))
assert (res["count"], res["comms"]) == (6, ["x", "z", "y", "w"]), res
assert res["path_note"].startswith("4 files, such as /tmp/a, /tmp/b, /tmp/c. The first: "), res
assert len(list(why.analyse(lines[:4], FakeFiles(), FakePolicy([])))) == 3
print("ok   files that are gone: the commands in the order of the files")

# --- SELinux errors that are not denials ----------------------------------------

err = (
    "type=SELINUX_ERR msg=audit(1765530000.100:900): op=security_compute_sid"
    ' invalid_context="bob_u:staff_r:staff_t:s0" scontext=system_u:system_r:sshd_t:s0'
    " tcontext=system_u:object_r:shell_exec_t:s0 tclass=process"
)
user_err = (
    "type=USER_SELINUX_ERR msg=audit(1765530000.100:901): pid=1 uid=0 auid=4294967295"
    " ses=4294967295 subj=system_u:system_r:init_t:s0 msg='op=setexeccon"
    ' context=system_u:system_r:nope_t:s0 \x1b[2J exe="/nix/store/x-systemd/lib/systemd"'
    " res=failed'"
)
lines = [err, err.replace(":900)", ":902)"), user_err]
lines += [avc(903, "read", "user_t", "etc_t", "file", 'path="/etc/x" ino=3')]
files = FakeFiles({"/etc/x": (3, "etc_t", "etc_t")})
out = io.StringIO()
run(lines, files, FakePolicy([]), out=out)
text = out.getvalue()
assert "denied 1x: user_t -> etc_t file { read }" in text, text
assert "no denials" not in text, text
assert all(line.isprintable() for line in text.split("\n")), text
assert "SELinux error 2x" in text and 'invalid_context="bob_u:staff_r:staff_t:s0"' in text, text
assert "op=setexeccon" in text and "\\x1b[2J" in text, text
assert "not a denial" in text, text
jout = io.StringIO()
run(lines, files, FakePolicy([]), as_json=True, out=jout)
results = json.loads(jout.getvalue())
errs = [r for r in results if r["verdict"] == ["selinux-error"]]
assert [r["count"] for r in errs] == [2, 1], results
assert errs[0]["source"] == "sshd_t" and errs[0]["class"] == "process", errs
assert errs[1]["source"] is None and "\x1b[2J" in errs[1]["record"], errs
print("ok   SELINUX_ERR and USER_SELINUX_ERR: shown as they are, counted, not judged")

# records of one error from other processes and sessions (pid=, uid=, auid=,
# ses=, and auditd's enriched names after 0x1d) count as one
user_err2 = (
    "type=USER_SELINUX_ERR msg=audit(1765530000.100:910): pid=77 uid=1000 auid=1000"
    " ses=3 subj=system_u:system_r:init_t:s0 msg='op=setexeccon"
    ' context=system_u:system_r:nope_t:s0 exe="/nix/store/x-systemd/lib/systemd"'
    ' res=failed\'\x1dUID="alice" AUID="alice"'
)
errs = run(
    [
        user_err2,
        user_err2.replace("0000.100:910)", "9000.1:911)").replace(
            "pid=77 uid=1000", "pid=78 uid=0"
        ),
    ],
    FakeFiles(),
    FakePolicy([]),
    out=io.StringIO(),
)
assert [e["count"] for e in errs] == [2], errs
# with the time of the last: an old error is told from a new one
at = time.strftime("%Y-%m-%d %H:%M", time.localtime(1765539000))
assert f"SELinux error 2x (USER_SELINUX_ERR): last at {at}, not a" in why.render(errs[0]), errs
for stamp, want in (
    ("12/22/2026 07:00:00.100:9", "last at 12/22/2026 07:00:00, "),
    (f"{'9' * 30}.1:9", "): not a denial"),
):
    one = user_err2.replace("1765530000.100:910", stamp)
    (e,) = why.analyse([one], FakeFiles(), FakePolicy([]))
    assert want in why.render(e), e
assert "pid=77" in errs[0]["record"] and "\x1d" not in errs[0]["record"], errs
assert "alice" not in errs[0]["record"], errs
print("ok   USER_SELINUX_ERR from other processes and sessions: one group")

# --- known and harmless, next steps, the summary -------------------------------

with tempfile.TemporaryDirectory() as tmp:
    kf = os.path.join(tmp, "known")
    with open(kf, "w") as f:
        f.write(
            "# comment\n"
            "rabbitmq_t rabbitmq_t process execmem comm=beam.smp : the JIT probes\n"
            "* * process rlimitinh,siginh : checked at every transition\n"
            "not a line\n"
            # a field never stands in for a type, a class or permissions
            "staff_t * process signull comm=.ibus-daemon-wr : comm alone\n"
            "* x_t file read name=y : a name alone\n"
            "a_t b_t * read : any class\n"
            "a_t b_t file * : any permission\n"
        )
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        known = why.read_known(kf)
    assert len(known) == 2 and ":4: not a known denial" in err.getvalue(), (known, err.getvalue())
    assert all(f":{n}: a known denial names its class" in err.getvalue() for n in (5, 6, 7, 8)), (
        err.getvalue()
    )
    assert why.read_known(os.path.join(tmp, "none")) == []
    # the shipped list reads without a warning
    with contextlib.redirect_stderr(err := io.StringIO()):
        shipped = why.read_known(why.KNOWN)
    assert len(shipped) > 30 and err.getvalue() == "", err.getvalue()
    # nothing of a USER_AVC is taken before its contexts: no path or name can match
    userland = [e for e in shipped if e["class"] in ("service", "system", "dbus")]
    assert userland and not [e for e in userland if {"path", "name"} & set(e["fields"])], userland
    # no shipped line lets a field (comm= above all) do the work of a type
    assert all(e["source"] and e["target"] for e in shipped if e["fields"]), shipped
    assert all(e["class"] and e["perms"] for e in shipped), shipped
    # nothing of a USER_AVC is taken before its contexts: no path or name can match
    userland = [e for e in shipped if e["class"] in ("service", "system", "dbus")]
    assert userland and not [e for e in userland if {"path", "name"} & set(e["fields"])], userland
    # what a guest's emulated TPM inherits from libvirtd; not of another
    # program or domain, nor of another file
    for guest in ("svirt_t", "svirt_tcg_t"):
        tpm = [
            avc(2090, "write", guest, "virtd_t", "fifo_file", 'path="pipe:[9]" ino=9'),
            avc(2091, "write", guest, "init_var_run_t", "sock_file", 'name="notify" ino=8'),
        ]
        tpm = [x.replace('comm="bash"', 'comm="swtpm"') for x in tpm]
        others = [
            tpm[0].replace("swtpm", "qemu").replace("9", "7"),
            tpm[1].replace('"notify"', '"private"'),
            tpm[1].replace(guest, "container_t"),
        ]
        res = run(tpm + others, FakeFiles(), FakePolicy([]), out=io.StringIO(), known=shipped)
        assert [bool(r.get("known")) for r in res] == [True, True, False, False, False], res
    # dhcpc_hook_t: the denials seen, not every denial of the domain
    hook = [e for e in shipped if e["source"] == "dhcpc_hook_t"]
    assert hook and all(e["target"] for e in hook), hook
    probe = avc(2100, "write", "dhcpc_hook_t", "shadow_t", "file", "", ctx("dhcpc_hook_t"))
    res = run([probe], FakeFiles(), FakePolicy([]), out=io.StringIO(), known=shipped)
    assert "known" not in res[0], res
    # the D-Bus half of the hook's nscd restart (dbus-broker checks the
    # message to systemd): known, but only that permission to init_t
    hook_ctx = ctx("dhcpc_hook_t", role="system_r")
    bus = [
        avc(2101, "send_msg", "", "init_t", "dbus", "", hook_ctx),
        avc(2102, "acquire_svc", "", "init_t", "dbus", "", hook_ctx),
        avc(2103, "send_msg", "", "systemd_logind_t", "dbus", "", hook_ctx),
    ]
    res = run(bus, FakeFiles(), FakePolicy([]), out=io.StringIO(), known=shipped)
    assert [bool(r.get("known")) for r in res] == [True, False, False], res
    assert "D-Bus to restart nscd" in res[0]["known"], res

beam = 'comm="beam.smp"'
lines = [
    avc(2000, "execmem", "rabbitmq_t", "rabbitmq_t", "process", "", ctx("rabbitmq_t")).replace(
        'comm="bash"', beam
    ),
    avc(2002, "siginh", "sshd_t", "user_t", "process", "", ctx("sshd_t")),
    avc(2003, "read", "user_t", "x_t", "file", ""),
    avc(2004, "read", "user_t", "shadow_t", "file", 'path="/etc/shadow" ino=50'),
]
out = io.StringIO()
res = run(
    lines,
    FakeFiles({"/etc/shadow": (50, "shadow_t", "shadow_t")}),
    FakePolicy([("user_t", "x_t", "file", "read", None)]),
    out=out,
    known=known,
)
text = out.getvalue()
assert [r.get("known") for r in res] == [
    "the JIT probes",
    "checked at every transition",
    None,
    None,
], res
assert "\n  known and harmless, nothing to do: the JIT probes\n" in text, text
# in two lines each, above what somebody has to look at, wherever they were
# logged; with the file, which can be all that tells two apart
out = io.StringIO()
back = run(lines[::-1], FakeFiles(), FakePolicy([]), out=out, known=known)
parts = out.getvalue().split("\n\n")
assert ["known and harmless" in x for x in parts[:4]] == [True, True, False, False], parts
assert [x.count("\n") for x in parts[:2]] == [1, 1], parts
assert "known" not in back[0] and "known" in back[3], back
short = why.render(dict(res[3], known="reviewed"))
assert short.endswith("\n  known and harmless, nothing to do: reviewed (/etc/shadow)"), short
assert "stopgap" not in res[0] and "stopgap" in res[3], res
assert "=> nothing to change now" in text, text
assert text.rstrip().split("\n")[-1] == (
    "4 kinds of denial: 2 known and harmless, 1 allowed now, 1 unresolved"
), text
# the same pair from another program as well is not the reviewed one
mixed = [
    lines[0],
    avc(2001, "execmem", "rabbitmq_t", "rabbitmq_t", "process", "", ctx("rabbitmq_t")),
]
res = run(mixed, FakeFiles(), FakePolicy([]), out=io.StringIO(), known=known)
assert res[0]["comms"] == ["beam.smp", "bash"] and "known" not in res[0], res
assert summary("alias", "port", "policy") == (
    "3 kinds of denial: 1 fixable by alias, 1 by port, 1 unresolved"
)
assert summary("selinux-error") == "0 kinds of denial; 1 SELinux error"
# a file whose name is a known one's hides no other: the known is told apart
# before files that are gone become one finding
named = [{"source": "user_t", "target": "var_lib_t", "class": "file", "perms": {"write"}}]
named[0] |= {"fields": {"name": "tmp.500"}, "reason": "reviewed"}
res = run(gone, FakeFiles(), FakePolicy([]), out=io.StringIO(), known=named)
assert [(r["count"], r.get("known")) for r in res] == [(1, "reviewed"), (199, None)], res
assert "stopgap" not in res[0] and "stopgap" in res[1], res
# a list of the user's own (--known) can hold bytes that are not UTF-8
with tempfile.NamedTemporaryFile() as f:
    f.write(b"user_t shadow_t file read name=gr\xfcn : f\xfcr uns\n")
    f.flush()
    latin1 = why.read_known(f.name)
out = io.StringIO()
line = avc(2005, "read", "user_t", "shadow_t", "file", "name=6772FC6E")
run([line], FakeFiles(), FakePolicy([]), out=out, known=latin1)
assert "nothing to do: f\\xfcr uns\n" in out.getvalue(), out.getvalue()
print("ok   known and harmless denials, next steps, the summary line")

# --- the status header ------------------------------------------------------------

with tempfile.TemporaryDirectory() as root:

    def put(path, text):
        p = os.path.join(root, path)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(text)

    assert why.status(root)[0] == "SELinux: not active"
    put("sys/fs/selinux/enforce", "1")
    put("run/current-system/selinux/mode", "enforcing\n")
    put("run/current-system/selinux/policy/booleans", "a=0\nb=1\nc=1\nd\x1b=0\n")
    put("sys/fs/selinux/booleans/a", "1 1")
    put("sys/fs/selinux/booleans/b", "1 1")
    put("sys/fs/selinux/booleans/c", "0 0")
    put("sys/fs/selinux/booleans/d\x1b", "1 1")
    head = why.status(root)
    assert head[0] == "SELinux: enforcing", head
    assert not any("relabel" in x for x in head), head
    assert "audit log: read (this boot's denials)" in head, head
    assert "audit log: read (every boot's denials)" in why.status(root, every=True)
    assert (
        "boolean a is on, the configuration says off. To go back: sudo setsebool a off."
        " To keep it: security.selinux.booleans.a = true;" in head
    ), head
    assert any(x.startswith("boolean c is off") and "c = false;" in x for x in head), head
    assert not any(x.startswith("boolean b ") for x in head), head
    assert all(x.isprintable() for x in head) and any("d\\x1b" in x for x in head), head
    assert not any(x.startswith("booleans:") for x in head), head
    # a running value it cannot read (a directory: EISDIR, for root too) is
    # named, not taken for "as configured"; one the loaded policy lacks is not
    with open(os.path.join(root, "run/current-system/selinux/policy/booleans"), "a") as f:
        f.write("e=1\nnot_loaded=1\n")
    os.mkdir(os.path.join(root, "sys/fs/selinux/booleans/e"))
    head = why.status(root)
    assert "booleans: cannot read the running value of 1 (e): not compared" in head, head
    # no list of the configured booleans: says that they were not compared
    os.rename(
        os.path.join(root, "run/current-system/selinux/policy/booleans"),
        os.path.join(root, "booleans.away"),
    )
    head = why.status(root)
    assert "booleans: no list of the configured ones: not compared" in head, head
    os.rename(
        os.path.join(root, "booleans.away"),
        os.path.join(root, "run/current-system/selinux/policy/booleans"),
    )
    put("sys/fs/selinux/enforce", "0")
    put("var/lib/selinux/relabel-pending", "")
    put("var/lib/selinux/relabel-gave-up", "")
    head = why.status(root)
    assert head[0] == (
        "SELinux: permissive (the configuration says enforcing. To go back: sudo setenforce 1."
        ' To keep it: security.selinux.mode = "permissive";)'
    ), head
    assert any(x.startswith("relabel: pending") for x in head), head
    assert any(x.startswith("relabel: failed") for x in head), head
    assert not any("relabel-failures" in x for x in head), head
    # the boot that labelled the files for the first time: no advice to stay
    # permissive, and none of it once the machine enforces
    first = os.path.join(root, "run/selinux-first-boot")
    os.makedirs(first)
    head = why.status(root)
    assert head[0] == (
        "SELinux: permissive on this boot, which labelled the files for the first time."
        " The next boot enforces"
    ), head
    put("sys/fs/selinux/enforce", "1")
    assert why.status(root)[0] == "SELinux: enforcing", why.status(root)
    put("sys/fs/selinux/enforce", "0")
    os.rmdir(first)
    # given up, but asked for again (by hand, or by that boot): not "not
    # tried again"
    put("var/lib/selinux/autorelabel", "")
    head = why.status(root)
    assert not any(x.startswith("relabel: failed") for x in head), head
    # (it is still to run, so the files may lack labels until then)
    assert any(x.startswith("relabel: asked for") for x in head), head
    os.unlink(os.path.join(root, "var/lib/selinux/autorelabel"))
    put("var/lib/selinux/relabel-failures", "/srv/x\n")
    head = why.status(root)
    assert (
        "relabel: could not label some files (listed in /var/lib/selinux/relabel-failures)."
        " They show up as denials. Once they are fixed, a full relabel clears the list:"
        " sudo touch /var/lib/selinux/autorelabel and reboot" in head
    ), head
    # no pass has gone through, and the store's labelling failed: both said, so
    # that a report does not claim that nothing is pending
    for name in ("pending", "gave-up", "failures"):
        os.unlink(os.path.join(root, f"var/lib/selinux/relabel-{name}"))
    never = "relabel: no full relabel has gone through yet"
    store = "relabel: labelling the store failed"
    head = why.status(root)
    assert any(x.startswith(never) for x in head), head
    assert not any(x.startswith(store) for x in head), head
    put("var/lib/selinux/.relabelled", "")
    assert not any(x.startswith("relabel:") for x in why.status(root)), why.status(root)
    put("run/selinux-label-failed", "")
    head = why.status(root)
    assert [x.startswith(store) for x in head if x.startswith("relabel:")] == [True], head
    # SELinux is off: the next boot with it relabels, and nothing failed
    os.unlink(os.path.join(root, "var/lib/selinux/.relabelled"))
    os.unlink(os.path.join(root, "run/selinux-label-failed"))
    os.unlink(os.path.join(root, "sys/fs/selinux/enforce"))
    assert not any(x.startswith("relabel:") for x in why.status(root)), why.status(root)
print(
    "ok   status header: mode, relabel, booleans that differ or cannot be read, with the Nix line"
)

# --- the real Files: restorecon's rule, the search's limit -----------------------

# restorecon without -F changes only the type (the user, role and level stay);
# a file with no label gets the whole context
assert why.retyped("staff_u:object_r:tmp_t:s0:c1", ctx("var_t")) == "staff_u:object_r:var_t:s0:c1"
assert why.retyped(None, ctx("var_t")) == ctx("var_t")
print("ok   restorecon's new label: only the type changes")

with tempfile.TemporaryDirectory() as tmp:
    # a file system of 30 directories of 10 files each, and a file that is gone
    for i in range(30):
        os.makedirs(os.path.join(tmp, f"d{i}"))
        for j in range(10):
            open(os.path.join(tmp, f"d{i}", f"f{j}"), "w").close()

    class Walked(why.Files):
        def mounts(self, dev):
            return [tmp] if dev == "vda" else None

    files = Walked()
    target = os.path.join(tmp, "d29", "f9")
    ino = os.lstat(target).st_ino
    assert files.search(ino, "vda", "f9") == ([(target, True)], True), files.search(
        ino, "vda", "f9"
    )

    # a mount point or a directory it cannot read: the search is not complete,
    # so a file not found there is no "it is gone"
    class Unread(why.Files):
        def mounts(self, dev):
            return [os.path.join(tmp, "no-such-mount"), tmp]

    assert Unread().search(10**9, "vda", "x") == ([], False)
    if os.geteuid() != 0:  # root reads it all the same
        os.chmod(os.path.join(tmp, "d3"), 0)
        try:
            assert Walked().search(10**9, "vda", "x") == ([], False)
        finally:
            os.chmod(os.path.join(tmp, "d3"), 0o755)
    print("ok   a search that could not read everything is not complete")
    why.SEARCH_LIMIT, limit = 100, why.SEARCH_LIMIT
    try:
        files = Walked()
        gone = [
            avc(
                1600 + i,
                "read",
                "user_t",
                "etc_t",
                "file",
                f'name="x{i}" dev="vda" ino={10**9 + i}',
            )
            for i in range(5)
        ]
        res = run(gone, files, FakePolicy([]), as_json=True, out=io.StringIO())
        notes = [r["path_note"] for r in res]
        # the first search reads up to the limit; the rest read nothing more
        assert files._searched <= 100 + 31, files._searched
        assert all("not searched to the end" in n for n in notes), notes
        # Files that are gone cost one walk together (330 entries), and leave
        # enough of the limit for a file that is still there.
        why.SEARCH_LIMIT = 400
        files = Walked()
        there = f'name="f9" dev="vda" ino={ino}'
        res = run(
            [*gone, avc(1700, "read", "user_t", "var_t", "file", there)],
            files,
            FakePolicy([]),
            as_json=True,
            out=io.StringIO(),
        )
        assert [r["path"] for r in res if r["target"] == "var_t"] == [target], res
        notes = [r["path_note"] for r in res if r["target"] == "etc_t"]
        assert len(notes) == 1 and "5 files" in notes[0] and "it is gone" in notes[0], notes
        assert files._searched == 330, files._searched
    finally:
        why.SEARCH_LIMIT = limit
print("ok   the search for gone files reads at most SEARCH_LIMIT entries a run, each once")

# --- --service: a unit's domain, what it may bind and write, what widens it ------


def fake_root(root, procs=(), prediction=None):
    """procs: [(unit, pid, domain)] running below system.slice; prediction:
    {unit: domain} of the build's domain report"""
    for unit, pid, dom in procs:
        d = os.path.join(root, "sys/fs/cgroup/system.slice", unit)
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "cgroup.procs"), "a") as f:
            f.write(f"{pid}\n")
        os.makedirs(os.path.join(root, "proc", str(pid), "attr"))
        with open(os.path.join(root, "proc", str(pid), "attr", "current"), "w") as f:
            f.write(ctx(dom, "system_u", "system_r") + "\0")
    rep = os.path.join(root, "run/current-system/selinux/domains")
    os.makedirs(rep, exist_ok=True)
    with open(os.path.join(rep, "report.json"), "w") as f:
        json.dump({u: {"domain": d} for u, d in (prediction or {}).items()}, f)


web = FakePolicy(
    [
        ("httpd_t", "http_port_t", "tcp_socket", "name_bind", None),
        ("httpd_t", "unreserved_port_t", "udp_socket", "name_bind", None),
        # another service's ports, through an attribute; one named directly
        ("httpd_t", "web_ports", "tcp_socket", "name_bind", None),
        ("httpd_t", "gopher_port_t", "tcp_socket", "name_bind", None),
        *(("httpd_t", "httpd_var_lib_t", "file", p, None) for p in ("create", "open", "write")),
        *(("httpd_t", "var_t", "file", p, None) for p in ("create", "open", "write")),
        *(("httpd_t", "httpd_log_t", "file", p, None) for p in ("create", "open", "write")),
        *(("httpd_t", "tmp_t", "file", p, None) for p in ("create", "open", "write")),
        ("httpd_t", "user_home_t", "file", "read", (["httpd_read_user_content"], lambda b: b)),
        (
            "httpd_t",
            "port_type",
            "tcp_socket",
            "name_connect",
            (["httpd_can_network_connect"], lambda b: b),
        ),
        (
            "nsswitch_domain",
            "ldap_port_t",
            "tcp_socket",
            "name_connect",
            (["nis_enabled"], lambda b: b),
        ),
        # already on: nothing to widen
        *(
            ("httpd_t", "httpd_sys_rw_content_t", "file", p, (["httpd_unified"], lambda b: b))
            for p in ("create", "open", "write")
        ),
        # it may only write to what another process opened
        ("httpd_t", "httpd_inherit_t", "file", "write", None),
        # a boolean for networks that carry labels gives a machine without one nothing
        ("httpd_t", "db_peer_t", "peer", "recv", (["httpd_labelled"], lambda b: b)),
        ("httpd_t", "db_peer_t", "association", "recvfrom", (["httpd_labelled"], lambda b: b)),
        ("httpd_t", "db_t", "tcp_socket", "recvfrom", (["httpd_labelled"], lambda b: b)),
    ],
    booleans={
        "httpd_read_user_content": False,
        "httpd_can_network_connect": False,
        "nis_enabled": False,
        "httpd_unified": True,
        "httpd_labelled": False,
    },
    attrs={
        "nsswitch_domain": {"httpd_t", "sshd_t", "init_t"},
        "port_type": {"http_port_t", "unreserved_port_t", "ldap_port_t"},
        "web_ports": {"jboss_port_t", "http_port_t"},
        "unconfined_domain_type": {"unconfined_service_t", "unconfined_t"},
    },
    ports=("http_port_t", "unreserved_port_t", "ldap_port_t", "jboss_port_t", "gopher_port_t"),
    portcons=[
        ("http_port_t", "tcp", 80, 80),
        ("http_port_t", "tcp", 443, 443),
        ("http_port_t", "tcp", 8008, 8009),
        ("unreserved_port_t", "udp", 1024, 32767),
        ("ldap_port_t", "tcp", 389, 389),
        ("jboss_port_t", "tcp", 8080, 8080),
        ("jboss_port_t", "tcp", 8443, 8443),
        ("jboss_port_t", "tcp", 9990, 9990),
        ("gopher_port_t", "tcp", 70, 70),
    ],
)
web_files = FakeFiles(
    contexts=[
        ("/var/lib/httpd(/.*)?", None, "httpd_var_lib_t"),
        ("/var/www/lib/httpd(/.*)?", None, "httpd_var_lib_t"),
        ("/var/log/httpd(/.*)?", None, "httpd_log_t"),
        ("/var/x(/.*)?", None, "httpd_inherit_t"),
        ("/var(/.*)?", None, "var_t"),
        ("/var/www/html(/.*)?", None, "httpd_sys_rw_content_t"),
        # shorter, but neither named after the service nor for data
        ("/etc/rt(/.*)?", None, "httpd_sys_rw_content_t"),
        ("/var/lib/nginx(/.*)?", None, "httpd_var_lib_t"),
    ]
)
with tempfile.TemporaryDirectory() as root:
    fake_root(
        root,
        [("nginx.service", 41, "httpd_t"), ("nginx.service", 42, "httpd_t")],
        {
            "nginx.service": "httpd_t",
            "stopped.service": "httpd_t",
            "free.service": "unconfined_service_t",
        },
    )
    r = why.service("nginx", web, web_files, root)
    text = why.render_service(r)
    want = [
        "nginx.service: runs as httpd_t (pid 41)",
        "http_port_t: tcp 80, tcp 443, tcp 8008-8009",
        "unreserved_port_t: udp 1024-32767 (ports no service has)",
        "=> another port for it: security.selinux.ports ="
        ' [ { port = <port>; type = "http_port_t"; } ];',
        "httpd_var_lib_t: /var/lib/httpd",
        "httpd_log_t: /var/log/httpd",
        "httpd_sys_rw_content_t: /var/www/html",
        'security.selinux.pathAliases."<dir>" = "/var/lib/httpd";',
        "security.selinux.booleans.httpd_can_network_connect = true;"
        " (broad: to every type of port_type, 3 types)",
        "security.selinux.booleans.httpd_read_user_content = true;",
        "security.selinux.booleans.nis_enabled = true;"
        " (broad: the rule is for nsswitch_domain, 3 domains)",
    ]
    missing = [w for w in want if w not in text]
    assert not missing, f"{text}\nmissing {missing}"
    # generic types (var_t) and types with no directory (tmp_t) are not listed;
    # a boolean already on widens nothing; the domain's own booleans first
    assert "var_t:" not in text.replace("lib_t:", "") and "tmp_t" not in text, text
    assert "httpd_unified" not in text and "httpd_labelled" not in text, text
    assert "httpd_inherit_t" not in text, text
    assert text.index("httpd_read_user_content") < text.index("nis_enabled"), text
    # the domain's own type, one named directly, one through an attribute,
    # then the generic ones
    assert [p["type"] for p in r["ports"]] == [
        "http_port_t",
        "gopher_port_t",
        "jboss_port_t",
        "unreserved_port_t",
    ], r["ports"]
    assert "ldap_port_t" not in [p["type"] for p in r["ports"]], r

    r = why.service("stopped.service", web, web_files, root)
    assert r["domain"] == "httpd_t" and r["how"] == "not running, the build predicts httpd_t", r
    # a dot in the name; an instance the build knows as its template only;
    # processes of the unit in another domain
    fake_root(
        root,
        [
            ("phpfpm-cloud.example.org.service", 51, "httpd_t"),
            ("mixed.service", 52, "httpd_t"),
            ("mixed.service", 53, "httpd_script_t"),
        ],
        {"job@.service": "httpd_t", "free.service": "unconfined_service_t"},
    )
    r = why.service("phpfpm-cloud.example.org", web, web_files, root)
    assert r["domain"] == "httpd_t" and r["how"] == "runs as httpd_t (pid 51)", r
    r = why.service("job@7", web, web_files, root)
    assert r["how"] == "not running, the build predicts httpd_t", r
    r = why.service("mixed", web, web_files, root)
    assert r["how"] == "runs as httpd_t (pid 52), others of its processes as httpd_script_t", r
    r = why.service("gone", web, web_files, root)
    assert r["domain"] is None and "ports" not in r, r
    assert "does not list it" in why.render_service(r), r
    r = why.service("free", web, web_files, root)
    assert "not confined" in r["note"] and "ports" not in r, r
    r = why.service("x\x1b[2J", web, web_files, root)
    assert "\x1b" not in why.render_service(r) and "x\\x1b[2J" in why.render_service(r), r
    # running, but its domain cannot be read (attr/current a directory: EISDIR):
    # not "not running"
    fake_root(root, [("hidden.service", 43, "httpd_t")], {"hidden.service": "httpd_t"})
    cur = os.path.join(root, "proc/43/attr/current")
    os.remove(cur)
    os.mkdir(cur)
    r = why.service("hidden", web, web_files, root)
    assert r["how"] == "pid 43 runs, but its domain cannot be read, the build predicts httpd_t", r
print("ok   --service: domain from the process or the prediction, ports, files, booleans")

# --- --report: a block for the issue, without private paths and names -----------

with tempfile.TemporaryDirectory() as root:

    def put(path, text):
        p = os.path.join(root, path)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(text)

    # (nixos-version is system.nixos.label, which can hold any name)
    put("run/current-system/nixos-version", "26.11-bobs-laptop\n")
    put("etc/os-release", 'NAME=NixOS\nBUILD_ID="26.11.20261220.1fbe61b"\n')
    put("etc/selinux/config", "SELINUX=enforcing\nSELINUXTYPE=targeted\n")
    head = why.facts(root)
    assert head == [
        "nixos-selinux: (the revision of the nixos-selinux input in your flake.lock)",
        "NixOS: 26.11.20261220.1fbe61b",
        "policy: fedora (SELINUXTYPE=targeted)",
    ], head
    assert why.facts(os.path.join(root, "none"))[1] == "NixOS: unknown"

SECRET = "/home/bob/secret```plans"
leak = [
    avc(
        1700,
        "read",
        "httpd_t",
        "user_home_t",
        "file",
        'name="secret```plans" dev="vda" ino=9',
        sctx=ctx("httpd_t", "system_u", "system_r"),
    ),
    f'type=PATH msg=audit(1765530000.100:1700): item=0 name="{SECRET}" inode=9 dev=fd:00'
    " mode=0100644 nametype=NORMAL",
    "node=bobs-laptop type=USER_SELINUX_ERR msg=audit(1765530000.100:1701): pid=7 uid=0"
    " auid=1000 ses=2 msg='op=security_compute_sid invalid_context=staff_u:sysadm_r:sysadm_t:s0"
    ' exe="/run/wrappers/bin/sudo" hostname=bobs-laptop addr=10.0.0.5 terminal=/dev/pts/1'
    ' acct="bob" res=failed\'',
]
leak_files = FakeFiles({SECRET: (9, "user_home_t", "httpd_sys_content_t")})
leak_policy = FakePolicy([("httpd_t", "httpd_sys_content_t", "file", "read", None)])
results = list(why.analyse(leak, leak_files, leak_policy))
head = ["nixos-selinux: abc1234", "SELinux: enforcing"]
text = why.report(results, head)
for bad in ("bob", "/home", "secret", "10.0.0.5", "/dev/pts", "/run/wrappers"):
    assert bad not in text, f"{bad} in\n{text}"
lines = text.splitlines()
fence = lines[2][: -len("text")]
assert lines[0] == "### selinux-why --report" and set(fence) == {"`"} and len(fence) >= 3, text
# nothing inside closes the fence: the content has no run of backticks that long
inner = "\n".join(lines[3 : lines.index(fence, 3)])
assert fence not in inner, text
for w in (
    "nixos-selinux: abc1234",
    "relabel: nothing pending",
    "file: <path>",
    "run restorecon -v <path>",
    "invalid_context=staff_u:sysadm_r:sysadm_t:s0",
    "op=security_compute_sid",
    "res=failed",
    "1 kind of denial: 1 fixable by relabel; 1 SELinux error",
    "--include-paths keeps the paths",
):
    assert w in text, f"{w} not in\n{text}"
text = why.report(results, head, include_paths=True)
assert SECRET in text and "Check them before you post" in text, text
assert lines[2].endswith("text") and text.splitlines()[-3] == text.splitlines()[2][:-4], text
assert why.report([], ["SELinux: permissive"]).count("no denials") == 1
# a line with backticks (a hostile file name with --include-paths) cannot close the fence
long = why.report([], ["x ```` y"]).splitlines()
assert long[2] == "`````text" and long[-3] == "`````", long
# a store path stays: it is the same on every machine
tops = frozenset({"/nix/store/abc-x"})
store = {"verdict": ["relabel"], "path": "/nix/store/abc-x/bin/y", "name": "y"}
assert why.redact(store)["path"] == "/nix/store/<path>", store
out_of_it = dict(store, path="/nix/store/abc-x/../../../srv/x")
assert why.redact(out_of_it, tops=tops)["path"] == "<path>", out_of_it
store = why.redact(store, tops=tops)
assert store["path"] == "/nix/store/abc-x/bin/y" and store["name"] == "<name>", store

# whatever a record or the system names that is not known to be public stays out
with tempfile.TemporaryDirectory() as root:

    def put(path, text):
        p = os.path.join(root, path)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(text)

    put("etc/passwd", "root:x:0:0::/root:/bin/sh\nalice:x:1000:100::/home/alice:/bin/sh\n")
    with open(os.path.join(root, "etc/passwd"), "a") as f:
        f.write("mac:x:501:20::/Users/mac:/run/current-system/sw/bin/zsh\n")
        f.write("berta:x:70000:100::/home/berta:/run/current-system/sw/bin/nologin\n")
        f.write("+::::::\nx:x:\u00b2:::/x:/bin/nologin\n\nbad\n")
        f.write("postgres:x:71:71::/var/lib/postgresql:/run/current-system/sw/bin/bash\n")
        f.write("nginx:x:60:60::/var/empty:/run/current-system/sw/bin/nologin\n")
    put("proc/sys/kernel/hostname", "zeus\n")
    os.makedirs(os.path.join(root, "run/current-system/sw/bin"))
    for tool, target in (
        ("bash", "/nix/store/b-bash/bin/bash"),
        ("alice", "/nix/store/b-berta/bin/alice"),
        ("postgres", "/nix/store/b-postgresql/bin/postgres"),
        ("m", "/nix/store/b-mac-tools/bin/m"),
    ):
        os.symlink(target, os.path.join(root, "run/current-system/sw/bin", tool))
    put(
        "run/current-system/selinux/domains/report.json",
        json.dumps({"nginx.service": {"program": "/nix/store/a-nginx/bin/nginx"}, "x": None}),
    )
    tax = "/home/alice/Tax [2025]/x.pdf"
    zeus = "/nix/store/c-nixos-system-zeus-26.11/etc/x"
    dots = "/nix/store/../../home/alice/Tax"

    def named(serial, comm, path, ino):
        rec = avc(serial, "read", "httpd_t", "user_home_t", "file", "")
        hexed = path.encode().hex().upper()
        return rec.replace('comm="bash"', f'comm="{comm}" path={hexed} ino={ino}')

    spied = [
        named(1710, "nginx", tax, 9),
        named(1721, "bash", "/nix/store/b-bash/lib/y", 18),
        named(1711, "Tax-backup.sh", zeus, 10),
        named(1712, "bash", dots, 11),
        # (a command named after a user; a path that leaves the store; packages
        # named after users; a file somebody added to the store)
        named(1723, "postgres", "/x", 19),
        named(1717, "alice", "/nix/store/b-bash/../../../srv/Kuendigung", 14),
        named(1718, "bash", "/nix/store/b-berta/x", 15),
        named(1719, "bash", "/nix/store/b-mac-tools/x", 16),
        named(1720, "bash", "/nix/store/k-Kuendigung-2026.pdf", 17),
        "type=SELINUX_ERR msg=audit(1765530000.100:1722): op=security_compute_sid"
        ' invalid_context="staff_u:sysadm_r:sysadm_t:s0" tclass=process',
        "type=USER_AVC msg=audit(1765530000.100:1713): pid=1 uid=0 msg='avc:  denied  { start }"
        ' for auid=1000 uid=1000 gid=100 path="/home/alice/a b" cmdline="mysqldump --user alice'
        " --password hunter2 op=hunter2 tclass=hunter2 --out /home/alice/My Documents/dump.sql"
        + "y" * 1100
        + "'",
        "type=SELINUX_ERR msg=audit(1765530000.100:1714): op=hunter2/x res=hunter2 tclass=file"
        " invalid_context=hunter2 oldcontext=user_u:user_r:user_t:s0 note=hunter2 hunter2",
    ]
    # (systemd may not start a program of alice's; a secret below /run)
    run_by_init = avc(1715, "execute", "", "var_t", "file", 'path="/srv/alice/x" ino=12', init)
    key = avc(1716, "read", "", "tmpfs_t", "file", 'path="/run/secrets.d/7/alice" ino=13', http)
    spied += [run_by_init, key]
    files = FakeFiles(
        {tax: (9, "user_home_t", "etc_t"), zeus: (10, "user_home_t", "user_home_t")}
        | {"/srv/alice/x": (12, "var_t", "var_t")}
        | {"/run/secrets.d/7/alice": (13, "tmpfs_t", "tmpfs_t")},
        customizable=(),
    )
    for ino, p in ((15, "b-berta/x"), (16, "b-mac-tools/x"), (17, "k-Kuendigung-2026.pdf")):
        files.files[f"/nix/store/{p}"] = (ino, "user_home_t", "user_home_t")
    files.files["/nix/store/b-bash/lib/y"] = (18, "user_home_t", "user_home_t")
    res = list(why.analyse(spied, files, FakePolicy([])))
    text = why.report(res, ["SELinux: enforcing"], root=root)
    for bad in (
        "alice",
        "Tax",
        "hunter2",
        "Documents",
        "mysqldump",
        "zeus",
        "/home",
        "berta",
        "mac-",
    ) + (
        "Kuendigung",
        "k-",
    ):
        assert bad not in text, f"{bad} in\n{text}"
    for w in (
        "systemd does not start programs from here",
        "a secret: most confined",
        "(by nginx)",
        "(by <program>, bash)",
        "(by bash)",
        "(by <program>, bash, postgres)",
        "files: /nix/store/b-bash/lib/y, /nix/store/<path> and 3 more",
        'invalid_context="staff_u:sysadm_r:sysadm_t:s0"',
        "run restorecon -v <path>",
        "avc:  denied  { start }",
        "tclass=file oldcontext=user_u:user_r:user_t:s0 <left out>",
    ):
        assert w in text, f"{w} not in\n{text}"
    # a field a later version adds is left out until redact() knows it
    assert "new" not in why.redact(dict(res[0], new="/home/alice")), res[0]
    text = why.report(res, ["SELinux: enforcing"], include_paths=True, root=root)
    assert "hunter2" in text and "Tax-backup.sh" in text, text
print("ok   --report: versions, status, denials in a fence nothing closes, no private paths")

# --- what it cannot read -------------------------------------------------------

# a USER_AVC that a long command line has filled: its contexts may be cut off,
# and the last in it the caller's; not taken for anyone's denial, but not
# left out either ("no denials" would read as leave to enforce)
cmdline = "/nix/store/x-sd-switch --old-units " + "y" * 1100
long = (
    "type=USER_AVC msg=audit(1765530000.100:900): pid=1 uid=0 msg='avc:  denied  { start } for"
    f' auid=1000 uid=1000 gid=100 cmdline="{cmdline}" function="f" scontext=a'
    "' exe=\"/lib/systemd\" sauid=0 hostname=? addr=? terminal=?'"
)
res = check(
    "a record cut off: shown as logged, counted unresolved",
    [long, long.replace(":900)", ":901)")],
    FakeFiles(),
    FakePolicy([]),
    ["cut off", "sd-switch", "1 kind of denial: 1 unresolved"],
    [["cut-off"]],
)
assert res[0]["count"] == 2 and res[0]["source"] is None, res
text = why.report(res, ["SELinux: permissive"])
assert "cut off" in text and "uid=1000" not in text, text
print("ok   --report: a cut-off record without the account's IDs")

# an AVC without readable contexts is a denial, and shown
check(
    "an AVC without its contexts: shown as logged, counted unresolved",
    [avc(910, "read", "a_t", "b_t", "file").partition(" scontext=")[0]],
    FakeFiles(),
    FakePolicy([]),
    ["a record cut off (AVC)", "contexts cannot be read", "1 kind of denial: 1 unresolved"],
    [["cut-off"]],
)


# input that is not audit records, or not all of it: never "no denials"
def main(*args, stdin=b""):
    """(exit status, stdout, stderr) of the command, with a policy that has nothing"""
    with tempfile.TemporaryDirectory() as tmp:
        with open(os.path.join(tmp, "setools.py"), "w") as f:
            f.write(
                "class SELinuxPolicy:\n"
                "    def __init__(self, path=None): pass\n"
                "    def bools(self): return []\n"
                "    def types(self): return []\n"
                "    def typeattributes(self): return []\n"
                "    def terules(self): return []\n"
                "class TERuleQuery:\n"
                "    def __init__(self, *a, **k): pass\n"
                "    def results(self): return []\n"
            )
        r = subprocess.run(
            [sys.executable, "-I", sys.argv[1], "--setools", tmp, *args],
            input=stdin,
            capture_output=True,
        )
    return r.returncode, r.stdout.decode(), r.stderr.decode()


KERNEL_LOG = (
    b"Dec 24 10:00:00 h kernel: audit: type=1400 audit(1.5:7): avc:  denied  { read } for x\n"
)
# one damaged record does not take the others with it
good = avc(920, "read", "user_t", "etc_t", "file", 'path="/etc/x" ino=3')
for bad in (
    "type=AVC msg=audit(1.0:2): avc:  denied  { read } for  pid=1 scontext=a:b:c_t:s0"
    " tcontext=a:b:d_t:s0 tclass=",
    "type=AVC msg=audit(1.0:2): avc:  denied  { read } for  pid=1 scontext=system_u"
    " tcontext=a:b:d_t:s0 tclass=file",
):
    check(
        "a good record before a damaged one: both shown",
        [good, bad],
        FakeFiles({"/etc/x": (3, "etc_t", "etc_t")}),
        FakePolicy([]),
        ["file: /etc/x", "a record cut off (AVC)", bad.partition("): ")[2].strip()],
        [["policy"], ["cut-off"]],
    )
nul = avc(921, "read", "user_t", "etc_t", "file", "path=2F61006200 ino=3")
status, out, err = main("-", stdin=f"{good}\n{nul}\n".encode())
assert (status, err) == (0, "") and "/etc/x, /a\\x00b\\x00\n" in out, (status, out, err)
status, out, err = main("/nonexistent/log")
assert (status, out) == (1, "") and err.count("\n") == 1, (status, out, err)
assert err.startswith("selinux-why: cannot read /nonexistent/log: No such file"), err
print("ok   a NUL in a path, a file that is not there: no traceback")

OTHER = b"type=SYSCALL msg=audit(1.0:1): x=1\n"
for name, text, says in (
    ("empty", b"", "ausearch found nothing, or failed: sudo selinux-why tells which"),
    ("the kernel log", KERNEL_LOG, "no audit records"),
    ("compressed", b"\x1f\x8b\x08\x00\xff\n\x00", "no audit records"),
    ("half of it the kernel log", OTHER + KERNEL_LOG, "1 line that is no audit record"),
):
    for mode in ([], ["--json"], ["--report"]):
        status, out, err = main("-", *mode, stdin=text)
        assert status == 1 and says in err, (name, mode, status, out, err)
        assert "no denials" not in out, (name, mode, out)
        assert mode == ["--json"] or "not read" in out, (name, mode, out)
        assert ("kernel log" in err) == (KERNEL_LOG in text), (name, mode, err)
    # a second file that is fine does not hide it, and no file name is in a report
    with tempfile.TemporaryDirectory() as tmp:
        good, bad = os.path.join(tmp, "good"), os.path.join(tmp, "alices.log")
        for path, content in ((good, OTHER), (bad, text)):
            with open(path, "wb") as f:
                f.write(content)
        status, out, err = main(good, bad, "--report")
    assert status == 1 and "alices.log" in err and "alices.log" not in out, (name, out, err)
status, out, err = main("-", stdin=b"----\ntime->Thu Dec 24 10:00:00 2026\n" + OTHER)
assert (status, err) == (0, "") and "no denials and no SELinux errors" in out, (status, out, err)
print("ok   input that is no audit record: said, exit status 1, never no denials")

# the kernel writes name="/" for the root of any file system, and inode numbers
# are each file system's own: a record's dev= says which one it is
MOUNTS = (
    "22 1 8:1 / / rw - ext4 /dev/root1 rw,seclabel\n"
    "30 22 8:17 / /data rw - ext4 /dev/disk1 rw,seclabel\n"
    "31 22 0:40 / /tmp rw - tmpfs tmpfs rw,seclabel\n"
    "32 22 0:41 / /net rw - nfs4 srv:/x rw\n"
    "33 22 8:18 / /boot rw - vfat /dev/disk2 rw\n"
)


class Mounted(FakeFiles):
    """FakeFiles with the mounts above, and the block devices root1, disk1, ..."""

    def mount_table(self):
        return why.selinux_lib.parse_mountinfo(MOUNTS)

    def block_device(self, dev):
        return {"root1": "8:1", "disk1": "8:17", "disk2": "8:18"}.get(dev)

    is_mount = why.Files.is_mount
    mounts = why.Files.mounts


ROOTS = {"/": (2, "root_t", "root_t"), "/data": (2, "default_t", "default_t")}
SHADOW = {"/etc/shadow": (5, "shadow_t", "shadow_t"), "/tmp/x": (6, "tmp_t", "tmp_t")}
for title, tclass, fields_, tree, want, verdict in (
    ("the root of a disk", "dir", 'name="/" dev="disk1" ino=2', ROOTS, "file: /data\n", "policy"),
    ("the root of /", "dir", 'name="/" dev="root1" ino=2', ROOTS, "file: /\n", "policy"),
    (
        "the root of a disk that is not mounted now",
        "dir",
        'name="/" dev="disk7" ino=2',
        ROOTS,
        "the record names the root of dev=disk7: no mounted file system of that name",
        "no-boolean",
    ),
    (
        "a path of another mount namespace",
        "file",
        'path="/etc/shadow" dev="tmpfs" ino=5',
        SHADOW,
        "/etc/shadow here is on another file system than dev=tmpfs",
        "no-boolean",
    ),
    (
        "a path on the disk",
        "file",
        'path="/etc/shadow" dev="root1" ino=5',
        SHADOW,
        "file: /etc/shadow\n",
        "policy",
    ),
    (
        "a path on a disk whose name nobody knows now",
        "file",
        'path="/etc/shadow" dev="dm-9" ino=5',
        SHADOW,
        "file: /etc/shadow\n",
        "policy",
    ),
    ("a tmpfs", "file", 'path="/tmp/x" dev="tmpfs" ino=6', SHADOW, "file: /tmp/x\n", "policy"),
):
    t = "default_t" if tclass == "dir" else "shadow_t"
    check(
        f"dev=: {title}",
        [avc(930, "write", "", t, tclass, fields_, http)],
        Mounted(tree, fs={}),
        FakePolicy([]),
        [want],
        [[verdict]],
    )

# a lookup that failed is no answer: neither file contexts nor manifest here
files = why.Files("libnothing.so", "/nonexistent/manifest", "/nonexistent/file_contexts")
files.mountinfo = "/nonexistent/mountinfo"
files.inode = lambda path: 8
files.current = lambda path: ctx("var_t")
store_exe = "/nix/store/bbbb-y/bin/y"
with contextlib.redirect_stderr(io.StringIO()) as err:
    results = check(
        "no file contexts and no label manifest to look in: said, no verdict on the label",
        [
            avc(950, "read", "", "var_t", "file", 'path="/etc" ino=8', http),
            avc(951, "write", "", "var_t", "file", f'path="{store_exe}" ino=8', http),
        ],
        files,
        FakePolicy([]),
        [
            "the file contexts could not be read: not compared",
            "the label manifest could not be read: not compared",
            "The file's label was not checked",
        ],
        [["no-boolean"], ["no-boolean"]],
    )
assert "/nonexistent/manifest" in err.getvalue(), err.getvalue()
text = "\n".join(why.render(r) for r in results)
assert "on purpose" not in text and "no label;" not in text and "does not list" not in text, text


# a user chooses how many names there are: the policy is asked once for each
# pair of types, and the text shows the first files only, and counts the others


# a user chooses how many names there are: the policy is asked once for each
# pair of types, and the text shows the first findings only, and counts the others
class Counted(FakePolicy):
    asked = 0

    def rules(self, *a):
        self.asked += 1
        return super().rules(*a)

    def has_type(self, name):
        self.asked += 1
        return super().has_type(name)

    def permissive(self, name):
        self.asked += 1
        return super().permissive(name)


asked = []
for n in (30, 300):
    files = FakeFiles(
        {f"/data/app/{i}": (i, "default_t", "default_t") for i in range(1000, 1000 + n)},
        contexts=PG_FC,
    )
    policy = Counted(PG_ALLOW + PORT_ALLOW, {"nis_enabled": False}, attrs=NSS, ports=PORTS)
    lines = []
    for i in range(1000, 1000 + n):
        cut = f"type=AVC msg=audit(1.0:{i}): avc:  denied  {{ read }} for  pid={i} comm=x{i}"
        lines += [
            avc(i, "write", "", "default_t", "file", f'path="/data/app/{i}" ino={i}', pg),
            avc(i, "name_bind", "", "unreserved_port_t", "tcp_socket", f"src={i}", http),
            avc(i, "connectto", "", "init_t", "unix_stream_socket", f'path="/run/{i}"', http),
            cut,
            f"type=SELINUX_ERR msg=audit(1.0:{i}): op=x invalid_context=u:r:x{i}_t:s0",
        ]
    other = avc(9999, "read", "", "shadow_t", "file", 'name="s" ino=1', http)
    out = io.StringIO()
    res = run([*lines, other], files, policy, out=out)
    asked.append(policy.asked)
    text, rest = out.getvalue(), n - why.SHOW_ALIKE
    assert len(res) == 5 * n + 1 and text.count("\n\n") < 50, (n, len(res))
    for w in (
        f"denied {n}x: postgresql_t -> default_t file {{ write }}",
        f"  files: /data/app/1000, /data/app/1001, /data/app/1002 and {n - 3} more\n",
        f"and {rest} more: httpd_t -> unreserved_port_t tcp_socket, {rest} fixable by port",
        f"denied {n}x: httpd_t -> init_t unix_stream_socket",
        f"  at: /run/1000, /run/1001, /run/1002 and {n - 3} more\n",
        f"and {rest} more records cut off (AVC)",
        f"and {rest} more SELinux errors (SELINUX_ERR)",
        "httpd_t -> shadow_t file { read }",
        "--json has them all",
        f"\n{2 * n + 3} kinds of denial: ",
    ):
        assert w in text, f"{w} not in\n{text[-3000:]}"
    text = why.report(res, ["SELinux: enforcing"], root="/nonexistent")
    assert text.count("tcp_socket { name_bind }") == why.SHOW_ALIKE, text
assert asked[0] == asked[1], asked
print("ok   many names: the policy is asked once, the text shows the first and counts the rest")

# a busy desktop: one entry for the denials of one kind, whatever the file, the
# program and the permission, with one restorecon line for each directory
home = {
    f"/home/ann/{d}/{i}": (5000 + 100 * n + i, "default_t", "user_home_t")
    for n, d in enumerate(("mail", "mail/old", "src"))
    for i in range(20)
}
srv = {
    "/srv/www/a": (5900, "var_t", "httpd_sys_content_t"),
    "/srv/www/b": (5901, "var_t", "httpd_sys_content_t"),
    "/srv/www/sub/c": (5902, "var_t", "httpd_sys_content_t"),
    "/srv/one": (5903, "var_t", "httpd_sys_content_t"),
    "/a": (5904, "var_t", "etc_t"),
    "/b": (5905, "var_t", "etc_t"),
}
lines = [
    avc(i, perm, "", old, "file", f'path="{path}" ino={ino}', sctx).replace(
        '"bash"', f'"x{ino % 9}"'
    )
    for sctx, those in ((ctx("staff_t"), home), (http, srv))
    for i, (path, (ino, old, _new)) in enumerate(those.items(), 6000)
    for perm in ("open", "read", "getattr")
]
lines += [
    avc(7000 + i, "write", "staff_t", "tmp_t", "file", f'name="t{i}" dev="vda" ino={7000 + i}')
    for i in range(9)
]
files, homes = FakeFiles(home | srv), ["/home/bo", "/home/ann"]
res = run(lines, files, FakePolicy([]), out=(out := io.StringIO()), homes=homes)
text = out.getvalue()
assert len(res) == 3 * len(home | srv) + 1, len(res)
*parts, end = text.rstrip().split("\n\n")
hint, last = end.split("\n")
assert last == "4 kinds of denial: 3 fixable by relabel, 1 unresolved", text
assert len(parts) == 4 and text.count("\n") < 45, (len(parts), text)
assert parts[0].startswith(
    "denied 180x: staff_t -> default_t file { open read getattr } (by x5, x6, x7 and 6 more)\n"
    "  files: /home/ann/mail/0, /home/ann/mail/1, /home/ann/mail/2 and 57 more\n"
), parts[0]
assert text.count("stopgap: ") == 2 and text.count("only that domain is then") == 1, text
assert parts[0].count("restorecon") == 1 and "run restorecon -Rv /home/ann\n" in parts[0], parts[0]
# below a directory that has a line: none of its own. / would be the store too
www, top = parts[1:3]
assert "\n     restorecon -Rv /srv/www\n     restorecon -v /srv/one\n" in www, www
assert (
    www.count("restorecon") == 2
    and "  files: /srv/www/a, /srv/www/b, /srv/www/sub/c and 1 more\n" in www
), www
assert "\n     restorecon -v /a\n     restorecon -v /b\n" in top, top
assert "  files: /a, /b\n" in top, top
# nor for a directory that many services share
shared = {
    f"{d}/{n}": (9000 + 10 * i + n, "var_t", "etc_t")
    for i, d in enumerate(("/var/lib", "/etc", "/home", "/var/lib/one"))
    for n in range(2)
}
for d in ("/var/lib", "/etc", "/home", "/var/lib/one"):
    those = {p: v for p, v in shared.items() if os.path.dirname(p) == d}
    lines_ = [
        avc(9000 + v[0], "read", "", "var_t", "file", f'path="{p}" ino={v[0]}', http)
        for p, v in those.items()
    ]
    run(lines_, FakeFiles(those), FakePolicy([]), out=(out := io.StringIO()))
    want = [f"restorecon -v {p}" for p in those] if d != "/var/lib/one" else [f"restorecon -Rv {d}"]
    assert re.findall(r"restorecon -.*", out.getvalue()) == want, out.getvalue()
# gone: what and how many, not how each was looked for, and nothing to relabel
assert "\n  gone now, renamed or replaced: t0, t1, t2 and 6 more\n" in parts[3], parts[3]
assert parts[3].count("\n") <= 3 and "stopgap" not in parts[3], parts[3]
assert hint == (
    "files in /home/ann are labelled default_t, which confined programs may not use."
    " To fix them all: sudo restorecon -Rv /home/ann"
), text
# all of it is in --json: each file, and how it was looked for
assert {r["path"] for r in res} >= set(home | srv), res
assert res[-1]["gone"] == 9 and "no file with inode 7000" in res[-1]["path_note"], res[-1]
# a report has the same entries, and names no file, directory or home
text = why.report(res, ["x"], root="/nonexistent", homes=homes)
assert not re.search(r"/home|/srv|mail|\bt0\b", text), text
assert "files: <path> and 59 more\n" in text and text.count("restorecon") == 5, text
assert "sudo restorecon -Rv <home>" in text, text
# another answer is another entry: the label is right, or a boolean allows it
other = [
    avc(8000, "read", "", "var_t", "file", 'path="/srv/www/a" ino=5900', http),
    avc(8001, "read", "", "var_t", "file", 'path="/var/ok" ino=8001', http),
    avc(8002, "write", "", "var_t", "file", 'path="/var/ok" ino=8001', http),
]
files = FakeFiles(srv | {"/var/ok": (8001, "var_t", "var_t")})
policy = FakePolicy([("httpd_t", "var_t", "file", "write", (["b"], bool))], {"b": False})
out = io.StringIO()
run(other, files, policy, out=out)
assert out.getvalue().count("denied 1x: ") == 3, out.getvalue()
# whose homes: people's. A service has none, and a home that more than one
# person's files are in is none to relabel in one go
with tempfile.TemporaryDirectory() as root:
    os.mkdir(os.path.join(root, "etc"))
    with open(os.path.join(root, "etc/passwd"), "w") as f:
        f.write(
            "root:x:0:0::/root:/bin/bash\n"
            "ann:x:1000:100::/home/ann:/bin/bash\n"
            "bo:x:1001:100::/data/bo:/bin/bash\n"
            "all:x:1002:100::/home:/bin/bash\n"
            "none:x:1003:100::/:/bin/bash\n"
            "nginx:x:60:60::/var/cache/nginx:/bin/nologin\n"
        )
    assert why.homes(root) == ["/home/ann", "/data/bo"], why.homes(root)
print("ok   a busy desktop: one entry for each kind, one restorecon line for each directory")

# restorecon cannot set a label where the mount gives it (vfat, NFS, context=)
for path, t, dev, want, verdict in (
    ("/boot/loader/x", "dosfs_t", "disk2", "Its file system (vfat) keeps no labels", ["policy"]),
    ("/net/x", "nfs_t", "0:41", "Its file system (nfs4) keeps no labels", ["policy"]),
    ("/data/x", "tmp_t", "disk1", "run restorecon -v /data/x", ["relabel"]),
):
    results = check(
        f"a label that is not the file contexts' on {path}",
        [avc(940, "read", "", t, "file", f'path="{path}" dev="{dev}" ino=7', http)],
        Mounted({path: (7, t, "boot_t")}, fs={}),
        FakePolicy([]),
        [want],
        [verdict],
    )
    assert ("restorecon" in why.render(results[0])) == (verdict == ["relabel"]), results
check(
    "an SELinux error whose type is a number",
    [
        f"type={t} msg=audit(1.0:{i}): op=x{i} invalid_context=u:r:x_t:s0"
        for i, t in enumerate(("1401", "UNKNOWN[1401]", "1122", "UNKNOWN[1122]", "selinux_err"))
    ],
    FakeFiles(),
    FakePolicy([]),
    ["5 SELinux errors", "(SELINUX_ERR)", "(USER_SELINUX_ERR)"],
    [["selinux-error"]] * 5,
)

# denials on different sockets or paths are different findings, which one entry
# names; the number of a nameless one says nothing
sockets = [
    avc(960 + i, "connectto", "", "init_t", "unix_stream_socket", f"path={p}", http)
    for i, p in enumerate(
        ['"/run/harmless.sock"', '"/run/docker.sock"', '"/run/docker.sock"', '"socket:[1]"']
        + ['"socket:[2]"']
    )
]
files_ = [
    avc(970 + i, "read", "", "var_t", "file", f'path="{p}"', http)
    for i, p in enumerate(["/a/one", "/a/two"])
]
results = check(
    "the paths of sockets are shown, and each has its own finding",
    sockets + files_,
    FakeFiles(),
    FakePolicy([]),
    ["denied 5x: httpd_t -> init_t", "at: /run/harmless.sock, /run/docker.sock, socket:[1]\n"]
    + ["/a/one, /a/two\n"],
    [["policy"]] * 3 + [["no-boolean"]] * 2,
)
assert [r["count"] for r in results] == [1, 2, 2, 1, 1], results
text = why.report(results, ["x"], root="/nonexistent")
assert "docker.sock" not in text and "at: <name>" in text, text

# a label that is no UTF-8 (a damaged file system can have anything there)
getxattr = os.getxattr
os.getxattr = lambda *a, **k: b"u:object_r:\xff_t:s0\0"
try:
    assert why.Files().current("/x") == "u:object_r:\ufffd_t:s0"
finally:
    os.getxattr = getxattr
print("ok   a label that is no UTF-8: replaced, no traceback")

# no policy to read (none is loaded before the first boot with SELinux, or a
# wrong --policy): a sentence and exit status 1, not a traceback
with tempfile.TemporaryDirectory() as tmp:
    for error in (
        "FileNotFoundError(2, 'No such file', '/p')",
        "SyntaxError('Invalid policy: /p')",
        "RuntimeError('Unable to locate an SELinux policy to load: /p')",
    ):
        with open(os.path.join(tmp, "setools.py"), "w") as f:
            f.write(f"def SELinuxPolicy(path=None):\n    raise {error}\n")
        for given in (["--policy", "/p"], []):
            for mode in ([os.devnull], ["--service", "x"]):
                r = subprocess.run(
                    [sys.executable, "-I", sys.argv[1], "--setools", tmp, *given, *mode],
                    capture_output=True,
                    text=True,
                )
                assert r.returncode == 1 and "Traceback" not in r.stderr, r.stderr
                assert "selinux-why: cannot read the policy" in r.stderr, r.stderr
                assert "/p" in r.stderr, r.stderr
                assert ("SELinux is not running" in r.stderr) == (not given), r.stderr
print("ok   no policy to read: a sentence, exit status 1")

# --- --help: names without .py, examples, exit status ----------------------------

for tool, name in (
    (sys.argv[1], "selinux-why"),
    (os.path.join(os.path.dirname(sys.argv[1]), "selinux-audit.py"), "selinux-audit"),
):
    h = subprocess.run([sys.executable, "-I", tool, "--help"], capture_output=True, text=True)
    assert h.returncode == 0 and h.stdout.startswith(f"usage: {name} "), h.stdout
    assert ".py" not in h.stdout and "examples:" in h.stdout and "exit status:" in h.stdout, (
        h.stdout
    )
bad = subprocess.run(
    [sys.executable, "-I", sys.argv[1], "--include-paths"], capture_output=True, text=True
)
assert bad.returncode == 2 and "--include-paths is for --report" in bad.stderr, bad.stderr
print("ok   --help of selinux-why and selinux-audit: their names, examples, exit status")

LIBSELINUX = os.environ.get("LIBSELINUX")
if LIBSELINUX:
    with tempfile.TemporaryDirectory() as tmp:
        root = os.path.join(tmp, "contexts")
        os.makedirs(os.path.join(root, "files"))
        fc = os.path.join(root, "files", "file_contexts")
        with open(fc, "w") as f:
            f.write(f"{tmp}(/.*)?\t{ctx('var_t')}\n{tmp}/c\t--\t{ctx('user_home_t')}\n")
        with open(fc + ".local", "w") as f:
            f.write(f"{tmp}/l\t{ctx('tmp_t')}\n")
        with open(os.path.join(root, "customizable_types"), "w") as f:
            f.write("httpd_user_content_t\n")
        for n in ("a", "c", "l"):
            open(os.path.join(tmp, n), "w").close()
        files = why.Files(LIBSELINUX, file_contexts=fc)
        got = [files.expected(os.path.join(tmp, n)) for n in ("a", "c", "l", "gone")]
        assert got == [ctx("var_t"), ctx("user_home_t"), ctx("tmp_t"), None], got
        assert files.customizable("httpd_user_content_t") and not files.customizable("var_t")
    print("ok   the file contexts' label: restorecon's lookup, .local and customizable_types")
elif os.environ.get("CI") == "true":
    # CI runs this in the dev shell, which sets it: there a skip is a failure
    sys.exit("FAIL the real file contexts lookup: LIBSELINUX is not set (the dev shell sets it)")
else:
    print("SKIPPED the real file contexts lookup: LIBSELINUX is not set (it is in the dev shell)")
