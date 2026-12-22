"""What tools/selinux-why.py says about denials, with fake files, file contexts
and policy: python3 -I tests/selinux-why.py tools/selinux-why.py   (just test-applier)"""

import argparse
import importlib.util
import io
import json
import os
import shlex
import subprocess
import sys
import tempfile

spec = importlib.util.spec_from_file_location("why", sys.argv[1])
why = importlib.util.module_from_spec(spec)
spec.loader.exec_module(why)
why.AUDITD_PID = __file__  # as if auditd ran, wherever the tests do


def ctx(t, user="system_u", role="object_r"):
    return f"{user}:{role}:{t}:s0"


class FakeFiles(why.Files):
    """files: {path: (inode, current type, file contexts' type, restorecon's
    new type or None)}; manifest: {store path: type}; fs: {dev: [[(path,
    inode)] of one file system, ...]}, what search() walks (default: every
    file of `files` on one file system "vda")"""

    def __init__(self, files=None, manifest=None, fs=None):
        self.files = files or {}
        self.mani = manifest or {}
        self.fs = fs if fs is not None else {"vda": [[(p, f[0]) for p, f in self.files.items()]]}
        self.searched = []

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
        return hits

    def inode(self, path):
        return self.files[path][0] if path in self.files else None

    def current(self, path):
        return ctx(self.files[path][1])

    def expected(self, path):
        t = self.files[path][2]
        return ctx(t) if t else None

    def restorecon(self, path):
        t = self.files[path][3]
        return ctx(t) if t else None

    def manifest(self, path):
        t = self.mani.get(path)
        return ctx(t) if t else None


class FakePolicy(why.PolicyQuery):
    """allow: [(source, target, class, perm, condition or None)] where a
    condition is (booleans, function of their values) for the true branch."""

    def __init__(self, allow, booleans=None, types=None, permissive=()):
        self.allow = allow
        self.values = booleans or {}
        self.types = types
        self.perm = set(permissive)

    def has_type(self, name):
        return self.types is None or name in self.types

    def permissive(self, name):
        return name in self.perm

    def booleans(self):
        return dict(self.values)

    def port_types(self, source, tclass, perm, values):
        return [
            t
            for s, t, c, p, cond in self.allow
            if (s, c, p) == (source, tclass, perm) and t.endswith("_port_t") and cond is None
        ]

    def rules(self, source, target, tclass, perm):
        out = []
        for s, t, c, p, cond in self.allow:
            if (s, t, c, p) != (source, target, tclass, perm):
                continue
            if cond is None:
                out.append(why.Rule())
            else:
                names, fn = cond
                out.append(
                    why.Rule(names, lambda v, fn=fn, names=names: fn(*[v[n] for n in names]))
                )
        return out


def avc(serial, perms, s, t, tclass, rest="", sctx=None):
    return (
        f"type=AVC msg=audit(1765530000.100:{serial}): avc:  denied  {{ {perms} }} for "
        f'pid=42 comm="bash" {rest} scontext={sctx or ctx(s, "user_u", "user_r")} '
        f"tcontext={ctx(t)} tclass={tclass} permissive=0"
    )


def check(name, lines, files, policy, want_text, want_verdicts):
    out = io.StringIO()
    results = why.run(lines, files, policy, out=out)
    text = out.getvalue()
    jout = io.StringIO()
    why.run(lines, files, policy, as_json=True, out=jout)
    verdicts = [r["verdict"] for r in json.loads(jout.getvalue())]
    # "!text": must not be there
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
    FakeFiles({PROBE: (77, "etc_t", "etc_t", None)}),
    FakePolicy([("user_t", "etc_t", "file", "read", None)]),
    [
        "denied 2x: user_t -> etc_t file { append } (by bash; last at ",
        f"file: {PROBE}",
        "label: system_u:object_r:etc_t:s0, what the file contexts give it",
        "booleans: none would allow this",
        "=> no label or boolean allows this; the policy denies it on purpose",
    ],
    [["policy"]],
)
assert results[0]["count"] == 2 and results[0]["path"] == PROBE, results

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
    FakeFiles(
        {"/srv/www/index.html": (5, "user_home_t", "httpd_sys_content_t", "httpd_sys_content_t")}
    ),
    FakePolicy([("httpd_t", "httpd_sys_content_t", "file", "read", None)]),
    [
        "file: /srv/www/index.html",
        "=> relabel would change it to system_u:object_r:httpd_sys_content_t:s0:"
        " run restorecon -v /srv/www/index.html",
        "with that label the policy allows this access",
    ],
    [["relabel"]],
)

files = FakeFiles({PROBE: (77, "etc_t", "etc_t", None)})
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
    FakeFiles({"/etc": (3, "etc_t", "etc_t", None)}),
    FakePolicy([]),
    ["file: /etc\n", "label: system_u:object_r:etc_t:s0, what the file contexts give it"],
    [["policy"]],
)

check(
    "a new directory entry without PATH records: not resolved",
    [avc(211, "add_name", "user_t", "etc_t", "dir", 'name="new" dev="vda"')],
    FakeFiles({"/etc": (3, "etc_t", "etc_t", None)}),
    FakePolicy([]),
    ["the record names only the entry new", "the file's label was not checked"],
    [["no-boolean"]],
)

check(
    "removing an entry: the record names the entry, the denial is on its directory",
    [avc(212, "remove_name", "user_t", "etc_t", "dir", 'name="old" dev="vda" ino=31')],
    FakeFiles({"/etc": (3, "etc_t", "etc_t", None), "/etc/old": (31, "etc_t", "etc_t", None)}),
    FakePolicy([]),
    ["file: /etc\n", "(the directory of /etc/old; found by its inode on dev=vda)"],
    [["policy"]],
)

check(
    "an inode on several tmpfs: only the one under the record's name",
    [avc(213, "read", "user_t", "tmpfs_t", "file", 'name="lock" dev="tmpfs" ino=9')],
    FakeFiles(
        {"/run/x/lock": (9, "tmpfs_t", "tmpfs_t", None), "/dev/shm/y": (9, "tmpfs_t", "", None)},
        fs={"tmpfs": [[("/run/x/lock", 9)], [("/dev/shm/y", 9)], []]},
    ),
    FakePolicy([]),
    ["file: /run/x/lock"],
    [["policy"]],
)

check(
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
        "no file with inode 9 named gone on dev=tmpfs (/run/a has that inode, under another"
        " name): it is gone, or was renamed",
        "inode 8 named lock is on several file systems: /run/lock, /dev/shm/lock",
    ],
    [["no-boolean"], ["no-boolean"]],
)

check(
    "a command to paste as root holds the file name as one word",
    [avc(221, "write", "user_t", "tmp_t", "file", 'path="/var/x;y" dev="vda" ino=9')],
    FakeFiles({"/var/x;y": (9, "tmp_t", "var_t", "var_t")}),
    FakePolicy([]),
    ["run restorecon -v '/var/x;y'"],
    [["relabel"]],
)

check(
    "a relabel that does not help: the policy denies the new type too",
    [avc(220, "write", "user_t", "tmp_t", "file", 'path="/var/x" dev="vda" ino=9')],
    FakeFiles({"/var/x": (9, "tmp_t", "var_t", "var_t")}),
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
    FakeFiles({"/home/bob/x": (4, "httpd_user_content_t", "user_home_t", None)}),
    FakePolicy([("user_t", "user_home_t", "file", "read", None)]),
    ["customizable type, which plain restorecon keeps", "run restorecon -F -v /home/bob/x"],
    [["relabel"]],
)

check(
    "the label changed since the denial and is now right",
    [avc(240, "read", "user_t", "shadow_t", "file", 'path="/etc/motd" ino=8')],
    FakeFiles({"/etc/motd": (8, "etc_t", "etc_t", None)}),
    FakePolicy([]),
    ["label: system_u:object_r:etc_t:s0 now; it was system_u:object_r:shadow_t:s0 at the denial"],
    [["policy"]],
)

check(
    "the label is right by now, and the policy allows that: no advice about the old one",
    [avc(241, "read", "httpd_t", "default_t", "file", 'path="/srv/www/a" ino=8')],
    FakeFiles({"/srv/www/a": (8, "httpd_sys_content_t", "httpd_sys_content_t", None)}),
    FakePolicy([("httpd_t", "httpd_sys_content_t", "file", "read", None)]),
    ["with its label of now the policy allows this", "!pathAliases", "!permissiveDomains"],
    [["fixed"]],
)

http = ctx("httpd_t", "system_u", "system_r")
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
    FakeFiles({"/mnt/a": (6, "dosfs_t", "dosfs_t", None)}),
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
        "file: cannot resolve the path; no file with inode 1234 named gone on dev=vda:"
        " it is gone, or was renamed",
        "=> no boolean allows this; the file's label was not checked",
    ],
    [["no-boolean"]],
)

check(
    "a path that now names another file is not taken for it",
    [avc(510, "read", "user_t", "etc_t", "file", 'path="/etc/x" ino=10')],
    FakeFiles({"/etc/x": (11, "etc_t", "etc_t", None)}),
    FakePolicy([]),
    ["/etc/x exists now, but as another file than inode 10"],
    [["no-boolean"]],
)

check(
    "hex-encoded name in a raw record",
    [avc(520, "read", "user_t", "etc_t", "file", "path=2F6574632F6120622063 ino=12")],
    FakeFiles({"/etc/a b c": (12, "etc_t", "etc_t", None)}),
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
        {"/nix/store/aaaa-x/bin/x": (2, "nix_store_t", None, None)},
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
    FakeFiles({"/nix/store/bbbb-y/bin/y": (3, "nix_store_t", None, None)}),
    FakePolicy([]),
    ["a store path the label manifest does not list", "belongs to no system", "Add it to"],
    [["store"]],
)

check(
    "a program of the store that is gone or unresolved: the same advice",
    [avc(620, "execute", "init_t", "nix_store_t", "file", 'name="y" ino=3', ctx("init_t"))],
    FakeFiles(),
    FakePolicy([]),
    ["belongs to no system"],
    [["store"]],
)

check(
    "systemd starting a program outside the store: where to put it, not a permissive PID 1",
    [avc(630, "execute", "init_t", "var_t", "file", 'path="/srv/app" ino=3', ctx("init_t"))],
    FakeFiles({"/srv/app": (3, "var_t", "var_t", None)}),
    FakePolicy([]),
    ["systemd does not start programs from here", 'script = "exec /srv/app"', "!permissiveDomains"]
    + ["!pathAliases"],
    [["start"]],
)

check(
    "a refused connection: the boolean, not another service's label for the port",
    [avc(632, "name_connect", "httpd_t", "unreserved_port_t", "tcp_socket", "dest=3001")],
    FakeFiles(),
    FakePolicy(
        [
            ("httpd_t", "dns_port_t", "tcp_socket", "name_connect", None),
            ("httpd_t", "unreserved_port_t", "tcp_socket", "name_connect")
            + ((["httpd_can_network_connect"], lambda b: b),),
            ("httpd_t", "unreserved_port_t", "tcp_socket", "name_connect")
            + ((["nis_enabled"], lambda b: b),),
        ],
        {"httpd_can_network_connect": False, "nis_enabled": False},
    ),
    ["httpd_can_network_connect", "!security.selinux.ports", "nis_enabled is for NIS"],
    [["boolean"]],
)

check(
    "any other denial of PID 1: no permissive line either",
    [avc(631, "write", "init_t", "shadow_t", "file", 'path="/x" ino=3', ctx("init_t"))],
    FakeFiles({"/x": (3, "shadow_t", "shadow_t", None)}),
    FakePolicy([]),
    ["report that", "!permissiveDomains"],
    [["policy"]],
)

check(
    "allowed by the allow rules as they are now (a constraint, or changed since)",
    [avc(700, "transition", "user_t", "sysadm_t", "process", "")],
    FakeFiles(),
    FakePolicy(
        [("user_t", "sysadm_t", "process", "transition", (["b"], lambda b: b))], {"b": True}
    ),
    ["allowed now: something changed since"],
    [["allowed-now"]],
)

check(
    "a type the loaded policy does not have",
    [avc(710, "read", "user_t", "gone_t", "file", 'path="/x" ino=1')],
    FakeFiles({"/x": (1, "gone_t", None, None)}),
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
    FakeFiles({"/etc": (3, "etc_t", "etc_t", None)}),
    FakePolicy([], permissive={"dhcpc_hook_t"}),
    ["logged, not refused (permissive=1)", "dhcpc_hook_t is a permissive domain"],
    [["policy"]],
)

check(
    "a port: the types the daemon may use, before a boolean that opens much more",
    [
        avc(730, "name_bind", "sshd_t", "unreserved_port_t", "tcp_socket", "src=2222"),
        avc(731, "name_bind", "sshd_t", "unreserved_port_t", "tcp_socket", "src=2223"),
    ],
    FakeFiles(),
    FakePolicy(
        [
            ("sshd_t", "xserver_port_t", "tcp_socket", "name_bind", None),
            ("sshd_t", "ssh_port_t", "tcp_socket", "name_bind", None),
            ("sshd_t", "unreserved_port_t", "tcp_socket", "name_bind", (["nis"], lambda b: b)),
        ],
        {"nis": False},
    ),
    [
        "{ name_bind } port 2222",
        "{ name_bind } port 2223",
        "sshd_t may use ports of these types: ssh_port_t, xserver_port_t",
        'security.selinux.ports = [ { port = 2222; type = "ssh_port_t"; } ]',
        "(by bash; last at ",
    ],
    [["port", "boolean"], ["port", "boolean"]],
)

check(
    "a port that belongs to another service: no advice to take it away",
    [
        avc(732, "name_connect", "httpd_t", "postgresql_port_t", "tcp_socket", "dest=5432", http),
        avc(733, "name_bind", "httpd_t", "postgresql_port_t", "tcp_socket", "src=5432", http),
    ],
    FakeFiles(),
    FakePolicy(
        [
            ("httpd_t", "dns_port_t", "tcp_socket", "name_connect", None),
            ("httpd_t", "http_port_t", "tcp_socket", "name_bind", None),
            ("httpd_t", "postgresql_port_t", "tcp_socket", "name_connect", (["db"], lambda b: b)),
        ],
        {"db": False},
    ),
    [
        "setsebool db on would allow this",
        "port 5432 is postgresql_port_t, another service's",
        "!security.selinux.ports = ",
    ],
    [["boolean"], ["port-owned"]],
)

check(
    "a directory itself is named, not its parent; and none that holds everyone's data",
    [
        avc(741, "read", "httpd_t", "default_t", "dir", 'path="/data" ino=10'),
        avc(742, "read", "httpd_t", "var_lib_t", "file", 'path="/var/lib/x.db" ino=11'),
    ],
    FakeFiles(
        {
            "/data": (10, "default_t", "default_t", None),
            "/var/lib/x.db": (11, "var_lib_t", "var_lib_t", None),
        }
    ),
    FakePolicy([]),
    [
        'security.selinux.pathAliases."/data" = "<',
        "move it into a directory of its own",
        '!pathAliases."/var/lib"',
        '!pathAliases."/"',
    ],
    [["path"], ["path"]],
)

check(
    "the kernel log's form of a record (dmesg, journalctl -k)",
    [
        "Dec 22 02:00:00 host kernel: audit: type=1400 audit(1766365200.123:77): avc:  denied"
        ' { read } for  pid=9 comm="nginx" name="x" dev="vda1" ino=12'
        " scontext=system_u:system_r:httpd_t:s0 tcontext=system_u:object_r:shadow_t:s0"
        " tclass=file permissive=0"
    ],
    FakeFiles(),
    FakePolicy([]),
    ["denied 1x: httpd_t -> shadow_t file { read }", "by nginx; last at "],
    [["no-boolean"]],
)

for t in ("default_t", "var_lib_t"):
    check(
        f"data in a directory the policy knows nothing of ({t})",
        [avc(740, "read", "httpd_t", t, "file", 'path="/data/www/x" ino=9')],
        FakeFiles({"/data/www/x": (9, t, t, None)}),
        FakePolicy([]),
        [
            "nothing tells the policy what this is",
            'security.selinux.pathAliases."/data/www" = "<',
        ],
        [["path"]],
    )

for t in ("var_lib_t", "user_home_t"):
    check(
        f"a container's volume without :z ({t})",
        [avc(743, "read", "container_t", t, "file", 'path="/data/x" ino=9')],
        FakeFiles({"/data/x": (9, t, t, None)}),
        FakePolicy([]),
        ["the host directory of a volume needs `:Z`", "!pathAliases"],
        [["volume"]],
    )

# the rule is there, but the file has the categories of another container (:Z)
check(
    "a volume that another container was given with :Z",
    [
        avc(744, "read", "container_t", "container_file_t", "file", 'path="/data/x" ino=9')
        .replace("container_t:s0", "container_t:s0:c100,c200")
        .replace("container_file_t:s0", "container_file_t:s0:c300,c400")
    ],
    FakeFiles({"/data/x": (9, "container_file_t", "container_file_t", None)}),
    FakePolicy([("container_t", "container_file_t", "file", "read", None)]),
    ["another container's", "`:z`", "!Try again"],
    [["categories"]],
)
check(
    "a container that is refused something else: not all containers permissive",
    [avc(745, "connectto", "container_t", "container_runtime_t", "unix_stream_socket", "")],
    FakeFiles(),
    FakePolicy([]),
    ["--security-opt label=disable", "!permissiveDomains"],
    [["policy"]],
)

# ausearch exits 1 both when nothing matches and when it may not read the log
with tempfile.TemporaryDirectory() as tmp:
    fake = os.path.join(tmp, "ausearch")

    def ausearch(err):
        with open(fake, "w") as f:
            f.write(f"#!/bin/sh\necho '{err}' >&2\nexit 1\n")
        os.chmod(fake, 0o755)
        return why.read_input(argparse.Namespace(all=False, files=[], ausearch=fake))

    # nothing, and no auditd that would have written it down: say where to look
    why.AUDITD_PID = os.path.join(tmp, "none")
    try:
        ausearch("<no matches>")
    except SystemExit as e:
        assert "journalctl -k -b" in str(e), e
    else:
        raise AssertionError("without auditd nobody has looked: not no denials")
    why.AUDITD_PID = __file__
    assert ausearch("<no matches>") == [""]
    try:
        ausearch("Error opening /var/log/audit/audit.log (Permission denied)")
    except SystemExit as e:
        assert "Permission denied" in str(e) and "sudo" in str(e), e
    else:
        raise AssertionError("an audit log that cannot be read passes for no denials")
    # nor is a file that is something else, or not there
    for name, text in (("notes.txt", "hello\n"), ("gone", None)):
        path = os.path.join(tmp, name)
        if text:
            with open(path, "w") as f:
                f.write(text)
        try:
            why.read_input(argparse.Namespace(all=False, files=[path], ausearch=fake))
        except SystemExit as e:
            assert path in str(e), e
        else:
            raise AssertionError(f"{name} passes for no denials")
    empty = os.path.join(tmp, "empty")
    open(empty, "w").close()
    assert why.read_input(argparse.Namespace(all=False, files=[empty], ausearch=fake)) == [""]
print("ok   an audit log that cannot be read is not taken for no denials")

out = io.StringIO()
assert (
    why.run(["type=SYSCALL msg=audit(1.0:1): x=1", ""], FakeFiles(), FakePolicy([]), out=out) == []
)
assert "disableDontaudit = true" in out.getvalue(), out.getvalue()
assert "semodule" not in out.getvalue() and "-P" not in out.getvalue()
print("ok   no denials: points to disableDontaudit, not semodule -DB")

# comm and file names are the choice of whoever caused the denial: none may
# write a line of its own, move the cursor, or stop the report
r = {
    "count": 1, "source": "httpd_t", "target": "var_t", "class": "file", "perms": ["read"],
    "comms": ["a\x1b[2J\n  => run: x", "b\udcff"], "last": None, "port": None,
    "permissive": False, "path": "/srv/a\nb", "path_note": None, "verdict": [],
}  # fmt: skip
text = why.render(r)
text.encode()
assert "\x1b" not in text and text.count("\n") == 1 and "\\x1b[2J" in text, text
text = why.render(dict(r, comms=[], verdict=["policy"]))
assert 'permissiveDomains = [ "httpd_t" ]' in text, text
print("ok   names from an audit record are printed harmlessly")

# a laptop is shut down every evening: "none" is about this boot, and says so
out = io.StringIO()
why.run([""], FakeFiles(), FakePolicy([]), out=out, one_boot=True)
assert "in this boot" in out.getvalue() and "--all" in out.getvalue(), out.getvalue()
with tempfile.TemporaryDirectory() as tmp:
    fake = os.path.join(tmp, "ausearch")
    with open(fake, "w") as f:
        f.write('#!/bin/sh\necho "$@"\n')
    os.chmod(fake, 0o755)
    for every, boot in ((False, True), (True, False)):
        args = argparse.Namespace(all=every, files=[], ausearch=fake)
        assert ("-ts boot" in why.read_input(args)[0]) == boot
        # or it reads our standard input where that is a pipe (`... | while
        # read host`), and finds nothing there
        assert "--input-logs" in why.read_input(args)[0]
    # a file name that is not UTF-8
    with open(fake, "w") as f:
        f.write("#!/bin/sh\nprintf '%s system_u:object_r:etc_t:s0\\n' \"$1\"\n")
    odd = os.path.join(tmp, "bad\udcff")
    files = why.Files(fake, fake, os.path.join(tmp, "none"))
    open(odd, "w").close()
    files.expected(odd), files.restorecon(odd)
    # files that are gone: one walk of the file system for all of them
    for n in ("a", "b"):
        os.mkdir(os.path.join(tmp, n))
    files.mounts = lambda dev: [tmp]
    files.wanted = {(1, "vda", "x"), (2, "vda", "y"), (os.stat(tmp + "/b").st_ino, "vda", "b")}
    walked, scandir = [], os.scandir
    os.scandir = lambda d: walked.append(d) or scandir(d)
    try:
        assert files.search(1, "vda", "x") == [] and files.search(2, "vda", "y") == []
        assert files.search(os.stat(tmp + "/b").st_ino, "vda", "b") == [(tmp + "/b", True)]
    finally:
        os.scandir = scandir
    assert len(walked) == len(set(walked)) == 3, walked
# names as ausearch -i prints them are no hex
text = (
    "type=AVC msg=audit(12/22/2026 07:00:00.100:1) : avc:  denied  { read } for name=2025 ino=4"
    " scontext=a:b:c_t:s0 tcontext=a:b:d_t:s0 tclass=file"
)
assert why.denials([text])[0]["name"] == "2025"
assert why.denials([text.replace("12/22/2026 07:00:00", "1765530000")])[0]["name"] == " %"
print("ok   ausearch's input, odd names, one walk for all files that are gone")
print("ok   --all: the denials of every boot")

# A file name is chosen by whoever made the file. The command it suggests must
# be one shell word for any name, and nothing a terminal acts on may reach it.
for raw in (
    b"/tmp/x; : $(exit 3) `true` 'q' \\b",
    b"/tmp/a;b\n$(:)`:`\x1b]0;title\x07\x1b[2J\xff\xe2\x80\xae",
):
    name = raw.decode("utf-8", "surrogateescape")
    files = FakeFiles({name: (13, "tmp_t", "var_t", "var_t")})
    lines = [avc(800, "read", "user_t", "tmp_t", "file", f"path={raw.hex().upper()} ino=13")]
    out = io.StringIO()
    why.run(lines, files, FakePolicy([]), out=out)
    text = out.getvalue()
    assert all(line.isprintable() for line in text.split("\n")), text
    cmd = [line for line in text.split("\n") if "=> relabel" in line]
    assert len(cmd) == 1, text
    word = cmd[0].split(": run restorecon -v ", 1)[1]
    jout = io.StringIO()
    why.run(lines, files, FakePolicy([]), as_json=True, out=jout)
    assert json.loads(jout.getvalue())[0]["label"]["fix"] == f"restorecon -v {word}", jout
    # bash reads the suggested word back as exactly the file's name
    got = subprocess.run(["bash", "-c", f"printf %s {word}"], capture_output=True).stdout
    assert got == raw, (got, raw, word)
print("ok   a hostile file name: one quoted shell word, no control characters shown")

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
    assert why.read_input(fake_ausearch("<no matches>", 1)) == [""]
    print("ok   no matches: nothing to say")
    try:
        why.read_input(
            fake_ausearch("Error opening /var/log/audit/audit.log (Permission denied)", 1)
        )
    except SystemExit as e:
        msg = str(e.code)
        assert isinstance(e.code, str) and "cannot read the audit log" in msg, msg
        assert "sudo" in msg, msg
    else:
        raise AssertionError("an unreadable audit log was taken for no denials")
    print("ok   an unreadable audit log: says to run it with sudo, exits non-zero")

    # the mount points of a dev=: mountinfo escapes space, tab, newline and
    # backslash as \ooo, and leaves every other byte (UTF-8 or not) as it is
    mountinfo = os.path.join(tmp, "mountinfo")
    with open(mountinfo, "wb") as f:
        f.write(
            b"22 1 0:21 / / rw - ext4 /dev/vda rw\n"
            b"30 22 0:31 / /media/j\xc3\xbcrgen\\040stick rw - tmpfs tmpfs rw\n"
            b"31 22 0:32 / /mnt/a\\134b\xff rw - tmpfs tmpfs rw\n"
        )
    files = why.Files()
    files.mountinfo = mountinfo
    got = files.mounts("tmpfs")
    want = ["/media/jürgen stick", os.fsdecode(b"/mnt/a\\b\xff")]
    assert got == want, (got, want)
    print("ok   mount points: \\ooo unescaped, non-ASCII and non-UTF-8 names kept")

    with open(os.path.join(tmp, "argv")) as f:
        argv = f.read().split()
    types = argv[argv.index("-m") + 1].lower().split(",")
    assert {"avc", "user_avc", "selinux_err", "user_selinux_err"} <= set(types), argv
    print("ok   ausearch is asked for SELinux errors too")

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
# (the second as the kernel log has it, without auditd)
kernel = "Dec 22 07:00:00 host kernel: audit: type=1401 " + err.split("msg=")[1]
lines = [err, kernel.replace(":900)", ":902)"), user_err]
lines += [avc(903, "read", "user_t", "etc_t", "file", 'path="/etc/x" ino=3')]
files = FakeFiles({"/etc/x": (3, "etc_t", "etc_t", None)})
out = io.StringIO()
why.run(lines, files, FakePolicy([]), out=out)
text = out.getvalue()
assert "denied 1x: user_t -> etc_t file { read }" in text, text
assert "no denials" not in text, text
assert all(line.isprintable() for line in text.split("\n")), text
assert "SELinux error 2x" in text and 'invalid_context="bob_u:staff_r:staff_t:s0"' in text, text
assert "op=setexeccon" in text and "\\x1b[2J" in text, text
assert "not a denial" in text, text
jout = io.StringIO()
why.run(lines, files, FakePolicy([]), as_json=True, out=jout)
results = json.loads(jout.getvalue())
errs = [r for r in results if r["verdict"] == ["selinux-error"]]
assert [r["count"] for r in errs] == [2, 1], results
assert errs[0]["source"] == "sshd_t" and errs[0]["class"] == "process", errs
assert errs[1]["source"] is None and "\x1b[2J" in errs[1]["record"], errs
print("ok   SELINUX_ERR and USER_SELINUX_ERR: shown as they are, counted, not judged")
