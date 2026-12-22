"""What tools/selinux-why.py says about denials, with fake files, file contexts
and policy: python3 -I tests/selinux-why.py tools/selinux-why.py   (just test-applier)"""

import argparse
import contextlib
import importlib.util
import io
import json
import os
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
    """files: {path: (inode, current type, file contexts' type)}; manifest:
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
        return ctx(self.files[path][1])

    def expected(self, path):
        t = self.files[path][2]
        return ctx(t) if t else None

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
    def _rule(s, cond):
        if cond is None:
            return why.Rule(source=s)
        names, fn = cond
        return why.Rule(names, lambda v: fn(*[v[n] for n in names]), source=s)

    def rules(self, source, target, tclass, perm):
        return [
            self._rule(s, cond)
            for s, t, c, p, cond in self.allow
            if (c, p) == (tclass, perm) and self._is(source, s) and self._is(target, t)
        ]

    def rules_from(self, source):
        return [
            (t, c, frozenset([p]), self._rule(s, cond))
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


def check(name, lines, files, policy, want_text, want_verdicts, known=()):
    out = io.StringIO()
    results = why.run(lines, files, policy, out=out, known=known)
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
    FakeFiles({PROBE: (77, "etc_t", "etc_t")}),
    FakePolicy([("user_t", "etc_t", "file", "read", None)]),
    [
        f"refused 2x: bash (user_t) may not change the file {PROBE}\n  last at ",
        "; denied: user_t -> etc_t file { append }\n",
        "=> no label or boolean allows this; the policy denies it on purpose",
        "security.selinux.logins",
        "!permissiveDomains",
    ],
    [["policy"]],
)
assert results[0]["count"] == 2 and results[0]["path"] == PROBE, results
assert "stopgap" not in results[0], results

check(
    "a relative name found through the CWD record, a file that lost its label",
    [
        avc(
            200,
            "read",
            "httpd_t",
            "user_home_t",
            "file",
            # (no dev=: it cannot be found by its inode)
            'name="index.html" ino=5',
            sctx=ctx("httpd_t", "system_u", "system_r"),
        ),
        'type=CWD msg=audit(1765530000.100:200): cwd="/srv/www"',
    ],
    FakeFiles({"/srv/www/index.html": (5, "user_home_t", "httpd_sys_content_t")}),
    FakePolicy([("httpd_t", "httpd_sys_content_t", "file", "read", None)]),
    [
        "may not read the file /srv/www/index.html",
        "=> wrong label: user_home_t, should be httpd_sys_content_t",
        "     sudo restorecon -v /srv/www/index.html\n",
        # the right label is enough: nothing that gives the domain more
        "!is refused too",
        "!permissiveDomains",
    ],
    [["relabel"]],
)

KEYS = "/home/alice/.ssh/authorized_keys"
check(
    "a file without a label (a rescue system, a second one, a snapshot): it is not the only one",
    [avc(201, "read", "sshd_t", "unlabeled_t", "file", f'path="{KEYS}" ino=6')],
    FakeFiles({KEYS: (6, "unlabeled_t", "ssh_home_t")}),
    FakePolicy([("sshd_t", "ssh_home_t", "file", "read", None)]),
    [
        "=> no label, should be ssh_home_t (written by a system without SELinux",
        "/var/lib/selinux/autorelabel, and reboot",
        f"     sudo restorecon -v {KEYS}\n",
        "!is moved",
    ],
    [["relabel"]],
)

files = FakeFiles({PROBE: (77, "etc_t", "etc_t")})
results = check(
    "no PATH record (auditd without syscall rules): found by inode and name on dev=",
    [line for line in probe if "type=AVC" in line],
    files,
    FakePolicy([]),
    [f"the file {PROBE}\n", "!inode", "=> no label or boolean"],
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
    ["may not change the directory /etc\n", "(the directory new was to be added to)"],
    [["policy"]],
)

check(
    "a new directory entry without PATH records: not resolved",
    [avc(211, "add_name", "user_t", "etc_t", "dir", 'name="new" dev="vda"')],
    FakeFiles({"/etc": (3, "etc_t", "etc_t")}),
    FakePolicy([]),
    ["change the directory of new\n", "the record names only the entry new"]
    + ["the file's label was not checked"],
    [["no-boolean"]],
)

check(
    "removing an entry: the record names the entry, the denial is on its directory",
    [avc(212, "remove_name", "user_t", "etc_t", "dir", 'name="old" dev="vda" ino=31')],
    FakeFiles({"/etc": (3, "etc_t", "etc_t"), "/etc/old": (31, "etc_t", "etc_t")}),
    FakePolicy([]),
    ["the directory /etc\n", "(the directory of /etc/old; found by its inode on dev=vda)"],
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
    ["the file /run/x/lock"],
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

# a service that makes temporary files, each under a new name and gone since
results = check(
    "many files that are gone are one finding",
    [
        avc(1000 + n, "write", "user_t", "var_lib_t", "file", f'name="tmp.{n}" dev="vda" ino={n}')
        for n in range(500, 700)
    ],
    FakeFiles({}),
    FakePolicy([]),
    ["refused 200x: ", "200 files, such as tmp.500, tmp.501, tmp.502"],
    [["path"]],
)

check(
    "a command to paste as root holds the file name as one word",
    [avc(221, "write", "user_t", "tmp_t", "file", 'path="/var/x;y" dev="vda" ino=9')],
    FakeFiles({"/var/x;y": (9, "tmp_t", "var_t", "var_t")}),
    FakePolicy([]),
    ["     sudo restorecon -v '/var/x;y'\n"],
    [["relabel"]],
)

check(
    "a relabel that does not help: the policy denies the new type too",
    [avc(220, "write", "user_t", "tmp_t", "file", 'path="/var/x" dev="vda" ino=9')],
    FakeFiles({"/var/x": (9, "tmp_t", "var_t")}),
    FakePolicy([]),
    [
        "     sudo restorecon -v /var/x\n",
        "but var_t is refused too",
        "security.selinux.logins",
    ],
    [["relabel"]],
)

check(
    "a customizable type: restorecon keeps it, -F resets it",
    [avc(230, "read", "user_t", "httpd_user_content_t", "file", 'path="/home/bob/x" ino=4')],
    FakeFiles({"/home/bob/x": (4, "httpd_user_content_t", "user_home_t")}),
    FakePolicy([("user_t", "user_home_t", "file", "read", None)]),
    ["     sudo restorecon -F -v /home/bob/x\n"],
    [["relabel"]],
)

check(
    "the label changed since the denial and is now right",
    [avc(240, "read", "user_t", "shadow_t", "file", 'path="/etc/motd" ino=8')],
    FakeFiles({"/etc/motd": (8, "etc_t", "etc_t")}),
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
        "=> a boolean",
        "     sudo setsebool httpd_can_network_connect on\n",
        "  or a boolean",
        "     sudo setsebool httpd_can_network_connect_db on\n",
        # (a line of the configuration ends in ;)
        "     security.selinux.booleans.httpd_can_network_connect_db = true;\n",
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
        "     sudo setsebool a on b off\n",
        "     security.selinux.booleans.a = true;\n     security.selinux.booleans.b = false;\n",
        "     sudo setsebool a on c on\n",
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
    ["may not send a D-Bus message to systemd_importd_t\n", "=> no label or boolean"]
    + ["denied: user_t -> systemd_importd_t dbus { send_msg }"],
    [["policy"]],
)

check(
    "a file it cannot find: says so, and does not call it on purpose",
    [avc(500, "getattr", "user_t", "etc_t", "file", 'name="gone" dev="vda" ino=1234')],
    FakeFiles(),
    FakePolicy([]),
    [
        "which one is not known: no file with inode 1234 named gone on dev=vda:"
        " it is gone, or was renamed",
        "=> no boolean allows this; the file's label was not checked",
    ],
    [["no-boolean"]],
)

check(
    "a path that now names another file is not taken for it",
    [avc(510, "read", "user_t", "etc_t", "file", 'path="/etc/x" ino=10')],
    FakeFiles({"/etc/x": (11, "etc_t", "etc_t")}),
    FakePolicy([]),
    ["/etc/x exists now, but as another file than inode 10"],
    [["no-boolean"]],
)

check(
    "hex-encoded name in a raw record",
    [avc(520, "read", "user_t", "etc_t", "file", "path=2F6574632F6120622063 ino=12")],
    FakeFiles({"/etc/a b c": (12, "etc_t", "etc_t")}),
    FakePolicy([]),
    ["the file /etc/a b c\n"],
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
        "=> wrong label: nix_store_t, should be httpd_exec_t",
        "     sudo selinux-relabel-store\n",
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
    "a service's own programs, another type, a write to the store: neither advice",
    [
        avc(633, "execute", "", "var_t", "file", 'path="/srv/cgi/a" ino=4', http),
        avc(634, "execute", "", "shadow_t", "file", 'path="/x" ino=5', http),
        avc(635, "write", "", "nix_store_t", "file", 'path="/nix/store/b-y/z" ino=6', http),
    ],
    FakeFiles(
        {
            "/srv/cgi/a": (4, "var_t", "var_t", None),
            "/x": (5, "shadow_t", "shadow_t", None),
            "/nix/store/b-y/z": (6, "nix_store_t", None, None),
        }
    ),
    FakePolicy([]),
    ["!systemd does not start", "!belongs to no system"],
    [["path"], ["policy"], ["policy"]],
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
            ("nsswitch", "unreserved_port_t", "tcp_socket", "name_connect")
            + ((["nis_enabled"], lambda b: b),),
        ],
        {"httpd_can_network_connect": False, "nis_enabled": False},
        attrs={"nsswitch": {"httpd_t", "sshd_t"}},
        ports=["dns_port_t", "unreserved_port_t"],
    ),
    # (nor the boolean that opens it to every domain)
    ["httpd_can_network_connect = true;", "!security.selinux.ports", "!nis_enabled"],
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
    ["logged, not refused, 1x: bash (dhcpc_hook_t) may not", "is a permissive domain"],
    [["policy"]],
)

# Fedora ends that some months after a domain is new (14 domains at once in 2026): then its
# denials are refusals, and not "known and harmless"
hook = [avc(721, "start", "dhcpc_hook_t", "nscd_unit_file_t", "service", "")]
for permissive, want in ({"dhcpc_hook_t"}, "known and harmless"), (set(), "!harmless"):
    check(
        f"a domain known to be permissive: {'it is' if permissive else 'no longer'}",
        hook,
        FakeFiles(),
        FakePolicy([], permissive=permissive),
        [want],
        [["policy"]],
        known=why.read_known(why.KNOWN),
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
        ports=["xserver_port_t", "ssh_port_t", "http_port_t", "unreserved_port_t"],
    ),
    [
        "bash (sshd_t) may not listen on tcp port 2222\n",
        "bash (sshd_t) may not listen on tcp port 2223\n",
        "does not know tcp port 2222. Have it labelled ssh_port_t, which sshd_t may use:",
        "!setsebool",
        "(or xserver_port_t)",
        '     security.selinux.ports = [ { port = 2222; type = "ssh_port_t"; } ];\n',
        # (a second definition of the list would be an error)
        '     in the same list: { port = 2223; type = "ssh_port_t"; }\n',
        "!ports = [ { port = 2223",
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
        ports=["dns_port_t", "http_port_t", "postgresql_port_t"],
    ),
    [
        "sudo setsebool db on\n",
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
    ["refused 1x: nginx (httpd_t) may not read the file x\n  last at "],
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
        FakeFiles(
            {"/data/x": (9, t, t, None)},
            contexts=[("/var/lib/containers(/.*)?", None, "container_file_t")],
        ),
        FakePolicy([("container_t", "container_file_t", "file", "read", None)]),
        [
            "if its volume asks for that: with `:Z`",
            f'pathAliases."{"/data" if t == "var_lib_t" else "<directory>"}" = "/srv/containers";',
        ],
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

# a permissive domain is no answer where it gives up more than it says
check(
    "a build, a container and an administrator's login: another way out than a permissive domain",
    [
        avc(746, "write", "nix_build_t", "var_t", "dir", 'name="ccache" ino=9'),
        avc(747, "write", "container_t", "container_var_run_t", "sock_file", 'name="s" ino=9'),
        avc(748, "execute", "container_t", "nix_store_t", "file", 'name="sh" ino=9'),
        avc(749, "open", "staff_t", "staff_t", "perf_event", ""),
    ],
    FakeFiles({"/var/cache/ccache": (9, "var_t", "var_t", None)}),
    FakePolicy([]),
    ['"/nix/var/nix/builds"', "nixBuildDomain = false", "label=disable", "sudo -r unconfined_r"]
    + ["!permissiveDomains", "!/var/www", "!ExecStart"],
    [["no-boolean"], ["no-boolean"], ["no-boolean"], ["policy"]],
)
check(
    "a login without any administrator role: whatever it tries, it is not made permissive",
    [
        avc(760, "read", "user_t", "shadow_t", "file", 'name="shadow" ino=9'),
        avc(761, "name_connect", "guest_t", "http_port_t", "tcp_socket", "dest=80"),
    ],
    FakeFiles(),
    FakePolicy([]),
    ["security.selinux.logins", "!permissiveDomains"],
    [["no-boolean"], ["policy"]],
)
check(
    "a confined login and the Nix daemon: the option for it, and nothing else",
    [avc(740, "write", "staff_t", "nix_var_run_t", "sock_file", 'name="socket" ino=9')],
    FakeFiles(),
    FakePolicy([]),
    ["nixForConfinedLogins = true", "through sudo", "!permissiveDomains", "!no boolean"],
    [["nix-daemon"]],
)

mysqld = avc(750, "create", "mysqld_t", "io_uring_t", "anon_inode", "")
beam = avc(751, "execmem", "rabbitmq_t", "rabbitmq_t", "process", "")
udmabuf = avc(752, "read write", "staff_t", "dma_device_t", "chr_file", 'name="udmabuf" ino=9')
soft = avc(753, "setcurrent", "init_t", "init_t", "process", "").replace("bash", "systemd")
tpm = [
    avc(754, "write", "svirt_t", "virtd_t", "fifo_file", 'path="pipe:[17025]" ino=9'),
    avc(755, "write", "svirt_tcg_t", "init_var_run_t", "sock_file", 'name="notify" ino=9'),
]
check(
    "denials known to be harmless: why, and no advice to give up the confinement",
    [mysqld.replace("bash", "mariadbd"), beam.replace("bash", "beam.smp"), udmabuf, soft]
    + [r.replace("bash", "swtpm") for r in tpm],
    FakeFiles(),
    FakePolicy([]),
    ["without native AIO", "Erlang's JIT", "work without it", "a soft reboot"]
    + ["emulated TPM", "!permissiveDomains", "!report"],
    [["policy"], ["policy"], ["no-boolean"], ["policy"], ["no-boolean"], ["no-boolean"]],
    known=why.read_known(why.KNOWN),
)
check(
    "the same access by another program or domain, or to another device: not known",
    [mysqld, beam, udmabuf.replace("udmabuf", "dma_heap"), udmabuf.replace("staff_t", "sshd_t")],
    FakeFiles(),
    FakePolicy([]),
    ["!harmless", "permissiveDomains"],
    [["policy"], ["policy"], ["no-boolean"], ["no-boolean"]],
    known=why.read_known(why.KNOWN),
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
        assert "No sudo? Tell the administrator" in str(e), e
    else:
        raise AssertionError("an audit log that cannot be read passes for no denials")
    # whether SELinux can be the reason, for somebody who may not look
    os.makedirs(os.path.join(tmp, "self/attr"))
    assert "confine" not in why.no_sudo(tmp), why.no_sudo(tmp)
    for mine, want in (("unconfined_t", "does not confine"), ("user_t", "confined (user_t)")):
        with open(os.path.join(tmp, "self/attr/current"), "w") as f:
            f.write(f"x_u:x_r:{mine}:s0-s0:c0.c1023\0")
        assert want in why.no_sudo(tmp), (mine, why.no_sudo(tmp))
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
# on a system that is only being tried out, `setenforce 1` would be the harm
out = io.StringIO()
why.run([""], FakeFiles(), FakePolicy([]), out=out, enforcing=False)
assert "refuses nothing" in out.getvalue() and "setenforce" not in out.getvalue(), out.getvalue()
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
assert "/srv/a\\x0ab" in text, text
print("ok   names from an audit record are printed harmlessly")

r.update(verdict=["policy"], path="/srv/a")
assert "logged, not refused" not in why.render(r), r
assert "logged, not refused" in why.render(dict(r, permissive=True)), r
assert "logged, not refused" in why.render(dict(r, permissive_domain=True)), r
# (not for good: Fedora ends it some months after a domain is new)
assert "never refused" not in why.render(dict(r, permissive_domain=True)), r
print("ok   a denial that was only logged says so")

# a laptop is shut down every evening: "none" is about this boot, and says so
out = io.StringIO()
why.run([""], FakeFiles(), FakePolicy([]), out=out, one_boot=True)
assert "in this boot" in out.getvalue() and "--all" in out.getvalue(), out.getvalue()
# an old log without auditd: not "no denials" and nothing else
out = io.StringIO()
why.run([""], FakeFiles(), FakePolicy([]), out=out, logging=False)
assert "auditd does not run" in out.getvalue(), out.getvalue()
with tempfile.TemporaryDirectory() as tmp:
    fake = os.path.join(tmp, "ausearch")
    with open(fake, "w") as f:
        f.write('#!/bin/sh\necho "$@"\n')
    os.chmod(fake, 0o755)
    for every, boot in ((False, True), (True, False)):
        args = argparse.Namespace(all=every, files=[], ausearch=fake)
        assert ("-ts boot" in why.read_input(args)[0]) == boot
        if every:
            # older boots' denials are no answer for this one, without auditd
            pid, why.AUDITD_PID, err = why.AUDITD_PID, os.path.join(tmp, "none"), io.StringIO()
            with contextlib.redirect_stderr(err):
                why.read_input(args)
            why.AUDITD_PID = pid
            assert "auditd does not run" in err.getvalue()
        # or it reads our standard input where that is a pipe (`... | while
        # read host`), and finds nothing there
        asked = why.read_input(args)[0].split()
        assert "--input-logs" in asked
        types = asked[asked.index("-m") + 1].split(",")
        assert {"avc", "user_avc", "selinux_err", "user_selinux_err"} <= set(types), asked
    files = why.Files()
    # files that are gone: one walk of the file system for all of them
    for n in ("a", "b"):
        os.mkdir(os.path.join(tmp, n))
    files.mounts = lambda dev: [tmp]
    files.wanted = {(1, "vda", "x"), (2, "vda", "y"), (os.stat(tmp + "/b").st_ino, "vda", "b")}
    walked, scandir = [], os.scandir
    os.scandir = lambda d: walked.append(d) or scandir(d)
    try:
        assert files.search(1, "vda", "x") == files.search(2, "vda", "y") == ([], True)
        assert files.search(os.stat(tmp + "/b").st_ino, "vda", "b") == ([(tmp + "/b", True)], True)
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
print("ok   ausearch's input, one walk for all files that are gone")
print("ok   --all: the denials of every boot")

# A file name is chosen by whoever made the file. The command it suggests must
# be one shell word for any name, and nothing a terminal acts on may reach it.
for raw in (
    b"/tmp/x; : $(exit 3) `true` 'q' \\b",
    b"/tmp/a;b\n$(:)`:`\x1b]0;title\x07\x1b[2J\xff\xe2\x80\xae",
):
    name = raw.decode("utf-8", "surrogateescape")
    files = FakeFiles({name: (13, "tmp_t", "var_t")})
    lines = [avc(800, "read", "user_t", "tmp_t", "file", f"path={raw.hex().upper()} ino=13")]
    out = io.StringIO()
    why.run(lines, files, FakePolicy([]), out=out)
    text = out.getvalue()
    assert all(line.isprintable() for line in text.split("\n")), text
    cmd = [line for line in text.split("\n") if "restorecon" in line]
    assert len(cmd) == 1, text
    word = cmd[0].split("     sudo restorecon -v ", 1)[1]
    jout = io.StringIO()
    why.run(lines, files, FakePolicy([]), as_json=True, out=jout)
    assert json.loads(jout.getvalue())[0]["label"]["fix"] == f"restorecon -v {word}", jout
    # bash reads the suggested word back as exactly the file's name
    got = subprocess.run(["bash", "-c", f"printf %s {word}"], capture_output=True).stdout
    assert got == raw, (got, raw, word)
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
        '\n  security.selinux.permissiveDomains = [ "postgresql_t" ];\n',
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
            # (shorter paths, which come last or not at all for their types)
            ("/var/rt(/.*)?", None, "httpd_sys_rw_content_t"),
            ("/var/a(/.*)?", None, "httpd_log_t"),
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
    ['security.selinux.pathAliases."/srv/site" = "/var/www";'],
    [["alias"]],
)
assert [a["like"] for a in results[0]["path_aliases"]] == ["/var/www", "/var/rt"], results

# on a second disk, as nixpkgs' services keep their data there
FC = [
    ("/etc/rt(/.*)?", None, "httpd_sys_rw_content_t"),
    ("/var/lib/dav(/.*)?", None, "httpd_sys_rw_content_t"),
    ("/var/lib/nextcloud(/.*)?", None, "httpd_sys_rw_content_t"),
    ("/var/log/glpi(/.*)?", None, "httpd_log_t"),
    ("/var/lib/mysql(-files|-keyring)?(/.*)?", None, "mysqld_db_t"),
    ("/run/mysql(/.*)?", None, "mysqld_var_run_t"),
    ("/run/samba(/.*)?", None, "smbd_var_run_t"),
]
for title, s, path, t, fc, want, verdict in (
    (
        "Nextcloud",
        "httpd_t",
        "/tank/nextcloud/data",
        "default_t",
        "default_t",
        "nextcloud",
        "alias",
    ),
    ("MariaDB", "mysqld_t", "/tank/mysql", "default_t", "default_t", "mysql", "alias"),
    ("no label below /mnt/x", "mysqld_t", "/mnt/x/mysql", "unlabeled_t", None, "mysql", "alias"),
    ("nothing fits", "smbd_t", "/tank/media", "default_t", "default_t", None, "path"),
):
    types = {x for _, _, x in FC}
    check(
        f"data on another disk: {title}",
        [avc(1004, "write", "", t, "dir", f'path="{path}" ino=44', ctx(s, role="system_r"))],
        FakeFiles({path: (44, t, fc, None)}, contexts=FC),
        FakePolicy([(s, x, "dir", "write", None) for x in types]),
        [f'pathAliases."{path}" = "' + (f'/var/lib/{want}";' if want else "<such as")]
        + ["!/var/log", "!/run/", "!/etc/rt"],
        [[verdict]],
    )

check(
    "a proxy and the socket of a service without a policy",
    [
        avc(1005, "write", "", "var_run_t", "sock_file", 'path="/run/hedgedoc/s" ino=45', http),
        avc(1006, "connectto", "", "unconfined_service_t", "unix_stream_socket", "", http),
    ],
    FakeFiles(
        {"/run/hedgedoc/s": (45, "var_run_t", "var_run_t", None)},
        contexts=[("/run/php-fpm(/.*)?", None, "httpd_var_run_t")],
    ),
    FakePolicy([("httpd_t", "httpd_var_run_t", "sock_file", "write", None)]),
    ["have it listen on a port", "!pathAliases", "!report that", "2 with its own advice"],
    [["socket"], ["socket"]],
)
check(
    "the socket of a confined service that lost its label: relabel, nothing else",
    [avc(1007, "write", "", "var_run_t", "sock_file", 'path="/run/postgresql/s" ino=46', http)],
    FakeFiles({"/run/postgresql/s": (46, "var_run_t", "postgresql_var_run_t", None)}),
    FakePolicy([("httpd_t", "postgresql_var_run_t", "sock_file", "write", None)]),
    ["!listen on a port"],
    [["relabel"]],
)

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
    res = why.run([line], files, FakePolicy(PG_ALLOW), out=out)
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
    "an odd port: a ports entry with a type it may bind, not the boolean that opens much more",
    [
        # (a denial without a port comes first)
        avc(1099, "read", "", "etc_t", "file", 'name="x" ino=1', http),
        avc(1100, "name_bind", "", "unreserved_port_t", "tcp_socket", "src=8888", http),
        avc(1101, "name_connect", "", "unreserved_port_t", "udp_socket", "dest=5353", http),
    ],
    FakeFiles(),
    FakePolicy(PORT_ALLOW, {"nis_enabled": False}, attrs=NSS, ports=PORTS),
    [
        'security.selinux.ports = [ { port = 8888; type = "http_port_t"; } ];',
        "(or http_cache_port_t)",
        "!nis_enabled",
        'in the same list: { port = 5353; protocol = "udp"; type = "dns_port_t"; }\n',
    ],
    [["no-boolean"], ["port", "boolean"], ["port"]],
)
results = results[1:]
text = why.render(results[0])
assert "ssh_port_t" not in text, text
assert results[0]["ports"][0] == {
    "port": "8888",
    "protocol": "tcp",
    "type": "http_port_t",
    "nix": 'security.selinux.ports = [ { port = 8888; type = "http_port_t"; } ];',
}, results[0]
nis = results[0]["booleans"][0]["nis_enabled"]
assert nis["broad"] == [{"source": "nsswitch_domain", "domains": 4}], nis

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
        "sudo setsebool daemons_enable_cluster_mode on\n",
        "careful: this allows it to 3 domains (daemon), not only to httpd_t",
        '\n  security.selinux.permissiveDomains = [ "httpd_t" ];\n',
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
    ["sudo setsebool b on\n"],
    [["boolean"]],
)
# a port the policy gives a service's type is that service's: not relabelled
assert "careful" not in why.render(results[0]) and results[0]["ports"] == [], results
assert results[0]["booleans"][0]["b"]["broad"] == [], results

check(
    "a boolean that opens nearly every file says so",
    [avc(1350, "read", "", "default_t", "file", 'path="/x" ino=9', ctx("smbd_t", role="system_r"))],
    FakeFiles(),
    FakePolicy(
        [("smbd_t", "default_t", "file", "read", (["samba_export_all_ro"], lambda a: a))],
        {"samba_export_all_ro": False},
    ),
    ["samba_export_all_ro = true;", "opens nearly every file of the system to smbd_t"],
    [["boolean"]],
)
results = check(
    "an unresolved denial ends with the stopgap for its domain, not the whole system",
    [avc(1400, "read", "", "shadow_t", "file", 'path="/etc/shadow" ino=50', http)],
    FakeFiles({"/etc/shadow": (50, "shadow_t", "shadow_t")}, contexts=PG_FC),
    FakePolicy([]),
    [
        "=> no label or boolean allows this",
        '\n  security.selinux.permissiveDomains = [ "httpd_t" ];\n\n1 kind',
        '!mode = "permissive"',
    ],
    [["policy"]],
)
check(
    "the stopgap for two domains is one line: a second definition would be an error",
    [
        avc(1401 + n, "read", d, "shadow_t", "file", 'path="/etc/shadow" ino=50')
        for n, d in enumerate(("sshd_t", "httpd_t", "sshd_t"))
    ],
    FakeFiles({"/etc/shadow": (50, "shadow_t", "shadow_t", None)}, contexts=PG_FC),
    FakePolicy([]),
    [
        "refuses httpd_t and sshd_t nothing",
        '\n  security.selinux.permissiveDomains = [ "httpd_t" "sshd_t" ];\n',
        '!permissiveDomains = [ "sshd_t"',
    ],
    [["policy"], ["policy"]],
)
for secret in ("secrets.d/7/key", "agenix.d/7/key", "keys/key", "credentials/x.service/key"):
    secret = "/run/" + secret
    check(
        f"a secret, {secret}: what works, not an alias for one generation's directory",
        [avc(1410, "read", "", "var_run_t", "file", f'path="{secret}" ino=51', http)],
        FakeFiles(
            {secret: (51, "var_run_t", "var_run_t", None)},
            contexts=[("/run/php-fpm(/.*)?", None, "httpd_var_run_t")],
        ),
        FakePolicy([("httpd_t", "httpd_var_run_t", "file", "read", None)]),
        ["EnvironmentFile", "!pathAliases", "!report that"],
        [["secret"]],
    )

# no stopgap where there is nothing to work around
for verdict_test in ("allowed", "permissive"):
    pol = (
        FakePolicy([("user_t", "x_t", "file", "read", None)])
        if verdict_test == "allowed"
        else FakePolicy([], permissive={"user_t"})
    )
    res = why.run(
        [avc(1500, "read", "user_t", "x_t", "file", "")], FakeFiles(), pol, out=io.StringIO()
    )
    assert "stopgap" not in res[0], res
print("ok   no stopgap for an access allowed now or a domain already permissive")

# --- one service ---------------------------------------------------------------

with tempfile.TemporaryDirectory() as tmp:
    why.FINDINGS, why.UNITS = os.path.join(tmp, "report.txt"), tmp
    with open(why.FINDINGS, "w") as f:  # as predict-domains.py writes it
        f.write(
            "# 3 services\n#      1  httpd_t\n"
            "STATE nginx.service: httpd_t may not write to /var/lib/x\n"
            "OUTSIDE nginx-other.service: systemd may not start /srv/x\n\n"
            "getty@tty1.service\tgetty_t\tgetty_exec_t\t/nix/store/x/bin/agetty\n"
            "myapp.service\tunconfined_service_t\tbin_t\t/nix/store/x/bin/myapp\n"
            "nginx.service\thttpd_t\thttpd_exec_t\t/nix/store/x/bin/nginx\n"
        )
    os.mkdir(os.path.join(tmp, "nginx.service.d"))
    for name, text in (
        ("nginx.service", "[Service]\nExecStartPre=+/nix/store/x/bin/nginx-pre-start a\n"),
        ("nginx.service.d/overrides.conf", '[Service]\nExecStart=\nExecStart="/srv/nginx"\n'),
        ("getty@.service", "[Service]\nExecStart=-/nix/store/x/sbin/agetty %I\n"),
    ):
        with open(os.path.join(tmp, name), "w") as f:
            f.write(text)
    assert why.asked("getty@tty1")[2] == {"(agetty)"}, why.asked("getty@tty1")
    assert why.asked("nothing") is None and why.asked("./nginx") is None
    lines = [
        avc(1600, "read", "httpd_t", "shadow_t", "file", "ino=1"),
        avc(1601, "read", "sshd_t", "shadow_t", "file", "ino=1"),
        avc(1601, "read", "sshd_session_t", "default_t", "file", "ino=2"),
    ] + [
        avc(n, "search", "init_t", "home_root_t", "dir", "ino=1").replace("bash", comm)
        for n, comm in ((1602, "(nginx)"), (1603, "(nginx-pre-sta)"), (1604, "(other)"))
    ]
    errors = [
        f"type=SELINUX_ERR msg=audit(1765530000.100:{n}): op=security_compute_sid"
        f" scontext={ctx(s)} tcontext={ctx('x_t')} tclass=process"
        for n, s in ((1605, "httpd_t"), (1606, "crond_t"))
    ]
    out = io.StringIO()
    res = why.run(lines, FakeFiles(), FakePolicy([]), out=out, unit=why.asked("nginx.service"))
    text = out.getvalue()
    assert [(r["source"], r["count"]) for r in res] == [("httpd_t", 1), ("init_t", 2)], text
    assert "the build's check: STATE nginx.service: httpd_t may not write" in text, text
    assert "OUTSIDE" not in text and "its domain (httpd_t)" in text, text
    # a login's part of sshd has a domain of its own
    unit = ("sshd.service", "sshd_t", {"(sshd)"}, [])
    res = why.run(lines, FakeFiles(), FakePolicy([]), out=io.StringIO(), unit=unit)
    assert [r["source"] for r in res] == ["sshd_t", "sshd_session_t"], res
    nginx = why.asked("nginx.service")
    res = why.run(errors, FakeFiles(), FakePolicy([]), out=io.StringIO(), unit=nginx)
    assert [r["source"] for r in res] == ["httpd_t"], res
    out = io.StringIO()
    why.run(lines, FakeFiles(), FakePolicy([]), out=out, unit=why.asked("myapp"))
    text = out.getvalue()
    assert "SELinux does not confine it" in text and "journalctl -u myapp.service" in text, text
    # nor what has a domain of its own, but one that may do everything; what
    # its containers were refused is what its user looks for
    free = FakePolicy([], attrs={"unconfined_domain_type": {"container_runtime_t", "crond_t"}})
    volume = avc(1607, "read", "container_t", "var_lib_t", "file", "ino=1")
    for unit, domain, n in (("podman-app", "container_runtime_t", 1), ("cron", "crond_t", 0)):
        out = io.StringIO()
        unit = (f"{unit}.service", domain, set(), [])
        res = why.run([*lines, volume], FakeFiles(), free, out=out, unit=unit)
        text = out.getvalue()
        assert [r["source"] for r in res] == ["container_t"] * n, text
        assert ("refused to containers" in text) == bool(n), text
        assert ("SELinux does not confine it" in text) != bool(n) and "dontaudit" not in text, text
    assert "setenforce" not in text and "no denials" in text, text
    # through main(): the name of a service, a file, a name that is neither
    log = os.path.join(tmp, "log")
    with open(log, "w") as f:
        f.write("\n".join(lines))
    real, why.SetoolsPolicy = (why.run, why.SetoolsPolicy, sys.argv), lambda path: None
    why.run = lambda lines, *_, unit=None, **__: seen.append((lines != [""], unit and unit[0]))
    for argv, want in (
        (["nginx", log], (True, "nginx.service")),
        ([log], (True, None)),
        (["ngin"], "nor does"),
    ):
        sys.argv, seen = ["selinux-why", *argv], []
        try:
            why.main()
        except SystemExit as e:
            seen = [want] if want in str(e) else [str(e)]
        assert seen == [want], (argv, seen)
    # the status header (not before JSON, nor about a file), and the exit
    # status: 1 where nothing was found because nothing is logged
    kept = why.status, why.read_input, why.AUDITD_PID, why.SELINUXFS
    why.status, why.read_input = lambda **_: ["HEADER"], lambda args: [""]
    # whether what is denied now is refused: the kernel's word, and yes for a file
    for enforce, argv, want in (
        ("1", [], True),
        ("0", [], False),
        (None, [], False),
        ("0", [log], True),
    ):
        why.SELINUXFS = os.path.join(tmp, f"selinuxfs-{enforce}")
        os.makedirs(why.SELINUXFS, exist_ok=True)
        if enforce:
            with open(os.path.join(why.SELINUXFS, "enforce"), "w") as f:
                f.write(enforce)
        sys.argv, seen = ["selinux-why", *argv], []
        why.run = lambda *_, enforcing=None, seen=seen, **__: seen.append(enforcing)
        with contextlib.redirect_stdout(io.StringIO()):
            why.main()
        assert seen == [want], (enforce, argv, seen)
    for argv, auditd, found, want in (
        ([], True, [], (0, True)),
        ([], False, [], (1, True)),
        ([], False, [{}], (0, True)),
        (["--json"], True, [], (0, False)),
        ([log], False, [], (0, False)),
    ):
        sys.argv, why.AUDITD_PID = ["selinux-why", *argv], log if auditd else log + ".none"
        why.run = lambda *_, found=found, **__: found
        with contextlib.redirect_stdout(io.StringIO()) as out:
            status = why.main()
        assert (status, "HEADER" in out.getvalue()) == want, (argv, auditd, found, status)
    why.status, why.read_input, why.AUDITD_PID, why.SELINUXFS = kept
    why.run, why.SetoolsPolicy, sys.argv = real
print("ok   a service: its domain, PID 1 starting it, what the build's check found")

# --- reading the audit log ----------------------------------------------------

with tempfile.TemporaryDirectory() as tmp:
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

    # a disk: by its number, or its name (btrfs has numbers of its own); where
    # its root is mounted, if it is, and not a directory of it bound elsewhere
    with open(mountinfo, "w") as f:
        f.write(
            "22 1 254:0 / / rw - ext4 /dev/vda rw\n"
            "40 22 254:16 /www /srv/www rw - ext4 /dev/disk/by-label/data rw\n"
            "41 22 254:16 / /data rw - ext4 /dev/disk/by-label/data rw\n"
            "42 22 254:16 /a /srv/a rw - ext4 /dev/disk/by-label/data rw\n"
            "43 22 0:40 /@home /home rw - btrfs /dev/vdc rw\n"
        )
    numbers = {"vda": "254:0", "vdb": "254:16", "vdc": "254:32"}
    numbers = {f"/sys/class/block/{dev}/dev": n + "\n" for dev, n in numbers.items()}
    why.open = lambda p, *a, **k: io.StringIO(numbers[p]) if p in numbers else open(p, *a, **k)
    try:
        got = [files.mounts(dev) for dev in ("vda", "vdb", "vdc", "vdd")]
    finally:
        del why.open
    assert got == [["/"], ["/data"], ["/home"], None], got
    print("ok   mount points of a disk")

    # the policy's file_contexts, which the fakes above stand in for
    fc = os.path.join(tmp, "file_contexts")
    with open(fc, "w") as f:
        f.write(
            f"# a comment\n\n/var/www(/.*)?\t{ctx('httpd_sys_content_t')}\n"
            f"/run/x\t-s\t{ctx('x_run_t')}\n/proc/.*\t<<none>>\n"
        )
    assert why.Files(file_contexts=fc).contexts() == [
        ("/var/www(/.*)?", None, ctx("httpd_sys_content_t")),
        ("/run/x", "-s", ctx("x_run_t")),
        ("/proc/.*", None, "<<none>>"),
    ]
    print("ok   file_contexts: expression, file type, context")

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
files = FakeFiles({"/etc/x": (3, "etc_t", "etc_t")})
out = io.StringIO()
why.run(lines, files, FakePolicy([]), out=out)
text = out.getvalue()
assert "refused 1x: bash (user_t) may not read the file /etc/x\n" in text, text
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

# records of one error from other processes and sessions (pid=, uid=, auid=,
# ses=, and auditd's enriched names after 0x1d) count as one
user_err2 = (
    "type=USER_SELINUX_ERR msg=audit(1765530000.100:910): pid=77 uid=1000 auid=1000"
    " ses=3 subj=system_u:system_r:init_t:s0 msg='op=setexeccon"
    ' context=system_u:system_r:nope_t:s0 exe="/nix/store/x-systemd/lib/systemd"'
    ' res=failed\'\x1dUID="alice" AUID="alice"'
)
errs = why.selinux_errors(
    [
        user_err2,
        user_err2.replace("0.100:910)", "9.1:911)").replace("pid=77 uid=1000", "pid=78 uid=0"),
    ]
)
assert [(e["count"], e["last"]) for e in errs] == [(2, 1765530009)], errs
assert "SELinux error 2x (USER_SELINUX_ERR): last at 2025-12-1" in why.render(errs[0]), errs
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
            "a_t b_t file : a word short\n"
            "a_t b_t file read comm : no value\n"
            "a_t b_t file read\n"
            # a field never stands in for a type, a class or permissions
            "staff_t * process signull comm=.ibus-daemon-wr : comm alone\n"
            "* x_t file read name=y : a name alone\n"
            "a_t b_t * read : any class\n"
            "a_t b_t file * : any permission\n"
        )
    err = io.StringIO()

    with contextlib.redirect_stderr(err):
        known = why.read_known(kf)
    bad = [n for n in range(1, 12) if f":{n}: not a known denial" in err.getvalue()]
    assert len(known) == 2 and bad == [4, 5, 6, 7], (known, err.getvalue())
    bad = [n for n in range(1, 12) if f":{n}: a known denial names its class" in err.getvalue()]
    assert bad == [8, 9, 10, 11], err.getvalue()
    assert why.read_known(os.path.join(tmp, "none")) == []
    # the shipped list reads without a warning
    with contextlib.redirect_stderr(err := io.StringIO()):
        shipped = why.read_known(why.KNOWN)
    assert len(shipped) > 30 and err.getvalue() == "", err.getvalue()
    # no shipped line lets a field (comm= above all) do the work of a type
    assert all(e["source"] and e["target"] for e in shipped if e["fields"]), shipped
    assert all(e["class"] and e["perms"] for e in shipped), shipped
    # dhcpc_hook_t: the denials seen, not every denial of the domain
    hook = [e for e in shipped if e["source"] == "dhcpc_hook_t"]
    assert hook and all(e["target"] for e in hook), hook
    probe = avc(2100, "write", "dhcpc_hook_t", "shadow_t", "file", "", ctx("dhcpc_hook_t"))
    res = why.run([probe], FakeFiles(), FakePolicy([]), out=io.StringIO(), known=shipped)
    assert "known" not in res[0], res

# another source, target, class, permission or program is not the reviewed denial
jit = ["rabbitmq_t", "rabbitmq_t", "process", "execmem", "beam.smp"]
for n, other in ((None, None), *enumerate(("a_t", "b_t", "file", "execstack", "bash"))):
    s, t, c, perm, comm = [other if i == n else x for i, x in enumerate(jit)]
    one = {"scontext": ctx(s), "tcontext": ctx(t), "tclass": c, "perms": [perm], "comms": [comm]}
    assert (why.known_reason(one, known) == "the JIT probes") == (n is None), one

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
res = why.run(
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
assert (
    "  last at 2025-12-1" in text and "known and harmless, nothing to do: the JIT probes" in text
), text
# in two lines each, above what somebody has to look at, wherever they were logged
out = io.StringIO()
why.run(lines[::-1], FakeFiles(), FakePolicy([]), out=out, known=known)
parts = out.getvalue().split("\n\n")
assert ["known and harmless" in x for x in parts[:4]] == [True, True, False, False], parts
assert [x.count("\n") for x in parts[:2]] == [1, 1], parts
assert "stopgap" not in res[0] and "instead" in res[3], res
assert "=> allowed now" in text, text
assert text.rstrip().split("\n")[-1] == (
    "4 kinds of denial: 2 known and harmless, 1 allowed now, 1 unresolved"
), text
# the same pair from another program as well is not the reviewed one
mixed = [
    lines[0],
    avc(2001, "execmem", "rabbitmq_t", "rabbitmq_t", "process", "", ctx("rabbitmq_t")),
]
res = why.run(mixed, FakeFiles(), FakePolicy([]), out=io.StringIO(), known=known)
assert res[0]["comms"] == ["beam.smp", "bash"] and "known" not in res[0], res
assert why.summary([{"verdict": ["alias"]}, {"verdict": ["port"]}, {"verdict": ["policy"]}]) == (
    "3 kinds of denial: 1 fixable by alias, 1 by port, 1 unresolved"
)
assert why.summary([{"verdict": ["selinux-error"]}]) == "0 kinds of denial; 1 SELinux error"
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
    # (a report said "nothing pending" where no file was labelled)
    assert "not all files are labelled yet" in why.report([], head), head
    put("var/lib/selinux/.relabelled", "")
    head = why.status(root)
    assert not any("relabel" in x for x in head), head
    put("var/lib/selinux/autorelabel", "")
    assert any("the next boot does it" in x for x in why.status(root)), why.status(root)
    os.unlink(os.path.join(root, "var/lib/selinux/autorelabel"))
    assert "audit log: read (this boot)" in head, head
    assert (
        "boolean a is on, the configuration says off;"
        " to keep it: security.selinux.booleans.a = true;" in head
    ), head
    assert any(x.startswith("boolean c is off") and "c = false;" in x for x in head), head
    assert not any(x.startswith("boolean b ") for x in head), head
    assert all(x.isprintable() for x in head) and any("d\\x1b" in x for x in head), head
    put("sys/fs/selinux/enforce", "0")
    put("var/lib/selinux/relabel-pending", "")
    put("var/lib/selinux/relabel-gave-up", "")
    head = why.status(root)
    assert head[0] == (
        "SELinux: permissive (the configuration says enforcing;"
        ' to keep it: security.selinux.mode = "permissive";)'
    ), head
    assert any(x.startswith("relabel: pending") for x in head), head
    assert any(x.startswith("relabel: failed") for x in head), head
    assert not any("relabel-failures" in x for x in head), head
    put("var/lib/selinux/relabel-failures", "/srv/x\n")
    head = why.status(root)
    assert (
        "relabel: could not label some files (listed in /var/lib/selinux/relabel-failures);"
        " they show up as denials. Once they are fixed, a full relabel clears the list:"
        " sudo touch /var/lib/selinux/autorelabel and reboot" in head
    ), head
print("ok   status header: mode, relabel, booleans that differ, with the Nix line")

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
            for i in range(3)
        ]
        res = why.run(gone, files, FakePolicy([]), as_json=True, out=io.StringIO())
        notes = [r["path_note"] for r in res]
        # the first search reads up to the limit; the rest read nothing more
        assert files._searched <= 100 + 31, files._searched
        assert all("not searched to the end" in n for n in notes), notes
    finally:
        why.SEARCH_LIMIT = limit
print("ok   the search for gone files reads at most SEARCH_LIMIT entries a run")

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


def keeps(domain, t, cond=None):  # may keep data in files of type t
    return [(domain, t, "file", p, cond) for p in ("create", "open", "write")]


web = FakePolicy(
    [
        ("httpd_t", "http_port_t", "tcp_socket", "name_bind", None),
        ("httpd_t", "unreserved_port_t", "udp_socket", "name_bind", None),
        *keeps("httpd_t", "httpd_var_lib_t"),
        *keeps("httpd_t", "httpd_var_run_t"),
        *keeps("httpd_t", "var_t"),
        *keeps("httpd_t", "httpd_log_t"),
        *keeps("httpd_t", "tmp_t"),
        # only a file it was handed, open: no place for its data
        ("nsswitch_domain", "user_cron_spool_t", "file", "write", None),
        # named_t: its own port, and any for the queries it sends
        ("named_t", "dns_port_t", "tcp_socket", "name_bind", None),
        ("named_t", "dns_port_t", "udp_socket", "name_bind", None),
        ("named_t", "port_type", "udp_socket", "name_bind", None),
        # what these give needs a network with labels
        ("named_t", "httpd_t", "peer", "recv", (["httpd_can_network_connect"], lambda b: b)),
        ("named_t", "httpd_t", "tcp_socket", "recvfrom", (["nis_enabled"], lambda b: b)),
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
        *keeps("httpd_t", "httpd_sys_rw_content_t", (["httpd_unified"], lambda b: b)),
    ],
    booleans={
        "httpd_read_user_content": False,
        "httpd_can_network_connect": False,
        "nis_enabled": False,
        "httpd_unified": True,
    },
    attrs={
        "nsswitch_domain": {"httpd_t", "sshd_t", "init_t"},
        "port_type": {"http_port_t", "unreserved_port_t", "ldap_port_t", "name_port_t"}
        | {"dns_port_t"},
        "unconfined_domain_type": {"unconfined_service_t", "unconfined_t"},
    },
    ports=("http_port_t", "unreserved_port_t", "ldap_port_t", "name_port_t", "dns_port_t"),
    portcons=[
        ("http_port_t", "tcp", 80, 80),
        ("http_port_t", "tcp", 443, 443),
        ("http_port_t", "tcp", 8008, 8009),
        ("unreserved_port_t", "udp", 1024, 32767),
        ("ldap_port_t", "tcp", 389, 389),
    ],
)
web_files = FakeFiles(
    contexts=[
        ("/var/lib/httpd(/.*)?", None, "httpd_var_lib_t"),
        ("/var/www/lib/httpd(/.*)?", None, "httpd_var_lib_t"),
        ("/var/log/httpd(/.*)?", None, "httpd_log_t"),
        ("/var(/.*)?", None, "var_t"),
        ("/etc/rt(/.*)?", None, "httpd_sys_rw_content_t"),
        ("/var/www/html(/.*)?", None, "httpd_sys_rw_content_t"),
        ("/run/httpd(/.*)?", None, "httpd_var_run_t"),
        ("/var/spool/at(/.*)?", None, "user_cron_spool_t"),
    ]
)
with tempfile.TemporaryDirectory() as root:
    fake_root(
        root,
        [("nginx.service", 41, "httpd_t"), ("nginx.service", 42, "httpd_t")]
        + [("nginx.service", 43, "httpd_php_t")],
        {
            "nginx.service": "httpd_t",
            "stopped.service": "httpd_t",
            "free.service": "unconfined_service_t",
            "named.service": "named_t",
            "phpfpm-example.org.service": "httpd_t",
            "worker@.service": "httpd_t",
        },
    )
    r = why.service("nginx", web, web_files, root)
    text = why.render_service(r)
    want = [
        "nginx.service: runs as httpd_t (pid 41); others of its processes as httpd_php_t",
        "http_port_t: tcp 80, tcp 443, tcp 8008-8009",
        "unreserved_port_t: udp 1024-32767 (ports no service has)",
        "=> another port for it: security.selinux.ports ="
        ' [ { port = <port>; type = "http_port_t"; } ];',
        "httpd_var_lib_t: /var/lib/httpd",
        "httpd_log_t: /var/log/httpd",
        "httpd_sys_rw_content_t: /var/www/html",
        # (data, not its shorter /run/httpd or /etc/rt)
        'its data: security.selinux.pathAliases."<dir>" = "/var/www/html";',
        "security.selinux.booleans.httpd_can_network_connect = true;",
        "security.selinux.booleans.httpd_read_user_content = true;",
        "security.selinux.booleans.nis_enabled = true;"
        " (broad: the rule is for nsswitch_domain, 3 domains)",
    ]
    missing = [w for w in want if w not in text]
    assert not missing, f"{text}\nmissing {missing}"
    # generic types (var_t) and types with no directory (tmp_t) are not listed;
    # a boolean already on widens nothing; the domain's own booleans first
    assert "var_t:" not in text.replace("lib_t:", "") and "tmp_t" not in text, text
    assert "httpd_unified" not in text and "/var/spool/at" not in text, text
    assert text.index("httpd_read_user_content") < text.index("nis_enabled"), text
    assert [p["type"] for p in r["ports"]] == ["http_port_t", "unreserved_port_t"], r["ports"]
    assert "ldap_port_t" not in [p["type"] for p in r["ports"]], r

    r = why.service("stopped.service", web, web_files, root)
    assert r["domain"] == "httpd_t" and r["how"] == "not running; the build predicts httpd_t", r
    # a dot in the name, and an instance the build knows only the template of
    for name in "phpfpm-example.org", "worker@7":
        assert why.service(name, web, web_files, root)["domain"] == "httpd_t", name
    text = why.render_service(why.service("named", web, web_files, root))
    assert "=> another port for it: security.selinux.ports =" in text, text
    assert 'port = <port>; type = "dns_port_t"' in text, text
    assert "sets it):\n    none" in text and "pathAliases" not in text, text
    r = why.service("gone", web, web_files, root)
    assert r["domain"] is None and "ports" not in r, r
    assert "does not list it" in why.render_service(r), r
    r = why.service("free", web, web_files, root)
    assert "not confined" in r["note"] and "ports" not in r, r
    r = why.service("x\x1b[2J", web, web_files, root)
    assert "\x1b" not in why.render_service(r) and "x\\x1b[2J" in why.render_service(r), r
print("ok   --service: domain from the process or the prediction, ports, files, booleans")

# --- --report: a block for the issue, without private paths and names -----------

with tempfile.TemporaryDirectory() as root:

    def put(path, text):
        p = os.path.join(root, path)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(text)

    put("run/current-system/nixos-version", "bobs-new-disk-26.11.20261220.1fbe61b\n")
    put("etc/os-release", 'NAME=NixOS\nBUILD_ID="26.11.20261220.1fbe61b"\nID=nixos\n')
    put("run/current-system/selinux/policy-version", "2026-12-17\n")
    head = why.facts(root)
    assert head == [
        "nixos-selinux: (the revision of the nixos-selinux input in your flake.lock)",
        "NixOS: 26.11.20261220.1fbe61b",
        "policy: Fedora's of 2026-12-17",
    ], head
    assert why.facts(os.path.join(root, "none"))[1] == "NixOS: unknown"
    put("proc/sys/kernel/hostname", "bobs-laptop\n")
    put(
        "etc/passwd",
        "root:x:0:0::/root:/x\nbob:x:1000:100::/home/bob:/x\nnixbld1:x:30001:30000:::\n",
    )
    names = why.own_names(root)
    assert names == {"bobs-laptop", "bob"}, names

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
results = why.analyse(leak, leak_files, leak_policy)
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
    "may not read the file <path>",
    "sudo restorecon -v <path>",
    "invalid_context=staff_u:sysadm_r:sysadm_t:s0",
    "hostname=<left out>",
    "acct=<left out>",
    "1 kind of denial: 1 fixable by relabel; 1 SELinux error",
    "--include-paths keeps the paths",
):
    assert w in text, f"{w} not in\n{text}"
# nor in the advice of the other kinds, which names the file or its directory
bob = "/tank/bob's data"
gone = [
    avc(1710 + n, "read", "httpd_t", "tmp_t", "file", f'name="bob{n}" ino={n}') for n in range(5)
]
for source, perm, target, kind in (
    ("container_t", "read", "default_t", "volume"),
    ("init_t", "execute", "default_t", "start"),
    ("mysqld_t", "read", "default_t", "path"),
    ("httpd_t", "read", "var_t", "alias"),
):
    for tclass, path in ("file", f"{bob}/bob.db"), ("dir", bob):
        if kind == "start" and tclass == "dir":
            continue
        shape = why.analyse(
            [avc(1705, perm, source, target, tclass, f'path="{path}" ino=9')],
            FakeFiles(
                {path: (9, target, target)},
                contexts=[("/var/www(/.*)?", None, "httpd_sys_content_t")],
            ),
            FakePolicy(
                [("httpd_t", "httpd_sys_content_t", c, "read", None) for c in ("file", "dir")]
            ),
        )
        assert shape[0]["verdict"] == [kind], shape
        text = why.report(shape, head)
        assert "bob" not in text and "tank" not in text, text
        assert "bob" in why.report(shape, head, include_paths=True), shape
# nor in a store path, the names of programs, or a record as ausearch -i or a
# terminal gives it (no quotes; no 0x1d byte before the names auditd adds)
build = "/nix/store/" + "0" * 32
system = f"{build}-nixos-system-bobs-laptop-26.11/activate"
odd = [
    avc(1720, "execute", "httpd_t", "nix_store_t", "file", f'path="{system}" ino=5'),
    avc(1721, "read", "httpd_t", "tmp_t", "fifo_file", "").replace('"bash"', '"bob-backup"'),
    "type=USER_AVC msg=audit(1765530000.100:1722): pid=1 msg='avc:  denied  { send_msg } for "
    f" scontext={ctx('staff_t')} tcontext={ctx('init_t')} tclass=dbus permissive=0"
    ' exe="/tank/plans/tool"\'',
    "type=USER_SELINUX_ERR msg=audit(12/22/2026 10:00:00.100:1723) : pid=7 auid=bob msg='op=x"
    " invalid_context=staff_u:sysadm_r:sysadm_t:s0 exe=/tank/my secret plans acct=bob res=failed'"
    'UID="root" AUID="bob"',
    "type=USER_SELINUX_ERR msg=audit(1765530000.100:1724): pid=7 msg='op=y"
    ' cmdline="tool -I/tank/plans secret" res=failed\'',
]
shape = why.analyse(odd, FakeFiles({system: (5, "nix_store_t", None)}), FakePolicy([]))
text = why.report(shape, head, names=names)
for bad in ("bob", "tank", "plans", "secret"):
    assert bad not in text, f"{bad} in\n{text}"
for w in (f"{build}-nixos-system-<name>-26.11/activate", "<name>-backup (httpd_t)", "op=x inv"):
    assert w in text, f"{w} not in\n{text}"
assert "bobs-laptop" in why.report(shape, head, include_paths=True, names=names)
text = why.report(why.analyse(gone, FakeFiles(), FakePolicy([])), head)
assert "refused 5x" in text and "bob" not in text, text
text = why.report(results, head, include_paths=True)
assert SECRET in text and "check them before you post" in text, text
assert lines[2].endswith("text") and text.splitlines()[-3] == text.splitlines()[2][:-4], text
assert why.report([], ["SELinux: permissive"]).count("no denials") == 1
# a line with backticks (a hostile file name with --include-paths) cannot close the fence
long = why.report([], ["x ```` y"]).splitlines()
assert long[2] == "`````text" and long[-3] == "`````", long
# a store path stays, but for the names of the host and people
store = why.redact({"verdict": ["relabel"], "path": "/nix/store/abc-x/bin/y", "name": "y"})
assert store["path"] == "/nix/store/abc-x/bin/y" and store["name"] == "<name>", store
assert why.redact({"verdict": [], "comms": ["kworker/0:1"]})["comms"] == ["kworker/0:1"]
print("ok   --report: versions, status, denials in a fence nothing closes, no private paths")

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

# no policy to read (none loaded before the first boot with SELinux, or a wrong
# --policy): a sentence, not a traceback
with tempfile.TemporaryDirectory() as tmp:
    for error in (
        "FileNotFoundError(2, 'No such file', '/p')",
        "SyntaxError('Invalid policy: /p')",
    ):
        with open(os.path.join(tmp, "setools.py"), "w") as f:
            f.write(f"def SELinuxPolicy(path=None):\n    raise {error}\n")
        for given in (["--policy", "/p"], []):
            r = subprocess.run(
                [sys.executable, "-I", sys.argv[1], "--setools", tmp, *given, os.devnull],
                capture_output=True,
                text=True,
            )
            assert r.returncode == 1 and "Traceback" not in r.stderr, r.stderr
            assert "selinux-why: cannot read the policy" in r.stderr and "/p" in r.stderr, r.stderr
            assert ("SELinux is not running" in r.stderr) == (not given), r.stderr
print("ok   no policy to read: a sentence")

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
        for n in ("a", "c", "l", "bad\udcff"):
            open(os.path.join(tmp, n), "w").close()
        files = why.Files(LIBSELINUX, file_contexts=fc)
        got = [files.expected(os.path.join(tmp, n)) for n in ("a", "c", "l", "gone", "bad\udcff")]
        assert got == [*map(ctx, ("var_t", "user_home_t", "tmp_t")), None, ctx("var_t")], got
        assert files.customizable("httpd_user_content_t") and not files.customizable("var_t")
    print("ok   the file contexts' label: restorecon's lookup, .local and customizable_types")
else:
    print("skip the real file contexts lookup: LIBSELINUX is not set (it is in the dev shell)")
