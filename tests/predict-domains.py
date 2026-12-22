"""What tools/predict-domains.py says of units, programs and labels whose answer
is known, with a small policy of the test's own (no setools, no libselinux):
python3 -I tests/predict-domains.py tools   (just test-applier)

Every case is a directory of units; the test knows the domain each service
enters and what the tool must warn of, nothing more and nothing less."""

import contextlib
import importlib.util
import io
import json
import os
import re
import shutil
import stat
import sys
import tempfile
import types

TOOLS = os.path.abspath(sys.argv[1])
CTX = "system_u:object_r:{}:s0"


def check(name, ok, detail=""):
    if not ok:
        print(f"FAIL {name}\n{detail}")
        sys.exit(1)
    print(f"ok   {name}")


def load(name):
    spec = importlib.util.spec_from_file_location(
        name.replace("-", "_"), os.path.join(TOOLS, f"{name}.py")
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# -- the policy ----------------------------------------------------------------

# program type -> domain, entered from systemd and from an init script
DAEMONS = {
    "quota_exec_t": "quota_t",  # not from an init script
    "shorewall_exec_t": "shorewall_t",  # only from an init script
    "redis_exec_t": "redis_t",
    "httpd_exec_t": "httpd_t",
    "ssh_keygen_exec_t": "ssh_keygen_t",
    "tomcat_exec_t": "tomcat_t",
    "ntpd_exec_t": "ntpd_t",
    "rabbitmq_exec_t": "rabbitmq_t",
    "picky_exec_t": "picky_t",  # may not run a shell
    "stuck_exec_t": "stuck_t",  # nobody may enter it
    "noentry_exec_t": "noentry_t",  # its program is no entrypoint
    "bin_t": "unconfined_service_t",
    "shell_exec_t": "initrc_t",
}
TRANSITIONS = [
    (source, target, domain)
    for target, domain in DAEMONS.items()
    for source in ("init_t", "initrc_t")
    if (source, target)
    not in (
        ("initrc_t", "quota_exec_t"),
        ("init_t", "shorewall_exec_t"),
        ("initrc_t", "bin_t"),
        ("initrc_t", "shell_exec_t"),
    )
] + [("staff_t", "httpd_exec_t", "httpd_t")]
ATTRIBUTES = {t: ["exec_type"] for t in DAEMONS}
ATTRIBUTES |= {"odd_exec_t": ["exec_type"], "cond_t": ["exec_type"], "stay_exec_t": ["exec_type"]}
ATTRIBUTES |= {d: ["daemon"] for d in DAEMONS.values() if d != "picky_t"}
ALLOW = [
    # source, target, class, permissions, on (False: under a boolean that is off)
    ("init_t", "exec_type", "file", "execute", True),
    ("initrc_t", "exec_type", "file", "execute", True),
    ("init_t", "stay_exec_t", "file", "execute_no_trans", True),
    ("init_t", "shorewall_exec_t", "file", "execute_no_trans", True),
    ("initrc_t", "quota_exec_t", "file", "execute_no_trans", True),
    ("initrc_t", "bin_t", "file", "execute_no_trans", True),
    ("initrc_t", "shell_exec_t", "file", "execute_no_trans", True),
    ("unconfined_service_t", "exec_type", "file", "execute execute_no_trans", True),
    ("daemon", "shell_exec_t", "file", "execute", True),
    ("daemon", "bin_t", "file", "execute execute_no_trans", True),
    ("staff_t", "exec_type", "file", "execute execute_no_trans", True),
    ("staff_t", "bin_t", "file", "entrypoint", True),
    ("init_t", "staff_t", "process", "transition", True),
    ("init_t", "sulky_t", "process", "transition", True),
    ("init_t", "unconfined_t", "process", "transition", True),
    ("unconfined_t", "bin_t", "file", "entrypoint", True),
    ("init_t", "cond_t", "file", "execute_no_trans", False),
    ("redis_t", "redis_var_lib_t", "dir", "write add_name search", True),
    ("redis_t", "redis_conf_t", "dir", "search", True),
    ("httpd_t", "var_log_t", "dir", "write add_name", True),
    ("redis_t", "var_log_t", "dir", "write", True),  # but not add_name
    ("redis_t", "default_t", "dir", "add_name", True),  # but not write
    ("redis_t", "var_run_t", "dir", "write add_name", False),
    ("redis_t", "var_t", "file", "write add_name", True),  # not of the class dir
]
for _type, _domain in DAEMONS.items():
    if _domain != "noentry_t":
        ALLOW.append((_domain, _type, "file", "entrypoint", True))
    if _domain != "stuck_t":
        ALLOW += [(s, _domain, "process", "transition", True) for s in ("init_t", "initrc_t")]


class Type(str):
    def expand(self):
        return [self]

    def attributes(self):
        return ATTRIBUTES.get(str(self), [])


class Rule(types.SimpleNamespace):
    def enabled(self):
        return self.on


class FakePolicy:
    def __init__(self, _path):
        pass

    def lookup_type(self, name):
        assert name in ATTRIBUTES or name.endswith("_t"), name
        if name == "nosuch_t":
            raise ValueError(name)  # (setools.exception.InvalidType)
        return Type(name)

    def lookup_typeattr(self, name):
        assert name == "unconfined_domain_type", name
        return types.SimpleNamespace(expand=lambda: [Type("unconfined_service_t"), Type("httpd_t")])

    def terules(self):
        for s, t, c, perms, on in ALLOW:
            yield Rule(
                ruletype="allow", source=s, target=t, tclass=c, perms=set(perms.split()), on=on
            )
        # what another kind of rule says is no permission
        yield Rule(
            ruletype="dontaudit",
            source="init_t",
            target="secret_t",
            tclass="file",
            perms={"execute", "execute_no_trans"},
            on=True,
        )
        for s, t, d in TRANSITIONS:
            yield Rule(
                ruletype="type_transition",
                source=Type(s),
                target=Type(t),
                tclass="process",
                default=d,
                on=True,
            )
        # that of a file it creates is no domain
        yield Rule(
            ruletype="type_transition",
            source=Type("init_t"),
            target=Type(TRANSITIONS[0][1]),
            tclass="file",
            default="secret_t",
            on=True,
        )


sys.modules["setools"] = types.SimpleNamespace(
    SELinuxPolicy=FakePolicy,
    TERuletype=types.SimpleNamespace(allow="allow", type_transition="type_transition"),
)

# what the policy's file contexts say of a path, the last match wins
FILE_CONTEXTS = [
    (r"/srv/.*", "var_t"),
    (r"/usr/local/bin/.*", "bin_t"),
    (r"/usr/s?bin/.*", "bin_t"),
    (r"/usr/bin/bash", "shell_exec_t"),
    (r"/usr/sbin/nginx", "httpd_exec_t"),
    (r"/usr/bin/redis-server", "redis_exec_t"),
    (r"/usr/libexec/ntpd", "ntpd_exec_t"),
    (r"/usr/libexec/apache-tomcat/server", "tomcat_exec_t"),
    (r"/usr/lib/rabbitmq/server", "rabbitmq_exec_t"),
    (r"/var/lib/.*", "var_lib_t"),
    (r"/var/cache/.*", "var_t"),
    (r"/var/cache/lab|/tank/.*", "default_t"),
    (r"/var/log/.*", "var_log_t"),
    (r"/run/.*", "var_run_t"),
    (r"/run/wrappers/.*", None),
    (r"/var/(lib|cache)/redis", "redis_var_lib_t"),
    (r"/(run|var/log)/redis", "redis_var_lib_t"),
    (r"/var/lib/(holds/)?redis-conf", "redis_conf_t"),
    (r"/var/lib/none", None),
]


class FakeLabeler:
    def __init__(self, *_):
        pass

    def lookup(self, path, mode):
        # (a directory's context is not that of a file of the same name)
        assert stat.S_ISDIR(mode) == path.startswith(
            ("/var/", "/run/", "/tank/", "/mnt/")
        ) or path.startswith("/run/wrappers")
        found = [t for pattern, t in FILE_CONTEXTS if re.fullmatch(pattern, path)]
        return CTX.format(found[-1]) if found and found[-1] else None


pd = load("predict-domains")
lm = pd.selinux_lib

tmp = tempfile.TemporaryDirectory()
top = os.path.realpath(tmp.name)
S = os.path.join(top, "store")
MANIFEST = {}
pd.STORE = S
pd.STORE_REF = re.compile(pd.STORE_REF.pattern.replace("/nix/store", re.escape(S)))
pd.selinux_lib = types.SimpleNamespace(
    read_manifest=lambda m: lm.read_manifest(m, S),
    FileContexts=FakeLabeler,
    pname=lm.pname,
    store_top=lm.store_top,
)


# -- the store -----------------------------------------------------------------


def put(number, rel, text="\x7fELF", label=None, mode=0o755):
    """A store file; `number` is its path's hash (the order of the paths)"""
    path = os.path.join(S, f"{number:032d}-{rel}")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, mode)
    if label:
        MANIFEST[path] = CTX.format(label)
    return path


def link(number, rel, target):
    path = os.path.join(S, f"{number:032d}-{rel}")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    os.symlink(target, path)
    return path


BASH = put(1, "bash-5.3/bin/bash", label="shell_exec_t")
REDIS = put(10, "redis-8.2.1/bin/redis-server", label="redis_exec_t")
NGINX = put(20, "nginx-1.28/bin/nginx", label="httpd_exec_t")
# (a program, not a script: what it names is not what it runs)
SLEEP = put(30, "coreutils-9.8/bin/sleep", f"\x7fELF /bin/sleep\n{REDIS}\n")
KEYGEN = put(40, "openssh-10.2/bin/ssh-keygen", label="ssh_keygen_exec_t")
SECRET = put(50, "secret/bin/secret", label="secret_t")
QUOTA = put(51, "quota/bin/quotad", label="quota_exec_t")
SW = os.path.join(S, f"{60:032d}-system-path")
link(60, "system-path/bin/sh", BASH)
link(60, "system-path/bin/redis-server", REDIS)
SEARCH = os.path.dirname(link(61, "systemd/bin/web", NGINX))
_count = iter(range(100, 1000))


def script(body, label="shell_exec_t", shell=None, name="unit-script"):
    """A unit's script; without a label of its own it is a program like any"""
    return put(next(_count), f"{name}/bin/start", f"#!{shell or BASH} -e\n{body}\n", label=label)


# -- one system per case -------------------------------------------------------


GATE = {}  # main()'s exit status, what it printed, and the files next to the report


def predict(units, args=()):
    """({service: [domain, type, program]}, {service: JSON}, [warnings])"""
    with tempfile.TemporaryDirectory(dir=top) as d:
        for name, text in units.items():
            path = os.path.join(d, "units", name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            if isinstance(text, tuple):
                os.symlink(text[0], path)
            else:
                with open(path, "w") as f:
                    f.write(text)
        manifest = os.path.join(d, "manifest.tsv")
        with open(manifest, "w") as f:
            f.writelines(lm.manifest_line(c, p, S) for p, c in MANIFEST.items())
        contexts = os.path.join(d, "contexts")
        os.makedirs(os.path.join(contexts, "users"))
        with open(os.path.join(contexts, "users", "unconfined_u"), "w") as f:
            f.write("system_r:init_t:s0 unconfined_r:unconfined_t:s0\n")
        with open(os.path.join(contexts, "users", "staff_u"), "w") as f:
            f.write(
                "# system_r:init_t:s0 wrong_r:commented_t:s0\n"
                "system_r:sshd_t:s0 wrong_r:other_t:s0\n"
                "system_r:init_t:s0\n"
                "system_r:init_t:s0\tstaff_r:staff_t:s0 staff_r:second_t:s0\n"
                "system_r:init_t:s0 wrong_r:later_t:s0\n"
            )
        with open(os.path.join(contexts, "default_contexts"), "w") as f:
            f.write("system_r:crond_t:s0 x_r:x_t:s0\nsystem_r:init_t:s0 sulky_r:sulky_t:s0\n")
        report, out = os.path.join(d, "report.txt"), os.path.join(d, "report.json")
        pd.SEARCH.clear()
        sys.argv = [
            "predict-domains",
            "--policy=fake",
            f"--manifest={manifest}",
            "--default-type=bin_t",
            f"--units={d}/units",
            f"--sw={SW}",
            f"--search={SEARCH}",
            "--libselinux=fake",
            "--file-contexts=fake",
            f"--user-contexts={contexts}/users",
            f"--report={report}",
            f"--json={out}",
            *args,
        ]
        said, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(said), contextlib.redirect_stderr(err):
            GATE["status"] = pd.main()
        GATE["said"] = said.getvalue() + err.getvalue()
        for name in ("problems", "unconfined"):
            with open(os.path.join(d, name)) as f:
                GATE[name] = f.read().splitlines()
        with open(report) as f:
            head, _, rows = f.read().partition("\n\n")
        with open(out) as f:
            full = json.load(f)
        table = {r[0]: r[1:] for r in (line.split("\t") for line in rows.splitlines())}
        return table, full, [w for w in head.splitlines() if not w.startswith("#")]


def case(title, units, want, warnings=(), args=()):
    """`want`: the domain of every service in the report; `warnings`: a piece
    of each warning, in the order of the report"""
    table, full, got = predict(units, args)
    domains = {name: row[0] for name, row in table.items()}
    ok = (
        domains == want
        and {n: r["domain"] for n, r in full.items()} == want
        and len(got) == len(warnings)
        and all(w in g for w, g in zip(warnings, got, strict=True))
    )
    check(title, ok, f"domains {domains}\nwarnings " + "\n".join(got))
    return table, full


def service(*lines):
    return "[Service]\n" + "".join(f"{line}\n" for line in lines)


def start(command, *more):
    return service(f"ExecStart={command}", *more)


UNCONFINED = "unconfined_service_t"

# -- which program a unit runs, and its domain ---------------------------------

table, full = case(
    "a daemon's label decides, and one without a policy is unconfined",
    {
        "a.service": start(f"{REDIS} --port 1"),
        "b.service": start(f"{SLEEP} inf"),
        "c.service": start("/run/current-system/sw/bin/redis-server"),
        "d.service": start("/bin/redis-server"),
        "e.service": start("/usr/bin/redis-server"),
        "f.service": start("redis-server"),  # found in the system path
        "g.service": start("web"),  # found where systemd searches
        "h.socket": "[Socket]\nListenStream=1\n",
        "aa.service": service("ExecStop=" + REDIS),
    },
    {
        **dict.fromkeys(("a.service", "c.service", "d.service"), "redis_t"),
        **dict.fromkeys(("e.service", "f.service"), "redis_t"),
        "b.service": "unconfined_service_t",
        "g.service": "httpd_t",
    },
)
check("the report names type and program", table["f.service"] == ["redis_t", "redis_exec_t", REDIS])
case(
    "ExecStart= as systemd reads it: spaces, prefixes, quotes, the first command",
    {
        "a.service": f"[Service]\n  ExecStart = @{REDIS} redis\n",
        "b.service": start(f"-{REDIS}"),
        "c.service": start(f":{REDIS}"),
        "d.service": start(f"+{REDIS}"),
        "e.service": start(f"!!{REDIS}"),
        "f.service": start(f'"{REDIS}" "x"'),
        "g.service": start(f"'{REDIS}'"),
        "h.service": start(REDIS, f"ExecStart={NGINX}"),
        "i.service": start(NGINX, "ExecStart=", f"ExecStart={REDIS}"),
        "j.service": start(REDIS, f"# ExecStart={NGINX}"),
    },
    {f"{c}.service": "redis_t" for c in "abcdefghij"},
)
case(
    "drop-ins apply in order, by their file name; an alias has those of its unit",
    {
        "a.service": start(SLEEP),
        "a.service.d/10-first.conf": service("ExecStart=", f"ExecStart={NGINX}"),
        "a.service.d/20-last.conf": service("ExecStart=", f"ExecStart={REDIS}"),
        "a.service.d/30-not.conf.bak": service("ExecStart=", f"ExecStart={NGINX}"),
        "b.service": ("a.service",),
        "c.service": ("/dev/null",),  # masked
        "c.service.d/x.conf": start(REDIS),
        "d.service": ("nowhere",),
        # a link to a file of another name is no alias
        "e.service": (put(72, "unit-file", start(REDIS)),),
    },
    {"a.service": "redis_t", "b.service": "redis_t", "e.service": "redis_t"},
)

# -- scripts -------------------------------------------------------------------

PATH = f'  Environment = "PATH={S}/none:{os.path.dirname(REDIS)}"'
OTHER = os.path.dirname(put(70, "other/bin/redis-server", label="httpd_exec_t"))
case(
    "a script's daemon is found: by path, by name, behind words of the shell",
    {
        "a.service": start(script(f"exec {REDIS} --x")),
        "b.service": start(script("A=b exec redis-server --x"), PATH),
        "c.service": start(script("if true; then\n  A=b B= redis-server --x\nfi"), PATH),
        "d.service": start(script("redis-server"), f"Environment=PATH={os.path.dirname(REDIS)}"),
        "e.service": start(script("redis-server"), PATH, PATH.replace("none", OTHER[len(S) + 1 :])),
        # not run: arguments, a comment, a directory of the store
        "f.service": start(
            script(
                "sleep redis-server\n# redis-server\necho redis-server is up\ntest redis-server\n"
                f"cd redis-server\nexport redis-server\ncd {os.path.dirname(REDIS)}"
            ),
            PATH,
        ),
        "g.service": start(script(f"exec {SLEEP} inf")),
        # one level: what a script's script runs is not followed
        "h.service": start(script(f"exec {script(f'exec {REDIS}')}")),
        # found, but no program
        "i.service": start(script(f"cat {put(71, 'x/redis.conf', 'x', 'redis_exec_t', 0o644)}")),
        # by the name of a link
        "j.service": start(script(f"exec {SW}/bin/redis-server")),
        "k.service": start(script(f"exec {put(73, 'odd=1.0/bin/redis@1', label='redis_exec_t')}")),
        # what it may not run is a guess, no finding
        "l.service": start(script(f"{SECRET} || true")),
        # words that a command may follow
        **{
            f"word{i}.service": start(script(f"{word} redis-server --x"), PATH)
            for i, word in enumerate("if then else elif while until do exec eval ! { (".split())
        },
    },
    {
        **{f"{c}.service": "redis_t" for c in "abcdjk"},
        "e.service": "httpd_t",
        **{f"{c}.service": "initrc_t" for c in "fghil"},
        **{f"word{i}.service": "redis_t" for i in range(12)},
    },
)
case(
    "the daemon is the last program a script runs, wherever the store has it",
    {
        "a.service": start(script(f"{KEYGEN} -A\nexec {REDIS}")),
        "b.service": start(
            script("ssh-keygen -A\nexec redis-server"),
            "Environment=PATH=" + ":".join(map(os.path.dirname, (KEYGEN, REDIS))),
        ),
        "c.service": start(script(f"{REDIS} --version\n{KEYGEN} -A\nexec {REDIS}")),
        "d.service": start(script(f"{NGINX} -t\nexec {KEYGEN}")),
        # (its last program with a domain of its own)
        "e.service": start(script(f"{REDIS} &\nexec {SLEEP} inf")),
    },
    {
        **{f"{c}.service": "redis_t" for c in "abce"},
        "d.service": "ssh_keygen_t",
    },
)
case(
    "UNCONFINED: a script without the shell's label runs a daemon of the policy",
    {
        "a.service": start(script(f"exec {REDIS}", label=None)),
        "b.service": start(script(f"exec {SLEEP}", label=None)),
        "c.service": start(script(f"exec {REDIS}", label=None)),
        # entered from an init script only, or from systemd only
        "e.service": start(put(52, "shorewall/bin/x", label="shorewall_exec_t")),
        "f.service": start(script(f"exec {QUOTA}")),
        "g.service": start(QUOTA),
        # one of several daemons
        "h.service": start(script(f"{KEYGEN} -A\nexec {QUOTA}")),
        # said once, though the script has the daemon's name too
        "i.service": start(put(53, "x/bin/redis-server", f"#!{BASH}\nexec {REDIS}")),
        "d@.service": start(script(f"exec {REDIS}", label=None)),
        "d@x.service": ("d@.service",),
    },
    {
        **dict.fromkeys(("a.service", "b.service", "c.service", "d@x.service"), UNCONFINED),
        "e.service": "init_t",
        "f.service": "initrc_t",
        "g.service": "quota_t",
        "h.service": "ssh_keygen_t",
        "i.service": UNCONFINED,
    },
    [
        *(
            f"UNCONFINED {x}.service: runs unconfined ({runs}), though Fedora confines a program"
            f" that it names ({confined})"
            for x, runs, confined in (
                ("a", UNCONFINED, "redis_t"),
                ("e", "init_t", "shorewall_t"),
                ("f", "initrc_t", "quota_t"),
                ("h", "initrc_t", "quota_t"),
                ("i", UNCONFINED, "redis_t"),
            )
        ),
    ],
    ["--ignore=c.service", "--ignore=d@.service"],
)

# -- what the policy refuses ---------------------------------------------------

STUCK = put(80, "b/stuck", label="stuck_exec_t")
PICKY = script("", label="picky_exec_t")
case(
    "DENIED: every step the kernel would refuse, and only those",
    {
        "a.service": start(SECRET, "StateDirectory=other"),
        "b.service": start(STUCK),
        "c.service": start(put(81, "c/noentry", label="noentry_exec_t")),
        "d.service": start(put(82, "d/odd", label="odd_exec_t")),
        "e.service": start(PICKY),
        "f.service": start(script("", label="picky_exec_t", shell="/nowhere/sh")),
        # allowed only under a boolean that is off
        "g.service": start(put(83, "g/cond", label="cond_t")),
    },
    {
        "a.service": "init_t",
        "b.service": "stuck_t",
        "c.service": "noentry_t",
        "d.service": "init_t",
        "e.service": "picky_t",
        "f.service": "picky_t",
        "g.service": "init_t",
    },
    [
        # one line for one cause, with the way around it
        "DENIED a.service: init_t may not execute secret_t; have the unit's script start it:"
        ' script = "exec ${pkgs.<package>}/bin/secret ...";',
        "DENIED b.service: init_t may not transition to stuck_t",
        "DENIED c.service: noentry_exec_t is not an entrypoint of noentry_t",
        "DENIED d.service: init_t may not execute odd_exec_t without a transition",
        "DENIED e.service: picky_t may not execute its interpreter (shell_exec_t)",
        "DENIED g.service: init_t may not execute cond_t without a transition",
    ],
)
STEPS = "Condition StartPre StartPost Reload Stop StopPost".split()
NOT = "init_t may not execute secret_t"
XY = ("x.service", "y.service")
case(
    "DENIED: the other commands of a unit, each by its name",
    {
        **{
            f"{i}.service": start(REDIS, f"Exec{step} = {SECRET}", f"Exec{step}={SLEEP}")
            for i, step in enumerate(STEPS)
        },
        "x.service": start(REDIS, f"ExecStop={SECRET}", "ExecStop="),
        # (Type=oneshot: several, one after the other)
        "y.service": start(REDIS, f"ExecStart={SLEEP}", f"ExecStart={SECRET}"),
    },
    {**{f"{i}.service": "redis_t" for i in range(len(STEPS))}, **dict.fromkeys(XY, "redis_t")},
    [
        *(f"DENIED {i}.service: Exec{step}: {NOT}" for i, step in enumerate(STEPS)),
        f"DENIED y.service: ExecStart: {NOT}",
    ],
)

# -- a domain that is asked for ------------------------------------------------

ODD = put(90, "odd-nginx/share/odd/nginx")
HTTPD = "SELinuxContext={}system_u:system_r:httpd_t:s0"
case(
    "SELinuxContext= is the domain, if the program may be started in it",
    {
        "a.service": start(NGINX, HTTPD.format("")),
        "b.service": start(SLEEP, HTTPD.format("-")),
        "c.service": start(NGINX, HTTPD.format(""), f"ExecStartPre={SLEEP} a+b"),
        "d.service": start(NGINX, HTTPD.format(""), f"ExecStartPre=+{SLEEP} /"),
        "e.service": start(SLEEP, HTTPD.format("")),
        "e.service.d/x.conf": service("SELinuxContext="),
        "f.service": start(STUCK, " SELinuxContext = system_u:system_r:stuck_t:s0"),
        # (it runs in a domain: no advice on its program's name)
        "g.service": start(ODD, HTTPD.format("")),
        # (systemd gives a line with + no context)
        "h.service": start(f"+{SLEEP}", HTTPD.format("")),
        # a type the policy does not have: systemd starts it only with a -
        "i.service": start(SLEEP, "SELinuxContext=system_u:system_r:nosuch_t:s0"),
        "j.service": start(NGINX, "SELinuxContext=-system_u:system_r:nosuch_t:s0"),
    },
    {
        **{f"{c}.service": "httpd_t" for c in "abcdgj"},
        **{f"{c}.service": "unconfined_service_t" for c in "ehi"},
        "f.service": "stuck_t",
    },
    [
        "DENIED b.service: bin_t is not an entrypoint of httpd_t",
        "DENIED c.service: ExecStartPre: bin_t is not an entrypoint of httpd_t",
        "DENIED f.service: init_t may not transition to stuck_t",
        "DENIED g.service: bin_t is not an entrypoint of httpd_t",
        "DENIED i.service: SELinuxContext=: the policy has no type nosuch_t",
    ],
)
LOGIN = {
    "a.service": start(script(f"{REDIS}\nexec {NGINX}", label=None), "StateDirectory=x"),
    "b.service": start(SLEEP),
    "tomcat.service": start(SLEEP, "SELinuxContext=system_u:system_r:httpd_t:s0"),
    "d.service": start(SECRET),
    # (one that systemd goes on without is no reason to stop the build: lxcfs')
    "e.service": start(SLEEP, f"ExecStop=+{SECRET}", f"ExecStopPost=-{SECRET}"),
    "redis.service": start(ODD),  # an unconfined login
}
STAFF = [f"--login-unit={u}.service=staff_u" for u in ("a", "tomcat", "d", "e")]
_, full = case(
    "a unit that runs as a login has the login's domain, whatever it runs",
    LOGIN,
    {
        **dict.fromkeys(LOGIN, "staff_t"),
        "b.service": "sulky_t",
        "redis.service": "unconfined_t",
    },
    [
        "DENIED b.service: bin_t is not an entrypoint of sulky_t",  # (from default_contexts)
        "DENIED d.service: init_t may not execute secret_t",
        "DENIED d.service: secret_t is not an entrypoint of staff_t",
        "DENIED e.service: ExecStop: init_t may not execute secret_t",
        "DENIED e.service: ExecStop: secret_t is not an entrypoint of staff_t",
    ],
    [*STAFF, "--login-unit=b.service=user_u", "--login-unit=redis.service=unconfined_u"],
)
check("the report names the login", full["b.service"]["login"] == "user_u")
case(
    "a login that the policy has no context for",
    {"tomcat.service": start(SLEEP)},
    {"tomcat.service": "unconfined_service_t"},
    ["DENIED tomcat.service: the policy has no context for user_u from init_t"],
    ["--login-unit=tomcat.service=user_u", "--user-contexts=/nowhere/users"],
)

# -- unconfined, or not found: what the user must hear of ----------------------

case(
    "MISPLACED: a daemon the policy knows by the name of its program",
    {
        "a.service": start(ODD),
        "b.service": start(put(91, "x/bin/.redis-server-wrapped")),
        "c.service": start(put(92, "ntp-4.2/lib/ntpd")),
        "d.service": start(put(93, "apache-tomcat-11.0.2/server")),
        "e.service": start(put(94, "rabbitmq/server")),
        "f.service": start(link(95, "linked/bin/nginx", put(95, "linked/lib/server-8"))),
        # named like the shell, which is no daemon; like nothing
        "g.service": start(put(96, "x/bash")),
        "h.service": start(put(97, "x/xredis-server-wrapped")),
        # its script runs one: a tool, no daemon
        "i.service": start(script(f"exec {ODD}")),
        # its type starts no domain
        "j.service": start(put(98, "x/redis-server", label="stay_exec_t"), "StateDirectory=x"),
    },
    {
        **dict.fromkeys((f"{c}.service" for c in "abcdefgh"), UNCONFINED),
        "i.service": "initrc_t",
        "j.service": "init_t",
    },
    [
        "MISPLACED a.service: runs unconfined, though Fedora confines nginx (httpd_t): the policy"
        " does not know it where it is; suggested: security.selinux.fhsEquivalents ="
        ' [ { path = "${pkgs.<package>}/share/odd/nginx"; fhs = "/usr/sbin/nginx"; } ];',
        '/bin/.redis-server-wrapped"; fhs = "/usr/bin/redis-server"',
        '/lib/ntpd"; fhs = "/usr/libexec/ntpd"',
        '/server"; fhs = "/usr/libexec/apache-tomcat/server"',
        '/server"; fhs = "/usr/lib/rabbitmq/server"',
        '/lib/server-8"; fhs = "/usr/sbin/nginx"',
        '/redis-server"; fhs = "/usr/bin/redis-server"',
    ],
)
case(
    "UPSTREAM-POLICY: the policy has a domain of the service's name",
    {
        "tomcat.service": start(SLEEP),
        "ntp.service": start(SLEEP),
        "rabbitmqd.service": start(SLEEP),
        "redis@.service": start(SLEEP),
        "redis@lab.service": ("redis@.service",),
        "initrc.service": start(SLEEP),  # (no daemon's domain)
        "ntpd.service": start(SLEEP),
        "httpd.service": start(REDIS),
    },
    {
        **dict.fromkeys(("tomcat.service", "ntp.service", "rabbitmqd.service"), UNCONFINED),
        **dict.fromkeys(("redis@lab.service", "initrc.service", "ntpd.service"), UNCONFINED),
        "httpd.service": "redis_t",
    },
    [
        "UPSTREAM-POLICY ntp.service: runs as unconfined_service_t, but the policy has a daemon"
        " domain ntpd_t",
        "UPSTREAM-POLICY ntpd.service: ",
        "UPSTREAM-POLICY rabbitmqd.service: runs as unconfined_service_t, but the policy has a"
        " daemon domain rabbitmq_t",
        "UPSTREAM-POLICY redis@lab.service: runs as unconfined_service_t, but the policy has a"
        " daemon domain redis_t",
        "UPSTREAM-POLICY tomcat.service: runs as unconfined_service_t, but the policy has a"
        " daemon domain tomcat_t",
    ],
)
NOT_STORE = os.path.join(top, "program")  # there, but not on the booted system
shutil.copy(REDIS, NOT_STORE)
case(
    "OUTSIDE and UNRESOLVED: a program that is not in the store, or nowhere",
    {
        "a.service": start("/srv/app/nginx --x"),
        "b.service": start("/usr/local/bin/server"),
        "c.service": start("/srv/$APP/server"),
        "d.service": start("/srv/%H/server"),
        "e.service": start("no-such-program"),
        "f.service": start(f"{S}/{0:032d}-gone/bin/redis-server"),
        "g.service": start("/run/wrappers/bin/x"),
        "h.service": start(NOT_STORE),
    },
    {f"{c}.service": "unresolved" for c in "abcdefgh"},
    [
        "OUTSIDE a.service: systemd may not start /srv/app/nginx (var_t), unless it is a link",
        *(f"UNRESOLVED {c}.service: " for c in "bcdefgh"),
    ],
)

# -- the gate -------------------------------------------------------------------

units = {
    "a\\x2db.service": start(SECRET),
    "b.service": start("/srv/app/nginx --x"),
    "c.service": start("no-such-program"),
    "d.service": start(SLEEP),
    "e.service": start(script(f"exec {REDIS}", label=None)),
    "f.service": start(ODD),
    "g.service": start(NGINX),  # in a domain of its own that may do everything
}
for fail in (True, False):
    _, _, warnings = predict(units, ["--fail"] if fail else [])
    stops = r'ignoreUnits = [ "a\\x2db.service" "e.service" "f.service" ];' in GATE["said"]
    check(
        f"what is a problem, and what stops the build ({'' if fail else 'not '}asked to)",
        sorted(w.split(":")[0] for w in GATE["problems"])
        == [
            "DENIED a\\x2db.service",
            "MISPLACED f.service",
            "OUTSIDE b.service",
            "UNCONFINED e.service",
        ]
        and GATE["unconfined"][0] == f"d.service\tunconfined_service_t\tbin_t\t{SLEEP}"
        and [x.split("\t")[0] for x in GATE["unconfined"]]
        == ["d.service", "e.service", "f.service", "g.service"]
        and (GATE["status"], stops) == ((1, True) if fail else (0, False))
        and (fail or "4 services run unconfined" in GATE["said"])
        # (a switch says each once: by the text, which an update must not change)
        and not any(re.search("[0-9a-z]{32}-", w) for w in GATE["problems"]),
        f"{GATE}\n{warnings}",
    )

# -- the directories of a service ----------------------------------------------

UNKNOWN = "Fedora's policy has no directory of that name"
case(
    "STATE: a directory that the service may not write to, and its alias",
    {
        "a.service": start(REDIS, "StateDirectory=redis", "CacheDirectory=redis"),
        "b.service": start(REDIS, "StateDirectory='redis-lab' redis@x redis.y:link"),
        "c.service": start(REDIS, "StateDirectory=redis none x-lab other", "CacheDirectory=lab"),
        "cc.service": start(NGINX, "LogsDirectory=x"),
        "d.service": start(
            REDIS,
            "RuntimeDirectory=redis-lab",
            "CacheDirectory=redis-lab",
            "LogsDirectory=redis-lab",
        ),
        **{
            f"e{i}.service": start(REDIS, f"DynamicUser={yes}", "StateDirectory=redis")
            for i, yes in enumerate(("yes", "true", "on", "1"))
        },
        # /run/redis, but /run/private/redis if it is kept
        "ee.service": start(REDIS, "DynamicUser=yes", "RuntimeDirectory=redis"),
        "ef.service": start(
            REDIS, "DynamicUser=yes", "RuntimeDirectory=redis", "RuntimeDirectoryPreserve=yes"
        ),
        "eg.service": start(
            REDIS, "DynamicUser=yes", "RuntimeDirectory=redis", "RuntimeDirectoryPreserve=restart"
        ),
        "f.service": start(REDIS, "DynamicUser=yes", "DynamicUser=no", "StateDirectory=redis"),
        # reset; one of its own that it may only read; no daemon of the policy
        "g.service": start(
            REDIS, "StateDirectory=other", "StateDirectory=", "LogsDirectory = redis"
        ),
        "h.service": start(REDIS, "StateDirectory=redis-conf"),
        "i.service": start(SLEEP, "StateDirectory=other"),
        # what it holds has a label of its own (usbguard)
        "hh.service": start(REDIS, "StateDirectory=holds holds/redis-conf"),
        # its data on another disk, by the unit's name
        "redis-x.service": start(REDIS, "ReadWritePaths=-/tank/db /mnt/x/db /proc/sys /"),
        "j@.service": start(REDIS, " StateDirectory = redis-%i"),
        "j@lab.service": ("j@.service",),
    },
    {
        **{f"{c}.service": "redis_t" for c in "abcdfgh"},
        **{f"e{i}.service": "redis_t" for i in range(4)},
        "cc.service": "httpd_t",
        "ee.service": "redis_t",
        "ef.service": "redis_t",
        "eg.service": "redis_t",
        "hh.service": "redis_t",
        "i.service": UNCONFINED,
        "j@lab.service": "redis_t",
        "redis-x.service": "redis_t",
    },
    [
        "STATE b.service: redis_t may not write to /var/lib/redis-lab (var_lib_t); suggested:"
        ' security.selinux.pathAliases."/var/lib/redis-lab" = "/var/lib/redis";',
        'pathAliases."/var/lib/redis@x" = "/var/lib/redis"',
        'pathAliases."/var/lib/redis.y" = "/var/lib/redis"',
        f"STATE c.service: redis_t may not write to /var/lib/x-lab (var_lib_t); {UNKNOWN}",
        f"STATE c.service: redis_t may not write to /var/lib/other (var_lib_t); {UNKNOWN}",
        f"STATE c.service: redis_t may not write to /var/cache/lab (default_t); {UNKNOWN}",
        'pathAliases."/run/redis-lab" = "/run/redis"',
        'pathAliases."/var/cache/redis-lab" = "/var/cache/redis"',
        'pathAliases."/var/log/redis-lab" = "/var/log/redis"',
        *['pathAliases."/var/lib/private/redis" = "/var/lib/redis"'] * 4,
        "STATE ef.service: redis_t may not write to /run/private/redis (var_run_t); suggested:"
        ' security.selinux.pathAliases."/run/private/redis" = "/run/redis";',
        "STATE eg.service: redis_t may not write to /run/private/redis (var_run_t); suggested:"
        ' security.selinux.pathAliases."/run/private/redis" = "/run/redis";',
        "STATE j@lab.service: redis_t may not write to /var/lib/redis-lab (var_lib_t); ",
        "STATE redis-x.service: redis_t may not write to /tank/db (default_t); suggested:"
        ' security.selinux.pathAliases."/tank/db" = "/var/lib/redis";',
        'may not write to /mnt/x/db (mnt_t); suggested: security.selinux.pathAliases."/mnt/x/db"',
    ],
)

# -- template units ------------------------------------------------------------

RUN = start(REDIS, "ExecStop=/%i")
case(
    "every instance the system names is in the report, a template is not",
    {
        "a@.service": RUN,
        "b@.service": RUN,
        # named by units: each kind of dependency, a drop-in, a list
        "x.target": "[Unit]\nWants=a@wants1.service a@wants2.service\n"
        " Requires = a@requires.service\n"
        "Requisite=a@requisite.service\nBindsTo=a@binds.service\nUpholds=a@upholds.service\n"
        "OnFailure=a@failure-%n.service\nOnSuccess=a@success.service\nAfter=a@after.service\n",
        "x.target.d/x.conf": "[Unit]\nWants=a@dropin.service\n",
        "x.target.d/x.bak": "[Unit]\nWants=a@bak.service\n",
        "y.timer": "[Timer]\nUnit=a@timer.service\n",
        "y.socket": "[Socket]\nService=a@socket.service\n",
        # by a link in a directory; a template there has its default instance
        "x.target.wants/a@dir.service": ("../a@.service",),
        "x.target.wants/b@.service": ("../b@.service",),
        "x.target.requires/d@.service": ("../d@.service",),
        "x.target.upholds/a@upheld.service": ("../a@.service",),
        "x.target.other/a@other.service": ("../a@.service",),
        "d@.service": RUN + "[Install]\nDefaultInstance=no\n DefaultInstance = first\n",
        "x.target.wants/i@.service": ("../i@.service",),
        "i@.service": RUN + "[Install]\nDefaultInstance=first\nDefaultInstance=\n",
        # a template that names no instance has none
        "x.target.wants/b@.timer": ("../b@.timer",),
        # by its own file; one instance names another; a timer its service
        "e@own.service": start(NGINX, "[Unit]", "Wants=a@next-%i.service"),
        # ... and itself; what a template names counts for its instances only
        "loop@.service": start(REDIS, "[Unit]", "Wants=loop@%i.service a@loop-%i.service"),
        "x.target.wants/loop@one.service": ("../loop@.service",),
        "lonely@.service": start(REDIS, "[Unit]", "Wants=a@lonely.service"),
        "lonely@.service.d/x.conf": "[Unit]\nWants=a@lonely.service\n",
        "f@.timer": "[Timer]\n",
        "f@.path": "[Path]\n",
        "f@.socket": "[Socket]\n",
        "x.target.wants/f@path.path": ("../f@.path",),
        "x.target.wants/f@socket.socket": ("../f@.socket",),
        "f@.service": RUN,
        "x.target.wants/f@tick.timer": ("../f@.timer",),
        # not there, masked, or a plain unit
        "x.target.wants/g@gone.service": ("../g@.service",),
        "h@off.service": ("/dev/null",),
    },
    {
        **{
            f"a@{i}.service": "redis_t"
            for i in "wants1 wants2 requires requisite binds upholds failure-x.target success"
            " dropin timer socket dir upheld next-own loop-one".split()
        },
        "d@first.service": "redis_t",
        "e@own.service": "httpd_t",
        **{f"f@{i}.service": "redis_t" for i in ("tick", "path", "socket")},
        "loop@one.service": "redis_t",
    },
    args=["--ignore=" + u for u in ("a@.service", "d@.service", "f@.service", "loop@.service")],
)
table, _ = case(
    "an instance has its template's file and the drop-ins of both, its own last",
    {
        "x.target": "[Unit]\nWants=alias@tty1.service q@redis-server.service\n"
        "Wants=p@one.service p@two.service p@three.service\n",
        "q@.service": start(SW + "/bin/%i"),
        "p@.service": start(SLEEP),
        "p@.service.d/10-a.conf": service("ExecStart=", f"ExecStart={NGINX}"),
        "p@two.service.d/10-a.conf": service("ExecStart=", f"ExecStart={REDIS}"),
        "p@three.service.d/20-b.conf": service("ExecStart=", f"ExecStart={KEYGEN}"),
        # an alias of a template: its instance is the real unit's
        "alias@.service": ("real@.service",),
        "real@.service": start(SLEEP),
        "real@.service.d/x.conf": service("ExecStart=", f"ExecStart={REDIS}"),
        "real@tty1.service.d/y.conf": service("ExecStart=", f"ExecStart={NGINX}"),
    },
    {
        "q@redis-server.service": "redis_t",
        "p@one.service": "httpd_t",
        "p@two.service": "redis_t",
        "p@three.service": "ssh_keygen_t",
        "real@tty1.service": "httpd_t",
    },
)
# systemd.unit(5), "Specifiers" and "String Escaping for Inclusion in Unit Names"
spec = pd.specifiers("a-b\\x2dc.d@d-node1\\x40\\xzz.service")
check(
    "the specifiers of a unit's name",
    spec
    == {
        "n": "a-b\\x2dc.d@d-node1\\x40\\xzz.service",
        "N": "a-b\\x2dc.d@d-node1\\x40\\xzz",
        "p": "a-b\\x2dc.d",
        "P": "a/b-c.d",
        "i": "d-node1\\x40\\xzz",
        "I": "d/node1@\\xzz",
        "j": "b\\x2dc.d",
        "J": "b-c.d",
        "f": "/d/node1@\\xzz",
        "%": "%",
    },
    repr(spec),
)
check("... %f without an instance", pd.specifiers("a-b.mount")["f"] == "/a/b")
check(
    "... %% is a percent sign, others stay",
    pd.substitute("%%i %H %i", spec) == "%i %H " + spec["i"],
)
