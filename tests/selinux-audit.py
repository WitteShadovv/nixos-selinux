"""What tools/selinux-audit.py reports, on fake /proc and /sys trees:
python3 -I tests/selinux-audit.py tools/selinux-audit.py   (just test-applier)"""

import contextlib
import errno
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import types

TOOL = sys.argv[1]
spec = importlib.util.spec_from_file_location("audit", TOOL)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def ctx(t):
    return f"system_u:system_r:{t}:s0"


def fake(root, procs, prediction, others=()):
    """procs: {cgroup path below system.slice: [(pid, domain, exe), ...]};
    others: [(pid, domain, exe), ...] outside system.slice"""
    os.makedirs(os.path.join(root, "proc"))
    os.makedirs(os.path.join(root, "sys/fs/cgroup/system.slice"))
    for cg, members in procs.items():
        d = os.path.join(root, "sys/fs/cgroup/system.slice", cg)
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "cgroup.procs"), "w") as f:
            f.write("".join(f"{pid}\n" for pid, _, _ in members))
    for pid, dom, exe in [m for ms in procs.values() for m in ms] + list(others):
        p = os.path.join(root, "proc", str(pid))
        os.makedirs(os.path.join(p, "attr"))
        with open(os.path.join(p, "attr", "current"), "w") as f:
            f.write(ctx(dom) + "\0")
        if exe:
            os.symlink(exe, os.path.join(p, "exe"))
        with open(os.path.join(p, "comm"), "w", errors="surrogateescape") as f:
            f.write(os.path.basename(exe or "zombie") + "\n")
    # a service that does not run: no real report is empty
    prediction = {"idle.service": "sshd_t", **prediction}
    rep = os.path.join(root, "run/current-system/selinux/domains")
    os.makedirs(rep)
    with open(os.path.join(rep, "report.json"), "w") as f:
        json.dump(
            {
                u: {"domain": d, "program": "/nix/store/x", "chain": []}
                for u, d in prediction.items()
            },
            f,
        )
    # SELinux on, and a configured boolean list (empty: nothing to compare)
    os.makedirs(os.path.join(root, "sys/fs/selinux/booleans"))
    pol = os.path.join(root, "run/current-system/selinux/policy")
    os.makedirs(pol)
    open(os.path.join(pol, "booleans"), "w").close()
    # enforcing, as configured
    with open(os.path.join(root, "sys/fs/selinux/enforce"), "w") as f:
        f.write("1")
    with open(os.path.join(root, "run/current-system/selinux/mode"), "w") as f:
        f.write("enforcing\n")


def write(path, text):
    with open(path, "w") as f:
        f.write(text)


def replace_by_dir(path):
    """A path that is there and that root cannot read either (EISDIR)"""
    os.remove(path)
    os.mkdir(path)


def run(root, *extra, err=False, substate="running"):
    # (a systemctl that says `substate` for every unit)
    write(os.path.join(root, "systemctl"), f"#!/bin/sh\necho {substate}\n")
    os.chmod(os.path.join(root, "systemctl"), 0o755)
    r = subprocess.run(
        [sys.executable, "-I", TOOL, "--root", root, *extra],
        capture_output=True,
        text=True,
        env={**os.environ, "PATH": f"{root}:{os.environ['PATH']}"},
    )
    return (r.returncode, r.stdout, r.stderr) if err else (r.returncode, r.stdout)


def check(name, procs, prediction, want_lines, want_status, others=()):
    with tempfile.TemporaryDirectory() as root:
        fake(root, procs, prediction, others)
        status, out = run(root)
        got = out.splitlines()
        jstatus, jout = run(root, "--json")
        kinds = [f["kind"] for f in json.loads(jout)]
    want_kinds = [w.split()[0] for w in want_lines if not w.startswith("selinux-audit:")]
    if got != want_lines or status != want_status or jstatus != want_status or kinds != want_kinds:
        print(f"FAIL {name}:\n  got  {status} {got} {kinds}\n  want {want_status} {want_lines}")
        sys.exit(1)
    print(f"ok   {name}")


FINE = "selinux-audit: all fine: every service runs where predicted, no program in kernel_t"
NGINX = "/nix/store/aaaa-nginx/bin/nginx"
SSHD = "/nix/store/bbbb-openssh/bin/sshd"
SYSTEMD = "/nix/store/" + "d" * 32 + "-systemd-260.1"

check(
    "everything where predicted: one line that all is fine",
    {
        "nginx.service": [(10, "httpd_t", NGINX), (11, "httpd_t", NGINX)],
        "sshd.service": [(20, "sshd_t", SSHD)],
    },
    {"nginx.service": "httpd_t", "sshd.service": "sshd_t"},
    [FINE],
    0,
)

check(
    "a confined daemon that lost its label",
    {
        "nginx.service": [(10, "unconfined_service_t", NGINX), (11, "unconfined_service_t", NGINX)],
        "sshd.service": [(20, "sshd_t", SSHD)],
    },
    {"nginx.service": "httpd_t", "sshd.service": "sshd_t"},
    [f"MISMATCH nginx.service: predicted httpd_t, runs as unconfined_service_t ({NGINX})"],
    1,
)

with tempfile.TemporaryDirectory() as root:
    script = {"cache.service": [(10, "initrc_t", "/nix/store/aaaa-bash/bin/bash")]}
    fake(root, script, {"cache.service": "memcached_t"})
    assert run(root, substate="start-pre") == (0, FINE + "\n")
    status, out = run(root, substate="start")
    assert status == 1 and out.startswith("MISMATCH cache.service: "), (status, out)
print("ok   a unit's preStart runs elsewhere, and that is no mismatch")

check(
    "one process in the predicted domain is enough (helpers transition elsewhere)",
    {"postfix.service": [(30, "postfix_master_t", "/m"), (31, "postfix_pickup_t", "/p")]},
    {"postfix.service": "postfix_master_t"},
    [FINE],
    0,
)

check(
    "a script-run daemon left in initrc_t, an unconfined service, units without prediction",
    {
        "foo.service": [(40, "initrc_t", "/nix/store/cccc-foo/bin/food")],
        "bar.service": [(50, "unconfined_service_t", "/nix/store/dddd-bar/bin/bar")],
        "getty@tty1.service": [(60, "getty_t", "/nix/store/eeee-agetty")],
        "gone.service": [],
    },
    {"foo.service": "initrc_t", "bar.service": "unconfined_service_t"},
    [
        "UNCONFINED bar.service",
        "INITRC foo.service: /nix/store/cccc-foo/bin/food in initrc_t",
        "selinux-audit: 1 service without a prediction, not compared: getty@tty1.service",
    ],
    0,
)

check(
    "nested slices and sub-cgroups; a predicted 'unresolved' is no mismatch",
    {
        "app.slice/web.service": [(70, "unconfined_service_t", "/w")],
        "app.slice/db.service/payload": [(80, "postgresql_t", "/pg")],
        "x.service": [(90, "unconfined_service_t", "/x")],
    },
    {"web.service": "httpd_t", "db.service": "postgresql_t", "x.service": "unresolved"},
    [
        "MISMATCH web.service: predicted httpd_t, runs as unconfined_service_t (/w)",
        "UNCONFINED x.service",
        "selinux-audit: 1 service without a prediction, not compared: x.service",
    ],
    1,
)

check(
    "unconfined under another name than unconfined_service_t: said too",
    {
        "a.service": [(90, "init_t", "/a")],
        "b.service": [(91, "unconfined_t", "/b")],
        "c.service": [(92, "init_t", "/c")],
        # where predicted, with a helper systemd has not started yet
        "d.service": [
            (93, "sshd_t", SSHD),
            (94, "init_t", SYSTEMD + "/lib/systemd/systemd-executor"),
        ],
        "e.service": [(95, "tor_t", "/e")],
    },
    {"a.service": "unresolved", "c.service": "init_t", "d.service": "sshd_t"},
    [
        "UNCONFINED a.service: init_t (/a)",
        "UNCONFINED b.service: unconfined_t (/b)",
        "UNCONFINED c.service: init_t (/c)",
        "selinux-audit: 3 services without a prediction, not compared:"
        " a.service, b.service, e.service",
    ],
    0,
)
# a helper where the daemon should be, or a payload beside it: not fine
for who, procs, dom, exe in (
    ("the daemon", [(10, "init_t", NGINX), (11, "httpd_t", "/h")], "init_t", NGINX),
    (
        "a payload",
        [(10, "httpd_t", NGINX), (11, "init_t", "/tmp/systemd")],
        "init_t",
        "/tmp/systemd",
    ),
    ("a shell", [(10, "httpd_t", NGINX), (11, "unconfined_t", "/x")], "unconfined_t", "/x"),
):
    check(
        f"{who} unconfined beside a process where predicted",
        {"nginx.service": procs},
        {"nginx.service": "httpd_t"},
        [f"UNCONFINED nginx.service: {dom} ({exe})"],
        0,
    )
FAKE = "/nix/store/" + "e" * 32 + "-app-1/lib/systemd/systemd"
check(
    "one line for each domain that confines nothing; systemd's own program alone is none",
    {
        "nginx.service": [
            (10, "httpd_t", NGINX),
            (11, "init_t", FAKE),
            (12, "unconfined_service_t", "/x"),
            (13, "unconfined_t", "/y"),
            (14, "unconfined_t", "/z"),
        ]
    },
    {"nginx.service": "httpd_t"},
    [
        "UNCONFINED nginx.service",
        f"UNCONFINED nginx.service: init_t ({FAKE})",
        "UNCONFINED nginx.service: unconfined_t (/y)",
    ],
    0,
)
DELETED = SYSTEMD + "/lib/systemd/systemd-executor (deleted)"
check(
    "systemd's own program, replaced while it ran: still systemd's",
    {"nginx.service": [(10, "httpd_t", NGINX), (15, "init_t", DELETED)]},
    {"nginx.service": "httpd_t"},
    ["selinux-audit: all fine: every service runs where predicted, no program in kernel_t"],
    0,
)
# services in slices of their own, and a login's user manager, which is no service
check(
    "Slice=: a service outside system.slice; not a user manager",
    {
        "../web.slice/nginx.service": [(10, "unconfined_service_t", NGINX)],
        "../machine.slice/container@a.service": [(11, "sshd_t", "/n")],
        "../root.service": [(12, "sshd_t", "/n")],
        "../user.slice/user-1000.slice/user@1000.service": [(13, "unconfined_t", "/s")],
        "../user.slice/user-1000.slice/session-1.scope": [(14, "unconfined_t", "/s")],
        "../user.slice/own.service": [(15, "init_t", "/own")],
    },
    {"nginx.service": "httpd_t", "container@a.service": "sshd_t", "root.service": "cupsd_t"},
    [
        f"MISMATCH nginx.service: predicted httpd_t, runs as unconfined_service_t ({NGINX})",
        "UNCONFINED own.service: init_t (/own)",
        "MISMATCH root.service: predicted cupsd_t, runs as sshd_t (/n)",
        "selinux-audit: 1 service without a prediction, not compared: own.service",
    ],
    1,
)
check(
    "all fine, but for a service without a prediction: not every service",
    {"sshd.service": [(20, "sshd_t", SSHD)], "e.service": [(95, "tor_t", "/e")]},
    {"sshd.service": "sshd_t"},
    [
        "selinux-audit: all fine: every service with a prediction runs where predicted,"
        " no program in kernel_t",
        "selinux-audit: 1 service without a prediction, not compared: e.service",
    ],
    0,
)

# a container's or a delegated unit's own systemd names cgroups as it likes:
# only what is below slices alone is the host's, wherever the other is sorted
CUPS = {"cups.service": [(10, "unconfined_service_t", "/n/cupsd")]}
for fake_host in (
    "docker-abc.scope/system.slice/cups.service",
    "a.scope/cups.service",
    "docker.service/abc/system.slice/cups.service",
    "zz.service/system.slice/cups.service",
):
    inside = [(500, "cupsd_t", "/c/cupsd")]
    outer = fake_host.partition("/")[0]
    predicted = {"cups.service": "cupsd_t", "docker.service": "cupsd_t", "zz.service": "cupsd_t"}
    check(
        f"a cgroup in {outer} does not stand in for the host's service",
        {**CUPS, fake_host: inside},
        predicted,
        ["MISMATCH cups.service: predicted cupsd_t, runs as unconfined_service_t (/n/cupsd)"],
        1,
    )
    if outer.endswith(".scope"):
        check(
            f"... nor blames it ({outer})",
            {"cups.service": inside, fake_host: CUPS["cups.service"]},
            predicted,
            [FINE],
            0,
        )
check(
    "real services, in nested slices and with cgroups of their own",
    {
        "system-a.slice/system-a-b.slice/w.service": [(70, "httpd_t", "/w")],
        "user@7.service/init.scope": [(71, "sshd_t", "/u")],
        "user@7.service/app.slice/own.service": [(72, "user_t", "/own")],
    },
    {"w.service": "httpd_t", "user@7.service": "sshd_t"},
    [FINE],
    0,
)

check(
    "an unreadable exe falls back to the command name",
    {"nginx.service": [(10, "init_t", None)]},
    {"nginx.service": "httpd_t"},
    ["MISMATCH nginx.service: predicted httpd_t, runs as init_t ([zombie])"],
    1,
)

# the kernel cuts a command name at 15 bytes, also inside a character, and a
# process can choose any other bytes. Shown escaped, and the other services
# are looked at all the same


def cut_comm(root):
    with open(os.path.join(root, "proc/10/comm"), "wb") as f:
        f.write(b"\x1b[31mabcdefghi\xc3\n")


with tempfile.TemporaryDirectory() as root:
    fake(
        root,
        {"a.service": [(10, "init_t", None)], "b.service": [(20, "init_t", "/b")]},
        {"a.service": "httpd_t", "b.service": "sshd_t"},
    )
    cut_comm(root)
    status, out, err = run(root, err=True)
    assert (status, err) == (1, ""), (status, out, err)
    assert out.splitlines() == [
        "MISMATCH a.service: predicted httpd_t, runs as init_t ([\\x1b[31mabcdefghi\\xc3])",
        "MISMATCH b.service: predicted sshd_t, runs as init_t (/b)",
    ], out
    status, out, err = run(root, "--json", err=True)
    assert (status, err) == (1, "") and out.isascii(), (status, out, err)
    assert [f["exe"] for f in json.loads(out)] == ["[\x1b[31mabcdefghi\udcc3]", "/b"], out
print("ok   a command name cut inside a character: escaped, and the audit goes on")

check(
    "a program left in kernel_t, outside any service; kernel threads run none",
    {"sshd.service": [(20, "sshd_t", SSHD)]},
    {"sshd.service": "sshd_t"},
    ["KERNEL 300: /nix/store/ffff-early/bin/early in kernel_t"],
    1,
    others=[(2, "kernel_t", None), (300, "kernel_t", "/nix/store/ffff-early/bin/early")],
)

with tempfile.TemporaryDirectory() as root:
    fake(root, {"a.service": [(1, "unconfined_service_t", "/a")]}, {})
    os.remove(os.path.join(root, "run/current-system/selinux/domains/report.json"))
    status, out, err = run(root, err=True)
    assert (status, out) == (1, "UNCONFINED a.service\n"), (status, out)
    assert "without a prediction" not in out, out
    assert "no prediction" in err and "MISMATCH check was not made" in err, err
    print(
        "ok   no report: units audited without a prediction; the MISMATCH check not made, exits 1"
    )

# a process whose domain may not be read (the policy refuses it) is not gone:
# it is counted, never taken for all fine (attr/current a directory: EISDIR,
# which root gets too)
with tempfile.TemporaryDirectory() as root:
    fake(root, {"nginx.service": [(10, "httpd_t", NGINX)]}, {"nginx.service": "httpd_t"})
    replace_by_dir(os.path.join(root, "proc/10/attr/current"))
    status, out, err = run(root, err=True)
    assert (status, out) == (1, ""), (status, out, err)
    assert "cannot read the domain of 1 processes (10)" in err, err
    print("ok   a process whose domain cannot be read: counted, not all fine, exits 1")

# services it cannot look at are no services that are fine: no system.slice, a
# cgroup that is there but not readable, a prediction that is empty or damaged
SLICE = "sys/fs/cgroup/system.slice"
PREDICTION = "run/current-system/selinux/domains/report.json"
for name, damage, says in (
    ("no system.slice", lambda r: shutil.rmtree(os.path.join(r, SLICE)), "system.slice"),
    (
        "an unreadable cgroup.procs",
        lambda r: replace_by_dir(os.path.join(r, SLICE, "x.service/cgroup.procs")),
        "x.service",
    ),
    ("an empty prediction", lambda r: write(os.path.join(r, PREDICTION), "{}"), "no service"),
    ("a damaged prediction", lambda r: write(os.path.join(r, PREDICTION), "{"), "cannot read"),
    ("a prediction of another form", lambda r: write(os.path.join(r, PREDICTION), "[]"), "cannot"),
):
    with tempfile.TemporaryDirectory() as root:
        fake(root, {"x.service": [(10, "init_t", NGINX)]}, {"x.service": "httpd_t"})
        damage(root)
        for mode in ([], ["--json"]):
            status, out, err = run(root, *mode, err=True)
            assert status == 1 and "all fine" not in out, (name, status, out, err)
            assert says in err and "Traceback" not in err, (name, err)
    print(f"ok   {name}: said, not all fine, exits 1")
# a cgroup that went away meanwhile, or a threaded one (its processes are listed
# above it), is none
with tempfile.TemporaryDirectory() as root:
    fake(root, {"x.service": [(10, "httpd_t", NGINX)]}, {"x.service": "httpd_t"})
    os.makedirs(os.path.join(root, SLICE, "x.service/gone"))
    status, out, err = run(root, err=True)
    assert (status, out, err) == (0, FINE + "\n", ""), (status, out, err)
    # (a threaded cgroup: read() gives EOPNOTSUPP)
    unread, real = [], open

    def threaded(path, *a, **k):
        if str(path).endswith("x.service/cgroup.procs"):
            raise OSError(errno.EOPNOTSUPP, "Operation not supported", path)
        return real(path, *a, **k)

    mod.units.__globals__["open"] = threaded
    try:
        assert mod.units(os.path.join(root, SLICE), unread) == {} and unread == [], unread
    finally:
        del mod.units.__globals__["open"]
print("ok   a cgroup that went away, or is threaded: nothing to say")

# no /sys/fs/selinux: SELinux is off, nothing can be checked
with tempfile.TemporaryDirectory() as root:
    fake(root, {"nginx.service": [(10, "httpd_t", NGINX)]}, {"nginx.service": "httpd_t"})
    os.rmdir(os.path.join(root, "sys/fs/selinux/booleans"))
    os.remove(os.path.join(root, "sys/fs/selinux/enforce"))
    os.rmdir(os.path.join(root, "sys/fs/selinux"))
    status, out, err = run(root, err=True)
    assert (status, out) == (1, ""), (status, out, err)
    assert "SELinux is not enabled" in err, err
    print("ok   SELinux off: says nothing was checked, exits 1")

check(
    "a program name with control characters and bytes that are not UTF-8",
    {"x.service": [(10, "init_t", b"/tmp/a\n\x1b[2J\xff".decode("utf-8", "surrogateescape"))]},
    {"x.service": "httpd_t"},
    ["MISMATCH x.service: predicted httpd_t, runs as init_t (/tmp/a\\x0a\\x1b[2J\\xff)"],
    1,
)

# Not root: /proc/<pid>/exe of another user's process cannot be read, kernel
# threads' included, so the KERNEL check cannot tell a program from a thread.


def main_as(euid, root, unreadable_exe):
    """mod.main() on root as user euid; /proc/<pid>/exe refused (EACCES)
    when unreadable_exe. (status, stdout, stderr)"""
    readlink, geteuid = os.readlink, os.geteuid

    def denied(path, *a, **k):
        if os.path.basename(path) == "exe":
            raise PermissionError(13, "Permission denied", path)
        return readlink(path, *a, **k)

    if unreadable_exe:
        os.readlink = denied
    os.geteuid = lambda: euid
    out, err = io.StringIO(), io.StringIO()
    sys.argv = ["selinux-audit", "--root", root]
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = mod.main()
    finally:
        os.readlink, os.geteuid = readlink, geteuid
    return status, out.getvalue(), err.getvalue()


with tempfile.TemporaryDirectory() as root:
    fake(root, {}, {}, others=[(2, "kernel_t", None), (300, "kernel_t", "/early")])
    status, out, err = main_as(1000, root, True)
    assert status == 1, (status, out, err)
    assert "KERNEL check" in err and "sudo" in err, err
    print("ok   not root: says the KERNEL check was not made, exits 1")
    # root, and the policy refuses the read all the same: sudo would not help
    status, out, err = main_as(0, root, True)
    assert status == 1, (status, out, err)
    assert "KERNEL check" in err and "sudo" not in err and "policy denies" in err, err
    print("ok   root refused by the policy: says so, not 'run it with sudo'")

# root, only kernel threads in kernel_t (their exe: ENOENT): nothing to report
with tempfile.TemporaryDirectory() as root:
    fake(root, {}, {}, others=[(2, "kernel_t", None), (3, "kernel_t", None)])
    status, out, err = main_as(0, root, False)
    assert (status, out, err) == (0, FINE + "\n", ""), (status, out, err)
print("ok   root, only kernel threads in kernel_t: all fine, exits 0")

# Booleans: one whose running value differs from the configured one (the
# linked policy's list, which has the configured values) is reported, with
# no change of the exit status; ones that agree, and ones only one side
# knows (another policy loaded), are not
with tempfile.TemporaryDirectory() as root:
    fake(root, {}, {})
    pol = os.path.join(root, "run/current-system/selinux/policy")
    with open(os.path.join(pol, "booleans"), "w") as f:
        f.write("httpd_can_network_connect=0\nssh_sysadm_login=1\nsame_bool=1\nonly_here=0\n")
    sysb = os.path.join(root, "sys/fs/selinux/booleans")
    for name, value in (
        ("httpd_can_network_connect", "1 1"),
        ("ssh_sysadm_login", "0 0"),
        ("same_bool", "1 1"),
        ("only_running", "1 1"),
    ):
        with open(os.path.join(sysb, name), "w") as f:
            f.write(value)
    status, out = run(root)
    assert status == 0, (status, out)
    assert out.splitlines() == [
        "BOOLEAN httpd_can_network_connect: on at run time, configured off",
        "BOOLEAN ssh_sysadm_login: off at run time, configured on",
    ], out
    status, jout = run(root, "--json")
    got = [(f["kind"], f["boolean"], f["running"], f["configured"]) for f in json.loads(jout)]
    assert got == [
        ("BOOLEAN", "httpd_can_network_connect", 1, 0),
        ("BOOLEAN", "ssh_sysadm_login", 0, 1),
    ], got
    print("ok   a boolean whose running value differs from the configured one is reported")

# no list of configured booleans (an older generation): the BOOLEAN check was
# not made, which is no "all fine"
with tempfile.TemporaryDirectory() as root:
    fake(root, {}, {})
    os.remove(os.path.join(root, "run/current-system/selinux/policy/booleans"))
    status, out, err = run(root, err=True)
    assert (status, out) == (1, ""), (status, out, err)
    assert "configured booleans" in err and "BOOLEAN check was not made" in err, err
print("ok   no list of configured booleans: says the BOOLEAN check was not made, exits 1")

# running booleans it cannot read (a directory: EISDIR, also for root; a value
# that is no number) are counted; one the loaded policy lacks is no failure
with tempfile.TemporaryDirectory() as root:
    fake(root, {}, {})
    with open(os.path.join(root, "run/current-system/selinux/policy/booleans"), "w") as f:
        f.write("a_bool=1\nb_bool=0\nc_bool=1\nnot_loaded=1\n")
    sysb = os.path.join(root, "sys/fs/selinux/booleans")
    os.mkdir(os.path.join(sysb, "a_bool"))
    with open(os.path.join(sysb, "b_bool"), "w") as f:
        f.write("garbage")
    with open(os.path.join(sysb, "c_bool"), "w") as f:
        f.write("1 1")
    status, out, err = run(root, err=True)
    assert (status, out) == (1, ""), (status, out, err)
    assert "cannot read the running value of 2 booleans (a_bool, b_bool" in err, err
    assert "not_loaded" not in err, err
print("ok   unreadable running booleans: counted, not all fine, exits 1")

# The running mode. Permissive as configured: said with the summary (it is no
# failure, but "all fine" alone reads as "enforced"); permissive while the
# configuration says enforcing (setenforce 0, enforcing=0): said, exits 1.
PERMISSIVE = "denials are logged, not refused"


def mode_case(running, configured, domains=None, first=False):
    with tempfile.TemporaryDirectory() as root:
        fake(root, {"sshd.service": [(20, "sshd_t", SSHD)]}, {"sshd.service": "sshd_t"})
        with open(os.path.join(root, "sys/fs/selinux/enforce"), "w") as f:
            f.write(running)
        mode = os.path.join(root, "run/current-system/selinux/mode")
        if configured is None:
            os.remove(mode)
        else:
            with open(mode, "w") as f:
                f.write(configured + "\n")
        if domains is not None:
            with open(
                os.path.join(root, "run/current-system/selinux/permissive-domains"), "w"
            ) as f:
                f.write(domains)
        if first:
            os.makedirs(os.path.join(root, mod.FIRST_BOOT.lstrip("/")))
        status, out, err = run(root, err=True)
        jstatus, jout, jerr = run(root, "--json", err=True)
        assert json.loads(jout) == [], jout
        assert jstatus == status, (jstatus, status)
        return status, out.splitlines(), err


status, out, err = mode_case("0", "permissive")
assert status == 0 and out[0] == FINE and len(out) == 2, (status, out, err)
assert "SELinux runs permissive, as configured" in out[1] and PERMISSIVE in out[1], out
print("ok   permissive as configured: named next to all fine, exits 0")

status, out, err = mode_case("0", "enforcing")
assert status == 1 and FINE not in out and len(out) == 1, (status, out, err)
assert "configuration says enforcing" in out[0] and PERMISSIVE in out[0], out
assert "setenforce 1" in out[0], out
print("ok   permissive while configured enforcing: said, not all fine, exits 1")

# the boot that labelled the files for the first time: not enforcing yet
status, out, err = mode_case("0", "enforcing", first=True)
assert status == 1 and len(out) == 1 and "reboot to turn enforcing on" in out[0], (status, out, err)
assert mode_case("1", "enforcing", first=True)[:2] == (0, [FINE])
print("ok   permissive on the first boot: says that a reboot turns enforcing on, exits 1")

status, out, err = mode_case("0", None)
assert status == 0 and out[0] == FINE and len(out) == 2, (status, out, err)
assert "SELinux runs permissive" in out[1] and PERMISSIVE in out[1], out
print("ok   permissive, configured mode not recorded (older generation): named, exits 0")

status, out, err = mode_case("1", "enforcing", "httpd_t\nmyapp_t\n")
assert status == 0 and out[0] == FINE and len(out) == 2, (status, out, err)
assert "httpd_t, myapp_t" in out[1] and PERMISSIVE in out[1], out
assert "permissiveDomains" in out[1], out
print("ok   enforcing with configured permissive domains: named, exits 0")

status, out, err = mode_case("1", "enforcing", "")
assert (status, out) == (0, [FINE]), (status, out, err)
print("ok   enforcing, no permissive domains: all fine alone")

with tempfile.TemporaryDirectory() as root:
    fake(root, {}, {})
    os.remove(os.path.join(root, "sys/fs/selinux/enforce"))
    status, out, err = run(root, err=True)
    assert (status, out) == (1, ""), (status, out, err)
    assert "running mode" in err, err
print("ok   the running mode cannot be read: says so, not all fine, exits 1")

# --self-check (selinux-self-check.service): what it logs, once for each
# finding, and the file in /run a login notice looks for. A fake systemctl
# answers: it says "active" for every unit but those named in $INACTIVE.
SYSTEMCTL = """#!/bin/sh
case "$1" in
  show) case " $INACTIVE " in *" $5 "*) echo activating ;; *) echo active ;; esac ;;
  is-system-running) echo "$*" >> "$CALLS"; echo running ;;
esac
"""


def self_check(tmp, procs, prediction, others=(), accept=(), inactive="", change=None):
    """One run on a new tree, with the state directory (tmp/state) and the
    notice of the runs before: (journal lines, whether the notice is there)"""
    root = tempfile.mkdtemp(dir=tmp)
    fake(root, procs, prediction, others)
    if change:
        change(root)
    os.makedirs(os.path.join(tmp, "state"), exist_ok=True)
    os.makedirs(os.path.join(tmp, "bin"), exist_ok=True)
    ctl = os.path.join(tmp, "bin", "systemctl")
    write(ctl, SYSTEMCTL)
    os.chmod(ctl, 0o755)
    notice = os.path.join(tmp, "notice")
    r = subprocess.run(
        [sys.executable, "-I", TOOL, "--root", root, "--self-check", "--again", "0"]
        + ["--said", os.path.join(tmp, "state", "self-check"), "--notice", notice]
        + [x for u in accept for x in ("--accept", u)],
        capture_output=True,
        text=True,
        env={
            "PATH": os.path.join(tmp, "bin") + ":" + os.environ["PATH"],
            "INACTIVE": inactive,
            "CALLS": os.path.join(tmp, "calls"),
        },
    )
    assert r.returncode == 0 and r.stderr == "", (r.returncode, r.stderr)
    return r.stdout.splitlines(), os.path.exists(notice)


GOOD = {"nginx.service": [(10, "httpd_t", NGINX)], "sshd.service": [(20, "sshd_t", SSHD)]}
LOST = {**GOOD, "nginx.service": [(10, "unconfined_service_t", NGINX)]}
WANT = {"nginx.service": "httpd_t", "sshd.service": "sshd_t"}
NGINX_LOST = (
    "<4>SELinux: nginx.service: runs in unconfined_service_t, expected in httpd_t."
    " For more: sudo selinux-audit"
)
with tempfile.TemporaryDirectory() as tmp:
    assert self_check(tmp, GOOD, WANT) == ([], False)
    assert os.listdir(os.path.join(tmp, "state")) == []
    with open(os.path.join(tmp, "calls")) as f:
        assert f.read() == "is-system-running --wait\n"
    print("ok   self-check: waits for the boot, says nothing where all is as predicted")

    assert self_check(tmp, LOST, WANT) == ([NGINX_LOST], True)
    # the same at the next boot, with another pid and store path
    again = {**LOST, "nginx.service": [(99, "unconfined_service_t", NGINX.replace("aaaa", "eeee"))]}
    assert self_check(tmp, again, WANT) == ([], True)
    # not running at this boot: no notice, and at the one after not said again
    assert self_check(tmp, {"sshd.service": GOOD["sshd.service"]}, WANT) == ([], False)
    assert self_check(tmp, LOST, WANT) == ([], True)
    print("ok   self-check: a finding is logged once, the notice stays while it lasts")

    said, notice = self_check(tmp, GOOD, WANT)
    assert said == ["<6>SELinux: nginx.service runs as expected again"] and not notice, said
    assert self_check(tmp, GOOD, WANT) == ([], False)
    assert self_check(tmp, LOST, WANT) == ([NGINX_LOST], True)
    # gone from the configuration: forgotten
    assert self_check(tmp, {}, {"sshd.service": "sshd_t"}) == ([], False)
    assert open(os.path.join(tmp, "state", "self-check")).read() == ""
    print("ok   self-check: once it is right again it says so, and a relapse too")

with tempfile.TemporaryDirectory() as tmp:
    assert self_check(tmp, LOST, WANT, accept=["nginx.service"]) == ([], False)
    inst = {"web@a.service": [(10, "unconfined_service_t", NGINX)]}
    want = {"web@a.service": "httpd_t"}
    assert self_check(tmp, inst, want, accept=["web@.service"]) == ([], False)
    assert len(self_check(tmp, inst, want, accept=["web@b.service", "web.service"])[0]) == 1
    # accepted later: forgotten without a word
    assert self_check(tmp, inst, want, accept=["web@a.service"]) == ([], False)
    print("ok   self-check: accepted units, and instances of accepted templates, are quiet")

    # what a start script or systemd's own process does before the program runs
    assert self_check(tmp, LOST, WANT, inactive="nginx.service") == ([], False)
    # helpers beside the daemon, services no policy covers and units without a
    # prediction are for selinux-audit, not for a notice
    usual = {
        "cron.service": [(30, "crond_t", "/c"), (31, "unconfined_t", "/job")],
        "foo.service": [(40, "unconfined_service_t", "/f")],
        "run-u1.service": [(50, "unconfined_service_t", "/t")],
        "old.service": [(60, "initrc_t", "/o")],
    }
    want = {
        "cron.service": "crond_t",
        "foo.service": "unconfined_service_t",
        "old.service": "unresolved",
    }
    assert self_check(tmp, usual, want) == ([], False)
    print("ok   self-check: starting units, helpers and expected unconfined ones are quiet")

    # a program in the kernel's domain, with the unit it belongs to
    mdmon = {"mdmon@md0.service": [(70, "kernel_t", "/nix/store/x-mdadm/bin/mdmon")]}
    said, notice = self_check(tmp, mdmon, {}, others=[(2, "kernel_t", None)])
    assert (
        len(said) == 1 and notice and "confines mdmon (mdmon@md0.service), in kernel_t" in said[0]
    ), said
    assert self_check(tmp, mdmon, {}) == ([], True)
    assert self_check(tmp, mdmon, {}, accept=["mdmon@.service"]) == ([], False)
    print("ok   self-check: a program in kernel_t is named with its unit")

    # a file name is whoever's made it: no line of its own in the journal or in
    # the state, no control characters, and known again at the next boot
    odd = [(71, "kernel_t", "/tmp/a\n<0>SELinux: b\x1b[31m")]
    said, notice = self_check(tmp, {}, {}, others=odd)
    assert len(said) == 1 and notice, said
    assert "confines a\\x0a<0>SELinux: b\\x1b[31m, in kernel_t" in said[0], said
    with open(os.path.join(tmp, "state", "self-check")) as f:
        assert len(f.read().splitlines()) == 1
    assert self_check(tmp, {}, {}, others=odd) == ([], True)
    print("ok   self-check: a program's name is escaped where it is logged and kept")

with tempfile.TemporaryDirectory() as tmp:
    # a command name cut inside a character (cut_comm) stops nothing
    cut = {"nginx.service": [(10, "unconfined_service_t", None)]}
    assert self_check(tmp, cut, WANT, change=cut_comm) == ([NGINX_LOST], True)
    print("ok   self-check: a command name cut inside a character stops nothing")

with tempfile.TemporaryDirectory() as tmp:
    # a check it could not make: said once, no notice (nothing was found)
    def no_report(root):
        os.remove(os.path.join(root, "run/current-system/selinux/domains/report.json"))

    said, notice = self_check(tmp, GOOD, WANT, change=no_report)
    assert len(said) == 1 and "could not look at everything" in said[0] and not notice, said
    assert self_check(tmp, GOOD, WANT, change=no_report) == ([], False)
    assert self_check(tmp, GOOD, WANT) == ([], False)
    assert len(self_check(tmp, GOOD, WANT, change=no_report)[0]) == 1
    print("ok   self-check: a check that could not be made is said once")

with tempfile.TemporaryDirectory() as tmp:
    # the state cannot be written, or read (a full or damaged disk): the notice
    # is there all the same, and the journal says it
    os.makedirs(os.path.join(tmp, "state", "self-check"))
    said, notice = self_check(tmp, LOST, WANT)
    assert notice and said[0] == NGINX_LOST and len(said) == 2, said
    assert "cannot keep" in said[1], said
    os.rmdir(os.path.join(tmp, "state", "self-check"))
    with open(os.path.join(tmp, "state", "self-check"), "wb") as f:
        f.write(b"\xff\xfe\n")
    assert self_check(tmp, LOST, WANT) == ([NGINX_LOST], True)
    print("ok   self-check: the notice comes first, whatever becomes of the state")


def self_check_waits(tmp, procs, during):
    """self_check in this process, with its waits: `during` is called with the
    tree and the seconds of each; (journal lines, the waits)"""
    root = tempfile.mkdtemp(dir=tmp)
    fake(root, procs, WANT)
    waits = []

    def sleep(seconds):
        waits.append(seconds)
        during(root, len(waits))

    args = types.SimpleNamespace(
        root=root,
        accept=[],
        again=mod.AGAIN,
        said=os.path.join(root, "said"),
        notice=os.path.join(root, "notice"),
    )
    real = mod.time, mod.systemctl
    mod.time = types.SimpleNamespace(sleep=sleep, monotonic=time.monotonic)
    mod.systemctl = lambda *a, **kw: "active"
    out = io.StringIO()
    try:
        with contextlib.redirect_stdout(out):
            during(root, 0)
            report = os.path.join(root, mod.REPORT.lstrip("/"))
            assert mod.self_check(args, report) == 0
    finally:
        mod.time, mod.systemctl = real
    return out.getvalue().splitlines(), waits


with tempfile.TemporaryDirectory() as tmp:
    # caught between systemd's own process and its program: right at the
    # second look
    def settles(root, waited):
        if waited == 1:
            shutil.rmtree(root)
            fake(root, GOOD, WANT)

    assert self_check_waits(tmp, LOST, settles) == ([], [mod.AGAIN]) and mod.AGAIN >= 5
    assert self_check_waits(tmp, GOOD, lambda *a: None) == ([], [])
    said, waits = self_check_waits(tmp, LOST, lambda *a: None)
    assert said == [NGINX_LOST] and waits == [mod.AGAIN], (said, waits)
    print("ok   self-check: looks twice before it says anything")

    # a switch runs: it waits until its lock is gone, and looks then
    def switch(root, waited):
        lock = os.path.join(root, mod.SWITCH_LOCK.lstrip("/"))
        locks = os.path.join(root, "proc", "locks")
        if waited == 0:
            os.makedirs(os.path.dirname(lock))
            write(lock, "")
            st = os.stat(lock)
            dev = f"{os.major(st.st_dev):02x}:{os.minor(st.st_dev):02x}"
            write(locks, f"1: FLOCK  ADVISORY  WRITE 812 {dev}:{st.st_ino} 0 EOF\n")
        elif waited == 3:
            shutil.rmtree(root)
            fake(root, GOOD, WANT)

    said, waits = self_check_waits(tmp, LOST, switch)
    assert said == [] and len(waits) == 3, (said, waits)
    print("ok   self-check: waits for a switch that runs")

with tempfile.TemporaryDirectory() as root:
    # a switch holds the lock (/proc/locks tells; a waiter for another does not)
    lock = os.path.join(root, mod.SWITCH_LOCK.lstrip("/"))
    os.makedirs(os.path.dirname(lock))
    os.makedirs(os.path.join(root, "proc"))
    locks = os.path.join(root, "proc", "locks")
    write(locks, "")
    assert not mod.switching(root)
    write(lock, "")
    st = os.stat(lock)
    dev = f"{os.major(st.st_dev):02x}:{os.minor(st.st_dev):02x}"
    write(locks, f"1: FLOCK  ADVISORY  WRITE 812 {dev}:{st.st_ino + 1} 0 EOF\n")
    assert not mod.switching(root)
    with open(locks, "a") as f:
        f.write(f"2: FLOCK  ADVISORY  WRITE 813 {dev}:{st.st_ino} 0 EOF\n")
    assert mod.switching(root)
    print("ok   self-check: sees a switch that runs, without taking its lock")
