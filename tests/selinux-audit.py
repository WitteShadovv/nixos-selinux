"""What tools/selinux-audit.py reports, on fake /proc and /sys trees:
python3 -I tests/selinux-audit.py tools/selinux-audit.py   (just test-applier)"""

import contextlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile

TOOL = sys.argv[1]


def ctx(t):
    return f"system_u:system_r:{t}:s0"


def fake(root, procs, prediction, others=()):
    """procs: {cgroup path below system.slice: [(pid, domain, exe), ...]};
    others: [(pid, domain, exe), ...] outside system.slice. All files have
    their labels."""
    os.makedirs(os.path.join(root, "var/lib/selinux"))
    open(os.path.join(root, "var/lib/selinux/.relabelled"), "w").close()
    os.makedirs(os.path.join(root, "proc"))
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
        # (the kernel cuts it at 15 bytes, also inside a character)
        with open(os.path.join(p, "comm"), "wb") as f:
            f.write(os.fsencode(os.path.basename(exe or "zombie\udcc3")) + b"\n")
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


def run(root, *extra):
    r = subprocess.run(
        [sys.executable, "-I", TOOL, "--root", root, *extra],
        capture_output=True,
        text=True,
    )
    return r.returncode, r.stdout


def check(name, procs, prediction, want_lines, want_status, others=(), normal=()):
    """normal: the kinds of findings that have no line of their own"""
    with tempfile.TemporaryDirectory() as root:
        fake(root, procs, prediction, others)
        status, out = run(root)
        first, *got = out.splitlines()
        assert first.startswith("SELinux: "), out
        jstatus, jout = run(root, "--json")
        kinds = [f["kind"] for f in json.loads(jout)]
    want_kinds = [w.split()[0] for w in want_lines if not w.startswith(("Not", "Confined"))]
    want_kinds += normal
    if got != want_lines or status != want_status or jstatus != want_status or kinds != want_kinds:
        print(
            f"FAIL {name}:\n  got  {status} {jstatus} {got} {kinds}"
            f"\n  want {want_status} {want_lines}"
        )
        sys.exit(1)
    print(f"ok   {name}")


def held(names):
    n = len(names.split(", "))
    return f"Confined once it enforces, each to what Fedora's policy gives it ({n}): {names}"


FREE = (
    "Not confined, as without SELinux; normal where Fedora has no policy, or one that allows"
    " everything "
)
NGINX = "/nix/store/aaaa-nginx/bin/nginx"
SSHD = "/nix/store/bbbb-openssh/bin/sshd"

check(
    "everything where predicted: one line with what is confined",
    {
        "nginx.service": [(10, "httpd_t", NGINX), (11, "httpd_t", NGINX)],
        "sshd.service": [(20, "sshd_t", SSHD)],
    },
    {"nginx.service": "httpd_t", "sshd.service": "sshd_t"},
    [held("nginx, sshd")],
    0,
)

EARLY = (
    " was started before the policy was loaded, and nothing confines it. Reboot; if it is here"
    " again, please report it"
)
check(
    "the name of a program is printed harmlessly",
    {},
    {},
    ["KERNEL 300: /tmp/a\\x1b[2J" + EARLY],
    1,
    others=[(300, "kernel_t", "/tmp/a\x1b[2J")],
)

check(
    "a confined daemon that lost its label",
    {
        "nginx.service": [(10, "unconfined_service_t", NGINX), (11, "unconfined_service_t", NGINX)],
        "sshd.service": [(20, "sshd_t", SSHD)],
    },
    {"nginx.service": "httpd_t", "sshd.service": "sshd_t"},
    [
        f"MISMATCH nginx.service: predicted httpd_t, runs as unconfined_service_t ({NGINX})",
        held("sshd"),
    ],
    1,
)

check(
    "one process in the predicted domain is enough (helpers transition elsewhere)",
    {"postfix.service": [(30, "postfix_master_t", "/m"), (31, "postfix_pickup_t", "/p")]},
    {"postfix.service": "postfix_master_t"},
    [held("postfix")],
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
        held("getty@tty1"),
        FREE + "(2): bar, foo",
    ],
    0,
    normal=["UNCONFINED", "INITRC"],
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
        held("db"),
        FREE + "(1): x",
    ],
    1,
    normal=["UNCONFINED"],
)

check(
    "in the wrong confined domain; the process in a sub-cgroup of the unit",
    {"nginx.service/worker": [(10, "sshd_t", NGINX)]},
    {"nginx.service": "httpd_t"},
    [f"MISMATCH nginx.service: predicted httpd_t, runs as sshd_t ({NGINX})"],
    1,
)

check(
    "an unreadable exe falls back to the command name",
    {"nginx.service": [(10, "init_t", None)]},
    {"nginx.service": "httpd_t"},
    ["MISMATCH nginx.service: predicted httpd_t, runs as init_t ([zombie\\xc3])"],
    1,
)

check(
    "a program left in kernel_t, outside any service; kernel threads run none",
    {"sshd.service": [(20, "sshd_t", SSHD)]},
    {"sshd.service": "sshd_t"},
    ["KERNEL 300: /nix/store/ffff-early/bin/early" + EARLY, held("sshd")],
    1,
    others=[(2, "kernel_t", None), (300, "kernel_t", "/nix/store/ffff-early/bin/early")],
)

# a domain of its own in which the policy refuses nothing is no confinement;
# an X server that a confined service starts does not count
with tempfile.TemporaryDirectory() as root:
    docker = [(10, "container_runtime_t", "/d"), (11, "container_t", "/c")]
    desktop = [(20, "xdm_t", "/sddm"), (21, "xserver_t", "/X")]
    fake(
        root,
        {"docker.service": docker, "display-manager.service": desktop},
        {"docker.service": "container_runtime_t", "display-manager.service": "xdm_t"},
    )
    with open(os.path.join(root, "run/current-system/selinux/domains/unconfined"), "w") as f:
        f.write("docker.service\tcontainer_runtime_t\tcontainer_runtime_exec_t\t/d\n")
        f.write("nvidia.service\txserver_t\txserver_exec_t\t/n\nx.service\tinitrc_t\tt\t/x\n")
    status, out = run(root)
    want = [held("display-manager"), FREE + "(1): docker (but its containers)"]
    assert (status, out.splitlines()[1:]) == (0, want), (status, out)
    assert [f["domain"] for f in json.loads(run(root, "--json")[1])] == ["container_runtime_t"]
    print("ok   a service in a domain that may do everything is not called confined")
    # what is confined now, and in a domain that only logs
    os.makedirs(os.path.join(root, "sys/fs/selinux"))
    os.makedirs(os.path.join(root, "run/current-system/selinux/policy"))
    for path, text in (
        ("sys/fs/selinux/enforce", "1"),
        ("run/current-system/selinux/policy/permissive", "xdm_t\n"),
    ):
        with open(os.path.join(root, path), "w") as f:
            f.write(text)
    line = held("display-manager (permissive)").replace(" once it enforces", "")
    assert run(root, "--why", "true")[1].splitlines()[1] == line, run(root)
    print("ok   what is confined now, and what only logs")

# containers that nothing confines, each once; the others are not named
with tempfile.TemporaryDirectory() as root:
    spc = [(p, "spc_t", "/bin/app") for p in (400, 401, 402, 403, *range(405, 411))]
    fake(root, {}, {}, others=[*spc, (404, "container_t", "/bin/app")])
    docker, podman = (f"{n}-{c * 64}.scope" for n, c in (("docker", "a"), ("libpod", "b")))
    for pid, cgroup in (
        (400, f"system.slice/{docker}"),
        (401, f"system.slice/{docker}"),
        (402, f"machine.slice/{podman}/container"),
        (403, "user.slice/x.scope"),
        (404, f"system.slice/docker-{'c' * 64}.scope"),
        # Quadlet's (--cgroups=split), and docker without systemd's cgroups
        (405, f"system.slice/web.service/libpod-payload-{'d' * 64}"),
        (406, f"system.slice/web.service/libpod-payload-{'d' * 64}/\udcff"),
        (407, f"docker/{'e' * 64}"),
        # LXC, which has a cgroup for each service of the container
        (408, "lxc.payload.web/init.scope"),
        (409, "lxc.payload.web/system.slice/nginx.service"),
        (410, "lxc.payload.db-1.2"),
    ):
        with open(os.path.join(root, f"proc/{pid}/cgroup"), "w", errors="surrogateescape") as f:
            f.write(f"0::/{cgroup}\n")
    status, out = run(root)
    got = [x.split(" in spc_t")[0] for x in out.splitlines()[1:]]
    want = ["docker-aaaaaaaaaaaa", "libpod-bbbbbbbbbbbb", "403 (/bin/app)"]
    want += ["libpod-payload-dddddddddddd", "eeeeeeeeeeee", "lxc.payload.web", "lxc.payload.db-1.2"]
    assert (status, got) == (0, [f"CONTAINER {x}" for x in want]), (status, out)
    # enforcing refuses them nothing
    os.makedirs(os.path.join(root, "sys/fs/selinux"))
    with open(os.path.join(root, "sys/fs/selinux/enforce"), "w") as f:
        f.write("0")
    out = run(root, "--why", "true")[1]
    assert "CONTAINER docker" in out and "CONTAINER above" not in out, out
    print("ok   containers that run unconfined are named, each once")

with tempfile.TemporaryDirectory() as root:
    fake(root, {"a.service": [(1, "unconfined_service_t", "/a")]}, {})
    os.remove(os.path.join(root, "run/current-system/selinux/domains/report.json"))
    status, out = run(root)
    assert (status, out.splitlines()[1:]) == (0, [FREE + "(1): a"]), (
        status,
        out,
    )
    print("ok   no report: units are audited without a prediction")

# the first line says what a report of a problem needs; the build's hint for a
# service that runs unconfined comes with it
with tempfile.TemporaryDirectory() as root:
    fake(
        root,
        {"a.service": [(1, "unconfined_service_t", "/a")]},
        {"a.service": "unconfined_service_t"},
    )

    def put(path, text=""):
        path = os.path.join(root, path)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)

    hint = "MISPLACED a.service: /nix/store/x/bin/a would be a_exec_t as /usr/bin/a"
    put(
        "run/current-system/selinux/domains/report.txt",
        f"{hint}\nMISPLACED aa.service: other\nSTATE r.service: r_t may not\na.service\tx\n",
    )
    put("run/current-system/selinux/mode", "enforcing\n")
    put("run/current-system/nixos-version", "26.11.1")
    put("sys/fs/selinux/enforce", "0")
    put("var/lib/selinux/.relabelled")
    _, out = run(root)
    lines = out.splitlines()
    assert lines[0] == (
        "SELinux: permissive (configured: enforcing), NixOS 26.11.1,"
        " 1 services running, files labelled"
    ), out
    assert hint in lines and "aa.service" not in out, out
    # what a build says once, and `nixos-rebuild boot` where nobody reads it
    assert "STATE r.service: r_t may not" in lines, out
    # domains the configuration keeps permissive: said, and no failure
    declared = "run/current-system/selinux/permissive-domains"
    before = run(root)[0]
    put(declared, "httpd_t myapp_t\n")
    status, out = run(root)
    assert status == before and out.splitlines() == [
        lines[0],
        "Permissive in enforcing mode too (security.selinux.permissiveDomains): httpd_t, myapp_t",
        *lines[1:],
    ], out
    put(declared, "\n")  # none
    assert run(root)[1].splitlines() == lines, run(root)[1]
    # configured to enforce, and does not; a boolean set at run time
    assert run(root)[0] == 1
    put("run/current-system/selinux/policy/booleans", "a_bool=0\nb_bool=1\n")
    put("sys/fs/selinux/booleans/a_bool", "1 1")
    put("sys/fs/selinux/booleans/b_bool", "1 1")
    _, out = run(root)
    assert (
        "BOOLEAN a_bool: on until the next boot, configured off" in out and "b_bool" not in out
    ), out
    put("sys/fs/selinux/enforce", "1")
    assert run(root)[0] == 0
    # permissive as configured is no alarm
    put("sys/fs/selinux/enforce", "0")
    put("run/current-system/selinux/mode", "permissive\n")
    assert run(root)[0] == 0
    put("run/current-system/selinux/mode", "enforcing\n")
    put("sys/fs/selinux/enforce", "0")
    put("var/lib/selinux/relabel-gave-up")
    assert "relabel gave up (journalctl -u selinux-relabel)" in run(root)[1]
    os.unlink(os.path.join(root, "var/lib/selinux/relabel-gave-up"))
    # single files that could not be labelled are no failure, but said
    put("var/lib/selinux/relabel-failures", "/srv/x: Operation not permitted\n")
    first = run(root)[1].splitlines()[0]
    assert first.endswith(
        "files labelled, but not those listed in /var/lib/selinux/relabel-failures"
    ), first
    os.unlink(os.path.join(root, "var/lib/selinux/relabel-failures"))
    os.unlink(os.path.join(root, "var/lib/selinux/.relabelled"))
    assert "relabel not done" in run(root)[1]
    os.unlink(os.path.join(root, "sys/fs/selinux/enforce"))
    assert run(root)[1].startswith("SELinux: off (configured: enforcing)")
    assert run(root)[0] == 1
print("ok   the first line: mode, version, relabel; the build's hint for an unconfined service")

# "May this system enforce?": answered while it is permissive, from the labels,
# the findings and the denials on record; never by saying that it is safe
with tempfile.TemporaryDirectory() as root:
    fake(root, {"a.service": [(1, "unconfined_service_t", "/a")]}, {})
    why = os.path.join(root, "why")

    def put(path, text=""):
        path = os.path.join(root, path)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)

    def answer(found="[]"):
        """the lines after the findings; found: what selinux-why --json prints"""
        put("why", f"#!/bin/sh\n[ \"$*\" = '--all --json' ] && cat <<'EOF'\n{found}\nEOF\n")
        os.chmod(why, 0o755)
        status, out = run(root, "--why", why)
        # in permissive mode as configured, whatever it says, but for files
        # without their labels
        labelled = "files labelled" in out.splitlines()[0]
        assert status == (0 if labelled else 1), (status, out)
        assert " safe" not in out, out
        json.loads(run(root, "--why", why, "--json")[1])
        return out.partition(FREE + "(1): a\n")[2]

    def denial(**more):
        return dict({"source": "httpd_t", "verdict": ["boolean"], "last": 1765530000}, **more)

    clear = "Nothing on record speaks against enforcing. What has not run yet"
    put("sys/fs/selinux/enforce", "0")
    put("run/current-system/selinux/mode", "permissive\n")
    put("var/lib/selinux/.relabelled")
    put("run/audit/auditd.pid")
    # an unconfined service is no obstacle, nor a domain that stays permissive
    put("run/current-system/selinux/permissive-domains", "httpd_t\n")
    assert answer().startswith(clear), answer()
    # nor is what would not be refused: a permissive domain, or allowed since
    gone = [denial(permissive_domain=True), denial(verdict=["fixed"])]
    gone += [denial(verdict=["allowed-now"]), denial(known="reviewed")]
    assert answer(json.dumps(gone)).startswith(clear), answer(json.dumps(gone))
    # what is refused is, also what is no denial (a bad context: no "last")
    error = {"source": None, "verdict": ["selinux-error"]}
    got = answer(json.dumps([*gone, denial(), denial(verdict=["policy"]), error]))
    assert got.startswith(
        "Before you enforce, look at:\n  - 3 kind(s) of denials (?, httpd_t), "
    ), got
    assert clear not in got and "selinux-why --all" in got, got
    # denials that cannot be read are not none
    assert "could not be read" in answer("no JSON"), answer("no JSON")
    os.unlink(why)
    assert "could not be read" in run(root, "--why", why)[1]
    os.unlink(os.path.join(root, "run/audit/auditd.pid"))
    assert "auditd does not run" in answer(), answer()
    put("run/audit/auditd.pid")
    # the build's own finding; a boolean that the next boot sets back
    put("run/current-system/selinux/domains/report.txt", "STATE r.service: r_t may not\n")
    put("run/current-system/selinux/policy/booleans", "a_bool=0\n")
    put("sys/fs/selinux/booleans/a_bool", "1 1")
    assert "  - BOOLEAN, STATE above\n" in answer(), answer()
    os.unlink(os.path.join(root, "run/current-system/selinux/domains/report.txt"))
    put("sys/fs/selinux/booleans/a_bool", "0 0")
    # files that lack their labels, or will: in the first line too
    for name, text in (
        ("var/lib/selinux/relabel-pending", "labels out of date"),
        (".autorelabel", "relabel at the next boot"),
        ("var/lib/selinux/autorelabel", "relabel at the next boot"),
        ("var/lib/selinux/relabel-gave-up", "relabel gave up"),
    ):
        put(name)
        assert f"look at:\n  - {text}" in answer(), (name, answer())
        assert text in run(root)[1].splitlines()[0], run(root)[1]
        os.unlink(os.path.join(root, name))
    put("var/lib/selinux/relabel-failures", "/srv/x: Operation not permitted\n")
    assert "look at:\n  - the files that could not be labelled: " in answer(), answer()
    os.unlink(os.path.join(root, "var/lib/selinux/relabel-failures"))
    os.unlink(os.path.join(root, "var/lib/selinux/.relabelled"))
    assert "  - relabel not done\n" in answer(), answer()
    # a system that enforces, or runs without SELinux, does not ask
    for mode in ("1", None):
        put("sys/fs/selinux/enforce", mode or "")
        out = run(root, "--why", why)[1]
        assert "enforcing. What" not in out and "Before you enforce" not in out, out
    # but one that enforces does not pass over what it refused
    put("sys/fs/selinux/enforce", "1")
    got = answer(json.dumps([*gone, denial()]))
    assert got.startswith("To look at: 1 kind(s) of denials (httpd_t), "), got
    assert answer(json.dumps(gone)) == "", answer(json.dumps(gone))

    # with the date somebody last looked: only what was refused after it, and
    # that is a failure (a timer's unit fails until somebody looks)
    def refused(found, *extra):
        put("why", f"#!/bin/sh\ncat <<'EOF'\n{json.dumps(found)}\nEOF\n")
        os.chmod(why, 0o755)
        return run(root, "--why", why, *extra)

    put("run/current-system/selinux/mode", "enforcing\n")
    put("var/lib/selinux/.relabelled")
    seen = os.path.join(root, "var/lib/selinux/denials-seen")
    logged = denial(permissive=True, source="logged_t")
    assert refused([denial(), logged])[0] == 0
    put("var/lib/selinux/denials-seen")
    os.utime(seen, (1765529999,) * 2)
    old = denial(source="old_t", last=1765529998)
    status, out = refused([*gone, old, logged, denial()])
    assert status == 1 and "To look at: 1 kind(s) of denials (httpd_t), " in out, out
    assert "(refused since 2025-12-1" in out and "sudo touch /var/lib/selinux/denials-seen" in out
    status, out = refused([denial()], "--json")
    assert status == 1 and json.loads(out) and "To look at" not in out, out
    status, out = refused([*gone, old, logged])
    assert status == 0 and "To look at" not in out, out
    os.utime(seen, (1765530001,) * 2)
    assert refused([denial()])[0] == 0
    # what cannot be known is not "nothing"
    os.unlink(why)
    assert run(root, "--why", why)[0] == 1
    refused([])
    os.unlink(os.path.join(root, "run/audit/auditd.pid"))
    assert run(root, "--why", why)[0] == 1
    # a system that is permissive as configured refused nothing
    put("run/current-system/selinux/mode", "permissive\n")
    put("sys/fs/selinux/enforce", "0")
    put("run/audit/auditd.pid")
    os.utime(seen, (1765529999,) * 2)
    assert refused([denial()])[0] == 0
print("ok   what speaks against enforcing, and no promise when nothing does")

check(
    "a program name with control characters and bytes that are not UTF-8",
    {"x.service": [(10, "init_t", b"/tmp/a\n\x1b[2J\xff".decode("utf-8", "surrogateescape"))]},
    {"x.service": "httpd_t"},
    ["MISMATCH x.service: predicted httpd_t, runs as init_t (/tmp/a\\x0a\\x1b[2J\\xff)"],
    1,
)

# Not root: /proc/<pid>/exe of another user's process cannot be read, kernel
# threads' included, so the KERNEL check cannot tell a program from a thread.
spec = importlib.util.spec_from_file_location("audit", TOOL)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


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
    os.makedirs(os.path.join(root, "sys/fs/selinux"))
    with open(os.path.join(root, "sys/fs/selinux/enforce"), "w") as f:
        f.write("0")
    status, out, err = main_as(1000, root, True)
    assert status == 1, (status, out, err)
    assert "KERNEL check" in err and "sudo" in err, err
    # nor does it answer from half of what it needs
    assert "against enforcing were left out" in err and "nforc" not in out, out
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
    assert (status, out.splitlines()[1:], err) == (0, [], ""), (status, out, err)
    os.unlink(os.path.join(root, "var/lib/selinux/.relabelled"))
    assert main_as(0, root, False)[0] == 1
print("ok   root, only kernel threads in kernel_t: nothing to report, exits 0")
