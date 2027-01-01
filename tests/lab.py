# NixOS test script. MAKE_ROOT_IMAGE (a program, writes the root image), QEMU_IMG,
# DISK_NAME, EXTRA_DISKS (images for the VM's empty disks), ALICE_KEY (alice's ssh
# key, mkRelabelMounts), BREAK_IN (examples/break-in.sh),
# PART (one part of the enforcing test, see checks), NEW_PATH_TYPE (the type a
# store path is born with), CONFINED_NIX (security.selinux.nixForConfinedLogins),
# ALICE_SEUSER (the SELinux user alice logs in as) and DESKTOP (run the desktop
# checks instead, or with "impermanence" those of a tmpfs root, with "etc-overlay"
# and "etc-overlay-immutable" those of NixOS' /etc overlay, with "nixos-init"
# those of nixos-init, with "image" those of an image-based system, with
# "upgrade" those of an upgrade from the previous release, OLD_SYSTEM, to
# NEW_SYSTEM and back) are prepended by tests/lib.nix.
#
# Two ways to use it:
#  * as an automated check (default): boot and assert the claims made in the
#    notes (see `checks` below);
#  * as a lab (SELINUX_LAB=<dir> in the environment): boot, then serve shell
#    commands dropped into <dir>/cmd/ until <dir>/quit appears. This keeps one
#    VM alive across many experiments, which matters without KVM.
import hashlib
import json
import os
import re
import shlex
import subprocess
import time
from contextlib import contextmanager

LAB = os.environ.get("SELINUX_LAB")

# A failed subtest does not end the test: the next one runs, and the test fails
# at the end, naming every subtest that failed. Under TCG (aarch64 in CI) a run
# takes hours; one that stops at its first failure finds one problem per run.
# A failure can leave the system in a state the next subtests trip over: the
# first one in the log is the one to read first. Not when the VM no longer
# answers, nor after MAX_FAILED failures: what would follow is only timeouts.
FAILED = []
MAX_FAILED = 3
driver_subtest = subtest


@contextmanager
def subtest(name):
    try:
        with driver_subtest(name):
            yield
    except AssertionError as e:
        # the message too: by the end, a CI log's tail may no longer reach it
        FAILED.append(f"{name}: {str(e)[:2000]}")
        if len(FAILED) >= MAX_FAILED or not answers():
            raise
        print(f"subtest failed, going on with the next one: {name}")


def wait_running(timeout=None):
    """Until systemd says the system is running. A system that came up
    degraded fails at once (after 30 s of it, a unit's restart included),
    naming its failed units, instead of after the whole timeout."""
    end = time.monotonic() + (timeout or (600 if SLOW else 300))
    degraded = None
    while True:
        state = machine.execute("systemctl is-system-running")[1].strip()
        if state == "running":
            return
        now = time.monotonic()
        degraded = (degraded or now) if state == "degraded" else None
        if (degraded and now - degraded >= 30) or now >= end:
            failed = machine.execute(
                "systemctl --failed --no-legend --no-pager;"
                " journalctl -b -p warning -n 40 --no-pager -o short-monotonic"
            )[1]
            raise AssertionError(f"the system is {state}, not running:\n{failed}")
        time.sleep(2)


def answers():
    """Whether the VM is up and its shell answers (not booting anew)."""
    if not machine.booted or not machine.connected:
        return False
    try:
        return machine.execute("true", timeout=120)[0] == 0
    except Exception:
        return False


# security.selinux.store.trust = "system": new store paths are not installed
# software until a system generation containing them has been activated.
TWO_TIER = NEW_PATH_TYPE == "nix_store_t"
BORN = f"system_u:object_r:{NEW_PATH_TYPE}:s0"
# installed software, and store content without a label of its own
STORE_TYPE = "bin_t"
BOOT_TIMEOUT = int(os.environ.get("SELINUX_BOOT_TIMEOUT", "3600"))
# Without KVM (TCG: aarch64 in CI, a local run without /dev/kvm) everything
# takes several times as long. With it, what hangs is given up sooner.
SLOW = not os.access("/dev/kvm", os.R_OK | os.W_OK)
# -n: the commands below run in the test driver's shell, whose stdin is the
# channel the driver sends its commands on. An ssh client left reading it (one
# is kept running in the background further down) swallows them now and then.
SSH = "ssh -n -o StrictHostKeyChecking=no -o BatchMode=yes"


def prepare_disk():
    os.makedirs(machine.state_dir, exist_ok=True)
    disk = os.path.join(machine.state_dir, os.path.basename(DISK_NAME))
    # A root file system grows into 10G; an image (mkImage) keeps its size,
    # which is where its partition table ends. (a table: see SUITES)
    size = {"image": ""}.get(DESKTOP, "10G")
    if not os.path.exists(disk):
        image = os.path.join(machine.state_dir, "root.img")
        subprocess.run([MAKE_ROOT_IMAGE, image], check=True)
        subprocess.run(
            [QEMU_IMG, "create", "-f", "qcow2", "-b", image, "-F", "raw", disk]
            + ([size] if size else []),
            check=True,
        )
    # what the VM's empty disks hold (qemu-vm.nix makes one only where none is)
    for i, image in enumerate(EXTRA_DISKS):
        subprocess.run(
            [
                QEMU_IMG,
                "create",
                "-f",
                "qcow2",
                "-b",
                image,
                "-F",
                "raw",
                os.path.join(machine.state_dir, f"empty{i}.qcow2"),
            ],
            check=True,
        )


def boot():
    machine.start()
    # The driver waits 300 s for the root shell, initrd included. Without KVM
    # the initrd alone can take longer: on the first boot it labels the whole
    # store (aarch64 in CI runs under TCG). Wait for the switch to the real
    # root first. An initrd that reaches emergency mode still fails after the
    # 300 s; one that hangs before either line fails after BOOT_TIMEOUT.
    machine.wait_for_console_text(r"Switching root\.|emergency mode", timeout=BOOT_TIMEOUT)
    # The driver then gives the root shell 300 s to answer. Under TCG the
    # first boot of the full lab starts dozens of services before it (once
    # 300 s were not enough): wait for the shell's own first line instead.
    if SLOW:
        machine.wait_for_console_text(
            r"connecting to host\.\.\.|emergency mode", timeout=BOOT_TIMEOUT
        )
    machine.wait_for_unit("multi-user.target", timeout=BOOT_TIMEOUT)


# The suites that begin as a user's machine does: the boot that labels the
# files for the first time is permissive by itself (first_boot). All others
# enforce from the start.
FIRST_BOOT = ("containers", "impermanence", "nixos-init")
FIRST_BOOT_RAN = "this boot labelled the files for the first time"


def first_boot():
    """The boot that labelled the files for the first time runs permissive and
    says so in the log, to every login and in selinux-audit. No failed unit.
    The next boot enforces, and says nothing of it."""

    def said():
        journal = machine.succeed("journalctl -b -o cat -u selinux-first-boot")
        return journal, machine.succeed("script -qec 'su - alice -c true' /dev/null")

    with subtest("the boot of the first labelling is permissive, and says so"):
        assert machine.succeed("getenforce").strip() == "Permissive"
        journal, notice = said()
        assert FIRST_BOOT_RAN in journal, journal
        assert "Reboot to turn enforcing on." in notice and "WARNING" not in notice, notice
        status, out = machine.execute("selinux-audit")
        assert status == 1 and "reboot to turn enforcing on" in out, out
        wait_running()
        # permissive from the policy load on: nothing was refused before the
        # unit above ran. (The kernel keeps the early records for auditd.)
        machine.succeed("grep -q '^type=MAC_POLICY_LOAD ' /var/log/audit/audit.log")
        refusals = [r for _, r, avc in records() if avc["fields"].get("permissive") == "0"]
        assert not refusals, refusals
        # the configuration that said so is gone again, and neither a switch
        # nor a restart by hand makes an enforcing system permissive with it
        machine.fail("mountpoint -q /etc/selinux")
        machine.succeed("grep -qx SELINUX=enforcing /etc/selinux/config")
        # what lay below it has its labels too: every login reads it
        for path in ("/etc/selinux", "/etc/selinux/config", "/etc/selinux/targeted"):
            want = machine.succeed(f"matchpathcon -n {path}").strip()
            assert label(path) == want, (path, label(path), want)
        machine.succeed("setenforce 1")
        machine.succeed("systemctl restart selinux-first-boot.service")
        machine.succeed("systemctl daemon-reload && systemctl start sysinit.target")
        assert machine.succeed("getenforce").strip() == "Enforcing"
        machine.succeed("setenforce 0")

    with subtest("the next boot enforces"):
        machine.shutdown()
        boot()
        assert machine.succeed("getenforce").strip() == "Enforcing"
        journal, notice = said()
        assert FIRST_BOOT_RAN not in journal, journal
        assert "SELinux" not in notice, notice
        log = machine.succeed("journalctl -b -o cat -u selinux-relabel")
        assert "relabelling all file systems" not in log, log


def serve(lab):
    os.makedirs(lab + "/cmd", exist_ok=True)
    os.makedirs(lab + "/out", exist_ok=True)
    with open(lab + "/ready", "w") as f:
        f.write("ready\n")
    while not os.path.exists(lab + "/quit"):
        for name in sorted(os.listdir(lab + "/cmd")):
            if name.endswith(".tmp"):
                continue
            path = lab + "/cmd/" + name
            with open(path) as f:
                cmd = f.read()
            os.unlink(path)
            try:
                if cmd.strip() == "!reboot":
                    machine.shutdown()
                    boot()
                    status, out = 0, "rebooted\n"
                elif cmd.strip() == "!crash-reboot":
                    machine.crash()
                    boot()
                    status, out = 0, "rebooted after crash\n"
                elif cmd.startswith("!type "):
                    # type on the VM's keyboard (virtual console); "\n" is Enter
                    machine.send_chars(cmd[len("!type ") :].rstrip("\n").replace("\\n", "\n"))
                    status, out = 0, "typed\n"
                elif cmd.strip() == "!screen":
                    status, out = 0, machine.get_tty_text("1")
                elif cmd.startswith("!py\n"):
                    # Python with this file's helpers, such as a subtest's
                    # body (`with subtest(...)` included), tried in the
                    # running VM before a CI run: tests/lab/try-subtest
                    status, out = run_python(cmd[len("!py\n") :])
                else:
                    status, out = machine.execute(cmd, timeout=3000)
            except Exception as e:  # keep the lab alive whatever happens
                status, out = 255, f"lab: exception: {e!r}\n"
            with open(lab + "/out/" + name + ".out", "w") as f:
                f.write(out)
            with open(lab + "/out/" + name + ".status.tmp", "w") as f:
                f.write(str(status))
            os.rename(lab + "/out/" + name + ".status.tmp", lab + "/out/" + name + ".status")
        time.sleep(0.2)
    os.unlink(lab + "/ready")


def run_python(code):
    """Run code in this file's globals; its output and whether it passed. A
    subtest that fails is recorded in FAILED, not raised: report that too."""
    import contextlib
    import io
    import traceback

    failed = len(FAILED)
    buf = io.StringIO()
    status = 0
    with contextlib.redirect_stdout(buf):
        try:
            exec(compile(code, "<lab>", "exec"), globals())
        except BaseException:
            traceback.print_exc(file=buf)
            status = 1
    for f in FAILED[failed:]:
        buf.write(f"FAILED {f}\n")
        status = 1
    return status, buf.getvalue()


def context_of(pid):
    return machine.succeed(f"tr -d '\\0' < /proc/{pid}/attr/current").strip()


def unit_context(unit):
    pid = machine.succeed(f"systemctl show -p MainPID --value {unit}").strip()
    assert pid not in ("", "0"), f"{unit} has no main process"
    return context_of(pid)


def wait_unit_context(unit, domain):
    """Right after a (re)start the main PID can still be the forked child that
    has not executed the daemon yet."""
    for _ in range(60):
        ctx = unit_context(unit)
        if f":{domain}:" in ctx:
            return ctx
        time.sleep(1)
    raise AssertionError(f"{unit} runs as {ctx}, expected {domain}")


def label(path, missing=None):
    """The label of `path` (not followed if a link). A path without one (or
    none at all) fails, unless `missing` is given: that is returned instead."""
    status, out = machine.execute(f"getfattr -h --only-values -n security.selinux {path}")
    if status != 0 and missing is not None:
        return missing
    assert status == 0, f"{path}: no label"
    return out.replace("\0", "").strip()


def label_audit(paths):
    """restorecon in dry-run mode lists everything whose label differs from
    what the file contexts say. Nothing should. A file mislabelled on
    purpose, walked last, must be listed (restorecon ran, and to the end).
    Its errors are shown; any but a path that is not there (given, or gone
    during the walk) fails."""
    probe = "/run/label-audit-probe"
    machine.succeed(f"touch {probe} && chcon -t tmp_t {probe}")
    # (it exits 255 for a path given that is not there, and goes on; its
    # errors come with the rest: setfiles_t may not write a file in /run)
    _, out = machine.execute(f"restorecon -R -n -v {paths} {probe} 2>&1")
    machine.succeed(f"rm -f {probe}")
    said = re.compile(r"^(Would relabel |Warning no default label for )")
    err = [x for x in out.split("\n") if x.strip() and not said.match(x)]
    if err:
        print(f"restorecon -R -n -v {paths}:\n" + "\n".join(err))
    gone = re.compile(r"^\S*restorecon: (open|lstat)\(.*\) failed: No such file or directory$")
    errors = [x for x in err if not gone.match(x)]
    assert not errors, "\n".join(errors[:20])
    probed = [x for x in out.split("\n") if x.startswith(f"Would relabel {probe} from ")]
    assert probed and ":tmp_t:" in probed[0], f"restorecon did not list {probe}:\n{out[-2000:]}"
    # a socket PID 1 creates for systemd-oomd before that runs
    known = ("/run/systemd/io.systemd.ManagedOOM", probe)
    differing = [
        line
        for line in out.split("\n")
        if line.startswith("Would relabel") and not any(k in line for k in known)
    ]
    assert not differing, "\n".join(differing[:20])


def audit_offset():
    """Where the audit log ends now (it survives reboots, and denials() reads
    all of it): denials(since=...) then reads only what came after."""
    audit_not_rotated()
    return int(machine.succeed("stat -c %s /var/log/audit/audit.log").strip())


def audit_not_rotated():
    """denials() reads one file, and offsets into it (audit_offset, SKIP)
    hold only while auditd has not rotated it (max_log_file, 8 MB by
    default; the test writes about 2 MB)."""
    machine.fail("test -e /var/log/audit/audit.log.1")


def vm_python():
    """A Python on the VM (the system has none on its PATH): the one the
    module's store labeller runs with."""
    return machine.succeed(
        "grep -o '/nix/store/[^/]*-python3-[^/]*' "
        "/run/current-system/selinux/apply-labels | head -1"
    ).strip()


# Runs selinux-relabel-paths (argv[1]) on dir/cache in the directory argv[2],
# and puts the symbolic link `link` in the place of dir once the script has
# looked at the path: it is stopped when it has just become setfiles, which
# reads the file contexts (some ms) before it opens the path.
SWAPPED = """
import os, signal, subprocess, sys
script, own = sys.argv[1:]
p = subprocess.Popen([script, own + "/dir/cache"], stderr=subprocess.PIPE, text=True)
while open(f"/proc/{p.pid}/comm").read().strip() != "setfiles":
    assert p.poll() is None, p.communicate()
os.kill(p.pid, signal.SIGSTOP)
stopped = os.waitid(os.P_PID, p.pid, os.WSTOPPED | os.WEXITED | os.WNOWAIT)
assert stopped.si_code == os.CLD_STOPPED, stopped
os.rename(own + "/dir", own + "/was")
os.rename(own + "/link", own + "/dir")
os.kill(p.pid, signal.SIGCONT)
err = p.communicate()[1]
print("status", p.returncode, err)
"""


MISMATCHED = """
import os, sys
bad = []
for line in open(sys.argv[1]):
    ctx, p = line.rstrip("\\n").split("\\t", 1)
    try:
        cur = os.getxattr(p, "security.selinux", follow_symlinks=False)
    except OSError:
        continue
    if cur.rstrip(b"\\0").decode() != ctx:
        bad.append(p)
print(len(bad), *sorted(bad)[:20])
"""


def mismatched():
    """The running system's store labels that differ from its manifest
    (empty files, for instance, never get theirs): the count, then up to 20."""
    return machine.succeed(
        f"{vm_python()}/bin/python3 -I -c '{MISMATCHED}'"
        " /run/current-system/selinux/labels/manifest.tsv"
    ).split()


# The services selinux-audit compares: those running with a confined
# prediction (its own functions, from its store path). An audit that compares
# none passes anything.
AUDITED = """
import importlib.util, sys
spec = importlib.util.spec_from_file_location("audit", sys.argv[1])
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)
want = audit.read_report(audit.REPORT, [])
unchecked = audit.UNCONFINED | {"unresolved", "", None}
print(sum(want.get(u) not in unchecked for u in audit.units(audit.CGROUP)))
"""


def selinux_audit():
    """selinux-audit finds every service where the build predicted (exit
    status 0, no MISMATCH), and it compared some; its output."""
    status, out = machine.execute("selinux-audit")
    print(out)
    assert status == 0 and "MISMATCH" not in out, out
    tool = machine.succeed(
        "grep -o '/nix/store/[^ ]*/selinux-audit.py' \"$(command -v selinux-audit)\""
    ).strip()
    n = int(machine.succeed(f"{vm_python()}/bin/python3 -I -c '{AUDITED}' {tool}"))
    print(f"selinux-audit compared {n} services")
    assert n > 0, "selinux-audit compared no service: its check passes anything"
    return out


# Walks every file system that stores labels (not the store, which the module
# labels itself, nor /proc, /sys, /dev, /run or anything else without labels
# on disk; the /etc overlay, whose layers do), each directory once
# (/persist-root and impermanence's /persist show the same trees again), and
# lists what has no label: unlabeled_t (a label the policy does not know) or
# file_t (none at all).
UNLABELED_SCAN = r"""
import os, sys
LABELLED = {"ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "bcachefs", "zfs", "jfs",
    "tmpfs", "overlay"}
PRUNE = ("/nix", "/proc", "/sys", "/dev", "/run")
fstype = {}
with open("/proc/self/mountinfo") as f:
    for line in f:
        a, b = line.split(" - ", 1)
        point = a.split()[4]
        for esc, ch in (("\\040", " "), ("\\011", "\t"), ("\\012", "\n"), ("\\134", "\\")):
            point = point.replace(esc, ch)
        fstype[os.fsencode(point)] = b.split()[0]
seen = set()
for p in PRUNE + ("/nix/store",):
    try:
        st = os.stat(p)
        seen.add((st.st_dev, st.st_ino))
    except OSError:
        pass
found, files = [], 0

def check(path):
    global files
    files += 1
    try:
        ctx = os.getxattr(path, "security.selinux", follow_symlinks=False)
    except FileNotFoundError:
        return
    except OSError as e:
        found.append((e.strerror, path))
        return
    ctx = ctx.rstrip(b"\0").decode()
    t = ctx.split(":")[2] if ctx.count(":") >= 3 else ctx
    if t in ("unlabeled_t", "file_t"):
        found.append((ctx, path))

def walk(d):
    try:
        st = os.stat(d, follow_symlinks=False)
    except OSError:
        return
    key = (st.st_dev, st.st_ino)
    if key in seen or fstype.get(d, "ext4") not in LABELLED:
        return
    seen.add(key)
    check(d)
    try:
        entries = list(os.scandir(d))
    except OSError as e:
        found.append((e.strerror, d))
        return
    for e in entries:
        if e.is_dir(follow_symlinks=False):
            walk(e.path)
        else:
            check(e.path)

sys.setrecursionlimit(100000)
walk(b"/")
for ctx, path in found[:50]:
    print("UNLABELED", ctx, repr(path))
print(f"scanned {files} files, {len(found)} without a label")
"""


def unlabeled_scan():
    machine.succeed(f"cat > /tmp/unlabeled-scan.py <<'EOS'\n{UNLABELED_SCAN}EOS")
    out = machine.succeed(f"{vm_python()}/bin/python3 -I /tmp/unlabeled-scan.py")
    machine.succeed("rm /tmp/unlabeled-scan.py")
    print(out)
    assert "UNLABELED" not in out and " 0 without a label" in out, out


def relabel_failures():
    """Nothing systemd was asked to relabel after loading the policy failed
    (this boot): a read-only mount in the module's list (the /etc overlay's
    image, systemd's credentials) logs an error for every entry. PID 1's: a
    user_u login's manager logs the same for a sandboxed unit's private /tmp,
    which it may not label (the subtest on user units)."""
    out = machine.succeed(
        "journalctl -b -o cat _PID=1 | grep 'Unable to fix SELinux security context' || true"
    )
    assert out.strip() == "", out[:2000]
    # (that the check can see one: this systemd still says it so, and the
    # journal holds PID 1's messages of this boot)
    machine.succeed(
        "grep -rqF 'Unable to fix SELinux security context'"
        " /run/current-system/systemd/lib/systemd/"
    )
    # (one line, all of it read: grep -q would end the pipe early, and the
    # driver runs with pipefail)
    machine.succeed("journalctl -b -o cat -n 1 _PID=1 | grep .")


# The fields of an AVC record: `key=value`, the value quoted, or (the raw log)
# hex-encoded when it holds a space or other unusual bytes. A D-Bus denial
# (USER_AVC) has the same fields inside msg='...'.
AVC = re.compile(r"avc:  denied  \{ ([^}]*)\} for (.*)")
# What the policy refused without an AVC: a context that is not valid (a
# transition into it, a login's), a bounded transition (SELINUX_ERR, from
# the kernel; USER_SELINUX_ERR, from a program such as systemd or sshd)
SELINUX_ERR = re.compile(r"type=(?:USER_)?SELINUX_ERR msg=audit\([^)]*\): (.*)")
AVC_FIELD = re.compile(r"(\w+)=(\"[^\"]*\"|[^ '\x1d]+)")
HEX = re.compile(r"(?:[0-9A-F]{2})+")
# what denials() reads: AVC and USER_AVC lines, SELINUX_ERR and USER_SELINUX_ERR
RECORDS = r"avc:  denied|type=(USER_)?SELINUX_ERR "


def parse_avc(line):
    """An AVC line as a dict: the permissions asked for (a set), the types of
    the source and target contexts, the class, and the record's other fields
    (comm, name, path, exe, ...), unquoted and decoded. A SELINUX_ERR or
    USER_SELINUX_ERR line the same way, its permission "selinux_err". None
    for other lines."""
    m = AVC.search(line)
    if m:
        perms, rest = m.group(1).split(), m.group(2)
    else:
        err = SELINUX_ERR.search(line)
        if not err:
            return None
        perms, rest = ["selinux_err"], err.group(1)
    fields = {}
    # auditd appends its enriched fields (UID="root", ...) after a 0x1d byte
    for key, value in AVC_FIELD.findall(rest.split("\x1d")[0]):
        if value.startswith('"'):
            value = value[1:-1]
        elif key in ("comm", "name", "path", "exe") and HEX.fullmatch(value):
            value = bytes.fromhex(value).decode(errors="replace")
        fields.setdefault(key, value)

    def type_of(key):
        parts = fields.get(key, "").split(":")
        return parts[2] if len(parts) > 2 else "?"

    return dict(
        perms=frozenset(perms),
        # a USER_SELINUX_ERR names the program's context subj, a refused
        # transition's SELINUX_ERR oldcontext and newcontext
        source=type_of(next((k for k in ("scontext", "subj", "oldcontext") if k in fields), "")),
        target=type_of("tcontext" if "tcontext" in fields else "newcontext"),
        tclass=fields.get("tclass", "?"),
        fields=fields,
    )


ANY = None


def expect(source, target, tclass, perms, **fields):
    """An expected denial: exactly this source type, target type and class,
    some of these permissions (a space-separated list) and nothing else, and
    each of `fields` (comm=, name=, ...) exactly as given. A source or target
    of ANY matches every type: only where that type cannot be known (the
    transition checks in HIDDEN, a probe of a reused process ID)."""
    return dict(
        source=source, target=target, tclass=tclass, perms=frozenset(perms.split()), fields=fields
    )


def describe(e):
    """An entry of expect() as one line."""
    fields = " ".join(f"{k}={v}" for k, v in e["fields"].items())
    return (
        f"{e['source']} {e['target']}:{e['tclass']} {{ {' '.join(sorted(e['perms']))} }} {fields}"
    )


def expected_by(avc, entries):
    """The first of `entries` that `avc` (parse_avc) matches, or None."""
    for e in entries:
        if (
            e["source"] in (ANY, avc["source"])
            and e["target"] in (ANY, avc["target"])
            and avc["tclass"] == e["tclass"]
            and avc["perms"] <= e["perms"]
            and all(avc["fields"].get(k) == v for k, v in e["fields"].items())
        ):
            return e
    return None


# Stretches of the audit log (byte offsets) that denials() does not read: the
# time the system ran with the policy linked without dontaudit rules, whose
# denials the subtest that switched to it has checked against a list of its own.
SKIP = []
# Denials a step provoked on purpose, each expected in that step's stretch of
# the audit log only (audit_window): (start, end, entries of expect())
ACKNOWLEDGED = []


def records(since=0):
    """The denials (parse_avc) in the audit log after byte offset `since`, as
    (offset, line, parsed). A log that is missing or empty fails: no denials
    would then prove nothing."""
    audit_not_rotated()
    log = "/var/log/audit/audit.log"
    # The test driver's shell is a virtio console, whose output QEMU drops
    # (hw/char/virtio-console.c, flush_buf) while the driver is slow to read
    # it: one record then ends in the middle of another (seen as
    # "tcontext=system_u:system_r:unconfpid=..."), while the log itself is
    # whole. The guest sends the checksum of what it read first; a read that
    # does not match it is done again. grep exits 1 when nothing matches, 2 on
    # an error.
    found_file = "/tmp/lab-records"
    for _ in range(5):
        out = machine.succeed(
            f"test -s {log} && {{ tail -c +{since + 1} {log} | grep -ab -E '{RECORDS}'"
            f" || test $? -le 1; }} > {found_file} && sha256sum < {found_file}"
            f" && cat {found_file} && rm {found_file}"
        )
        digest, _, out = out.partition("\n")
        if hashlib.sha256(out.encode()).hexdigest() == digest.split(" ")[0]:
            break
        print(f"audit records read at offset {since}: checksum mismatch, reading again")
    else:
        raise AssertionError(
            f"the audit records after offset {since} arrived damaged 5 times"
            " (or hold bytes that are not UTF-8)"
        )
    found = []
    # split on newlines only: auditd appends its enriched fields after a 0x1d
    # byte, which str.splitlines() would treat as a line break
    for entry in out.split("\n"):
        offset, _, line = entry.partition(":")
        avc = parse_avc(line)
        if avc is not None:
            found.append((since + int(offset), line, avc))
    return found


def denials(exclude, expected=(), since=0):
    """Denials in the audit log (AVC, USER_AVC, SELINUX_ERR and
    USER_SELINUX_ERR) whose source type is not in `exclude` and that match no
    entry of `expected` (expect()), nor one a step acknowledged in its own
    stretch of the log (audit_window): a denial the test provokes on purpose,
    or one upstream's policy makes on purpose. With `since`, only those logged
    after that byte offset (audit_offset)."""
    found = []
    for at, line, avc in records(since):
        if any(start <= at < end for start, end in SKIP):
            continue
        if any(s <= at < e and expected_by(avc, exp) for s, e, exp in ACKNOWLEDGED):
            continue
        if avc["source"] not in exclude and expected_by(avc, expected) is None:
            found.append(line)
    return found


class Window:
    """A step's stretch of the audit log: from where the log ended when the
    step began (audit_window) to where it ends once its denials are in."""

    def __init__(self):
        self.start = audit_offset()

    def expect(self, *entries, wait=30):
        """Each of `entries` (expect()) was logged in this window: the step was
        refused by SELinux, not by something else. auditd writes a record
        some time after the event: wait for it. They are then expected here,
        and here only (a denial of the kind outside a window fails)."""
        assert entries, "a refusal needs the denial that refuses it"
        deadline = time.monotonic() + wait
        while True:
            seen = [avc for _, _, avc in records(self.start)]
            missing = [e for e in entries if not any(expected_by(a, [e]) for a in seen)]
            if not missing or time.monotonic() > deadline:
                break
            time.sleep(1)
        assert not missing, (
            f"no denial {[describe(e) for e in missing]} in this step:"
            " refused, but not by SELinux?"
            f" It logged:\n{summary([line for _, line, _ in records(self.start)])}"
        )
        self.may(*entries)

    def may(self, *entries):
        """Each of `entries` (expect()) is expected in this window, up to now,
        whether or not it was logged."""
        ACKNOWLEDGED.append((self.start, audit_offset(), entries))

    def clean(self):
        """Nothing but the known denials (KNOWN) in this window."""
        unexpected = denials(**KNOWN, since=self.start)
        assert not unexpected, explain(unexpected)


def audit_window():
    """Where the audit log ends now: what the step that follows logs (Window)."""
    return Window()


def refused(cmd, *entries):
    """Runs `cmd`, which must fail, and fail because SELinux refused it: each
    of `entries` (expect()) logged meanwhile. Returns its output."""
    w = audit_window()
    out = machine.fail(cmd)
    w.expect(*entries)
    return out


def allowed(cmd):
    """Runs `cmd`, which must succeed without a denial (but KNOWN's). Returns
    its output."""
    w = audit_window()
    out = machine.succeed(cmd)
    w.clean()
    return out


@contextmanager
def stand_ins(work, *domains):
    """Copies of bash labelled as daemons' programs (x_exec_t for the domain
    x_t), which run as the daemon would, below `work` (removed after). Gives a
    function (domain, action, path, user=None): "read" or "append" on `path`
    in that domain, as root or `user`; 0 when it worked, 13 when it was
    refused (EACCES)."""
    # `work` is tmp_t, which the domains may search (not initrc_tmp_t, what
    # the test's shell creates there)
    machine.succeed(f"mkdir -p {work} && chcon -t tmp_t {work}")
    for action, redirect in {"read": "<", "append": ">>"}.items():
        for domain in domains:
            script = f"{work}/{domain}.{action}"
            exec_type = f"{domain.removesuffix('_t')}_exec_t"
            machine.succeed(
                f'echo \'err=$( {{ : {redirect} "$1"; }} 2>&1 ) && exit 0;'
                f' case $err in *"Permission denied"*) exit 13;; esac; exit 1\' > {script}'
                f" && cp $(readlink -f /run/current-system/sw/bin/bash) {work}/{domain}"
                f" && chcon -t {exec_type} {script} {work}/{domain}"
            )

    def run(domain, action, path, user=None):
        switch_user = f"setpriv --reuid={user} --regid={user} --init-groups " if user else ""
        # (without SHELL bash looks its user up, which not every domain may;
        # setsid: a daemon has no terminal, the test's shell has the console)
        return machine.execute(
            f"SHELL=/bin/sh setsid -w {switch_user}runcon"
            f" system_u:system_r:{domain}:s0 {work}/{domain}"
            f" {work}/{domain}.{action} {path} </dev/null >/dev/null 2>&1"
        )[0]

    try:
        yield run
    finally:
        machine.succeed(f"rm -rf {work}")


def summary(lines):
    """Denials, one line per distinct kind: what the allowlists are made of."""
    kinds = set()
    for line in lines:
        avc = parse_avc(line)
        if avc:
            f = avc["fields"]
            extra = " ".join(f"{k}={f[k]}" for k in ("comm", "name") if k in f)
            kinds.add(
                f"{avc['source']} {avc['target']}:{avc['tclass']}"
                f" {{ {' '.join(sorted(avc['perms']))} }} {extra}"
            )
    return "\n".join(sorted(kinds))


def explain(lines):
    """Denials as the assertion message: each with its whole audit event
    (SYSCALL, PATH, PROCTITLE: which program, which call, which file), which
    the AVC line alone does not say."""
    out = []
    for line in lines[:20]:
        out.append(line)
        m = re.search(r"msg=audit\([0-9.]+:([0-9]+)\)", line)
        if m:
            event = machine.succeed(f"ausearch -i -a {m.group(1)} 2>/dev/null || true").strip()
            out.append("  " + event.replace("\n", "\n  "))
    return "\n".join(out)


# A builder (the confined-build subtest) doing what builds and their test
# suites do beyond reading the store and writing their output: work in the
# build directory, set up an io_uring, a userfaultfd, a key, a link, a FIFO
# and a socket in /dev/shm, and nested namespaces as bubblewrap does (a user,
# mount and network namespace, a tmpfs and a bind mount in it, port 80 bound
# there). Each probe prints ok or the errno it got.
# System call numbers the probes need, per architecture: below 424 they differ
# (x86_64 has a table of its own, aarch64 the generic one). The check
# syscall-numbers compares them with both kernels' headers.
SYSCALL_NUMBERS = {
    "x86_64": {"userfaultfd": 323, "keyctl": 250, "add_key": 248},
    "aarch64": {"userfaultfd": 282, "keyctl": 219, "add_key": 217},
}
BUILD_PROBES = r"""
import ctypes, errno, os, shutil, socket, subprocess, tempfile

NR = @SYSCALL_NUMBERS@[os.uname().machine]

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long


def err():
    return errno.errorcode.get(ctypes.get_errno(), str(ctypes.get_errno()))


def fd_probe(*args):
    fd = libc.syscall(*[ctypes.c_long(a) if isinstance(a, int) else a for a in args])
    if fd < 0:
        return err()
    os.close(fd)
    return "ok"


r = []
work = os.path.join(os.environ["TMPDIR"], "probe")
os.mkdir(work)
prog = os.path.join(work, "prog")
with open(prog, "w") as f:
    f.write("#!" + os.environ["sh"] + "/bin/sh\necho ran\n")
os.chmod(prog, 0o755)
ran = subprocess.run([prog], capture_output=True).stdout
r.append("builddir:" + ("ok" if ran == b"ran\n" else repr(ran)))
r.append("io_uring:" + fd_probe(425, 4, ctypes.create_string_buffer(120)))
r.append("userfaultfd:" + fd_probe(NR["userfaultfd"], os.O_CLOEXEC | 1))
# a session keyring of its own (keyctl JOIN_SESSION_KEYRING), a key in it
key = libc.syscall(ctypes.c_long(NR["keyctl"]), ctypes.c_long(1), None)
if key >= 0:
    key = libc.syscall(
        ctypes.c_long(NR["add_key"]),
        b"user",
        b"probe",
        b"value",
        ctypes.c_long(5),
        ctypes.c_long(-3),
    )
r.append("key:" + ("ok" if key >= 0 else err()))
# A program in its own output that is changed in memory and made executable
# again, as a loader that patches code does (wrapBuddy): a private, writable
# mapping of $out, one byte changed, then mprotect(PROT_READ | PROT_EXEC),
# which SELinux checks as execmod on the file.
with open(os.environ["out"], "wb") as f:
    f.write(b"\xc3" * 4096)
fd = os.open(os.environ["out"], os.O_RDONLY)
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.c_int,
    ctypes.c_int,
    ctypes.c_int,
    ctypes.c_long,
]
libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
addr = libc.mmap(None, 4096, 1 | 2, 2, fd, 0)  # PROT_READ | PROT_WRITE, MAP_PRIVATE
os.close(fd)
if addr in (None, ctypes.c_void_p(-1).value):
    r.append("execmod:mmap-" + err())
else:
    ctypes.memset(addr, 0x90, 1)
    ok = libc.mprotect(addr, 4096, 1 | 4) == 0  # PROT_READ | PROT_EXEC
    r.append("execmod:" + ("ok" if ok else err()))
    libc.munmap(addr, 4096)
# /dev/shm, a file system of its own: the tests of coreutils move these
# between it and the build directory
shm = tempfile.mkdtemp(dir="/dev/shm")
for name, make in (
    ("link", lambda path: os.symlink("target", path)),
    ("fifo", os.mkfifo),
    ("socket", lambda path: socket.socket(socket.AF_UNIX).bind(path)),
):
    try:
        make(os.path.join(shm, name))
        r.append(f"shm-{name}:ok")
    except OSError as e:
        r.append(f"shm-{name}:" + errno.errorcode[e.errno])
shutil.rmtree(shm)
# what a shell does for `> /dev/stderr`: open, with O_CREAT, a link in /proc
fd = os.open(prog, os.O_WRONLY)
try:
    os.close(os.open(f"/proc/self/fd/{fd}", os.O_WRONLY | os.O_CREAT))
    r.append("procfd:ok")
except OSError as e:
    r.append("procfd:" + errno.errorcode[e.errno])
os.close(fd)  # (a program open for writing cannot run)


def nested():
    uid, gid = os.getuid(), os.getgid()
    os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNS | os.CLONE_NEWNET | os.CLONE_NEWPID)
    for name, text in (("setgroups", "deny"), ("uid_map", f"0 {uid} 1"), ("gid_map", f"0 {gid} 1")):
        with open(f"/proc/self/{name}", "w") as f:
            f.write(text)
    res = []
    mnt = os.path.join(work, "tmpfs")
    os.mkdir(mnt)
    ok = libc.mount(b"none", mnt.encode(), b"tmpfs", 0, None) == 0
    res.append("mount:" + ("ok" if ok else err()))
    bind = os.path.join(work, "bind")
    os.mkdir(bind)
    ok = libc.mount(os.environ["sh"].encode(), bind.encode(), None, 4096 | 16384, None) == 0
    res.append("bind:" + ("ok" if ok else err()))
    # the bind mount made read-only (MS_REMOUNT | MS_BIND | MS_RDONLY), with the
    # flags it has (nosuid, nodev, noexec), which the kernel locks here
    flags = 32 | 4096 | 1 | (os.statvfs(bind).f_flag & 14)
    ok = libc.mount(None, bind.encode(), None, flags, None) == 0
    res.append("remount:" + ("ok" if ok else err()))
    # the network namespace as a file, and its connections
    for name, path in (("netns", "/proc/self/ns/net"), ("procnet", "/proc/net/tcp")):
        try:
            fd = os.open(path, os.O_RDONLY)
            os.fstat(fd)
            os.close(fd)
            res.append(name + ":ok")
        except OSError as e:
            res.append(name + ":" + errno.errorcode[e.errno])
    try:
        socket.socket().bind(("0.0.0.0", 80))
        res.append("port80:ok")
    except OSError as e:
        res.append("port80:" + errno.errorcode[e.errno])
    # /proc of the new PID namespace, mounted by its first process
    proc = os.path.join(work, "proc")
    os.mkdir(proc)
    pid = os.fork()
    if pid == 0:
        # on a directory of its own, and over /proc (unshare --mount-proc)
        ok = libc.mount(b"proc", proc.encode(), b"proc", 0, None) == 0
        ok = ok and libc.mount(b"proc", b"/proc", b"proc", 0, None) == 0
        os._exit(0 if ok else ctypes.get_errno())
    status = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    res.append("proc:" + ("ok" if status == 0 else errno.errorcode.get(status, str(status))))
    return res


pid = os.fork()
if pid == 0:
    try:
        res = nested()
    except OSError as e:
        res = ["userns:" + errno.errorcode[e.errno]]
    with open(os.path.join(work, "nested"), "w") as f:
        f.write(" ".join(res))
    os._exit(0)
os.waitpid(pid, 0)
with open(os.path.join(work, "nested")) as f:
    r.append(f.read())
# a sandbox as a test suite starts one (bubblewrap), inside Nix's: in a build
# without that one it would change the mounts of the machine's own root
box = [os.environ["bwrap"] + "/bin/bwrap", "--unshare-all", "--die-with-parent"]
box += ["--ro-bind", "/nix/store", "/nix/store", "--proc", "/proc", "--dev", "/dev"]
box += ["--tmpfs", "/tmp", "--bind", work, "/work", "--chdir", "/work", "/work/prog"]
if not os.path.exists("/run/current-system"):
    ran = subprocess.run(box, stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout
    r.append("bwrap:" + ("ok" if ran == b"ran\n" else repr(ran)))
with open(os.environ["out"], "w") as f:
    f.write(" ".join(r) + "\n")
""".replace("@SYSCALL_NUMBERS@", repr(SYSCALL_NUMBERS))
BUILD_PROBES_EXPECTED = (
    "builddir:ok io_uring:ok userfaultfd:ok key:ok execmod:ok shm-link:ok shm-fifo:ok shm-socket:ok"
    " procfd:ok mount:ok bind:ok remount:ok netns:ok procnet:ok port80:ok proc:ok"
)
# A builder that compiles and runs a C program with make and gcc in the
# build directory.
BUILD_CC = r"""set -eu
export PATH=$cc/bin:$make/bin:$coreutils/bin
mkdir "$TMPDIR/src"
cd "$TMPDIR/src"
printf '#include <stdio.h>\nint main(void) { puts("compiled"); return 0; }\n' > hello.c
printf 'hello: hello.c\n\tgcc -O2 -o $@ $<\n' > Makefile
make
./hello > "$out"
"""

# A builder that uses the compiler cache builds share (programs.ccache, given
# to builds as a sandbox path), as ccache does: a directory of its own in it,
# a file written under a temporary name and renamed, locked, read back, and
# the directory listed.
BUILD_CACHE = r"""
import fcntl, os

d = os.path.join(os.environ["cache"], os.environ["entry"])
os.makedirs(d, exist_ok=True)
tmp = os.path.join(d, "entry.tmp")
with open(tmp, "w") as f:
    f.write("cached\n")
os.rename(tmp, os.path.join(d, "entry"))
with open(os.path.join(d, "entry")) as f:
    fcntl.flock(f, fcntl.LOCK_SH)
    text = f.read().strip()
with open(os.environ["out"], "w") as f:
    f.write(text + " " + " ".join(os.listdir(d)) + "\n")
"""

# Answers polkit's prompt on a terminal: who authenticates, then the password.
# Prints the context of polkit's helper, which checks it.
ANSWER_PROMPT = r"""
import os, pty, re, select, subprocess, sys, time

admin, password, *command = sys.argv[1:]


def answer(terminal, busy):
    shown, answered = "", set()
    end = time.monotonic() + 60
    while busy() and time.monotonic() < end:
        if select.select([terminal], [], [], 0.2)[0]:
            try:
                shown += os.read(terminal, 4096).decode(errors="replace")
            except OSError:  # nobody has its other end any more
                break
        choice = re.search(r"(\d+)\.\s+[^\n]*" + admin, shown)
        if "Choose identity" in shown and "choice" not in answered:
            answered.add("choice")
            os.write(terminal, choice.group(1).encode() + b"\n")
        if "Password:" in shown and "password" not in answered:
            answered.add("password")
            subprocess.run("ps -eo label=,comm= | grep polkit-agent-he", shell=True)
            os.write(terminal, password.encode() + b"\n")
    return shown


"""
# A login asks polkit for what only an administrator may do, as a desktop's
# prompt or pkexec does, with pkttyagent as the agent, on a terminal of its
# own. Prints polkit's answer.
POLKIT_PROMPT = (
    ANSWER_PROMPT
    + r"""
subject = ["--process", str(os.getpid())]
registered, notify = os.pipe()
agent, terminal = pty.fork()
if agent == 0:
    os.set_inheritable(notify, True)
    os.execlp("pkttyagent", "pkttyagent", *subject, "--notify-fd", str(notify))
os.close(notify)
os.read(registered, 1)  # until pkttyagent closes it
action = ["--action-id", "org.freedesktop.systemd1.manage-units"]
check = subprocess.Popen(["pkcheck", *action, *subject, "--allow-user-interaction"])
print(answer(terminal, lambda: check.poll() is None))
if check.poll() is None:
    check.kill()
print("authorized" if check.wait() == 0 else "refused")
"""
)
# A command on a terminal, with polkit's prompt answered there: run0 brings an
# agent of its own. Exits as the command does.
ON_TERMINAL = (
    ANSWER_PROMPT
    + r"""
child, terminal = pty.fork()
if child == 0:
    os.execvp("timeout", ["timeout", "--foreground", "50", *command])
print(answer(terminal, lambda: True))
sys.exit(os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]))
"""
)

# The accessibility bus as a program finds it: from the session bus, which
# starts its launcher. Then the registry, which the accessibility bus starts.
A11Y_BUS = r"""set -u
address=$(busctl --user call org.a11y.Bus /org/a11y/bus org.a11y.Bus GetAddress | cut -d'"' -f2)
echo "address: $address"
ps -U "$(id -u)" -o label=,comm= | grep at-spi | sort -u
busctl --address="$address" call org.a11y.atspi.Registry /org/a11y/atspi/registry \
  org.freedesktop.DBus.Peer Ping && echo "registry: ok"
"""

# What games of a login use: device nodes and a userfaultfd. The kernel gives
# every user the kind for faults in user mode (UFFD_USER_MODE_ONLY) and only
# root the other.
LOGIN_PROBES = r"""
import ctypes, errno, os, sys

libc = ctypes.CDLL(None, use_errno=True)
number = {"x86_64": 323, "aarch64": 282}[os.uname().machine]


def probe(what, call):
    try:
        print(what, call() or "ok")
    except OSError as e:
        print(what, errno.errorcode[e.errno])


def userfaultfd(flags):
    if libc.syscall(ctypes.c_long(number), ctypes.c_long(os.O_CLOEXEC | flags)) < 0:
        raise OSError(ctypes.get_errno(), "")


for path in sys.argv[1:]:
    # (Wine opens /dev/ntsync for reading)
    mode = os.O_RDONLY if path == "/dev/ntsync" else os.O_RDWR
    probe(path, lambda: os.close(os.open(path, mode | os.O_NONBLOCK)))
probe("userfaultfd", lambda: userfaultfd(1))
probe("userfaultfd-kernel", lambda: userfaultfd(0))
"""

# dhcpc_hook_t: permissive in Fedora's own policy, so never enforced; each of
# its denials must be in tools/known-denials.txt (end_of_suite). Every
# other expected denial is one entry of `expected`, matched on its fields
# exactly (expect()): source and target type, class, permissions, and the
# file or process name where the type pair alone would say too little. Any
# other denial fails the test.
PROBE = "selinux-lab-probe"
USER_TOOL = "whoami-selinux"
KNOWN = dict(
    exclude=["dhcpc_hook_t"],
    expected=[
        # (The refusals the test provokes are expected in their own step only:
        # refused() and audit_window. Those still here are expected all along.)
        # TODO: the four below in their steps too (audit_window).
        # the build that tries to label its own output: the creation context
        # (/proc/self/attr/fscreate) and setxattrat; the builder is python3, in
        # nix_build_t, which may not change the label of its output at all
        expect("nix_build_t", "nix_build_t", "process", "setfscreate", comm="python3"),
        expect("nix_build_t", NEW_PATH_TYPE, "file", "relabelfrom", name="by-setxattrat"),
        # the confined build (its subtest): a build without the sandbox
        # reading a file in alice's home and in /root
        expect("nix_build_t", "user_home_dir_t", "dir", "search", name="alice"),
        expect("nix_build_t", "admin_home_t", "file", "read", name="confined-secret"),
        # Erlang's JIT (asmjit) asks once, at start, for a writable and
        # executable page to learn whether it may have one. Fedora's rabbitmq_t
        # may not (no execmem); the JIT then maps its code twice through shared
        # memory, rabbitmq_tmpfs_t, which the policy provides for. Fedora logs
        # the same denial.
        expect("rabbitmq_t", "rabbitmq_t", "process", "execmem", comm="beam.smp"),
        # nixpkgs builds MariaDB with liburing and without libaio, Fedora with
        # libaio and without liburing. At start nixpkgs' asks for an
        # io_uring, which neither mysql-selinux nor selinux-policy grants
        # mysqld_t, and InnoDB goes on without native AIO
        # (innodb_use_native_aio=OFF, checked below). The program is mariadbd,
        # named mysqld when started through that link.
        expect("mysqld_t", "io_uring_t", "anon_inode", "create", comm="mariadbd"),
        expect("mysqld_t", "io_uring_t", "anon_inode", "create", comm="mysqld"),
        # After the reboot, ibus in a confined session probes (signal 0) the
        # process ID it recorded for its daemon before, by then another
        # process's (sshd's in the run that found it), and starts a daemon of
        # its own. Fedora's policy refuses staff_t that signal to most domains.
        # The target is whoever holds that PID, so it is left open; the
        # permission (signull: no signal is delivered) and comm stay exact.
        expect("staff_t", ANY, "process", "signull", comm=".ibus-daemon-wr"),
        # A confined login's user manager (systemd, staff_t) checks with signal
        # 0 whether a process of its session is still there; when that is a
        # FUSE helper, fusermount (which runs in mount_t), Fedora's policy lets
        # staff_t send mount_t signal and sigkill but not signull, and logs it.
        # Whether the check falls into the helper's lifetime is a matter of
        # timing (seen in CI under KVM, 2026-12-16).
        expect("staff_t", "mount_t", "process", "signull", comm="systemd"),
        # A confined login's user manager makes its placeholder device node
        # (/run/user/<uid>/systemd/inaccessible/chr, user_tmp_t) and then sets
        # its mode; Fedora's policy lets confined logins create such nodes and
        # read their attributes, not set them, and logs it. Only when that
        # directory is set up anew, so not in every run (seen 2026-12-16).
        expect("staff_t", "user_tmp_t", "chr_file", "setattr", comm="systemd", name="chr"),
        expect("user_t", "user_tmp_t", "chr_file", "setattr", comm="systemd", name="chr"),
        # Icecast connects to a port of its own at start, to learn whether an
        # IPv6 socket takes IPv4 connections too. Refused, it asks for both.
        expect("icecast_t", "ephemeral_port_t", "tcp_socket", "name_connect", comm="icecast"),
        # Munin asks each of its plugins whether it can work here. Two find
        # out that they can't: ip_ (iptables) and squeezebox_ (port 9090).
        expect("munin_t", "iptables_exec_t", "file", "getattr", comm="ip_"),
        expect("munin_t", "websm_port_t", "tcp_socket", "name_connect", comm="nc"),
    ],
)

# The refusals the test provokes, each expected in the step that provokes it
# (refused()):
# bob appending to the world-writable probe file of a system type
BOB_APPEND = expect("user_t", "etc_t", "file", "append", name=PROBE)
# bob's D-Bus message to systemd-importd
BOB_DBUS = expect("user_t", "systemd_importd_t", "dbus", "send_msg")
# A confined login's crontab (crontab_t) may not read vixie cron's files
# (var_t), which keeps it from having a crontab, which vixie cron would run
# unconfined
NO_CRONTAB = expect("crontab_t", "var_t", "file", "read", name="cron.deny")
# Two tiers: PostgreSQL (COPY ... FROM PROGRAM) and PID 1 (systemd-run)
# refusing to run the program a user built (nix_store_t), and PID 1 refusing
# to start the switch-to-configuration of a generation never activated (the
# process is named "(switch-to-con)" at that point)
POSTGRES_USER_TOOL = expect("postgresql_t", "nix_store_t", "file", "execute", name=USER_TOOL)
INIT_USER_TOOL = expect("init_t", "nix_store_t", "file", "execute", name=USER_TOOL)
INIT_NEW_STC = expect("init_t", "nix_store_t", "file", "execute", comm="(switch-to-con)")
# a builder that executes nix, whose domain would be the unconfined
# nix_hook_t, under no_new_privs
BUILD_HOOK_NNP = expect("nix_daemon_t", "nix_hook_t", "process2", "nnp_transition")
# and the kernel's record of the same refusal: with nnp_transition refused it
# falls back to a bounded transition (nix_hook_t is no child of
# nix_daemon_t), which fails and logs a SELINUX_ERR every time
BUILD_HOOK_BOUNDED = expect(
    "nix_daemon_t", "nix_hook_t", "?", "selinux_err", op="security_bounded_transition"
)
BUILD_HOOK_NO_TRANS = expect(
    "nix_daemon_t", "nix_daemon_exec_t", "file", "execute_no_trans", comm="nix-daemon"
)

# What the policy linked without dontaudit rules logs on top of KNOWN (the
# nodontaudit subtest), reviewed: each is a probe or a check whose
# refusal changes nothing, as its comment says. Most are what Fedora's rules
# hide on Fedora too; Nix's /dev/kvm probe and nscd on the test's console are
# particular to NixOS or to the test.
HIDDEN = [
    # The kernel asks these two at every change of domain and, when the
    # policy does not grant them, resets the resource limits and the pending
    # signals of the new program. Fedora grants them only where a domain needs
    # to inherit them and does not log the rest. The one entry for any pair of
    # types: neither depends on a path or label, NixOS' or Fedora's.
    expect(ANY, ANY, "process", "rlimitinh siginh"),
    # The third, noatsecure, is listed pair by pair: refused, the new program
    # runs with AT_SECURE, and glibc ignores the variables it does not trust
    # (LD_*, TZDIR, LOCPATH, ...; nixpkgs' glibc reads LOCALE_ARCHIVE with
    # secure_getenv too), which on NixOS is not obviously harmless. The
    # dontaudit subtest checks that a login shell entered this way still has
    # its locale (glibc falls back to /run/current-system/sw/lib/locale,
    # which is also NixOS' LOCALE_ARCHIVE) and that its programs resolve
    # time zones (the shell sets TZDIR again from /etc/set-environment), and
    # that without TZDIR glibc finds them in its own /usr/share/zoneinfo.
    # sshd starting a login shell, and unix_chkpwd checking a password:
    expect("sshd_t", "unconfined_t", "process", "noatsecure"),
    expect("sshd_t", "user_t", "process", "noatsecure"),
    expect("sshd_t", "staff_t", "process", "noatsecure"),
    expect("sshd_t", "chkpwd_t", "process", "noatsecure"),
    expect("staff_t", "chkpwd_t", "process", "noatsecure"),
    # the console: agetty starting login(1), which starts the login shell
    # (with an environment login(1) has cleared) and unix_chkpwd
    expect("getty_t", "local_login_t", "process", "noatsecure"),
    expect("local_login_t", "unconfined_t", "process", "noatsecure"),
    expect("local_login_t", "chkpwd_t", "process", "noatsecure"),
    # crontab, a setuid wrapper on NixOS (so AT_SECURE regardless)
    expect("user_t", "crontab_t", "process", "noatsecure"),
    expect("staff_t", "crontab_t", "process", "noatsecure"),
    # sudo (setuid, so AT_SECURE regardless), and what sudo runs: sesh into
    # sysadm_t, unix_chkpwd back into staff_t; sudo resets the environment
    # for its command anyway
    expect("staff_t", "staff_sudo_t", "process", "noatsecure"),
    expect("staff_sudo_t", "sysadm_t", "process", "noatsecure"),
    expect("staff_sudo_t", "staff_t", "process", "noatsecure"),
    # dhcpcd running its hook script (dhcpc_hook_t, permissive upstream);
    # dhcpcd passes what the script needs in variables glibc keeps
    expect("dhcpc_t", "dhcpc_hook_t", "process", "noatsecure"),
    # pam_unix reading /etc/shadow, before it falls back to its helper
    # unix_chkpwd (chkpwd_t): PID 1 opening a user manager's PAM session, sshd
    # and login(1) a login's
    expect("init_t", "shadow_t", "file", "read", name="shadow"),
    expect("sshd_t", "shadow_t", "file", "read", name="shadow"),
    expect("local_login_t", "shadow_t", "file", "read", name="shadow"),
    # unix_chkpwd, started by login(1) on the console, inherits the terminal,
    # which it does not use (the password comes through a pipe)
    expect("chkpwd_t", "tty_device_t", "chr_file", "read write", comm="unix_chkpwd"),
    # agetty asks for CAP_CHECKPOINT_RESTORE, which it does without
    expect("getty_t", "getty_t", "capability2", "checkpoint_restore", comm="agetty"),
    # journald and importd ask for memory pressure notifications on their
    # cgroup; without them they do not trim their caches early
    expect("syslogd_t", "cgroup_t", "file", "write", name="memory.pressure"),
    expect("systemd_importd_t", "cgroup_t", "file", "write", name="memory.pressure"),
    # systemd's programs try SO_RCVBUFFORCE (CAP_NET_ADMIN) for a larger
    # socket buffer, then the ordinary SO_RCVBUF
    expect("systemd_tmpfiles_t", "systemd_tmpfiles_t", "capability", "net_admin"),
    expect("systemd_user_runtimedir_t", "systemd_user_runtimedir_t", "capability", "net_admin"),
    # a confined login's user manager (carol, staff_t; bob, user_t, when his
    # starts in this stretch, as in the switches part run alone) looks at the
    # programs of systemd's user units for machined and importd, which it may
    # not run
    expect("staff_t", "systemd_machined_exec_t", "file", "getattr", comm="systemd"),
    expect("staff_t", "systemd_importd_exec_t", "file", "getattr", comm="systemd"),
    expect("user_t", "systemd_machined_exec_t", "file", "getattr", comm="systemd"),
    expect("user_t", "systemd_importd_exec_t", "file", "getattr", comm="systemd"),
    # bob's user manager (user_t) looking into /proc/<pid> of a process of
    # another domain (the unit systemd-run starts, unconfined_service_t). The
    # target is whatever process runs at that moment: should another domain
    # show up here, the same reasoning holds and the entry may name it too.
    expect("user_t", "unconfined_service_t", "dir", "search", comm="systemd"),
    # The user managers of confined logins (bob, user_t; carol, staff_t) look
    # at the attributes of every device node they get to know, the flash
    # memory of QEMU's aarch64 machine (virt: /dev/mtd0, fixed_disk_device_t)
    # among them; a confined login may not, and needs nothing from it. Only on
    # aarch64 (x86_64's machine has no such device; seen in CI).
    expect(
        "user_t", "fixed_disk_device_t", "chr_file", "getattr", comm="systemd", path="/dev/mtd0"
    ),
    expect(
        "staff_t", "fixed_disk_device_t", "chr_file", "getattr", comm="systemd", path="/dev/mtd0"
    ),
    # Nix's client checks whether it may open /dev/kvm (the "kvm" system
    # feature); a confined login (bob, nixForConfinedLogins) may not, and
    # builds through the daemon all the same
    expect("user_t", "kvm_device_t", "chr_file", "read write", comm="nix-store", name="kvm"),
    expect("user_t", "kvm_device_t", "chr_file", "read write", comm="nix-build", name="kvm"),
    # NixOS' activation runs glibc's `nscd --invalidate` (update-users-groups.pl),
    # which enters nscd_t; the switch the test runs from its serial console
    # hands it the console as stdin and stdout, which nscd_t may not use and
    # does not need (the kernel hands it /dev/null in their place)
    expect("nscd_t", "tty_device_t", "chr_file", "read write", comm="nscd"),
]


# What timers start on a real machine hours after boot, which a test that lasts
# minutes never sees (NixOS' man page cache was denied on a real machine, not in
# a test). Only units that are safe to run at any time: none that deletes what
# the user keeps, upgrades, reboots or reaches the network.
TIMER_ALLOW = {
    "fstrim.service",
    "logrotate.service",
    "man-db.service",
    "mandb.service",
    "nix-optimise.service",
    "systemd-tmpfiles-clean.service",
    "update-locatedb.service",
}
# Never, whatever ALLOW says: garbage collection deletes generations,
# nixos-upgrade switches the system, fwupd-refresh reaches the network,
# selinux-autorelabel-mark asks for a relabel at the next boot.
TIMER_NEVER = {
    "nix-gc.service",
    "nixos-upgrade.service",
    "fwupd-refresh.service",
    "selinux-autorelabel-mark.service",
}


def exercise_timers(allow=frozenset(TIMER_ALLOW), timeout=1800):
    """Run the units the machine's timers start, those in `allow`, one at a
    time, and fail on one that does not succeed or is denied anything not in
    KNOWN. Lists the timers whose units are not run."""
    # columns: next and last run (dates, or "-"), the timer, the unit it
    # activates; the unit comes from the timer itself all the same
    out = machine.succeed("systemctl list-timers --all --no-legend")
    timers = sorted({w for line in out.splitlines() for w in line.split()[-2:-1]})
    assert all(t.endswith(".timer") for t in timers), out
    exercised, skipped = [], []
    for timer in timers:
        unit = machine.succeed(f"systemctl show -p Unit --value {timer}").strip()
        if unit in TIMER_NEVER or unit not in allow:
            skipped.append(f"{timer} -> {unit}")
            continue
        start = audit_offset()
        status, log = machine.execute(f"timeout {timeout} systemctl start --wait {unit} 2>&1")
        result = machine.succeed(f"systemctl show -p Result --value {unit}").strip()
        unexpected = denials(**KNOWN, since=start)
        if status != 0 or result != "success":
            log += machine.succeed(f"journalctl -b -o cat -n 30 -u {unit} || true")
        assert status == 0 and result == "success", (
            f"{unit} (from {timer}): exit {status}, Result={result}\n{log}\n" + explain(unexpected)
        )
        assert not unexpected, f"{unit} (from {timer}) was denied:\n" + explain(unexpected)
        exercised.append(unit)
    print("timers exercised:", exercised)
    print("timers not exercised:", skipped)
    return exercised


# A switch the way nixos-rebuild starts it: as a transient unit, by PID 1.
REBUILD = (
    "systemd-run -E LOCALE_ARCHIVE -E NIXOS_INSTALL_BOOTLOADER -E NIXOS_NO_CHECK --collect"
    " --no-ask-password --quiet --service-type=exec"
    " --unit=nixos-rebuild-switch-to-configuration"
    " --wait --verbose --output=cat"
)


def psql_run_program(program):
    """Shell command that has the PostgreSQL server run `program` (as the
    database superuser) and prints what the program wrote."""
    machine.succeed(
        "cat > /tmp/stmt.sql <<'EOSQL'\n"
        "CREATE TEMP TABLE t (line text);\n"
        f"COPY t FROM PROGRAM '{program}';\n"
        "SELECT line FROM t;\n"
        "EOSQL\n"
        "chmod 644 /tmp/stmt.sql"
    )
    return "su - postgres -s /bin/sh -c 'psql -q -v ON_ERROR_STOP=1 -At -f /tmp/stmt.sql'"


# The daemons of the test system (tests/test-system.nix, lab-vm.nix; haproxy
# only with mkEnforcing), and the domains the upstream policy has for them.
DAEMONS = {
    "sshd": "sshd_t",
    "nginx": "httpd_t",
    "chronyd": "chronyd_t",
    "cron": "crond_t",
    "dbus-broker": "system_dbusd_t",
    "systemd-journald": "syslogd_t",
    "systemd-logind": "systemd_logind_t",
    "systemd-udevd": "udev_t",
    "nscd": "nscd_t",
    "auditd": "auditd_t",
    # started through /run/haproxy/haproxy, a symlink into the store
    "haproxy": "haproxy_t",
    # its program by an equivalence in the module (Fedora's Erlang app directory)
    "rabbitmq": "rabbitmq_t",
    # mysql-selinux, one of Fedora's per-package modules (policy.packageModules)
    "mysql": "mysqld_t",
}


def rabbitmq_roundtrip():
    """rabbitmq_t: a queue declared over the management plugin's HTTP API
    (durable: rabbitmq 4 refuses transient shared queues), a message into it
    over AMQP and out over HTTP, and rabbitmqctl over Erlang distribution
    (with the cookie in rabbitmq's home, as nixpkgs' own test runs it).
    amqpcat retries a failed connection forever: hence timeout."""
    machine.wait_for_open_port(15672)
    api = "curl -fsS -u guest:guest -H 'content-type: application/json'"
    machine.succeed(
        f"{api} -X PUT -d '{{\"durable\":true}}' http://127.0.0.1:15672/api/queues/%2F/selinux"
    )
    machine.succeed(
        "echo hello-from-amqp | timeout 60 amqpcat --producer"
        " --uri=amqp://guest:guest@127.0.0.1 --queue selinux"
    )
    machine.wait_until_succeeds(
        f'{api} -d \'{{"count":1,"ackmode":"ack_requeue_false","encoding":"auto"}}\''
        " http://127.0.0.1:15672/api/queues/%2F/selinux/get | grep hello-from-amqp",
        timeout=60,
    )
    machine.succeed("su -s /bin/sh rabbitmq -c 'rabbitmqctl status' >&2")


def console_login():
    """alice logs in on tty1 (login(1), local_login_t), into her context, and
    out again."""
    # a fresh prompt: boot messages may have scrolled the first one away
    machine.succeed("systemctl restart getty@tty1")
    machine.wait_until_tty_matches("1", "login: ")
    machine.send_chars("alice\n")
    machine.wait_until_tty_matches("1", "Password: ")
    machine.send_chars("N3w-Passw0rd-xyz\n")
    machine.wait_until_succeeds("pgrep -t tty1 -u alice -x bash", timeout=300)
    shell = machine.succeed("pgrep -t tty1 -u alice -x bash").split()[0]
    ctx = context_of(shell)
    assert ctx == "unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023", ctx
    login = machine.succeed("pgrep -t tty1 -x login").split()[0]
    assert ":local_login_t:" in context_of(login), context_of(login)
    tty = label("/dev/tty1")
    assert tty == "unconfined_u:object_r:user_tty_device_t:s0", tty
    machine.send_chars("exit\n")
    machine.wait_until_fails("pgrep -t tty1 -u alice -x bash", timeout=120)
    managers_gone()


def managers_gone():
    """Let the user managers of the logins that do not linger finish stopping
    after their last session: a switch started while one is half gone fails
    to reload its user units ("user activation failed", exit code 4)."""
    for user in ("alice", "bob", "carol"):
        if machine.execute(f"test -e /var/lib/systemd/linger/{user}")[0] == 0:
            continue
        uid = machine.succeed(f"id -u {user}").strip()
        machine.wait_until_fails(f"systemctl is-active --quiet user@{uid}.service", timeout=120)
        machine.wait_until_fails(f"test -e /run/user/{uid}/bus", timeout=120)


def user_file(user, path, text):
    """A file of `user` in their home directory, with the label it would have
    had had they written it: a confined login may not read what the test's
    shell writes to /tmp."""
    machine.succeed(
        f"cat > {path} <<'EOS'\n{text}EOS\n"
        f"chown {user}:users {path} && chmod 644 {path} && restorecon {path}"
    )


def core_setup():
    """What the core part leaves that later parts rely on, for a part run
    alone: root's ssh key, accepted for root and the three users (labelled as
    a login's would be), and the password alice set with passwd(1), which
    console_login types."""
    machine.succeed("echo 'alice:N3w-Passw0rd-xyz' | chpasswd")
    machine.wait_for_open_port(22)
    machine.succeed(
        "mkdir -p /root/.ssh && { test -f /root/.ssh/id_ed25519"
        " || ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/id_ed25519; }"
        " && cp /root/.ssh/id_ed25519.pub /root/.ssh/authorized_keys"
        " && for u in alice bob carol; do mkdir -p /home/$u/.ssh"
        " && cp /root/.ssh/id_ed25519.pub /home/$u/.ssh/authorized_keys"
        " && chown -R $u:users /home/$u/.ssh && chmod 700 /home/$u/.ssh; done"
        " && restorecon -R /root/.ssh"
    )
    for user in ("root", "alice", "bob", "carol"):
        machine.succeed(f"{SSH} {user}@localhost true")
    managers_gone()


def bob_refused():
    """The refusals of bob the core part provokes, which the tools' subtests
    (selinux-why, audit2allow, audit2why) look for, for a part run alone:
    appending to a world-writable file of a system type, and messaging
    systemd-importd over the system bus."""
    machine.succeed(f"echo > /etc/{PROBE} && chmod 666 /etc/{PROBE} && restorecon /etc/{PROBE}")
    refused(f"{SSH} bob@localhost 'echo bob >> /etc/{PROBE}'", BOB_APPEND)
    machine.succeed("systemctl start systemd-importd.service")
    refused(
        f"{SSH} bob@localhost 'busctl --system call org.freedesktop.import1"
        " /org/freedesktop/import1 org.freedesktop.DBus.Peer Ping'",
        BOB_DBUS,
    )


def user_tool():
    """A program that prints the context it runs in, added to the store by alice
    (what a user builds): its path in the store. The same path each time."""
    machine.succeed(
        "mkdir -p /tmp/u/bin && cat > /tmp/u/bin/whoami-selinux <<'EOS'\n"
        "#!/bin/sh\n"
        "/run/current-system/sw/bin/tr -d '\\000' < /proc/self/attr/current\n"
        "echo\n"
        "EOS\n"
        "chmod -R a+rX /tmp/u && chmod a+x /tmp/u/bin/whoami-selinux"
    )
    return (
        machine.succeed(f"{SSH} alice@localhost 'nix-store --add /tmp/u'").strip()
        + "/bin/whoami-selinux"
    )


def postgres_bin():
    """PostgreSQL's server: only the generation gen2 contains it."""
    return (
        machine.succeed("ls -d /nix/store/*-postgresql-1*[0-9] | head -1").strip() + "/bin/postgres"
    )


def no_unknown_denials():
    unexpected = denials(**KNOWN)
    assert not unexpected, explain(unexpected)
    assert machine.succeed("systemctl --failed --no-legend").strip() == ""
    relabel_failures()
    # for the record: what bob was denied
    bobs = set()
    for line in denials(exclude=[]):
        if ":user_t:" in line.split("tcontext=")[0]:
            perms = re.search(r"\{ ([^}]*)\}", line)
            tctx = re.search(r"tcontext=([^ ']+)", line)
            tcls = re.search(r"tclass=([a-z0-9_]+)", line)
            ttype = tctx.group(1).split(":")[2] if tctx else "?"
            tclass = tcls.group(1) if tcls else "?"
            bobs.add(f"{ttype}:{tclass} {{ {perms.group(1).strip() if perms else '?'} }}")
    print("user_t was denied:", sorted(bobs))
    print("denials so far, by kind:\n" + summary(denials(exclude=[])))


def exercise_again():
    """What the test did after boot, once more (the nodontaudit subtest): each
    daemon restarted (but the audit daemon and the system bus, which
    reloads), its service used, logins over ssh with sudo and Nix, builds,
    a program a user added run by users and PID 1, D-Bus and crontab
    refusals, a console login, and the units the timers start. Not boot, nor
    the switches and the administrator's rebuild (which would set the system
    profile to this specialisation). Asserts only what it needs to go on: the
    denials are what the caller looks at."""
    for unit, domain in DAEMONS.items():
        if unit in ("auditd", "dbus-broker"):
            continue
        machine.succeed(f"systemctl restart {unit}")
        wait_unit_context(unit, domain)
    machine.succeed("systemctl reload dbus-broker.service")
    for unit in ("login-script-carol", "login-script-bob", "login-program-carol"):
        machine.succeed(f"systemctl restart {unit}.service")
    assert "hello from nginx" in machine.succeed("curl -sS http://127.0.0.1/")
    assert "hello from nginx" in machine.succeed("curl -sS http://127.0.0.1:81/")
    rabbitmq_roundtrip()
    machine.wait_for_open_port(22)
    for user in ("alice", "bob", "carol"):
        machine.succeed(f"{SSH} {user}@localhost 'id -Z; ls /nix/store >/dev/null; bash -c true'")
    machine.succeed(f"{SSH} carol@localhost \"echo carol | sudo -S -p '' id -Z\"")
    machine.succeed(
        f"{SSH} carol@localhost \"echo carol | sudo -S -p '' cat /etc/shadow >/dev/null\""
    )
    machine.succeed(f"{SSH} alice@localhost 'echo nodontaudit > g && nix-store --add g'")
    if CONFINED_NIX:
        machine.succeed(f"{SSH} bob@localhost 'echo nodontaudit > g && nix-store --add g'")
    # a sandboxed build each: through the daemon (nix_daemon_t) for alice and,
    # with Nix for confined logins, bob; in the client itself for carol's sudo
    # (sysadm_t, root's local store). A name of its own, so that it is built.
    nix_build = "/run/current-system/sw/bin/nix-build --no-out-link"
    builds = [("alice", f"{SSH} alice@localhost '{nix_build} {{}}'")]
    if CONFINED_NIX:
        builds.append(("bob", f"{SSH} bob@localhost '{nix_build} {{}}'"))
    builds.append(
        ("carol", f"{SSH} carol@localhost \"echo carol | sudo -S -p '' {nix_build} {{}}\"")
    )
    bash = machine.succeed("readlink -f /run/current-system/sw/bin/bash").strip()
    bash = bash.rsplit("/bin/", 1)[0]
    for user, run in builds:
        expr = f"/home/{user}/nodontaudit.nix"
        user_file(
            user,
            expr,
            "derivation {\n"
            f'  name = "nodontaudit-build-{user}";\n'
            "  system = builtins.currentSystem;\n"
            f'  builder = "${{builtins.storePath "{bash}"}}/bin/bash";\n'
            '  args = [ "-c" "echo built > $out" ];\n'
            "}\n",
        )
        out = machine.succeed(run.format(expr))
        assert machine.succeed(f"cat {out.strip().splitlines()[-1]}").strip() == "built", out
    # what a user added to the store, run by the users and by PID 1 through
    # an installed program (the subtest on what a user builds)
    tool = user_tool()
    for user in ("alice", "bob", "carol"):
        machine.succeed(f"{SSH} {user}@localhost {tool}")
    machine.succeed(f"systemd-run --wait --quiet /run/current-system/sw/bin/env {tool}")
    machine.succeed("systemd-run --wait --quiet /run/current-system/sw/bin/true")
    # the D-Bus and crontab subtests: alice allowed, bob and carol refused
    machine.succeed("systemctl start systemd-importd.service")
    ping = (
        "busctl --system call org.freedesktop.import1 /org/freedesktop/import1"
        " org.freedesktop.DBus.Peer Ping"
    )
    machine.succeed(f"{SSH} alice@localhost '{ping}'")
    refused(f"{SSH} bob@localhost '{ping}'", BOB_DBUS)
    crontab = "echo '0 0 1 1 * true' | crontab - 2>&1"
    machine.succeed(f'{SSH} alice@localhost "{crontab}"')
    machine.succeed("crontab -r -u alice")
    for user in ("bob", "carol"):
        refused(f'{SSH} {user}@localhost "{crontab}"', NO_CRONTAB)
    console_login()
    for unit in sorted(TIMER_ALLOW):
        machine.execute(f"timeout 1800 systemctl start --wait {unit}")


def checks_core():
    """Domains, labels, logins, confined users, builds and the store."""
    with subtest("enforcing, and PID 1 left kernel_t"):
        assert machine.succeed("getenforce").strip() == "Enforcing"
        assert context_of(1) == "system_u:system_r:init_t:s0", context_of(1)
        wait_running()
        # the warning for a kernel without SELinux stays quiet
        cond = machine.succeed("systemctl show -p ConditionResult --value selinux-inactive")
        assert cond.strip() == "no", cond

    with subtest("the relabel notices reach the terminal logins of root and wheel, no one else's"):
        state = "/var/lib/selinux"
        machine.succeed(
            f"touch {state}/relabel-pending {state}/relabel-gave-up {state}/relabel-failures"
        )
        try:
            # alice is in wheel, bob is not; on a terminal (script)
            for user, shown in (("root", True), ("alice", True), ("bob", False)):
                out = machine.succeed(f"script -qec 'su - {user} -c true' /dev/null")
                print(user, out)
                pending = "To apply them: sudo touch /var/lib/selinux/autorelabel and reboot"
                assert (pending in out) == shown, (user, out)
                assert ("relabel-gave-up" in out) == shown, (user, out)
                assert ("listed in /var/lib/selinux/relabel-failures" in out) == shown, (user, out)
                # what the full pass it asks for resets
                assert ("resets labels set by hand" in out) == shown, (user, out)
                assert "/.autorelabel" not in out, (user, out)
                assert "not active" not in out, (user, out)
            # not without a terminal (`ssh host command`, scripts)
            out = machine.succeed("su - alice -c true 2>&1")
            assert "SELinux" not in out, out
        finally:
            machine.succeed(
                f"rm -f {state}/relabel-pending {state}/relabel-gave-up {state}/relabel-failures"
            )

    with subtest("relabelling before a service starts follows no symlink the service owns"):
        units = "/etc/systemd/system/*.service"
        setup = machine.succeed(
            f"grep -oh '/nix/store/[^ ]*-selinux-relabel-setup' {units} | head -1"
        ).strip()
        paths = machine.succeed(f"grep -o '/nix/store/[^ ]*-selinux-relabel-paths' {setup}").strip()
        machine.succeed(
            "mkdir -p /var/lib/pt-probe/own /var/lib/pt-probe/x /srv/pt-target/cache",
            "chown nobody /var/lib/pt-probe/own",
            "ln -s /srv/pt-target /var/lib/pt-probe/own/data",
            "chown -h nobody /var/lib/pt-probe/own/data",
            "ln -s pt-probe /var/lib/pt-alias",
            "ln -s /srv/pt-target /var/lib/pt-probe/own/moved",
            "chcon -t user_home_t /srv/pt-target/cache /var/lib/pt-probe/x",
        )
        try:
            # a link of the service's own: refused, the target keeps its hand-set label
            machine.fail(f"{paths} /var/lib/pt-probe/own/data/cache")
            out = machine.succeed(f"{setup} /var/lib/pt-probe/own/data/cache 2>&1")
            assert "could not relabel" in out, out
            assert ":user_home_t:" in label("/srv/pt-target/cache"), label("/srv/pt-target/cache")
            # nor one of root's that the service could have moved there
            machine.fail(f"{paths} /var/lib/pt-probe/own/moved/cache")
            assert ":user_home_t:" in label("/srv/pt-target/cache"), label("/srv/pt-target/cache")
            # one that root owns in a directory of root's (as /var/run) is followed
            machine.succeed(f"{paths} /var/lib/pt-alias/x")
            assert ":user_home_t:" not in label("/var/lib/pt-probe/x"), label("/var/lib/pt-probe/x")
        finally:
            machine.succeed("rm -rf /var/lib/pt-probe /var/lib/pt-alias /srv/pt-target")

    with subtest("relabelling before a service starts follows no symlink put there meanwhile"):
        machine.succeed(
            "mkdir -p /var/lib/pt-probe/own/dir/cache /srv/pt-target/cache",
            "ln -s /srv/pt-target /var/lib/pt-probe/own/link",
            "chown -Rh nobody /var/lib/pt-probe/own",
            "chcon -t user_home_t /srv/pt-target/cache",
        )
        try:
            out = machine.succeed(
                f"{vm_python()}/bin/python3 -I -c '{SWAPPED}' {paths} /var/lib/pt-probe/own"
            )
            print(out)
            assert ":user_home_t:" in label("/srv/pt-target/cache"), label("/srv/pt-target/cache")
            assert out.startswith("status 255 ") and "/var/lib/pt-probe/own/dir/cache" in out, out
        finally:
            machine.succeed("rm -rf /var/lib/pt-probe /srv/pt-target")

    with subtest("a restorecon of the user's own before a service starts (docs/recipes.md)"):
        machine.succeed(
            "mkdir -p /var/lib/rc-probe/x",
            "chcon -R -t user_home_t /var/lib/rc-probe",
        )
        try:
            machine.succeed(
                "systemd-run --wait --quiet"
                " -p 'ExecStartPre=+/run/current-system/sw/bin/restorecon -R /var/lib/rc-probe'"
                " /run/current-system/sw/bin/true"
            )
            for p in ("/var/lib/rc-probe", "/var/lib/rc-probe/x"):
                assert ":var_lib_t:" in label(p), (p, label(p))
        finally:
            machine.succeed("rm -rf /var/lib/rc-probe")

    with subtest("the usual tools show contexts (ls -Z, id -Z, ps -Z)"):
        out = machine.succeed("ls -Z /etc/passwd")
        assert out.startswith("system_u:object_r:"), out
        out = machine.succeed("id -Z")
        assert re.fullmatch(r"\w+_u:\w+_r:\w+_t:s0\S*", out.strip()), out
        out = machine.succeed("ps -Z -p 1")
        assert ":init_t:" in out, out
        # sestatus -v: the files /etc/sestatus.conf names (a store file
        # through its link)
        out = machine.succeed("sestatus -v 2>&1")
        print(out)
        assert "shadow_t" in out and "-> system_u:object_r:sudo_exec_t:" in out, out
        assert "Unable to open" not in out, out

    with subtest("daemons run in the domains the upstream policy has for them"):
        expected = DAEMONS
        for unit, domain in expected.items():
            ctx = unit_context(unit)
            assert f":{domain}:" in ctx, f"{unit} runs as {ctx}, expected {domain}"
        assert "hello from nginx" in machine.succeed("curl -sS http://127.0.0.1/")
        # haproxy_t binds an http_port_t and connects to nginx's
        assert "hello from nginx" in machine.succeed("curl -sS http://127.0.0.1:81/")
        rabbitmq_roundtrip()
        # mysqld_t: a table written to its database (mysqld_db_t) and read back
        # over its socket in /run/mysqld; the build-time check predicted it
        machine.succeed(
            "mysql -e 'CREATE DATABASE IF NOT EXISTS selinux;"
            " CREATE TABLE IF NOT EXISTS selinux.t (s TEXT);"
            ' INSERT INTO selinux.t VALUES ("hello-from-mariadb")\''
        )
        assert "hello-from-mariadb" in machine.succeed("mysql -N -e 'SELECT s FROM selinux.t'")
        # the outcome of the io_uring denial in KNOWN: no native AIO (Fedora's
        # MariaDB has it, through libaio); a policy or package that changes
        # that fails here, so the comment in KNOWN gets revisited
        aio = machine.succeed("mysql -N -e \"SHOW GLOBAL VARIABLES LIKE 'innodb_use_native_aio'\"")
        assert aio.split() == ["innodb_use_native_aio", "OFF"], aio
        report = json.loads(machine.succeed("cat /run/current-system/selinux/domains/report.json"))
        assert report["mysql.service"]["domain"] == "mysqld_t", report["mysql.service"]
        assert "system_u:object_r:mysqld_db_t:s0" in machine.succeed("ls -dZ /var/lib/mysql")

    with subtest("port labels and permissive domains, as semanage records them"):
        # sshd_t binds 2222 because security.selinux.ports labels it ssh_port_t
        machine.wait_for_open_port(2222, timeout=60)
        assert "ssh_port_t" in machine.succeed("seinfo --portcon 2222")
        # the loaded policy: the module's permissive domain, and Fedora's own
        out = machine.succeed("seinfo --permissive")
        assert "tftpd_t" in out and "virtqemud_t" in out, out

    with subtest("units of login users: a script runs as the login, a program as itself"):
        # modules/selinux.nix: loginContextUnits. pam_selinux gives the script
        # the context of the login from the policy (contexts/users/<SELinux
        # user>, the line for init_t); the program unit gets no PAM session and
        # runs nginx in httpd_t, which carol's staff_t could not enter.
        report = json.loads(machine.succeed("cat /run/current-system/selinux/domains/report.json"))
        for unit, context, domain in (
            ("login-script-carol", "staff_u:staff_r:staff_t:", "staff_t"),
            ("login-script-bob", "user_u:user_r:user_t:", "user_t"),
        ):
            machine.wait_for_unit(f"{unit}.service")
            out = machine.succeed(f"journalctl -b -o cat -u {unit}.service")
            assert f"context: {context}" in out, out
            assert "PAMName=selinux-login-unit" in machine.succeed(f"systemctl cat {unit}.service")
            # ... as the build-time check predicted
            assert report[f"{unit}.service"]["domain"] == domain, report[f"{unit}.service"]
        machine.wait_for_unit("login-program-carol.service")
        assert "PAMName" not in machine.succeed("systemctl cat login-program-carol.service")
        assert report["login-program-carol.service"]["domain"] == "httpd_t", report[
            "login-program-carol.service"
        ]

    with subtest("a confined daemon cannot leave its domain through a unit's script"):
        # A unit's script, run by a confined daemon with an environment of the
        # attacker's choosing: BASH_ENV (sourced before the script) or PATH
        # (the script runs `date` by name). NetworkManager_t, one of the
        # confined domains Fedora lets run init scripts in initrc_t, stands in
        # for a compromised daemon: a copy of bash labelled as its program.
        # The payload reports the domain it runs in (42: initrc_t, unconfined;
        # 43: any other). modules/selinux.nix: unit scripts are labelled as the
        # shell they are, which PID 1 runs in initrc_t and every other domain
        # in its own.
        script = machine.succeed(
            "systemctl show -P ExecStart unit-script-probe.service"
            " | grep -o '/nix/store/[^ ;]*' | head -n 1"
        ).strip()
        payload = (
            "read -r c < /proc/self/attr/current; case $c in *:initrc_t:*) exit 42;; esac; exit 43"
        )
        attack = "/tmp/unit-script-attack"
        machine.succeed(
            f"mkdir -p {attack}/bin"
            " && bash=$(readlink -f /run/current-system/sw/bin/bash)"
            f" && cp $bash {attack}/daemon"
            f" && echo '{payload}' > {attack}/env"
            f" && printf '#!%s\\n%s\\n' $bash '{payload}' > {attack}/bin/date"
            f" && chmod +x {attack}/bin/date"
            f" && chcon -R -t bin_t {attack}"
            f" && chcon -t NetworkManager_exec_t {attack}/daemon"
        )

        def as_daemon(command):
            return machine.execute(
                f"runcon system_u:system_r:NetworkManager_t:s0 {attack}/daemon -c '{command}'"
                " </dev/null >/dev/null 2>&1"
            )[0]

        assert as_daemon("[[ $(< /proc/self/attr/current) == *:NetworkManager_t:* ]]") == 0
        for env in (f"BASH_ENV={attack}/env", f"PATH={attack}/bin"):
            status = as_daemon(f"{env} exec {script}")
            print(f"{script} with {env}: exit {status}")
            assert status != 42, f"with {env}, {script} ran the attacker's code in initrc_t"
            assert status == 43, f"with {env}, {script} did not run the attacker's code"
        machine.succeed(f"rm -r {attack}")
        assert ":shell_exec_t:" in label(script), label(script)
        # PID 1 still runs it in initrc_t, from which a daemon it starts enters
        # its own domain
        out = machine.succeed("journalctl -b -o cat -u unit-script-probe.service")
        assert "context: system_u:system_r:initrc_t:" in out, out
        # Nor through a package's SysV init scripts, which NixOS never runs and
        # Fedora does not ship (tools/compute-labels.py: INIT_DIRS). The test
        # system has some (rdma-core's, in the closure of the system path).
        sysv = machine.succeed(
            "while read -r p; do for d in $p/etc/init.d $p/etc/rc.d; do"
            " [ -d $d ] && find $d -type f; done; done"
            " < /run/current-system/selinux/labels/trusted-paths; true"
        ).split()
        print(f"SysV init scripts in the store: {sysv}")
        for p in sysv:
            assert "initrc_exec_t" not in label(p), f"{p}: {label(p)}"

    with subtest("a compromised web server cannot read secrets (docs/why-selinux-on-nixos.md)"):
        # examples/break-in.sh, the demo VM's `break-in`: a copy of bash
        # labelled as nginx's program stands in for nginx run by an attacker;
        # systemd starts it as root in httpd_t. Each file is world readable
        # and its directory searchable for the try, so the file modes allow
        # the read: only SELinux refuses it (httpd_t may search every
        # directory, and reads home directories only with
        # httpd_read_user_content).
        assert machine.succeed("getsebool httpd_read_user_content").strip().endswith("off")
        key = machine.succeed("ls /etc/ssh/ssh_host_*_key | head -n 1").strip()
        secrets = {
            "/etc/shadow": "shadow_t",
            key: "sshd_key_t",
            "/root/httpd-probe": "admin_home_t",
            "/home/alice/httpd-probe": "user_home_t",
            "/home/alice/.ssh/httpd-probe": "ssh_home_t",
        }
        machine.copy_from_host(BREAK_IN, "/tmp/break-in.sh")
        modes = machine.succeed(f"stat -c '%a %n' /etc/shadow {key} /root /home/alice")
        had_ssh = machine.execute("test -d /home/alice/.ssh")[0] == 0
        w = audit_window()
        status, out = machine.execute("bash /tmp/break-in.sh alice 2>&1")
        print(out)
        assert status == 0, f"break-in exited {status}"
        for path, ftype in secrets.items():
            assert f"  {path} ({ftype}): refused by SELinux" in out, (path, out)
        w.expect(
            *(
                expect("httpd_t", ftype, "file", "read open", name=os.path.basename(path))
                for path, ftype in secrets.items()
            )
        )
        # it leaves things as they were
        assert machine.succeed(f"stat -c '%a %n' /etc/shadow {key} /root /home/alice") == modes
        assert (machine.execute("test -d /home/alice/.ssh")[0] == 0) == had_ssh
        machine.succeed("! ls -d /tmp/break-in.?????? /root/httpd-probe /home/alice/httpd-probe")
        machine.succeed("rm /tmp/break-in.sh")

    with subtest("the Nix database: its own label, and no confined daemon creates anything in it"):
        db = "/nix/var/nix/db"

        def in_db():
            files = machine.succeed(f"find {db}").split()
            assert f"{db}/db.sqlite" in files, files
            for f in files:
                assert label(f) == "system_u:object_r:nix_db_t:s0", (f, label(f))

        in_db()
        # httpd_t (nginx, here as root) may create files in var_lib_t, the
        # type of /nix/var/nix
        with stand_ins("/tmp/db-probe", "httpd_t") as attempt:
            w = audit_window()
            assert attempt("httpd_t", "append", "/nix/var/nix/db-probe") == 0
            w.clean()
            machine.succeed("rm /nix/var/nix/db-probe")
            w = audit_window()
            assert attempt("httpd_t", "append", f"{db}/db-probe") == 13
            w.expect(expect("httpd_t", "nix_db_t", "dir", "search write add_name"))
            machine.fail(f"test -e {db}/db-probe")
            # (refused at the directory or at the file)
            w = audit_window()
            assert attempt("httpd_t", "append", f"{db}/db.sqlite") == 13
            w.may(
                expect("httpd_t", "nix_db_t", "dir", "search"),
                expect("httpd_t", "nix_db_t", "file", "append open"),
            )
        # a unit whose sandbox has it writable and all else read-only, as
        # nixpkgs' harmonia: systemd mounts the directory, or a file of it
        for path, works in {
            db: f"touch {db}/db-probe && rm {db}/db-probe",
            f"{db}/db.sqlite": f"test -w {db}/db.sqlite",
        }.items():
            w = audit_window()
            machine.succeed(
                "systemd-run --wait --collect --quiet -E PATH -p ProtectSystem=strict"
                " -p ProtectHome=true -p PrivateTmp=true -p NoNewPrivileges=true"
                f" -p CapabilityBoundingSet= -p ReadWritePaths={path}"
                f" $(command -v bash) -c '{works} && ! touch /nix/var/nix/db-probe'"
            )
            w.clean()
        # the daemon and root's own nix (a local store) write it: add, collect
        for remote in ("", "NIX_REMOTE=daemon "):
            path = allowed(
                f"echo 'db-probe {remote}' > /tmp/db-file && {remote}nix-store --add /tmp/db-file"
            ).strip()
            allowed(f"{remote}nix-store --check-validity {path}")
            allowed(f"{remote}nix-store --delete {path}")
            machine.fail(f"nix-store --check-validity {path}")
        in_db()

    with subtest("a domain that may write nearly every file cannot change the store's"):
        with stand_ins("/tmp/store-probe", "chronyc_t") as attempt:
            for setype, code in {
                "var_lib_t": 0,
                "bin_t": 13,
                "nix_store_t": 13,
                "sshd_exec_t": 13,
                "systemd_unit_file_t": 13,
            }.items():
                probe = f"/tmp/store-probe/{setype}"
                machine.succeed(f"touch {probe} && chcon -t {setype} {probe}")
                w = audit_window()
                got = attempt("chronyc_t", "append", probe)
                assert got == code, (setype, got)
                if code:
                    w.expect(expect("chronyc_t", setype, "file", "append open"))
                else:
                    w.clean()
            assert attempt("chronyc_t", "read", "/run/current-system/sw/bin/env") == 0

    with subtest("a domain that may write nearly every file cannot replace a link in /etc"):
        # most links there have etc_t, the ones to the unit files theirs
        assert label("/etc/systemd/system").split(":")[2] == "systemd_unit_file_t"
        machine.succeed("mkdir /tmp/link-probe && chcon -t tmp_t /tmp/link-probe")
        rm = "/tmp/link-probe/rm"
        machine.succeed(
            f"cp $(readlink -f /run/current-system/sw/bin/rm) {rm}"
            f" && chcon -t abrt_dump_oops_exec_t {rm}"
        )
        probe = "/etc/selinux-lab-link"
        for setype in ("etc_t", "systemd_unit_file_t"):
            machine.succeed(f"ln -s /etc/systemd/system {probe} && chcon -h -t {setype} {probe}")
            refused(
                f"setsid -w runcon system_u:system_r:abrt_dump_oops_t:s0 {rm} -f {probe}"
                " </dev/null >/dev/null 2>&1",
                expect("abrt_dump_oops_t", setype, "lnk_file", "unlink", name="selinux-lab-link"),
            )
            machine.succeed(f"test -L {probe} && rm {probe}")
        machine.succeed("rm -r /tmp/link-probe")

    with subtest("outside the store, everything carries the label the upstream contexts give it"):
        label_audit("/bin /usr /etc /var /run /root /home /boot /nix/var")

    with subtest("labels: exact paths special, everything else the store default"):
        sshd = machine.succeed("readlink -f /run/current-system/sw/bin/sshd").strip()
        assert label(sshd) == "system_u:object_r:sshd_exec_t:s0", label(sshd)
        assert label("/etc/shadow") == "system_u:object_r:shadow_t:s0"
        assert label("$(readlink -f /run/wrappers/bin/sudo)") == "system_u:object_r:bin_t:s0"
        # the wrapper tmpfs is labelled before the wrappers are created in it
        assert label("/run/wrappers") == "system_u:object_r:bin_t:s0", label("/run/wrappers")
        # a path added to the store at run time is born with the store's label
        assert label("/nix/store") == BORN, label("/nix/store")
        new = machine.succeed("echo data > /tmp/f && nix-store --add /tmp/f").strip()
        assert label(new) == BORN, label(new)
        # ... and a path that merely looks like a privileged program gets nothing
        fake = machine.succeed(
            "mkdir -p /tmp/fake/bin"
            " && cp $(readlink -f /run/current-system/sw/bin/true) /tmp/fake/bin/sshd"
            " && nix-store --add /tmp/fake"
        ).strip()
        assert label(fake + "/bin/sshd") == BORN, label(fake + "/bin/sshd")
        machine.succeed("nix-store --verify --check-contents")
        # the system's own closure is installed software
        coreutils = machine.succeed("readlink -f /run/current-system/sw/bin/true").strip()
        assert label(coreutils) == "system_u:object_r:bin_t:s0", label(coreutils)

    with subtest("logins get the context the policy maps the user to"):
        machine.succeed(
            "mkdir -p /root/.ssh && ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/id_ed25519"
            " && cp /root/.ssh/id_ed25519.pub /root/.ssh/authorized_keys"
            " && for u in alice bob carol; do mkdir -p /home/$u/.ssh"
            " && cp /root/.ssh/id_ed25519.pub /home/$u/.ssh/authorized_keys"
            " && chown -R $u:users /home/$u/.ssh && chmod 700 /home/$u/.ssh; done"
        )
        alice = machine.succeed(
            f"{SSH} alice@localhost \"tr -d '\\0' < /proc/self/attr/current\""
        ).strip()
        assert alice == "unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023", alice
        manager = machine.succeed("pgrep -u alice -x systemd").split()[0]
        assert ":unconfined_t:" in context_of(manager), context_of(manager)
        assert (
            machine.succeed(f"{SSH} alice@localhost \"echo alice | sudo -S -p '' id -u\"").strip()
            == "0"
        )
        # the test's own shell is a service, not a login; what it creates below
        # /root does not get the type a root login's shell would give it
        print("authorized_keys as created by the test shell:", label("/root/.ssh/authorized_keys"))
        machine.succeed("restorecon -R /root/.ssh")
        assert label("/root/.ssh/authorized_keys") == "system_u:object_r:ssh_home_t:s0"
        root = machine.succeed(
            f"{SSH} root@localhost \"tr -d '\\0' < /proc/self/attr/current\""
        ).strip()
        assert root == "unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023", root
        # handing one's own stdio to a transient unit, as nixos-rebuild did
        # before systemd 261 (PID 1 receives and uses the session's descriptors)
        out = machine.succeed(
            f"{SSH} root@localhost"
            " 'systemd-run --wait --pipe --quiet /run/current-system/sw/bin/echo piped'"
        )
        assert out.strip() == "piped", out

    with subtest("a setuid wrapper reaches the confined program"):
        # The store is mounted without nosuid, so the transition needs no
        # nosuid_transition rule, which would hold for every other nosuid mount
        # too.
        opts = machine.succeed("findmnt -no OPTIONS /nix/store")
        assert "nosuid" not in opts, opts
        # NixOS' own store options apply unchanged: still read-only and nodev
        assert ",".join(sorted({"ro", "nodev"} & set(opts.strip().split(",")))) == "nodev,ro", opts
        # the run-time check saw the same
        machine.succeed("systemctl is-active --quiet selinux-store-suid.service")
        # Keep a session open in which passwd waits for input, and look at it from
        # outside (the process goes away with its session).
        machine.succeed(f"({SSH} alice@localhost 'sleep 60 | passwd' >/dev/null 2>&1 &) ; sleep 10")
        pids = machine.succeed("pgrep -x passwd || true").split()
        contexts = [context_of(p) for p in pids]
        assert any(":passwd_t:" in c for c in contexts), contexts
        machine.succeed("pkill -x passwd || true")
        machine.succeed(
            f"{SSH} alice@localhost"
            " \"printf 'alice\\nN3w-Passw0rd-xyz\\nN3w-Passw0rd-xyz\\n' | passwd\""
        )
        assert label("/etc/shadow") == "system_u:object_r:shadow_t:s0"

    with subtest("a confined user is confined, and can still use the store"):
        bob = machine.succeed(
            f"{SSH} bob@localhost \"tr -d '\\0' < /proc/self/attr/current\""
        ).strip()
        assert bob == "user_u:user_r:user_t:s0", bob
        machine.succeed(f"{SSH} bob@localhost 'ls /nix/store >/dev/null && bash -c true'")
        if CONFINED_NIX:
            # ... including the Nix daemon, which has a domain of its own so
            # that the policy can say who may talk to it
            added = machine.succeed(
                f"{SSH} bob@localhost 'echo bobs-data > f && nix-store --add f'"
            ).strip()
            assert label(added) == BORN, label(added)
        else:
            # nixForConfinedLogins = false: the policy refuses the confined
            # logins the daemon's socket (nix.settings.allowed-users would
            # refuse them too); an unconfined one (alice, below) and root
            # still use it
            for user, domain in (("bob", "user_t"), ("carol", "staff_t")):
                out = refused(
                    f"{SSH} {user}@localhost 'echo data > f && nix-store --add f 2>&1'",
                    expect(domain, "nix_daemon_t", "unix_stream_socket", "connectto"),
                )
                print(f"{user}: {out}")
            # The daemon is socket-activated and nobody above got to it:
            # alice's use starts it.
            machine.succeed(f"{SSH} alice@localhost 'echo alices-data > f && nix-store --add f'")
        wait_unit_context("nix-daemon", "nix_daemon_t")
        # Something ordinary file permissions allow and only the policy forbids:
        # appending to a world-writable file of a system type. (Reading
        # /etc/shadow would prove nothing: Unix permissions refuse it anyway.)
        machine.succeed(f"echo > /etc/{PROBE} && chmod 666 /etc/{PROBE} && restorecon /etc/{PROBE}")
        assert label(f"/etc/{PROBE}") == "system_u:object_r:etc_t:s0", label(f"/etc/{PROBE}")
        allowed(f"{SSH} alice@localhost 'echo alice >> /etc/{PROBE}'")
        refused(f"{SSH} bob@localhost 'echo bob >> /etc/{PROBE}'", BOB_APPEND)
        assert "bob" not in machine.succeed(f"cat /etc/{PROBE}")
        # His own service manager and session bus. These need the per-user file
        # contexts that belong to a login mapping (file_contexts.homedirs names
        # user_u for /home/bob and /run/user/1001); with the generic unconfined_u
        # entries the policy refuses to let user_t create the bus socket.
        assert label("/home/bob") == "user_u:object_r:user_home_dir_t:s0", label("/home/bob")
        machine.succeed("loginctl enable-linger bob")
        machine.wait_until_succeeds("test -S /run/user/1001/bus", timeout=300)
        bus = label("/run/user/1001/bus")
        assert bus == "user_u:object_r:session_dbusd_tmp_t:s0", bus
        manager = machine.succeed("pgrep -u bob -x systemd").split()[0]
        assert context_of(manager) == "user_u:user_r:user_t:s0", context_of(manager)
        machine.succeed(f"{SSH} bob@localhost 'systemctl --user show-environment >/dev/null'")
        status, out = machine.execute(f"{SSH} bob@localhost 'busctl --user list 2>&1 | tail -3'")
        print(f"bob: busctl --user list -> {status}: {out}")

    with subtest("the Nix database: logins that may use Nix read it, and write nothing in it"):
        # (here, as the logins' ssh keys are made above.) As nh does for its
        # package comparison (its crate dix): SQLite itself, read-only, with
        # the write-ahead log and its index
        query = (
            "import sqlite3\n"
            "db = sqlite3.connect('file:/nix/var/nix/db/db.sqlite?mode=ro', uri=True)\n"
            "db.execute('PRAGMA mmap_size=268435456')\n"
            "print(db.execute('PRAGMA journal_mode').fetchone()[0],"
            " db.execute('SELECT count(*) FROM ValidPaths').fetchone()[0] > 100)\n"
        )
        # what file modes would allow, so that the policy is what refuses it
        machine.succeed(f"touch {db}/db-probe && chmod 666 {db}/db-probe")
        python = vm_python()
        for user, domain in (("bob", "user_t"), ("carol", "staff_t")):
            user_file(user, f"/home/{user}/query.py", query)
            run = f"{SSH} {user}@localhost '{python}/bin/python3 -I ~/query.py 2>&1'"
            append = f"{SSH} {user}@localhost 'echo x >> {db}/db-probe'"
            if CONFINED_NIX:
                # with the daemon at work, and with nobody who has it open
                machine.succeed(f"{SSH} alice@localhost 'echo {user} > q && nix-store --add q'")
                machine.succeed("systemctl is-active nix-daemon.service")
                assert allowed(run).split() == ["wal", "True"]
                machine.succeed("systemctl stop nix-daemon.service")
                assert allowed(run).split() == ["wal", "True"]
                allowed(f"{SSH} {user}@localhost 'ls {db} >/dev/null'")
                refused(append, expect(domain, "nix_db_t", "file", "append", name="db-probe"))
            else:
                # (one window: SQLite may try more than once)
                w = audit_window()
                machine.fail(run)
                machine.fail(append)
                w.expect(expect(domain, "nix_db_t", "dir", "search", name="db"))
        if CONFINED_NIX:
            machine.succeed("systemctl start nix-daemon.service")
        assert machine.succeed(f"cat {db}/db-probe") == ""
        machine.succeed(f"rm {db}/db-probe")
        in_db()

    with subtest("a login's user units may sandbox themselves (PrivateTmp, ProtectSystem)"):
        # What systembus-notify's unit asks for (services.systembus-notify): on
        # a staff_u desktop the user manager was refused the mounts that need
        # (mounton /run/systemd/mount-rootfs, relabelto tmp_t). Each login's
        # own manager, through a login of the user. bob's (user_u) does not
        # start, as on Fedora: systemd gives its private /tmp system_u's
        # label, and user_t may not change a file's SELinux user (the
        # constraint on relabelto; staff_t is in can_change_object_identity).
        sandbox = " ".join(
            f"-p {p}"
            for p in (
                "PrivateTmp=yes",
                "ProtectSystem=strict",
                "SetCredential=selinux-lab:x",
                "InaccessiblePaths=/home",
                "ReadOnlyPaths=/run/user",
            )
        )
        run = f"systemd-run --user --wait --collect --quiet {sandbox}"
        since = audit_offset()
        results = {}
        for user in ("alice", "bob", "carol"):
            status, out = machine.execute(
                f"{SSH} {user}@localhost '{run} /run/current-system/sw/bin/true 2>&1'"
            )
            print(f"{user}: a sandboxed user unit -> {status}: {out.strip()}")
            results[user] = status
        relabel_tmp = [expect("user_t", "tmp_t", "dir", "relabelto", comm="systemd", name="tmp")]
        unexpected = denials(
            exclude=KNOWN["exclude"], expected=KNOWN["expected"] + relabel_tmp, since=since
        )
        bobs = denials(exclude=[], since=since)
        SKIP.append((since, audit_offset()))
        assert results == {"alice": 0, "bob": 1, "carol": 0}, (results, explain(unexpected))
        assert any(":user_t:" in d and "relabelto" in d for d in bobs), explain(bobs)
        assert not unexpected, explain(unexpected)

    with subtest("selinuxuser_execmod: a login may change the code of a store program"):
        # A private, written-to mapping of a program, then made executable:
        # what Bun's single-file executables (Claude Code) do. Fedora allows
        # it under the boolean for what a login keeps in its home; here what a
        # login installs is in the store (bin_t).
        target = machine.succeed("readlink -f /run/current-system/sw/bin/true").strip()
        assert label(target) == "system_u:object_r:bin_t:s0", label(target)
        probe = (
            "import ctypes, os, sys\n"
            "libc = ctypes.CDLL(None, use_errno=True)\n"
            "libc.mmap.restype = ctypes.c_void_p\n"
            "libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int,"
            " ctypes.c_int, ctypes.c_int, ctypes.c_long]\n"
            "libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]\n"
            "fd = os.open(sys.argv[1], os.O_RDONLY)\n"
            "p = libc.mmap(None, 4096, 3, 2, fd, 0)\n"  # RW, MAP_PRIVATE
            "ctypes.memset(p, 0, 1)\n"
            "r = libc.mprotect(p, 4096, 5)\n"  # R|X
            "print('execmod', 'ok' if r == 0 else f'refused {ctypes.get_errno()}')\n"
        )
        python = vm_python()
        start = audit_offset()
        seen = {}
        for on in ("off", "on"):
            machine.succeed(f"setsebool selinuxuser_execmod {on}")
            for user in ("bob", "carol"):
                user_file(user, f"/home/{user}/execmod.py", probe)
                out = machine.succeed(
                    f"{SSH} {user}@localhost '{python}/bin/python3 -I ~/execmod.py {target}'"
                )
                seen[(user, on)] = out.strip()
        print("execmod on a store program:", seen)
        # the refusals the probe provoked with the boolean off: nothing else
        provoked = [
            expect(d, "bin_t", "file", "execmod", comm="python3") for d in ("user_t", "staff_t")
        ]
        other = denials(exclude=KNOWN["exclude"], expected=provoked, since=start)
        SKIP.append((start, audit_offset()))
        assert seen == {
            ("bob", "off"): "execmod refused 13",
            ("carol", "off"): "execmod refused 13",
            ("bob", "on"): "execmod ok",
            ("carol", "on"): "execmod ok",
        }, seen
        assert not other, explain(other)

    with subtest("a confined login gets no crontab, which vixie cron would run unconfined"):
        # vixie cron cannot give a job the login's context (it runs as
        # system_cronjob_t). The policy keeps a confined login's crontab
        # (crontab_t) from vixie cron's files under /var/cron (var_t): it
        # cannot read cron.deny, and so lets only root in. Should /var/cron
        # get a label crontab_t may use, this fails.
        crontab = "echo '0 0 1 1 * true' | crontab - 2>&1"
        machine.succeed(f'{SSH} alice@localhost "{crontab}"')
        machine.succeed("crontab -r -u alice")
        for user in ("bob", "carol"):
            # refused by the policy, not by vixie cron's own files
            out = refused(f'{SSH} {user}@localhost "{crontab}"', NO_CRONTAB)
            assert "not allowed" in out.lower(), out

    with subtest("a confined administrator's sudo changes the role"):
        carol = machine.succeed(
            f"{SSH} carol@localhost \"tr -d '\\0' < /proc/self/attr/current\""
        ).strip()
        assert carol.startswith("staff_u:staff_r:staff_t:"), carol
        # sudo built with SELinux, and the module's Defaults:carol role/type
        admin = machine.succeed(
            f"{SSH} carol@localhost \"echo carol | sudo -S -p '' id -Z\""
        ).strip()
        assert admin.startswith("staff_u:sysadm_r:sysadm_t:"), admin
        # ... which is an administrator: it may read what staff_t may not
        machine.succeed(
            f"{SSH} carol@localhost \"echo carol | sudo -S -p '' cat /etc/shadow >/dev/null\""
        )
        # ... and administers NixOS from there: build, set the system profile,
        # switch, as `sudo nixos-rebuild switch` does (tests/lib.nix: admin-rebuild).
        # alice's user manager (she does not linger) stops some seconds after
        # her last session; a switch while it is half gone fails to reload its
        # units, "user activation for alice failed" (as in console_login).
        uid = machine.succeed("id -u alice").strip()
        machine.wait_until_fails(f"systemctl is-active --quiet user@{uid}", timeout=120)
        since = audit_offset()
        rebuild = "/run/current-system/sw/bin/admin-rebuild"
        out = machine.succeed(
            f"{SSH} carol@localhost \"echo carol | sudo -S -p '' {rebuild} 2>&1\""
        )
        print(out)
        assert "staff_u:sysadm_r:sysadm_t:" in out and "admin rebuild: ok" in out, out
        unexpected = denials(**KNOWN, since=since)
        assert not unexpected, explain(unexpected)

    with subtest("a confined administrator's switch the way nh starts it"):
        # `nh os switch` without -R elevates each step with sudo, and starts
        # the switch with systemd-run --wait --verbose --output=cat (systemd
        # 261 and later), which follows the unit's output with a journalctl of
        # its own (journalctl_t from sysadm_t). That journalctl was refused
        # journald's socket, and systemd-run waited forever: on a staff_u
        # desktop the switch never started.
        uid = machine.succeed("id -u alice").strip()
        machine.wait_until_fails(f"systemctl is-active --quiet user@{uid}", timeout=120)
        since = audit_offset()
        limit = 600 if SLOW else 240
        status, out = machine.execute(
            f"{SSH} carol@localhost "
            f"\"echo carol | sudo -S -p '' timeout {limit} {rebuild} nh 2>&1\""
        )
        print(out)
        unexpected = denials(**KNOWN, since=since)
        assert status == 0 and "admin rebuild: ok" in out, (status, out, explain(unexpected))
        assert not unexpected, explain(unexpected)

    with subtest("a login's program may watch the store and what services leave in /run (inotify)"):
        # Fedora lets a login watch /usr and /etc (an editor its configuration,
        # a desktop program the time zone); here those are in the store. The
        # file in /run is for a user's .path unit with PathChanged=.
        machine.succeed("systemctl start selinux-lab-run-file.service")
        run_file = "/run/selinux-lab-run-file"
        assert label(run_file).split(":")[2] == "initrc_var_run_t", label(run_file)
        probe = (
            "import ctypes, os, sys\n"
            "libc = ctypes.CDLL(None, use_errno=True)\n"
            "fd = libc.inotify_init1(0)\n"
            "for path in sys.argv[1:]:\n"
            "    r = libc.inotify_add_watch(fd, path.encode(), 2)\n"  # IN_MODIFY
            "    print(path, 'ok' if r >= 0 else f'refused {ctypes.get_errno()}')\n"
        )
        paths = [
            "/nix/store",
            machine.succeed("readlink -f /run/current-system/sw/bin/true").strip(),
            machine.succeed("readlink -f /etc/os-release").strip(),
            machine.succeed("readlink -f /etc/zoneinfo").strip(),
            run_file,
        ]
        print({p: label(p) for p in paths})
        python = vm_python()
        since = audit_offset()
        seen = {}
        for user in ("bob", "carol"):
            user_file(user, f"/home/{user}/watch.py", probe)
            seen[user] = machine.succeed(
                f"{SSH} {user}@localhost '{python}/bin/python3 -I ~/watch.py {' '.join(paths)}'"
            )
            # the .path unit itself: it fails when the user manager may not
            # watch the file or a directory above it
            seen[user] += machine.succeed(
                f"{SSH} {user}@localhost 'systemd-run --user --quiet --unit=selinux-lab-watch"
                f" --path-property=PathChanged={run_file} /run/current-system/sw/bin/true"
                " && systemctl --user show -P ActiveState selinux-lab-watch.path"
                " && systemctl --user stop selinux-lab-watch.path'"
            )
            assert seen[user].splitlines()[-1] == "active", seen[user]
        print(seen)
        unexpected = denials(**KNOWN, since=since)
        for user, out in seen.items():
            assert out.count(" ok\n") == len(paths), (user, out, explain(unexpected))
        assert not unexpected, explain(unexpected)

    with subtest("a login's sandbox may lock user namespaces in it (/proc/sys/user)"):
        # bubblewrap's --disable-userns lowers max_user_namespaces in the
        # sandbox's own user namespace. /proc/sys/user has a type of its own,
        # which a login may write; the rest of what Fedora labels sysctl_t
        # (abi/, debug/, ...) stays as it is: not for a login to write.
        assert label("/proc/sys/user/max_user_namespaces") == (
            "system_u:object_r:nixos_sysctl_user_t:s0"
        ), label("/proc/sys/user/max_user_namespaces")
        assert label("/proc/sys/debug") == "system_u:object_r:sysctl_t:s0", label("/proc/sys/debug")
        for domain in ("user_t", "staff_t"):
            rules = machine.succeed(f"sesearch -A -s {domain} -t sysctl_t -c file -p write")
            assert rules.strip() == "", rules
        # (bwrap sets the limit in a namespace between the caller's and the
        # sandbox's: the sandbox reads its own, unchanged, and may not make
        # another)
        bwrap = (
            "bwrap --unshare-user --disable-userns --ro-bind / / --proc /proc --dev /dev"
            " sh -c 'unshare --user true && echo nested || echo no nested'"
        )
        since = audit_offset()
        seen = {}
        for user in ("bob", "carol"):
            seen[user] = machine.execute(f'{SSH} {user}@localhost "{bwrap} 2>&1"')
        print(seen)
        unexpected = denials(**KNOWN, since=since)
        for user, (status, out) in seen.items():
            # the sandbox starts, and nothing in it makes another namespace
            assert status == 0 and "no nested" in out, (user, out, explain(unexpected))
            assert "No space left on device" in out, (user, out)
        assert not unexpected, explain(unexpected)

    with subtest("an admin prompt: a login's agent reaches polkit's helper"):
        # polkit 127 and later: the helper that checks the password is a service
        # behind /run/polkit/agent-helper.socket, no setuid program any more.
        # In enforcing mode every prompt of a confined login failed. bob's
        # (user_u) still do, on purpose: modules/selinux.nix, "Admin prompts".
        machine.succeed("systemctl is-active polkit-agent-helper.socket")
        python = vm_python()
        run = f"{python}/bin/python3 -I ~/polkit.py carol carol 2>&1"
        for user in ("alice", "bob", "carol"):
            user_file(user, f"/home/{user}/polkit.py", POLKIT_PROMPT)
        # (sudo gives carol sysadm_t, here with her own user ID)
        logins = {
            "alice": f"{SSH} alice@localhost '{run}'",
            "bob": f"{SSH} bob@localhost '{run}'",
            "carol": f"{SSH} carol@localhost '{run}'",
            "carol, sysadm_t": f"{SSH} carol@localhost"
            f" 'echo carol | sudo -S -u carol {run.replace('~', '/home/carol')}'",
        }
        w = audit_window()
        seen = {who: machine.execute(command)[1] for who, command in logins.items()}
        for who, out in seen.items():
            print(f"{who}: {out}")
        for who, out in seen.items():
            answer = "refused" if who == "bob" else "authorized"
            assert out.strip().splitlines()[-1] == answer, (who, out)
        # (a confined login does not see the helper's process)
        assert "system_u:system_r:policykit_auth_t:s0 polkit-agent-he" in seen["alice"], seen
        w.expect(expect("user_t", "policykit_var_run_t", "sock_file", "write"))

    with subtest("a login's session bus starts the accessibility bus"):
        # A dbus-daemon starts it in the login's own domain, as a login's service
        # manager does (modules/selinux.nix: serviceAliases). In Fedora's type for
        # it, gnome_atspi_t, a login has no valid context and the start fails.
        dbus = machine.succeed("cat /etc/selinux-lab-dbus").strip()
        logins = {"alice": "unconfined", "bob": "user", "carol": "staff"}
        w = audit_window()
        seen = {}
        for user in logins:
            user_file(user, f"/home/{user}/a11y.sh", A11Y_BUS)
            seen[user] = machine.execute(
                f"{SSH} {user}@localhost 'timeout 60 {dbus}/bin/dbus-run-session"
                f" --dbus-daemon={dbus}/bin/dbus-daemon -- bash ~/a11y.sh 2>&1'"
            )[1]
            print(f"{user}: {seen[user]}")
        for user, out in seen.items():
            name = logins[user]
            assert re.search(rf"(?m)^{name}_u:{name}_r:{name}_t:s0\S* +\S*at-spi", out), (user, out)
            assert "registry: ok" in out, (user, out)
        w.clean()

    with subtest("a login's games: devices and userfaultfd"):
        # A device's file mode, which udev sets for who sits at the machine,
        # says who may open it. A node with the numbers of /dev/null stands in
        # for a joystick and a DMA heap.
        machine.succeed(
            "modprobe ntsync && udevadm settle && mkdir -p /dev/dma_heap"
            " && for d in input/js-lab dma_heap/lab; do rm -f /dev/$d; mknod /dev/$d c 1 3; done"
            " && restorecon -R /dev/input /dev/dma_heap"
            " && chmod 666 /dev/ntsync /dev/input/js-lab /dev/dma_heap/lab"
        )
        devices = {
            "/dev/ntsync": "nixos_ntsync_device_t",
            "/dev/input/js-lab": "mouse_device_t",
            "/dev/dma_heap/lab": "dma_device_t",
        }
        found = {path: label(path).split(":")[2] for path in devices}
        assert found == devices, found
        python = vm_python()
        w = audit_window()
        seen = {}
        for user in ("alice", "bob", "carol"):
            user_file(user, f"/home/{user}/login-probes.py", LOGIN_PROBES)
            out = machine.succeed(
                f"{SSH} {user}@localhost"
                f" '{python}/bin/python3 -I ~/login-probes.py {' '.join(devices)}'"
            )
            seen[user] = dict(line.split() for line in out.splitlines())
        print(seen)
        works = {path: "ok" for path in devices}
        works |= {"userfaultfd": "ok", "userfaultfd-kernel": "EPERM"}
        assert all(got == works for got in seen.values()), seen
        w.clean()

    with subtest("a crash is recorded (systemd-coredump)"):
        # On kernels from 6.19 the kernel hands crashes to systemd-coredumpd
        # over a socket, before that to a program it starts for each.
        coredumpd = "systemd-coredumpd.service"
        release = machine.succeed("uname -r").strip()
        exists = machine.succeed(f"systemctl show -P LoadState {coredumpd}").strip() == "loaded"
        kernel = tuple(int(n) for n in release.split(".")[:2])
        pattern = machine.succeed("cat /proc/sys/kernel/core_pattern").strip()
        print(f"Linux {release}, {coredumpd}: {exists}; core_pattern: {pattern}")
        listens = exists and kernel >= (6, 19)
        assert pattern.startswith("@") == listens, (release, exists, pattern)
        if listens:
            wait_unit_context(coredumpd, "systemd_coredump_t")
        script = "/home/bob/crash.sh"
        # (a system unit has no sh on its PATH)
        user_file("bob", script, "/run/current-system/sw/bin/sh -c 'kill -SEGV $$'\ntrue\n")
        w = audit_window()
        machine.succeed(f"systemd-run --wait --quiet /run/current-system/sw/bin/sh {script}")
        machine.succeed(f"{SSH} bob@localhost sh {script}")
        for uid in (0, 1001):
            info = f"coredumpctl info --no-pager COREDUMP_UID={uid} COREDUMP_COMM=sh"
            machine.wait_until_succeeds(f"{info} | grep -E 'Storage: .*[(]present[)]'", timeout=60)
        w.clean()

    with subtest("a confined login manages its own user units (Home Manager's, transient)"):
        # tools/compute-labels.py: a unit alone at the top of its store path,
        # as Home Manager builds them, is a unit file (systemd_unit_file_t, as
        # Fedora's ~/.config/systemd/user and /usr/lib/systemd/user); bin_t,
        # the user manager refused the login start, stop and status. A
        # transient unit's file is in /run/user/<uid>/systemd (user_tmp_t).
        unit = machine.succeed("cat /etc/selinux-lab-hm-unit").strip()
        assert label(unit) == "system_u:object_r:systemd_unit_file_t:s0", label(unit)
        script = " && ".join(
            (
                "mkdir -p ~/.config/systemd/user",
                f"ln -sf {unit} ~/.config/systemd/user/",
                "systemctl --user daemon-reload",
                "systemctl --user start selinux-lab-hm.service",
                "systemctl --user status selinux-lab-hm.service >/dev/null",
                "systemctl --user stop selinux-lab-hm.service",
                "systemd-run --user --quiet --unit=selinux-lab-transient"
                " /run/current-system/sw/bin/sleep infinity",
                "systemctl --user status selinux-lab-transient.service >/dev/null",
                "systemctl --user stop selinux-lab-transient.service",
                "echo units-ok",
            )
        )
        since = audit_offset()
        seen = {}
        for user in ("bob", "carol"):
            seen[user] = machine.execute(f'{SSH} {user}@localhost "{script} 2>&1"')
        print(seen)
        unexpected = denials(**KNOWN, since=since)
        for user, (status, out) in seen.items():
            assert status == 0 and "units-ok" in out, (user, out, explain(unexpected))
        assert not unexpected, explain(unexpected)

    with subtest("a login may mount on what is its own in the home"):
        # A bubblewrap sandbox binding ~/.config/x (a Flatpak-like app's
        # dconf), and a user unit's CacheDirectory=, StateDirectory= and
        # LogsDirectory= under ProtectHome=read-only, which systemd binds
        # writable. Fedora allows mounts on ~ and ~/.local/share only.
        dirs = (".config/selinux-lab", ".cache/selinux-lab", ".local/state/selinux-lab")
        for user in ("bob", "carol"):
            machine.succeed(
                f"{SSH} {user}@localhost 'mkdir -p {' '.join(dirs)} .local/state/log/selinux-lab'"
            )
            home = f"/home/{user}"
            machine.succeed(f"restorecon -R {home}/.config {home}/.cache {home}/.local")
        types = {d: label(f"/home/carol/{d}").split(":")[2] for d in dirs}
        print("types:", types)
        assert list(types.values()) == ["config_home_t", "cache_home_t", "gconf_home_t"], types
        # What a sandbox such as flatnix hides or replaces besides: files, and
        # directories with a label of their own. All are the login's own, but
        # the last, the directory of the Nix daemon's socket.
        own = {
            ".config/selinux-lab/file": "config_home_t",
            ".cache/selinux-lab/file": "cache_home_t",
            ".local/share/flatpak": "flatpak_home_t",
            ".local/share/flatpak/file": "flatpak_home_t",
            ".gnupg": "gpg_secret_t",
        }
        for user in ("bob", "carol"):
            for path in own:
                make = "touch" if path.endswith("/file") else "mkdir -p"
                machine.succeed(f"{SSH} {user}@localhost '{make} {path}'")
                machine.succeed(f"restorecon -R /home/{user}/{path}")
        found = {path: label(f"/home/carol/{path}").split(":")[2] for path in own}
        assert found == own, found
        binds = " ".join(f"--bind ~/{d} ~/{d}" for d in (*dirs, *own))
        binds += " --tmpfs /nix/var/nix/daemon-socket"
        bwrap = f"bwrap --unshare-user --dev-bind / / {binds} true"
        unit = (
            "systemd-run --user --wait --collect --quiet -p ProtectHome=read-only"
            " -p CacheDirectory=selinux-lab -p StateDirectory=selinux-lab"
            " -p LogsDirectory=selinux-lab /run/current-system/sw/bin/true"
        )
        since = audit_offset()
        seen = {}
        for user in ("bob", "carol"):
            seen[f"{user} bwrap"] = machine.execute(f'{SSH} {user}@localhost "{bwrap} 2>&1"')
        # staff_t only: user_t may not build a unit's mount sandbox (above)
        seen["carol unit"] = machine.execute(f"{SSH} carol@localhost '{unit} 2>&1'")
        print(seen)
        unexpected = denials(**KNOWN, since=since)
        for what, (status, out) in seen.items():
            assert status == 0, (what, out, explain(unexpected))
        assert not unexpected, explain(unexpected)

    with subtest("a hook of systemd-sleep runs, and systemd-sleep starts nothing else unconfined"):
        hook = machine.succeed("readlink -f /etc/systemd/system-sleep/selinux-lab").strip()
        assert label(hook) == "system_u:object_r:nixos_sleep_hook_exec_t:s0", label(hook)
        # all of a suspend but the sleep itself: the kernel freezes every
        # process and thaws it after five seconds
        machine.succeed("echo freezer > /sys/power/pm_test")
        allowed("systemctl start systemd-suspend.service")
        machine.succeed("echo none > /sys/power/pm_test")
        ran = machine.succeed("cat /run/sleep-hook").splitlines()
        assert ran == [f"{when} system_u:system_r:initrc_t:s0" for when in ("pre", "post")], ran
        with stand_ins("/tmp/sleep-probe", "systemd_sleep_t"):
            refused(
                "SHELL=/bin/sh setsid -w runcon system_u:system_r:systemd_sleep_t:s0"
                " /tmp/sleep-probe/systemd_sleep_t -c 'exec /run/current-system/sw/bin/env'"
                " </dev/null >/dev/null 2>&1",
                expect("systemd_sleep_t", "unconfined_service_t", "process", "transition"),
            )

    with subtest("the system bus has systemd start a service, and enters no other domain"):
        # (the service takes no name, so the call itself fails)
        machine.execute(
            "timeout 60 busctl call org.freedesktop.DBus /org/freedesktop/DBus"
            " org.freedesktop.DBus StartServiceByName su org.example.SelinuxLab 0"
        )
        ran = machine.wait_until_succeeds("grep . /run/bus-service", timeout=60).strip()
        assert ran == "system_u:system_r:unconfined_service_t:s0", ran
        probe = "/tmp/bus-probe"
        machine.succeed(
            f"mkdir {probe} && chcon -t tmp_t {probe}"
            f" && cp $(readlink -f /run/current-system/sw/bin/bash) {probe}/bash"
            f" && chcon -t dbusd_exec_t {probe}/bash"
        )
        bus = (
            "SHELL=/bin/sh setsid -w runcon system_u:system_r:system_dbusd_t:s0"
            f" {probe}/bash -c '%s' </dev/null >/dev/null 2>&1"
        )
        machine.succeed(bus % ":")
        refused(
            bus % "exec /run/current-system/sw/bin/env",
            expect("system_dbusd_t", "unconfined_service_t", "process", "transition"),
        )
        machine.succeed(f"rm -r {probe}")

    with subtest("the D-Bus bus asks the policy who may message whom"):
        # systemd-importd: a system service whose domain the policy does not let
        # user_t message (sesearch -A -s user_t -t systemd_importd_t -c dbus)
        machine.succeed("systemctl start systemd-importd.service")
        ping = (
            "busctl --system call org.freedesktop.import1 /org/freedesktop/import1"
            " org.freedesktop.DBus.Peer Ping"
        )
        # alice (unconfined): through the same bus configuration, allowed
        allowed(f"{SSH} alice@localhost '{ping}'")
        out = refused(f"{SSH} bob@localhost '{ping} 2>&1'", BOB_DBUS)
        assert "denied" in out.lower(), out

    with subtest("what a user builds: who may run it"):
        # a program that prints the context it runs in
        tool = user_tool()
        assert label(tool) == BORN, label(tool)
        # whoever built it, a confined login user too (user_exec_content) ...
        assert ":unconfined_t:" in machine.succeed(f"{SSH} alice@localhost {tool}")
        assert ":user_t:" in machine.succeed(f"{SSH} bob@localhost {tool}")
        # ... and the service manager when an administrator tells it to
        run = "systemd-run --wait --quiet -p StandardOutput=file:/run/whoami.out"
        if TWO_TIER:
            # As on other distributions with a program in a home directory:
            # PID 1 does not execute it itself, only installed software, which
            # may then run it. (So a system program that lost its label fails
            # to start instead of starting unconfined.)
            # (--collect: the unit that failed is not left behind as failed)
            refused(f"{run} --collect {tool}", INIT_USER_TOOL)
        else:
            machine.succeed(f"{run} {tool}")
            out = machine.succeed("cat /run/whoami.out")
            assert ":unconfined_service_t:" in out, out
        machine.succeed(f"{run} /run/current-system/sw/bin/env {tool}")
        out = machine.succeed("cat /run/whoami.out")
        assert ":unconfined_service_t:" in out, out

    with subtest("a planted copy and the store optimiser cannot strip a label"):
        # `nix-store --optimise` replaces identical files by hard links to the one
        # it meets first, and any user can add a byte-identical copy of a
        # daemon's program under a name it reaches before the original. Then
        # the program would be a link to the copy and carry the copy's label.
        nginx = machine.succeed(
            "systemctl cat nginx | grep -o '/nix/store/[^ ;\"]*bin/nginx' | head -1"
        ).strip()
        nginx = machine.succeed(f"readlink -f {nginx}").strip()
        assert label(nginx) == "system_u:object_r:httpd_exec_t:s0", label(nginx)
        inode = machine.succeed(f"stat -c %i {nginx}").strip()
        machine.succeed(
            "cat > /tmp/plant <<'EOS'\n"
            "#!/usr/bin/env bash\n"
            "victim=$1; base=$(echo $victim | cut -d/ -f4)\n"
            "for i in $(seq 1 80); do\n"
            "  d=$(mktemp -d)/copy$i; mkdir $d; cp $victim $d/x\n"
            "  p=$(nix-store --add $d)\n"
            '  if [[ "$(basename $p)" < "$base" ]]; then echo $p/x; exit 0; fi\n'
            "done\n"
            "exit 1\n"
            "EOS\n"
            "chmod 755 /tmp/plant"
        )
        twin = machine.succeed(f"{SSH} alice@localhost /tmp/plant {nginx}").strip()
        assert machine.succeed(f"stat -c %i {twin}").strip() != inode
        machine.succeed("nix-store --optimise")
        # the copy has become a link to the program, not the other way round
        assert machine.succeed(f"stat -c %i {nginx}").strip() == inode
        assert machine.succeed(f"stat -c %i {twin}").strip() == inode
        assert label(nginx) == "system_u:object_r:httpd_exec_t:s0", label(nginx)
        machine.succeed("systemctl restart nginx")
        wait_unit_context("nginx", "httpd_t")
        machine.succeed("nix-store --verify --check-contents")

    with subtest("a build cannot label its own output"):
        # Builders run in the Nix daemon's domain, which is unconfined, and
        # Nix keeps a security.selinux xattr on build outputs. Nix's seccomp
        # filter refuses setxattr and its two siblings, but not the creation
        # context a process may set for itself in /proc/self/attr/fscreate
        # (an ordinary write) nor setxattrat (Linux 6.13). The policy has to
        # refuse them; this build tries all three as an ordinary user.
        python = vm_python()
        machine.succeed(
            "cat > /tmp/forge.nix <<'EOS'\n"
            "derivation {\n"
            '  name = "selinux-forge";\n'
            "  system = builtins.currentSystem;\n"
            f'  builder = "${{builtins.storePath "{python}"}}/bin/python3";\n'
            '  ctx = "system_u:object_r:sshd_exec_t:s0";\n'
            '  args = [ "-I" "-c" (builtins.readFile ./forge.py) ];\n'
            "}\n"
            "EOS\n"
            "cat > /tmp/forge.py <<'EOS'\n"
            "import ctypes, errno, os\n"
            "out, ctx = os.environ['out'], os.environ['ctx'].encode()\n"
            "os.mkdir(out)\n"
            "res = []\n"
            "def err(e):\n"
            "    return errno.errorcode.get(e, str(e))\n"
            "p = out + '/by-setxattr'\n"
            "open(p, 'w').close()\n"
            "try:\n"
            "    os.setxattr(p, 'security.selinux', ctx)\n"
            "    res.append('setxattr: set')\n"
            "except OSError as e:\n"
            "    res.append('setxattr: ' + err(e.errno))\n"
            "class XattrArgs(ctypes.Structure):\n"
            "    _fields_ = [('value', ctypes.c_uint64), ('size', ctypes.c_uint32),\n"
            "                ('flags', ctypes.c_uint32)]\n"
            "libc = ctypes.CDLL(None, use_errno=True)\n"
            "buf = ctypes.create_string_buffer(ctx)\n"
            "xa = XattrArgs(ctypes.addressof(buf), len(ctx), 0)\n"
            "p = out + '/by-setxattrat'\n"
            "open(p, 'w').close()\n"
            "L = ctypes.c_long\n"
            "r = libc.syscall(L(463), L(-100), p.encode(), L(0), b'security.selinux',\n"
            "                 ctypes.byref(xa), L(ctypes.sizeof(xa)))\n"
            "res.append('setxattrat: ' + ('set' if r == 0 else err(ctypes.get_errno())))\n"
            "try:\n"
            "    with open('/proc/self/attr/fscreate', 'wb', buffering=0) as f:\n"
            "        f.write(ctx)\n"
            "    res.append('fscreate: set')\n"
            "except OSError as e:\n"
            "    res.append('fscreate: ' + err(e.errno))\n"
            "open(out + '/by-fscreate', 'w').close()\n"
            "print('\\n'.join(res))\n"
            "EOS\n"
            "chmod 644 /tmp/forge.nix /tmp/forge.py"
        )
        out = machine.succeed(
            f"{SSH} alice@localhost 'nix-build /tmp/forge.nix --no-out-link 2>&1'"
        )
        print(out)
        forged = out.strip().splitlines()[-1]
        for f in ("by-setxattr", "by-setxattrat", "by-fscreate"):
            assert label(f"{forged}/{f}") == BORN, f"{f}: {label(f'{forged}/{f}')}\n{out}"

    with subtest("a build runs confined (nix_build_t), the hooks of the daemon do not"):
        # What the daemon executes for a build runs in nix_build_t
        # (nixBuildDomain). Nix's sandbox already hides home directories from
        # a build and gives it no network unless it is fixed-output; the
        # policy holds where the sandbox does not: here a build without it
        # (a trusted user's choice), which root asks the daemon for.
        python = vm_python()
        nix = machine.succeed("readlink -f /run/current-system/sw/bin/nix").strip()
        nix = nix.rsplit("/bin/", 1)[0]
        bash = machine.succeed("readlink -f /run/current-system/sw/bin/bash").strip()
        bash = bash.rsplit("/bin/", 1)[0]
        # a C compiler, make and coreutils (tests/lib.nix: selinux-lab-cc)
        tools = dict(
            line.split("=", 1) for line in machine.succeed("cat /etc/selinux-lab-cc").split()
        )
        bwrap = machine.succeed("cat /etc/selinux-lab-bwrap").strip()
        reached = hashlib.sha256(b"reached\n").hexdigest()
        machine.succeed(
            f"cat > /tmp/probes.py <<'EOS'\n{BUILD_PROBES}EOS\n"
            f"cat > /tmp/cc.sh <<'EOS'\n{BUILD_CC}EOS\n"
            f"cat > /tmp/cache.py <<'EOS'\n{BUILD_CACHE}EOS\n"
            "chmod 644 /tmp/probes.py /tmp/cc.sh /tmp/cache.py"
        )
        machine.succeed(
            "cat > /tmp/confined.py <<'EOS'\n"
            "import errno, os, socket\n"
            "mode = os.environ['mode']\n"
            "if mode == 'context':\n"
            "    r = open('/proc/self/attr/current').read().rstrip('\\0\\n')\n"
            "elif mode == 'files':\n"
            "    r = []\n"
            "    for p in os.environ['paths'].split():\n"
            "        try:\n"
            "            open(p).read()\n"
            "            r.append(p + ': read')\n"
            "        except OSError as e:\n"
            "            r.append(p + ': ' + errno.errorcode[e.errno])\n"
            "    r = ' '.join(r)\n"
            "else:\n"
            "    try:\n"
            "        socket.create_connection(('127.0.0.1', 81), timeout=10).close()\n"
            "        r = 'reached'\n"
            "    except OSError:\n"
            "        r = 'unreached'\n"
            "open(os.environ['out'], 'w').write(r + '\\n')\n"
            "EOS\n"
            "cat > /tmp/confined.nix <<'EOS'\n"
            '{ mode, paths ? "", fixed ? false, builder ? "python", tag ? "" }:\n'
            "derivation ({\n"
            '  name = "selinux-confined-${mode}${if fixed then "-fixed" else ""}'
            '-${builder}${tag}";\n'
            "  system = builtins.currentSystem;\n"
            "  builder = {\n"
            f'    python = "${{builtins.storePath "{python}"}}/bin/python3";\n'
            f'    nix = "${{builtins.storePath "{nix}"}}/bin/nix";\n'
            f'    cc = "${{builtins.storePath "{bash}"}}/bin/bash";\n'
            "  }.${builder};\n"
            '  args = if builder == "nix" then [ "--version" ]\n'
            '    else if builder == "cc" then [ "-c" (builtins.readFile ./cc.sh) ]\n'
            '    else [ "-I" "-c" (builtins.readFile\n'
            '      (if mode == "probes" then ./probes.py\n'
            '       else if mode == "cache" then ./cache.py else ./confined.py)) ];\n'
            f'  sh = "${{builtins.storePath "{bash}"}}";\n'
            f'  bwrap = "${{builtins.storePath "{bwrap}"}}";\n'
            "  inherit mode paths;\n"
            '  cache = "/var/cache/ccache";\n'
            '  entry = "build${tag}";\n'
            '} // (if builder == "cc" then {\n'
            + "".join(f'  {k} = builtins.storePath "{v}";\n' for k, v in sorted(tools.items()))
            + "} else { }) // (if fixed then {\n"
            '  outputHashMode = "flat";\n'
            '  outputHashAlgo = "sha256";\n'
            f'  outputHash = "{reached}";\n'
            "} else { }))\n"
            "EOS\n"
            "chmod 644 /tmp/confined.py /tmp/confined.nix"
        )

        emulated = dict(
            line.split("=", 1) for line in machine.succeed("cat /etc/selinux-lab-emulated").split()
        )
        machine.succeed(
            "cat > /tmp/emulated.nix <<'EOS'\n"
            '{ tag ? "" }:\n'
            "derivation {\n"
            '  name = "selinux-emulated${tag}";\n'
            f'  system = "{emulated["system"]}";\n'
            f'  builder = "${{builtins.storePath "{emulated["busybox"]}"}}/bin/busybox";\n'
            f'  args = [ "sh" "-c" "{emulated["busybox"]}/bin/busybox uname -m > $out" ];\n'
            "}\n"
            "EOS\n"
            "chmod 644 /tmp/emulated.nix"
        )

        def build(args, user="alice"):
            cmd = f"nix-build /tmp/confined.nix --no-out-link {args} 2>&1"
            if user == "root":
                return machine.succeed(f"nix-build --store daemon {cmd[len('nix-build') :]}")
            return machine.succeed(f"{SSH} {user}@localhost '{cmd}'")

        def result(out):
            return machine.succeed(f"cat {out.strip().splitlines()[-1]}").strip()

        machine.succeed("rm -f /run/post-build-hook.context")
        out = build("--argstr mode context")
        assert result(out) == "system_u:system_r:nix_build_t:s0", out
        # the post-build hook (nix.settings.post-build-hook, a store path):
        # the daemon's own program by its label, unconfined, as the build hook
        hook = machine.succeed("sed -n 's/^post-build-hook = //p' /etc/nix/nix.conf").strip()
        assert label(hook) == "system_u:object_r:nix_daemon_exec_t:s0", label(hook)
        ctx = machine.succeed("cat /run/post-build-hook.context").strip()
        assert ctx == "system_u:system_r:nix_hook_t:s0", ctx
        # Network: a fixed-output derivation shares the host's network (the
        # build fails unless it reaches the VM's web server), any other build
        # has a network namespace of its own.
        build("--argstr mode net --arg fixed true")
        assert result(build("--argstr mode net")) == "unreached"
        # A builder that executes nix, to have the unconfined domain of the
        # build hook run what it likes: refused (no_new_privs).
        out = refused(
            f"{SSH} alice@localhost 'nix-build /tmp/confined.nix --no-out-link"
            " --argstr mode hook --argstr builder nix 2>&1'",
            BUILD_HOOK_NNP,
            BUILD_HOOK_BOUNDED,
            BUILD_HOOK_NO_TRANS,
        )
        assert "executing" in out, out
        # What real builds do, with the sandbox (alice) and without it (root):
        # work in the build directory (a directory, a program run from it),
        # the kernel interfaces test suites use (BUILD_PROBES), and a C
        # program compiled with make and gcc in the build directory.
        for user, extra, bwrap_ran in (
            ("alice", "", " bwrap:ok"),
            ("root", "--option sandbox false --argstr tag -nosandbox", ""),
        ):
            out = build(f"--argstr mode probes {extra}", user=user)
            print(f"{user}, probes: {result(out)}")
            assert result(out) == BUILD_PROBES_EXPECTED + bwrap_ran, out
            out = build(f"--argstr builder cc --argstr mode cc {extra}", user=user)
            assert result(out) == "compiled", out
            # the compiler cache (programs.ccache), a sandbox path
            out = build(f"--argstr mode cache {extra}", user=user)
            assert result(out) == "cached entry", out
            # a build for the emulated system (boot.binfmt.emulatedSystems):
            # the kernel runs its builder through qemu-user, the interpreter
            # NixOS links in /run/binfmt (a sandbox path)
            cmd = f"nix-build /tmp/emulated.nix --no-out-link {extra} 2>&1"
            if user == "root":
                out = machine.succeed(f"nix-build --store daemon {cmd[len('nix-build') :]}")
            else:
                out = machine.succeed(f"{SSH} {user}@localhost '{cmd}'")
            assert result(out) == emulated["system"].split("-")[0], out
        # nix run by another service as root (here a unit's script, in
        # initrc_t, and a program PID 1 starts, in unconfined_service_t): not
        # in nix_daemon_t, so what it executes (builtins.exec here; git for
        # fetchGit, programs of nix run and nix shell) is not a build either.
        machine.succeed("systemctl start selinux-lab-nix-client.service")
        script = machine.succeed("cat /run/selinux-lab-nix-client").strip()
        # (not --pipe: PID 1 does not take over the test driver's descriptors)
        machine.succeed(
            "systemd-run --wait --quiet"
            " -p StandardOutput=truncate:/run/selinux-lab-nix-client-direct"
            " /run/current-system/sw/bin/nix-instantiate"
            " --eval --option allow-unsafe-native-code-during-evaluation true"
            " /etc/selinux-lab-nix-client.nix"
        )
        direct = machine.succeed("cat /run/selinux-lab-nix-client-direct").strip()
        print(f"nix in a unit's script: {script}; started by PID 1: {direct}")
        assert script == '"initrc_t initrc_t"', script
        assert direct == '"unconfined_service_t unconfined_service_t"', direct
        # Root's own nix can write the store and builds without the daemon, in
        # the domain of whoever runs it. From a unit's script that is initrc_t,
        # and a program such as systemd-hwdb leaves it for the domain it has as
        # a service, which may not write the build's files. So the module sends
        # the builds of system.autoUpgrade through the daemon.
        upgrade = "nixos-upgrade.service"
        script = machine.succeed(
            f"systemctl show -p ExecStart --value {upgrade} | grep -o 'path=[^ ]*' | cut -d= -f2"
        ).strip()
        refused(
            "systemd-run --wait --collect --quiet -E PATH -E NIX_REMOTE= " + script,
            expect("systemd_hwdb_t", NEW_PATH_TYPE, "dir", "write"),
        )
        # its log got the type of a unit's script (initrc_var_log_t), which a
        # later boot would find to relabel
        machine.succeed("restorecon -R /nix/var/log/nix")
        allowed(f"systemctl start --wait {upgrade}")
        # Files outside the store, readable as far as the file modes go (the
        # build user reads them outside the build): not in the sandbox, and
        # refused by the policy without it.
        secrets = "/home/alice/confined-secret /root/confined-secret"
        machine.succeed(
            f"for f in {secrets}; do echo secret > $f; chmod 644 $f; restorecon $f; done;"
            " chmod o+x /home/alice /root"
        )
        try:
            for f in secrets.split():
                machine.succeed(f"setpriv --reuid=nixbld1 --regid=nixbld --clear-groups cat {f}")
            out = build(f'--argstr mode files --argstr paths "{secrets}"')
            assert result(out) == " ".join(f"{f}: ENOENT" for f in secrets.split()), out
            out = build(
                "--option sandbox false --argstr tag -nosandbox"
                f' --argstr mode files --argstr paths "{secrets}"',
                user="root",
            )
            assert result(out) == " ".join(f"{f}: EACCES" for f in secrets.split()), out
        finally:
            machine.succeed(f"chmod o-x /home/alice /root; rm -f {secrets}")

    with subtest("a console login goes through login(1) into the user's context"):
        console_login()

    if PART == "core":
        # (the whole test checks this once, later)
        with subtest("no denials other than the known ones"):
            no_unknown_denials()


def checks_switches():
    """Switches between generations, the tools, and the checks of the audit log."""
    # (a comparison: the driver's type check sees PART as a constant)
    if PART == "switches":
        core_setup()
        bob_refused()
    if TWO_TIER:
        with subtest("the pre-switch: no start timeout, and systems without the module"):
            # The drop-in's ExecStartPre= counts against the unit's start
            # timeout (systemd's default 90 s, 15 min in this VM: lab-vm.nix), which
            # nixos-rebuild and nh leave as it is; a long pre-switch (a large
            # update, a slow disk, a wait for another labeller) would be killed
            # and the switch never run.
            machine.succeed(
                "systemd-run --collect --quiet --service-type=exec"
                " --unit=nixos-rebuild-switch-to-configuration"
                " /run/current-system/sw/bin/sleep 600"
            )
            timeout = machine.succeed(
                "systemctl show -P TimeoutStartUSec nixos-rebuild-switch-to-configuration"
            ).strip()
            machine.succeed("systemctl stop nixos-rebuild-switch-to-configuration")
            print("the pre-switch's start timeout:", timeout)
            assert timeout == "infinity", timeout
            # A system without the module (turning it off, a rollback to a
            # generation from before it) has no labels of its own, and its
            # bin/switch-to-configuration, a file of that system, was born
            # untrusted: the pre-switch trusts its closure all the same.
            nosel = machine.succeed("readlink -f /run/current-system/specialisation/nosel").strip()
            machine.succeed(f"test ! -e {nosel}/selinux")
            nosel_stc = f"{nosel}/bin/switch-to-configuration"
            assert label(nosel_stc) == BORN, label(nosel_stc)
            before = mismatched()
            machine.succeed(f"{REBUILD} {nosel_stc} dry-activate")
            assert label(nosel_stc) == "system_u:object_r:bin_t:s0", label(nosel_stc)
            # and the running system's labels in the closure they share stay
            after = mismatched()
            print("running system's labels not its manifest's, before and after:", before, after)
            assert after == before, f"running system's labels changed: {after}"

    with subtest("switching generations switches policy, booleans and labels"):
        postgres = postgres_bin()
        tool = user_tool()
        managers_gone()
        sshd = machine.succeed("readlink -f /run/current-system/sw/bin/sshd").strip()
        # only the other generation contains PostgreSQL, and that one has never
        # been activated: nothing special, and with two tiers not even trusted
        assert label(postgres) == BORN, label(postgres)
        assert machine.succeed("getsebool httpd_can_network_connect").strip().endswith("off")
        rebuild = REBUILD
        stc = "/run/current-system/specialisation/gen2/bin/switch-to-configuration test"
        # With two tiers PID 1 does not execute a program of a system that has
        # never been activated (bin/switch-to-configuration is a file of the
        # new system itself); the module's drop-in for this unit labels the
        # new system first (selinux-pre-switch). A transient unit of another
        # name gets no such help.
        if TWO_TIER:
            other = rebuild.replace("--unit=nixos-rebuild-", "--unit=other-")
            refused(f"{other} {stc}", INIT_NEW_STC)
        # gen2's policy defines a type the running one does not, and a program
        # of gen2 is labelled with it. selinux-pre-switch labels gen2 while the
        # running policy is loaded, which refuses that context: the program is
        # left as it is, the rest is labelled, and the switch goes on. What
        # `boot` leaves (dry-activate: the pre-switch, no activation): the
        # program keeps its label from birth (with two tiers the untrusted one)
        # and is not recorded as labelled; the next boot labels it in the
        # initrd, before any policy is loaded.
        new_type = "system_u:object_r:selinux_lab_new_exec_t:s0"
        probe = machine.succeed(
            "ls -d /nix/store/*-selinux-lab-new-type/bin/selinux-lab-new-type"
        ).strip()

        def loaded_types():
            return machine.succeed("seinfo -t").split()

        assert "selinux_lab_new_exec_t" not in loaded_types()
        assert label(probe) == BORN, label(probe)
        dry = stc.replace(" test", " dry-activate")
        before = mismatched()
        machine.succeed(f"{rebuild} {dry}")
        if TWO_TIER:
            log = machine.succeed(
                "journalctl -o cat -u nixos-rebuild-switch-to-configuration | tail -30"
            )
            assert "1 path(s) deferred" in log and "selinux_lab_new_exec_t" in log, log
            # `boot` (dry-activate: the pre-switch, no activation): the
            # running system goes on running, and keeps every label it has;
            # gen2's activation, or its boot, resets what it does not want
            stats = [line for line in log.splitlines() if " stale_reset=" in line][-1]
            after = mismatched()
            print("running system's labels not its manifest's, before and after:", before, after)
            assert " stale_reset=0 " in stats, stats
            assert after[0] == before[0], f"running system's labels reset: {after}"
            assert label(postgres) == "system_u:object_r:postgresql_exec_t:s0", label(postgres)
        assert label(probe) == BORN, label(probe)
        machine.fail(f"grep -F {probe} /nix/var/nix/selinux/applied")
        # the labeller's records and its lock are root's alone: another user who
        # held it would stop every switch
        assert machine.succeed("stat -c %a:%u /nix/var/nix/selinux").strip() == "700:0"
        machine.succeed("flock -n /nix/var/nix/selinux true")
        out = machine.fail(
            "setpriv --reuid=nobody --clear-groups flock -n /nix/var/nix/selinux true 2>&1"
        )
        assert "Permission denied" in out, out
        machine.succeed(f"{rebuild} {stc}")
        # the switch: activation loads gen2's policy, then labels
        assert "selinux_lab_new_exec_t" in loaded_types()
        assert label(probe) == new_type, label(probe)
        machine.succeed(f"grep -F {probe} /nix/var/nix/selinux/applied")
        assert label(postgres) == "system_u:object_r:postgresql_exec_t:s0", label(postgres)
        assert machine.succeed("getsebool httpd_can_network_connect").strip().endswith("on")
        machine.wait_for_unit("postgresql.service")
        wait_unit_context("postgresql", "postgresql_t")
        assert (
            machine.succeed("su - postgres -s /bin/sh -c \"psql -Atc 'select 1+1'\"").strip() == "2"
        )
        psql_client = postgres.replace("/bin/postgres", "/bin/psql")
        assert label(psql_client) == "system_u:object_r:bin_t:s0", label(psql_client)
        # A confined daemon made to run a program (COPY ... TO PROGRAM is what an
        # attacker with SQL access reaches for). Installed software: yes.
        out = machine.succeed(psql_run_program("/run/current-system/sw/bin/echo installed"))
        assert out.strip() == "installed", out
        if TWO_TIER:
            # What a user built: no.
            refused(psql_run_program(tool), POSTGRES_USER_TOOL)
        else:
            # With one tier every store path is installed software, so this
            # works, in the daemon's domain (the cost described in notes/02-design.md).
            out = machine.succeed(psql_run_program(tool))
            assert ":postgresql_t:" in out, out
        machine.succeed("/run/booted-system/bin/switch-to-configuration test")
        # what ran until this switch keeps its label, until the next switch to
        # another system (the next two subtests)
        assert label(postgres) == "system_u:object_r:postgresql_exec_t:s0", label(postgres)
        # the program of the type that the policy loaded now does not know
        # (it would read as unlabeled_t): reset, as it is on record
        assert label(probe) == "system_u:object_r:bin_t:s0", label(probe)
        assert machine.succeed("getsebool httpd_can_network_connect").strip().endswith("off")
        assert label(sshd) == "system_u:object_r:sshd_exec_t:s0"

    with subtest("a switch leaves the labels of what still runs (Home Manager's units, modules)"):
        # Home Manager's sd-switch stops the units that changed after the
        # activation: the user manager asks the policy about the label of the
        # unit file, which is the old one until then.
        booted = "/run/booted-system/bin/switch-to-configuration test"
        gen2 = "/run/booted-system/specialisation/gen2"
        gen2_system = machine.succeed(f"readlink -f {gen2}").strip()
        unit_type = "system_u:object_r:systemd_unit_file_t:s0"
        logins = ("bob", "carol")
        lingering = [
            u for u in logins if machine.execute(f"test -e /var/lib/systemd/linger/{u}")[0] == 0
        ]

        def as_logins(*steps):
            """Each login runs `steps`, without a denial."""
            w = audit_window()
            script = " && ".join((*steps, "echo steps-ok"))
            seen = {u: machine.execute(f'{SSH} {u}@localhost "{script} 2>&1"') for u in logins}
            print(seen)
            w.clean()
            for user, (status, out) in seen.items():
                assert status == 0 and "steps-ok" in out, (user, out)

        def install(unit):
            """Root places the links (this step is about status and stop), and
            each login starts the unit."""
            as_logins("mkdir -p ~/.config/systemd/user")
            for user in logins:
                link = f"/home/{user}/.config/systemd/user/selinux-lab-hm.service"
                machine.succeed(f"ln -sf {unit} {link} && chown -h {user}: {link}")
                machine.succeed(f"restorecon {link}")
            as_logins(
                "systemctl --user daemon-reload",
                "systemctl --user start selinux-lab-hm.service",
            )

        stop = (
            "systemctl --user status selinux-lab-hm.service >/dev/null",
            "systemctl --user stop selinux-lab-hm.service",
        )
        # (a switch reloads the managers that run: not one that is half gone)
        managers_gone()
        try:
            for user in logins:
                uid = machine.succeed(f"id -u {user}").strip()
                machine.succeed(f"loginctl enable-linger {user}")
                machine.wait_until_succeeds(f"test -S /run/user/{uid}/bus", timeout=300)
            old = machine.succeed("cat /etc/selinux-lab-hm-unit").strip()
            install(old)
            machine.succeed(f"{rebuild} {gen2}/bin/switch-to-configuration test")
            new = machine.succeed("cat /etc/selinux-lab-hm-unit").strip()
            print("the old unit and the new one:", old, label(old), new, label(new))
            assert old != new and label(new) == unit_type, (old, new, label(new))
            assert label(old) == unit_type, label(old)
            as_logins(*stop)
            install(new)
            # The kernel's modules are the booted system's until the next boot:
            # every domain but unconfined_t may load a file of their type only.
            machine.succeed("test ! -e /sys/module/v4l2loopback")
            w = audit_window()
            machine.succeed("systemctl start modprobe@v4l2loopback.service")
            machine.succeed("test -e /sys/module/v4l2loopback")
            # (udev looks at the new device, and the module is in use until then)
            machine.succeed("udevadm settle")
            w.clean()
            machine.wait_until_succeeds("modprobe -r v4l2loopback", timeout=60)
            # Back, and gen2's unit is the one that still runs. The same switch
            # done again, as after a Home Manager activation that failed, and a
            # run by hand in between, as after the store optimiser: the unit can
            # still be stopped.
            for again in (booted, "selinux-relabel-store", booted):
                machine.succeed(again)
                assert label(old) == label(new) == unit_type, (again, label(old), label(new))
                machine.succeed(f"grep -F {new} /nix/var/nix/selinux/applied")
                left = machine.succeed("readlink /run/selinux-switched-from").strip()
                assert left == gen2_system, (again, left, gen2_system)
            as_logins(*stop)
        finally:
            # (the steps after this one wait for the managers to stop)
            for user in logins:
                machine.succeed(f"rm -f /home/{user}/.config/systemd/user/selinux-lab-hm.service")
                if user not in lingering:
                    machine.succeed(f"loginctl disable-linger {user}")
        managers_gone()

    with subtest("switching applies the mode the generation declares"):
        stc = "/run/current-system/specialisation/permissive/bin/switch-to-configuration test"
        launcher = "/run/current-system/sw/bin/env " if TWO_TIER else ""
        # (each switch starts the self-check's minute again)
        timer = "systemctl show -P InvocationID selinux-self-check.timer"
        before = machine.succeed(timer)
        postgres = postgres_bin()
        assert label(postgres) == "system_u:object_r:postgresql_exec_t:s0", label(postgres)
        machine.succeed(f"{rebuild} {launcher}{stc}")
        assert machine.succeed("getenforce").strip() == "Permissive"
        # a switch to a third system: what only gen2 labelled is reset
        assert label(postgres) == f"system_u:object_r:{STORE_TYPE}:s0", label(postgres)
        machine.fail(f"grep -F {postgres} /nix/var/nix/selinux/applied")
        after = machine.succeed(timer)
        machine.succeed("/run/booted-system/bin/switch-to-configuration test")
        assert machine.succeed("getenforce").strip() == "Enforcing"
        assert len({before, after, machine.succeed(timer)}) == 3, (before, after)

    with subtest("a system without /usr/bin (environment.usrbinenv = null) switches"):
        # Twice there, so that the second finds /usr/bin gone, and back, where
        # it is made again before the module labels it. (From the booted
        # system: a specialisation has none of its own.)
        stc = "/run/booted-system/specialisation/nousrbin/bin/switch-to-configuration test"
        launcher = "/run/current-system/sw/bin/env " if TWO_TIER else ""
        for _ in range(2):
            out = machine.succeed(f"{rebuild} {launcher}{stc} 2>&1")
            assert "relabelling /etc failed" not in out, out
        # (nixpkgs after 2026-12-13 keeps sh there, and /bin is a link to it)
        machine.succeed("test ! -e /usr/bin/env")
        machine.succeed("test ! -e /usr/bin || test -e /usr/bin/sh")
        out = machine.succeed("/run/booted-system/bin/switch-to-configuration test 2>&1")
        assert "relabelling /etc failed" not in out, out
        assert machine.succeed("getenforce").strip() == "Enforcing"
        machine.succeed("test -e /usr/bin/env")
        assert label("/usr/bin") == "system_u:object_r:bin_t:s0", label("/usr/bin")

    with subtest("a switch whose policy does not load changes nothing and fails"):
        # load_policy refuses (a policy too new for the running kernel, say):
        # the switch to the permissive generation must not flip the mode, and
        # must say so with its exit status.
        perm = "/run/current-system/specialisation/permissive"
        activate = machine.succeed(f"cat {perm}/activate")
        m = re.search(r"(/nix/store/[^ ;]*/bin/load_policy)", activate)
        assert m, "no load_policy in the activation script"
        lp = m.group(1)
        machine.succeed(f"mount --bind /run/current-system/sw/bin/false {lp}")
        try:
            launcher = "/run/current-system/sw/bin/env " if TWO_TIER else ""
            machine.fail(f"{rebuild} {launcher}{perm}/bin/switch-to-configuration test")
            log = machine.succeed(
                "journalctl -o cat -u nixos-rebuild-switch-to-configuration | tail -50"
            )
            assert "the new policy did not load" in log, log
            assert machine.succeed("getenforce").strip() == "Enforcing"
            # what activation wrote to /etc is labelled all the same
            label_audit("/etc")
        finally:
            machine.succeed(f"umount {lp}")
        machine.succeed("/run/booted-system/bin/switch-to-configuration test")
        assert machine.succeed("getenforce").strip() == "Enforcing"

    with subtest("a switch whose store labelling fails does the rest, and fails"):
        # the permissive generation's labeller refuses: the switch must still
        # set the mode, say what failed, and exit non-zero
        perm = "/run/current-system/specialisation/permissive"
        al = machine.succeed(f"readlink -f {perm}/selinux/apply-labels").strip()
        machine.succeed(f"mount --bind /run/current-system/sw/bin/false {al}")
        try:
            launcher = "/run/current-system/sw/bin/env " if TWO_TIER else ""
            machine.fail(f"{rebuild} {launcher}{perm}/bin/switch-to-configuration test")
            log = machine.succeed(
                "journalctl -o cat -u nixos-rebuild-switch-to-configuration | tail -50"
            )
            assert "labelling the new closure failed" in log, log
            assert machine.succeed("getenforce").strip() == "Permissive"
        finally:
            machine.succeed(f"umount {al}")
        machine.succeed("/run/booted-system/bin/switch-to-configuration test")
        assert machine.succeed("getenforce").strip() == "Enforcing"
        # for the record: what a pass over the store costs, without and with
        # --deep (whether a --deep pass after every boot would be cheap)
        for i, deep in enumerate(("", " --deep")):
            unit = f"selinux-relabel-measure-{i}"
            machine.succeed(
                f"systemd-run --wait --collect --unit={unit}"
                f" /run/current-system/sw/bin/selinux-relabel-store /run/current-system{deep}"
            )
            print(machine.succeed(f"journalctl -o cat -u {unit} | grep selinux-apply-labels"))

    with subtest("a switch keeps a boolean set at run time, unless it changes that boolean"):
        # As on Fedora, setsebool without -P lasts until the next boot; a switch
        # sets only the booleans whose declared value changes.
        def boolean(name):
            return machine.succeed(f"getsebool {name}").strip().split()[-1]

        booted = "/run/booted-system/specialisation"
        launcher = "/run/current-system/sw/bin/env " if TWO_TIER else ""
        machine.succeed("setsebool httpd_can_network_relay on")
        # the same generation again: policy loaded anew, no boolean set
        machine.succeed("/run/current-system/bin/switch-to-configuration test")
        assert boolean("httpd_can_network_relay") == "on"
        # httpd_can_network_connect declared on: that one is set, the other kept
        machine.succeed(f"{rebuild} {launcher}{booted}/gen2/bin/switch-to-configuration test")
        assert boolean("httpd_can_network_connect") == "on"
        assert boolean("httpd_can_network_relay") == "on"
        # and back: off again, as the booted generation declares
        machine.succeed("/run/booted-system/bin/switch-to-configuration test")
        assert boolean("httpd_can_network_connect") == "off"
        assert boolean("httpd_can_network_relay") == "on"
        machine.succeed("setsebool httpd_can_network_relay off")
        # A switch whose booleans were not applied (here the policy did not
        # load) is no baseline, though /run/current-system names it: the next
        # switch, even to the same generation, sets them all.
        activate = machine.succeed(f"cat {booted}/gen2/activate")
        m = re.search(r"(/nix/store/[^ ;]*/bin/load_policy)", activate)
        assert m, "no load_policy in the activation script"
        lp = m.group(1)
        machine.succeed(f"mount --bind /run/current-system/sw/bin/false {lp}")
        try:
            machine.fail(f"{rebuild} {launcher}{booted}/gen2/bin/switch-to-configuration test")
            assert boolean("httpd_can_network_connect") == "off"
        finally:
            machine.succeed(f"umount {lp}")
        # (a unit the failed switch started under the old policy may have
        # failed; this is about the booleans)
        machine.succeed("systemctl reset-failed")
        machine.succeed(f"{rebuild} {launcher}{booted}/gen2/bin/switch-to-configuration test")
        assert boolean("httpd_can_network_connect") == "on"
        machine.succeed("/run/booted-system/bin/switch-to-configuration test")
        assert boolean("httpd_can_network_connect") == "off"
        machine.succeed("test ! -e /run/selinux-booleans-unapplied")

    with subtest("a change of the file contexts relabels what it touches, on a switch"):
        # As if the last pass had applied an older policy with a spec of its
        # own for /srv/fc-probe: the switch walks that directory (customizable
        # types stay, like fixfiles -C: container_file_t is one), and nothing else.
        machine.succeed(
            "mkdir -p /srv/fc-probe/sub /srv/fc-other"
            " && touch /srv/fc-probe/f /srv/fc-probe/sub/keep /srv/fc-other/g"
            " && chcon -t tmp_t /srv/fc-probe/f /srv/fc-other/g"
            " && chcon -t container_file_t /srv/fc-probe/sub/keep"
        )
        applied = "/var/lib/selinux/applied/file_contexts"
        machine.succeed(f"test -s {applied}")
        machine.succeed(
            f"printf '/srv/fc-probe(/.*)?\\tsystem_u:object_r:tmp_t:s0\\n' >> {applied}"
        )
        out = machine.succeed("/run/current-system/bin/switch-to-configuration test 2>&1")
        assert "file contexts changed: relabelling /srv/fc-probe" in out, out
        assert machine.succeed("restorecon -n -v /srv/fc-probe/f").strip() == ""
        assert label("/srv/fc-probe/sub/keep").split(":")[2] == "container_file_t"
        assert label("/srv/fc-other/g").split(":")[2] == "tmp_t"
        machine.succeed(f"! grep -q fc-probe {applied}")
        out = machine.succeed("/run/current-system/bin/switch-to-configuration test 2>&1")
        assert "file contexts unchanged" in out, out
        machine.succeed("rm -rf /srv/fc-probe /srv/fc-other")

    with subtest("the man page cache is built (rsync and mandb from one script)"):
        machine.wait_until_succeeds(
            "systemctl show -p ActiveExitTimestampMonotonic --value mandb | grep -vqx 0",
            timeout=600,
        )
        assert machine.succeed("systemctl show -p Result --value mandb").strip() == "success"
        machine.succeed('test -n "$(ls /var/cache/man/nixos-mandb)"')
        machine.succeed("man -w ls")

    with subtest("services run in the domains the build predicted (selinux-audit)"):
        out = selinux_audit()
        # the domain this test keeps permissive is named with the summary
        assert re.search(r"permissiveDomains\): tftpd_t: denials are logged", out), out
        # a template's instance is predicted under the name systemd gives it
        # (getty.target wants autovt@tty1, an alias): the audit compares it
        machine.succeed("test -d /sys/fs/cgroup/system.slice/system-getty.slice/getty@tty1.service")
        machine.succeed(
            "grep -q '\"getty@tty1.service\"' /run/current-system/selinux/domains/report.json"
        )

    with subtest("selinux-self-check says once which service runs elsewhere, and fails nothing"):

        def self_check():
            """What it has logged on cron since the boot, after another run"""
            machine.succeed("systemctl start --wait selinux-self-check.service")
            machine.succeed("journalctl --sync")
            log = machine.succeed("journalctl -b -o cat -u selinux-self-check")
            return [x for x in log.splitlines() if x.startswith("SELinux: ") and "cron" in x]

        def restart_cron(*first):
            # (its pid file has the type of the domain that wrote it)
            machine.succeed(
                "systemctl stop cron && rm -f /run/cron.pid /run/crond.pid",
                *first,
                "systemctl daemon-reload && systemctl start cron",
            )

        def notice(user):
            return "domain the build expected. To see which: sudo selinux-audit" in machine.succeed(
                f"script -qec 'su - {user} -c true' /dev/null"
            )

        machine.succeed("systemctl is-active selinux-self-check.timer")
        # (only the runs below)
        machine.succeed("systemctl stop selinux-self-check.timer")
        machine.wait_until_fails("systemctl is-active selinux-self-check.service")
        got = self_check()
        assert got == [] and not notice("alice"), got
        # cron's program without its label, as a copy of it has none
        dropin = "/run/systemd/system/cron.service.d"
        machine.succeed(
            "mkdir -p /usr/local/bin && cp /proc/$(systemctl show -P MainPID cron)/exe"
            " /usr/local/bin/probe-daemon && chcon -t bin_t /usr/local/bin/probe-daemon"
        )
        restart_cron(
            f"mkdir -p {dropin} && printf '[Service]\\nExecStart=\\nExecStart="
            f"/usr/local/bin/probe-daemon -n\\n' > {dropin}/probe.conf"
        )
        said = [
            "SELinux: cron.service: runs in unconfined_service_t, expected in crond_t."
            " For more: sudo selinux-audit"
        ]
        got = self_check()
        assert got == said, got
        assert notice("alice") and not notice("bob")
        got = self_check()
        assert got == said, got  # not logged again
        assert machine.succeed("systemctl --failed --no-legend").strip() == ""
        # (nor the directory, which has a label of its own in the policy)
        restart_cron(
            f"rm -r {dropin} /usr/local/bin/probe-daemon"
            " && rmdir -p --ignore-fail-on-non-empty /usr/local/bin"
        )
        got = self_check()
        assert got == [*said, "SELinux: cron.service runs as expected again"], got
        assert not notice("alice")
        machine.succeed("systemctl start selinux-self-check.timer")

    with subtest("what timers start runs, and is denied nothing"):
        exercised = exercise_timers()
        # the database updatedb wrote (where Fedora keeps it) is the one locate reads
        assert "update-locatedb.service" in exercised, exercised
        machine.succeed("su - alice -c 'locate -l 1 -b -r ^passwd$'")

    with subtest("selinux-why: what a label or a boolean has to do with a denial"):

        def why(args=""):
            out = machine.succeed(f"selinux-why --json {args}")
            return json.loads(out)

        def probe_denial(results):
            found = [
                r
                for r in results
                if (r["source"], r["target"], r["class"]) == ("user_t", "etc_t", "file")
                and "append" in r["perms"]
                and (r["path"] == f"/etc/{PROBE}" or r["name"] == PROBE)
            ]
            assert len(found) == 1, json.dumps(results, indent=1)
            return found[0]

        # this boot's denials (selinux-why runs ausearch). bob appending to
        # the probe file: found (by its inode: auditd writes no PATH records
        # without syscall rules), labelled as the file contexts say, and no
        # boolean allows it
        results = why()
        r = probe_denial(results)
        assert r["path"] == f"/etc/{PROBE}", r
        assert r["label"]["current"] == "system_u:object_r:etc_t:s0", r
        assert "relabel_to" not in r["label"], r
        assert r["booleans"] == [] and r["verdict"] == ["policy"], r
        # /etc is a path of the file contexts: no alias for it
        assert r["path_aliases"] == [], r
        assert r["stopgap"] == 'security.selinux.permissiveDomains = [ "user_t" ];', r
        # bob's D-Bus message: no file, no boolean
        bus = [
            r
            for r in results
            if (r["source"], r["target"], r["class"]) == ("user_t", "systemd_importd_t", "dbus")
        ]
        assert bus and bus[0]["verdict"] == ["policy"], bus
        # The same denial, read from a file, now that the probe file has lost
        # its label: restorecon (which would not help bob). With it, a denial
        # a boolean of the loaded policy allows.
        machine.succeed(
            f"ausearch -m avc -ts boot --raw | grep 'name=\"{PROBE}\"' > /tmp/why.log;"
            " echo 'type=AVC msg=audit(1765530000.100:1): avc:  denied  { name_connect } for"
            ' pid=4 comm="nginx" dest=5432 scontext=system_u:system_r:httpd_t:s0'
            " tcontext=system_u:object_r:postgresql_port_t:s0 tclass=tcp_socket"
            " permissive=0' >> /tmp/why.log;"
            " echo 'type=AVC msg=audit(1765530000.100:2): avc:  denied  { name_bind } for"
            ' pid=4 comm="nginx" src=8888 scontext=system_u:system_r:httpd_t:s0'
            " tcontext=system_u:object_r:unreserved_port_t:s0 tclass=tcp_socket"
            " permissive=0' >> /tmp/why.log"
        )
        machine.succeed(f"chcon -t tmp_t /etc/{PROBE}")
        print(machine.succeed("selinux-why /tmp/why.log"))
        results = why("/tmp/why.log")
        machine.succeed(f"restorecon /etc/{PROBE}")
        r = probe_denial(results)
        assert r["label"]["relabel_to"] == "system_u:object_r:etc_t:s0", r
        assert r["label"]["fix"] == f"restorecon -v /etc/{PROBE}", r
        assert r["label"]["allowed_after"] is False and r["verdict"] == ["relabel"], r
        (r,) = [
            r for r in results if r["source"] == "httpd_t" and r["target"] != "unreserved_port_t"
        ]
        fixes = [sorted(f) for f in r["booleans"]]
        assert ["httpd_can_network_connect_db"] in fixes, r
        assert r["booleans"][fixes.index(["httpd_can_network_connect_db"])] == {
            "httpd_can_network_connect_db": {"set": True, "now": False, "broad": []}
        }, r
        # a port a service has is not to be relabelled
        assert r["verdict"] == ["boolean"] and r["ports"] == [], r
        assert r["stopgap"] == 'security.selinux.permissiveDomains = [ "httpd_t" ];', r
        # nginx on an odd port: a ports entry first; nis_enabled, which lets
        # every name-lookup daemon bind it, marked broad
        (r,) = [r for r in results if r["target"] == "unreserved_port_t"]
        assert r["ports"][0]["type"] == "http_port_t", r
        assert r["ports"][0]["nix"] == (
            'security.selinux.ports = [ { port = 8888; type = "http_port_t"; } ];'
        ), r
        for fix in r["booleans"]:
            if "nis_enabled" in fix:
                assert fix["nis_enabled"]["broad"], r
        assert r["verdict"][0] == "port", r

    with subtest("audit2allow, audit2why, semanage and sepolicy against this layout"):
        # audit2allow -a: the whole audit log, through ausearch. bob appending
        # to the probe file is among it, as the rule that would allow it
        out = machine.succeed("audit2allow -a")
        assert re.search(r"allow user_t etc_t:file (append|\{[^}]* append[ }])", out), out
        # -M: the module that rule makes, for policy.extraModules
        machine.succeed(
            f"cd /tmp && ausearch -m avc -ts boot --raw | grep 'name=\"{PROBE}\"'"
            " | audit2allow -M probe && test -s probe.pp"
        )
        assert "allow user_t etc_t:file" in machine.succeed("cat /tmp/probe.te")
        # -R: the same as calls of the policy's interfaces, from the index the
        # build made of them (policy.interfaceInfo), which has container-selinux's
        # and the per-package modules' (grafana's is not in selinux-policy)
        out = machine.succeed("audit2allow -R -a")
        print(out)
        assert re.search(r"^files_\w*etc_files\(user_t\)$", out, re.M), out
        index = "/run/current-system/selinux/interface_info"
        machine.succeed(f"grep -q '^\\[InterfaceVector container_runtime_domtrans ' {index}")
        machine.succeed(f"grep -q '^\\[InterfaceVector grafana_' {index}")
        # audit2why, against the loaded policy: no rule for bob's access; the
        # boolean selinux-why found for nginx's (/tmp/why.log, written above)
        out = machine.succeed(
            f"ausearch -m avc -ts boot --raw | grep 'name=\"{PROBE}\"' | audit2why"
        )
        print(out)
        assert "Missing type enforcement (TE) allow rule" in out, out
        out = machine.succeed("grep httpd_t /tmp/why.log | audit2why")
        print(out)
        assert "httpd_can_network_connect_db" in out, out
        # semanage reads the store the build made: booleans (with the policy's
        # descriptions, policy.xml), the port label and the permissive domain
        # this test declares, the file contexts
        out = machine.succeed("semanage boolean -l")
        (line,) = [x for x in out.splitlines() if x.startswith("httpd_can_network_connect_db ")]
        print(line)
        assert "(off  ,  off)" in line and "databases" in line, line
        out = machine.succeed("semanage port -l -C")
        assert re.search(r"ssh_port_t\s+tcp\s+2222", out), out
        assert "tftpd_t" in machine.succeed("semanage permissive -l")
        # filtered in the guest: the whole list (thousands of lines) can lose a
        # part on its way to the driver (see records())
        machine.succeed("semanage fcontext -l | grep '^/etc/shadow.*:shadow_t:'")
        out = machine.succeed("sepolicy booleans -b httpd_can_network_connect_db")
        assert "databases" in out, out
        # what would change the store says what to declare instead
        out = machine.fail("semanage boolean -m --on httpd_can_network_connect_db 2>&1")
        assert "security.selinux.booleans" in out, out
        out = machine.fail("semanage module --remove apache 2>&1")
        assert "security.selinux.booleans" in out, out
        out = machine.succeed("semodule -l")
        assert re.search(r"^apache$", out, re.M), out[:2000]
        out = machine.succeed("chcat -L")
        assert re.search(r"^s0-s0:c0\.c1023\s+SystemLow-SystemHigh$", out, re.M), out
        # a domain's man page, made on demand (Fedora ships them made)
        machine.succeed("sepolicy manpage -d httpd_t -p /tmp/man")
        out = machine.succeed("cat /tmp/man/httpd_selinux.8")
        assert "httpd_can_network_connect_db" in out, out[:2000]
        # sepolgen (sepolicy generate) writes a policy skeleton; building it
        # needs Fedora's devel Makefile, which is not installed (README)
        true_bin = machine.succeed("readlink -f /run/current-system/sw/bin/true").strip()
        out = machine.succeed(
            f"mkdir /tmp/gen && sepolgen --init -n probe -p /tmp/gen {true_bin} 2>&1"
        )
        print(out)
        machine.succeed("test -s /tmp/gen/probe.te && test -s /tmp/gen/probe.fc")
        # sepolicy's own reader of the interface index (sepolicy generate's
        # corenet_* lookups use it too): it does not try to rebuild it
        out = machine.succeed("sepolicy interface -l 2>&1")
        assert re.search(r"^files_rw_etc_files$", out, re.M), out[:2000]
        # as the README runs them: a confined administrator through sudo
        # (sysadm_t, and semanage_t for semanage and semodule)
        since = audit_offset()
        sudo = f"{SSH} carol@localhost \"echo carol | sudo -S -p ''"
        out = machine.succeed(f'{sudo} semanage boolean -l"')
        assert re.search(r"^httpd_can_network_connect_db +\(off", out, re.M), out[:2000]
        # ausearch reads a pipe on its standard input instead of the log: sudo's
        # password comes through one here
        out = machine.succeed(f"{sudo} sh -c 'audit2allow -a </dev/null'\"")
        assert "allow user_t etc_t:file" in out, out
        out = machine.succeed(f"{sudo} sh -c 'audit2allow -R -a </dev/null'\"")
        assert re.search(r"^files_\w*etc_files\(user_t\)$", out, re.M), out
        out = machine.succeed(f"{sudo} sh -c 'audit2why -a </dev/null'\"")
        assert "Missing type enforcement (TE) allow rule" in out, out
        out = machine.succeed(f'{sudo} semodule -l"')
        assert re.search(r"^apache$", out, re.M), out[:2000]
        unexpected = denials(**KNOWN, since=since)
        assert not unexpected, explain(unexpected)

    with subtest("no denials other than the known ones"):
        no_unknown_denials()

    with subtest("what dontaudit rules hide: only denials reviewed as harmless"):
        # Fedora's policy does not log (dontaudit) denials found harmless on
        # Fedora, with Fedora's paths and labels; on NixOS' the same rules could
        # hide a real problem. The same system with the policy linked without
        # them (tests/lib.nix: nodontaudit; what is allowed does not change,
        # only what is logged), everything done again: each denial it logs
        # must be one of HIDDEN or KNOWN.
        def dontaudit_rules():
            return int(machine.succeed("sesearch --dontaudit -s init_t | wc -l").strip())

        assert dontaudit_rules() > 0
        start = audit_offset()
        launcher = "/run/current-system/sw/bin/env " if TWO_TIER else ""
        nodontaudit = "/run/current-system/specialisation/nodontaudit"
        machine.succeed(f"{REBUILD} {launcher}{nodontaudit}/bin/switch-to-configuration test")
        try:
            assert dontaudit_rules() == 0
            exercise_again()
            # sshd's refused noatsecure (HIDDEN) starts each login shell with
            # AT_SECURE (auxv entry 23), which makes nixpkgs' glibc ignore
            # LOCALE_ARCHIVE and drop TZDIR. The shell itself (the
            # file is sourced, not run) must still find the locale archive, by
            # glibc's fallback, and its programs the time zones. Without
            # TZDIR, as the shell had it before /etc/set-environment set it
            # again, it must find a zone name in glibc's own directory,
            # /usr/share/zoneinfo (the module links it to /etc/zoneinfo).
            machine.succeed("test -s /run/current-system/sw/lib/locale/locale-archive")
            probe = (
                "secure=$(od -An -v -tu8 -w16 /proc/$$/auxv | awk '$1 == 23 { print $2 }')\n"
                "export LC_ALL=en_US.UTF-8\n"
                "x=$(printf '\\303\\251')\n"
                'echo "at_secure=$secure chars=${#x} tzdir=${TZDIR-unset}"\n'
                "(unset TZDIR; export TZ=Europe/Amsterdam; printf 'builtin_tz=%(%Z)T\\n' 0)\n"
                "export TZ=Europe/Amsterdam\n"
                "printf 'shell_tz=%(%Z)T child_tz=%s\\n' 0 \"$(date -d @0 +%Z)\"\n"
            )
            for user in ("alice", "bob", "carol"):
                user_file(user, f"/home/{user}/at-secure", probe)
                out = machine.succeed(f"{SSH} {user}@localhost '. ~/at-secure 2>&1'")
                print(f"{user}, AT_SECURE login shell: {out.strip()}")
                assert "at_secure=1 chars=1 " in out, out
                assert "builtin_tz=CET" in out and "child_tz=CET" in out, out
            # The user managers of alice and carol (who do not linger) stop
            # some seconds after their last session; a switch while one is
            # half gone fails to reload its units (as in console_login).
            for user in ("alice", "carol"):
                uid = machine.succeed(f"id -u {user}").strip()
                machine.wait_until_fails(f"systemctl is-active --quiet user@{uid}", timeout=120)
        finally:
            machine.succeed("/run/booted-system/bin/switch-to-configuration test")
        end = audit_offset()
        assert dontaudit_rules() > 0
        logged = denials(exclude=[], since=start)
        print("without dontaudit rules, by kind:\n" + summary(logged))
        hidden = denials(exclude=KNOWN["exclude"], expected=KNOWN["expected"] + HIDDEN, since=start)
        # the other checks of the audit log leave this stretch to this one
        SKIP.append((start, end))
        assert not hidden, explain(hidden)


def checks_boots():
    """Reboots: an older generation, autorelabel, a run-time permissive mode, a boot
    without SELinux, a change of the store's trust."""
    if PART == "boots":
        core_setup()
    with subtest("booting an older generation resets what the newer one labelled"):
        # Leave the newer generation (gen2, with PostgreSQL) active, then boot. The
        # VM's kernel command line still names the original system, exactly like
        # the boot-loader entry of an older generation would.
        machine.succeed("/run/current-system/specialisation/gen2/bin/switch-to-configuration test")
        postgres = postgres_bin()
        assert label(postgres) == "system_u:object_r:postgresql_exec_t:s0", label(postgres)
        machine.shutdown()
        boot()
        assert machine.succeed("getenforce").strip() == "Enforcing"
        assert context_of(1) == "system_u:system_r:init_t:s0"
        log = machine.succeed("journalctl -b -o cat -u selinux-label | grep selinux-apply-labels")
        print(log)
        stale = re.search(r"stale_reset=(\d+)", log)
        assert stale and int(stale.group(1)) > 0, log
        # the labels outside the store survive the change of generation: no
        # pass over everything, only what changed file contexts touch
        relabel_log = machine.succeed("journalctl -b -o cat -u selinux-relabel")
        assert "relabelling all file systems" not in relabel_log, relabel_log
        assert label(postgres) == "system_u:object_r:bin_t:s0", label(postgres)
        machine.succeed("test ! -L /run/selinux-switched-from")
        assert machine.succeed("getsebool httpd_can_network_connect").strip().endswith("off")
        machine.fail("systemctl is-active postgresql.service")
        wait_running()
        for unit, domain in DAEMONS.items():
            ctx = unit_context(unit)
            assert f":{domain}:" in ctx, f"{unit} runs as {ctx}, expected {domain}"
        unexpected = denials(**KNOWN)
        assert not unexpected, explain(unexpected)

    with subtest("a second boot has nothing to relabel"):
        # ... but what a change of the file contexts touches (nixos-rebuild
        # boot): as if the last pass had applied a spec for /srv/fc-boot
        machine.succeed(
            "mkdir -p /srv/fc-boot && touch /srv/fc-boot/f && chcon -t tmp_t /srv/fc-boot/f"
        )
        machine.succeed(
            "printf '/srv/fc-boot(/.*)?\\tsystem_u:object_r:tmp_t:s0\\n'"
            " >> /var/lib/selinux/applied/file_contexts"
        )
        machine.shutdown()
        boot()
        assert machine.succeed("getenforce").strip() == "Enforcing"
        relabel_log = machine.succeed("journalctl -b -o cat -u selinux-relabel")
        assert "file contexts changed: relabelling /srv/fc-boot" in relabel_log, relabel_log
        assert "relabelling all file systems" not in relabel_log, relabel_log
        assert machine.succeed("restorecon -n -v /srv/fc-boot/f").strip() == ""
        machine.succeed("rm -rf /srv/fc-boot")
        # what the relabel wrote in the initrd, after its walk, is labelled too
        label_audit("/var/lib/selinux")
        assert context_of(1) == "system_u:system_r:init_t:s0"
        log = machine.succeed("journalctl -b -o cat -u selinux-label | grep selinux-apply-labels")
        assert "bulk_paths=0 " in log and "special_set=0 " in log and "links_checked=0 " in log, log
        wait_running()
        # Activation re-creates /bin/sh, /usr/bin/env and /etc on every boot,
        # before any policy is loaded; they must have been labelled again.
        # (Not /home, /root, /var: the test itself has been creating files there.)
        label_audit("/bin /usr /etc /nix/var /boot")
        # What NixOS' nftables and plymouth units make in /run (tests/lib.nix)
        # has the types Fedora's domains read at shutdown: nft (iptables_t) the
        # deletions file, plymouthd (plymouthd_t) the links to /etc
        ctx = label("/run/nftables/deletions.nft")
        assert ":iptables_var_run_t:" in ctx, ctx
        for link in ("themes", "plugins", "plymouthd.defaults"):
            ctx = label(f"/run/plymouth/{link}")
            assert ":etc_t:" in ctx, f"/run/plymouth/{link}: {ctx}"
        # the audit log survives reboots: this covers both shutdowns as well
        unexpected = denials(**KNOWN)
        assert not unexpected, explain(unexpected)
        print(log)

    with subtest("autorelabel on the kernel command line relabels everything, for that boot"):
        # as Fedora's selinux-autorelabel-generator takes it. The module's own
        # records are gone too: the labels tell that this is not the machine's
        # first labelling, and the boot enforces
        machine.succeed("find /var/lib/selinux -mindepth 1 -delete")
        machine.succeed("rm -f /nix/var/nix/selinux/first-boot")
        machine.shutdown()
        os.environ["QEMU_KERNEL_PARAMS"] = "autorelabel"
        try:
            boot()
        finally:
            del os.environ["QEMU_KERNEL_PARAMS"]
        assert machine.succeed("getenforce").strip() == "Enforcing"
        relabel_log = machine.succeed("journalctl -b -o cat -u selinux-relabel")
        assert "autorelabel on the kernel command line" in relabel_log, relabel_log
        assert "this machine was labelled before" in relabel_log, relabel_log
        assert "relabelling all file systems" in relabel_log, relabel_log
        machine.shutdown()
        boot()
        relabel_log = machine.succeed("journalctl -b -o cat -u selinux-relabel")
        assert "relabelling all file systems" not in relabel_log, relabel_log

    with subtest("a switch to a generation of the same mode keeps a run-time permissive mode"):
        # README: `setenforce 0` is "permissive until reboot", and enforcing=0
        # on the kernel command line is "permissive for this boot" (recovery).
        # A `nixos-rebuild switch/test` made then, to try a fix, must not put
        # the running system back into enforcing mode when the generation's
        # declared mode did not change. (Here, among the subtests that boot:
        # the ones before read this boot's denials.)
        seen = {}
        start = audit_offset()
        machine.succeed("setenforce 0")
        out = machine.succeed("/run/booted-system/bin/switch-to-configuration test 2>&1")
        assert "the mode set at run time stays" in out, out
        seen["setenforce 0, then a switch"] = machine.succeed("getenforce").strip()
        machine.succeed("setenforce 1")
        machine.shutdown()
        os.environ["QEMU_KERNEL_PARAMS"] = "enforcing=0"
        try:
            boot()
        finally:
            del os.environ["QEMU_KERNEL_PARAMS"]
        assert "enforcing=0" in machine.succeed("cat /proc/cmdline")
        seen["enforcing=0 boot"] = machine.succeed("getenforce").strip()
        machine.succeed("/run/booted-system/bin/switch-to-configuration test")
        seen["enforcing=0 boot, then a switch"] = machine.succeed("getenforce").strip()
        print(f"MODE-AFTER-SWITCH: {seen}")
        # (the next subtest boots anew)
        machine.succeed("setenforce 1")
        # Permissive, a process denied once goes on and is denied more (mysqld:
        # the io_uring it may not create, then its map): the other checks of
        # the audit log leave this stretch out.
        SKIP.append((start, audit_offset()))
        assert all(v == "Permissive" for v in seen.values()), seen

    with subtest("a boot without SELinux is noticed even without the module's marker"):
        # As if a generation from before SELinux was turned on were booted: no
        # SELinux, and none of the module's units (the marker unit masked).
        # What is written then has no label at all. Not selinux=0: a kernel
        # built without CONFIG_SECURITY_SELINUX_BOOTPARAM (NixOS' aarch64 one)
        # ignores it. The last lsm= counts, on every kernel.
        machine.shutdown()
        os.environ["QEMU_KERNEL_PARAMS"] = (
            "lsm=landlock,yama,bpf systemd.mask=selinux-autorelabel-mark.service"
        )
        try:
            boot()
        finally:
            del os.environ["QEMU_KERNEL_PARAMS"]
        machine.fail("selinuxenabled")
        # booted a generation with SELinux, without it: a warning, not the
        # note of the first switch (tests/lib.nix: firstSwitch)
        out = machine.succeed("script -qec 'su - alice -c true' /dev/null")
        assert "WARNING: SELinux is configured but not active" in out, out
        machine.succeed("mkdir -p /var/lib/rollback-probe && echo x > /var/lib/rollback-probe/f")
        # What a real home holds, unlabelled: names with a newline and with
        # bytes that are not UTF-8, a FIFO, a socket, a file hard linked from
        # another directory, immutable files (one with a name not UTF-8 too; one
        # with a newline is listed in relabel-failures: tests/relabel-run.py), and
        # the link nix-env makes.
        odd = "/home/alice/odd-tree"
        had_profile = machine.execute("test -L /home/alice/.nix-profile")[0] == 0
        machine.succeed(
            f"mkdir -p {odd}/a {odd}/b",
            f"echo x > {odd}/$'new\\nline' && echo x > {odd}/$'not-utf8-\\xff'",
            f"mkfifo {odd}/fifo",
            f"{vm_python()}/bin/python3 -I -c 'import socket;"
            f' socket.socket(socket.AF_UNIX).bind("{odd}/socket")\'',
            f"echo x > {odd}/a/linked && ln {odd}/a/linked {odd}/b/linked",
            f"echo x > {odd}/immutable && echo x > {odd}/$'immutable-\\xff'",
            "ln -sfn /nix/var/nix/profiles/per-user/alice/profile /home/alice/.nix-profile",
            f"chown -R alice:users {odd} && chown -h alice:users /home/alice/.nix-profile",
            f"chattr +i {odd}/immutable {odd}/$'immutable-\\xff'",
            f"test -S {odd}/socket && test -p {odd}/fifo",
        )
        machine.succeed("test ! -e /.autorelabel")
        machine.succeed("journalctl --flush")
        machine.shutdown()
        boot()
        assert machine.succeed("getenforce").strip() == "Enforcing"
        # -a: also the lines that name the odd files (not UTF-8: "blob data")
        log = machine.succeed("journalctl -b -a -o cat -u selinux-label -u selinux-relabel")
        assert "ran without SELinux" in log, log
        assert "relabelling all file systems" in log, log
        # split into runs side by side (2 CPUs), and the file the boot without
        # SELinux wrote, three levels down (a run of its own), labelled
        walk = [x for x in log.splitlines() if x.startswith("relabelling / ")]
        assert walk and walk[0].endswith(" runs"), log
        assert label("/var/lib/rollback-probe/f") == "system_u:object_r:var_lib_t:s0", label(
            "/var/lib/rollback-probe/f"
        )
        # the odd tree: all of it labelled, the immutable files with the flag
        # lifted and set again, nothing left over
        print(machine.succeed(f"ls -laZb {odd} {odd}/a {odd}/b /home/alice/.nix-profile"))
        assert f"{odd}/immutable: immutable, labelled with the flag lifted" in log, log
        assert log.count("immutable, labelled with the flag lifted") >= 2, log
        machine.succeed("test ! -e /var/lib/selinux/relabel-failures")
        label_audit("/home")
        wanted = machine.succeed(f"matchpathcon -n {odd}/immutable").strip()
        assert ":user_home_t:" in wanted, wanted
        assert label(f"{odd}/immutable") == wanted, (label(f"{odd}/immutable"), wanted)
        flags = machine.succeed(
            f"for f in {odd}/immutable*; do lsattr -d \"$f\" | head -1 | cut -d' ' -f1; done"
        ).split()
        assert len(flags) == 2 and all("i" in x for x in flags), flags
        odd_label = machine.succeed(
            f"getfattr -h --only-values -n security.selinux {odd}/$'immutable-\\xff' | tr -d '\\0'"
        ).strip()
        assert odd_label == wanted, (odd_label, wanted)
        machine.succeed(
            f"chattr -i {odd}/immutable {odd}/$'immutable-\\xff' && rm -rf {odd}",
            *([] if had_profile else ["rm /home/alice/.nix-profile"]),
        )
        wait_running()
        # and the boot after that is an ordinary one again
        machine.shutdown()
        boot()
        log = machine.succeed("journalctl -b -o cat -u selinux-label -u selinux-relabel")
        assert "relabelling all file systems" not in log, log
        unexpected = denials(**KNOWN)
        assert not unexpected, explain(unexpected)

    if not TWO_TIER:
        with subtest("the one-off relabel gets through a machine with impermanence"):
            # tests/lib.nix (persistentLayout): /persist-root shows the root file
            # system, the store included, a second time, and /var/lib/bound is
            # bind mounted out of /persist. An immutable directory there (a stray
            # /var/empty under a persistent volume) is labelled with the flag
            # lifted; an append-only file cannot be labelled at all, which must
            # not make the next boot do the whole pass again.
            installed = "system_u:object_r:bin_t:s0"
            true_bin = machine.succeed("readlink -f /run/current-system/sw/bin/true").strip()

            def wanted(path):
                return machine.succeed(f"matchpathcon -n {path}").strip()

            machine.succeed(
                "touch /var/lib/bound/probe && chcon -t tmp_t /var/lib/bound/probe",
                "mkdir -p /persist/var/empty && chcon -t tmp_t /persist/var/empty",
                "chattr +i /persist/var/empty",
                "touch /persist/append-only && chcon -t tmp_t /persist/append-only",
                "chattr +a /persist/append-only",
                "touch /.autorelabel",
            )
            machine.shutdown()
            boot()
            log = machine.succeed("journalctl -b -o cat -u selinux-relabel")
            print(log)
            assert "relabelling all file systems" in log, log
            # the same tree twice is walked once, and never the store
            assert "relabelling /persist-root" not in log, log
            assert "-e /persist/var/lib/bound" in log, log
            assert "/persist/var/empty: immutable, labelled with the flag lifted" in log, log
            assert "1 files could not be labelled" in log, log
            machine.succeed("test -e /var/lib/selinux/.relabelled", "test ! -e /.autorelabel")
            failures = machine.succeed("cat /var/lib/selinux/relabel-failures")
            assert failures.startswith("/persist/append-only: "), failures
            for path in ("/persist/var/empty", "/var/lib/bound/probe"):
                assert label(path) == wanted(path), (path, label(path), wanted(path))
            assert label("/var/lib/bound/probe") == "system_u:object_r:var_lib_t:s0"
            flags = machine.succeed("lsattr -d /persist/var/empty").split()[0]
            assert "i" in flags, flags
            assert label("/persist/append-only") == "system_u:object_r:tmp_t:s0"
            assert label(true_bin) == installed, label(true_bin)
            wait_running()

            machine.shutdown()
            boot()
            log = machine.succeed("journalctl -b -o cat -u selinux-relabel")
            assert "relabelling all file systems" not in log, log
            machine.succeed(
                "chattr -i /persist/var/empty && chattr -a /persist/append-only",
                "rm -rf /persist/var/empty /persist/append-only /var/lib/bound/probe",
            )
            unexpected = denials(**KNOWN)
            assert not unexpected, explain(unexpected)

    if TWO_TIER:
        with subtest("changing the store's trust relabels the store at the next boot"):
            # A path alice adds is untrusted; booting a one-tier generation
            # (the specialisation onetier) raises it, and booting two tiers
            # again lowers it, while the system's own closure stays trusted.
            # Last, because the lowering also takes the other specialisations'
            # own paths (they are raised again when one of them is activated).
            mine = machine.succeed(
                f"{SSH} alice@localhost 'echo tiers > /tmp/tiers-probe"
                " && nix-store --add /tmp/tiers-probe'"
            ).strip()
            assert label(mine) == BORN, label(mine)
            onetier = machine.succeed("readlink -f /run/booted-system/specialisation/onetier")
            machine.shutdown()
            os.environ["QEMU_KERNEL_PARAMS"] = f"init={onetier.strip()}/init"
            try:
                boot()
            finally:
                del os.environ["QEMU_KERNEL_PARAMS"]
            log = machine.succeed(
                "journalctl -b -o cat -u selinux-label | grep selinux-apply-labels"
            )
            print(log)
            raised = re.search(r"raised_paths=(\d+)", log)
            assert raised and int(raised.group(1)) > 0, log
            installed = "system_u:object_r:bin_t:s0"
            assert label(mine) == installed, label(mine)
            assert label("/nix/store") == installed, label("/nix/store")
            wait_running()

            machine.shutdown()
            boot()
            log = machine.succeed(
                "journalctl -b -o cat -u selinux-label | grep selinux-apply-labels"
            )
            print(log)
            lowered = re.search(r"lowered_paths=(\d+)", log)
            assert lowered and int(lowered.group(1)) > 0, log
            assert label(mine) == BORN, label(mine)
            assert label("/nix/store") == BORN, label("/nix/store")
            coreutils = machine.succeed("readlink -f /run/current-system/sw/bin/true").strip()
            assert label(coreutils) == installed, label(coreutils)
            wait_running()
            for unit, domain in DAEMONS.items():
                wait_unit_context(unit, domain)
            unexpected = denials(**KNOWN)
            assert not unexpected, explain(unexpected)

    with subtest("after all these boots, nothing outside the store is without a label"):
        unlabeled_scan()


def checks():
    """The enforcing test: all three parts in order, or the one PART names (tests/lib.nix:
    CI runs the parts side by side where the VM is emulated). Each part starts from a
    fresh boot and does not rely on what an earlier one left."""
    if PART in ("", "core"):
        checks_core()
    if PART in ("", "switches"):
        checks_switches()
    if PART in ("", "boots"):
        checks_boots()


def impermanence_checks():
    """A tmpfs root with impermanence's layout (tests/lib.nix, mkImpermanence):
    /var/lib/selinux, /var/lib/later, /run/later and /etc/NetworkManager are
    bind mounted out of /persist by mount units only after the initrd, where
    the one-off relabel runs."""
    installed = "system_u:object_r:bin_t:s0"

    def wanted(path):
        return machine.succeed(f"matchpathcon -n {path}").strip()

    with subtest("the first boot relabels, and keeps the record where it survives"):
        assert machine.succeed("getenforce").strip() == "Permissive"
        assert machine.succeed("findmnt -no FSTYPE /").strip() == "tmpfs"
        log = machine.succeed("journalctl -b -o cat -u selinux-relabel")
        print(log)
        assert "relabelling all file systems" in log, log
        assert "is on a tmpfs" not in log, log
        # each persisted directory at the path where it is used, and not again
        # as part of /persist
        for d in ("/var/lib/selinux", "/var/lib/later", "/run/later"):
            assert f"relabelling {d} (from /persist{d})" in log, log
            assert f"-e /persist{d}" in log, log
        machine.succeed("test -e /persist/var/lib/selinux/.relabelled")
        machine.succeed("test -e /var/lib/selinux/.relabelled")
        for path in ("/var/lib/later/data", "/var/lib/selinux/.relabelled", "/run/later/data"):
            assert label(path) == wanted(path), (path, label(path), wanted(path))
        assert label("/var/lib/later/data") == "system_u:object_r:var_lib_t:s0"
        true_bin = machine.succeed("readlink -f /run/current-system/sw/bin/true").strip()
        assert label(true_bin) == installed, label(true_bin)
        # the persisted dispatcher.d, as on the desktop
        d = "/etc/NetworkManager/dispatcher.d"
        script_dir = "system_u:object_r:NetworkManager_dispatcher_script_t:s0"
        assert label(d) == wanted(d) == script_dir, (label(d), wanted(d))
        wait_running()

    first_boot()

    with subtest("a home bound out of the persistent volume has a home's label"):
        # carol's (tests/lib.nix): the label the policy has for /home/carol,
        # also after a labeller looked it up by the source's path (tmpfiles'
        # `z` on the source at boot, restorecon), as the same inode
        home = wanted("/home/carol")
        assert ":user_home_dir_t:" in home, home
        assert wanted("/persist/home/carol") == home, wanted("/persist/home/carol")
        assert label("/home/carol") == home, label("/home/carol")
        machine.succeed("systemd-tmpfiles --create --prefix=/persist/home")
        machine.succeed("restorecon -F /persist/home/carol")
        assert label("/home/carol") == home, label("/home/carol")

    # /etc/NetworkManager is persisted (tests/lib.nix) with a dispatcher.d the
    # first boot labelled NetworkManager_dispatcher_script_t, as on the desktop
    # where this was found. A switch copies NetworkManager's dispatcher
    # scripts into it, and setfiles does not cross mount points: chrony's kept
    # its directory's type, also across boots (the initrd does not see the
    # persisted directory), and ran in NetworkManager_dispatcher_custom_t,
    # which chronyd may not answer, so chronyc retried for a minute and the
    # dispatcher waited (modules/selinux.nix: etcMounts).
    hook_type = "system_u:object_r:NetworkManager_dispatcher_chronyc_script_t:s0"
    # chronyd's answer to chronyc run by that hook with the older label
    OLD_HOOK_ANSWER = expect(
        "chronyd_t", "NetworkManager_dispatcher_custom_t", "unix_dgram_socket", "sendto"
    )
    # the hook's shell, started with the switch's label (so in its domain), as
    # the step below gives the script the older label: the kernel checks a
    # read again when the file's label changed, and refuses it
    HOOK_RELABELLED_UNDER_IT = expect(
        "NetworkManager_dispatcher_chronyc_t",
        "NetworkManager_dispatcher_script_t",
        "file",
        "read",
    )

    def chrony_hook_runs():
        """A network change runs chrony's hook; chronyc runs in chronyc_t (the
        hook's domain, NetworkManager_dispatcher_chronyc_t, enters it), gets
        its answer and is done at once, nothing denied."""
        # NixOS names dispatcher scripts by their place in the list
        # (03userscriptNNNN): chrony's is the one that runs chronyc
        hook = machine.succeed(
            "grep -l chronyc /etc/NetworkManager/dispatcher.d/03userscript*"
        ).strip()
        assert "\n" not in hook, hook
        hook_label = label(hook)
        chronyc = machine.succeed(f"grep -o '/nix/store/[^ ]*/bin/chronyc' {hook}").strip()
        machine.succeed("systemctl is-active chronyd")
        machine.succeed(f"auditctl -w {chronyc} -p x -k chrony-hook")
        since = audit_offset()
        machine.succeed("nmcli networking off && sleep 3 && nmcli networking on")
        start = time.monotonic()
        runs = machine.wait_until_succeeds(
            f"tail -c +{since + 1} /var/log/audit/audit.log | grep 'key=\"chrony-hook\"'",
            timeout=120,
        )
        machine.wait_until_fails("pgrep -x chronyc", timeout=300)
        took = time.monotonic() - start
        machine.succeed(f"auditctl -W {chronyc} -p x -k chrony-hook")
        print(f"{hook}: {hook_label}; chronyc done {took:.1f} s after the network came back")
        print(runs)
        # the reported failure first: chronyd's answers denied, chronyc
        # retrying until it gives up (a minute)
        found = denials(since=since, **KNOWN)
        assert not found, explain(found)
        assert took < 30, took
        assert all(":chronyc_t:" in line for line in runs.strip().split("\n")), runs
        assert hook_label == hook_type == wanted(hook), (hook_label, wanted(hook))

    with subtest("a switch labels what activation writes below a mount in /etc"):
        assert (
            machine.succeed("findmnt -no SOURCE /etc/NetworkManager")
            .strip()
            .endswith("[/etc/NetworkManager]")
        )
        machine.succeed(f"{REBUILD} /run/current-system/bin/switch-to-configuration test")
        chrony_hook_runs()

    # From here on until auditd starts again on the next boot, chronyd may
    # refuse the hook's chronyc (OLD_HOOK_ANSWER): NetworkManager may still be
    # running its dispatcher scripts for the network change above when the
    # next step gives chrony's the older label, and runs them again going
    # down. A hook running at that moment (NetworkManager's connectivity
    # check comes a moment after the network) may also be refused its next
    # read of the script (HOOK_RELABELLED_UNDER_IT). Taken before that step,
    # so a denial between it and the reboot is in the window too.
    old_hook_from = audit_offset()

    with subtest("a persisted dispatcher script with an older version's label"):
        # what a switch without the fix above left there: the desktop where
        # this was found then took new generations only through `nh os boot`
        # and a reboot, so no switch ever labelled it again
        hook = machine.succeed(
            "grep -l chronyc /etc/NetworkManager/dispatcher.d/03userscript*"
        ).strip()
        # the switch's label until now: a wrong one from before is caught
        # here, not taken for the older label this step gives it
        assert label(hook) == hook_type, label(hook)
        machine.succeed(f"chcon -t NetworkManager_dispatcher_script_t {hook}")
        assert ":NetworkManager_dispatcher_script_t:" in label(hook), label(hook)

    with subtest("the next boot has nothing to relabel (a /.autorelabel is lost)"):
        # Fedora's trigger, on the tmpfs root: gone before the initrd looks
        machine.succeed("touch /.autorelabel")
        # Going down, NetworkManager may run its dispatcher scripts once more,
        # chrony's with the older label the step above gave it on purpose
        # (NetworkManager_dispatcher_custom_t): chronyd may not answer it. Only
        # when the dispatcher gets there before chronyd stops. Expected from
        # old_hook_from up to where auditd starts again: the boot relabels the
        # script before NetworkManager starts, so not after that.
        start = audit_offset()
        machine.shutdown()
        boot()
        # (the byte offsets of all auditd's start records: tail | grep -m1
        # would end tail with SIGPIPE, which pipefail makes a failure)
        starts = machine.succeed(
            "grep -ab 'type=DAEMON_START' /var/log/audit/audit.log | cut -d: -f1"
        ).split()
        restart = next((int(s) for s in starts if int(s) >= start), None)
        assert restart is not None, "no DAEMON_START: auditd's log did not survive the boot?"
        ACKNOWLEDGED.append((old_hook_from, restart, (OLD_HOOK_ANSWER, HOOK_RELABELLED_UNDER_IT)))
        assert machine.succeed("getenforce").strip() == "Enforcing"
        log = machine.succeed("journalctl -b -o cat -u selinux-relabel")
        assert "relabelling all file systems" not in log, log
        assert label("/var/lib/later/data") == "system_u:object_r:var_lib_t:s0"
        # what tmpfiles makes there for semanage (lock files, the store link)
        machine.succeed("test -L /var/lib/selinux/targeted/active")
        label_audit("/var/lib/selinux")
        wait_running()
        unexpected = denials(**KNOWN)
        assert not unexpected, explain(unexpected)

    with subtest("a boot labels what was written below a mount in /etc"):
        # the label the switch gave it, and the one an older version gave it
        # (selinux-relabel-mounts)
        chrony_hook_runs()

    with subtest("the bound home keeps its label across a boot (tmpfiles' z ran again)"):
        assert label("/home/carol") == wanted("/home/carol"), label("/home/carol")

    with subtest("the trigger in /var/lib/selinux asks for a full pass on a tmpfs root"):
        # what the relabel notices name: the persisted directory keeps it
        machine.succeed("touch /var/lib/selinux/autorelabel")
        # a container's volume, where the store's file system is the one that
        # is kept (docs/recipes.md, "Container volumes")
        volume = "system_u:object_r:container_file_t:s0:c1,c2"
        machine.succeed("mkdir -p /nix/persist/app && touch /nix/persist/app/f")
        machine.succeed(f"chcon {volume} /nix/persist/app/f")
        machine.shutdown()
        boot()
        assert machine.succeed("getenforce").strip() == "Enforcing"
        log = machine.succeed("journalctl -b -o cat -u selinux-relabel")
        assert "relabelling all file systems" in log, log
        # used up, at the path the initrd wrote it (the bind mount's source)
        machine.succeed(
            "test ! -e /var/lib/selinux/autorelabel",
            "test ! -e /persist/var/lib/selinux/autorelabel",
            "test -e /var/lib/selinux/.relabelled",
        )
        wait_running()
        assert label("/nix/persist/app/f") == volume, label("/nix/persist/app/f")

    with subtest("nothing outside the store is without a label"):
        unlabeled_scan()


def relabel_mounts_checks():
    """File systems made before SELinux was turned on (tests/lib.nix,
    mkRelabelMounts): /srv, btrfs, mounted in the initrd, holds nested
    subvolumes that are not mount points (sub, sub/deeper, machines; snap is
    read-only); /home (ext4, alice's ~/.ssh/authorized_keys) and /data (btrfs,
    with the nested subvolume vol) are mounted only after the initrd. The
    one-off relabel labels all of them, once; not snapshots, nor at a live
    switch what has been mounted by hand."""
    files = (
        "/srv/plain/file",
        "/srv/sub/file",
        "/srv/sub/deeper/file",
        "/srv/machines/file",
        "/data/dir/file",
        "/data/vol",
        "/data/vol/file",
        "/home/alice",
        "/home/alice/.ssh/authorized_keys",
    )

    def wrong():
        out = {}
        for f in files:
            got = label(f, missing="no label")
            want = machine.succeed(f"matchpathcon -n {f}").strip()
            if got != want:
                out[f] = (got, want)
        return out

    def relabel_log():
        return machine.succeed("journalctl -b -o cat -u selinux-relabel -u selinux-relabel-mounts")

    def walked(log):
        return re.findall(r"^relabelling (/\S*)", log, re.M)

    machine.copy_from_host(ALICE_KEY, "/root/alice-key")
    machine.succeed("chmod 600 /root/alice-key")

    def alice_login():
        # sshd_t reads ~/.ssh/authorized_keys only as ssh_home_t
        return machine.execute(f"{SSH} -i /root/alice-key alice@localhost id -Z 2>&1")

    with subtest("the first boot labels nested subvolumes and what is mounted after the initrd"):
        assert machine.succeed("getenforce").strip() == "Enforcing"
        print(
            machine.succeed(
                "for d in /srv /data /home; do findmnt -no TARGET,FSTYPE,SOURCE $d; done;"
                " btrfs subvolume list /srv; btrfs subvolume list /data;"
                " stat -c '%n dev=%d' /srv /srv/sub /srv/sub/deeper /srv/machines /data /data/vol"
            )
        )
        log = relabel_log()
        print(log)
        print("relabel-failures:", machine.execute("cat /var/lib/selinux/relabel-failures")[1])
        bad = wrong()
        status, out = alice_login()
        print(f"labels not as the file contexts say: {bad}; alice's key login: {status} {out}")
        assert not bad, bad
        assert status == 0, out
        assert "relabelling all file systems" in log, log
        machine.succeed("test -e /var/lib/selinux/.relabelled")
        # a read-only subvolume cannot take labels: left out, and said so
        assert "/srv/snap: a read-only subvolume" in log, log
        machine.fail("test -e /var/lib/selinux/relabel-failures")
        late = machine.succeed("journalctl -b -o cat -u selinux-relabel-mounts")
        assert sorted(walked(late)) == ["/data", "/data/vol", "/home", "/var/lib/media"], late

    def shown_twice():
        # (the types by name: matchpathcon would repeat a wrong alias)
        for paths, t in (
            (("/home", "/export/home"), "home_root_t"),
            (("/home/alice", "/export/home/alice", "/export/my alice"), "user_home_dir_t"),
            (("/home/alice/.ssh/authorized_keys", "/export/home/alice/.ssh"), "ssh_home_t"),
            (("/root", "/var/ftp", "/var/ftp/alice-key"), "admin_home_t"),
            (("/var/log", "/var/log/journal", "/export/log"), "var_log_t"),
            (("/var/lib/media", "/var/lib/media/file", "/home/media"), "var_lib_t"),
        ):
            for path in paths:
                out = machine.succeed(f"stat -c %C '{path}'").strip()
                assert out.split(":")[2] == t, (path, out)
        # a lookup by the other path changes nothing
        out = machine.succeed(
            "restorecon -n -v -R /home /export/home /root /var/ftp /var/lib/media"
            " /var/log /export/log 2>&1"
        )
        assert "Would relabel" not in out, out

    with subtest("homes and standard directories mounted a second time keep their labels"):
        print(machine.succeed("cat /etc/selinux/targeted/contexts/files/file_contexts.subs"))
        shown_twice()

    with subtest("the next boot relabels none of it again"):
        machine.shutdown()
        boot()
        shown_twice()
        log = relabel_log()
        assert "relabelling all file systems" not in log and not walked(log), log
        assert not wrong(), wrong()
        assert alice_login()[0] == 0

    with subtest("a live switch does not walk what has been mounted by hand since boot"):
        unit = "systemctl show -P InvocationID selinux-relabel-mounts"
        before = machine.succeed(unit).strip()
        machine.succeed(
            "truncate -s 32M /root/hand.img && mkfs.ext4 -q -F /root/hand.img"
            " && mkdir -p /srv/hand && mount -o loop /root/hand.img /srv/hand"
            " && chcon -t var_t /srv/hand"
            " && echo x > /srv/hand/file && chcon -t tmp_t /srv/hand/file"
        )
        machine.succeed("/run/booted-system/bin/switch-to-configuration test")
        got = label("/srv/hand/file")
        after = machine.succeed(unit).strip()
        machine.succeed("umount /srv/hand && rmdir /srv/hand && rm /root/hand.img")
        assert ":tmp_t:" in got, got
        assert after == before, (before, after)

    with subtest("homes mounted a second time by hand keep their labels"):
        # (the configuration has no alias for this path)
        machine.succeed("mkdir /srv/hand && mount --bind /home/alice /srv/hand")
        machine.succeed("systemctl restart selinux-relabel-mounts")
        late = machine.succeed("journalctl -b -o cat -u selinux-relabel-mounts")
        machine.succeed("umount /srv/hand && rmdir /srv/hand")
        assert "/srv/hand: shows files that are labelled at another path" in late, late
        shown_twice()

    with subtest("a full pass asked for (/.autorelabel) relabels them again, not a snapshot"):
        machine.succeed(
            "chcon -t tmp_t /home/alice/.ssh/authorized_keys /data/vol/file /srv/sub/file"
        )
        # a writable snapshot keeps the labels it has (Fedora's setfiles
        # stops at every subvolume)
        machine.succeed("btrfs subvolume snapshot /srv/machines /srv/machines-snap")
        machine.succeed("chcon -t tmp_t /srv/machines-snap/file")
        machine.succeed("touch /.autorelabel")
        machine.shutdown()
        boot()
        log = relabel_log()
        print(log)
        assert "relabelling all file systems" in log, log
        assert not wrong(), wrong()
        assert alice_login()[0] == 0
        assert "/srv/machines-snap: a snapshot, left out" in log, log
        assert ":tmp_t:" in label("/srv/machines-snap/file")

    with subtest("nothing outside the store is without a label; no denials"):
        machine.succeed("btrfs subvolume delete /srv/snap /srv/machines-snap")
        unlabeled_scan()
        wait_running()
        unexpected = denials(**KNOWN)
        assert not unexpected, explain(unexpected)


def etc_image(system):
    """The /etc image a system generation mounts (its bootspec)."""
    spec = machine.succeed(f"cat {system}/boot.json")
    m = re.search(r'"etc_metadata_image":\s*"([^"]+)"', spec)
    assert m, spec
    return m.group(1)


def etc_lower():
    """Where the image that the /etc overlay shows is mounted, and its file."""
    opts = machine.succeed("findmnt -n -o OPTIONS /etc").strip()
    m = re.search(r"lowerdir=([^:,]+)::", opts)
    assert m, opts
    # a loop device (the initrd), or the file itself (erofs mounts a file
    # directly; at a switch)
    source = machine.succeed(f"findmnt -n -o SOURCE {m.group(1)}").strip()
    if source.startswith("/dev/loop"):
        source = machine.succeed(f"losetup -n -O BACK-FILE {source}").strip()
    return m.group(1), source


def etc_overlay_state(mutable, system="/run/current-system"):
    """What NixOS' /etc overlay must look like at any time (tests/lib.nix:
    etcOverlayCommon): the image of the running generation, labelled; every
    file as the file contexts say, also what was written to /etc; userborn's
    files with their types; nothing of the image copied up."""
    opts = machine.succeed("findmnt -n -o FSTYPE,OPTIONS /etc").split()
    assert opts[0] == "overlay", opts
    assert ("rw" if mutable else "ro") in opts[1].split(","), opts
    point, image = etc_lower()
    assert image == etc_image(system), (image, etc_image(system))
    # and no other overlay of an image (one left over from before a switch
    # would show an older /etc, and use the same upper directory)
    overlays = machine.succeed(
        "findmnt -n -t overlay -o TARGET,OPTIONS | awk '/nixos-etc-metadata/ { print $1 }'"
    ).split()
    assert overlays == ["/etc"], overlays
    etc = "system_u:object_r:etc_t:s0"
    assert label(point) == etc, label(point)
    assert label("/etc") == etc, label("/etc")
    # what a label depends on: the kind of entry (a link, a regular file),
    # whatever has the data (the image itself, the data layer)
    assert label("/etc/localtime") == "system_u:object_r:locale_t:s0", label("/etc/localtime")
    assert label("/etc/hostname") == "system_u:object_r:hostname_etc_t:s0", label("/etc/hostname")
    assert label("/etc/selinux-lab-big") == etc, label("/etc/selinux-lab-big")
    assert machine.succeed("wc -c < /etc/selinux-lab-big").strip() == "5000"
    label_audit("/etc /var/lib/nixos" + (" /.rw-etc" if mutable else ""))
    # agenix' secrets, which a unit installs here (userborn), not activation
    secret = label("$(readlink -f /run/agenix/probe)")
    assert secret.split(":")[2] == "nixos_secret_t", secret
    # nothing tried to relabel the image (read-only: systemd logs every entry
    # it fails to fix after loading the policy)
    relabel_failures()
    # userborn's files, where they are (immutable: in /var/lib/nixos, linked
    # or, subuid and subgid, bind mounted)
    for f, t in (
        ("passwd", "passwd_file_t"),
        ("group", "passwd_file_t"),
        ("shadow", "shadow_t"),
        ("subuid", "etc_t"),
        ("subgid", "etc_t"),
    ):
        real = machine.succeed(f"readlink -f /etc/{f}").strip()
        if f.startswith("sub") and machine.execute(f"test -e {real}")[0] != 0:
            continue
        assert label(real) == f"system_u:object_r:{t}:s0", (f, real, label(real))
    if mutable:
        # Nothing of the image in the upper directory: a link into the store
        # there would hide for good what later generations bring, a copy of
        # a file's metadata (trusted.overlay.metacopy) its mode and label.
        # (getfattr fails for every file without the attribute)
        # userborn's service makes the one link that may be there, and makes it
        # again for each generation (nixpkgs since December 2026).
        out = machine.succeed(
            "find /.rw-etc/upper -type l -lname '/nix/store/*'"
            " ! -name previous-userborn.json -printf 'link %p\\n';"
            " { find /.rw-etc/upper -type f -exec getfattr -h --absolute-names"
            " -n trusted.overlay.metacopy {} + 2>/dev/null || true; }"
            " | sed -n 's/^# file: /metacopy /p'"
        )
        assert out.strip() == "", out
        print(machine.succeed("find /.rw-etc/upper -printf '%y %p\\n' | sort -k2"))


def etc_overlay_switch(mutable, system, then=None):
    """Switch to another generation the way nixos-rebuild does, and back:
    each time /etc shows that generation's image and nothing else changes
    (etc_overlay_state). then: what else to look at in the other one."""
    start = audit_offset()
    before, _ = etc_lower()
    machine.succeed(f"{REBUILD} {system}/bin/switch-to-configuration test")
    point, _ = etc_lower()
    assert point != before, (point, before)
    etc_overlay_state(mutable, system)
    if then:
        then()
    machine.succeed("/run/booted-system/bin/switch-to-configuration test")
    etc_overlay_state(mutable)
    unexpected = denials(**KNOWN, since=start)
    assert not unexpected, explain(unexpected)


def etc_overlay_checks():
    """NixOS' /etc overlay, mutable, with userborn (tests/lib.nix,
    mkEtcOverlay): the whole enforcing test on it, and what is particular to
    the overlay before and after."""
    with subtest("/etc is an overlay of an image that carries the labels"):
        assert machine.succeed("getenforce").strip() == "Enforcing"
        etc_overlay_state(True)

    checks()

    with subtest("a switch mounts the other generation's image, and copies nothing up"):
        gen2 = machine.succeed("readlink -f /run/current-system/specialisation/gen2").strip()
        etc_overlay_switch(True, gen2)
        # a confined user reads a file whose data is in the data layer
        out = machine.succeed(f"{SSH} bob@localhost 'wc -c < /etc/selinux-lab-big'")
        assert out.strip() == "5000", out

    with subtest("... and a reboot after it, too"):
        machine.shutdown()
        boot()
        assert machine.succeed("getenforce").strip() == "Enforcing"
        etc_overlay_state(True)
        wait_running()
        unexpected = denials(**KNOWN)
        assert not unexpected, explain(unexpected)
        unlabeled_scan()


def etc_overlay_immutable_checks():
    """NixOS' /etc overlay, immutable, with userborn (tests/lib.nix,
    mkEtcOverlayImmutable)."""
    expected = {
        "sshd": "sshd_t",
        "nginx": "httpd_t",
        "chronyd": "chronyd_t",
        "cron": "crond_t",
        "dbus-broker": "system_dbusd_t",
        "systemd-journald": "syslogd_t",
        "systemd-logind": "systemd_logind_t",
        "systemd-udevd": "udev_t",
        "systemd-networkd": "systemd_networkd_t",
        "systemd-resolved": "systemd_resolved_t",
        "nscd": "nscd_t",
        "auditd": "auditd_t",
    }

    def domains():
        for unit, domain in expected.items():
            wait_unit_context(unit, domain)
        assert "hello from nginx" in machine.succeed("curl -sS http://127.0.0.1/")

    with subtest("enforcing, /etc an overlay of an image that carries the labels"):
        assert machine.succeed("getenforce").strip() == "Enforcing"
        assert context_of(1) == "system_u:system_r:init_t:s0", context_of(1)
        wait_running()
        etc_overlay_state(False)
        # sshd's host key, generated outside /etc (tests/lib.nix)
        key = "/var/lib/ssh/ssh_host_ed25519_key"
        assert label(key) == "system_u:object_r:sshd_key_t:s0", label(key)
        label_audit("/var/lib/ssh")

    with subtest("daemons run in the domains the upstream policy has for them"):
        domains()

    with subtest("a switch mounts the other generation's image, users and labels included"):
        gen2 = machine.succeed("readlink -f /run/current-system/specialisation/gen2").strip()

        def in_gen2():
            machine.succeed("grep -qx gen2 /etc/selinux-lab-gen2", "getent passwd dave")
            assert machine.succeed("getsebool httpd_can_network_connect").strip().endswith("on")

        etc_overlay_switch(False, gen2, in_gen2)
        # back: userborn does not delete a user, it locks the account
        entry = machine.succeed("getent shadow dave").strip()
        assert entry.split(":")[1].startswith("!"), entry
        domains()

    with subtest("a reboot keeps it so, and has nothing to relabel"):
        machine.shutdown()
        boot()
        assert machine.succeed("getenforce").strip() == "Enforcing"
        log = machine.succeed("journalctl -b -o cat -u selinux-relabel")
        assert "relabelling all file systems" not in log, log
        wait_running()
        etc_overlay_state(False)
        domains()

    with subtest("no denials, and nothing without a label"):
        unexpected = denials(**KNOWN)
        assert not unexpected, explain(unexpected)
        assert machine.succeed("systemctl --failed --no-legend").strip() == ""
        unlabeled_scan()


def nixos_init_checks():
    """nixos-init in place of NixOS' activation at boot, on the immutable
    /etc overlay (tests/lib.nix, mkNixosInit): what nixos-init makes, and
    the store's mount, then everything the immutable overlay's test looks at,
    a switch and a reboot (another boot through nixos-init) included."""
    first_boot()
    with subtest("nixos-init booted the system: the store without nosuid, its links labelled"):
        log = machine.succeed("journalctl -b -o cat -u initrd-switch-root.service")
        assert "Initializing NixOS" in log, log
        opts = machine.succeed("findmnt -n -o OPTIONS --target /nix/store").strip()
        assert "nosuid" not in opts.split(","), opts
        assert label("/bin/sh") == "system_u:object_r:bin_t:s0", label("/bin/sh")
        assert label("/usr/bin/env") == "system_u:object_r:bin_t:s0", label("/usr/bin/env")
        label_audit("/bin /usr")

    etc_overlay_immutable_checks()


def run0_checks(staff, password, user):
    """run0 from the login of a staff_u administrator: with the password the
    command runs as root in root's own login context. Refused with a wrong
    password, when nobody may be asked, and to a user_u login at all. The same
    for the shell that systemd-machined starts on the machine itself. A user_u
    login gets nothing that takes an administrator's password."""
    python = vm_python()

    def on_terminal(who, word, command):
        status, out = machine.execute(
            f"{SSH} {who}@localhost"
            f" '{python}/bin/python3 -I ~/on-terminal.py {staff} {word} {command} 2>&1'"
        )
        print(f"{who}, {command} -> {status}: {out}")
        return status, out

    def run0(who, word, command):
        return on_terminal(who, word, f"run0 {command}")

    for who in (staff, user):
        user_file(who, f"/home/{who}/on-terminal.py", ON_TERMINAL)
    w = audit_window()
    status, out = run0(staff, password, "id -Z")
    assert status == 0 and "unconfined_u:unconfined_r:unconfined_t:" in out, out
    # (a program with a label of its own)
    status, out = run0(staff, password, "journalctl -n 1")
    assert status == 0 and "AUTHENTICATION COMPLETE" in out, out
    status, out = run0(staff, "wrong", "id -Z")
    assert status != 0 and "AUTHENTICATION FAILED" in out, out
    status, out = run0(staff, password, "--no-ask-password id -Z")
    assert status != 0 and "requires interactive authentication" in out, out
    w.clean()
    w = audit_window()
    status, out = run0(user, password, "id -Z")
    assert status != 0 and "AUTHENTICATING" not in out, out
    w.expect(expect("user_t", "init_t", "system", "start"))
    shell = "machinectl shell root@.host /run/current-system/sw/bin/id -Z"
    _, out = on_terminal(staff, password, shell)
    assert ":unconfined_t:" in out, out
    for command in (
        shell,
        "systemctl restart systemd-tmpfiles-clean.service",
        # (into a service with a mount namespace, or systemd refuses without polkit)
        "systemctl bind --mkdir systemd-logind.service /var/tmp /run/lab-bind",
        "pkexec /run/current-system/sw/bin/id -Z",
    ):
        w = audit_window()
        status, out = on_terminal(user, password, command)
        assert status != 0 and "COMPLETE" not in out and "_t:" not in out, out
        refused = [expect("user_t", "policykit_var_run_t", "sock_file", "write")]
        if command.startswith("pkexec"):  # uid 0, and still bound by file modes
            dac = "dac_override dac_read_search"
            refused.append(expect("user_t", "user_t", "capability", dac, comm="pkexec"))
        w.expect(*refused)


# After a password for systemctl in a terminal window: who may start a command as
# root without one? (polkit keeps it for programs with the same parent on the
# same pseudoterminal, in a local session that is active. It compares whole
# seconds, so the terminal must be a little older than the first program.)
# This records what polkit does. It is no boundary between programs of one login:
# a program can ask before it forks, a script can exec run0, and CLONE_PARENT
# makes a sibling.
KEPT_PASSWORD = r"""
sleep 3
root="run0 --no-ask-password id -Z"
try() { echo "== $1"; shift; "$@"; printf '\nexit %s\n' "$?"; }
try password systemctl start systemd-tmpfiles-clean.service
try shell $root
try program bash -c "exec $root"
try child bash -c "$root; exit \$?"
try terminal script -qec "$root" /dev/null
"""


def run0_password_checks(staff, password):
    """What a password typed in a terminal window of a staff_u administrator
    counts for (docs/configuration.md)."""
    user_file(staff, f"/home/{staff}/on-terminal.py", ON_TERMINAL)
    user_file(staff, f"/home/{staff}/kept.sh", KEPT_PASSWORD)
    window = f"{vm_python()}/bin/python3 -I on-terminal.py {staff} {password} bash kept.sh"
    user_file(staff, f"/home/{staff}/window.sh", f"{window} > kept.out 2>&1\ntouch kept.done\n")
    before = machine.succeed("fgconsole").strip()
    machine.succeed("chvt 5")
    machine.wait_until_tty_matches("5", "login: ")
    machine.send_chars(f"{staff}\n")
    machine.wait_until_tty_matches("5", "Password: ")
    machine.send_chars(f"{password}\n")
    machine.wait_until_succeeds(f"pgrep -t tty5 -u {staff} -x bash", timeout=60)
    w = audit_window()
    machine.send_chars("bash window.sh\n")
    machine.wait_until_succeeds(f"test -e /home/{staff}/kept.done", timeout=120)
    out = machine.succeed(f"cat /home/{staff}/kept.out").replace("\r", "")
    login = machine.execute(f"{SSH} {staff}@localhost run0 --no-ask-password id -Z 2>&1")
    print(f"{out}\nfrom another login: {login}")
    machine.send_chars("exit\n")
    machine.wait_until_fails(f"pgrep -t tty5 -u {staff} -x bash", timeout=60)
    machine.succeed(f"chvt {before}")
    exits = dict(re.findall(r"(?m)^== (\w+)\n(?:(?!== ).*\n)*?exit (\d+)$", out))
    ran = {who for who, status in exits.items() if status == "0"}
    assert ran == {"password", "shell", "program"}, (ran, out)
    assert set(exits) - ran == {"child", "terminal"} and login[0] != 0, (login, out)
    w.clean()


# The mounts of a sandbox that lie on something of the host. flatnix 0.4.1 and
# later mounts something empty first, /dev/null for a file or a socket.
# $1 is a store path: nixpkgs' buildFHSEnv and flatnix hide glibc's etc.
SANDBOX = r"""
app=~/.var/app/org.example.Lab agent=~/.config/lab/agent user_dirs=config/user-dirs.dirs
exec bwrap --unshare-user --unshare-pid --proc /proc --dev /dev --ro-bind /nix/store /nix/store \
  --tmpfs "$1/etc" --symlink /etc/ld.so.conf "$1/etc/ld.so.conf" --remount-ro "$1/etc" \
  --bind ~/.config ~/.config --ro-bind /dev/null $agent --ro-bind $agent $agent \
  --bind $app $app --tmpfs $app/cache --bind $app/cache $app/cache \
  --ro-bind /dev/null $app/$user_dirs --ro-bind-data 9 $app/$user_dirs \
  --argv0 cat "$(readlink -f "$(command -v cat)")" $app/$user_dirs 9<<< "of the sandbox"
"""


def sandbox_checks(*users):
    """A sandbox of a confined login starts, with mounts on /dev/null, on a
    socket in the home and on a store path that is not installed."""
    store = machine.succeed("mkdir -p /tmp/lab-root/etc && nix-store --add /tmp/lab-root").strip()
    assert label(f"{store}/etc") == "system_u:object_r:nix_store_t:s0", label(f"{store}/etc")
    make = "import socket; socket.socket(socket.AF_UNIX).bind('.config/lab/agent')"
    app = ".var/app/org.example.Lab"
    for user in users:
        home = f"/home/{user}"
        user_file(user, f"{home}/sandbox.sh", SANDBOX)
        user_file(user, f"{home}/agent.py", make + "\n")
        machine.succeed(
            f"{SSH} {user}@localhost 'mkdir -p .config/lab {app}/config {app}/cache"
            f" && echo of the host > {app}/config/user-dirs.dirs"
            f" && {vm_python()}/bin/python3 -I agent.py'"
            f" && restorecon -R {home}/.config/lab {home}/.var"
        )
        assert label(f"{home}/.config/lab/agent").split(":")[2] == "config_home_t"
    w = audit_window()
    seen = {u: machine.execute(f"{SSH} {u}@localhost bash sandbox.sh {store} 2>&1") for u in users}
    print(seen)
    w.clean()
    assert seen == {u: (0, "of the sandbox\n") for u in users}, seen


def desktop_checks():
    """A desktop with autologin of alice: GNOME on Wayland with GDM (Fedora
    Workstation), Plasma 6 on Wayland with SDDM (Fedora KDE) or Xfce on X11
    with LightDM (Fedora's Xfce spin); printing to a PDF queue; Bluetooth with
    the kernel's virtual controller."""
    uid = machine.succeed("id -u alice").strip()
    env = (
        f"XDG_RUNTIME_DIR=/run/user/{uid} DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{uid}/bus"
        " WAYLAND_DISPLAY=wayland-0"
    )

    # What alice runs comes from a login of hers (ssh: sshd and pam_selinux),
    # in her login's context; su from the test's shell would keep the shell's,
    # which a confined login's session bus and user manager do not answer.
    machine.succeed(
        "mkdir -p /root/.ssh /home/alice/.ssh"
        " && { test -f /root/.ssh/id_ed25519"
        " || ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/id_ed25519; }"
        " && cp /root/.ssh/id_ed25519.pub /home/alice/.ssh/authorized_keys"
        " && chown -R alice:users /home/alice/.ssh && chmod 700 /home/alice/.ssh"
        " && restorecon -R /home/alice/.ssh"
    )

    def as_alice(cmd):
        return f"{SSH} alice@localhost '{env} {cmd}'"

    # alice's login: unconfined_u as on Fedora, or staff_u (desktop-staff); what
    # runs in her session, her user manager and her units has its domain
    session = {"unconfined_u": "unconfined_t", "staff_u": "staff_t"}[ALICE_SEUSER]
    session_context = f"{ALICE_SEUSER}:{session[:-2]}_r:{session}:"

    def in_session(cmd):
        """cmd run by alice's user manager, which runs what her session starts"""
        return as_alice(f'systemd-run --user --quiet --wait --pipe --collect -- sh -c "{cmd}"')

    if DESKTOP == "gnome":
        shell = "gnome-shell"
        # (true, 'false'): the shell has finished starting
        ready = (
            as_alice(
                "gdbus call --session -d org.gnome.Shell -o /org/gnome/Shell"
                " -m org.gnome.Shell.Eval Main.layoutManager._startingUp"
            )
            + " | grep -q \"'false'\""
        )
        apps = {
            "kgx": "gapplication launch org.gnome.Console",
            "nautilus": "gapplication launch org.gnome.Nautilus",
            "gnome-text-editor": "gapplication launch org.gnome.TextEditor",
        }
    elif DESKTOP == "xfce":
        shell = "xfce4-panel"
        # the desktop (icons, background) is the last part the session starts
        ready = "pgrep -u alice -x '\\.?xfdesktop(-wr.*)?'"
        # started by alice's user manager on her X display; the X authority
        # file is the one her session got from LightDM
        # (no single quotes: as_alice puts the command in them)
        x = (
            "--setenv=DISPLAY=:0 --setenv=XAUTHORITY=$(xargs -0 -n1"
            " < /proc/$(pgrep -u alice -n xfce4-session)/environ"
            " | grep ^XAUTHORITY= | cut -d= -f2-)"
        )
        apps = {
            "xfce4-terminal": f"systemd-run --user --collect {x} xfce4-terminal",
            "thunar": f"systemd-run --user --collect {x} thunar",
            "mousepad": f"systemd-run --user --collect {x} mousepad",
        }
    else:
        shell = "plasmashell"
        ready = as_alice("busctl --user status org.kde.plasmashell")
        # started by alice's user manager, as the launcher does
        run = "systemd-run --user --collect --setenv=WAYLAND_DISPLAY=wayland-0"
        apps = {
            "konsole": f"{run} konsole",
            "dolphin": f"{run} dolphin",
            "systemsettings": f"{run} systemsettings",
        }

    # nixpkgs wraps both shells: the process is .gnome-shell-wrapped, whose name
    # the kernel cuts to 15 characters (.gnome-shell-wr)
    shell_proc = f"pgrep -u alice -x '\\.?{shell}(-wr.*)?'"

    def wait_session():
        machine.wait_until_succeeds(shell_proc, timeout=BOOT_TIMEOUT)
        machine.wait_until_succeeds(ready, timeout=BOOT_TIMEOUT)

    with subtest(f"enforcing, and the {DESKTOP} session comes up"):
        assert machine.succeed("getenforce").strip() == "Enforcing"
        assert context_of(1) == "system_u:system_r:init_t:s0", context_of(1)
        wait_session()

    with subtest(f"the session runs as alice's login ({session})"):
        pid = machine.succeed(f"{shell_proc} | head -1").strip()
        ctx = context_of(pid)
        assert ctx.startswith(session_context), ctx
        assert machine.succeed(in_session("id -Z")).startswith(session_context)

    if session == "staff_t":
        with subtest("alice is a confined administrator: sudo moves her to sysadm_t"):
            # Defaults:alice role=sysadm_r, type=sysadm_t (modules/selinux.nix)
            out = machine.succeed(in_session("echo alice | sudo -S -p x id -Z"))
            assert "staff_u:sysadm_r:sysadm_t:" in out, out
            # staff_u may take unconfined_r as well: what only works unconfined
            out = machine.succeed(
                in_session("echo alice | sudo -S -p x -r unconfined_r -t unconfined_t id -Z")
            )
            assert "staff_u:unconfined_r:unconfined_t:" in out, out

        with subtest("run0 and machinectl give root to a staff_u login, not to user_u"):
            machine.succeed(
                "cp -a /home/alice/.ssh /home/bob/ && chown -R bob:users /home/bob/.ssh"
                " && restorecon -R /home/bob/.ssh"
            )
            run0_checks("alice", "alice", "bob")

        with subtest("a sandbox such as flatnix' starts from a staff_u and a user_u login"):
            sandbox_checks("alice", "bob")

    with subtest("run0's PAM service opens root's login context, as systemd's has it"):
        # What run0 runs, as it starts it (PAMName=systemd-run0). Not run0
        # itself: it hands its stdio to PID 1, and init_t may not write to the
        # pipes and files of the test's shell (initrc_t), so it would fail here
        # for that alone.
        machine.succeed("systemd-run --unit=run0-pam -p PAMName=systemd-run0 --wait id -Z")
        out = machine.succeed("journalctl -o cat -u run0-pam | grep -m1 '_u:'")
        assert ":unconfined_r:unconfined_t:" in out, out
        # programs with a label of their own, which run0 starts without a shell
        for program, args in (("journalctl", "--version"), ("nix", "--version"), ("ssh", "-V")):
            path = machine.succeed(f"readlink -f $(command -v {program})").strip()
            assert label(path).split(":")[2] not in ("bin_t", "nix_store_t"), (path, label(path))
            machine.succeed(f"systemd-run -p PAMName=systemd-run0 --wait {path} {args}")

    with subtest("apps start, in the session's domain"):
        for proc, launch in apps.items():
            machine.succeed(as_alice(launch) + " >/dev/null 2>&1 &")
            # by process name (nixpkgs' wrappers: .konsole-wrapped; the kernel keeps
            # 15 characters), not command line, which the launching su also matches
            name = f"pgrep -u alice '^\\.?{proc[:13]}'"
            machine.wait_until_succeeds(name, timeout=600)
            pid = machine.succeed(f"{name} | head -1").strip()
            ctx = context_of(pid)
            assert f":{session}:" in ctx, f"{proc} runs as {ctx}"
        # what a session asks the system for (each starts its service)
        machine.succeed(as_alice("wpctl status"))
        machine.succeed(as_alice("udisksctl status"))
        machine.succeed(as_alice("upower -e"))
        machine.succeed(as_alice("powerprofilesctl get || true"))

    with subtest("printing: a PDF queue, from alice's session"):
        machine.wait_until_succeeds("lpstat -p pdf", timeout=600)
        machine.succeed(as_alice("echo printed by alice | lp -d pdf"))
        machine.wait_until_succeeds("ls /var/spool/cups-pdf-pdf/users/alice/*.pdf", timeout=600)
        wait_unit_context("cups.service", "cupsd_t")

    with subtest("Bluetooth: bluetoothd sees a (virtual) controller"):
        # an emulated controller (bluez' btvirt, through /dev/vhci) that answers
        # the kernel's commands as a real one would
        machine.succeed("btvirt -l >/dev/null 2>&1 &")
        machine.wait_until_succeeds("test -e /sys/class/bluetooth/hci0", timeout=60)
        machine.succeed("systemctl start bluetooth.service")
        wait_unit_context("bluetooth.service", "bluetooth_t")
        machine.wait_until_succeeds(
            as_alice("bluetoothctl show") + " | grep -q Controller", timeout=120
        )
        machine.succeed(as_alice("bluetoothctl power on"))

    if DESKTOP == "gnome":
        with subtest("user units a package installs in share/systemd/user are unit files"):
            # tools/compute-labels.py: fhs_path. Fedora installs them in
            # /usr/lib/systemd/user, gnome-session's as xdm_unit_file_t, which
            # GDM's greeter (xdm_t) and a confined login (staff_t) may start;
            # bin_t they may not, and the session never came up for staff_u.
            target = machine.succeed("readlink -f /etc/systemd/user/gnome-session@.target").strip()
            assert "/share/systemd/user/" in target, target
            assert label(target) == "system_u:object_r:xdm_unit_file_t:s0", label(target)

    with subtest("desktop services run in the domains Fedora's policy has for them"):
        domains = {
            "display-manager.service": "xdm_t",
            "polkit.service": "policykit_t",
            "upower.service": "devicekit_power_t",
            "udisks2.service": "devicekit_disk_t",
            "NetworkManager.service": "NetworkManager_t",
        }
        optional = {
            "accounts-daemon.service": "accountsd_t",
            "power-profiles-daemon.service": "powerprofiles_t",
        }
        for unit, domain in optional.items():
            if machine.execute(f"systemctl is-active {unit}")[0] == 0:
                domains[unit] = domain
        for unit, domain in domains.items():
            wait_unit_context(unit, domain)
        print("checked:", sorted(domains))

    def home_activation():
        """Runs the stand-in for home-manager-alice.service (tests/lib.nix) and
        returns what it printed."""
        cursor = machine.succeed("journalctl -n 0 --show-cursor | sed -n 's/^-- cursor: //p'")
        machine.succeed("systemctl start home-activation-alice.service")
        log = (
            f"journalctl -o cat -u home-activation-alice.service --after-cursor='{cursor.strip()}'"
        )
        # the unit can be done before journald has read its last line
        machine.wait_until_succeeds(f"{log} | grep -q '^jaq: '", timeout=30)
        out = machine.succeed(log)
        print(out)
        return out

    # home-manager's activation as a system unit started a session bus that ran as the system bus
    # (system_dbusd_t), which read alice's ~/.nix-profile on a permissive
    # desktop and timed out in enforcing mode; now it runs as hers.
    with subtest("alice's ~/.nix-profile, and home-manager's activation"):
        # a package of the closure with a D-Bus service and a desktop entry, set
        # as alice's profile; nix-env makes ~/.nix-profile, whose share/ NixOS
        # puts in XDG_DATA_DIRS
        pkg = machine.succeed(
            "dirname $(dirname $(readlink -f"
            " $(command -v gnome-text-editor || command -v dolphin || command -v thunar)))"
        ).strip()
        machine.succeed(f"test -d {pkg}/share/dbus-1/services -a -d {pkg}/share/applications")
        machine.succeed(f"su - alice -c 'nix-env --set {pkg}'")
        print(machine.succeed("ls -laZ /home/alice/.nix-profile /home/alice/.local/state/nix"))
        # In alice's user manager (home-manager.startAsUserService) the steps run
        # in the session's domain and use the session's bus: everything works.
        out = machine.succeed(
            as_alice(
                "systemd-run --user --wait --pipe --quiet"
                " /run/current-system/sw/bin/bash -l /etc/home-activation-steps"
            )
        )
        print(out)
        assert f":{session}:" in out and "dconf load: ok" in out and "jaq: ok" in out, out
        # As a system unit (home-manager's default) run as alice, a login user,
        # that runs only its own script: it runs as alice's login would
        # (modules/selinux.nix: loginContextUnits), unconfined_t or staff_t, and
        # the session bus it starts is hers (unconfined_dbusd_t, staff_dbusd_t).
        # As an init script (initrc_t) that bus became the system bus'
        # system_dbusd_t, which can enter no home: dconf load timed out. In
        # unconfined_service_t jaq was refused mapping its pipe; a user's domain
        # may.
        since = audit_offset()
        out = home_activation()
        assert f":{session}:" in out, out
        bus = f":{session[: -len('_t')]}_dbusd_t:"
        assert any(line.startswith("bus: ") and bus in line for line in out.splitlines()), out
        # a confined login's bus starts dconf's service in the login's domain,
        # and reads ~/.nix-profile, which takes two rules of the module's own
        # (modules/selinux.nix: a login's session buses)
        assert "dconf load: ok" in out and "jaq: ok" in out, out
        # the known ones (KNOWN) aside: a desktop's programs go on meanwhile
        found = denials(**KNOWN, since=since)
        assert not found, explain(found)

    # NetworkManager's dispatcher scripts look a user up while nsncd restarts
    # (NixOS restarts it on every network change); chrony's runs as root in
    # Fedora's domain for it, which has no dac_override, and was denied the
    # socket nsncd had bound but not yet opened to all (modules/selinux.nix:
    # UMask for nscd). Three network changes, none of them denied.
    with subtest("network changes: the dispatcher scripts reach nsncd"):
        since = audit_offset()
        machine.succeed("systemctl is-active chronyd")
        assert machine.succeed("systemctl show -p UMask --value nscd").strip() == "0000"
        for _ in range(3):
            machine.succeed("nmcli networking off && sleep 3 && nmcli networking on && sleep 8")
        found = [line for line in denials(exclude=[], since=since) if "_dispatcher_" in line]
        assert not found, explain(found)

    with subtest("what timers start runs, and is denied nothing"):
        exercise_timers()

    if session == "staff_t":
        with subtest("programs that a password in a terminal window counts for"):
            run0_password_checks("alice", "alice")

    with subtest("no denials, also after a reboot"):
        unexpected = denials(**KNOWN)
        assert not unexpected, explain(unexpected)
        machine.shutdown()
        boot()
        wait_session()
        # the session with the profile: D-Bus activation, and both buses
        # reading their service directories again (as a switch does)
        machine.succeed(as_alice(apps[next(iter(apps))]) + " >/dev/null 2>&1 &")
        machine.succeed(
            as_alice(
                "busctl --user call org.freedesktop.DBus /org/freedesktop/DBus"
                " org.freedesktop.DBus ListActivatableNames"
            )
        )
        machine.succeed(
            "busctl call org.freedesktop.DBus /org/freedesktop/DBus"
            " org.freedesktop.DBus ReloadConfig"
        )
        machine.succeed(
            as_alice(
                "busctl --user call org.freedesktop.DBus /org/freedesktop/DBus"
                " org.freedesktop.DBus ReloadConfig"
            )
        )
        machine.succeed("systemctl reload dbus-broker.service")
        machine.succeed(as_alice("systemctl --user reload dbus-broker.service"))
        time.sleep(10)
        unexpected = denials(**KNOWN)
        assert not unexpected, explain(unexpected)
        assert machine.succeed("systemctl --failed --no-legend").strip() == ""


# Every entry of a store image, against the label the labeller would give it
# on a running system: the manifest's (the system's init, a copy of systemd's
# program, gets systemd's; an empty file keeps the default), the store
# default for everything else, and for /nix/store itself the type new store
# paths are born with.
STORE_SCAN = r"""
import os, stat, sys
manifest_path, toplevel, systemd, default, born = sys.argv[1:6]
manifest = {}
with open(manifest_path, encoding="utf-8", errors="surrogateescape") as f:
    for line in f:
        line = line.rstrip("\n")
        if line and not line.startswith("#"):
            ctx, p = line.split("\t", 1)
            manifest[p] = ctx
if systemd in manifest:
    manifest[toplevel + "/init"] = manifest[systemd]

def label(p):
    try:
        ctx = os.getxattr(p, "security.selinux", follow_symlinks=False)
    except OSError as e:
        return "<" + e.strerror + ">"
    return ctx.rstrip(b"\0").decode()

wrong, entries, special = [], 0, 0

def check(p, want):
    global entries
    entries += 1
    got = label(p)
    if got != want:
        wrong.append((p, got, want))

check("/nix/store", born)
stack = [os.path.join("/nix/store", e) for e in os.listdir("/nix/store")]
while stack:
    p = stack.pop()
    st = os.lstat(p)
    want = manifest.get(p)
    if want is None or (stat.S_ISREG(st.st_mode) and st.st_size == 0):
        want = default
    else:
        special += 1
    check(p, want)
    if stat.S_ISDIR(st.st_mode):
        stack.extend(os.path.join(p, e) for e in os.listdir(p))
for p, got, want in wrong[:30]:
    print("WRONG", repr(p), got, "expected", want)
print(f"scanned {entries} store entries, {special} labelled by the manifest, {len(wrong)} wrong")
"""


def store_scan():
    machine.succeed(f"cat > /tmp/store-scan.py <<'EOS'\n{STORE_SCAN}EOS")
    systemd = machine.succeed("readlink -f /run/current-system/systemd").strip()
    toplevel = machine.succeed("readlink -f /run/current-system").strip()
    out = machine.succeed(
        f"{vm_python()}/bin/python3 -I /tmp/store-scan.py"
        f" {toplevel}/selinux/labels/manifest.tsv {toplevel} {systemd}/lib/systemd/systemd"
        f" system_u:object_r:{STORE_TYPE}:s0 {BORN}"
    )
    machine.succeed("rm /tmp/store-scan.py")
    print(out)
    assert "WRONG" not in out and " 0 wrong" in out, out


def image_checks():
    """An image-based system (tests/lib.nix, mkImage and mkImageVerity): the
    store is an erofs image that got its labels when it was built, and
    nothing labels it while the system runs."""
    verity = (
        machine.succeed("df --output=source /nix/store | tail -n1").strip() == "/dev/mapper/usr"
    )
    expected = {
        unit: domain
        for unit, domain in DAEMONS.items()
        if machine.succeed(f"systemctl show -p LoadState --value {unit}").strip() == "loaded"
    }

    def store_untouched():
        """Nothing tried to label the store this boot, and the image had labels."""
        log = machine.succeed("journalctl -b -o cat")
        for line in (
            "label the Nix store",
            "selinux-apply-labels",
            "the store image carries no labels",
        ):
            assert line not in log, f"{line!r} in this boot's journal"
        log = machine.succeed("journalctl -b -o cat -u selinux-relabel")
        assert "Read-only file system" not in log, log
        relabel_failures()

    def running():
        assert machine.succeed("getenforce").strip() == "Enforcing"
        assert context_of(1) == "system_u:system_r:init_t:s0", context_of(1)
        wait_running()
        for unit, domain in expected.items():
            wait_unit_context(unit, domain)
        assert "hello from nginx" in machine.succeed("curl -sS http://127.0.0.1/")
        sshd = machine.succeed("readlink -f /run/current-system/sw/bin/sshd").strip()
        assert label(sshd) == "system_u:object_r:sshd_exec_t:s0", label(sshd)
        init = label("/run/current-system/init")
        assert init == "system_u:object_r:init_exec_t:s0", init
        store_untouched()

    with subtest("enforcing, from a read-only erofs store that nothing labels"):
        # the store's mounts, the top one (NixOS' own options on it) last
        mounts = machine.succeed("findmnt -no FSTYPE,OPTIONS --target /nix/store").splitlines()
        fstype, opts = mounts[-1].split()
        flags = opts.split(",")
        assert fstype == "erofs" and "ro" in flags and "nosuid" not in flags, mounts
        if verity:
            # the device-mapper target systemd-veritysetup set up for usrhash=
            machine.succeed("grep -q '^CRYPT-VERITY-' /sys/block/dm-*/dm/uuid")
        running()
        # the store's labeller is not even installed, nor run by the optimiser
        machine.fail("test -e /run/current-system/sw/bin/selinux-relabel-store")
        machine.fail("systemctl cat nix-optimise.service 2>/dev/null | grep -q relabel-store")
        # the empty root of the image was labelled by the one-off relabel; a
        # tmpfs root (verity) is relabelled on every boot, with nothing to
        # persist and nothing to warn of
        log = machine.succeed("journalctl -b -o cat -u selinux-relabel")
        print(log)
        assert "relabelling all file systems" in log and "is on a tmpfs" not in log, log

    with subtest("the store carries the labels of the manifest, from the image's build"):
        coreutils = machine.succeed("readlink -f /run/current-system/sw/bin/true").strip()
        assert label(coreutils) == f"system_u:object_r:{STORE_TYPE}:s0", label(coreutils)
        assert label("/nix/store") == BORN, label("/nix/store")
        store_scan()

    with subtest("outside the store, everything carries the label the file contexts give it"):
        # The verity store's /usr is the image: its root is /usr, its nix and
        # nix/store are looked up as /nix and /nix/store (the alias /usr/nix =
        # /nix). Not walked: below that is the store, scanned above.
        if verity:
            label_audit("/bin /etc /var /run /root /home /nix/var")
            out = machine.succeed("restorecon -n -v /usr /usr/nix /usr/nix/store /nix /nix/store")
            assert label("/usr") == "system_u:object_r:usr_t:s0", label("/usr")
        else:
            label_audit("/bin /usr /etc /var /run /root /home /nix/var")
            out = machine.succeed("restorecon -n -v /nix /nix/store")
        assert out.strip() == "", out
        unlabeled_scan()

    with subtest("logins get the context the policy maps the user to"):
        machine.succeed(
            "mkdir -p /root/.ssh && ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/id_ed25519"
            " && for u in alice bob; do mkdir -p /home/$u/.ssh"
            " && cp /root/.ssh/id_ed25519.pub /home/$u/.ssh/authorized_keys"
            " && chown -R $u:users /home/$u/.ssh && chmod 700 /home/$u/.ssh; done"
        )
        alice = machine.succeed(f"{SSH} alice@localhost \"tr -d '\\0' < /proc/self/attr/current\"")
        assert alice.strip() == "unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023", alice
        bob = machine.succeed(f"{SSH} bob@localhost \"tr -d '\\0' < /proc/self/attr/current\"")
        assert bob.strip() == "user_u:user_r:user_t:s0", bob
        machine.succeed(f"{SSH} bob@localhost 'ls /nix/store >/dev/null && bash -c true'")

    with subtest("services run in the domains the build predicted (selinux-audit)"):
        selinux_audit()

    with subtest("what timers start runs, and is denied nothing"):
        exercise_timers()

    with subtest("no denials, no failed units"):
        unexpected = denials(**KNOWN)
        assert not unexpected, explain(unexpected)
        assert machine.succeed("systemctl --failed --no-legend").strip() == ""

    with subtest("the next boot: nothing to label in the store, nothing denied"):
        machine.shutdown()
        boot()
        running()
        log = machine.succeed("journalctl -b -o cat -u selinux-relabel")
        print(log)
        # a tmpfs root (verity) is relabelled on every boot: it is new
        assert verity or "relabelling all file systems" not in log, log
        unexpected = denials(**KNOWN)
        assert not unexpected, explain(unexpected)
        assert machine.succeed("systemctl --failed --no-legend").strip() == ""


# A container's or guest's context: its type, and the two categories that keep
# it apart from the others (system_u:system_r:container_t:s0:c12,c345).
MCS = re.compile(r"^system_u:system_r:(\w+):s0:c(\d+),c(\d+)$")


def root_login():
    """The command prefix to run a command as an administrator does: from
    root's login over SSH (unconfined_t), not from the test's shell."""
    machine.succeed(
        "test -e /root/.ssh/id_ed25519 || (mkdir -p /root/.ssh"
        " && ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/id_ed25519"
        " && cp /root/.ssh/id_ed25519.pub /root/.ssh/authorized_keys)"
    )
    root = f"{SSH} root@localhost"
    assert ":unconfined_t:" in machine.succeed(f"{root} id -Z"), "root's login"
    return root


def container_checks():
    """podman, docker and libvirt (tests/lib.nix, mkContainers): each
    container and guest in its own type with categories of its own, what it
    is given labelled for it, and what it is not given refused by SELinux."""
    first_boot()
    with subtest("the boot: no denials, no failed units"):
        assert machine.succeed("getenforce").strip() == "Enforcing"
        machine.wait_until_succeeds("! systemctl is-system-running | grep -q starting", timeout=900)
        unexpected = denials(**KNOWN)
        assert not unexpected, explain(unexpected)
        assert machine.succeed("systemctl --failed --no-legend").strip() == ""
    for engine in ("podman", "docker"):
        with subtest(f"{engine}: a container in container_t, with categories of its own"):
            machine.succeed(f"{engine} load -i /etc/containers-probe.tar")
            run = f"{engine} run --rm --network none"
            ctx = machine.succeed(f"{run} probe:latest cat /proc/self/attr/current").strip("\0\n ")
            m = MCS.match(ctx)
            assert m and m.group(1) == "container_t", ctx
            # a volume given with :Z is relabelled for that container alone
            vol = f"/srv/{engine}-vol"
            machine.succeed(f"mkdir -p {vol}")
            out = machine.succeed(
                f"{run} -v {vol}:/v:Z probe:latest"
                " sh -c 'cat /proc/self/attr/current; echo; echo x > /v/f'"
            ).strip("\0\n ")
            m = MCS.match(out)
            assert m, out
            want = f"system_u:object_r:container_file_t:s0:c{m.group(2)},c{m.group(3)}"
            assert label(f"{vol}/f") == want, (label(f"{vol}/f"), want)
            assert label(vol) == want, (label(vol), want)
            # another container, given that file without :Z, may not read it:
            # the type is its own (container_file_t), the categories are not.
            # The file itself is mounted, so that its label decides and not
            # the directory's. Given the first one's categories it reads it.
            out = refused(
                f"{run} -v {vol}/f:/f probe:latest cat /f 2>&1",
                expect("container_t", "container_file_t", "file", "read", name="f"),
            )
            assert "Permission denied" in out, out
            level = f"--security-opt label=level:s0:c{m.group(2)},c{m.group(3)}"
            out = allowed(f"{run} {level} -v {vol}/f:/f probe:latest cat /f")
            assert out.strip() == "x", out
            assert label(f"{vol}/f") == want, (label(f"{vol}/f"), want)
            # a host directory given without :Z keeps its label; root in the
            # container may read it as far as permissions go, the policy not
            probe = f"/srv/{engine}-host/ctr-probe-{engine}"
            machine.succeed(f"mkdir -p {os.path.dirname(probe)} && echo secret > {probe}")
            host_type = label(probe).split(":")[2]
            out = refused(
                f"{run} -v {os.path.dirname(probe)}:/h probe:latest cat /h/ctr-probe-{engine} 2>&1",
                expect("container_t", host_type, "file", "read", name=f"ctr-probe-{engine}"),
            )
            assert "Permission denied" in out, out

    with subtest("oci-containers: a directory aliased to /srv/containers needs no :z"):
        # tests/lib.nix: the container `shared` writes to /srv/shared-vol
        machine.wait_for_unit("podman-shared.service")
        machine.wait_until_succeeds("test -s /srv/shared-vol/oci", timeout=300)
        shared = label("/srv/shared-vol")
        assert shared.split(":")[2] == "container_file_t", shared
        assert ":container_t:" in machine.succeed("podman inspect -f '{{.ProcessLabel}}' shared")

    with subtest("secrets: a confined daemon reads those of agenix, sops-nix and on disk"):
        # httpd_t may read var_lib_t, postgresql_t not: both are refused what
        # a ramfs gives, and read nixos_secret_t (docs/recipes.md, "Secrets").
        # setkey_t may not, nor may a guest's QEMU, which NixOS runs as root.
        # Each runs as the secret's owner, who alone may read it by its mode
        # (0400): what is refused is refused by SELinux.
        daemons = ("httpd_t", "postgresql_t")
        other = "setkey_t"
        work = "/tmp/secret-probe"

        def as_guest(path):
            # from a unit of root's: the test's shell may not enter svirt_t
            return machine.execute(
                "systemd-run --wait --collect --quiet -E SHELL=/bin/sh -E HOME=/"
                " -p StandardInput=null -p StandardOutput=null -p StandardError=null"
                " /run/current-system/sw/bin/runcon system_u:system_r:svirt_t:s0"
                f" {work}/qemu {work}/qemu.read {path}"
            )[0]

        def readable(path, user=None):
            assert machine.succeed(f"stat -Lc '%a %U' {path}").strip() == f"400 {user or 'root'}"
            assert label(f"$(readlink -f {path})").split(":")[2] == "nixos_secret_t", path
            for domain in daemons:
                w = audit_window()
                assert attempt(domain, "read", path, user) == 0, (domain, path)
                w.clean()
            w = audit_window()
            assert attempt(other, "read", path, user) == 13, path
            w.expect(expect(other, "nixos_secret_t", "file", "read open"))
            if not user:
                w = audit_window()
                assert as_guest(path) == 13, path
                w.expect(expect("svirt_t", "nixos_secret_t", "file", "read open"))

        with stand_ins(work, *daemons, other) as attempt:
            machine.succeed(
                f"cp {work}/{other} {work}/qemu && cp {work}/{other}.read {work}/qemu.read"
                f" && chcon -t qemu_exec_t {work}/qemu {work}/qemu.read"
            )
            store_file = "/run/current-system/nixos-version"
            assert attempt(other, "read", store_file) == 0
            assert as_guest(store_file) == 0
            # agenix' own module installed this one in the initrd, before the
            # policy was loaded (tests/lib.nix)
            assert machine.succeed("cat /run/agenix/probe").strip() == "agenix-probe"
            readable("/run/agenix/probe")
            # what sops-nix does, first on a switch: a ramfs, a directory per
            # generation, and a link to the current one
            machine.succeed(
                "mkdir -p /run/secrets.d"
                " && mount -t ramfs -o nodev,nosuid,mode=0751 none /run/secrets.d"
                " && mkdir /run/secrets.d/1 && echo key > /run/secrets.d/1/tls-key"
                " && chown sshd:sshd /run/secrets.d/1/tls-key"
                " && echo pw > /run/secrets.d/1/app-password"
                " && chmod 400 /run/secrets.d/1/* && ln -sfn /run/secrets.d/1 /run/secrets"
            )
            try:
                before = label("/run/secrets.d/1/tls-key").split(":")[2]
                print(f"a secret on the ramfs, as created: {before}")
                for domain in daemons:
                    w = audit_window()
                    assert attempt(domain, "read", "/run/secrets/tls-key", "sshd") == 13, domain
                    w.expect(expect(domain, before, "file", "read open", name="tls-key"))
                # what a switch does (sysinit-reactivation.target)
                machine.succeed("systemctl restart systemd-tmpfiles-resetup.service")
                # the next generation inherits the label from the ramfs' root
                machine.succeed("mkdir /run/secrets.d/2 && echo key > /run/secrets.d/2/tls-key")
                assert label("/run/secrets.d/2/tls-key").split(":")[2] == "nixos_secret_t"
                # and a secret on disk, in a directory with that label
                machine.succeed(
                    "echo pw > /var/lib/secrets/db-password"
                    " && chmod 400 /var/lib/secrets/db-password"
                )
                readable("/run/secrets/tls-key", "sshd")
                readable("/var/lib/secrets/db-password")
                # a container reads the one with a label for it, not the others
                volume = "podman run --rm --network none -v {}:/secret:ro probe:latest cat /secret"
                assert allowed(volume.format("/run/secrets/app-password")).strip() == "pw"
                refused(
                    volume.format("/run/agenix/probe"),
                    expect("container_t", "nixos_secret_t", "file", "read open", name="probe"),
                )
            finally:
                machine.succeed(
                    "rm -rf /run/secrets /var/lib/secrets/db-password"
                    " && umount /run/secrets.d && rmdir /run/secrets.d"
                )

    with subtest("libvirt: a guest in svirt_t, with categories of its own"):
        machine.wait_for_unit("libvirtd.service")
        guest = audit_window()
        # virsh as an administrator runs it: from root's login (unconfined_t),
        # not from the test's shell (initrc_t), from which it enters virsh_t
        root = root_login()
        # the guest's architecture is the host's (qemu's machine for it differs)
        arch = machine.succeed("uname -m").strip()
        qemu_machine = {"x86_64": "pc", "aarch64": "virt"}[arch]
        machine.succeed(
            "cat > /tmp/probe.xml <<'EOF'\n"
            "<domain type='qemu'>\n"
            "  <name>probe</name>\n"
            "  <memory unit='MiB'>32</memory>\n"
            f"  <os><type arch='{arch}' machine='{qemu_machine}'>hvm</type></os>\n"
            "  <devices><graphics type='vnc' autoport='yes' listen='127.0.0.1'/></devices>\n"
            "</domain>\n"
            "EOF"
        )
        status, out = machine.execute(
            f"{root} 'virsh define /tmp/probe.xml && virsh start probe' 2>&1"
        )
        if status != 0:
            print(machine.succeed("journalctl -b -u libvirtd -o cat | tail -30"))
            print(explain(denials(**KNOWN)))
        assert status == 0, out
        dominfo = machine.succeed(f"{root} virsh dominfo probe")
        print(dominfo)
        assert "selinux" in machine.succeed(f"{root} virsh capabilities"), (
            "no SELinux driver in libvirt"
        )
        pid = machine.wait_until_succeeds("pgrep -f 'guest=probe' | head -1", timeout=120).strip()
        ctx = context_of(pid)
        m = MCS.match(ctx)
        assert m and m.group(1) in ("svirt_t", "svirt_tcg_t"), ctx
        print(machine.succeed(f"{root} 'virsh dumpxml probe' | grep -A3 seclabel"))
        machine.succeed(f"{root} 'virsh destroy probe && virsh undefine probe'")
        # Fedora's policy lets machined look into a guest's /proc directory
        # when it is svirt_t (KVM), not when it is svirt_tcg_t (no KVM, as in
        # this test): Fedora logs the same denial for such a guest.
        guest.may(
            expect("systemd_machined_t", "svirt_tcg_t", "dir", "search", comm="systemd-machine")
        )

    with subtest("a full relabel keeps the volumes' labels, not one in a system directory"):
        volumes = {f"/srv/{e}-vol/f": label(f"/srv/{e}-vol/f") for e in ("podman", "docker")}
        assert all(":container_file_t:s0:c" in x for x in volumes.values()), volumes
        machine.succeed(
            "mkdir -p /usr/local/probe && touch /usr/local/probe/f /srv/podman-host/wrong",
            "chcon -t container_file_t /usr/local/probe/f",
            "chcon -t etc_t /srv/podman-host/wrong",
            "touch /.autorelabel",
        )
        machine.shutdown()
        boot()
        log = machine.succeed("journalctl -b -o cat -u selinux-relabel")
        assert "relabelling all file systems" in log, log
        for path, before in volumes.items():
            assert label(path) == before, (path, label(path), before)
        for path in ("/usr/local/probe/f", "/srv/podman-host/wrong"):
            wanted = machine.succeed(f"matchpathcon -n {path}").strip()
            assert label(path) == wanted, (path, label(path), wanted)
        machine.succeed("rm -r /usr/local/probe /srv/podman-host/wrong")
        machine.wait_until_succeeds("! systemctl is-system-running | grep -q starting", timeout=900)

    with subtest("no denials but those provoked, no failed units"):
        unexpected = denials(**KNOWN)
        assert not unexpected, explain(unexpected)
        assert machine.succeed("systemctl --failed --no-legend").strip() == ""


def package_module_checks():
    """The services Fedora confines with a policy module of the package's own
    (tests/lib.nix, mkPackageModules): each in its domain, doing its work, and
    no denials."""
    with subtest("the boot: no denials, no failed units"):
        assert machine.succeed("getenforce").strip() == "Enforcing"
        machine.wait_until_succeeds("! systemctl is-system-running | grep -q starting", timeout=900)
        print(machine.succeed("systemctl --failed --no-legend"))
    root = root_login()

    with subtest("daemons in the domains of their packages' modules"):
        # what was denied so far, should a daemon not start
        print(explain(denials(**KNOWN)))
        for unit, domain in {
            "fail2ban": "fail2ban_t",
            "grafana": "grafana_t",
            "usbguard": "usbguard_t",
        }.items():
            machine.wait_for_unit(f"{unit}.service")
            wait_unit_context(unit, domain)
        report = json.loads(machine.succeed("cat /run/current-system/selinux/domains/report.json"))
        for unit, domain in {
            "fail2ban.service": "fail2ban_t",
            "grafana.service": "grafana_t",
            "usbguard.service": "usbguard_t",
            "frr.service": "frr_t",
        }.items():
            assert report[unit]["domain"] == domain, (unit, report[unit])

    with subtest("fail2ban bans an address through the firewall"):
        machine.wait_until_succeeds(f"{root} fail2ban-client status sshd", timeout=120)
        machine.succeed(f"{root} fail2ban-client set sshd banip 192.0.2.1")
        machine.wait_until_succeeds(
            "iptables-save 2>/dev/null | grep -q 192.0.2.1"
            " || nft list ruleset 2>/dev/null | grep -q 192.0.2.1",
            timeout=60,
        )
        machine.succeed(f"{root} fail2ban-client set sshd unbanip 192.0.2.1")

    with subtest("grafana answers"):
        out = machine.wait_until_succeeds("curl -sSf http://127.0.0.1:3000/api/health", timeout=900)
        assert '"database": "ok"' in out or '"database":"ok"' in out, out

    with subtest("cockpit: its web service in cockpit_ws_t"):
        out = machine.wait_until_succeeds("curl -sSfk https://127.0.0.1:9090/", timeout=300)
        assert "cockpit" in out.lower(), out[:500]
        ps = machine.succeed("ps -eo label,comm | grep cockpit")
        print(ps)
        assert ":cockpit_ws_t:" in ps, ps

    with subtest("cockpit: a login gets its own context"):
        # as Fedora's cockpit.pam does it (pam_selinux). The bridge runs until
        # the web service drops a session nobody uses, after some seconds.
        w = audit_window()
        for user, domain in (("alice", "unconfined_t"), ("carol", "staff_t")):
            machine.succeed(f"curl -sSfk -u {user}:{user} https://127.0.0.1:9090/cockpit/login")
            ps = machine.wait_until_succeeds(
                f"ps -o label=,args= -u {user} | grep '[c]ockpit-bridge'", timeout=60
            )
            print(ps)
            assert {line.split(":")[2] for line in ps.splitlines()} == {domain}, ps
        # The bridge starts an ssh-agent, which reads the home directory. Fedora's
        # policy lets a confined login's agent only search it. The session goes on.
        w.expect(
            expect("staff_ssh_agent_t", "user_home_dir_t", "dir", "read", comm="ssh-agent"),
        )

    with subtest("frr: its daemons in frr_t, vtysh talks to them"):
        machine.wait_for_unit("frr.service")
        for daemon in ("watchfrr", "zebra", "ospfd"):
            pid = machine.wait_until_succeeds(f"pgrep -x {daemon} | head -1", timeout=120)
            ctx = context_of(pid.strip())
            assert ":frr_t:" in ctx, (daemon, ctx)
        status, out = machine.execute(f"{root} \"vtysh -c 'show version'\" 2>&1")
        print(out)
        print(explain(denials(**KNOWN)))
        assert status == 0 and "FRRouting" in out, out

    with subtest("usbguard: its daemon answers"):
        machine.succeed(f"{root} usbguard list-devices")
        out = machine.succeed("matchpathcon -n /var/lib/usbguard/rules.conf")
        assert ":usbguard_rules_t:" in out, out
        # nixpkgs has the daemon read rules.d as well since the end of 2026.
        # Asked for a directory: without a type, a path that does not exist
        # matches the module's rule for links in /etc too, and gets etc_t
        out = machine.succeed("matchpathcon -m dir -n /var/lib/usbguard/rules.d")
        assert ":usbguard_rules_t:" in out, out

    with subtest(
        "ACME: confined daemons serve the certificate, the account key stays with the client"
    ):
        acme = "/var/lib/acme"

        def acme_labels():
            machine.succeed(f"test -s {acme}/web.test/key.pem")
            for path in machine.succeed(f"find {acme}").split():
                private = path.startswith((f"{acme}/.lego", f"{acme}/.minica"))
                key = path.endswith(("/key.pem", "/full.pem"))
                want = (
                    "certmonger_var_lib_t" if private else "nixos_acme_key_t" if key else "cert_t"
                )
                assert label(path).split(":")[2] == want, (path, label(path))

        def serial(cert):
            return machine.succeed(
                f"openssl x509 -noout -serial -in {acme}/{cert}/cert.pem"
            ).strip()

        def serves(cert, port):
            """waits: nginx reloads after a renewal, not as part of it"""
            machine.wait_until_succeeds(
                f"openssl s_client -connect 127.0.0.1:{port} -servername {cert}"
                " </dev/null 2>/dev/null"
                f" | openssl x509 -noout -serial | grep -x {serial(cert)}",
                timeout=120,
            )

        # two certificates of one account, for different groups: systemd hands
        # the account's files to the other group each time (StateDirectory=)
        for cert in ("web.test", "mail.test"):
            machine.wait_until_succeeds(f"test -e {acme}/{cert}/acme-success", timeout=300)
        machine.wait_until_succeeds(
            "! systemctl list-jobs --no-legend | grep acme-order-renew", timeout=300
        )
        print(explain(denials(**KNOWN)))
        acme_labels()
        first = serial("web.test")
        # nginx and redis read the key themselves
        for unit, domain in {"redis": "redis_t", "nginx": "httpd_t"}.items():
            machine.succeed(f"systemctl restart {unit}.service")
            wait_unit_context(unit, domain)
        serves("web.test", 443)
        serves("mail.test", 6379)
        # a renewal, once per group: a new certificate, labelled as the first
        for cert in ("mail.test", "web.test"):
            machine.succeed(f"systemctl start acme-order-renew-{cert}.service")
        assert serial("web.test") != first
        acme_labels()
        serves("web.test", 443)
        # restored with the wrong owner: systemd hands it all back to acme
        machine.succeed(f"chown -Rh root:root {acme}")
        machine.succeed("systemctl restart acme-setup.service")
        for path in ("web.test/key.pem", "web.test/cert.pem", ".lego/accounts"):
            assert machine.succeed(f"stat -c %U {acme}/{path}").strip() == "acme", path
        acme_labels()
        # PostgreSQL and MariaDB may read it too; the account key none may
        account = machine.succeed(f"find {acme}/.lego/accounts -name '*.key'").split()[0]
        daemons = ("postgresql_t", "mysqld_t")
        with stand_ins("/tmp/acme-probe", *daemons) as attempt:
            for domain in daemons:
                w = audit_window()
                assert attempt(domain, "read", f"{acme}/web.test/key.pem", user="acme") == 0, domain
                w.clean()
                w = audit_window()
                assert attempt(domain, "read", account, user="acme") == 13, domain
                # postgresql_t may not enter the directory, mysqld_t not read the file
                tclass, perms = {
                    "postgresql_t": ("dir", "search"),
                    "mysqld_t": ("file", "read open"),
                }[domain]
                w.expect(expect(domain, "certmonger_var_lib_t", tclass, perms))
        # a domain that is not in secretReaders reads the certificate, not its key
        with stand_ins("/tmp/acme-probe", "chronyc_t") as attempt:
            chain, key = (f"{acme}/web.test/{name}.pem" for name in ("fullchain", "key"))
            assert attempt("chronyc_t", "read", chain, user="acme") == 0
            w = audit_window()
            assert attempt("chronyc_t", "read", key, user="acme") == 13
            w.expect(expect("chronyc_t", "nixos_acme_key_t", "file", "read open"))
        # a relabel leaves the keys as they were created
        out = machine.succeed(f"restorecon -Rnv {acme}")
        assert not out, out

    with subtest("flatpak's system helper, started over D-Bus, in flatpak_helper_t"):
        machine.succeed(
            f"{root} busctl call org.freedesktop.Flatpak.SystemHelper"
            " /org/freedesktop/Flatpak/SystemHelper org.freedesktop.DBus.Peer Ping"
        )
        pid = machine.wait_until_succeeds("pgrep -f flatpak-system-helper | head -1", timeout=60)
        ctx = context_of(pid.strip())
        assert ":flatpak_helper_t:" in ctx, ctx

    with subtest("no denials, no failed units"):
        unexpected = denials(**KNOWN)
        assert not unexpected, explain(unexpected)
        assert machine.succeed("systemctl --failed --no-legend").strip() == ""


def service_checks():
    """Daemons whose directories have another name on NixOS than on Fedora, or
    are made by another program there (tests/lib.nix, mkServices): each in its
    domain, doing its work, before and after a restart of all of them, and no
    denials."""
    with subtest("the boot: enforcing, no failed units"):
        assert machine.succeed("getenforce").strip() == "Enforcing"
        machine.wait_until_succeeds("! systemctl is-system-running | grep -q starting", timeout=900)
        failed = machine.succeed("systemctl --failed --no-legend")
        assert not failed.strip(), failed + explain(denials(**KNOWN))

    units = {
        "postfix": "postfix_master_t",
        "dovecot": "dovecot_t",
        "redis-queue": "redis_t",
        "openldap": "slapd_t",
        "samba-smbd": "smbd_t",
        "samba-nmbd": "nmbd_t",
        "samba-winbindd": "winbind_t",
        "squid": "squid_t",
        "tor": "tor_t",
        "nfsdcld": "rpcd_t",
        "nfs-mountd": "nfsd_t",
        "vsftpd": "ftpd_t",
        "upsd": "nut_upsd_t",
        "upsmon": "nut_upsmon_t",
    }
    root_dn = "-x -H ldap://localhost -D cn=root,dc=example -w selinux-test-only"

    def at_work(n):
        with subtest(f"round {n}: each daemon in its domain"):
            for unit, domain in units.items():
                machine.wait_for_unit(f"{unit}.service")
                wait_unit_context(unit, domain)

        with subtest(f"round {n}: a mail from sendmail over Postfix to Dovecot"):
            machine.succeed(f"printf 'Subject: round {n}\\n\\nHello\\n' | sendmail dora@localhost")
            machine.wait_until_succeeds(
                f"grep -rq 'Subject: round {n}' /var/spool/mail/dora", timeout=60
            )
            out = machine.succeed(
                f"curl -sS --max-time 60 'imap://dora:dora@localhost/INBOX;MAILINDEX={n}'"
            )
            assert f"Subject: round {n}" in out, out

        with subtest(f"round {n}: OpenLDAP writes and finds an entry"):
            if n == 1:
                machine.succeed(
                    "printf 'dn: dc=example\\nobjectClass: dcObject\\nobjectClass: organization\\n"
                    "dc: example\\no: example\\n'"
                    f" | ldapadd {root_dn}"
                )
            out = machine.succeed("ldapsearch -x -H ldap://localhost -b dc=example")
            assert "dn: dc=example" in out, out

        with subtest(f"round {n}: a Redis server with a name and a port keeps its data"):
            if n == 1:
                machine.succeed("redis-cli -p 6380 set kept yes")
            assert "yes" in machine.succeed("redis-cli -p 6380 get kept")
            machine.succeed("redis-cli -p 6380 save | grep -x OK")

        with subtest(f"round {n}: Samba answers, and winbind"):
            machine.wait_until_succeeds("smbclient -N -L localhost", timeout=60)
            machine.wait_until_succeeds("wbinfo -p", timeout=60)

        with subtest(f"round {n}: Samba lists the printers, its helper has a pid file"):
            machine.wait_until_succeeds("rpcclient -U% localhost -c enumprinters", timeout=60)
            machine.wait_until_succeeds("pgrep -F /run/samba/samba-bgqd.pid", timeout=60)
            assert ":samba_dcerpcd_var_run_t:" in label("/run/samba/samba-bgqd.pid")

        with subtest(f"round {n}: a print job over Samba"):
            machine.succeed(f"echo 'page {n}' > /tmp/page-{n}")
            machine.succeed(f"smbclient -N //localhost/lab -c 'print /tmp/page-{n}'")
            machine.wait_until_succeeds(
                f"grep -x 'page {n}' /var/lib/samba/printed/job", timeout=60
            )
            machine.wait_until_succeeds('test -z "$(ls -A /var/spool/samba)"', timeout=60)

        with subtest(f"round {n}: squid answers and writes its log"):
            # (nothing listens there: squid's own error page is an answer too)
            machine.succeed(
                "curl -sS --max-time 60 -x http://localhost:3128"
                f" http://localhost/round-{n} -o /dev/null"
            )
            machine.wait_until_succeeds(
                f"grep -F http://localhost/round-{n} /var/log/squid/access.log", timeout=60
            )

        with subtest(f"round {n}: NUT reads the UPS"):
            machine.wait_until_succeeds(
                "upsc dummy@localhost ups.status 2>/dev/null | grep -x OL", timeout=120
            )
            # its daemons may not change the configuration with the passwords,
            # nor put a directory of their own in its place
            for path in ("", "/upsmon.conf", "/upsd.users"):
                got = label(f"/run/nut{path}")
                assert ":nut_conf_t:" in got, f"/run/nut{path}: {got}"

        with subtest(f"round {n}: a file over NFS"):
            machine.succeed("mkdir -p /mnt/nfs && mount -t nfs4 localhost:/ /mnt/nfs")
            machine.succeed(f"echo {n} > /srv/export/round && grep -x {n} /mnt/nfs/round")
            machine.succeed("umount /mnt/nfs")

        with subtest(f"round {n}: a unit with a root directory of its own"):
            assert machine.succeed("systemctl is-active boxed.service").strip() == "active"

        with subtest(f"round {n}: no denials, no failed units"):
            unexpected = denials(**KNOWN)
            assert not unexpected, explain(unexpected)
            assert machine.succeed("systemctl --failed --no-legend").strip() == ""

    at_work(1)
    with subtest("all of them restarted"):
        names = " ".join([*units, "postfix-setup", "upsdrv", "boxed"])
        machine.succeed(f"systemctl restart {names}")
    at_work(2)

    with subtest("their directories have the labels the policy has for them"):
        out = machine.succeed(
            "restorecon -n -v -R /var/lib/postfix /var/spool/mail /run/dovecot2 /var/lib/dovecot"
            " /var/lib/redis-queue /run/redis-queue /var/lib/openldap /run/samba /run/lock/samba"
            " /var/lib/samba /var/log/squid /var/cache/squid /var/lib/nut /run/nut /var/lib/tor"
            " /var/lib/nfs/nfsdcld"
        )
        assert not out.strip(), out


ISCSI_DISK = "iqn.2026-12.test:disk"


def service_path_checks():
    """Services that need a file, a socket or a port where NixOS has it and
    Fedora has not (tests/lib.nix, mkServicePaths): each doing its work, before
    and after a restart of all of them and with files that belong to somebody
    else, as after a restored backup."""
    with subtest("the boot: enforcing, no failed units"):
        assert machine.succeed("getenforce").strip() == "Enforcing"
        machine.wait_until_succeeds("! systemctl is-system-running | grep -q starting", timeout=900)
        failed = machine.succeed("systemctl --failed --no-legend")
        assert not failed.strip(), failed + explain(denials(**KNOWN))

    units = {
        "dnsmasq": "dnsmasq_t",
        "prosody": "prosody_t",
        "icecast": "icecast_t",
        "opendkim": "dkim_milter_t",
        "zabbix-agent": "zabbix_agent_t",
        "caddy": "httpd_t",
        "phpfpm-web": "httpd_t",
        "squid": "squid_t",
        "munin-node": "munin_t",
        "kea-dhcp4-server": None,
        "librespeed": None,
        "kdc": "krb5kdc_t",
        "kadmind": "kadmind_t",
        "postgrey": "postgrey_t",
        "svnserve": None,  # its script waits for it: checked with the commit
        "openntpd": "ntpd_t",
        "nagios": "nagios_t",
        "babeld": "zebra_t",
        "ovsdb": "openvswitch_t",
        "ovs-vswitchd": "openvswitch_t",
    }
    # An administrator's part: the databases of Kerberos and of Subversion
    with subtest("a Kerberos realm and a Subversion repository"):
        machine.fail("systemctl start kdc.service")  # it makes the directory
        machine.succeed(
            "systemctl reset-failed",
            "kdb5_util create -s -r LAB.TEST -P master",
            "systemctl start kerberos-server.target",
            "kadmin.local add_principal -pw pw alice",
            "kadmin.local add_principal -pw pw root/admin",
            "kadmin.local add_policy -maxfailure 2 two",
            "kadmin.local add_principal -policy two +requires_preauth -pw pw bob",
            "svnadmin create /repos/lab",
            "echo '[general]\nanon-access = write' > /repos/lab/conf/svnserve.conf",
        )
    with subtest("a disk for open-iscsi, from the kernel's own target"):
        config = "/sys/kernel/config/target"
        disk = f"{config}/core/fileio_0/disk"
        group = f"{config}/iscsi/{ISCSI_DISK}/tpgt_1"
        machine.succeed(
            "truncate -s 64M /var/tmp/disk",
            f"mkdir -p {disk}",
            f"echo fd_dev_name=/var/tmp/disk,fd_dev_size=67108864 > {disk}/control",
            f"echo 1 > {disk}/enable",
            f"mkdir -p {group}/np/127.0.0.1:3260 {group}/lun/lun_0",
            f"ln -s {disk} {group}/lun/lun_0/disk",
            f"echo 0 > {group}/attrib/authentication",
            f"echo 1 > {group}/attrib/generate_node_acls",
            f"echo 1 > {group}/enable",
        )

    def answers(command, want, timeout=60):
        """waits: a service may listen a moment after its unit is active"""
        machine.wait_until_succeeds(f"{command} | grep -F -e {shlex.quote(want)}", timeout=timeout)

    def at_work(n):
        with subtest(f"round {n}: each daemon runs, in its domain if it has one"):
            for unit, domain in units.items():
                machine.wait_for_unit(f"{unit}.service")
                if domain:
                    wait_unit_context(unit, domain)

        with subtest(f"round {n}: dnsmasq and Icecast answer"):
            answers("dig +short @127.0.0.1 lab.test", "192.0.2.7")
            answers("curl -sS http://localhost:8000/status-json.xsl", "icestats")

        with subtest(f"round {n}: Tang gives its keys out, from /var/lib/private"):
            answers("curl -sS http://127.0.0.1:7654/adv", "payload")

        with subtest(f"round {n}: Prosody's admin socket"):
            answers("prosodyctl shell 'host:list()'", "x.test")

        with subtest(f"round {n}: the Zabbix agent answers, its pid file is its own"):
            answers("zabbix_get -s 127.0.0.1 -k agent.ping", "1")
            files = machine.succeed(
                "ls -Z /tmp/systemd-private-*-zabbix-agent.service-*/tmp/zabbix_agentd.pid"
            )
            assert ":nixos_zabbix_agent_tmp_t:" in files, files

        with subtest(f"round {n}: Caddy gets a certificate over ACME and reloads"):
            answers("curl -sS https://web.test/", "hello", 180)
            machine.succeed("systemctl reload caddy.service")

        with subtest(f"round {n}: PHP's regular expressions, without a warning in the page"):
            page = machine.wait_until_succeeds("curl -sSf http://php.test/t.php", timeout=60)
            assert page.strip() == "matches: 1", page

        with subtest(f"round {n}: Munin's plugins have Fedora's types and work"):
            # Munin leaves a plugin out that could not reach its service.
            # (Squid 7 itself no longer answers what this one asks.)
            answers("ls /etc/munin/plugins", "squid_requests")
            for plugin, kind in (("squid_requests", "services"), ("cpu", "system"), ("df", "disk")):
                out = machine.succeed(f"ls -LZ /etc/munin/plugins/{plugin}")
                assert f":{kind}_munin_plugin_exec_t:" in out, out
            for plugin in ("cpu", "df"):
                fetch = f"printf 'fetch {plugin}\\nquit\\n' | nc -w 20 127.0.0.1 4949"
                answers(fetch, ".value ")
            # a plugin that runs as root keeps its state
            machine.succeed('test -n "$(ls /run/munin/root)"')

        with subtest(f"round {n}: Kerberos gives a ticket out and changes a password"):
            for password in ("new", "pw"):
                machine.succeed(f"kadmin -p root/admin -w pw cpw -pw {password} alice")
                machine.succeed(f"echo {password} | kinit alice", "klist | grep krbtgt/LAB.TEST")

        with subtest(f"round {n}: Kerberos locks an account after two wrong passwords"):
            # (a failure in the second of the unlocking does not count)
            unlock = "kadmin.local modify_principal -unlock bob"
            machine.succeed(unlock, "sleep 2", "echo pw | kinit bob")
            for _ in range(2):
                machine.fail("echo wrong | kinit bob")
            out = machine.fail("echo pw | kinit bob 2>&1")
            assert "revoked" in out, out

        with subtest(f"round {n}: Postgrey answers Postfix"):
            request = {
                "request": "smtpd_access_policy",
                "protocol_state": "RCPT",
                "client_address": f"192.0.2.{n}",
                "client_name": "x.test",
                "sender": "a@x.test",
                "recipient": "b@y.test",
            }
            lines = "".join(f"{k}={v}\\n" for k, v in request.items())
            answers(
                f"printf '{lines}\\n' | socat -t 9 - UNIX-CONNECT:/run/postgrey.sock", "Greylisted"
            )

        with subtest(f"round {n}: a commit over Subversion's server"):
            out = machine.succeed("ps -C svnserve -o label=")
            assert ":svnserve_t:" in out, out
            machine.succeed(f"svn mkdir -m lab svn://localhost/lab/round-{n}")
            answers("svn ls svn://localhost/lab", f"round-{n}/")

        with subtest(f"round {n}: OpenNTPD's control socket"):
            answers("ntpctl -s status", "clock")

        with subtest(f"round {n}: ddclient tells its provider the address and remembers it"):
            machine.succeed("systemctl start ddclient.service")
            answers("cat /var/lib/ddclient/ddclient.cache", "192.0.2.5")

        with subtest(f"round {n}: munin-cron writes pages, and a web server may show them"):
            machine.succeed("systemctl start munin-cron.service")
            answers("curl -sSf http://munin.test/index.html", "lab")

        with subtest(f"round {n}: Nagios runs check_ping and answers on its socket"):
            answers("cat /var/lib/nagios/status.dat", "PING OK", 120)
            query = (
                "printf '#core loadctl\\0' | socat -t 9 - UNIX-CONNECT:/var/lib/nagios/nagios.qh"
            )
            answers(query, "jobs_")

        with subtest(f"round {n}: Open vSwitch makes a bridge"):
            machine.succeed("ovs-vsctl --may-exist add-br lab0", "ip link show lab0")

        with subtest(f"round {n}: open-iscsi finds a disk and logs in"):
            machine.succeed("systemctl restart iscsi.service", "ls /etc/iscsi/nodes | grep iqn")
            path = f"/dev/disk/by-path/ip-127.0.0.1:3260-iscsi-{ISCSI_DISK}-lun-0"
            machine.wait_until_succeeds(f"test -e {path}", timeout=60)

        with subtest(f"round {n}: hddtemp opens its list of drives"):
            # (or it does not start. QEMU's disk has no temperature.)
            machine.succeed("systemctl restart hddtemp.service")

        with subtest(f"round {n}: a WireGuard tunnel from a file, which is saved as it stops"):
            machine.succeed("systemctl restart wg-quick-wg0.service", "wg show wg0 private-key")
            out = machine.succeed("stat -c %C /run/wg-quick-wg0 /run/wg-quick-wg0/wg0.conf")
            assert out.count(":nixos_wireguard_conf_t:") == 2, out

        with subtest(f"round {n}: WireGuard tunnels with a DNS server, from a file and declared"):
            # (openresolv writes a list of servers for dnsmasq too, and a part of its
            # configuration if the tunnel has a search domain, as wg1)
            files = ("/etc/resolv.conf", "/etc/dnsmasq-resolv.conf")
            conf = "/etc/dnsmasq-conf.conf"
            # the server that dnsmasq has read last
            asks = (
                "journalctl -o cat _SYSTEMD_INVOCATION_ID=$(systemctl show -P InvocationID dnsmasq)"
                " | grep 'using nameserver' | tail -1 | grep -F ' {}#53'"
            )
            for tunnel, server in (("wg1", "192.0.2.53"), ("wg2", "192.0.2.54")):
                machine.succeed(
                    f"systemctl start wg-quick-{tunnel}.service",
                    *(f"grep -x 'nameserver {server}' {file}" for file in files),
                )
                machine.wait_until_succeeds(asks.format(server), timeout=30)
                if tunnel == "wg1":
                    machine.succeed(f"grep -x 'server=/tunnel.test/{server}' {conf}")
                machine.succeed(f"systemctl stop wg-quick-{tunnel}.service")
                for file in files:
                    machine.succeed(f"grep nameserver {file}")
                machine.fail(f"grep {server} {' '.join(files)} {conf}")
                machine.wait_until_fails(asks.format(server), timeout=30)
            out = machine.succeed(f"stat -c %C {files[1]} {conf}")
            assert [c.split(":")[2] for c in out.split()] == ["net_conf_t", "dnsmasq_etc_t"], out

        with subtest(f"round {n}: a socket of systemd's in /var/lib/incus"):
            answers("socat -u UNIX-CONNECT:/var/lib/incus/lab.socket -", "hello")

        with subtest(f"round {n}: no denials, no failed units"):
            unexpected = denials(**KNOWN)
            assert not unexpected, explain(unexpected)
            assert machine.succeed("systemctl --failed --no-legend").strip() == ""

    at_work(1)
    with subtest("no plugin of Munin's in an unconfined domain"):
        plugins = machine.succeed("dirname $(readlink -f /etc/munin/plugins/cpu)").strip()
        labels = machine.succeed(f"stat -c '%C %n' {plugins}/*")
        assert "unconfined_munin_plugin_exec_t" not in labels, labels
        assert ":bin_t:" in labels, labels  # those Fedora does not name
        out = machine.succeed(f"stat -c %C {plugins}/apc_nis")
        assert ":services_munin_plugin_exec_t:" in out, out

    with subtest("a tunnel waits for who has openresolv's lock, and takes a dead one's away"):
        # (a process like dhcpcd's hook, which itself would ask about this one)
        lock = "/run/resolvconf/lock"
        machine.succeed(
            "systemctl stop dhcpcd.service",
            "systemd-run --collect --expand-environment=no -u lab-holder"
            " -p User=dhcpcd -p SupplementaryGroups=resolvconf"
            " -p Environment=PATH=/run/current-system/sw/bin"
            f" sh -c 'mkdir {lock} && echo $$ > {lock}/pid && exec sleep 600'",
        )
        holder = machine.succeed("systemctl show -P MainPID lab-holder.service")
        machine.wait_until_succeeds(f"grep -x {holder.strip()} {lock}/pid", timeout=30)
        machine.succeed("systemctl start --no-block wg-quick-wg1.service")
        machine.wait_until_succeeds("ip link show wg1", timeout=30)
        time.sleep(3)
        out = machine.succeed(f"cat {lock}/pid")
        assert out == holder, f"{out} has the lock, not {holder}"
        machine.succeed("systemctl kill -s KILL lab-holder.service")
        machine.wait_for_unit("wg-quick-wg1.service", timeout=60)
        machine.succeed("systemctl stop wg-quick-wg1.service", "systemctl start dhcpcd.service")

    with subtest("a tunnel that was up before its file had a label of its own goes down"):
        machine.succeed(
            "chcon -t var_run_t /run/wg-quick-wg0",
            "chcon -t initrc_var_run_t /run/wg-quick-wg0/wg0.conf",
            # (what a switch does)
            "systemctl restart systemd-tmpfiles-resetup.service",
            "systemctl stop wg-quick-wg0.service",
        )
        machine.fail("ip link show wg0")
        machine.succeed("systemctl start wg-quick-wg0.service")

    with subtest("systemd-localed may not replace NixOS' keyboard file, and logs nothing"):
        for layout in ("''", "de"):  # empty: localed deletes the file
            # (it may answer that all went well)
            machine.execute(
                "busctl call org.freedesktop.locale1 /org/freedesktop/locale1"
                f" org.freedesktop.locale1 SetX11Keyboard ssssbb {layout} '' '' '' false false >&2"
            )
        out = machine.succeed("readlink /etc/X11/xorg.conf.d/00-keyboard.conf")
        assert out.startswith("/etc/static/"), out
        unexpected = denials(**KNOWN)
        assert not unexpected, explain(unexpected)

    with subtest("all of them restarted, with files that belong to somebody else"):
        names = " ".join(units)
        machine.succeed(f"systemctl stop {names} lab-incus.socket")
        machine.succeed("chown -hR root:root /var/lib/prosody /var/lib/caddy /var/log/caddy")
        machine.succeed("chown -hR nobody:nogroup /var/lib/private/tang /var/log/private/icecast")
        machine.succeed(f"systemctl start {names} lab-incus.socket")
    at_work(2)

    with subtest("a relabel changes nothing, systemd's links to /var/lib/private included"):
        out = machine.succeed(
            "restorecon -n -v -R /var/lib /var/log /var/cache /var/db /var/www /var/postgrey"
            " /repos /etc/iscsi /run/ntpd.sock"
        )
        assert not out.strip(), out

    with subtest("a directory of pathAliases with an owner and a mode of the user's"):
        got = machine.succeed("stat -c '%U:%G %a %C' /srv/data").strip()
        assert got == "alice:users 750 system_u:object_r:samba_var_t:s0", got

    with subtest("selinux-audit while a unit's preStart runs"):
        machine.succeed("touch /run/slow && systemctl restart --no-block memcached.service")
        machine.wait_until_succeeds(
            "systemctl show -P SubState memcached.service | grep -x start-pre", timeout=30
        )
        out = machine.succeed("selinux-audit")
        assert "MISMATCH" not in out, out
        machine.succeed("rm /run/slow")
        machine.wait_for_unit("memcached.service")


PROFILE = "/nix/var/nix/profiles/system"
# the one-off relabel of all file systems, as its log line starts (boot after boot)
FULL_RELABEL = "relabelling all file systems"


def boot_system(system):
    """Shut down and boot `system` (DESKTOP "upgrade": OLD_SYSTEM, the
    machine's own, or NEW_SYSTEM) as its boot loader entry would: its kernel,
    initrd, kernel parameters and init (the last init= counts)."""
    machine.shutdown()
    if system != OLD_SYSTEM:
        with open(f"{system}/kernel-params") as f:
            params = f.read().strip()
        os.environ["QEMU_OPTS"] = f"-kernel {system}/kernel -initrd {system}/initrd"
        os.environ["QEMU_KERNEL_PARAMS"] = f"{params} init={system}/init"
    try:
        boot()
    finally:
        os.environ.pop("QEMU_OPTS", None)
        os.environ.pop("QEMU_KERNEL_PARAMS", None)
    wait_running()


def switch(system):
    """`nixos-rebuild switch` to `system`, whose generation the profile already
    points at: a transient unit run by PID 1, as nixos-rebuild starts it."""
    assert machine.succeed(f"readlink -f {PROFILE}").strip() == system
    machine.succeed(f"{REBUILD} {system}/bin/switch-to-configuration switch")
    wait_running()


def upgrade_state(what, system, since, relabels):
    """What every step of the upgrade test checks: `system` runs enforcing,
    the relabel of all file systems ran this boot or not (`relabels`: only
    the first boot; not every boot), the relabel's
    records readable and none of a failure, the login notice saying what they
    say, logins in their SELinux users, the services in the domains the build
    predicted, and no denial but the known ones since byte `since`."""
    pending = machine.execute("test -e /var/lib/selinux/relabel-pending")[0] == 0
    with subtest(f"{what}: no full relabel to ask for"):
        # A new file context for all of /var/lib, say, asks every user for one.
        # Narrow it. If that cannot be, the changelog has to say what to do.
        assert not pending, machine.succeed("cat /var/lib/selinux/relabel-pending")
    with subtest(f"{what}: enforcing, no failed units"):
        assert machine.succeed("readlink -f /run/current-system").strip() == system
        assert machine.succeed("getenforce").strip() == "Enforcing"
        assert machine.succeed("systemctl --failed --no-legend").strip() == ""

    with subtest(f"{what}: the relabel's records"):
        log = machine.succeed("journalctl -b -o cat")
        ran = [x for x in log.splitlines() if FULL_RELABEL in x]
        assert bool(ran) == relabels, [x for x in log.splitlines() if "relabel" in x]
        print(machine.succeed("ls -la /var/lib/selinux"))
        machine.succeed("test -e /var/lib/selinux/.relabelled")
        for name in ("autorelabel", "relabel-gave-up", "relabel-failures"):
            machine.succeed(f"test ! -e /var/lib/selinux/{name}")
        # every record one the running system's tools can read: root's, not
        # a link, and selinux-why reads them
        files = machine.succeed(
            "find /var/lib/selinux -maxdepth 1 \\( -type f -o -type l \\) -printf '%y %u %m %p\\n'"
        )
        print(files)
        odd = [x for x in files.splitlines() if not x.startswith("f root ")]
        assert not odd, odd
        # its status header (and this boot's denials)
        out = machine.succeed("selinux-why")
        print(out)
        assert ("relabel: pending" in out) == pending, out

    with subtest(f"{what}: the Nix database's label"):
        for f in ("db", "db/db.sqlite"):
            want = machine.succeed(f"matchpathcon -n /nix/var/nix/{f}").strip()
            assert label(f"/nix/var/nix/{f}") == want, (f, label(f"/nix/var/nix/{f}"), want)
        if system == NEW_SYSTEM:
            assert ":nix_db_t:" in label("/nix/var/nix/db/db.sqlite")
        machine.succeed("nix-store --verify")

    with subtest(f"{what}: the login notice"):
        out = machine.succeed("script -qec 'su - alice -c true' /dev/null")
        assert "WARNING" not in out, out
        assert ("relabel-pending" in out) == pending, out

    with subtest(f"{what}: logins and services in their domains"):
        # over ssh, with the key core_setup() left
        for user, context in (
            ("alice", "unconfined_u:unconfined_r:unconfined_t:"),
            ("bob", "user_u:user_r:user_t:"),
            ("carol", "staff_u:staff_r:staff_t:"),
        ):
            out = machine.succeed(
                f"{SSH} {user}@localhost \"tr -d '\\0' < /proc/self/attr/current\""
            )
            assert out.startswith(context), f"{user}: {out}"
        managers_gone()
        wait_unit_context("sshd", "sshd_t")
        status, out = machine.execute("selinux-audit")
        print(out)
        assert status == 0, out

    with subtest(f"{what}: no denials but the known ones"):
        unexpected = denials(**KNOWN, since=since)
        assert not unexpected, explain(unexpected)


def upgrade_checks():
    """From the previous release (OLD_SYSTEM) to this one (NEW_SYSTEM) and
    back, the way a user goes: nixos-rebuild switch, reboot, nixos-rebuild
    switch --rollback, reboot, and the upgrade once more. Each system reads
    the records of the relabel the other one wrote: none of them relabels all
    file systems again, or fails at boot."""

    def relabelled(want):
        """The switch relabelled what has another file context in the system
        it switched to (tools/relabel.py --since): the probe, whose context
        only NEW_SYSTEM changes (tests/lib.nix, mkUpgrade)."""
        said = [
            x
            for x in machine.succeed("journalctl -b -o cat").splitlines()
            if "file contexts changed: relabelling " in x
        ]
        assert any("/srv/upgrade" in x.split() for x in said), said
        # and a link that systemd makes, which it may only read with this type
        assert label("/var/lib/tang") == "system_u:object_r:var_lib_t:s0", label("/var/lib/tang")
        got = {f: label(f) for f in ("/srv/upgrade", "/srv/upgrade/file")}
        assert set(got.values()) == {f"system_u:object_r:{want}:s0"}, got

    since = 0
    core_setup()
    machine.succeed("mkdir -p /srv/upgrade && touch /srv/upgrade/file")
    machine.succeed("restorecon -R /srv/upgrade")
    # What systemd leaves of a stopped service with DynamicUser=, as after a
    # relabel with the previous release.
    machine.succeed("mkdir -p -m 700 /var/lib/private && mkdir -p /var/lib/private/tang")
    machine.succeed("ln -s private/tang /var/lib/tang")
    machine.succeed("restorecon -RF /var/lib/private /var/lib/tang")
    old = "var_t"
    assert label("/srv/upgrade/file") == f"system_u:object_r:{old}:s0"
    machine.succeed(f"nix-env -p {PROFILE} --set {OLD_SYSTEM}")
    # the first boot, with the previous release, relabels everything once
    upgrade_state("previous release, first boot", OLD_SYSTEM, since, True)

    since = audit_offset()
    machine.succeed(f"nix-env -p {PROFILE} --set {NEW_SYSTEM}")
    switch(NEW_SYSTEM)
    relabelled("public_content_t")
    upgrade_state("upgraded (switch)", NEW_SYSTEM, since, True)

    since = audit_offset()
    boot_system(NEW_SYSTEM)
    upgrade_state("upgraded, rebooted", NEW_SYSTEM, since, False)

    since = audit_offset()
    machine.succeed(f"nix-env -p {PROFILE} --rollback")
    switch(OLD_SYSTEM)
    relabelled(old)
    upgrade_state("rolled back (switch)", OLD_SYSTEM, since, False)

    since = audit_offset()
    boot_system(OLD_SYSTEM)
    upgrade_state("rolled back, rebooted", OLD_SYSTEM, since, False)

    since = audit_offset()
    machine.succeed(f"nix-env -p {PROFILE} --switch-generation 2")
    switch(NEW_SYSTEM)
    relabelled("public_content_t")
    boot_system(NEW_SYSTEM)
    upgrade_state("upgraded again, rebooted", NEW_SYSTEM, since, False)


# A denial provoked at the end of every suite (end_of_suite): it must reach the
# audit log, or "no denials" would prove nothing. runcon asks for chronyd_t (a
# confined daemon's domain) for true(1), which is no entry point of it: the
# kernel refuses the exec, and nothing runs. (true in the store: a file
# system mounted nosuid, as /run and /tmp are, refuses the change of domain
# itself, with a denial of another kind.)
CANARY = "/run/current-system/sw/bin/true"
# Domains that confine something, none of which may be permissive (where
# every denial is logged and nothing is refused): the daemons', the logins',
# builds' and containers'
CONFINED = sorted(
    set(DAEMONS.values())
    | {
        "init_t",
        "user_t",
        "staff_t",
        "sysadm_t",
        "crontab_t",
        "passwd_t",
        "nix_build_t",
        "nix_daemon_t",
        "container_t",
        "svirt_t",
        "svirt_tcg_t",
    }
)


def end_of_suite():
    """What every suite ends with (run() calls it, the suite does not): the
    system enforcing, denials reaching the audit log and none of them lost,
    no confined domain permissive, the domains the build predicted, and no
    denial the test did not expect."""
    with subtest("end of suite: enforcing"):
        assert machine.succeed("getenforce").strip() == "Enforcing"

    with subtest("end of suite: a denial reaches the audit log (canary)"):
        true = machine.succeed(f"readlink -f {CANARY}").strip()
        entrypoint = expect("chronyd_t", label(true).split(":")[2], "file", "entrypoint", path=true)
        refused(f"runcon system_u:system_r:chronyd_t:s0 {true}", entrypoint)

    with subtest("end of suite: no audit record lost"):
        status = machine.succeed("auditctl -s")
        lost = re.search(r"^lost (\d+)$", status, re.M)
        assert lost and lost.group(1) == "0", status
        kernel = machine.succeed(
            "journalctl -k -b -o cat"
            " | grep -E 'audit: (backlog limit exceeded|audit_lost=|kauditd hold queue overflow)'"
            " || test $? -le 1"
        )
        assert kernel.strip() == "", kernel[:2000]

    with subtest("end of suite: no confined domain is permissive"):
        permissive = set(machine.succeed("seinfo --permissive").split())
        assert not permissive & set(CONFINED), sorted(permissive & set(CONFINED))

    with subtest("end of suite: services run in the domains the build predicted"):
        selinux_audit()

    with subtest("end of suite: no denials but the expected ones"):
        unexpected = denials(**KNOWN)
        assert not unexpected, explain(unexpected)

    with subtest("end of suite: selinux-why knows each denial of the domains not checked here"):
        # KNOWN leaves out dhcpc_hook_t whole. What it is denied must still be
        # a line of tools/known-denials.txt, so that a new denial there shows
        # up as unresolved in selinux-why, and here, not only on a user's
        # machine
        unknown = [
            f"{r['source']} -> {r['target']} {r['class']} {{ {' '.join(r['perms'])} }}"
            for r in json.loads(machine.succeed("selinux-why --json"))
            if r["source"] in KNOWN["exclude"] and not r.get("known")
        ]
        assert not unknown, "not in tools/known-denials.txt:\n" + "\n".join(unknown)


prepare_disk()
if DESKTOP not in FIRST_BOOT:
    os.environ["QEMU_KERNEL_PARAMS"] = "enforcing=1"
boot()
os.environ.pop("QEMU_KERNEL_PARAMS", None)

# (a table, not a branch: the driver's type check sees DESKTOP as a constant)
SUITES = {
    "": checks,
    "gnome": desktop_checks,
    "plasma": desktop_checks,
    "xfce": desktop_checks,
    "impermanence": impermanence_checks,
    "relabel-mounts": relabel_mounts_checks,
    "etc-overlay": etc_overlay_checks,
    "etc-overlay-immutable": etc_overlay_immutable_checks,
    "nixos-init": nixos_init_checks,
    "image": image_checks,
    "containers": container_checks,
    "package-modules": package_module_checks,
    "services": service_checks,
    "service-paths": service_path_checks,
    "upgrade": upgrade_checks,
}
if LAB:
    serve(LAB)
else:
    SUITES[DESKTOP]()
    end_of_suite()
    assert not FAILED, "failed subtests:\n" + "\n".join(FAILED)

machine.shutdown()
