#!/usr/bin/env python3
"""selinux-audit: the domains services really run in, against the prediction.

At build time tools/predict-domains.py predicts the domain every service will
run in, from its ExecStart= alone, and the system keeps the result in
/run/current-system/selinux/domains/report.json:

  {"<unit>.service": {"domain": "<predicted domain>", "program": ..., ...}}

Nothing checks at runtime that a service really got there. A program that
lost its label (a store path relabelled by hand, a copy that replaced it) is
started in a domain without policy for it, and runs unconfined without a
word. This reads, for every process in a service's control group (below
/sys/fs/cgroup in slices, nested ones included; a login's user manager is left
out: it is no service, and runs as the login does), its domain from
/proc/<pid>/attr/current and its program from /proc/<pid>/exe, and prints:

  MISMATCH <unit>: predicted <X>, runs as <Y> (<exe>)
      the prediction is a confined domain and no process of the unit runs in
      it. Exit status 1.
  INITRC <unit>: <exe> in initrc_t
      a daemon started by a script that never left the script's domain.
  UNCONFINED <unit>[: <domain> (<exe>)]
      a process of the unit runs in unconfined_service_t (informational:
      upstream's domain for a service it has no policy for), or in another
      domain that confines nothing (init_t, unconfined_t, kernel_t), beside
      processes where the build predicted them too; one line for each such
      domain, with the first program in it. systemd's own process in
      init_t, before it starts the program, is none.
  KERNEL <pid>: <exe> in kernel_t
      a program (anywhere, not only in a service) in the kernel's domain: it
      was started before the policy was loaded and never left it, and nothing
      confines it. The kernel's own threads run no program and are left out.
      Exit status 1 (Debian's check-selinux-installation looks for these too).
      Not root, it cannot read /proc/<pid>/exe of other users' processes
      (kernel threads included), so it says that it could not make this
      check, and exits 1 (as root, the same when the policy refuses it).

  BOOLEAN <name>: <on|off> at run time, configured <on|off>
      a boolean whose running value is not the one the configuration
      declares (/run/current-system/selinux/policy/booleans lists every
      boolean of the linked policy, with security.selinux.booleans applied):
      set at run time (setsebool without -P), or a switch that could not
      set it. Informational: the exit status stays (the next switch sets it
      back).

The running mode (/sys/fs/selinux/enforce) when it is not enforcing, and the
domains security.selinux.permissiveDomains keeps permissive (not Fedora's
own), are named after the findings (stdout; stderr with --json): there
denials are logged, not refused, which "all fine" alone does not say.
Permissive as configured is no failure; permissive while the configuration
says enforcing (setenforce 0, enforcing=0 at boot, the boot that labelled
the files for the first time) exits 1.

A check it could not make (no prediction, or an empty one, no system.slice, a
control group, a process's domain or a boolean it may not read, no list of
configured booleans) it names on stderr, and exits 1:
it never says all is fine about what it did not see. With no finding and
every check made it prints one line that all is fine.

Units the report does not know (template instances, transient units) get no
MISMATCH, only the other two lines, and one line counts them, with those the
build could not predict: they were not compared (stderr with --json; exit
status 0). --json prints the same as a list of
objects. --root takes /proc, /sys and the report from below another
directory (tests/selinux-audit.py).

--self-check is selinux-self-check.service: the same after each boot and each
switch, only services and programs that are not where the build expected them,
and each finding once in the journal (self_check below).
"""

import argparse
import json
import os
import re
import subprocess
import sys
import time

# the shared helpers (selinux_lib.py, next to this file); no bytecode cache,
# which would be written into the tool's store path
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from selinux_lib import STORE, UNCONFINED, domain_of, shown, units, write_state  # noqa: E402

REPORT = "/run/current-system/selinux/domains/report.json"
CGROUP = "/sys/fs/cgroup"
# systemd's own programs, which a service's process runs before its own
SYSTEMD = re.compile(
    re.escape(STORE) + r"/[0-9a-z]{32}-systemd(?:-minimal)?-[0-9][^/]*/lib/systemd/systemd"
    r"(?:-executor)?(?: \(deleted\))?"
)
BOOLEANS = "/run/current-system/selinux/policy/booleans"
RUNNING = "/sys/fs/selinux/booleans"
ENFORCE = "/sys/fs/selinux/enforce"
MODE = "/run/current-system/selinux/mode"
# there on the boot that labelled the files for the first time
FIRST_BOOT = "/run/selinux-first-boot"
PERMISSIVE_DOMAINS = "/run/current-system/selinux/permissive-domains"
LOGGED = "denials are logged, not refused"


def read_optional(path):
    """A file's text, or None when it does not exist (an older generation)."""
    try:
        with open(path) as f:
            return f.read()
    except FileNotFoundError:
        return None  # skip-ok: an older generation; the caller says what that means


def read_report(path, notes):
    """{unit: predicted domain}; empty, with a note, when there is no report."""
    try:
        with open(path) as f:
            report = {u: r.get("domain") for u, r in json.load(f).items() if isinstance(r, dict)}
    except FileNotFoundError:
        notes.append(
            f'no prediction at {path} (security.selinux.checks.domains = "off"?):'
            " the MISMATCH check was not made"
        )
        return {}
    except (OSError, ValueError, AttributeError) as e:
        notes.append(f"cannot read the prediction ({path}: {e}): the MISMATCH check was not made")
        return {}
    if not report:
        notes.append(f"the prediction ({path}) has no service: the MISMATCH check was not made")
    return report


def domain(proc, pid, unreadable):
    """The domain of a process, or None if it is gone. One whose domain this
    may not read (the policy refuses it) is not gone: its pid goes into
    unreadable."""
    dom = domain_of(proc, pid)
    if dom is None and os.path.lexists(os.path.join(proc, str(pid), "attr", "current")):
        unreadable.add(int(pid))
    return dom


def exe_of(proc, pid):
    """The program a process runs; its command name when /proc/<pid>/exe
    cannot be read (a zombie, or not root)."""
    try:
        return os.readlink(os.path.join(proc, str(pid), "exe"))
    except OSError:
        pass  # skip-ok: the command name below stands in for it
    try:
        # (any bytes: the kernel cuts the name at 15, also inside a character)
        with open(os.path.join(proc, str(pid), "comm"), errors="surrogateescape") as f:
            return f"[{f.read().strip()}]"
    except OSError:
        return "?"


def audit(root, report_path, notes):
    """(findings, the number of kernel_t processes whose program cannot be
    read, the running units without a prediction, if there is any for others);
    a check it cannot make goes into notes"""
    proc = os.path.join(root, "proc")
    predicted = read_report(report_path, notes)
    findings, unreadable, unpredicted, unread = [], set(), [], []
    top = os.path.join(root, CGROUP.lstrip("/"))
    found = units(top, unread)
    if not os.path.isdir(os.path.join(top, "system.slice")):
        unread.append(os.path.join(top, "system.slice"))
    if unread:
        notes.append(
            f"cannot read {len(unread)} control groups ({', '.join(unread[:5])}"
            f"{', ...' if len(unread) > 5 else ''}): their services were not checked"
        )
    for unit, pids in sorted(found.items()):
        if re.fullmatch(r"user@\d+\.service", unit):
            continue
        live = []  # (pid, domain, exe) of the processes still there
        for pid in pids:
            dom = domain(proc, pid, unreadable)
            if dom is not None:
                live.append((pid, dom, exe_of(proc, pid)))
        if not live:
            continue  # gone, or unreadable and counted in notes
        want = predicted.get(unit)
        if predicted and want in (None, "unresolved"):
            unpredicted.append(unit)
        confined = bool(want) and want not in UNCONFINED and want != "unresolved"
        if confined and not any(dom == want for _, dom, _ in live):
            # the first process is the one systemd started (or its oldest
            # survivor): the one that should have entered the domain
            pid, dom, exe = live[0]
            findings.append(
                {
                    "kind": "MISMATCH",
                    "unit": unit,
                    "predicted": want,
                    "domain": dom,
                    "exe": exe,
                    "pid": pid,
                }
            )
            continue
        for pid, dom, exe in live:
            if dom == "initrc_t":
                findings.append(
                    {
                        "kind": "INITRC",
                        "unit": unit,
                        "predicted": want,
                        "domain": dom,
                        "exe": exe,
                        "pid": pid,
                    }
                )
        free = {}  # domain: the first program in it
        for _, dom, exe in live:
            starting = confined and dom == "init_t" and SYSTEMD.fullmatch(exe)
            if dom in UNCONFINED - {"initrc_t"} and not starting:
                free.setdefault(dom, exe)
        for dom in sorted(free, key=lambda d: (d != "unconfined_service_t", d)):
            findings.append(
                {
                    "kind": "UNCONFINED",
                    "unit": unit,
                    "predicted": want,
                    "domain": dom,
                    "exe": free[dom],
                }
            )
    kernel, noexe = kernel_programs(proc, unreadable)
    if unreadable:
        some = sorted(unreadable)
        notes.append(
            f"cannot read the domain of {len(some)} processes"
            f" ({', '.join(map(str, some[:5]))}{', ...' if len(some) > 5 else ''}):"
            " they were not checked (as root, the policy refuses it: selinux-why shows the denial)"
        )
    return findings + kernel, noexe, unpredicted


def kernel_programs(proc, unreadable):
    """Processes in kernel_t that run a program. A kernel thread has none:
    its /proc/<pid>/exe does not exist. ([finding], the number of those
    whose exe this may not read); those whose domain this may not read go
    into unreadable"""
    found, noexe = [], 0
    for name in sorted((n for n in os.listdir(proc) if n.isdigit()), key=int):
        if domain(proc, name, unreadable) != "kernel_t":
            continue
        try:
            exe = os.readlink(os.path.join(proc, name, "exe"))
        except PermissionError:
            noexe += 1
            continue
        except OSError:
            continue  # skip-ok: a kernel thread (no exe), or gone
        found.append({"kind": "KERNEL", "pid": int(name), "domain": "kernel_t", "exe": exe})
    return found, noexe


def booleans(root, notes):
    """BOOLEAN findings: the booleans whose running value differs from the
    configured one. Only those both sides know: another policy loaded (no
    switch yet) has other booleans. A list or a boolean it cannot read goes
    into notes."""
    configured = {}
    path = os.path.join(root, BOOLEANS.lstrip("/"))
    try:
        with open(path) as f:
            for x in f:
                name, _, value = x.strip().partition("=")
                if value in ("0", "1"):
                    configured[name] = int(value)
    except OSError as e:
        notes.append(
            f"cannot read the configured booleans ({path}: {e.strerror};"
            " a generation from before the list?): the BOOLEAN check was not made"
        )
        return []
    running = os.path.join(root, RUNNING.lstrip("/"))
    found, unreadable = [], []
    for name, want in sorted(configured.items()):
        try:
            with open(os.path.join(running, name)) as f:
                # "<current> <pending>"
                now = int(f.read().split()[0])
        except FileNotFoundError:
            continue  # skip-ok: not in the loaded policy (no switch to it yet)
        except (OSError, ValueError, IndexError):
            unreadable.append(name)
            continue
        if now != want:
            found.append({"kind": "BOOLEAN", "boolean": name, "running": now, "configured": want})
    if unreadable:
        notes.append(
            f"cannot read the running value of {len(unreadable)} booleans"
            f" ({', '.join(unreadable[:5])}{', ...' if len(unreadable) > 5 else ''}"
            f" below {running}): they were not checked"
        )
    return found


def mode(root, notes):
    """(lines about the running mode and the configured permissive domains,
    whether the mode is a failure: permissive while configured enforcing)"""
    lines, failed = [], False
    try:
        with open(os.path.join(root, ENFORCE.lstrip("/"))) as f:
            enforcing = f.read().strip()
    except OSError as e:
        notes.append(f"cannot read the running mode ({ENFORCE}: {e.strerror})")
        enforcing = None
    configured = None
    try:
        configured = (read_optional(os.path.join(root, MODE.lstrip("/"))) or "").strip() or None
    except OSError:
        pass  # skip-ok: then only the running mode is named
    if enforcing == "0":
        if configured == "enforcing" and os.path.lexists(os.path.join(root, FIRST_BOOT[1:])):
            failed = True
            lines.append(
                "selinux-audit: SELinux is not enforcing yet, as this boot labelled the files for"
                f" the first time: {LOGGED}; reboot to turn enforcing on"
            )
        elif configured == "enforcing":
            failed = True
            lines.append(
                "selinux-audit: SELinux runs permissive, the configuration says enforcing"
                f" (setenforce 0, or enforcing=0 at boot): {LOGGED}; setenforce 1 enforces again"
            )
        elif configured == "permissive":
            lines.append(
                "selinux-audit: SELinux runs permissive, as configured"
                f" (security.selinux.mode): {LOGGED}"
            )
        else:
            lines.append(f"selinux-audit: SELinux runs permissive: {LOGGED}")
    try:
        domains = (read_optional(os.path.join(root, PERMISSIVE_DOMAINS.lstrip("/"))) or "").split()
    except OSError as e:
        notes.append(
            f"cannot read the configured permissive domains ({PERMISSIVE_DOMAINS}: {e.strerror})"
        )
        domains = []
    if domains:
        lines.append(
            "selinux-audit: permissive in enforcing mode too (security.selinux.permissiveDomains):"
            f" {', '.join(domains)}: {LOGGED} for them"
        )
    return lines, failed


# --- the self-check ---------------------------------------------------------

SWITCH_LOCK = "/run/nixos/switch-to-configuration.lock"
WAIT = 900  # seconds at most, for the boot and for a switch to finish
AGAIN = 10  # seconds until the second look
UNCHECKED = "it could not look at everything"


def systemctl(*args, timeout=30):
    try:
        r = subprocess.run(["systemctl", *args], capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip()
    except (OSError, subprocess.TimeoutExpired) as e:
        print(shown(f"<5>selinux-audit: systemctl {args[0]}: {e}"), file=sys.stderr)
        return ""


def switching(root):
    """Whether a switch-to-configuration runs, which holds SWITCH_LOCK. Read
    from /proc/locks: a switch that finds its lock taken, even for a moment,
    fails."""
    try:
        st = os.stat(os.path.join(root, SWITCH_LOCK.lstrip("/")))
        with open(os.path.join(root, "proc/locks")) as f:
            locks = f.read().split()
    except OSError:
        return False  # skip-ok: no switch since the boot
    return f"{os.major(st.st_dev):02x}:{os.minor(st.st_dev):02x}:{st.st_ino}" in locks


def preparing(unit):
    """whether systemd still runs what comes before the unit's own program
    (preStart, ExecStartPre=), which is in another domain"""
    return systemctl("show", "-P", "SubState", "--", unit) in ("condition", "start-pre")


def is_accepted(unit, accept):
    """whether unit, or the template it is an instance of, is in accept"""
    return unit in accept or re.sub(r"@.*(?=\.service$)", "@", unit) in accept


def misplaced(root, report, accept):
    """What does not run where the build expected it: ({line}, {service
    that runs as it should}). Only a service none of whose processes is in the
    predicted domain, and a program in kernel_t: helpers in other domains
    beside the daemon are usual (a cron job). And only one that is active: a
    start script runs elsewhere. The lines name no pid and no store path, or
    the same finding would be another one after the next update."""
    notes, lines, wrong = [], set(), set()
    findings, noexe, _ = audit(root, report, notes)
    procs = units(os.path.join(root, CGROUP.lstrip("/")), [])
    for f in findings:
        if f["kind"] == "MISMATCH":
            unit = f["unit"]
            wrong.add(unit)
            if not is_accepted(unit, accept) and systemctl(
                "show", "-P", "ActiveState", "--", unit
            ) in ("active", "reloading"):
                lines.add(f"{unit}: runs in {f['domain']}, expected in {f['predicted']}")
        elif f["kind"] == "KERNEL":
            unit = next((u for u, pids in procs.items() if f["pid"] in pids), None)
            if unit is None or not is_accepted(unit, accept):
                name = os.path.basename(f["exe"].removesuffix(" (deleted)"))
                lines.add(
                    f"nothing confines {name}" + (f" ({unit})" if unit else "") + ", in kernel_t"
                )
    if notes or noexe:
        lines.add(UNCHECKED)
    # (a program's name can hold anything: one line each, as it is logged)
    return {shown(x) for x in lines}, set(procs) - wrong


def self_check(args, report):
    """What misplaced() finds goes to the journal, each finding once: the file
    args.said keeps those logged until they are gone. A service that does not
    run now stays in it, or one that runs at every other boot would be logged
    at every other boot. args.notice is there while there is a finding, for the
    notice on terminals (loginNotice in modules/selinux.nix). Always exit
    status 0: a notice, no failure."""
    systemctl("is-system-running", "--wait", timeout=WAIT)
    end = time.monotonic() + WAIT
    while switching(args.root) and time.monotonic() < end:
        time.sleep(5)
    now, right = misplaced(args.root, report, args.accept)
    if now:
        # (one caught between systemd's own process and its program)
        time.sleep(args.again)
        later, right = misplaced(args.root, report, args.accept)
        now &= later
    problems = []
    try:
        # (first: whatever becomes of the state)
        if now - {UNCHECKED}:
            write_state(args.notice, "".join(f"{x}\n" for x in sorted(now - {UNCHECKED})))
        elif os.path.exists(args.notice):
            os.unlink(args.notice)
    except OSError as e:
        problems.append(f"cannot make the notice for terminals: {e}")
    try:
        said = set((read_optional(args.said) or "").splitlines())
    except (OSError, ValueError):
        said = set()  # skip-ok: damaged, so all is said again, and it is written anew below
    for x in sorted(now - said):
        if x == UNCHECKED:
            print(f"<5>SELinux: the self-check: {x}. For more: sudo selinux-audit")
        else:
            print(f"<4>SELinux: {x}. For more: sudo selinux-audit")
    keep, predicted = set(now), read_report(report, [])
    for x in sorted(said - now):
        unit = x.split(": ")[0]
        if unit in right and unit in predicted:
            print(shown(f"<6>SELinux: {unit} runs as expected again"))
        elif unit in predicted and not is_accepted(unit, args.accept):
            keep.add(x)
    if keep != said:
        try:
            write_state(args.said, "".join(f"{x}\n" for x in sorted(keep)))
        except OSError as e:
            problems.append(f"cannot keep what it has said, so it says it again: {e}")
    for x in problems:
        print(shown(f"<5>SELinux: the self-check {x}"))
    return 0


def line(f):
    if f["kind"] == "MISMATCH":
        return (
            f"MISMATCH {f['unit']}: predicted {f['predicted']}, runs as {f['domain']} ({f['exe']})"
        )
    if f["kind"] == "INITRC":
        return f"INITRC {f['unit']}: {f['exe']} in initrc_t"
    if f["kind"] == "KERNEL":
        return f"KERNEL {f['pid']}: {f['exe']} in kernel_t"
    if f["kind"] == "BOOLEAN":
        on = ("off", "on")
        return (
            f"BOOLEAN {f['boolean']}: {on[f['running']]} at run time,"
            f" configured {on[f['configured']]}"
        )
    return f"UNCONFINED {f['unit']}" + (
        f": {f['domain']} ({f['exe']})" if f["domain"] != "unconfined_service_t" else ""
    )


EPILOG = """\
lines:
  MISMATCH <unit>     runs in another domain than the build predicted
  INITRC <unit>       a daemon left in the init script's domain
  UNCONFINED <unit>   runs in unconfined_service_t (no policy for it upstream), or in
                      the other domain named
  KERNEL <pid>        a program in the kernel's domain, which nothing confines
  BOOLEAN <name>      a boolean whose running value is not the configured one

examples:
  sudo selinux-audit          check every running service
  sudo selinux-audit --json   the same as a JSON list

exit status:
  0  no MISMATCH and no KERNEL line, and every check made (permissive as
     configured included: a line says so)
  1  a MISMATCH or KERNEL line, permissive while the configuration says
     enforcing, or a check could not be made (stderr says which)
  2  a wrong option
"""


def main():
    ap = argparse.ArgumentParser(
        prog="selinux-audit",
        description="Compare the domains services run in with the build-time prediction,"
        " and the running booleans with the configured ones.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("--json", action="store_true", help="print a JSON list of the findings")
    ap.add_argument("--root", default="/", help=argparse.SUPPRESS)
    ap.add_argument("--report", default=None, help=f"the prediction (default: {REPORT})")
    ap.add_argument("--self-check", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--said", default="/var/lib/selinux/self-check", help=argparse.SUPPRESS)
    ap.add_argument("--notice", default="/run/selinux-self-check", help=argparse.SUPPRESS)
    ap.add_argument("--accept", action="append", default=[], help=argparse.SUPPRESS)
    ap.add_argument("--again", type=float, default=AGAIN, help=argparse.SUPPRESS)
    args = ap.parse_args()

    if not os.path.isdir(os.path.join(args.root, "sys/fs/selinux")):
        print(
            "selinux-audit: SELinux is not enabled (no /sys/fs/selinux): nothing checked",
            file=sys.stderr,
        )
        return 1
    report = args.report or os.path.join(args.root, REPORT.lstrip("/"))
    if args.self_check:
        return self_check(args, report)
    notes = []
    findings, unreadable, unpredicted = audit(args.root, report, notes)
    findings = [f for f in findings if f["kind"] != "MISMATCH" or not preparing(f["unit"])]
    findings += booleans(args.root, notes)
    mode_lines, mode_failed = mode(args.root, notes)
    if args.json:
        json.dump(findings, sys.stdout, indent=1)
        sys.stdout.write("\n")
    else:
        for f in findings:
            print(shown(line(f)))
    if unreadable:
        # as root, only the policy (or a security module) refuses the read
        why = (
            "the policy denies root reading /proc/<pid>/exe (selinux-why shows the denial)"
            if os.geteuid() == 0
            else "run it with sudo"
        )
        print(
            f"selinux-audit: cannot read the program of {unreadable} processes in kernel_t:"
            f" the KERNEL check was not made; {why}",
            file=sys.stderr,
        )
    for n in notes:
        print(shown(f"selinux-audit: {n}"), file=sys.stderr)
    if not (findings or unreadable or notes or mode_failed or args.json):
        every = "every service with a prediction" if unpredicted else "every service"
        print(f"selinux-audit: all fine: {every} runs where predicted, no program in kernel_t")
    if unpredicted:
        n = len(unpredicted)
        mode_lines.insert(
            0,
            f"selinux-audit: {n} service{'s' if n > 1 else ''} without a prediction,"
            f" not compared: {', '.join(unpredicted)}",
        )
    for m in mode_lines:
        print(shown(m), file=sys.stderr if args.json else sys.stdout)
    failed = mode_failed or any(f["kind"] in ("MISMATCH", "KERNEL") for f in findings)
    return 1 if unreadable or notes or failed else 0


if __name__ == "__main__":
    sys.exit(main())
