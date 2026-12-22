#!/usr/bin/env python3
"""selinux-audit: the domains services really run in, against the prediction.

At build time tools/predict-domains.py predicts the domain every service will
run in, from its ExecStart= alone, and the system keeps the result in
/run/current-system/selinux/domains/report.json:

  {"<unit>.service": {"domain": "<predicted domain>", "program": ..., ...}}

Nothing checks at runtime that a service really got there. A program that
lost its label (a store path relabelled by hand, a copy that replaced it) is
started in a domain without policy for it, and runs unconfined without a
word. This reads, for every process in a service's control group below
/sys/fs/cgroup/system.slice (nested slices included), its domain from
/proc/<pid>/attr/current and its program from /proc/<pid>/exe. It prints a line
with the mode, the version and whether files are labelled, one with the domains
that security.selinux.permissiveDomains names, if any (not Fedora's own), then:

  MISMATCH <unit>: predicted <X>, runs as <Y> (<exe>)
      the prediction is a confined domain and no process of the unit runs in
      it. Exit status 1.
  Not confined, as without SELinux; ... (<n>): <unit>, ...
      one line for all units that run in unconfined_service_t (upstream's
      domain for a service it has no policy for) or in a domain to which the
      policy allows everything (docker, cron: the build's list `unconfined`
      has them; both UNCONFINED in --json; containers have a domain of their
      own, see CONTAINER), or have a program in initrc_t,
      that of a script (INITRC). That is normal. After it the build's hints,
      if it had any: what would confine one of them.
  KERNEL <pid>: <exe> in kernel_t
      a program (anywhere, not only in a service) in the kernel's domain: it
      was started before the policy was loaded and never left it, and nothing
      confines it. The kernel's own threads run no program and are left out.
      Exit status 1 (Debian's check-selinux-installation looks for these too).
      If it is there after a reboot too, please report it.
      Not root, it cannot read /proc/<pid>/exe of other users' processes
      (kernel threads included), so it says that it could not make this
      check, and exits 1 (as root, the same when the policy refuses it).
  CONTAINER <name>: in spc_t
      a container that nothing confines: --privileged, label=disable, of a
      runtime whose SELinux support is off (containerd, CRI-O) or missing
      (LXC), or made before SELinux was on, which stays so until it is made
      anew.
  BOOLEAN <name>: on, configured off
      changed at run time (setsebool), until the next boot.

  STATE, OUTSIDE <unit>: what the build said about it

  Confined, each to what Fedora's policy gives it (<n>): <unit>, ...
      the other services: what SELinux does for this machine. "(permissive)":
      that domain only logs. What one may do: selinux-why --service <unit>.

Exit status 1 also when not all files have their labels (the first line says
why: the relabel gave up, or is still to be done), and when the system is
configured to enforce and does not.

While the system is permissive, it ends with what to look at before it
enforces: the labels, the findings above but INITRC, UNCONFINED and CONTAINER, and the
denials of all boots on record (selinux-why --all --json) that are neither a
permissive domain's, nor fixed since, nor known to be harmless. With none of
them it says so, and never that enforcing is safe: what has not run was not
denied, and dontaudit rules hide some denials. While it enforces, it names
those denials alone. This changes neither the exit status nor --json, unless
there is a /var/lib/selinux/denials-seen: then, while it enforces, only what was
refused since that file's date counts, and is a reason to exit with 1. For a
timer: the unit fails until somebody has looked, and touches the file.

Units the report does not know (template instances, transient units) get no
MISMATCH, only the other two lines. --json prints the same as a list of
objects. --root takes /proc, /sys and the report from below another
directory (tests/selinux-audit.py).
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
from selinux_lib import UNCONFINED, domain_of, read_below, shown, units  # noqa: E402

REPORT = "/run/current-system/selinux/domains/report.json"
CGROUP = "/sys/fs/cgroup/system.slice"
LABELLED = "files labelled"
FAILURES = "var/lib/selinux/relabel-failures"  # what a finished relabel could not label
SEEN = "var/lib/selinux/denials-seen"  # touched by who has looked at them
FREE = (
    "Not confined, as without SELinux; normal where Fedora has no policy, or one that allows"
    " everything"
)
NORMAL = {"INITRC", "UNCONFINED"}  # findings that are nothing to act on


def read_report(path):
    """{unit: predicted domain}; empty when there is no report."""
    try:
        with open(path) as f:
            report = json.load(f)
    except FileNotFoundError:
        print(f"selinux-audit: no prediction at {path}", file=sys.stderr)
        return {}
    return {unit: r.get("domain") for unit, r in report.items() if isinstance(r, dict)}


def free_domains(path):
    """The domains of the build's list of services that run unconfined"""
    try:
        with open(path) as f:
            listed = {x.split("\t")[1] for x in f if x.count("\t") == 3}
    except OSError:
        listed = set()
    return (listed | {"unconfined_service_t"}) - {"initrc_t"}  # (INITRC)


def hints(path):
    """{unit: [line]}: what the build said about services that run unconfined
    although the policy has a domain that may be meant for them"""
    found = {}
    try:
        with open(path) as f:
            for text in f:
                kind, _, rest = text.rstrip("\n").partition(" ")
                if kind in ("STATE", "OUTSIDE"):
                    found.setdefault("", []).append(text.rstrip("\n"))
                if kind in ("MISPLACED", "UPSTREAM-POLICY"):
                    found.setdefault(rest.partition(":")[0], []).append(text.rstrip("\n"))
    except OSError:
        pass
    return found


def as_declared(root):
    """Whether the system enforces if it says so (no SELinux at all: it does not)"""
    declared = read_below(root, "run/current-system/selinux/mode")
    return declared != "enforcing" or read_below(root, "sys/fs/selinux/enforce") == "1"


def label_state(root):
    """What tools/relabel.py has left to do, by its files"""
    for name, text in (
        ("var/lib/selinux/relabel-gave-up", "relabel gave up (journalctl -u selinux-relabel)"),
        ("var/lib/selinux/autorelabel", "relabel at the next boot"),
        (".autorelabel", "relabel at the next boot"),
        ("var/lib/selinux/relabel-pending", "labels out of date (relabel-pending)"),
        ("var/lib/selinux/.relabelled", LABELLED),
    ):
        if os.path.exists(os.path.join(root, name)):
            return text
    return "relabel not done"


def denied(root, why, since=None):
    """What to look at of the denials on record (since: only of what was refused
    after that time), or why that is not known"""
    # (an old log on disk knows nothing of now)
    auditd = os.path.exists(os.path.join(root, "run/audit/auditd.pid"))
    off = ["auditd does not run: sudo journalctl -k -b | sudo selinux-why -"]
    return ([] if auditd else off) + on_record(why, since)


def on_record(why, since=None):
    """The denials in the audit log, in one line; none if none matters"""
    # (selinux-why looks for the files that are gone on the whole disk)
    print("selinux-audit: reading the denials on record, which can take minutes", file=sys.stderr)
    try:
        r = subprocess.run([why, "--all", "--json"], capture_output=True, text=True)
        found = json.loads(r.stdout)
    except (OSError, ValueError):
        return ["the denials: sudo selinux-why --all (they could not be read here)"]
    # what enforcing mode refuses as well, nothing has allowed since, and matters
    found = [
        d
        for d in found
        if not (d.get("permissive_domain") or d.get("known"))
        and d["verdict"] not in (["allowed-now"], ["fixed"])
        and (since is None or not d.get("permissive") and (d.get("last") or 0) > since)
    ]
    if not found:
        return []
    last = max(d.get("last") or 0 for d in found)
    at = time.strftime(", the last at %Y-%m-%d %H:%M", time.localtime(last)) if last else ""
    domains = ", ".join(sorted({d["source"] or "?" for d in found}))
    text = f"{len(found)} kind(s) of denials ({shown(domains)}){at}: sudo selinux-why --all"
    if since is not None:
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(since))
        text += f"\n  (refused since {when}. Once you have looked: sudo touch /{SEEN})"
    return [text]


def before_enforcing(root, kinds, why):
    """The answer to "may this system enforce?", as far as there is one"""
    todo = [] if label_state(root) == LABELLED else [label_state(root)]
    if os.path.exists(os.path.join(root, FAILURES)):
        todo.append(f"the files that could not be labelled: sudo cat /{FAILURES}")
    kinds = sorted(set(kinds) - NORMAL - {"CONTAINER"})
    if kinds:
        todo.append(f"{', '.join(kinds)} above")
    todo += denied(root, why)
    if todo:
        return "Before you enforce, look at:\n" + "".join(f"  - {x}\n" for x in todo)
    return (
        "Nothing on record speaks against enforcing. What has not run yet, and what the"
        " policy refuses without logging it, is not on record: try it first (setenforce 1).\n"
    )


def status(root):
    """What goes first: what a report of a problem has to say, and the domains
    that the configuration keeps permissive, lest one is forgotten"""
    mode = {"1": "enforcing", "0": "permissive"}.get(
        read_below(root, "sys/fs/selinux/enforce"), "off"
    )
    configured = read_below(root, "run/current-system/selinux/mode") or "unknown"
    running = len(units(os.path.join(root, CGROUP.lstrip("/"))))
    text = (
        f"SELinux: {mode} (configured: {configured}),"
        f" NixOS {read_below(root, 'run/current-system/nixos-version') or 'unknown'},"
        f" {running} services running, {label_state(root)}"
    )
    if os.path.exists(os.path.join(root, FAILURES)):
        text += f", but not those listed in /{FAILURES}"
    domains = (read_below(root, "run/current-system/selinux/permissive-domains") or "").split()
    if domains:
        text += "\nPermissive in enforcing mode too (security.selinux.permissiveDomains): "
    return text + ", ".join(domains)


def exe_of(proc, pid):
    """The program a process runs; its command name when /proc/<pid>/exe
    cannot be read (a zombie, or not root)."""
    try:
        return os.readlink(os.path.join(proc, str(pid), "exe"))
    except OSError:
        pass
    try:
        with open(os.path.join(proc, str(pid), "comm"), errors="surrogateescape") as f:
            return f"[{f.read().strip()}]"
    except OSError:
        return "?"


def audit(root, report_path):
    """(findings, the number of kernel_t processes whose program cannot be
    read, the services that are confined)"""
    proc = os.path.join(root, "proc")
    predicted = read_report(report_path)
    free = free_domains(os.path.join(os.path.dirname(report_path), "unconfined"))
    only_logs = (read_below(root, "run/current-system/selinux/policy/permissive") or "").split()
    findings, held = [], []
    for unit, pids in sorted(units(os.path.join(root, CGROUP.lstrip("/"))).items()):
        live = []  # (pid, domain, exe) of the processes still there
        for pid in pids:
            dom = domain_of(proc, pid)
            if dom is not None:
                live.append((pid, dom, exe_of(proc, pid)))
        if not live:
            continue
        want = predicted.get(unit)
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
        before = len(findings)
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
        # (the first process: a confined one may start a mount or an X server)
        loose = next((d for _, d, _ in live if d == "unconfined_service_t"), live[0][1])
        if loose in free:
            findings.append(
                {
                    "kind": "UNCONFINED",
                    "unit": unit,
                    "predicted": want,
                    "domain": loose,
                }
            )
        if len(findings) == before and loose not in UNCONFINED:
            held.append(unit.removesuffix(".service") + " (permissive)" * (loose in only_logs))
    kernel, unreadable = kernel_programs(proc)
    return findings + kernel + containers(proc), unreadable, held


def kernel_programs(proc):
    """Processes in kernel_t that run a program. A kernel thread has none:
    its /proc/<pid>/exe does not exist. ([finding], the number of those
    whose exe this may not read)"""
    found, unreadable = [], 0
    for name in sorted((n for n in os.listdir(proc) if n.isdigit()), key=int):
        if domain_of(proc, name) != "kernel_t":
            continue
        try:
            exe = os.readlink(os.path.join(proc, name, "exe"))
        except PermissionError:
            unreadable += 1
            continue
        except OSError:
            continue
        found.append({"kind": "KERNEL", "pid": int(name), "domain": "kernel_t", "exe": exe})
    return found, unreadable


def containers(proc):
    """A finding for each container whose processes run in spc_t, by the name
    of its cgroup (docker-<id>.scope, libpod-<id>.scope/..., docker/<id>,
    <service>/libpod-payload-<id>: Quadlet; lxc.payload.<name>/...)"""
    names = {}
    for pid in sorted((n for n in os.listdir(proc) if n.isdigit()), key=int):
        if domain_of(proc, pid) == "spc_t":
            m = re.search(
                r"([\w-]*[0-9a-f]{12})[0-9a-f]{52}\b|(lxc\.payload\.[^/\n]+)",
                read_below(proc, f"{pid}/cgroup") or "",
            )
            names[m[1] or m[2] if m else f"{pid} ({exe_of(proc, pid)})"] = None
    return [{"kind": "CONTAINER", "name": n, "domain": "spc_t"} for n in names]


def booleans(root):
    """Findings for the booleans that are not as the system declares them"""
    found = []
    try:
        with open(os.path.join(root, "run/current-system/selinux/policy/booleans")) as f:
            declared = dict(x.strip().split("=", 1) for x in f if "=" in x)
        for name, want in sorted(declared.items()):
            with open(os.path.join(root, "sys/fs/selinux/booleans", name)) as f:
                if f.read()[:1] != want:
                    found.append({"kind": "BOOLEAN", "name": name, "configured": want})
    except OSError:
        pass  # no SELinux, or a policy without this module's list
    return found


def line(f):
    if f["kind"] == "MISMATCH":
        return (
            f"MISMATCH {f['unit']}: predicted {f['predicted']}, runs as {f['domain']} ({f['exe']})"
        )
    if f["kind"] == "KERNEL":
        return (
            f"KERNEL {f['pid']}: {f['exe']} was started before the policy was loaded, and nothing"
            " confines it. Reboot; if it is here again, please report it"
        )
    if f["kind"] == "CONTAINER":
        return (
            f"CONTAINER {f['name']} in spc_t, which nothing confines: --privileged, label=disable,"
            " a runtime whose SELinux support is off (containerd, CRI-O) or missing (LXC), or made"
            " before SELinux was on (then make it anew)"
        )
    if f["kind"] == "BOOLEAN":
        now, then = ("on", "off") if f["configured"] == "0" else ("off", "on")
        return f"BOOLEAN {f['name']}: {now} until the next boot, configured {then}"
    raise ValueError(f["kind"])


EPILOG = """\
lines:
  MISMATCH <unit>        runs in another domain than the build predicted
  KERNEL <pid>           a program in the kernel's domain: nothing confines it
  CONTAINER <name>       a container that nothing confines
  BOOLEAN <name>         changed at run time, until the next boot
  STATE, OUTSIDE <unit>  what the build found about it

examples:
  sudo selinux-audit          check every running service
  sudo selinux-audit --json   the findings as a JSON list

exit status:
  0  confined as the build predicted
  1  a MISMATCH or KERNEL line, or this could not be checked (run it with sudo);
     files are not labelled yet, or the mode is not the configured one;
     something was refused since the date of /var/lib/selinux/denials-seen, if
     there is such a file (touch it once you have looked)
  2  a wrong option
"""


def main():
    ap = argparse.ArgumentParser(
        prog="selinux-audit",
        description="Compare the domains services run in with the build-time prediction.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("--json", action="store_true", help="print a JSON list of the findings")
    ap.add_argument("--root", default="/", help=argparse.SUPPRESS)
    ap.add_argument("--why", default="selinux-why", help=argparse.SUPPRESS)
    ap.add_argument("--report", default=None, help=f"the prediction (default: {REPORT})")
    args = ap.parse_args()

    report = args.report or os.path.join(args.root, REPORT.lstrip("/"))
    findings, unreadable, held = audit(args.root, report)
    findings += booleans(args.root)
    labelled = label_state(args.root) == LABELLED
    if args.json:
        json.dump(findings, sys.stdout, indent=1)
        sys.stdout.write("\n")
    else:
        print(status(args.root))
        built = hints(os.path.join(os.path.dirname(report), "report.txt"))
        for f in findings:
            if f["kind"] not in NORMAL:
                print(shown(line(f)))
        if held:
            now = (
                ""
                if read_below(args.root, "sys/fs/selinux/enforce") == "1"
                else " once it enforces"
            )
            print(
                f"Confined{now}, each to what Fedora's policy gives it ({len(held)}): "
                + shown(", ".join(held))
            )
        free = dict.fromkeys(f["unit"] for f in findings if f["kind"] in NORMAL)
        if free:
            runs = {f["unit"] for f in findings if f.get("domain") == "container_runtime_t"}
            names = ", ".join(
                u.removesuffix(".service") + " (but its containers)" * (u in runs) for u in free
            )
            print(f"{FREE} ({len(free)}): {shown(names)}")
        for unit in free:
            for hint in built.get(unit, []):
                print(hint)
        for text in built.get("", []):
            print(text)
        if any(f["kind"] == "MISMATCH" for f in findings):
            print(
                "MISMATCH: not confined as intended. sudo selinux-relabel-store, then restart the"
                " service; if it stays, please report it",
                file=sys.stderr,
            )
    if unreadable:
        # as root, only the policy (or a security module) refuses the read
        why = (
            "the policy denies root reading /proc/<pid>/exe (selinux-why shows the denial)"
            if os.geteuid() == 0
            else "run it with sudo"
        )
        print(
            f"selinux-audit: cannot read the program of {unreadable} processes in kernel_t:"
            " the KERNEL check and the look at what speaks against enforcing were left out;"
            f" {why}",
            file=sys.stderr,
        )
    enforce = read_below(args.root, "sys/fs/selinux/enforce")
    sys.stdout.flush()
    if not args.json and not unreadable and enforce == "0":
        kinds = [f["kind"] for f in findings] + [x.split()[0] for x in built.get("", [])]
        print(before_enforcing(args.root, kinds, args.why), end="")
    try:
        since = os.stat(os.path.join(args.root, SEEN)).st_mtime
    except OSError:
        since = None  # nobody asked to be told
    new = []
    if not unreadable and enforce == "1" and not (args.json and since is None):
        # (silence would pass for "nothing was refused")
        new = denied(args.root, args.why, since)
        for x in new:
            print(f"To look at: {x}", file=sys.stderr if args.json else sys.stdout)
    # (and when the system does not run in the mode it declares: for monitoring)
    wrong = unreadable or any(f["kind"] in ("MISMATCH", "KERNEL") for f in findings)
    wrong = wrong or not labelled or not as_declared(args.root)
    return 1 if wrong or (new and since is not None) else 0


if __name__ == "__main__":
    sys.exit(main())
