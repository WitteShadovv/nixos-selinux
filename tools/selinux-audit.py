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
      domain for a service it has no policy for: UNCONFINED in --json) or have
      a program in initrc_t, that of a script (INITRC). That is normal. After
      it the build's hints, if it had any: what would confine one of them.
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
      a container that nothing confines: --privileged, label=disable, or made
      before SELinux was on, which stays so until it is made anew.
  BOOLEAN <name>: on, configured off
      changed at run time (setsebool), until the next boot.

  STATE, OUTSIDE <unit>: what the build said about it

With no other finding, and all files labelled, it says that every service runs
in the domain the build predicted.

Exit status 1 also when not all files have their labels (the first line says
why: the relabel gave up, or is still to be done), and when the system is
configured to enforce and does not.

While the system is permissive, it ends with what to look at before it
enforces: the labels, the findings above but INITRC, UNCONFINED and CONTAINER, and the
denials of all boots on record (selinux-why --all --json) that are neither a
permissive domain's, nor fixed since, nor known to be harmless. With none of
them it says so, and never that enforcing is safe: what has not run was not
denied, and dontaudit rules hide some denials. While it enforces, it names
those denials alone. This changes neither the exit status nor --json.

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

REPORT = "/run/current-system/selinux/domains/report.json"
CGROUP = "/sys/fs/cgroup/system.slice"
LABELLED = "files labelled"
# Domains that mean "not confined"; the same set as tools/predict-domains.py.
FREE = "Not confined, as without SELinux; normal for what Fedora has no policy for"
NORMAL = {"INITRC", "UNCONFINED"}  # findings that are nothing to act on
UNCONFINED = {"unconfined_service_t", "initrc_t", "init_t", "unconfined_t", "kernel_t"}


def read_report(path):
    """{unit: predicted domain}; empty when there is no report."""
    try:
        with open(path) as f:
            report = json.load(f)
    except FileNotFoundError:
        print(f"selinux-audit: no prediction at {path}", file=sys.stderr)
        return {}
    return {unit: r.get("domain") for unit, r in report.items() if isinstance(r, dict)}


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


def read(root, path):
    try:
        with open(os.path.join(root, path), errors="surrogateescape") as f:
            return f.read().strip()
    except OSError:
        return None


def as_declared(root):
    """Whether the system enforces if it says so (no SELinux at all: it does not)"""
    declared = read(root, "run/current-system/selinux/mode")
    return declared != "enforcing" or read(root, "sys/fs/selinux/enforce") == "1"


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


def denied(root, why):
    """What to look at of the denials on record, or why that is not known"""
    # (an old log on disk knows nothing of now)
    auditd = os.path.exists(os.path.join(root, "run/audit/auditd.pid"))
    off = ["auditd does not run: sudo journalctl -k -b | sudo selinux-why -"]
    return ([] if auditd else off) + on_record(why)


def on_record(why):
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
    ]
    if not found:
        return []
    last = max(d.get("last") or 0 for d in found)
    at = time.strftime(", the last at %Y-%m-%d %H:%M", time.localtime(last)) if last else ""
    domains = ", ".join(sorted({d["source"] or "?" for d in found}))
    return [f"{len(found)} kind(s) of denials ({shown(domains)}){at}: sudo selinux-why --all"]


def before_enforcing(root, kinds, why):
    """The answer to "may this system enforce?", as far as there is one"""
    todo = [] if label_state(root) == LABELLED else [label_state(root)]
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
    mode = {"1": "enforcing", "0": "permissive"}.get(read(root, "sys/fs/selinux/enforce"), "off")
    revision, _, dirty = (read(root, "run/current-system/selinux/revision") or "unknown").partition(
        "-"
    )
    configured = read(root, "run/current-system/selinux/mode") or "unknown"
    running = len(units(os.path.join(root, CGROUP.lstrip("/"))))
    text = (
        f"SELinux: {mode} (configured: {configured}),"
        f" NixOS {read(root, 'run/current-system/nixos-version') or 'unknown'},"
        f" nixos-selinux {revision[:12]}{dirty and '-' + dirty},"
        f" {running} services running, {label_state(root)}"
    )
    domains = (read(root, "run/current-system/selinux/permissive-domains") or "").split()
    if domains:
        text += "\nPermissive in enforcing mode too (security.selinux.permissiveDomains): "
    return text + ", ".join(domains)


def units(cgroot):
    """{unit: [pid, ...]} for every service below cgroot, nested slices
    included. A unit's processes are those of its cgroup and of every cgroup
    below it (a unit may delegate sub-cgroups)."""
    found = {}
    for dirpath, dirnames, _ in os.walk(cgroot):
        dirnames.sort()
        name = os.path.basename(dirpath)
        if not name.endswith(".service"):
            continue
        pids = []
        for sub, subdirs, _ in os.walk(dirpath):
            subdirs.sort()
            try:
                with open(os.path.join(sub, "cgroup.procs")) as f:
                    pids += [int(p) for p in f.read().split()]
            except OSError:
                pass  # the cgroup went away meanwhile
        # walk no further below a service: its sub-cgroups are its own
        dirnames.clear()
        if pids:
            found[name] = sorted(pids)
    return found


def domain_of(proc, pid):
    """The type of a process's context, or None if it is gone."""
    try:
        with open(os.path.join(proc, str(pid), "attr", "current")) as f:
            ctx = f.read().strip("\0\n ")
    except OSError:
        return None
    parts = ctx.split(":")
    return parts[2] if len(parts) >= 3 else ctx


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
    read)"""
    proc = os.path.join(root, "proc")
    predicted = read_report(report_path)
    findings = []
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
        if any(dom == "unconfined_service_t" for _, dom, _ in live):
            findings.append(
                {
                    "kind": "UNCONFINED",
                    "unit": unit,
                    "predicted": want,
                    "domain": "unconfined_service_t",
                }
            )
    kernel, unreadable = kernel_programs(proc)
    return findings + kernel + containers(proc), unreadable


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
    <service>/libpod-payload-<id>: Quadlet)"""
    names = {}
    for pid in sorted((n for n in os.listdir(proc) if n.isdigit()), key=int):
        if domain_of(proc, pid) == "spc_t":
            m = re.search(r"([\w-]*[0-9a-f]{12})[0-9a-f]{52}\b", read(proc, f"{pid}/cgroup") or "")
            names[m[1] if m else f"{pid} ({exe_of(proc, pid)})"] = None
    return [{"kind": "CONTAINER", "name": n, "domain": "spc_t"} for n in names]


def shown(s):
    """s with every character a terminal acts on or cannot show (a control or
    format character, a byte that is not UTF-8) as \\xNN: a program's name is
    chosen by whoever made it."""
    return "".join(
        c
        if c.isprintable()
        else "".join(f"\\x{b:02x}" for b in c.encode("utf-8", "surrogateescape"))
        for c in s
    )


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
            " or made before SELinux was on (then make it anew)"
        )
    if f["kind"] == "BOOLEAN":
        now, then = ("on", "off") if f["configured"] == "0" else ("off", "on")
        return f"BOOLEAN {f['name']}: {now} until the next boot, configured {then}"
    raise ValueError(f["kind"])


def main():
    ap = argparse.ArgumentParser(
        description="Compare the domains services run in with the build-time prediction."
    )
    ap.add_argument("--json", action="store_true", help="print a JSON list of the findings")
    ap.add_argument("--root", default="/", help="read /proc, /sys and the report below this")
    ap.add_argument("--why", default="selinux-why", help="the program selinux-why")
    ap.add_argument("--report", default=None, help=f"the prediction (default: {REPORT})")
    args = ap.parse_args()

    report = args.report or os.path.join(args.root, REPORT.lstrip("/"))
    findings, unreadable = audit(args.root, report)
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
        free = dict.fromkeys(f["unit"] for f in findings if f["kind"] in NORMAL)
        if free:
            names = ", ".join(u.removesuffix(".service") for u in free)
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
    elif not args.json and labelled and not built.get(""):
        if all(f["kind"] in NORMAL for f in findings):
            other = "other " if findings else ""
            print(f"Every {other}service is confined as the build predicted.")
    enforce = read(args.root, "sys/fs/selinux/enforce")
    sys.stdout.flush()
    if not args.json and not unreadable and enforce == "0":
        kinds = [f["kind"] for f in findings] + [x.split()[0] for x in built.get("", [])]
        print(before_enforcing(args.root, kinds, args.why), end="")
    elif not args.json and not unreadable and enforce == "1":
        # (silence would pass for "nothing was refused")
        for x in denied(args.root, args.why):
            print(f"To look at: {x}")
    # (and when the system does not run in the mode it declares: for monitoring)
    wrong = unreadable or any(f["kind"] in ("MISMATCH", "KERNEL") for f in findings)
    return 1 if wrong or not labelled or not as_declared(args.root) else 0


if __name__ == "__main__":
    sys.exit(main())
