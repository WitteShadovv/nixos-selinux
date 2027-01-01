#!/usr/bin/env python3
"""Write docs/tested-services.md from the repository's own sources.

Inputs:
  * tests/lab.py: the services whose domain a VM test checks on a running
    system (the DAEMONS table, the other unit -> domain tables, and
    wait_unit_context("<unit>", "<domain>") calls), by the function they are in;
  * .github/workflows/ci.yml: the VM tests CI runs, and for which nixpkgs;
  * the service matrix's domain report (report.json of
    `nix build .#checks.x86_64-linux.service-matrix`): the domain the build
    predicts for every unit of about 200 service modules, none of them booted;
  * what the built policy says of its domains: the members of the attribute
    unconfined_domain_type (`seinfo -a unconfined_domain_type -x`) and the
    permissive domains (`seinfo --permissive`);
  * docs/recipes.md: the anchors the "common fix" column links to.

Usage, from the repository's root:

  nix build .#checks.x86_64-linux.service-matrix -o matrix
  nix build .#packages.x86_64-linux.policy -o policy
  pol=$(echo policy/etc/selinux/targeted/policy/policy.*)
  nix shell nixpkgs#setools -c sh -c "seinfo -a unconfined_domain_type -x $pol > unconfined.txt;
      seinfo --permissive $pol > permissive.txt"
  python3 -I docs/gen-tested-services.py matrix/report.json unconfined.txt \\
      permissive.txt > docs/tested-services.md

The page names the commit it was made from. Rerun it after a change to any
of the inputs.

  python3 -I docs/gen-tested-services.py --check

builds nothing. It fails if the page lacks a service that a VM test checks, or
if another page repeats its numbers wrongly (`just lint` runs it).
"""

import ast
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Which VM tests (flake checks) run each function of tests/lab.py
# (tests/lib.nix: DESKTOP and PART pick the suite; lab.py: SUITES).
ENFORCING = ["enforcing", "enforcing-trust-everything", "etc-overlay"]
SUITE_TESTS = {
    "<module>": ENFORCING,  # DAEMONS, wherever it is used
    "exercise_again": ENFORCING,
    "checks_core": [*ENFORCING, "latest-kernel"],
    "checks_switches": ENFORCING,
    "checks_boots": ENFORCING,
    # nixos_init_checks runs etc_overlay_immutable_checks
    "etc_overlay_immutable_checks": ["etc-overlay-immutable", "nixos-init"],
    "desktop_checks": ["desktop", "desktop-staff", "desktop-plasma", "desktop-xfce"],
    "image_checks": ["image-store", "image-store-verity"],
    "package_module_checks": ["package-modules"],
    "service_checks": ["services"],
    "service_path_checks": ["service-paths"],
    # (upgrade-rollback, which CI runs as part of nixos-enter)
    "upgrade_state": ["nixos-enter"],
}
# Units of DAEMONS that only mkEnforcing's systems have (tests/lib.nix:
# mkEnforcingPart); image_checks checks only the DAEMONS its system has.
ENFORCING_ONLY = {"haproxy.service", "rabbitmq.service", "mysql.service"}
IMAGE_TESTS = {"image-store", "image-store-verity"}

# One line on each VM test (flake.nix, checks; tests/lib.nix).
TEST_LEGEND = {
    "enforcing": "a server system: daemons, logins, switches and rollback, reboots",
    "enforcing-trust-everything": 'the same with `store.trust = "everything"` and Nix'
    " for confined logins",
    "etc-overlay": "the same on NixOS' mutable `/etc` overlay",
    "latest-kernel": "the daemons and logins of `enforcing` on the newest kernel in nixpkgs",
    "etc-overlay-immutable": "an immutable `/etc` overlay with userborn, systemd-networkd"
    " and systemd-resolved",
    "nixos-init": "nixos-init in place of the activation script, on that overlay",
    "nixos-enter": "work in another installation, and an upgrade from the previous release",
    "image-store": "an image built by `image.repart`, the store an erofs partition",
    "image-store-verity": "the same, the store a dm-verity `/usr`",
    "desktop": "GNOME on Wayland with GDM",
    "desktop-staff": "GNOME with a confined (`staff_u`) login",
    "desktop-plasma": "KDE Plasma 6 with SDDM",
    "desktop-xfce": "Xfce on X11 with LightDM",
    "package-modules": "services confined by Fedora's per-package policy modules",
    "services": "mail, LDAP, Samba, NFS, NUT and other daemons whose directories NixOS names"
    " differently",
    "service-paths": "services that need a file, a socket or a port that Fedora has elsewhere",
}

# Known issues and the usual fix, by domain: from docs/status.md, "Known gaps"
# and docs/recipes.md. (known issue, situation, Nix line, recipe anchor); each
# anchor is checked against recipes.md.
FIXES = {
    "httpd_t": (
        "",
        "a backend or an unusual port is refused",
        "`booleans.httpd_can_network_connect = true;`, `ports = [ ... ];`",
        "web-server-and-reverse-proxy",
    ),
    "postgresql_t": (
        "",
        "data directory elsewhere",
        '`pathAliases."/data/pg" = "/var/lib/postgresql";`',
        "data-in-another-place",
    ),
    "mysqld_t": (
        "io_uring is refused. InnoDB runs without native AIO ([known gaps](status.md#known-gaps))",
        "data directory elsewhere",
        '`pathAliases."<dir>" = "/var/lib/mysql";`',
        "data-in-another-place",
    ),
    "sshd_t": (
        "",
        "host keys outside `/etc/ssh` stop sshd",
        '`pathAliases."/persist/etc/ssh" = "/etc/ssh";`',
        "ssh-keys-in-another-place",
    ),
    "rsync_t": (
        "",
        "backups miss files",
        "`booleans.rsync_export_all_ro = true;`",
        "backups-with-rsync",
    ),
    "container_runtime_t": (
        "",
        "host volumes are refused inside the container",
        "add `:Z` or `:z` to the volume",
        "container-volumes",
    ),
}
# What else to know of a domain.
LOGIN = "starts logins in `unconfined_t`, as on Fedora: taking it over is close to unconfined"
DOMAIN_NOTES = {
    "nix_daemon_t": "unconfined on purpose: a domain of this project's own, so that"
    " confined logins can be let in to the daemon alone. Builds run confined, in `nix_build_t`",
    "sshd_t": LOGIN,
    "xdm_t": LOGIN,
}
# Units docs/status.md names as unconfined on purpose (Known gaps), and others.
UNIT_NOTES = {
    "nix-daemon.service": "its unit enters `nix_daemon_t` by `SELinuxContext=`,"
    " which the prediction does not read",
    "tomcat.service": "on purpose: NixOS lays tomcat out unlike Fedora"
    " ([known gaps](status.md#known-gaps))",
    "libvirt-guests.service": "unconfined as on Fedora ([known gaps](status.md#known-gaps))",
}


def sentences(notes):
    """The notes as sentences, each with a capital."""
    return ". ".join(n[0].upper() + n[1:] for n in notes if n)


def note_for(domain):
    notes = [DOMAIN_NOTES.get(domain, "")]
    fix = FIXES.get(domain)
    if fix:
        issue, situation, line, anchor = fix
        if issue:
            notes.append(f"Known issue: {issue}")
        notes.append(f"{situation}: {line} ([recipe](recipes.md#{anchor}))")
    return sentences(notes)


def git(*args):
    return subprocess.run(
        ["git", "-C", ROOT, *args], check=True, capture_output=True, text=True
    ).stdout.strip()


def lab_domains():
    """{unit: {domain: set of functions}} from tests/lab.py."""
    tree = ast.parse(open(os.path.join(ROOT, "tests/lab.py")).read())
    found = {}
    optional = set()

    def add(unit, domain, where):
        unit = unit if "." in unit else unit + ".service"
        found.setdefault(unit, {}).setdefault(domain, set()).add(where)

    def scan(node, where):
        # a dict named `optional`: checked only if the unit runs (desktop_checks)
        for n in ast.walk(node):
            if (
                isinstance(n, ast.Assign)
                and isinstance(n.targets[0], ast.Name)
                and n.targets[0].id == "optional"
                and isinstance(n.value, ast.Dict)
            ):
                for k in n.value.keys:
                    unit = k.value if "." in k.value else k.value + ".service"
                    optional.add(unit)
        for n in ast.walk(node):
            if isinstance(n, ast.Dict):
                for k, v in zip(n.keys, n.values, strict=True):
                    if (
                        isinstance(k, ast.Constant)
                        and isinstance(k.value, str)
                        and isinstance(v, ast.Constant)
                        and isinstance(v.value, str)
                        and re.fullmatch(r"[a-zA-Z0-9_]+_t", v.value)
                        # (a name with a dot in front is a file's)
                        and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9@._-]*", k.value)
                        and not k.value.endswith("_u")  # SELinux users, not units
                    ):
                        add(k.value, v.value, where)
            elif (
                isinstance(n, ast.Call)
                and isinstance(n.func, ast.Name)
                and n.func.id == "wait_unit_context"
                and len(n.args) == 2
                and all(isinstance(a, ast.Constant) for a in n.args)
            ):
                add(n.args[0].value, n.args[1].value, where)

    for top in tree.body:
        if isinstance(top, ast.FunctionDef):
            scan(top, top.name)
        elif isinstance(top, ast.Assign | ast.AnnAssign):
            scan(top, "<module>")
    # DAEMONS is checked wherever it is used
    users = {
        top.name
        for top in tree.body
        if isinstance(top, ast.FunctionDef)
        and any(isinstance(n, ast.Name) and n.id == "DAEMONS" for n in ast.walk(top))
    }
    for doms in found.values():
        for where in doms.values():
            if "<module>" in where:
                where |= users
    return found, optional


def ci_tests():
    """The VM tests of vm-tests-x86_64 and the nixpkgs versions, from ci.yml."""
    text = open(os.path.join(ROOT, ".github/workflows/ci.yml")).read()
    job = text[text.index("  vm-tests-x86_64:") :]
    tests = re.search(r"test: \[([^\]]*)\]", job).group(1)
    nixpkgs = re.search(r"nixpkgs: \[([^\]]*)\]", job).group(1)
    clean = lambda s: [t.strip().strip('"') for t in s.replace("\n", " ").split(",") if t.strip()]  # noqa: E731
    return clean(tests), clean(nixpkgs)


def domains_in(path):
    """The domain names seinfo lists, one per indented line."""
    return set(re.findall(r"^\s+(\w+_t)$", open(path).read(), re.M))


# The pages that repeat numbers of this one: each pattern finds some of TOTALS
TOTALS = (
    r"(?P<checked>\d+) services are checked in VM tests, (?P<confined>\d+) of them in a confining"
    r" domain\. The build predicts the domain of about (?P<units>\d+) units of about"
    r" (?P<modules>\d+) service modules\. About (?P<predicted>\d+) of them land"
)
REPEATED = {
    "README.md": [
        r"\[(?P<checked>\d+) services\]\(docs/tested-services\.md\) in VMs, and"
        r" (?P<confined>\d+) of them"
    ],
    "docs/status.md": [
        r"(?P<checked>\d+) services are checked in VMs, (?P<confined>\d+) of them",
        r"a domain for about (?P<units>\d+) units, and about (?P<predicted>\d+) of them",
    ],
    "docs/why-selinux-on-nixos.md": [
        r"about (?P<predicted>\d+) units predicted confined\. (?P<checked>\d+) services checked"
        r" in VMs, (?P<confined>\d+) of them"
    ],
    "docs/research.md": [r"covers about (?P<modules>\d+) service modules"],
}


def check():
    """The messages about a page that is older than the tests, and about other
    numbers elsewhere (REPEATED)."""

    page = open(os.path.join(ROOT, "docs/tested-services.md")).read()
    rows = page.split("\n## Checked in a VM test\n")[1].split("\n## ")[0]
    listed = dict(re.findall(r"^\| `([^`]+)` \| `(\w+_t)` \|", rows, re.M))
    tested = {unit: next(iter(doms)) for unit, doms in lab_domains()[0].items()}
    wrong = sorted({unit for unit, _ in listed.items() ^ tested.items()})
    if wrong:
        yield (
            "docs/tested-services.md is older than tests/lab.py, make it again (see"
            f" docs/gen-tested-services.py): {', '.join(wrong)}"
        )
    # (a sentence may go over several lines)
    totals = re.search(TOTALS, " ".join(page.split())).groupdict()
    for path, patterns in REPEATED.items():
        text = " ".join(open(os.path.join(ROOT, path)).read().split())
        for pattern in patterns:
            found = re.search(pattern, text)
            if not found:
                yield f"{path}: the sentence with its numbers has changed, adapt REPEATED"
            elif not found.groupdict().items() <= totals.items():
                yield f"{path} has {found.groupdict()}, docs/tested-services.md has {totals}"


def main():
    if sys.argv[1:] == ["--check"]:
        sys.exit("\n".join(check()) or None)
    report = json.load(open(sys.argv[1]))
    # Domains that do not confine: the service runs much as without SELinux.
    attr = domains_in(sys.argv[2])
    assert {"unconfined_service_t", "initrc_t", "unconfined_t"} <= attr, sys.argv[2]
    ours = {d for d in attr if d.startswith("nix_")}
    # init_t and kernel_t are not in the attribute, but are the system's own,
    # broadly allowed domains: a unit that stays in init_t is not confined.
    unconfined = attr | {"init_t", "kernel_t"}
    permissive = domains_in(sys.argv[3])
    assert permissive, sys.argv[3]

    def confined(domain):
        if domain == "unresolved":
            return "unknown"
        if domain in unconfined:
            return "no"
        if domain in permissive:
            return "no (permissive)"
        return "yes"

    recipes = open(os.path.join(ROOT, "docs/recipes.md")).read()
    anchors = {
        re.sub(r"[^a-z0-9 -]", "", h.lower()).replace(" ", "-")
        for h in re.findall(r"^## (.*)$", recipes, re.M)
    }
    for fix in FIXES.values():
        assert fix[3] in anchors, f"docs/recipes.md has no section #{fix[3]}"

    tests, nixpkgs = ci_tests()
    lab, optional = lab_domains()
    vm = {}  # unit -> (domain, [tests])
    for unit, doms in lab.items():
        assert len(doms) == 1, f"tests/lab.py checks {unit} in several domains: {doms}"
        ((domain, where),) = doms.items()
        names = set()
        for w in where:
            if w in SUITE_TESTS:
                names.update(SUITE_TESTS[w])
            elif w != "<module>":
                sys.exit(f"tests/lab.py: {w} checks domains; add it to SUITE_TESTS")
        if unit in ENFORCING_ONLY:
            names -= IMAGE_TESTS
        missing = names - set(tests)
        assert not missing, f"not in ci.yml's vm-tests-x86_64: {sorted(missing)}"
        vm[unit] = (domain, sorted(names))
    used = {n for _, names in vm.values() for n in names}
    assert used <= set(TEST_LEGEND), sorted(used - set(TEST_LEGEND))

    commit = git("rev-parse", "--short", "HEAD")
    date = git("show", "-s", "--format=%cs", "HEAD")
    by_class = {}
    for r in report.values():
        by_class.setdefault(confined(r["domain"]), []).append(r)
    n_conf = len(by_class.get("yes", []))
    n_vm_conf = sum(confined(d) == "yes" for d, _ in vm.values())

    out = []
    w = out.append
    w("# Tested services\n\n")
    w(
        "<!-- Generated by docs/gen-tested-services.py; do not edit by hand. -->\n\n"
        f"Made from commit `{commit}` ({date}) by `docs/gen-tested-services.py`.\n"
        "Which services run in which SELinux domain, whether that domain confines them,\n"
        "and how we know.\n\n"
        f"{len(vm)} services are checked in VM tests, {n_vm_conf} of them in a\n"
        f"confining domain. The build predicts the domain of about {round(len(report), -1)}\n"
        f"units of about 200 service modules. About {round(n_conf, -1)} of them land in a\n"
        "confining domain.\n\n"
        "## Your own system\n\n"
        "Every system built with the module carries this prediction for its own units:\n"
        "`/run/current-system/selinux/domains/report.txt`. On the running system,\n"
        "`ps -eZ` shows the real domains, and `sudo selinux-audit` compares the two.\n"
        "`sudo selinux-why --service <unit>` shows what a service's domain may do.\n\n"
        "## How to read this page\n\n"
        "The service domains are Fedora's. This project's add-on to the policy\n"
        "(`modules/selinux.nix`) lets every domain read the store, lets services change\n"
        "domain despite `NoNewPrivileges=`, and adds domains for Nix.\n\n"
        "Three levels of evidence, strongest first:\n\n"
        "- **VM test**: a NixOS VM test boots the system enforcing, starts the service and\n"
        "  checks the domain it runs in. Each of these tests also fails on any denial it\n"
        "  does not expect, and checks that each service the build predicts to be\n"
        "  confined runs in that domain. CI runs them on x86_64 for nixpkgs\n"
        f"  {' and '.join(nixpkgs)}.\n"
        "- **Predicted**: the build follows each unit's `ExecStart=` through the policy's\n"
        "  rules and the computed labels, and names the domain it would start in. Nothing\n"
        "  is booted. This covers the service matrix (`tests/service-matrix.nix`, built in\n"
        "  CI as check `service-matrix`): about 200 service modules\n"
        "  with their defaults, which start more units than that. A prediction says where\n"
        "  the service starts, not that it works there: the policy may still refuse\n"
        "  something it needs.\n"
        "- **Not listed**: neither tested nor predicted here. Fedora may still have a\n"
        "  domain for it.\n\n"
        "**Confined**, in the tables:\n\n"
        "- **yes**: the policy refuses the service everything it does not list. Confined\n"
        "  does not mean low privilege: some confined system domains may relabel files or\n"
        "  write to disks, by design.\n"
        "- **no**: the domain is unconfined, and the policy allows it almost everything.\n"
        f"  The policy marks about {round(len(attr), -1)} domains so (attribute\n"
        "  `unconfined_domain_type`, listed by `seinfo -a unconfined_domain_type -x`),\n"
        f"  {len(ours)} of them this project's ({', '.join(f'`{d}`' for d in sorted(ours))}).\n"
        "  Some are services of their own, such as cron (`crond_t`), udev (`udev_t`), udisks\n"
        "  (`devicekit_disk_t`) and container runtimes (`container_runtime_t`). Units that\n"
        "  stay in `init_t` or `initrc_t` are not confined either.\n"
        "- **no (permissive)**: Fedora marks the domain permissive: its denials are logged,\n"
        f"  not enforced. About {round(len(permissive), -1)} domains are (`seinfo --permissive`).\n"
        "- **unknown**: the build could not follow the unit's program.\n\n"
        "VM tests:\n\n"
    )
    for name in sorted(used):
        w(f"- `{name}`: {TEST_LEGEND[name]}\n")
    w(
        "- `containers` (no table row): podman and docker containers run in `container_t`\n"
        "  and a libvirt guest without KVM in `svirt_tcg_t`, each with categories of its own\n\n"
    )

    w("## Checked in a VM test\n\n")
    w("| Service | Domain | Confined | VM tests | Notes |\n|---|---|---|---|---|\n")
    for unit in sorted(vm, key=str.lower):
        domain, names = vm[unit]
        note = note_for(domain)
        if unit in optional:
            note = sentences(["checked in the desktops that run it", note])
        tests_ = ", ".join(f"`{n}`" for n in names)
        w(f"| `{unit}` | `{domain}` | {confined(domain)} | {tests_} | {note} |\n")

    def table(units):
        w("| Unit | Predicted domain | Confined | Notes |\n|---|---|---|---|\n")
        for unit in sorted(units, key=str.lower):
            r = report[unit]
            notes = [UNIT_NOTES.get(unit, ""), note_for(r["domain"])]
            if r.get("intended") and r["domain"] not in r["intended"]:
                notes.append("Fedora's policy has " + ", ".join(f"`{d}`" for d in r["intended"]))
            if unit in vm:
                notes.append(f"VM test: runs in `{vm[unit][0]}`")
            if r.get("problems"):
                notes.append("build warns: " + ", ".join(r["problems"]))
            note = sentences(notes)
            w(f"| `{unit}` | `{r['domain']}` | {confined(r['domain'])} | {note} |\n")

    conf = [u for u, r in report.items() if confined(r["domain"]) == "yes"]
    rest = [u for u in report if u not in conf]
    w("\n## Predicted by the build: confined\n\n")
    w(f"{len(conf)} of the service matrix's {len(report)} units.\n\n")
    table(conf)
    w("\n## Predicted by the build: not confined, or unknown\n\n")
    w(
        f"The other {len(rest)} units: one-shot helpers, daemons Fedora has no confining\n"
        "policy for, a few Fedora leaves unconfined on purpose, and those the build could\n"
        "not follow (for example, a program started through a link in `/run`).\n\n"
    )
    table(rest)
    sys.stdout.write("".join(out))


if __name__ == "__main__":
    main()
