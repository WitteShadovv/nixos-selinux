#!/usr/bin/env python3
"""What a policy update changes for machines, as markdown (the weekly
policy-update pull request):

  policy-diff OLD NEW

OLD and NEW are built policy packages (packages.<system>.policy: etc/selinux/
<name>/ and the booleans file). Reported:

- first, and never cut, because they decide whether a service is confined:
  the policy modules added and removed, the programs that get a domain or lose
  it (their label is an entrypoint's, *_exec_t, or no longer is), and the
  domains that become permissive or unconfined, or no longer are (with
  setools; it says when they were not compared);
- the file-context specs added, removed and changed, and so what the next
  switch or boot relabels: the directories tools/relabel.py --since walks
  (selinux_lib.changed_roots(), the function it uses, so that this says what
  machines will do), and the changes it leaves to a full pass (touch
  /var/lib/selinux/autorelabel) because they can match too much;
- the booleans added and removed, and those whose default changed;
- the types added and removed (the same).

The other lists are cut at --max items each, so that the text fits a pull
request.
"""

import argparse
import glob
import os
import sys

# the shared helpers (selinux_lib.py, next to this file); no bytecode cache,
# which would be written into the tool's store path
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import selinux_lib  # noqa: E402


def policy_root(package):
    """etc/selinux/<name> of a policy package (the only policy it has)"""
    roots = glob.glob(os.path.join(package, "etc", "selinux", "*", "contexts", "files"))
    if len(roots) != 1:
        sys.exit(f"{package}: expected one etc/selinux/<name>/contexts/files, found {len(roots)}")
    if not os.path.isfile(os.path.join(roots[0], "file_contexts")):
        sys.exit(f"policy-diff: no {roots[0]}/file_contexts")
    return os.path.dirname(os.path.dirname(roots[0]))


def read_booleans(package):
    """{name: default} from the package's booleans file (name=0|1 lines)"""
    out = {}
    try:
        with open(os.path.join(package, "booleans")) as f:
            for line in f:
                name, sep, value = line.strip().partition("=")
                if sep:
                    out[name] = value
    except OSError as e:
        sys.exit(f"policy-diff: cannot read the booleans: {e}")
    return out


def read_types(root):
    """(types, permissive domains, unconfined domains) of the compiled policy,
    three sets of names; None without setools"""
    try:
        import setools
    except ImportError:
        return None  # skip-ok: None: report() says that the types are not compared
    policies = sorted(glob.glob(os.path.join(root, "policy", "policy.*")))
    if not policies:
        return None
    policy = setools.SELinuxPolicy(policies[-1])
    types = list(policy.types())
    return (
        {str(t) for t in types},
        {str(t) for t in types if t.ispermissive},
        {
            str(t)
            for a in policy.typeattributes()
            if str(a) == "unconfined_domain_type"
            for t in a.expand()
        },
    )


def read_modules(package):
    """the names of the policy modules in the package's module store; None
    when it has no store"""
    stores = glob.glob(os.path.join(package, "var/lib/selinux/*/active/modules"))
    if not stores:
        return None
    return {os.path.basename(d) for s in stores for d in glob.glob(os.path.join(s, "*", "*"))}


def spec_changes(old, new):
    """[(file, regex, file type, old context, new context)] of the specs that
    differ (None for a side that does not have it), sorted by regex"""
    out = []
    for name in ("file_contexts", "file_contexts.homedirs", "file_contexts.local"):
        a, b = (
            selinux_lib.parse_specs(old.get(name, "")),
            selinux_lib.parse_specs(new.get(name, "")),
        )
        for key in set(a) | set(b):
            if a.get(key) != b.get(key):
                out.append((name, key[0], key[1], a.get(key), b.get(key)))
    out.sort(key=lambda c: (c[1], c[2], c[0]))
    return out


def sub_changes(old, new):
    """(added, removed) aliases [(alias, original)] of the .subs files"""

    def subs(c):
        return set(
            selinux_lib.parse_subs(
                c.get("file_contexts.subs", "") + "\n" + c.get("file_contexts.subs_dist", "")
            )
        )

    a, b = subs(old), subs(new)
    return sorted(b - a), sorted(a - b)


def is_program(ctx):
    """whether a file with this context starts a domain, by its type's name"""
    return (selinux_lib.ctx_type(ctx) or "").endswith("_exec_t")


def confinement(changes, old_modules, new_modules, old_types, new_types):
    """what decides whether a service is confined, as markdown lines: before
    the long lists, where it would be overlooked, and never cut"""
    out = []

    def say(title, names):
        if names:
            out.extend([f"{title}: " + ", ".join(code(n) for n in sorted(names)), ""])

    if old_modules is not None and new_modules is not None:
        say(
            "**Modules removed** (what only they confined is unconfined)", old_modules - new_modules
        )
        say("Modules added", new_modules - old_modules)
    lost = [c for c in changes if is_program(c[3]) and not is_program(c[4])]
    got = [c for c in changes if is_program(c[4])]
    for title, specs in (
        ("**Programs that lose their domain** (unconfined, unless their path only moved)", lost),
        ("Programs that get a domain, or another one (confined by it from now on)", got),
    ):
        if specs:
            out.extend([f"{title}:", "", *bullets([spec_line(c) for c in specs], len(specs)), ""])
    if old_types is not None and new_types is not None:
        (ot, op, ou), (nt, np, nu) = old_types, new_types
        say("**No longer confined** (permissive: refused nothing, only logged)", (np - op) & ot)
        say("**No longer confined** (unconfined: allowed nearly everything)", (nu - ou) & ot)
        say("New domains that are permissive for now", np - ot)
        say("No longer permissive (enforced from now on)", (op - np) & nt)
        say("No longer unconfined (confined from now on)", (ou - nu) & nt)
    return out


def code(s):
    """s as inline code (a backtick in it would end the span early)"""
    tick = "``" if "`" in s else "`"
    return f"{tick}{s}{tick}" if s else "`(none)`"


def bullets(items, limit):
    """markdown list lines, cut at limit"""
    lines = [f"- {x}" for x in items[:limit]]
    if len(items) > limit:
        lines.append(f"- ... and {len(items) - limit} more")
    return lines


def spec_line(change):
    name, regex, ftype, a, b = change
    where = f"{code(regex)}" + (f" {code(ftype)}" if ftype else "")
    if name != "file_contexts":
        where += f" ({name})"
    if a is None:
        return f"{where}: {code(b)}"
    if b is None:
        return f"{where}: was {code(a)}"
    return f"{where}: {code(a)} -> {code(b)}"


def report(old_pkg, new_pkg, limit=50):
    """the markdown text"""
    old_root, new_root = policy_root(old_pkg), policy_root(new_pkg)
    old = selinux_lib.read_contexts(os.path.join(old_root, "contexts", "files"))
    new = selinux_lib.read_contexts(os.path.join(new_root, "contexts", "files"))
    changes = spec_changes(old, new)
    ot, nt = read_types(old_root), read_types(new_root)
    out = ["### What changes on machines", ""]
    out += confinement(changes, read_modules(old_pkg), read_modules(new_pkg), ot, nt)

    added = [c for c in changes if c[3] is None]
    removed = [c for c in changes if c[4] is None]
    changed = [c for c in changes if c[3] is not None and c[4] is not None]
    subs_added, subs_removed = sub_changes(old, new)
    roots, broad = selinux_lib.changed_roots(old, new)
    out.append(
        f"**File contexts**: {len(added)} specs added, {len(removed)} removed, "
        f"{len(changed)} changed. {len(subs_added)} aliases added, {len(subs_removed)} removed."
    )
    out.append("")
    if roots:
        out.append(
            "The next switch or boot relabels those of these directories that a machine has"
            f" (tools/relabel.py --since, but more than {selinux_lib.MAX_ROOTS} are left to"
            " a full pass):"
        )
        out.append("")
        out += bullets([code(r) for r in roots], limit)
        out.append("")
    if broad:
        out.append(
            "**Too broad to relabel at a switch**: these changes can match below a whole"
            " tree, so machines apply them only with a full pass (`touch"
            " /var/lib/selinux/autorelabel` and a reboot, and the shells of root and wheel"
            " say so until then):"
        )
        out.append("")
        out += bullets([code(b) for b in dict.fromkeys(broad)], limit)
        out.append("")
    if not roots and not broad:
        out.append("Nothing to relabel.")
        out.append("")
    for title, items in (("Added", added), ("Removed", removed), ("Changed", changed)):
        if items:
            out.append(f"<details><summary>{title} specs ({len(items)})</summary>")
            out.append("")
            out += bullets([spec_line(c) for c in items], limit)
            out.append("")
            out.append("</details>")
            out.append("")
    for title, items in (("Added", subs_added), ("Removed", subs_removed)):
        if items:
            out.append(f"{title} aliases (file_contexts.subs):")
            out.append("")
            out += bullets([f"{code(a)} = {code(o)}" for a, o in items], limit)
            out.append("")

    ob, nb = read_booleans(old_pkg), read_booleans(new_pkg)
    b_added = sorted(set(nb) - set(ob))
    b_removed = sorted(set(ob) - set(nb))
    b_default = sorted(n for n in set(ob) & set(nb) if ob[n] != nb[n])
    out.append(
        f"**Booleans**: {len(b_added)} added, {len(b_removed)} removed,"
        f" {len(b_default)} with a new default."
    )
    out.append("")
    if b_added:
        out.append("Added (default):")
        out.append("")
        out += bullets([f"{code(n)} = {nb[n]}" for n in b_added], limit)
        out.append("")
    if b_removed:
        out.append("Removed:")
        out.append("")
        out += bullets([code(n) for n in b_removed], limit)
        out.append("")
    if b_default:
        out.append("New default:")
        out.append("")
        out += bullets([f"{code(n)}: {ob[n]} -> {nb[n]}" for n in b_default], limit)
        out.append("")

    if ot is None or nt is None:
        out += [
            "**Types**, and which domains are refused nothing: not compared (needs setools,"
            " and a compiled policy in both packages).",
            "",
        ]
    else:
        ot, nt = ot[0], nt[0]
        t_added, t_removed = sorted(nt - ot), sorted(ot - nt)
        out.append(f"**Types**: {len(t_added)} added, {len(t_removed)} removed.")
        out.append("")
        if t_added:
            out.append("Added: " + ", ".join(code(t) for t in t_added[:limit]))
            if len(t_added) > limit:
                out[-1] += f" and {len(t_added) - limit} more"
            out.append("")
        if t_removed:
            out.append("Removed: " + ", ".join(code(t) for t in t_removed[:limit]))
            if len(t_removed) > limit:
                out[-1] += f" and {len(t_removed) - limit} more"
            out.append("")
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser(prog="policy-diff", description=__doc__.split("\n\n")[0])
    ap.add_argument("old", help="the policy package before the update")
    ap.add_argument("new", help="the policy package after it")
    ap.add_argument("--max", type=int, default=50, help="items per list (default 50)")
    args = ap.parse_args()
    print(report(args.old, args.new, args.max))
    return 0


if __name__ == "__main__":
    sys.exit(main())
