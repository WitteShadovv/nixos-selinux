"""What tools/policy-diff.py reports for small fake policy packages:
python3 -I tests/policy-diff.py tools/policy-diff.py   (just test-applier)"""

import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import types

spec = importlib.util.spec_from_file_location("policy_diff", sys.argv[1])
policy_diff = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy_diff)

CTX = "system_u:object_r:{}:s0"


def package(top, name, files, booleans):
    """a fake policy package: etc/selinux/targeted/contexts/files/<files>
    and the booleans file"""
    d = os.path.join(top, name)
    fc = os.path.join(d, "etc", "selinux", "targeted", "contexts", "files")
    os.makedirs(fc)
    for f, text in files.items():
        with open(os.path.join(fc, f), "w") as out:
            out.write(text)
    with open(os.path.join(d, "booleans"), "w") as out:
        out.write("".join(f"{k}={v}\n" for k, v in booleans.items()))
    return d


def check(name, got, want=(), unwanted=()):
    missing = [w for w in want if w not in got]
    present = [u for u in unwanted if u in got]
    if missing or present:
        print(f"FAIL {name}:\n{got}\n  missing {missing}\n  unexpected {present}")
        sys.exit(1)
    print(f"ok   {name}")


OLD_FC = f"""# a comment
/etc/foo(/.*)?\t\t{CTX.format("foo_conf_t")}
/run/bar(/.*)?\t\t{CTX.format("bar_var_run_t")}
/usr/libexec/gone\t--\t{CTX.format("gone_exec_t")}
/opt/thing(/.*)?\t\t{CTX.format("thing_t")}
"""
NEW_FC = f"""/etc/foo(/.*)?\t\t{CTX.format("foo_conf_t")}
/run/bar(/.*)?\t\t{CTX.format("bar_runtime_t")}
/usr/libexec/new-daemon\t--\t{CTX.format("new_exec_t")}
/var/lib/[^/]+/cache(/.*)?\t\t{CTX.format("cache_t")}
/opt/thing(/.*)?\t\t{CTX.format("thing_t")}
"""
SUBS = "/var/run /run\n"

with tempfile.TemporaryDirectory() as top:
    old = package(
        top,
        "old",
        {"file_contexts": OLD_FC, "file_contexts.subs_dist": SUBS},
        {"kept": 0, "flipped": 0, "dropped": 1},
    )
    new = package(
        top,
        "new",
        {"file_contexts": NEW_FC, "file_contexts.subs_dist": SUBS},
        {"kept": 0, "flipped": 1, "fresh": 1},
    )
    got = policy_diff.report(old, new)
    check(
        "spec counts",
        got,
        ["**File contexts**: 2 specs added, 1 removed, 1 changed. 0 aliases added, 0 removed."],
    )
    # relabel.changed_roots: the changed spec's directory and its alias, the
    # added and removed programs; /var/lib is too broad, /etc/foo unchanged
    check(
        "relabelled directories",
        got,
        [
            "- `/run/bar`",
            "- `/var/run/bar`",
            "- `/usr/libexec/gone`",
            "- `/usr/libexec/new-daemon`",
        ],
        ["- `/etc/foo`", "- `/opt/thing`"],
    )
    check(
        "too broad",
        got,
        [
            "**Too broad to relabel at a switch**",
            "touch /var/lib/selinux/autorelabel",
            "- `/var/lib/[^/]+/cache(/.*)?`",
        ],
    )
    check(
        "spec lines",
        got,
        [
            "- `/usr/libexec/new-daemon` `--`: `system_u:object_r:new_exec_t:s0`",
            "- `/usr/libexec/gone` `--`: was `system_u:object_r:gone_exec_t:s0`",
            "- `/run/bar(/.*)?`: `system_u:object_r:bar_var_run_t:s0`"
            " -> `system_u:object_r:bar_runtime_t:s0`",
        ],
    )
    check(
        "booleans",
        got,
        [
            "**Booleans**: 1 added, 1 removed, 1 with a new default.",
            "- `fresh` = 1",
            "- `dropped`",
            "- `flipped`: 0 -> 1",
        ],
        ["`kept`"],
    )
    # no compiled policy in a fake package, no setools: said
    check(
        "types not compared",
        got,
        ["**Types**, and which domains are refused nothing: not compared"],
    )
    # a file that every policy package has is missing: no "0 added", exit status 1
    for gone in ("booleans", "etc/selinux/targeted/contexts/files/file_contexts"):
        path = os.path.join(new, gone)
        os.rename(path, path + ".away")
        r = subprocess.run(
            [sys.executable, "-I", sys.argv[1], old, new], capture_output=True, text=True
        )
        os.rename(path + ".away", path)
        assert r.returncode == 1 and r.stdout == "" and gone in r.stderr, (gone, r)
        assert "Traceback" not in r.stderr, r.stderr
    print("ok   a package without a file every policy has: said, exits 1")

    # what decides whether a service is confined comes first, and is not cut
    first = policy_diff.report(old, new, limit=0).split("**File contexts**")[0]
    check(
        "programs that lose or get a domain: first, never cut",
        first,
        [
            "**Programs that lose their domain** (unconfined, unless their path only moved):\n\n"
            "- `/usr/libexec/gone` `--`: was `system_u:object_r:gone_exec_t:s0`\n",
            "Programs that get a domain, or another one (confined by it from now on):\n\n"
            "- `/usr/libexec/new-daemon` `--`: `system_u:object_r:new_exec_t:s0`\n",
        ],
        ["bar_runtime_t", "more", "Modules"],
    )

    def modules(package, *names):
        for m in names:
            d = "var/lib/selinux/targeted/active/modules/100"
            os.makedirs(os.path.join(package, d, m))

    modules(old, "leaves", "stays")
    check(
        "modules of one side only: not compared",
        policy_diff.report(old, new),
        unwanted=["Modules"],
    )
    modules(new, "comes", "stays")
    check(
        "modules",
        policy_diff.report(old, new, limit=0).split("**File contexts**")[0],
        ["**Modules removed** (what only they confined is unconfined): `leaves`\n"]
        + ["Modules added: `comes`\n"],
        ["`stays`"],
    )

    # with setools (a fake one: a policy file has a type a line, and what it
    # is) and a compiled policy on both sides
    class FakeType(str):
        ispermissive = False

    class FakePolicy:
        def __init__(self, path):
            self.all, self.unconfined = [], []
            with open(path) as f:
                for line in f:
                    name, *what = line.split()
                    t = FakeType(name)
                    t.ispermissive = "permissive" in what
                    self.all.append(t)
                    self.unconfined += [t] if "unconfined" in what else []

        def types(self):
            return self.all

        def typeattributes(self):
            unconfined, every = self.unconfined, self.all

            class Attribute(str):
                def expand(self):
                    return unconfined if self == "unconfined_domain_type" else every

            return [Attribute("domain"), Attribute("unconfined_domain_type")]

    sys.modules["setools"] = types.SimpleNamespace(SELinuxPolicy=FakePolicy)
    for package_dir, text in (
        (old, "a_t\nb_t permissive\nc_t unconfined\nd_t\nold_t permissive\nsame_t permissive\n"),
        (new, "a_t permissive\nb_t\nc_t\nd_t unconfined\nnew_t permissive\nsame_t permissive\n"),
    ):
        os.makedirs(os.path.join(package_dir, "etc/selinux/targeted/policy"))
        with open(os.path.join(package_dir, "etc/selinux/targeted/policy/policy.33"), "w") as f:
            f.write(text)
    got = policy_diff.report(old, new, limit=0)
    check(
        "domains that are confined no more, or from now on",
        got.split("**File contexts**")[0],
        [
            "**No longer confined** (permissive: refused nothing, only logged): `a_t`\n",
            "**No longer confined** (unconfined: allowed nearly everything): `d_t`\n",
            "New domains that are permissive for now: `new_t`\n",
            "No longer permissive (enforced from now on): `b_t`\n",
            "No longer unconfined (confined from now on): `c_t`\n",
        ],
        ["old_t", "same_t"],
    )
    check("types", got, ["**Types**: 1 added, 1 removed."])

    # the lists of types: the newest version of the policy is the one read
    policy = {p: os.path.join(p, "etc", "selinux", "targeted", "policy") for p in (old, new)}
    for pkg, names in ((old, "kept_t\ngone_t\nalso_gone_t\n"), (new, "kept_t\nnew_t\n")):
        with open(os.path.join(policy[pkg], "policy.30"), "w") as f:
            f.write("old_version_t\n")
        with open(os.path.join(policy[pkg], "policy.33"), "w") as f:
            f.write(names)
    got = policy_diff.report(old, new)
    check(
        "types added and removed",
        got,
        ["**Types**: 1 added, 2 removed.", "Added: `new_t`", "Removed: `also_gone_t`, `gone_t`"],
        ["kept_t", "old_version_t"],
    )
    got = policy_diff.report(old, new, limit=1)
    check("types cut at the limit", got, ["Removed: `also_gone_t` and 1 more"])
    check("the same types", policy_diff.report(new, new), ["**Types**: 0 added, 0 removed."])
    # a policy on one side only: no type summary
    os.rename(policy[old], policy[old] + "-away")
    check(
        "types: a policy on one side only",
        policy_diff.report(old, new),
        ["**Types**, and which domains are refused nothing: not compared"],
        ["**Types**:"],
    )
    # (the checks below are of packages without a compiled policy)
    shutil.rmtree(policy[old] + "-away")
    shutil.rmtree(policy[new])
    del sys.modules["setools"]

    got = policy_diff.report(old, new, limit=1)
    check("lists cut at the limit", got, ["- ... and 1 more"])

    got = policy_diff.report(old, old)
    check(
        "the same policy",
        got,
        [
            "0 specs added, 0 removed, 0 changed",
            "Nothing to relabel.",
            "0 added, 0 removed, 0 with",
        ],
        ["Too broad", "<details>", "confine", "Modules", "Programs"],
    )

    # a changed alias: both of its paths
    alias = package(
        top,
        "alias",
        {"file_contexts": OLD_FC, "file_contexts.subs_dist": SUBS + "/srv/www /var/www\n"},
        {"kept": 0, "flipped": 0, "dropped": 1},
    )
    got = policy_diff.report(old, alias)
    check(
        "an added alias",
        got,
        ["1 aliases added", "- `/srv/www` = `/var/www`", "- `/srv/www`\n"],
        ["Too broad", "- `/var/www`\n"],
    )
