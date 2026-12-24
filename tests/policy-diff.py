"""What tools/policy-diff.py reports for small fake policy packages:
python3 -I tests/policy-diff.py tools/policy-diff.py   (just test-applier)"""

import importlib.util
import os
import shutil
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
        ["**File contexts**: 2 specs added, 1 removed, 1 changed; 0 aliases added, 0 removed."],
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
    # no compiled policy in a fake package: no type summary, and no failure
    check("no types without a policy", got, unwanted=["**Types**"])

    # with setools (a fake one: the policy file lists its types) and a
    # compiled policy on both sides: the types added and removed
    class FakePolicy:
        def __init__(self, path):
            with open(path) as f:
                self.names = f.read().split()

        def types(self):
            return self.names

    sys.modules["setools"] = types.SimpleNamespace(SELinuxPolicy=FakePolicy)
    policy = {p: os.path.join(p, "etc", "selinux", "targeted", "policy") for p in (old, new)}
    for pkg, names in ((old, "kept_t gone_t also_gone_t"), (new, "kept_t new_t")):
        os.makedirs(policy[pkg])
        # (the newest version is the one read)
        with open(os.path.join(policy[pkg], "policy.30"), "w") as f:
            f.write("old_version_t\n")
        with open(os.path.join(policy[pkg], "policy.33"), "w") as f:
            f.write(names + "\n")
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
    check("types: a policy on one side only", policy_diff.report(old, new), unwanted=["**Types**"])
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
        ["Too broad", "<details>"],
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
