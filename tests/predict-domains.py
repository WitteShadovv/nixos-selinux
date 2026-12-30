"""tools/predict-domains.py with a fake policy, fake labels and a units
directory: which units it finds (instances of templates, drop-ins), the
domain it predicts for each, the warnings, and which of them fail the build:
python3 -I tests/predict-domains.py tools/predict-domains.py   (just test-applier)"""

import contextlib
import importlib.util
import io
import os
import shutil
import sys
import tempfile

spec = importlib.util.spec_from_file_location("predict_domains", sys.argv[1])
pd = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pd)


def check(name, ok, detail=""):
    if not ok:
        print(f"FAIL {name}\n{detail}")
        sys.exit(1)
    print(f"ok   {name}")


class FakePolicy(pd.Policy):
    """trans: {(source, exec type): new domain}; everything is allowed but
    `denied`: {(source, target, class, perm)}"""

    def __init__(self, trans, denied=()):
        self.trans = {}
        self.daemon_entry = {}
        for (s, t), new in trans.items():
            self.trans.setdefault(s, {})[t] = new
            if s in ("init_t", "initrc_t"):
                self.daemon_entry.setdefault(t, set()).add(new)
        self.denied = set(denied)

    def allowed(self, source, target, tclass, perm):
        return (source, target, tclass, perm) not in self.denied


class Type:
    """A type of setools' policy: its name, its attributes, and no aliases."""

    def __init__(self, name, *attributes):
        self.name, self.attrs = name, attributes

    def __str__(self):
        return self.name

    def attributes(self):
        return self.attrs


class Types:
    lookup_type = {
        "a_t": Type("a_t", "domain"),
        "b_t": Type("b_t", "domain", "daemon"),
        "x_t": Type("x_t", "exec_type"),
    }.__getitem__


# the index of the allow rules: a rule may name the types or attributes of them
indexed = pd.Policy.__new__(pd.Policy)
indexed.p, indexed._names = Types(), {}
indexed.rules = {
    ("file", "a_t", "x_t"): [{"read"}, {"execute", "open"}],
    ("file", "daemon", "exec_type"): [{"execute"}],
    ("process", "domain", "b_t"): [{"transition"}],
}
for question, want in {
    ("a_t", "x_t", "file", "execute"): True,
    ("a_t", "x_t", "file", "entrypoint"): False,
    ("b_t", "x_t", "file", "execute"): True,
    ("b_t", "x_t", "file", "read"): False,
    ("a_t", "b_t", "process", "transition"): True,
    ("b_t", "a_t", "process", "transition"): False,
    ("a_t", "b_t", "file", "transition"): False,
}.items():
    assert indexed.allowed(*question) is want, question


class FakeLabels:
    def __init__(self, types, default="bin_t"):
        self.types = types
        self.default = default

    def type_of(self, path):
        return self.types.get(path, self.default)


POLICY = FakePolicy(
    {
        ("init_t", "ad_exec_t"): "ad_t",
        ("init_t", "bd_exec_t"): "bd_t",
        ("initrc_t", "cd_exec_t"): "cd_t",  # upstream starts cd_t only from a script
        ("initrc_t", "ad_exec_t"): "ad_t",
        ("init_t", "getty_exec_t"): "getty_t",
        ("init_t", "shell_exec_t"): "initrc_t",
    },
    denied={("init_t", "bd_t", "process", "transition")},
)

with tempfile.TemporaryDirectory() as top:
    S = os.path.join(top, "store")
    pd.STORE = S
    units = os.path.join(top, "units")
    os.makedirs(units)

    def prog(name):
        p = os.path.join(S, f"0000-{name}", "bin", name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write("ELF")
        os.chmod(p, 0o755)
        return p

    def unit(name, text):
        p = os.path.join(units, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(text)
        return p

    ad, bd, cd, agetty, other = (prog(n) for n in ("ad", "bd", "cd", "agetty", "other"))
    labels = FakeLabels({ad: "ad_exec_t", bd: "bd_exec_t", cd: "cd_exec_t", agetty: "getty_exec_t"})
    unit("a.service", f"[Service]\nExecStart={ad} --foreground\n")
    unit("b.service", f"[Service]\nExecStart=-{bd}\n")
    unit("c.service", f"[Service]\nExecStart={cd}\n")
    # as utils.escapeSystemdExecArgs writes it, and a prefix within the quotes
    unit("q.service", f'[Service]\nExecStart="{ad}" "--foreground"\n')
    unit("r.service", f'[Service]\nExecStart="-{ad}"\n')
    # with | a shell starts the program, and alone it is the program
    unit("s.service", f"[Service]\nExecStart=|{cd}\n")
    unit("v.service", f'[Service]\nExecStart="-|{other}" x\n')
    unit("x.service", "[Service]\nExecStart=|\n")
    shutil.copy(other, os.path.join(os.path.dirname(ad), "sh"))
    unit("u.service", f"[Service]\nExecStart={S}/0000-missing/bin/x\n")
    # scripts that name two programs, by the words in the unit's PATH=
    tunnel, zload = prog("tunnel"), prog("zload")
    labels.types |= {tunnel: "ad_exec_t", zload: "cd_exec_t"}
    for name, words in (
        ("e", "zload x\ntunnel up\n"),
        ("f", "tunnel up\nzload x\n"),
        ("g", "zload x\ntunnel up\nzload y\n"),
    ):
        script = prog(name)
        labels.types[script] = "shell_exec_t"
        with open(script, "w") as f:
            f.write("#!/bin/sh\n" + words)
        path = ":".join(map(os.path.dirname, (tunnel, zload)))
        unit(f"{name}.service", f'[Service]\nEnvironment="PATH={path}"\nExecStart={script}\n')
    unit("ignored.service", f"[Service]\nExecStart={cd}\n")
    # a continued line: joined, with the comments in between left out
    unit(
        "n.service", f"[Service]\nExecStart=\\\n# x\n  {ad} \\\n --foreground\nExecStartPre={ad}\n"
    )
    # drop-ins: the last ExecStart= wins, an empty one resets
    unit("d.service", f"[Service]\nExecStart={other}\n")
    unit("d.service.d/10-x.conf", f"[Service]\nExecStart=\nExecStart={ad}\n")
    # a program named without a path, found where systemd searches
    unit("p.service", "[Service]\nExecStart=ad\n")
    # templates: DefaultInstance= through a .wants link, a timer's Unit=,
    # specifiers, and an alias (autovt@ to getty@)
    unit("getty@.service", f"[Service]\nExecStart={agetty} %I\n[Install]\nDefaultInstance=tty1\n")
    os.makedirs(os.path.join(units, "multi-user.target.wants"))
    os.symlink("../getty@.service", os.path.join(units, "multi-user.target.wants/getty@.service"))
    os.symlink("getty@.service", os.path.join(units, "autovt@.service"))
    unit("t.timer", "[Timer]\nUnit=job@%N.service\n")
    unit("job@.service", "[Service]\nExecStart=/nix/store/none/%i\n")
    unit("w.service", "[Unit]\nWants=autovt@tty2.service\n[Service]\nExecStart=ad\n")
    unit("masked.service", "")
    os.unlink(os.path.join(units, "masked.service"))
    os.symlink("/dev/null", os.path.join(units, "masked.service"))
    unit("masked.service.d/x.conf", f"[Service]\nExecStart={cd}\n")
    # a login unit: the domain its SELinux user gets from init_t
    unit("l.service", f"[Service]\nExecStart={other}\n")
    contexts = os.path.join(top, "contexts", "users")
    os.makedirs(contexts)
    with open(os.path.join(contexts, "user_u"), "w") as f:
        f.write("system_r:init_t user_r:user_t\n")

    pd.SEARCH[:] = [os.path.dirname(ad)]
    results, warnings, suggestions = pd.predict(
        POLICY,
        labels,
        units,
        ignore=["ignored.service"],
        login_units={"l.service": "user_u"},
        user_contexts=contexts,
    )
    dom = {n: r["domain"] for n, r in results.items()}
    check(
        "the services found: plain, instances of templates, not masked ones",
        sorted(dom)
        == sorted(
            [
                "a.service",
                "b.service",
                "c.service",
                "d.service",
                "e.service",
                "f.service",
                "g.service",
                "getty@tty1.service",
                "getty@tty2.service",
                "ignored.service",
                "job@t.service",
                "l.service",
                "n.service",
                "p.service",
                "u.service",
                "w.service",
                "q.service",
                "r.service",
                "s.service",
                "v.service",
                "x.service",
            ]
        ),
        repr(sorted(dom)),
    )
    check(
        "domains: by the type transition of the program's type",
        dom["a.service"] == "ad_t" and dom["getty@tty1.service"] == "getty_t",
        repr(dom),
    )
    check(
        "a line continued with a backslash",
        results["n.service"]["program"] == ad and dom["n.service"] == "ad_t",
        repr(results["n.service"]),
    )
    check(
        "a program in quotes, or with any of systemd's prefixes",
        [results[f"{u}.service"]["program"] for u in "bqrsv"] == [bd, ad, ad, cd, other],
        repr({u: results[f"{u}.service"]["program"] for u in "bqrsv"}),
    )
    check(
        "the prefix |: from the domain of the shell that starts it",
        [dom[f"{u}.service"] for u in "csvx"] == ["init_t", "cd_t", "initrc_t", "initrc_t"],
        repr({u: dom[f"{u}.service"] for u in "csvx"}),
    )
    check(
        "a script's domain: the last one it starts, whatever the store paths sort like",
        [dom[f"{u}.service"] for u in "efg"] == ["ad_t", "cd_t", "cd_t"],
        repr([results[f"{u}.service"] for u in "efg"]),
    )
    check("a drop-in's ExecStart= wins", results["d.service"]["program"] == ad)
    check("a program without a path: looked up in the search path", dom["p.service"] == "ad_t")
    check(
        "an alias of a template: its instance as the template's",
        dom["getty@tty2.service"] == "getty_t",
    )
    check(
        "a login unit: the domain of its SELinux user, whatever it runs",
        dom["l.service"] == "user_t" and results["l.service"]["login"] == "user_u",
        repr(results["l.service"]),
    )
    kinds = sorted(w.split(":", 1)[0] for w in warnings)
    check(
        "warnings: a refused transition, a daemon never confined, a program not there",
        kinds
        == [
            "DENIED b.service",
            "UNCONFINED c.service",
            "UNRESOLVED job@t.service",
            "UNRESOLVED u.service",
        ],
        "\n".join(warnings),
    )
    check(
        "the warnings that fail: UNCONFINED and DENIED (FAILS), not UNRESOLVED",
        sorted(w.split(":", 1)[0] for w in pd.problems(warnings))
        == ["DENIED b.service", "UNCONFINED c.service"],
    )
    check(
        "every kind of warning is in FAILS",
        all(k in pd.FAILS for k in (w.split()[0] for w in warnings)),
    )

    # main(): the files next to the report, and --fail
    out = os.path.join(top, "out")
    os.makedirs(out)
    pd.Policy = lambda _path: POLICY
    pd.Labels = lambda _manifest, _default: labels
    for fail in (False, True):
        pd.SEARCH[:] = []
        sys.argv = ["predict-domains", "--policy=p", "--manifest=m", "--default-type=bin_t"]
        sys.argv += [f"--units={units}", f"--search={os.path.dirname(ad)}"]
        sys.argv += [f"--report={out}/report.txt", f"--json={out}/report.json"]
        sys.argv += ["--ignore=ignored.service"] + (["--fail"] if fail else [])
        err, so = io.StringIO(), io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(so):
            status = pd.main()
        with open(os.path.join(out, "problems")) as f:
            problems = f.read()
        with open(os.path.join(out, "unconfined")) as f:
            unconfined = f.read()
        if not fail:
            check("without --fail: exit 0", status == 0, err.getvalue())
            continue
        check(
            "--fail: exit 1, naming each failing warning and what to do",
            status == 1
            and "DENIED b.service" in err.getvalue()
            and "UNRESOLVED" not in err.getvalue()
            and "selinux: 2 service(s) would not run as the upstream policy intends."
            in err.getvalue()
            and "security.selinux.checks.ignoreUnits" in err.getvalue(),
            err.getvalue(),
        )
        check(
            "problems: the failing warnings, one a line",
            problems.splitlines() == pd.problems(warnings),
            problems,
        )
        check(
            "unconfined: the services in unconfined_service_t or initrc_t",
            [line.split()[0] for line in unconfined.splitlines()] == ["v.service", "x.service"],
            unconfined,
        )
        check(
            "the build log says how many run unconfined, and where",
            "selinux: 2 service(s) run unconfined (unconfined_service_t, initrc_t):"
            f" {out}/unconfined" in so.getvalue(),
            so.getvalue(),
        )
print("OK")
