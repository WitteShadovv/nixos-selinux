"""The labelling decision of tools/compute-labels.py, with a fake store and a
dict for the file contexts:
python3 -I tests/compute-labels.py tools/compute-labels.py   (just test-applier)"""

import importlib.util
import os
import stat
import sys
import tempfile

spec = importlib.util.spec_from_file_location("compute_labels", sys.argv[1])
cl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cl)

CTX = "system_u:object_r:{}:s0"
DEFAULT = CTX.format("bin_t")


def check(name, ok, detail=""):
    if not ok:
        print(f"FAIL {name}\n{detail}")
        sys.exit(1)
    print(f"ok   {name}")


class Fake:
    """file contexts as {fhs path: type} for regular files; None elsewhere"""

    def __init__(self, types):
        self.types = types
        self.asked = []

    def lookup(self, path, mode):
        self.asked.append(path)
        t = self.types.get(path)
        return CTX.format(t) if t and stat.S_ISREG(mode) else None


# -- the FHS path of a store file --------------------------------------------------

cases = {
    ("", True, False): "/usr",
    ("", False, True): "/usr/bin/nix-store-file",
    ("", False, False): "/usr/share/nix-store-file",
    ("/bin/sshd", True, False): "/usr/bin/sshd",
    ("/etc/ssh/sshd_config", True, False): "/etc/ssh/sshd_config",
    ("/etc/init.d/foo", True, False): "/usr/share/etc/init.d/foo",
    ("/etc/rc.d/rc3.d/S10foo", True, False): "/usr/share/etc/rc.d/rc3.d/S10foo",
    ("/etc/init.dx", True, False): "/etc/init.dx",
    ("/share/systemd/user/a.service", True, False): "/usr/lib/systemd/user/a.service",
    ("/foo@.service", True, False): "/usr/lib/systemd/user/foo@.service",
    ("/default.target", True, False): "/usr/lib/systemd/user/default.target",
    ("/a/foo.service", True, False): "/usr/a/foo.service",
    ("/foo.service.d", True, False): "/usr/foo.service.d",
    ("/lib/x.so", True, False): "/usr/lib/x.so",
}
got = {k: cl.fhs_path(*k) for k in cases}
check("fhs_path: a little /usr; /etc, init scripts, user units", got == cases, repr(got))

with tempfile.TemporaryDirectory() as top:
    S = os.path.join(top, "store")
    cl.STORE = S

    def put(rel, text="", mode=0o644):
        p = os.path.join(S, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(text)
        os.chmod(p, mode)
        return p

    sshd = put("a-openssh-9.8/bin/sshd", "ELF", 0o755)
    os.makedirs(os.path.join(S, "a-openssh-9.8/share/doc"))
    conf = put("b-sshd_config", "Port 22\n")
    unit = put("c-unit-sshd.service/sshd.service", "[Service]\n")
    # a package whose bin/ links into another one (symlinkJoin)
    os.makedirs(os.path.join(S, "d-env/bin"))
    os.symlink(sshd, os.path.join(S, "d-env/bin/sshd"))
    launcher = put(
        "e-wrapped/bin/sshd", f'#!/bin/sh\nexport A=1\n# x\nexec -a sshd {sshd} "$@"\n', 0o755
    )
    generic = put("f-wrapped/bin/passwd", "#!/bin/bash\nexec /run/wrappers/bin/passwd\n", 0o755)
    real_passwd = put("g-shadow-4/bin/passwd", "ELF", 0o755)
    weird = put("h-x/lib/systemd/system/a\nb.service", "")

    fake = Fake(
        {
            "/usr/bin/sshd": "sshd_exec_t",
            "/usr/bin/passwd": "passwd_exec_t",
            "/etc/ssh/sshd_config": "etc_t",
            "/usr/lib/systemd/system/sshd.service": "systemd_unit_file_t",
            "/usr/lib/systemd/system/a\nb.service": "systemd_unit_file_t",
        }
    )
    equiv = cl.Equivalences(
        [
            (conf, "/etc/ssh/sshd_config"),
            (os.path.join(S, "c-unit-sshd.service"), "/usr/lib/systemd/system"),
            (os.path.join(S, "d-env/bin/sshd"), "/usr/bin/sshd"),
        ]
    )
    keep = {"sshd_exec_t", "passwd_exec_t", "systemd_unit_file_t"}
    lab = cl.Labeller(
        fake, equiv, keep, "bin_t", wrappers={"/run/wrappers/bin/passwd": real_passwd}
    )

    def label(path):
        top_ = cl.top_of(path)
        tst = os.lstat(top_)
        return lab.label(
            top_, stat.S_ISDIR(tst.st_mode), bool(tst.st_mode & 0o111), path, os.lstat(path)
        )

    check(
        "a program where upstream has one: its type",
        label(sshd) == (CTX.format("sshd_exec_t"), False, None),
        repr(label(sshd)),
    )
    check(
        "a directory: the default, without a lookup",
        label(os.path.join(S, "a-openssh-9.8/share/doc")) == (DEFAULT, False, None)
        and "/usr/share/doc" not in fake.asked,
    )
    check(
        "an equivalence: a single-file store path as its FHS path; a type not kept folds",
        label(conf) == (DEFAULT, False, None),
        repr(label(conf)),
    )
    check(
        "an equivalence of a directory: the files below it",
        label(unit)[0] == CTX.format("systemd_unit_file_t"),
        repr(label(unit)),
    )
    check(
        "an equivalence through a symbolic link holds for what it resolves to",
        equiv.lookup(cl.top_of(sshd), sshd) == "/usr/bin/sshd",
    )
    check(
        "a launcher of a program of the same type: plain content",
        label(launcher) == (DEFAULT, False, "launcher"),
        repr(label(launcher)),
    )
    check(
        "a launcher through a setuid wrapper to a program of the same type: plain",
        label(generic) == (DEFAULT, False, "launcher"),
        repr(label(generic)),
    )
    check(
        "no file contexts entry: the default, marked",
        label(put("i-x/opt/y")) == (DEFAULT, True, None),
    )
    check(
        "a name that cannot be a manifest line: the default",
        label(weird) == (DEFAULT, False, "unsafe"),
        repr(label(weird)),
    )
    check(
        "launcher_target: only variables, then one exec",
        cl.launcher_target(launcher, os.lstat(launcher)) == sshd
        and cl.launcher_target(sshd, os.lstat(sshd)) is None
        and cl.launcher_target(
            put("j/bin/two", "#!/bin/sh\necho hi\nexec /bin/x\n", 0o755),
            os.lstat(os.path.join(S, "j/bin/two")),
        )
        is None,
    )

    # -- the scripts units run -----------------------------------------------------
    script = put("k-start", "#!/nix/store/x-bash/bin/bash\nexec nginx\n", 0o755)
    units = os.path.join(top, "units")
    os.makedirs(units)
    for line in (
        script,
        f"{script} --flag",
        f"-+{script}",
        f"|{script}",
        f'"{script}" "--flag"',
        f'"-{script}"',
        f"@'{script}' argv0",
    ):
        with open(os.path.join(units, "k.service"), "w") as f:
            f.write(f"[Service]\nExecStart = {line}\n")
        got = cl.unit_start_scripts(units, "/usr/bin/bash")
        check(
            f"a unit's script: ExecStart={line.replace(script, 'SCRIPT')}",
            got == [(script, "/usr/bin/bash")],
            line,
        )
    with open(os.path.join(units, "k.service"), "w") as f:
        f.write(f"[Service]\nExecStart={sshd} {script}\nExecStart=\n")
    check("an argument is no unit script", cl.unit_start_scripts(units, "/usr/bin/bash") == [])

    faithful = cl.Labeller(fake, equiv, keep, "bin_t", mode="faithful")
    tconf = os.lstat(conf)
    check(
        "faithful mode: upstream's type for every entry",
        faithful.decide(conf, False, False, conf, tconf.st_mode)[0] == CTX.format("etc_t"),
    )

print("OK")
