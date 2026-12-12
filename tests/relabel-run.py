"""The one-off relabel's bookkeeping (tools/relabel.py), with a fake setfiles:
python3 -I tests/relabel-run.py tools/relabel.py   (just test-applier)

- a pass that dies in the middle of its walk counts as an attempt
- after ATTEMPTS passes that failed it gives up, and says so
- after ATTEMPTS passes that never finished it gives up without walking
- a pass that went through: the record, the copy of the contexts, the report
  (with the cgroup's memory, read through descriptors)"""

import json
import os
import shutil
import subprocess
import sys
import tempfile

relabel_py = os.path.abspath(sys.argv[1])
true = shutil.which("true")

with tempfile.TemporaryDirectory() as tmp:
    tree = os.path.join(tmp, "tree")
    os.makedirs(os.path.join(tree, "a", "b"))
    fc_dir = os.path.join(tmp, "contexts")
    os.makedirs(fc_dir)
    fc = os.path.join(fc_dir, "file_contexts")
    with open(fc, "w") as f:
        f.write("/.*\tsystem_u:object_r:default_t:s0\n")
    # setfiles as the environment says: go through, fail, or kill the pass
    fake = os.path.join(tmp, "setfiles")
    with open(fake, "w") as f:
        f.write(
            "#!/bin/sh\n"
            'case "$FAKE" in\n'
            "  fail) echo 'Error obtaining file context handle' >&2; exit 1 ;;\n"
            # only ever the relabel itself (never what runs the test)
            "  kill) grep -q relabel.py /proc/$PPID/cmdline && kill -9 $PPID; exit 1 ;;\n"
            "esac\n"
            "exit 0\n"
        )
    os.chmod(fake, 0o755)
    mountinfo = f"2 1 8:1 / /sysroot{tree} rw,relatime shared:1 - ext4 /dev/x rw\n"
    stat = os.path.join(tmp, "memory.stat")
    with open(stat, "w") as f:
        f.write("anon 1048576\nfile 2097152\nslab 3145728\nshmem 0\n")

    def run(state, mode, fds=False):
        cmd = [sys.executable, "-I", relabel_py, "--file-contexts", fc, "--setfiles", fake]
        cmd += ["--lsattr", true, "--chattr", true, "--state", state]
        kw = {}
        if fds:
            fd = os.open(stat, os.O_RDONLY)
            cmd += ["--memory-stat-fd", str(fd)]
            kw["pass_fds"] = (fd,)
        r = subprocess.run(
            cmd,
            input=mountinfo,
            capture_output=True,
            text=True,
            env={"FAKE": mode, "PATH": os.environ["PATH"]},
            **kw,
        )
        return r

    def has(state, name):
        return os.path.exists(os.path.join(state, name))

    def read(state, name):
        with open(os.path.join(state, name)) as f:
            return f.read()

    # dies in the middle: counted, not done
    state = os.path.join(tmp, "s1")
    r = run(state, "kill")
    assert r.returncode == -9, (r.returncode, r.stdout, r.stderr)
    assert read(state, ".relabel-attempts").strip() == "1"
    assert not has(state, ".relabelled")
    # then goes through: done, the copy of the contexts, the report
    r = run(state, "ok", fds=True)
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert has(state, ".relabelled") and not has(state, ".relabel-attempts")
    assert read(state, "applied/file_contexts") == read(fc_dir, "file_contexts")
    rep = json.loads(read(state, "relabel-report.json"))
    assert rep["went_through"] and rep["attempt"] == 2 and rep["runs"] >= 1, rep
    assert rep["walks"] == {tree: rep["runs"]}, rep
    assert rep["cgroup_memory"] == {"anon": 1 << 20, "file": 2 << 20, "slab": 3 << 20}, rep
    assert "cgroup anon=1 MiB file=2 MiB slab=3 MiB" in r.stdout, r.stdout
    print("ok   a pass that dies counts; one that goes through records, reports memory")

    # fails three times: gives up, says so, counts as done
    state = os.path.join(tmp, "s2")
    for i in range(1, 4):
        r = run(state, "fail")
        if i < 3:
            assert r.returncode == 1 and not has(state, ".relabelled"), (i, r.stderr)
    assert r.returncode == 0, r.stderr
    assert has(state, ".relabelled") and has(state, "relabel-gave-up"), os.listdir(state)
    assert "not trying again" in r.stderr, r.stderr
    print("ok   after three failed passes it gives up, and says so")

    # never finishes (the boot dies every time): gives up without walking
    state = os.path.join(tmp, "s3")
    for _ in range(3):
        assert run(state, "kill").returncode == -9
    r = run(state, "kill")  # would kill the pass again if it walked
    assert r.returncode == 0, (r.returncode, r.stderr)
    assert has(state, ".relabelled") and has(state, "relabel-gave-up")
    # a full pass asked for later goes through and clears it
    os.unlink(os.path.join(state, ".relabelled"))
    assert run(state, "ok").returncode == 0
    assert not has(state, "relabel-gave-up")
    print("ok   after three passes that never finished it gives up without walking")
print("OK")
