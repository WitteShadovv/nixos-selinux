"""The one-off relabel's bookkeeping (tools/relabel.py), with a fake setfiles:
python3 -I tests/relabel-run.py tools/relabel.py   (just test-applier)

- a pass that dies in the middle of its walk counts as an attempt
- after ATTEMPTS passes that failed it gives up, and says so; also when
  part of recording that fails
- after ATTEMPTS passes that never finished it gives up without walking
- a pass that went through: the record, the copy of the contexts, the report
- an immutable file whose name holds bytes that are not UTF-8 is labelled
  with the flag lifted; not one whose name holds a newline, nor one reached
  through a symbolic link (listed in relabel-failures)
- setfiles' messages: a name made to look like the end of one neither fails
  the pass nor names another file; every file it names goes to
  relabel-failures; a run whose own directory cannot be opened has not gone
  through (unless it is gone)
- a garbage attempt counter counts as none
- --since: a setfiles that fails makes it exit 1 and record nothing
- --since: a root or /home made anew before the boot, without a label
- a setfiles that cannot be started (an argument list too long) fails the
  pass; relabel.py does not crash
- a pass that crashes is counted first, and given up after ATTEMPTS (exit
  status 1, the trigger used up)
- a btrfs subvolume that cannot be placed is listed in relabel-failures, the
  pass goes on
- --late (the running system): the file systems the initrd did not mount,
  once after each full pass, and a change of the file contexts in them that
  the initrd's --since could not reach, and one made anew at the same place;
  one that fails is not tried again,
  and root's logins say so (relabel-gave-up); while a pass has given up it
  exits 1 (the unit fails); btrfs subvolumes it cannot place are listed"""

import errno
import itertools
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

# relabel.py that says which directories it would walk, and walks none
PLANNED = """
import importlib.util, sys
del sys.argv[0]
spec = importlib.util.spec_from_file_location("relabel", sys.argv[0])
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
m.execute = lambda args, runs, *a, **k: [print("planned", r[1]) for r in runs] and False
m.main()
"""

# relabel.py whose boot ends in the walk (the power, a disk that hangs)
CUT_OFF = """
import importlib.util, os, sys
del sys.argv[0]
spec = importlib.util.spec_from_file_location("relabel", sys.argv[0])
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
m.execute = lambda *a, **k: os._exit(9)
sys.exit(m.main())
"""

# relabel.py on a file system that has turned read-only (errors=remount-ro)
READ_ONLY = """
import errno, os, runpy, sys
del sys.argv[0]
def utime(*a, **k):
    raise OSError(errno.EROFS, os.strerror(errno.EROFS))
os.utime = utime
runpy.run_path(sys.argv[0], run_name="__main__")
"""

# relabel.py where only the state directory and "lock" have a label; it says at
# its end what it has given one
NO_LABELS = """
import atexit, errno, os, runpy, sys
del sys.argv[0]
given = []
def getxattr(p, *a, **k):
    if os.path.basename(p) not in ("s14", "lock", *given):
        raise OSError(errno.ENODATA, "injected")
    return b"u:r:t:s0"
os.getxattr = getxattr
os.setxattr = lambda p, *a, **k: given.append(os.path.basename(p))
atexit.register(lambda: print("labelled:", *given))
runpy.run_path(sys.argv[0], run_name="__main__")
"""

# relabel.py on a full disk
FULL = """
import os, runpy, sys, types
del sys.argv[0]
os.statvfs = lambda p: types.SimpleNamespace(f_bavail=2, f_frsize=4096, f_fsid=1)
runpy.run_path(sys.argv[0], run_name="__main__")
"""

# relabel.py with the descriptors that a unit gets
FEW_FILES = """
import resource, runpy, sys
del sys.argv[0]
resource.setrlimit(resource.RLIMIT_NOFILE, (256, resource.getrlimit(resource.RLIMIT_NOFILE)[1]))
runpy.run_path(sys.argv[0], run_name="__main__")
"""

RUN = """
import runpy, sys
del sys.argv[0]
runpy.run_path(sys.argv[0], run_name="__main__")
"""

# relabel.py where the label of a mount point is that of the environment
# (path=label ...; a number is the error that reading it gives)
MOUNT_LABELS = """
import os
labels = dict(x.split("=") for x in os.environ["LABELS"].split())
real = os.getxattr
def getxattr(p, *a, **k):
    if p not in labels:
        return real(p, *a, **k)
    if labels[p].isdigit():
        raise OSError(int(labels[p]), "injected")
    return labels[p].encode()
os.getxattr = getxattr
"""

relabel_py = os.path.abspath(sys.argv[1])

with tempfile.TemporaryDirectory() as tmp:
    tree = os.path.join(tmp, "tree")
    os.makedirs(os.path.join(tree, "a", "b"))
    fc_dir = os.path.join(tmp, "contexts")
    os.makedirs(fc_dir)
    fc = os.path.join(fc_dir, "file_contexts")
    with open(fc, "w") as f:
        f.write("/.*\tsystem_u:object_r:default_t:s0\n")
    # setfiles as the environment says: go through, fail, or hang until run()
    # has killed the pass (run() does it: only a process it started itself)
    fake = os.path.join(tmp, "setfiles")
    with open(fake, "w") as f:
        f.write(
            "#!/bin/sh\n"
            'case "$FAKE" in\n'
            "  fail) echo 'Error obtaining file context handle' >&2; exit 255 ;;\n"
            # only ever the relabel itself (never what runs the test)
            '  kill) : > "$STARTED"; exec sleep 5 >&- ;;\n'
            # file contexts it cannot load: the status that single files give, too
            "  contexts) echo 'fc: line 1 has invalid context x' >&2\n"
            "    echo 'fc: Invalid argument' >&2; exit 1 ;;\n"
            # immutable files refuse their label in the walk of the whole tree
            # (the last argument); labelling one alone goes through
            '  odd) for last; do :; done; [ "$last" = "$TREE" ] || exit 0\n'
            "    printf 'Could not set context for %s/odd\\nname:  Operation not permitted\\n'"
            ' "$last" >&2\n'
            "    printf 'Could not set context for %s/bad\\377:  Operation not permitted\\n'"
            ' "$last" >&2\n'
            "    exit 1 ;;\n"
            # one that is append-only as well: refused again, with the status that
            # setfiles -C 3.11 has for a single file
            "  append) for last; do :; done\n"
            '    echo "Could not set context for $TREE/log:  Operation not permitted" >&2\n'
            '    [ "$last" != "$TREE" ]; exit ;;\n'
            # the kernel kills setfiles (out of memory) after a message about one
            # file
            "  oom) echo 'Could not stat /x: No such file or directory' >&2; kill -9 $$ ;;\n"
            "  enospc) echo 'Could not set context for /x:  No space left on device' >&2\n"
            "    exit 1 ;;\n"
            # the file system turned read-only under the walk (errors=remount-ro)
            "  erofs) i=0; while [ $i -lt 300 ]; do i=$((i+1))\n"
            '    echo "Could not set context for /x$i:  Read-only file system" >&2; done\n'
            "    exit 1 ;;\n"
            # the same with libselinux 3.11: no error, a line on stdout
            "  rofs) echo 'Read only filesystem, relabel not possible: /x' ;;\n"
            # names made to look like the end of a message, a directory it
            # cannot read, and a file reached through a symbolic link
            '  names) for last; do :; done; [ "$last" = "$TREE" ] || exit 0\n'
            "    printf 'Could not set context for %s/x:  y\\nfoo:  Operation not supported\\n'"
            ' "$last" >&2\n'
            "    printf 'Could not read directory %s/a/b: Permission denied.\\n' \"$last\" >&2\n"
            "    printf 'Could not set context for %s/link/f:  Operation not permitted\\n'"
            ' "$last" >&2\n'
            "    exit 1 ;;\n"
            # what a user makes: a FUSE mount root may not look into, a file
            # that goes while it walks, a tree deeper than a unit's descriptors
            "  user) for last; do :; done\n"
            "    printf 'Warning no default label for /tmp/\\033[7mx\\n'\n"
            "    printf 'Could not open %s/mnt: Permission denied.\\n' \"$last\" >&2\n"
            "    printf 'Could not open %s/gone: No such file or directory.\\n' \"$last\" >&2\n"
            '    [ "$(ulimit -S -n)" = "$(ulimit -H -n)" ] || exit 255\n'
            # and a path that is too long, whose names look like messages
            "    printf 'Path name too long under %s/a\\nb\\nopen(%s) failed: Not a directory\\n'"
            ' "$last" "$last" >&2\n'
            "    printf 'Could not read %s: Permission denied\\nc/d, skipping.\\n' \"$last\" >&2\n"
            # (its status says that this was about single files, if asked to)
            '    case " $* " in *" -C "*) exit 1 ;; esac; exit 255 ;;\n'
            # the directory to walk cannot be opened (a symbolic link on the
            # way), or is gone
            '  eloop|gone) for last; do :; done; [ "$last" = "$TREE" ] || exit 0\n'
            '    [ "$FAKE" = eloop ] && why="Too many levels of symbolic links"\n'
            '    [ "$FAKE" = gone ] && why="No such file or directory"\n'
            '    printf \'open(%s) failed: %s\\n\' "$last" "$why" >&2; exit 255 ;;\n'
            "esac\n"
            "exit 0\n"
        )
    os.chmod(fake, 0o755)
    mountinfo = f"2 1 8:1 / /sysroot{tree} rw,relatime shared:1 - ext4 /dev/x rw\n"

    # relabel.py where every file is immutable (the flag cannot be set
    # without privileges), and the flags it sets logged, with the file
    chattr_log = os.path.join(tmp, "chattr.log")
    flagged = os.path.join(tmp, "flagged.py")
    with open(flagged, "w") as f:
        f.write(
            "import importlib.util, os, sys\n"
            "spec = importlib.util.spec_from_file_location('relabel', sys.argv.pop(1))\n"
            "relabel = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(relabel)\n"
            "lib = relabel.selinux_lib\n"
            "lib.get_flags_fd = lambda fd: lib.FS_IMMUTABLE_FL\n"
            "def set_flags_fd(fd, flags):\n"
            "    name = os.readlink(b'/proc/self/fd/%d' % fd)\n"
            "    on = b'+i ' if flags & lib.FS_IMMUTABLE_FL else b'-i '\n"
            f"    with open({chattr_log!r}, 'ab') as f:\n"
            "        f.write(on + name + b'\\0')\n"
            "lib.set_flags_fd = set_flags_fd\n"
            "sys.exit(relabel.main())\n"
        )

    count = itertools.count()

    def run(state, mode, odd=False, since=False, wrap=()):
        cmd = [sys.executable, "-I", *wrap, *([flagged] if odd else []), relabel_py]
        cmd += ["--file-contexts", fc, "--setfiles", fake]
        if since:
            cmd.append("--since")
        cmd += ["--state", state]
        started = os.path.join(tmp, f"started{next(count)}")
        env = {"FAKE": mode, "TREE": tree, "STARTED": started, "PATH": os.environ["PATH"]}
        with tempfile.TemporaryFile("w+") as stdin:
            stdin.write(mountinfo)
            stdin.seek(0)
            p = subprocess.Popen(
                cmd,
                stdin=stdin,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                # it prints file names as they are
                errors="surrogateescape",
                env=env,
            )
        while mode == "kill" and p.poll() is None:
            if os.path.exists(started):
                p.kill()
                break
            time.sleep(0.02)
        out, err = p.communicate()
        return subprocess.CompletedProcess(cmd, p.returncode, out, err)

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
    # then goes through: done, the copy of the contexts, the report; the
    # trigger in the state directory (one that a tmpfs root keeps) is used up
    open(os.path.join(state, "autorelabel"), "w").close()
    r = run(state, "ok")
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert has(state, ".relabelled") and not has(state, ".relabel-attempts")
    assert not has(state, "autorelabel"), os.listdir(state)
    # it holds its own label, which a copy without labels does not have
    try:
        mine = os.getxattr(os.path.join(state, ".relabelled"), "security.selinux")
    except OSError:
        mine = b""  # a file system, or a sandbox, without labels
    assert read(state, ".relabelled").strip() == mine.decode().strip("\0")
    assert read(state, "applied/file_contexts") == read(fc_dir, "file_contexts")
    rep = json.loads(read(state, "relabel-report.json"))
    assert rep["went_through"] and rep["attempt"] == 2 and rep["runs"] >= 1, rep
    assert rep["walks"] == {tree: rep["runs"]}, rep
    print("ok   a pass that dies counts; one that goes through records")

    # fails three times: gives up, says so, counts as done
    state = os.path.join(tmp, "s2")
    os.makedirs(state)
    open(os.path.join(state, "autorelabel"), "w").close()
    for i in range(1, 4):
        r = run(state, "fail")
        if i < 3:
            assert r.returncode == 1 and not has(state, ".relabelled"), (i, r.stderr)
    assert r.returncode == 1, r.stderr
    assert has(state, ".relabelled") and has(state, "relabel-gave-up"), os.listdir(state)
    # given up: the trigger is used up too, or every boot would ask again
    assert not has(state, "autorelabel"), os.listdir(state)
    assert "is not tried again" in r.stderr, r.stderr
    print("ok   after three failed passes it gives up, and says so")

    # giving up fails itself (here: the record of the walked trees cannot be
    # written; the same error may be what made the passes fail): the trigger
    # is still used up, or every boot would run into it again
    state = os.path.join(tmp, "s2b")
    os.makedirs(os.path.join(state, "relabelled-mounts", "x"))
    open(os.path.join(state, "autorelabel"), "w").close()
    for _ in range(3):
        r = run(state, "fail")
    assert r.returncode == 1 and "Traceback" not in r.stderr, (r.returncode, r.stderr)
    assert "cannot write its state" in r.stderr, r.stderr
    assert not has(state, "autorelabel") and not has(state, ".relabel-attempts"), os.listdir(state)
    assert has(state, "relabel-gave-up") and has(state, ".relabelled"), os.listdir(state)
    print("ok   giving up that fails still uses up the trigger")

    # never finishes (the boot dies every time): gives up without walking
    state = os.path.join(tmp, "s3")
    for _ in range(3):
        assert run(state, "kill").returncode == -9
    r = run(state, "kill")  # would hang, and be killed, if it walked
    assert r.returncode == 1, (r.returncode, r.stderr)
    assert has(state, ".relabelled") and has(state, "relabel-gave-up")
    # a full pass asked for later goes through and clears it
    os.unlink(os.path.join(state, ".relabelled"))
    assert run(state, "ok").returncode == 0
    assert not has(state, "relabel-gave-up")
    print("ok   after three passes that never finished it gives up without walking")

    # setfiles cannot be started (here: not there; E2BIG the same): a failed
    # pass, counted, not a crash
    state = os.path.join(tmp, "s6")
    r = subprocess.run(
        [sys.executable, "-I", relabel_py, "--file-contexts", fc, "--setfiles", tmp + "/none"]
        + ["--state", state],
        input=mountinfo,
        capture_output=True,
        text=True,
    )
    assert r.returncode == 1 and "Traceback" not in r.stderr, (r.returncode, r.stderr)
    assert "cannot run setfiles" in r.stderr and not has(state, ".relabelled"), r.stderr
    print("ok   a setfiles that cannot be started fails the pass")

    # nor one that could not load the file contexts, and walked nothing
    state = os.path.join(tmp, "s6-contexts")
    r = run(state, "contexts")
    assert r.returncode == 1 and not has(state, ".relabelled"), (r.returncode, r.stderr)
    print("ok   file contexts that setfiles cannot load fail the pass")

    # a setfiles that is killed did not go through, whatever it said before
    state = os.path.join(tmp, "s7")
    r = run(state, "oom")
    assert r.returncode == 1 and not has(state, ".relabelled"), (r.returncode, r.stderr)
    print("ok   a setfiles that is killed fails the pass")

    # nor does one file, directory or mount that a user has made fail it
    state = os.path.join(tmp, "s7-user")
    r = run(state, "user", wrap=("-c", FEW_FILES))
    assert r.returncode == 0 and has(state, ".relabelled"), (r.returncode, r.stderr)
    assert "\033" not in r.stdout + r.stderr, r.stdout
    failures = read(state, "relabel-failures")
    assert "/mnt: Permission denied" in failures and "/gone" not in failures, failures
    print("ok   what a user makes in a home directory does not fail the pass")

    # a full disk: files without labels, not a matter of one file
    state = os.path.join(tmp, "s8-full")
    r = run(state, "enospc", wrap=("-c", FULL))
    assert r.returncode == 1 and not has(state, ".relabelled"), (r.returncode, r.stderr)
    assert "enforcing=0" in r.stderr and "disk is full" in r.stderr, r.stderr
    # ... but one file without room for a label is one (user.* attributes fill it)
    state = os.path.join(tmp, "s8-full-file")
    r = run(state, "enospc")
    assert r.returncode == 0 and has(state, ".relabelled"), (r.returncode, r.stderr)
    assert "/x: No space left on device" in read(state, "relabel-failures")
    print("ok   a full disk fails the pass, one full file does not")

    # a file system that turned read-only under the walk: the same; and the
    # console (a serial one, say) is not kept busy with a line for each file
    state = os.path.join(tmp, "s8-ro")
    r = run(state, "erofs", wrap=("-c", READ_ONLY))
    assert r.returncode == 1 and not has(state, ".relabelled"), (r.returncode, r.stderr)
    failures = read(state, "relabel-failures").splitlines()
    assert len(failures) == 301 and any("is read-only or fails" in x for x in failures), failures
    # (of 300 in each of the three runs)
    assert r.stderr.count("Could not set context") <= 60, r.stderr.count("Could not set context")
    state = os.path.join(tmp, "s8-ro-3.11")
    r = run(state, "rofs", wrap=("-c", READ_ONLY))
    assert r.returncode == 1 and not has(state, ".relabelled"), (r.returncode, r.stderr)
    # single files that are read-only (a snapshot inside a bcachefs) do not
    state = os.path.join(tmp, "s8-ro-files")
    r = run(state, "erofs")
    assert r.returncode == 0 and has(state, ".relabelled"), (r.returncode, r.stderr)
    print("ok   a file system that turned read-only fails the pass, in a few lines")

    # a full disk (/dev/full; a directory where a file should go): the walk
    # comes first, whatever cannot be written down
    everything = (".relabel-attempts", ".relabelled", "relabel-report.json")
    everything += ("relabelled-mounts", "relabel-failures", "relabel-gave-up")
    for broken in (*((n,) for n in everything), everything):
        state = os.path.join(tmp, "full-" + str(len(broken)) + broken[0])
        os.makedirs(state)
        for name in broken:
            os.symlink("/dev/full", os.path.join(state, name + ".tmp"))
        if ".relabelled" in broken:
            # (an empty file: /dev/full takes it)
            os.unlink(os.path.join(state, ".relabelled.tmp"))
            os.mkdir(os.path.join(state, ".relabelled.tmp"))
        r = run(state, "odd")
        assert "Traceback" not in r.stderr, (broken, r.stderr)
        assert "relabel: largest setfiles" in r.stdout, (broken, r.stdout, r.stderr)
        if broken[0] not in ("relabel-failures", "relabel-gave-up"):
            assert "cannot write" in r.stderr, (broken, r.stderr)
        if ".relabelled" in broken:
            assert r.returncode == 1 and "again on the next boot" in r.stderr, r.stderr
    # not even the directory
    r = run(os.path.join(fake, "state"), "ok")
    assert r.returncode == 1 and "Traceback" not in r.stderr, r.stderr
    assert "relabel: largest setfiles" in r.stdout, (r.stdout, r.stderr)
    print("ok   a full disk does not keep the pass from walking")

    # immutable files with odd names: one not UTF-8 gets the flag lifted, is
    # labelled, and gets it again; one with a newline is left to the list
    t = os.fsencode(tree)
    for name in (b"odd\nname", b"bad\xff"):
        open(t + b"/" + name, "w").close()

    def chattr_calls():
        if not os.path.exists(chattr_log):
            return []
        with open(chattr_log, "rb") as f:
            calls = [x for x in f.read().split(b"\0") if x]
        os.unlink(chattr_log)
        return calls

    state = os.path.join(tmp, "s4")
    r = run(state, "odd", odd=True)
    assert r.returncode == 0, (r.returncode, r.stdout, r.stderr)
    assert has(state, ".relabelled"), os.listdir(state)
    assert r.stdout.count("immutable, labelled with the flag lifted") == 1, r.stdout
    assert chattr_calls() == [b"-i " + t + b"/bad\xff", b"+i " + t + b"/bad\xff"]
    assert read(state, "relabel-failures") == f"{tree}/odd\\nname: Operation not permitted\n"
    # what it prints names them with \xNN, not as a terminal would take them (F1b)
    assert f"{tree}/bad\\xff: immutable" in r.stdout, r.stdout
    assert f"{tree}/odd\\x0aname:  Operation not permitted" in r.stderr, r.stderr
    assert all(c.isprintable() for c in (r.stdout + r.stderr).replace("\n", "")), (
        r.stdout,
        r.stderr,
    )
    print("ok   an immutable file not UTF-8 in its name is labelled, one with a newline listed")

    for name in (b"odd\nname", b"bad\xff"):
        os.unlink(t + b"/" + name)
    log = os.path.join(tree, "log")
    open(log, "w").close()
    state = os.path.join(tmp, "s4-append")
    r = run(state, "append", odd=True)
    assert r.returncode == 0 and "flag lifted" not in r.stdout, (r.returncode, r.stdout, r.stderr)
    assert read(state, "relabel-failures") == f"{log}: Operation not permitted\n"
    assert set(chattr_calls()) == {b"-i " + os.fsencode(log), b"+i " + os.fsencode(log)}
    os.unlink(log)
    print("ok   an immutable file that is refused with the flag lifted too is listed")

    # setfiles' messages, made with file names: a name with a newline and what
    # looks like a reason, a directory it cannot read, and an immutable file
    # reached through a symbolic link a user swapped in (not touched)
    elsewhere = os.path.join(tmp, "elsewhere")
    os.makedirs(elsewhere)
    open(os.path.join(elsewhere, "f"), "w").close()
    os.symlink(elsewhere, os.path.join(tree, "link"))
    state = os.path.join(tmp, "s9")
    r = run(state, "names", odd=True)
    assert r.returncode == 0 and has(state, ".relabelled"), (r.returncode, r.stderr)
    assert chattr_calls() == []
    assert read(state, "relabel-failures").split("\n")[:-1] == [
        f"{tree}/x:  y\\nfoo: Operation not supported",
        f"Could not read directory {tree}/a/b: Permission denied.",
        f"{tree}/link/f: Operation not permitted",
    ], read(state, "relabel-failures")
    os.unlink(os.path.join(tree, "link"))
    print("ok   names made to look like messages; every file named is listed")

    # the directory a run is to walk cannot be opened: not gone through
    # (a full pass and --since), unless it is gone
    state = os.path.join(tmp, "s10")
    r = run(state, "eloop")
    assert r.returncode == 1 and not has(state, ".relabelled"), (r.returncode, r.stderr)
    assert "Too many levels" in read(state, "relabel-failures")
    r = run(state, "gone")
    assert r.returncode == 0 and has(state, ".relabelled"), (r.returncode, r.stderr)
    with open(fc, "a") as f:
        f.write(f"{re.escape(tree)}(/.*)?\tsystem_u:object_r:tmp_t:s0\n")
    r = run(state, "eloop", since=True)
    assert r.returncode == 1 and "nothing recorded" in r.stdout, (r.returncode, r.stdout)
    assert run(state, "ok", since=True).returncode == 0
    print("ok   a run whose directory cannot be opened has not gone through")

    # what is written after the walk has no label (no policy is loaded yet): it
    # gets that of the directory, also when the pass failed or was given up;
    # what has one keeps it (semanage's lock files)
    state = os.path.join(tmp, "s14")
    os.makedirs(state)
    for name in ("lock", "relabel-failures"):
        open(os.path.join(state, name), "w").close()
    for i in range(1, 4):
        r = run(state, "fail", wrap=("-c", NO_LABELS))
        assert r.returncode == 1, r.stderr
        labelled = set(r.stdout.partition("labelled: ")[2].split())
        assert "relabel-report.json" in labelled and "lock" not in labelled, (i, r.stdout)
        assert (".relabelled" in labelled) == (i == 3), (i, r.stdout)
    print("ok   what the relabel writes gets the label of its directory")

    # a garbage attempt counter counts as none (and is written anew)
    state = os.path.join(tmp, "s11")
    os.makedirs(state)
    with open(os.path.join(state, ".relabel-attempts"), "w") as f:
        f.write("garbage\n")
    r = run(state, "kill")
    assert r.returncode == -9 and read(state, ".relabel-attempts") == "1\n", r.stderr
    print("ok   a garbage attempt counter counts as none")

    # --since (a live switch): a change of the contexts whose setfiles fails
    # exits 1 and records nothing; the next run walks it again
    state = os.path.join(tmp, "s1")
    before = read(state, "applied/file_contexts")
    with open(fc, "a") as f:
        f.write(f"{re.escape(tree)}/a(/.*)?\tsystem_u:object_r:tmp_t:s0\n")

    def since(mode):
        r = run(state, mode, since=True)
        return r.returncode, r.stdout + r.stderr

    code, out = since("fail")
    assert code == 1 and "nothing recorded" in out, (code, out)
    assert read(state, "applied/file_contexts") == before
    code, out = since("ok")
    assert code == 0 and "file contexts changed: relabelling" in out, (code, out)
    assert read(state, "applied/file_contexts") == read(fc_dir, "file_contexts")
    code, out = since("ok")
    assert code == 0 and not out, (code, out)
    print("ok   --since: a failed setfiles exits 1 and is tried again")

    # a new Fedora release changes some hundred specs, most of them of
    # programs that are not here: only what exists counts as too much to walk
    def specs(names):
        with open(fc, "a") as f:
            # (escaped: with TMPDIR=/tmp/nix-shell.x, a dot would end the part of
            # the spec that names a directory)
            t = re.escape(tree)
            f.writelines(f"{t}/{n}(/.*)?\tsystem_u:object_r:tmp_t:s0\n" for n in names)

    os.makedirs(os.path.join(tree, "there"))
    specs(["there"] + [f"missing{i}" for i in range(60)])
    code, out = since("ok")
    assert code == 0 and not has(state, "relabel-pending"), (code, out)
    assert f"relabelling {tree}/there\n" in out, out
    # as many that do exist: left to a full pass, and said so
    many = [f"many{i}" for i in range(60)]
    for n in many:
        os.makedirs(os.path.join(tree, n))
    specs(many)
    code, out = since("ok")
    assert code == 0 and "(60 directories)" in read(state, "relabel-pending"), (code, out)
    os.unlink(os.path.join(state, "relabel-pending"))
    for n in ["there", *many]:
        os.rmdir(os.path.join(tree, n))
    print("ok   --since: only directories that exist count as too many")
    # one directory with many mounts or btrfs subvolumes in it (a user can make
    # those) is one: what changed is relabelled, there and everywhere else
    one_mount, many = mountinfo, [f"home/u/sub{i}" for i in range(60)]
    for i, n in enumerate(many):
        os.makedirs(os.path.join(tree, n))
        mountinfo += f"{i + 3} 2 9:{i} / /sysroot{tree}/{n} rw shared:1 - ext4 /dev/y{i} rw\n"
    specs(["there", "home"])
    code, out = since("ok")
    assert code == 0 and not has(state, "relabel-pending"), (code, out)
    assert f"{tree}/home/u/sub59" in out, out
    mountinfo = one_mount
    print("ok   --since: what a user has below a directory does not count")

    # a root or /home wiped before every boot (impermanence on btrfs or ZFS) has no
    # label, whatever the record says: walked; not one that has a label or cannot
    # have any, nor a tmpfs, whose labels would not last; nor one further down,
    # which may have none by the file contexts (/mnt/disks/a): it would be at every boot
    fine, none, no_labels = "u:r:root_t:s0", errno.ENODATA, errno.EOPNOTSUPP
    state = os.path.join(tmp, "anew")
    assert run(state, "ok", since=True).returncode == 0
    for root, home, fstype, walks in (
        (none, fine, "xfs", ["/"]),
        (fine, none, "xfs", ["/home"]),
        (fine, fine, "xfs", []),
        (no_labels, no_labels, "xfs", []),
        (none, fine, "tmpfs", []),
    ):
        r = subprocess.run(
            [sys.executable, "-I", "-c", MOUNT_LABELS + PLANNED, relabel_py]
            + ["--file-contexts", fc, "--setfiles", "true"]
            + ["--state", state, "--since"],
            input=f"2 1 8:1 / /sysroot rw,relatime - {fstype} /dev/x rw\n"
            "3 2 8:2 / /sysroot/home rw,relatime - xfs /dev/y rw\n"
            "4 2 8:3 / /sysroot/mnt/disks/a rw,relatime - xfs /dev/z rw\n",
            env={
                "PATH": os.environ["PATH"],
                "LABELS": f"/={root} /home={home} /mnt/disks/a={none}",
            },
            capture_output=True,
            text=True,
        )
        out = r.stdout.split("\n")
        assert [x.split()[0] for x in out if "is new and has no label" in x] == walks, (walks, r)
        # (/ in parts, the last of them what is directly in it)
        assert all(f"planned {w}" in out for w in walks), (walks, r)
        assert walks or "planned" not in r.stdout, (walks, r)
    print("ok   --since: a root or /home made anew before the boot is walked")

    # relabel.py with a bug planted: the planning crashes ("crash"), or the
    # btrfs file system's subvolume references loop (ioctls stubbed)
    wrapped = os.path.join(tmp, "wrapped.py")
    with open(wrapped, "w") as f:
        f.write(
            "import importlib.util, struct, sys, types\n"
            "spec = importlib.util.spec_from_file_location('relabel', sys.argv.pop(1))\n"
            "relabel = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(relabel)\n"
            "if sys.argv.pop(1) == 'crash':\n"
            "    def plan(*a, **k):\n"
            "        raise RuntimeError('a bug in the planning')\n"
            "    relabel.plan = plan\n"
            "else:\n"
            "    ref = struct.pack('<QQH', 256, 0, 1) + b'v'\n"
            "    items = {(258, 257): ref, (257, 258): ref}\n"
            "    relabel.btrfs_items = lambda fd, t: items if t == relabel.ROOT_REF else {}\n"
            "    relabel.fcntl = types.SimpleNamespace(ioctl=lambda *a: 0)\n"
            "sys.exit(relabel.main())\n"
        )

    def planted(state, bug):
        return subprocess.run(
            [sys.executable, "-I", wrapped, relabel_py, bug, "--file-contexts", fc]
            + ["--setfiles", fake, "--state", state],
            input=mountinfo.replace("ext4", "btrfs"),
            capture_output=True,
            text=True,
            env={"FAKE": "ok", "PATH": os.environ["PATH"]},
        )

    # a pass that crashes is counted before it can: given up after three
    state = os.path.join(tmp, "s9")
    for i in range(1, 4):
        r = planted(state, "crash")
        assert r.returncode == 1 and "a bug in the planning" in r.stderr, (r.returncode, r.stderr)
        assert read(state, ".relabel-attempts").strip() == str(i), os.listdir(state)
    open(os.path.join(state, "autorelabel"), "w").close()
    r = planted(state, "crash")
    assert r.returncode == 1 and has(state, "relabel-gave-up"), (r.returncode, r.stderr)
    assert not has(state, "autorelabel"), os.listdir(state)
    print("ok   a pass that crashes counts as an attempt; after three it gives up")

    # a subvolume whose place cannot be found: listed, the pass goes through
    state = os.path.join(tmp, "s8")
    r = planted(state, "loop")
    assert r.returncode == 0 and "Traceback" not in r.stderr, (r.returncode, r.stderr)
    assert has(state, ".relabelled"), os.listdir(state)
    assert read(state, "relabel-failures").count("btrfs subvolume") == 2, r.stderr
    print("ok   a btrfs subvolume that cannot be placed is listed in relabel-failures")

    # A bind mount's source that is a symbolic link, or is reached through
    # one (a user's persisted directory, which the user swapped for a link to
    # / or /etc/ssh): not mounted and not walked (it would label what the
    # link leads to as the target), listed in relabel-failures; the pass
    # goes through. (A real bind mount needs root: here only the refusal.)
    state = os.path.join(tmp, "s13")
    persist = os.path.join(tree, "persist")
    os.makedirs(os.path.join(persist, "real"))
    os.symlink("/", os.path.join(persist, "link"))
    os.symlink(persist, os.path.join(tree, "plink"))
    binds = [
        ("--bind", os.path.join(persist, "link"), os.path.join(tree, "t1")),
        ("--bind", os.path.join(tree, "plink", "real"), os.path.join(tree, "t2")),
    ]
    cmd = [sys.executable, "-I", relabel_py, "--file-contexts", fc, "--setfiles", fake]
    cmd += ["--state", state]
    r = subprocess.run(
        cmd + [x for b in binds for x in b],
        input=mountinfo,
        capture_output=True,
        text=True,
        env={"FAKE": "ok", "TREE": tree, "PATH": os.environ["PATH"]},
    )
    assert r.returncode == 0 and "cannot bind" not in r.stderr, (r.returncode, r.stderr)
    failures = read(state, "relabel-failures")
    assert "persist/link" in failures and "plink/real" in failures, failures
    assert "symbolic link" in failures, failures
    assert not os.path.lexists(os.path.join(tree, "t1")), "mount point made"
    shutil.rmtree(persist)
    os.unlink(os.path.join(tree, "plink"))
    print("ok   a bind mount whose source is (or is reached through) a link is left out")

    # --late: a setfiles that logs what it walks; /home is a file system the
    # initrd does not mount
    home = os.path.join(tmp, "home")
    os.makedirs(os.path.join(home, "x"))
    walked = os.path.join(tmp, "walked")
    argv = os.path.join(tmp, "argv")
    logger = os.path.join(tmp, "setfiles-log")
    with open(logger, "w") as f:
        f.write(
            f'#!/bin/sh\nfor last; do :; done\necho "$1 $last" >> {walked}\necho "$*" >> {argv}\n'
        )
    os.chmod(logger, 0o755)
    initrd = f"2 1 8:1 / /sysroot{tree} rw,relatime shared:1 - ext4 /dev/x rw\n"
    system = initrd.replace("/sysroot", "") + f"3 1 8:2 / {home} rw shared:2 - ext4 /dev/y rw\n"

    def go(*extra, mounts=initrd, code=0):
        if os.path.exists(walked):
            os.unlink(walked)
        cmd = [sys.executable, "-I", relabel_py, "--file-contexts", fc, "--setfiles", logger]
        cmd += ["--state", state, *extra]
        r = subprocess.run(cmd, input=mounts, capture_output=True, text=True)
        assert r.returncode == code, (extra, r.stdout, r.stderr)
        if not os.path.exists(walked):
            return []
        # the trees walked (split into runs: their directories too)
        with open(walked) as f:
            runs = f.read().split("\n")[:-1]
        return sorted({x for x in runs if not any(x.startswith(t + "/") for t in runs)})

    state = os.path.join(tmp, "s5")

    def late():
        return go("--late", "--sysroot", "/", mounts=system)

    # no full pass went through: nothing (the next boot's does it all), and the
    # unit fails, as nothing else does that monitoring looks at
    assert go("--late", "--sysroot", "/", mounts=system, code=1) == []
    assert go() == [f"-F {tree}"]
    assert late() == [f"-F {home}"], late
    assert late() == []
    # a tmpfs is new at every boot (not /run, one mounted with context= or
    # read-only, nor the one that holds the upper directory of an overlay)
    tmpfs = "".join(
        f"{i} 1 0:{i} / {path} {o} - tmpfs tmpfs {o}{more}\n"
        for i, (path, o, more) in enumerate(
            [
                (f"{home}/x", "rw", ""),
                ("/run/x", "rw", ""),
                ("/srv/c", "rw", ",context=system_u:object_r:etc_t:s0"),
                ("/srv/r", "ro", ""),
                ("/srv/rw", "rw", ""),
            ],
            50,
        )
    )
    tmpfs += "60 1 0:60 / /srv/o rw - overlay overlay rw,lowerdir=/x,upperdir=/srv/rw/u\n"
    for _ in range(2):
        assert go("--late", "--sysroot", "/", mounts=system + tmpfs) == [f"-F {home}/x"]
    # a full pass asked for: /home again, at the next --late
    os.unlink(os.path.join(state, ".relabelled"))
    assert go() == [f"-F {tree}"]
    assert late() == [f"-F {home}"]
    # its record cannot be written (a full disk; the power goes before it is): the
    # one of the pass before does not pass for it, or /home is never walked
    os.unlink(os.path.join(state, ".relabelled"))
    os.mkdir(os.path.join(state, "relabelled-mounts.tmp"))
    assert go() == [f"-F {tree}"]
    os.rmdir(os.path.join(state, "relabelled-mounts.tmp"))
    assert late() + go("--since") + late() == [f"-F {home}"]
    # an installation from before the record: the initrd's --since makes it,
    # --late walks the rest once
    os.unlink(os.path.join(state, "relabelled-mounts"))
    assert late() == []
    assert go("--since") == []
    assert late() == [f"-F {home}"]
    # the same device and path, but no label: made anew (XFS), or rolled back to
    # before SELinux (ZFS): walked, whatever the record says. Once: where the file
    # contexts give none, it has none after the walk either
    # (as if it had one so far: on a machine without SELinux nothing has)
    record = os.path.join(state, "relabelled-mounts")
    with open(record) as f:
        text = f.read()
    with open(record, "w") as f:
        f.write(text.replace(f"{home} (no label)", home))
    anew = ["-c", MOUNT_LABELS + RUN, relabel_py, "--file-contexts", fc, "--setfiles", logger]
    anew += ["--state", state, "--late", "--sysroot", "/"]
    for want in ([f"-F {home}"], []):
        if os.path.exists(walked):
            os.unlink(walked)
        env = {"PATH": os.environ["PATH"], "LABELS": f"{home}={errno.ENODATA}"}
        subprocess.run([sys.executable, "-I", *anew], input=system, text=True, env=env, check=True)
        got = []
        if os.path.exists(walked):
            with open(walked) as f:
                got = [x for x in f.read().split("\n")[:-1] if x.endswith(home)]
        assert got == want, (got, want)
    assert late() == []
    # a change of the file contexts below /home: the initrd walks only the
    # mount point; --late walks it in /home, without -F
    with open(fc, "a") as f:
        f.write(f"{re.escape(home)}/x(/.*)?\tsystem_u:object_r:tmp_t:s0\n")
    assert go("--since") == []
    assert late() == [f"-q {home}/x"], late
    assert late() == []
    # a record cut off by a power failure, found by --late or by the initrd: not
    # a crash at every boot, but one full pass at the next
    for name in ("relabelled-mounts", "relabel-late-roots"):
        with open(os.path.join(state, name), "w"):
            pass
        if name == "relabel-late-roots":
            with open(fc, "a") as f:
                f.write(f"{re.escape(home)}/x(/.*)?\tsystem_u:object_r:var_t:s0\n")
            go("--since")
        else:
            late()
        assert not has(state, ".relabelled"), name
        assert go() == [f"-F {tree}"], name
        assert late() == [f"-F {home}"], name
        assert late() == [], name
    print("ok   --late, --since: a record cut off is made again")

    # the directories behind an overlay on that file system are left out, with
    # a line each; not those the file contexts describe (a pathAlias)
    os.makedirs(os.path.join(home, "s/upper/etc"))
    os.makedirs(os.path.join(home, "s/known"))
    os.makedirs(os.path.join(home, "s/other"))
    with open(os.path.join(fc_dir, "file_contexts.subs"), "w") as f:
        f.write(f"{home}/s/known /etc\n")
    os.unlink(argv)
    os.unlink(os.path.join(state, ".relabelled"))
    assert go() == [f"-F {tree}"]
    r = subprocess.run(
        [sys.executable, "-I", relabel_py, "--file-contexts", fc, "--setfiles", logger]
        + ["--state", state, "--late", "--sysroot", "/"],
        input=system
        + f"4 1 0:9 / /m rw - overlay o rw,lowerdir={home}/s/known,upperdir={home}/s/upper\n",
        capture_output=True,
        text=True,
    )
    assert r.returncode == 0, (r.stdout, r.stderr)
    told = [x for x in r.stdout.split("\n") if "overlay at /m" in x]
    assert len(told) == 1 and told[0].startswith(f"{home}/s/upper: the upperdir"), r.stdout
    with open(argv) as f:
        calls = f.read()
    assert f" -e {home}/s/upper " in calls, calls
    assert not re.search(f" {re.escape(home)}/s/upper(/.*)?$", calls, re.M), calls
    os.unlink(os.path.join(fc_dir, "file_contexts.subs"))
    print("ok   --late: the directories behind an overlay are left out")

    # setfiles gets the contexts to apply, and what to leave out (proc here)
    os.unlink(argv)
    os.unlink(os.path.join(state, ".relabelled"))
    proc = f"4 2 0:5 / /sysroot{tree}/a rw - proc proc rw\n"
    assert go(mounts=initrd + proc)
    with open(argv) as f:
        calls = f.read().split("\n")[:-1]
    assert calls and all(f" {fc} {tree}" in c for c in calls), calls
    assert any(f" -e {tree}/a " in c for c in calls), calls
    assert not any(c.endswith(f" {tree}/a") for c in calls), calls

    # a mount point is not the line it looks like: a user's, which would have
    # the tree mounted read-only, for a tool that splits at other white space
    # than the kernel escapes
    os.unlink(os.path.join(state, ".relabelled"))
    for nl in ("\u2028", "\r"):
        line = f"9 1 8:1 / /sysroot{tree} ro - ext4 /dev/x ro".replace(" ", "\u00a0")
        user = f"5 2 0:6 / /sysroot{tree}/a/x{nl}{line} rw - fuse x rw\n"
        assert go(mounts=initrd + user) == [f"-F {tree}"], nl
        os.unlink(os.path.join(state, ".relabelled"))
    assert go() == [f"-F {tree}"]
    odd = os.path.join(tmp, "c\u00a0d\re")
    os.mkdir(odd)
    go("--late", "--sysroot", "/", mounts=system + f"6 2 8:3 / {odd} rw - ext4 /dev/z rw\n")
    with open(argv, newline="\n") as f:
        assert f" {fc} {odd}\n" in f.read()
    os.rmdir(odd)
    print("ok   a mount point that holds a line of mountinfo is a mount point")

    # what changed is relabelled without -F (customizable types stay)
    with open(fc, "a") as f:
        f.write(f"{re.escape(tree)}/a(/.*)?\tsystem_u:object_r:etc_t:s0\n")
    assert go("--since") == [f"-q {tree}/a"]
    # two changes for /home before the system got to it: both
    os.mkdir(os.path.join(home, "y"))
    late()
    for name in "xy":
        with open(fc, "a") as f:
            f.write(f"{re.escape(home)}/{name}(/.*)?\tsystem_u:object_r:etc_t:s0\n")
        assert go("--since") == []
    assert late() == [f"-q {home}/x", f"-q {home}/y"]

    # a change too broad to apply: noted, until a full pass; the next one too
    for name in ("var", "srv"):
        with open(fc, "a") as f:
            f.write(f"/{name}(/.*)?\tsystem_u:object_r:var_t:s0\n")
        go("--since")
    assert "/var" in read(state, "relabel-pending") and "/srv" in read(state, "relabel-pending")
    os.unlink(os.path.join(state, ".relabelled"))
    go()
    assert not has(state, "relabel-pending"), os.listdir(state)
    # a directory bind mounted from now on: walked although no context changed
    r = subprocess.run(
        [sys.executable, "-I", relabel_py, "--file-contexts", fc, "--setfiles", logger]
        + ["--state", state, "--since"]
        + ["--bind", f"{tree}/a", f"{tree}/later"],
        input=initrd,
        capture_output=True,
        text=True,
    )
    assert f"a new bind mount: relabelling {tree}/later (from {tree}/a)" in r.stdout, (
        r.stdout,
        r.stderr,
    )
    # ... once, also when the file contexts changed for it in the same system
    # (two walks of one directory at a time ended in a KeyError)
    with open(fc, "a") as f:
        f.write(f"{re.escape(tree)}/later2(/.*)?\tsystem_u:object_r:tmp_t:s0\n")
    os.mkdir(f"{tree}/later2")
    os.mkdir(f"{tree}/persisted")
    r = subprocess.run(
        [sys.executable, "-I", "-c", PLANNED, relabel_py, "--file-contexts", fc]
        + ["--setfiles", logger, "--state", state, "--since"]
        + ["--bind", f"{tree}/a", f"{tree}/later"]
        + ["--bind", f"{tree}/persisted", f"{tree}/later2"],
        input=initrd,
        capture_output=True,
        text=True,
    )
    planned = [x for x in r.stdout.split("\n") if x == f"planned {tree}/later2"]
    assert len(planned) == 1, (r.stdout, r.stderr)
    late()
    print("ok   setfiles' arguments; a broad change is noted; a new bind mount is walked")

    # a walk that fails: once all the same, and root's logins say so until a
    # full pass goes through
    os.unlink(os.path.join(state, ".relabelled"))
    assert go() == [f"-F {tree}"]
    failing = os.path.join(tmp, "setfiles-fail")
    with open(failing, "w") as f:
        f.write("#!/bin/sh\necho 'Error obtaining file context handle' >&2\nexit 255\n")
    os.chmod(failing, 0o755)
    r = subprocess.run(
        [sys.executable, "-I", relabel_py, "--file-contexts", fc, "--setfiles", failing]
        + ["--state", state, "--late", "--sysroot", "/"],
        input=system,
        capture_output=True,
        text=True,
    )
    assert r.returncode == 1, (r.returncode, r.stdout, r.stderr)
    assert home in read(state, "relabel-gave-up"), r.stderr
    # not walked again, but the unit fails while it has given up
    assert go("--late", "--sysroot", "/", mounts=system, code=1) == []
    os.unlink(os.path.join(state, ".relabelled"))
    assert go() == [f"-F {tree}"]
    assert not os.path.exists(os.path.join(state, "relabel-gave-up"))
    print("ok   --late: what the initrd did not mount, once; a change of the contexts in it")

    # one whose boot ends in the walk every time (it comes before all of the
    # system, and has no time limit) is given up too, like the initrd's
    late_args = ["--file-contexts", fc, "--setfiles", logger, "--state", state]
    late_args += ["--late", "--sysroot", "/"]

    def cut_off():
        cmd = [sys.executable, "-I", "-c", CUT_OFF, relabel_py, *late_args]
        return subprocess.run(cmd, input=system, capture_output=True, text=True).returncode

    assert [cut_off(), cut_off()] == [9, 9]
    assert late() == [f"-F {home}"] and not has(state, "relabel-gave-up")
    os.unlink(os.path.join(state, ".relabelled"))
    assert go() == [f"-F {tree}"]
    assert [cut_off() for _ in range(4)] == [9, 9, 9, 1]
    assert home in read(state, "relabel-gave-up")
    # a full pass asked for: three times again
    for cut in (0, 3):
        assert [cut_off() for _ in range(cut)] == [9] * cut
        os.unlink(os.path.join(state, ".relabelled"))
        assert go() == [f"-F {tree}"]
        assert late() == [f"-F {home}"] and not has(state, "relabel-gave-up")
        os.unlink(os.path.join(state, "relabelled-mounts"))
        assert go("--since") == []
    print("ok   --late: a walk that never ends is given up after three boots")

    # --late leaves a file system mounted with context= alone (it cannot be
    # relabelled; setfiles would fail on every file)
    state = os.path.join(tmp, "s12")
    media = os.path.join(tmp, "media")
    os.makedirs(media)
    ctx = system + f"4 1 8:3 / {media} rw shared:3 - ext4 /dev/z rw,context=a:b:c:s0\n"
    assert go() == [f"-F {tree}"]
    assert go("--late", "--sysroot", "/", mounts=ctx) == [f"-F {home}"]
    print("ok   --late: a file system mounted with context= is left alone")

    # a full pass given up: --late fails at every boot, and the notice names
    # the list of what could not be labelled
    state = os.path.join(tmp, "s2")
    assert has(state, "relabel-gave-up") and not has(state, "relabel-failures")
    with open(os.path.join(state, "relabel-failures"), "w") as f:
        f.write("/x: Operation not supported\n")
    os.unlink(os.path.join(state, "relabel-gave-up"))
    with open(os.path.join(state, ".relabel-attempts"), "w") as f:
        f.write("3\n")
    assert go(code=1) == []
    assert "relabel-failures" in read(state, "relabel-gave-up")
    r = subprocess.run(
        [sys.executable, "-I", relabel_py, "--file-contexts", fc, "--setfiles", logger]
        + ["--state", state, "--late", "--sysroot", "/"],
        input=system,
        capture_output=True,
        text=True,
    )
    assert r.returncode == 1 and "is not tried again" in r.stderr, (r.returncode, r.stderr)
    print("ok   given up: --late fails at every boot; the notice names relabel-failures")

    # --late lists the btrfs subvolumes it cannot place too
    state = os.path.join(tmp, "s8")
    os.unlink(os.path.join(state, "relabel-failures"))
    r = subprocess.run(
        [sys.executable, "-I", wrapped, relabel_py, "loop", "--file-contexts", fc]
        + ["--setfiles", fake, "--state", state]
        + ["--late", "--sysroot", "/"],
        input=mountinfo.replace("ext4", "btrfs").replace("/sysroot", ""),
        capture_output=True,
        text=True,
        env={"FAKE": "ok", "PATH": os.environ["PATH"]},
    )
    assert r.returncode == 0 and "Traceback" not in r.stderr, (r.returncode, r.stderr)
    assert read(state, "relabel-failures").count("btrfs subvolume") == 2, r.stderr
    print("ok   --late lists the btrfs subvolumes it cannot place")
print("OK")
