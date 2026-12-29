"""The one-off relabel's bookkeeping (tools/relabel.py), with a fake setfiles:
python3 -I tests/relabel-run.py tools/relabel.py   (just test-applier)

- a pass that dies in the middle of its walk counts as an attempt
- after ATTEMPTS passes that failed it gives up, and says so; also when
  recording that fails (the trigger is used up first)
- after ATTEMPTS passes that never finished it gives up without walking
- a pass that went through: the record, the copy of the contexts, the report
- an immutable file whose name holds bytes that are not UTF-8 is labelled
  with the flag lifted; not one whose name holds a newline, nor one reached
  through a symbolic link (listed in relabel-failures); a flag a run that died
  left lifted is set again by the next, on the same file only
- setfiles' messages: a name made to look like the end of one (with more
  lines after it, like fatal errors) neither fails the pass nor names
  another file, nor one outside the run; every file it names goes to
  relabel-failures; a run whose own directory cannot be opened or read has
  not gone through (unless it is gone); relabel.py runs setfiles -C
- a full disk fails the pass (one file without room for its label does
  not); an attempt that cannot be counted is walked all the same
- records cut off by a power failure are taken as not there
- a garbage attempt counter counts as none
- --since: a setfiles that fails makes it exit 1 and record nothing
- --since: only directories that exist count as too many to walk
- a setfiles that cannot be started (an argument list too long) fails the
  pass; relabel.py does not crash; nor does one that could not load the
  file contexts (status 1, no file named)
- an immutable file refused with its flag lifted too (append-only) is listed
- a pass that crashes is counted first, and given up after ATTEMPTS (exit
  status 1, the trigger used up)
- a btrfs subvolume that cannot be placed is listed in relabel-failures, the
  pass goes on
- --late (the running system): the file systems the initrd did not mount,
  once after each full pass, and a change of the file contexts in them that
  the initrd's --since could not reach; one that fails is not tried again,
  and root's logins say so (relabel-gave-up); while a pass has given up it
  exits 1 (the unit fails); btrfs subvolumes it cannot place are listed"""

import contextlib
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import types

relabel_py = os.path.abspath(sys.argv[1])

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
    pid_file = os.path.join(tmp, "pid")
    with open(fake, "w") as f:
        f.write(
            "#!/bin/sh\n"
            # -C: 1 for files it could not label, 255 for a fatal error (the real
            # one exits 0 after such files too, without SELinux: CODE=0)
            'case " $* " in *" -C "*) ;; *) echo "no -C" >&2; exit 255 ;; esac\n'
            # -n -v (a dry run): the label differs, unless SAME
            "for last; do :; done\n"
            '[ -n "$WALKED" ] && echo "$last" >> "$WALKED"\n'
            '[ -n "$WALKED" ] && echo "$1 $last" >> "$WALKED.how"\n'
            'case " $* " in *" -n "*) [ -n "$SAME" ] && exit 0\n'
            "  printf 'Would relabel %s from a_t to b_t\\n' \"$last\"; exit 0 ;; esac\n"
            'case "$FAKE" in\n'
            "  fail) echo 'Error obtaining file context handle' >&2; exit 255 ;;\n"
            # file contexts it cannot load: the status that single files give, too
            "  contexts) echo 'fc: line 1 has invalid context x' >&2\n"
            "    echo 'fc: Invalid argument' >&2; exit 1 ;;\n"
            # an immutable file that is append-only as well: refused again with
            # its flag lifted, with the status setfiles -C 3.11 has for one file
            "  append) for last; do :; done\n"
            '    echo "Could not set context for $TREE/log:  Operation not permitted" >&2\n'
            '    [ "$last" != "$TREE" ]; exit ;;\n'
            # only ever the relabel itself. Never without the comparison:
            # several run at once, and when relabel.py is dead the parent of
            # the others is whoever takes orphans (by name it can be mistaken:
            # what runs this test has relabel.py on its command line too)
            f'  kill) [ "$PPID" = "$(cat {pid_file})" ] && kill -9 "$PPID"; exit 1 ;;\n'
            # immutable files refuse their label in the walk of the whole tree
            # (the last argument); labelling one alone goes through
            '  odd) for last; do :; done; [ "$last" = "$TREE" ] || exit 0\n'
            "    printf 'Could not set context for %s/odd\\nname:  Operation not permitted\\n'"
            ' "$last" >&2\n'
            "    printf 'Could not set context for %s/bad\\377:  Operation not permitted\\n'"
            ' "$last" >&2\n'
            '    exit "${CODE:-1}" ;;\n'
            # names made to look like the end of a message, a directory it
            # cannot read, and a file reached through a symbolic link
            '  names) for last; do :; done; [ "$last" = "$TREE" ] || exit 0\n'
            "    printf 'Could not set context for %s/x:  y\\nfoo:  Operation not supported\\n'"
            ' "$last" >&2\n'
            "    printf 'Could not read directory %s/a/b: Permission denied.\\n' \"$last\" >&2\n"
            "    printf 'Could not set context for %s/link/f:  Operation not permitted\\n'"
            ' "$last" >&2\n'
            '    exit "${CODE:-1}" ;;\n'
            # a name with lines after what looks like the end of the
            # message: one like a fatal error, one like the run's directory
            # failing, one naming a file outside the run; a directory it
            # cannot open (libselinux 3.11)
            '  forged) for last; do :; done; [ "$last" = "$TREE" ] || exit 0\n'
            "    printf 'Could not set context for %s/a:  Permission denied\\nJUNK\\n'"
            ' "$last" >&2\n'
            "    printf 'Directory cycle on %s.\\nError obtaining file context handle\\n'"
            ' "$last" >&2\n'
            "    printf 'open(%s) failed: Permission denied\\n' \"$last\" >&2\n"
            "    printf 'Could not read %s: Permission denied\\n' \"$last\" >&2\n"
            "    printf 'b:  Operation not permitted\\n' >&2\n"
            "    printf 'Could not set context for %s:  Operation not permitted\\n'"
            ' "$ELSEWHERE" >&2\n'
            "    printf 'Could not open %s/a/b: Permission denied.\\n' \"$last\" >&2\n"
            # a line inside a name that names a file in the run
            "    printf 'Could not open %s/x: No such file or directory.\\n' \"$last\" >&2\n"
            "    printf 'Could not set context for %s/a/b:  Operation not permitted\\n'"
            ' "$last" >&2\n'
            "    printf 'y: No such file or directory.\\n' >&2\n"
            "    exit 1 ;;\n"
            # the directory to walk cannot be read (it is labelled, nothing
            # below it is)
            '  unreadable) for last; do :; done; [ "$last" = "$TREE" ] || exit 0\n'
            "    printf 'Could not read %s: Permission denied\\n' \"$last\" >&2\n"
            '    [ -n "$CODE" ] && exit "$CODE"; exit 1 ;;\n'
            # the directory to walk cannot be opened (a symbolic link on the
            # way), or is gone
            '  eloop|gone) for last; do :; done; [ "$last" = "$TREE" ] || exit 0\n'
            '    [ "$FAKE" = eloop ] && why="Too many levels of symbolic links"\n'
            '    [ "$FAKE" = gone ] && why="No such file or directory"\n'
            '    printf \'open(%s) failed: %s\\n\' "$last" "$why" >&2; exit 255 ;;\n'
            # no room for a label: the disk is full, or one file's attributes are
            '  enospc) echo "Could not set context for $TREE/x:  No space left on device" >&2\n'
            "    exit 1 ;;\n"
            '  edquot) echo "Could not set context for $TREE/x:  Disk quota exceeded" >&2\n'
            "    exit 1 ;;\n"
            "esac\n"
            # (setfiles names on stdout the files the contexts give no label)
            'echo "$TREE/u has no default label"\n'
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

    def run(state, mode, odd=False, since=False, code="", same=False, wrap=()):
        # (its pid, for the setfiles that kills it)
        cmd = ["sh", "-c", 'echo $$ > "$0" && exec "$@"', pid_file]
        cmd += [sys.executable, "-I", *wrap, *([flagged] if odd else []), relabel_py]
        cmd += ["--file-contexts", fc, "--setfiles", fake]
        if since:
            cmd.append("--since")
        cmd += ["--state", state]
        r = subprocess.run(
            cmd,
            input=mountinfo,
            capture_output=True,
            text=True,
            # it prints file names as they are
            errors="surrogateescape",
            env={
                "FAKE": mode,
                "TREE": tree,
                "ELSEWHERE": os.path.join(tmp, "elsewhere", "f"),
                "CODE": code,
                "SAME": "1" if same else "",
                "PATH": os.environ["PATH"],
            },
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
    # then goes through: done, the copy of the contexts, the report; the
    # trigger in the state directory (one that a tmpfs root keeps) is used up
    open(os.path.join(state, "autorelabel"), "w").close()
    r = run(state, "ok")
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert has(state, ".relabelled") and not has(state, ".relabel-attempts")
    assert not has(state, "autorelabel"), os.listdir(state)
    assert read(state, "applied/file_contexts") == read(fc_dir, "file_contexts")
    rep = json.loads(read(state, "relabel-report.json"))
    assert rep["went_through"] and rep["attempt"] == 2 and rep["runs"] >= 1, rep
    assert rep["walks"] == {tree: rep["runs"]}, rep
    # what setfiles writes to stdout (names as a user made them) is not shown
    assert "no default label" not in r.stdout + r.stderr, r.stdout
    print("ok   a pass that dies counts; one that goes through records and reports")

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
    assert "Not trying again" in r.stderr, r.stderr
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
    assert "recording that the relabel gave up failed" in r.stderr, r.stderr
    assert not has(state, "autorelabel") and not has(state, ".relabel-attempts"), os.listdir(state)
    assert has(state, "relabel-gave-up") and has(state, ".relabelled"), os.listdir(state)
    print("ok   giving up that fails still uses up the trigger")

    # never finishes (the boot dies every time): gives up without walking
    state = os.path.join(tmp, "s3")
    for _ in range(3):
        assert run(state, "kill").returncode == -9
    r = run(state, "kill")  # would kill the pass again if it walked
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

    # a full disk: one of root's own files (here: the test's user's) gets no
    # label; the pass fails, and says so before it writes anything (here the
    # list of failures and the report cannot be written)
    xfile = os.path.join(tree, "x")
    open(xfile, "w").close()
    for mode in ("enospc", "edquot"):
        state = os.path.join(tmp, f"s6-{mode}")
        for name in ("relabel-failures.tmp", "relabel-report.json.tmp"):
            os.makedirs(os.path.join(state, name))
        r = run(state, mode)
        assert r.returncode == 1 and not has(state, ".relabelled"), (r.returncode, r.stderr)
        assert "Traceback" not in r.stderr, r.stderr
        assert "free some space" in r.stderr and "enforcing=0" in r.stderr, r.stderr
    # ... but a user's file without room for its label is one file (user.*
    # attributes fill it, or its owner's quota): a user cannot keep the pass
    # from going through
    other = (
        "import os, runpy, sys\n"
        "del sys.argv[0]\n"
        "os.getuid = lambda: 54321\n"
        "runpy.run_path(sys.argv[0], run_name='__main__')\n"
    )
    state = os.path.join(tmp, "s6-enospc-file")
    r = run(state, "enospc", wrap=("-c", other))
    assert r.returncode == 0 and has(state, ".relabelled"), (r.returncode, r.stderr)
    assert f"{xfile}: No space left on device" in read(state, "relabel-failures")
    os.unlink(xfile)
    print("ok   a full disk fails the pass, one full file does not")

    # nor one that could not load the file contexts, and walked nothing
    state = os.path.join(tmp, "s6-contexts")
    r = run(state, "contexts")
    assert r.returncode == 1 and not has(state, ".relabelled"), (r.returncode, r.stderr)
    print("ok   file contexts that setfiles cannot load fail the pass")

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

    for code in ("1", "0"):  # (setfiles -C has both for files it could not label)
        state = os.path.join(tmp, f"s4-{code}")
        r = run(state, "odd", odd=True, code=code)
        assert r.returncode == 0, (r.returncode, r.stdout, r.stderr)
        assert has(state, ".relabelled"), os.listdir(state)
        assert r.stdout.count("immutable, labelled with the flag lifted") == 1, r.stdout
        assert chattr_calls() == [b"-i " + t + b"/bad\xff", b"+i " + t + b"/bad\xff"]
        assert read(state, "relabel-failures") == f"{tree}/odd\\nname: Operation not permitted\n"
        assert not has(state, ".relabel-immutable"), os.listdir(state)
        # what it prints names them with \xNN, not as a terminal would take them (F1b)
        assert f"{tree}/bad\\xff: immutable" in r.stdout, r.stdout
        assert f"{tree}/odd\\x0aname:  Operation not permitted" in r.stderr, r.stderr
        assert all(c.isprintable() for c in (r.stdout + r.stderr).replace("\n", "")), (
            r.stdout,
            r.stderr,
        )
    print("ok   an immutable file not UTF-8 in its name is labelled, one with a newline listed")

    # K15: the flag is lifted only when the file's label really differs from
    # the one the file contexts give it (setfiles -n -v on it alone): a
    # message that names a file already labelled lifts nothing
    state = os.path.join(tmp, "s4b")
    r = run(state, "odd", odd=True, same=True)
    assert r.returncode == 0, (r.returncode, r.stdout, r.stderr)
    assert chattr_calls() == [], r.stdout
    assert f"{tree}/bad\\xff: immutable, already labelled" in r.stdout, r.stdout
    assert read(state, "relabel-failures") == f"{tree}/odd\\nname: Operation not permitted\n"
    print("ok   an immutable file already labelled right keeps its flag")

    # a run that died with the flag lifted: the next sets it again, on the
    # same file only (not on one a user has put there since)
    for name in (b"odd\nname", b"bad\xff"):
        os.unlink(t + b"/" + name)
    f1 = os.path.join(tree, "lifted")
    open(f1, "w").close()
    st = os.lstat(f1)
    with open(os.path.join(state, ".relabel-immutable"), "w") as f:
        f.write(f"{st.st_dev} {st.st_ino} {f1}\n")
    assert run(state, "ok", odd=True, since=True).returncode == 0
    assert chattr_calls() == [b"+i " + os.fsencode(f1)]
    assert not has(state, ".relabel-immutable")
    with open(os.path.join(state, ".relabel-immutable"), "w") as f:
        f.write(f"{st.st_dev} {st.st_ino + 1} {f1}\n")
    assert run(state, "ok", odd=True, since=True).returncode == 0
    assert chattr_calls() == [] and not has(state, ".relabel-immutable")
    os.unlink(f1)
    print("ok   a flag a run that died left lifted is set again, on the same file only")

    # an immutable file refused with its flag lifted too (append-only): listed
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
    for code in ("1", "0"):  # (setfiles -C has both for files it could not label)
        state = os.path.join(tmp, f"s9-{code}")
        r = run(state, "names", odd=True, code=code)
        assert r.returncode == 0 and has(state, ".relabelled"), (r.returncode, r.stderr)
        assert chattr_calls() == []
        assert read(state, "relabel-failures").split("\n")[:-1] == [
            f"{tree}/x:  y\\nfoo: Operation not supported",
            f"Could not read directory {tree}/a/b: Permission denied.",
            f"{tree}/link/f: Operation not permitted",
        ], read(state, "relabel-failures")
    # lines after one that looks like the end of a message: they fail
    # nothing (setfiles -C says by its exit status whether a run went
    # through), act on no file outside the run, and are listed
    state = os.path.join(tmp, "s9b")
    r = run(state, "forged", odd=True)
    assert r.returncode == 0 and has(state, ".relabelled"), (r.returncode, r.stderr)
    assert chattr_calls() == []
    failures = read(state, "relabel-failures")
    assert "JUNK" in failures and f"Could not open {tree}/a/b: Permission denied." in failures
    r = run(state, "forged", odd=True, since=True)
    assert r.returncode == 0 and "nothing recorded" not in r.stdout, (r.returncode, r.stdout)
    assert chattr_calls() == []
    os.unlink(os.path.join(tree, "link"))
    print("ok   names made to look like messages; every file named is listed")

    # the directory a run is to walk cannot be read: it has not gone through
    state = os.path.join(tmp, "s9c")
    r = run(state, "unreadable")
    assert r.returncode == 1 and not has(state, ".relabelled"), (r.returncode, r.stderr)
    assert f"Could not read {tree}: Permission denied" in read(state, "relabel-failures")
    # (setfiles -C exits 0 there too when errno was left set)
    r = run(state, "unreadable", code="0")
    assert r.returncode == 1 and not has(state, ".relabelled"), (r.returncode, r.stderr)
    print("ok   a run whose directory cannot be read has not gone through")

    # the directory a run is to walk cannot be opened: not gone through
    # (a full pass and --since), unless it is gone
    state = os.path.join(tmp, "s10")
    r = run(state, "eloop")
    assert r.returncode == 1 and not has(state, ".relabelled"), (r.returncode, r.stderr)
    assert "Too many levels" in read(state, "relabel-failures")
    r = run(state, "gone")
    assert r.returncode == 0 and has(state, ".relabelled"), (r.returncode, r.stderr)
    with open(fc, "a") as f:
        f.write(f"{tree}(/.*)?\tsystem_u:object_r:tmp_t:s0\n")
    r = run(state, "eloop", since=True)
    assert r.returncode == 1 and "nothing recorded" in r.stdout, (r.returncode, r.stdout)
    assert run(state, "ok", since=True).returncode == 0
    print("ok   a run whose directory cannot be opened has not gone through")

    # the attempt cannot be counted (a full disk; here: a directory where
    # the file should go): the walk comes first all the same
    state = os.path.join(tmp, "s11-full")
    os.makedirs(os.path.join(state, ".relabel-attempts.tmp"))
    r = run(state, "ok")
    assert r.returncode == 0 and has(state, ".relabelled"), (r.returncode, r.stderr)
    assert "Traceback" not in r.stderr and "cannot count" in r.stderr, r.stderr
    print("ok   an attempt that cannot be counted is walked all the same")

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
        f.write(f"{tree}/a(/.*)?\tsystem_u:object_r:tmp_t:s0\n")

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
    assert code == 0 and "file contexts unchanged" in out, (code, out)
    print("ok   --since: a failed setfiles exits 1 and is tried again")

    # ... of a symbolic link: setfiles labels the link itself, so it is walked
    # also when it leads nowhere or is not root's
    os.symlink("private/none", os.path.join(tree, "dangling"))
    os.symlink(elsewhere, os.path.join(tree, "users"))
    with open(fc, "a") as f:
        for name in ("dangling", "users"):
            f.write(f"{re.escape(tree)}/{name}\t-l\tsystem_u:object_r:tmp_t:s0\n")
    code, out = since("ok")
    assert code == 0 and not has(state, "relabel-failures"), (code, out)
    for name in ("dangling", "users"):
        assert f"{tree}/{name}" in out, out
        os.unlink(os.path.join(tree, name))
    print("ok   --since: a symbolic link is labelled itself, wherever it leads")

    # execute() alone, as root's own code calls it: (walk, directory) pairs
    spec = importlib.util.spec_from_file_location("relabel", relabel_py)
    relabel = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(relabel)
    calls = os.path.join(tmp, "calls")
    slow = os.path.join(tmp, "setfiles-slow")
    with open(slow, "w") as f:
        f.write(f'#!/bin/sh\nfor last; do :; done\necho "$last" >> {calls}\nsleep 0.3\n')
    os.chmod(slow, 0o755)

    def execute(name, *runs):
        """whether it went through, what setfiles walked, relabel-failures"""
        open(calls, "w").close()
        state = os.path.join(tmp, name)
        os.makedirs(state)
        args = types.SimpleNamespace(setfiles=slow, file_contexts=fc, state=state)
        runs = [((path, [], (), None), d, [], False) for path, d in runs]
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            went = relabel.execute(args, runs, 2)
        with open(calls) as f:
            walked = f.read().split()
        listed = has(state, "relabel-failures") and read(state, "relabel-failures")
        return went, walked, listed or ""

    # one directory twice, side by side (an update that adds a bind mount at
    # a path and a file context for it)
    a = os.path.join(tree, "a")
    assert execute("x1", (tree, a), (tree, a)) == (True, [a, a], "")
    # a user's link above the directory, or in place of the walk's own:
    # listed, not walked
    link = os.path.join(tree, "swapped")
    os.symlink(elsewhere, link)
    for name, path, d in (("x2", tree, os.path.join(link, "f")), ("x3", link, link)):
        went, walked, listed = execute(name, (path, d))
        assert went and not walked and f"{d}: not relabelled" in listed, (went, walked, listed)
    os.unlink(link)
    print("ok   a directory planned twice; one behind a user's link is listed, not walked")

    # a new Fedora release changes some hundred specs, most of them of
    # programs that are not here: only what exists counts as too much to walk
    def specs(names):
        with open(fc, "a") as f:
            # (escaped: a dot in the temporary directory's name stops the root there)
            f.writelines(
                f"{re.escape(tree)}/{n}(/.*)?\tsystem_u:object_r:tmp_t:s0\n" for n in names
            )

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

    # relabel.py with a bug planted: the planning crashes ("crash"), or the
    # btrfs file system's subvolume references loop (ioctls stubbed)
    wrapped = os.path.join(tmp, "wrapped.py")
    with open(wrapped, "w") as f:
        f.write(
            "import importlib.util, struct, sys, types\n"
            "spec = importlib.util.spec_from_file_location('relabel', sys.argv.pop(1))\n"
            "relabel = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(relabel)\n"
            "mode = sys.argv.pop(1)\n"
            "if mode == 'crash':\n"
            "    def plan(*a, **k):\n"
            "        raise RuntimeError('a bug in the planning')\n"
            "    relabel.plan = plan\n"
            "elif mode == 'appear':\n"
            # K14: btrfs subvolumes a user makes while the pass runs: none
            # when it is planned, one more at every listing after
            "    listed = []\n"
            "    def btrfs_subvolumes(path, problems=None):\n"
            "        listed.append(path)\n"
            "        return [(f'/new{i}', None) for i in range(1, len(listed))]\n"
            "    relabel.btrfs_subvolumes = btrfs_subvolumes\n"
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
    state = os.path.join(tmp, "s7")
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

    # K14: a btrfs subvolume made while the pass ran (setfiles stops at its
    # device number, and the plan did not know it) is walked as a run of its
    # own after the pass; one made after that is listed in relabel-failures
    for i in (1, 2):
        os.makedirs(os.path.join(tree, f"new{i}"), exist_ok=True)
    state = os.path.join(tmp, "s8b")
    walked = os.path.join(tmp, "walked")
    for late in (False, True):
        if os.path.exists(walked):
            os.unlink(walked)
        if late:
            # (a file system the initrd did not walk)
            os.makedirs(state, exist_ok=True)
            with open(os.path.join(state, "relabelled-mounts"), "w") as f:
                f.write("[]\n")
            open(os.path.join(state, ".relabelled"), "w").close()
            os.unlink(os.path.join(state, "relabel-failures"))
        info = mountinfo.replace("ext4", "btrfs")
        r = subprocess.run(
            [sys.executable, "-I", wrapped, relabel_py, "appear", "--file-contexts", fc]
            + ["--setfiles", fake, "--state", state]
            + (["--late", "--sysroot", "/"] if late else []),
            input=info.replace(" /sysroot", " ") if late else info,
            capture_output=True,
            text=True,
            env={"FAKE": "ok", "WALKED": walked, "PATH": os.environ["PATH"]},
        )
        assert r.returncode == 0 and "Traceback" not in r.stderr, (late, r.returncode, r.stderr)
        with open(walked) as f:
            runs = f.read().split()
        # (both are plain directories here, so also runs of the split)
        n1, n2 = (runs.count(os.path.join(tree, f"new{i}")) for i in (1, 2))
        assert (n1 - n2, n2 <= 1) == (1, True), (late, runs)
        failures = read(state, "relabel-failures")
        assert f"{tree}/new2: a btrfs subvolume made during the pass" in failures, (late, failures)
        assert f"{tree}/new1" not in failures, (late, failures)
        assert has(state, ".relabelled")
        # a container's volume in it keeps its label (no -F)
        with open(walked + ".how") as f:
            how = f.read()
        assert f"-U {tree}/new1\n" in how and "-F" not in how, (late, how)
    # ... unless that pass was asked for with -F
    os.unlink(walked + ".how")
    os.makedirs(os.path.join(tmp, "s8f"))
    with open(os.path.join(tmp, "s8f", "autorelabel"), "w") as f:
        f.write("-F\n")
    r = subprocess.run(
        [sys.executable, "-I", wrapped, relabel_py, "appear", "--file-contexts", fc]
        + ["--setfiles", fake, "--state", os.path.join(tmp, "s8f")],
        input=mountinfo.replace("ext4", "btrfs"),
        capture_output=True,
        text=True,
        env={"FAKE": "ok", "WALKED": walked, "PATH": os.environ["PATH"]},
    )
    assert r.returncode == 0, (r.returncode, r.stderr)
    with open(walked + ".how") as f:
        how = f.read()
    assert f"-F {tree}/new1\n" in how and "-U" not in how, how
    print("ok   a btrfs subvolume made during a pass is walked after it (also --late)")

    # ... not through a symbolic link a user put there (to /: /etc would be
    # labelled as a home directory): listed instead
    shutil.rmtree(os.path.join(tree, "new1"))
    os.symlink(elsewhere, os.path.join(tree, "new1"))
    os.unlink(walked)
    state = os.path.join(tmp, "s8c")
    r = subprocess.run(
        [sys.executable, "-I", wrapped, relabel_py, "appear", "--file-contexts", fc]
        + ["--setfiles", fake, "--state", state],
        input=mountinfo.replace("ext4", "btrfs"),
        capture_output=True,
        text=True,
        env={"FAKE": "ok", "WALKED": walked, "PATH": os.environ["PATH"]},
    )
    assert r.returncode == 0 and "Traceback" not in r.stderr, (r.returncode, r.stderr)
    with open(walked) as f:
        runs = f.read().split()
    assert not any("new1" in x or "elsewhere" in x for x in runs), runs
    assert f"{tree}/new1: not relabelled" in read(state, "relabel-failures"), r.stderr
    os.unlink(os.path.join(tree, "new1"))
    print("ok   a subvolume reached through a user's symbolic link is not walked")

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
    logger = os.path.join(tmp, "setfiles-log")
    with open(logger, "w") as f:
        f.write(f'#!/bin/sh\nfor last; do :; done\necho "$1 $last" >> {walked}\n')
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

    # before any full pass: nothing (the next boot's does it all)
    assert late() == []
    assert go() == [f"-U {tree}"]
    assert late() == [f"-U {home}"], late
    assert late() == []
    # a full pass asked for: /home again, at the next --late
    os.unlink(os.path.join(state, ".relabelled"))
    assert go() == [f"-U {tree}"]
    assert late() == [f"-U {home}"]
    # asked for with -F: here too, once
    os.unlink(os.path.join(state, ".relabelled"))
    with open(os.path.join(state, "autorelabel"), "w") as f:
        f.write("-F\n")
    assert go() == [f"-F {tree}"]
    assert late() == [f"-F {home}"]
    assert not has(state, "relabel-late-force") and late() == []
    # an installation from before the record: the initrd's --since makes it,
    # --late walks the rest once
    os.unlink(os.path.join(state, "relabelled-mounts"))
    assert late() == []
    assert go("--since") == []
    assert late() == [f"-U {home}"]
    # a change of the file contexts below /home: the initrd walks only the
    # mount point; --late walks it in /home, without -F
    with open(fc, "a") as f:
        f.write(f"{re.escape(home)}/x(/.*)?\tsystem_u:object_r:tmp_t:s0\n")
    assert go("--since") == []
    assert late() == [f"-U {home}/x"], late
    assert late() == []
    # a program with an entrypoint type: with -F, whether the contexts name it
    # alone or it lies below what they name; here in the initrd, there --late
    for top in (tree, home):
        for name in ("prog", "d/prog"):
            os.makedirs(os.path.dirname(os.path.join(top, name)), exist_ok=True)
            open(os.path.join(top, name), "w").close()
        with open(fc, "a") as f:
            f.write(f"{re.escape(top)}/prog\t--\tsystem_u:object_r:p_exec_t:s0\n")
            f.write(f"{re.escape(top)}/d(/.*)?\tsystem_u:object_r:tmp_t:s0\n")
            f.write(f"{re.escape(top)}/d/prog\t--\tsystem_u:object_r:p_exec_t:s0\n")
    for top, relabels in ((tree, lambda: go("--since")), (home, late)):
        relabels()
        with open(walked) as f:
            got = f.read().split("\n")
        for want in (f"-F {top}/prog", f"-U {top}/d", f"-F {top}/d/prog"):
            assert want in got, (want, got)
    for top in (tree, home):
        os.unlink(os.path.join(top, "prog"))
        shutil.rmtree(os.path.join(top, "d"))
    # a walk that fails: once all the same, and root's logins say so until a
    # full pass goes through
    os.unlink(os.path.join(state, ".relabelled"))
    assert go() == [f"-U {tree}"]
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
    assert go() == [f"-U {tree}"]
    assert not os.path.exists(os.path.join(state, "relabel-gave-up"))

    # records cut off (a power failure): taken as not there, and said so;
    # the trees walked: none, so all of them again
    for name in ("relabelled-mounts", "relabel-late-roots"):
        with open(os.path.join(state, name), "w") as f:
            f.write('["/x", ')
    r = subprocess.run(
        [sys.executable, "-I", relabel_py, "--file-contexts", fc, "--setfiles", logger]
        + ["--state", state, "--late", "--sysroot", "/"],
        input=system,
        capture_output=True,
        text=True,
    )
    assert r.returncode == 0 and "Traceback" not in r.stderr, (r.returncode, r.stderr)
    assert r.stderr.count("damaged") == 2, r.stderr
    with open(walked) as f:
        assert f"-U {home}\n" in f.read()
    assert json.loads(read(state, "relabelled-mounts")), read(state, "relabelled-mounts")
    # one of the right JSON, but not the right shape
    with open(os.path.join(state, "relabelled-mounts"), "w") as f:
        f.write('{"a": 1}\n')
    got = late()
    assert got == [f"-U {home}", f"-U {tree}"], got
    # --since in the initrd: the roots left to --late, and the bind mounts
    with open(os.path.join(state, "relabel-late-roots"), "w") as f:
        f.write('{"roots": ')
    with open(os.path.join(state, "applied", "binds"), "w") as f:
        f.write('[["/a", ')
    with open(fc, "a") as f:
        f.write(f"{re.escape(home)}/y(/.*)?\tsystem_u:object_r:tmp_t:s0\n")
    r = subprocess.run(
        [sys.executable, "-I", relabel_py, "--file-contexts", fc, "--setfiles", logger]
        + ["--state", state, "--since"],
        input=initrd,
        capture_output=True,
        text=True,
    )
    assert r.returncode == 0 and "Traceback" not in r.stderr, (r.returncode, r.stderr)
    assert r.stderr.count("damaged") == 2, r.stderr
    assert json.loads(read(state, "relabel-late-roots"))["roots"] == [f"{home}/y"]
    print("ok   records cut off are taken as not there")
    print("ok   --late: what the initrd did not mount, once; a change of the contexts in it")

    # --late leaves a file system mounted with context= alone (it cannot be
    # relabelled; setfiles would fail on every file)
    state = os.path.join(tmp, "s12")
    media = os.path.join(tmp, "media")
    os.makedirs(media)
    ctx = system + f"4 1 8:3 / {media} rw shared:3 - ext4 /dev/z rw,context=a:b:c:s0\n"
    assert go() == [f"-U {tree}"]
    assert go("--late", "--sysroot", "/", mounts=ctx) == [f"-U {home}"]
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
    assert r.returncode == 1 and "Not trying again" in r.stderr, (r.returncode, r.stderr)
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
