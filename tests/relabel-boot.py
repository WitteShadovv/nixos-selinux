"""What tools/relabel.py --boot decides in the initrd, with a fake setfiles:
python3 -I tests/relabel-boot.py tools/relabel.py   (just test-applier)

- a full pass when none has gone through yet (no .relabelled), when the
  state directory's autorelabel or /.autorelabel is there, with autorelabel
  (or autorelabel=...) on the kernel command line, and when the journal's
  last boot is not in the list of boots with SELinux (once for each such
  boot: a journal no longer kept on disk ends with the same one for ever)
- a full pass keeps customizable types (setfiles without -F), but in the
  system's own directories and on programs with an entrypoint type; with the
  word -F in /.autorelabel, as Fedora's fixfiles writes it, none
- else: what activation rewrites (--label) with -F, then --since, then the
  home directories (--home) that exist and have no label yet
- a full pass counts an attempt; the others do not; autorelabel on the
  kernel command line starts the count again
- a boot whose full pass fails or is given up labels what every boot labels
  (--label, new homes) all the same
- a read-only mount is logged, not listed in relabel-failures (no relabel
  would clear the list); a read-only root is listed
- bind mounts whose paths hold '=' and newlines are kept apart
- the mount points of later bind mounts are made and labelled, not through
  a symbolic link; the bind mount is made from and onto what was opened
  without following one
- a root without /dev and /proc (a first boot with nixos-init) is labelled,
  and what setfiles writes to stdout is not shown"""

import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tempfile
import types

relabel_py = os.path.abspath(sys.argv[1])
true = shutil.which("true")

with tempfile.TemporaryDirectory() as tmp:
    tree = os.path.join(tmp, "tree")
    os.makedirs(os.path.join(tree, "a"))
    fc_dir = os.path.join(tmp, "contexts")
    os.makedirs(fc_dir)
    fc = os.path.join(fc_dir, "file_contexts")
    with open(fc, "w") as f:
        f.write("/.*\tsystem_u:object_r:default_t:s0\n")
    # setfiles logs its options and the paths it is given
    walked = os.path.join(tmp, "walked")
    fake = os.path.join(tmp, "setfiles")
    with open(fake, "w") as f:
        f.write(
            "#!/bin/sh\n"
            # one write per run (runs go side by side)
            'case "$1" in -F) line=F ;; *) line=- ;; esac\n'
            # (not what it leaves out, -e)
            'skip=; for a; do [ -n "$skip" ] && { skip=; continue; }\n'
            '[ "$a" = -e ] && { skip=1; continue; }\n'
            'case "$a" in */file_contexts) ;; /*) line="$line $a" ;; esac; done\n'
            f'echo "$line" >> {walked}\n'
        )
    os.chmod(fake, 0o755)
    autorelabel = os.path.join(tmp, "dot-autorelabel")
    system = os.path.join(tree, "system")
    journal = os.path.join(tmp, "journal")
    os.makedirs(journal)
    # relabel.py with /.autorelabel, the journal and the labels of homes
    # where the test has them (a home "has a label" when its name says so)
    wrapped = os.path.join(tmp, "wrapped.py")
    pid_file = os.path.join(tmp, "pid")
    # for a setfiles that kills relabel.py. Never without the comparison:
    # several run at once, and when relabel.py is dead the parent of the others
    # is whoever takes orphans, such as the "systemd --user" of your session
    kill_tool = f'[ "$PPID" = "$(cat {pid_file})" ] && kill -9 "$PPID"'
    with open(wrapped, "w") as f:
        f.write(
            "import importlib.util, os, sys\n"
            "spec = importlib.util.spec_from_file_location('relabel', sys.argv.pop(1))\n"
            "relabel = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(relabel)\n"
            f"open({pid_file!r}, 'w').write(str(os.getpid()))\n"
            f"relabel.AUTORELABEL = {autorelabel!r}\n"
            f"relabel.JOURNAL = {journal!r}\n"
            f"relabel.SYSTEM = ({system!r},)\n"
            "relabel.has_label = lambda p: p.endswith('labelled')\n"
            "sys.exit(relabel.main())\n"
        )
    mountinfo = f"2 1 8:1 / /sysroot{tree} rw,relatime shared:1 - ext4 /dev/x rw\n"
    new_home = os.path.join(tree, "home", "new")
    old_home = os.path.join(tree, "home", "labelled")
    for h in (new_home, old_home):
        os.makedirs(h)
    missing_home = os.path.join(tree, "home", "gone")
    label = [os.path.join(tree, "etc"), os.path.join(tree, "bin")]

    def boot(state, cmdline="", boots=None, extra=(), setfiles=fake, mounts=mountinfo, code=0):
        if os.path.exists(walked):
            os.unlink(walked)
        cmd = [sys.executable, "-I", wrapped, relabel_py, "--boot"]
        cmd += ["--file-contexts", fc, "--setfiles", setfiles]
        cmd += ["--state", state, "--cmdline", cmdline, *extra]
        cmd += [f"--label={p}" for p in label]
        cmd += [f"--home={h}" for h in (new_home, old_home, missing_home)]
        kw = {}
        if boots is not None:
            r_fd, w_fd = os.pipe()
            os.write(w_fd, boots.encode())
            os.close(w_fd)
            cmd += ["--boots-fd", str(r_fd)]
            kw["pass_fds"] = (r_fd,)
        r = subprocess.run(cmd, input=mounts, capture_output=True, text=True, **kw)
        if boots is not None:
            os.close(r_fd)
        assert r.returncode == code, (r.returncode, r.stdout, r.stderr)
        runs = []
        if os.path.exists(walked):
            with open(walked) as f:
                runs = f.read().split("\n")[:-1]
        full = "relabelling all file systems" in r.stdout
        return full, runs, r.stdout

    def every_boot(runs):
        """the runs of a boot that is not a full pass"""
        return runs == ["F " + " ".join(label), f"F {new_home}"]

    state = os.path.join(tmp, "s1")
    attempts = os.path.join(state, ".relabel-attempts")

    # no pass yet: a full one
    full, runs, out = boot(state)
    assert full and f"- {tree}" in runs, (runs, out)
    assert os.path.exists(os.path.join(state, ".relabelled"))
    # then: what activation rewrites, --since (nothing changed), new homes
    full, runs, out = boot(state)
    assert not full and every_boot(runs), (runs, out)
    assert "file contexts unchanged" in out, out
    assert not os.path.exists(attempts)
    print("ok   the first boot relabels everything, the next ones what they need to")

    # the triggers of a full pass; each is used up by it
    for trigger in (os.path.join(state, "autorelabel"), autorelabel):
        open(trigger, "w").close()
        full, runs, out = boot(state)
        assert full and f"- {tree}" in runs and not os.path.exists(trigger), (trigger, runs)
        assert not boot(state)[0]
    for cmdline in ("quiet autorelabel", "autorelabel=1 ro", "autorelabel"):
        full, runs, out = boot(state, cmdline)
        assert full and "autorelabel on the kernel command line" in out, (cmdline, out)
    for cmdline in ("noautorelabel", "selinux.autorelabel=1", "quiet"):
        assert not boot(state, cmdline)[0], cmdline
    print("ok   autorelabel in the state directory, /.autorelabel, the kernel command line")

    # -F: for everything only when the trigger says so, as `fixfiles -F
    # onboot` writes it; else for the system's directories and programs
    late_force = os.path.join(state, "relabel-late-force")
    program = os.path.join(tree, "opt", "daemon")
    os.makedirs(os.path.join(system, "sub"))
    os.makedirs(os.path.dirname(program))
    open(program, "w").close()
    with open(fc, "a") as f:
        f.write(f"{re.escape(program)}\t--\tsystem_u:object_r:x_exec_t:s0\n")
        f.write(f"{re.escape(tree)}/a\t--\tsystem_u:object_r:x_t:s0\n")
        f.write(f"{re.escape(tree)}/a/.*\t--\tsystem_u:object_r:y_exec_t:s0\n")
        f.write(f"{re.escape(tree)}/gone\t--\tsystem_u:object_r:z_exec_t:s0\n")
    for text in ("", "-N 1", "x-F", "F"):
        with open(autorelabel, "w") as f:
            f.write(text)
        full, runs, out = boot(state)
        forced = sorted(x for x in runs if x.startswith("F "))
        assert full and f"- {tree}" in runs, (text, runs)
        assert {x[2:] for x in forced} >= {system, program}, (text, runs)
        assert not [x for x in forced if not x[2:].startswith((system, program))], (text, runs)
        assert not os.path.exists(late_force), text
    for trigger, text in (
        (autorelabel, "-F "),
        (autorelabel, "-N 2 -F\n"),
        (f"{state}/autorelabel", "-F"),
    ):
        with open(trigger, "w") as f:
            f.write(text)
        full, runs, out = boot(state)
        assert full and f"F {tree}" in runs and "-F asked for" in out, (text, runs, out)
        assert not [x for x in runs if x.startswith("- ")], (text, runs)
        # for what the initrd does not see (--late)
        assert os.path.exists(late_force), text
        os.unlink(late_force)
    assert not boot(state)[0]
    print("ok   a full pass keeps customizable types, unless asked for with -F")

    # the journal's last boot: one with SELinux, one without
    with open(os.path.join(state, "boots"), "w") as f:
        f.write("aaaa\n bbbb \n")
    listed = "IDX BOOT ID FIRST ENTRY LAST ENTRY\n -1 cccc Mon x\n  0 bbbb Tue y\n"
    full, runs, out = boot(state, boots=listed)
    assert not full and every_boot(runs), (runs, out)
    full, runs, out = boot(state, boots=listed.replace("0 bbbb", "0 dddd"))
    assert full and "the last boot (dddd) ran without SELinux" in out, out
    # noticed once: where the journal is no longer kept on disk
    # (Storage=volatile), its last boot stays the same for ever
    full, runs, out = boot(state, boots=listed.replace("0 bbbb", "0 dddd"))
    assert not full and every_boot(runs), (runs, out)
    full, runs, out = boot(state, boots=listed.replace("0 bbbb", "0 eeee"))
    assert full and "the last boot (eeee) ran without SELinux" in out, out
    # a pass for it that fails is tried again at the next boot
    eeee = listed.replace("0 bbbb", "0 eeee").encode()
    r_fd, w_fd = os.pipe()
    os.write(w_fd, eeee.replace(b"eeee", b"ffff"))
    os.close(w_fd)
    failing = os.path.join(tmp, "setfiles-fail")
    with open(failing, "w") as f:
        f.write("#!/bin/sh\necho 'Error obtaining file context handle' >&2\nexit 255\n")
    os.chmod(failing, 0o755)
    r = subprocess.run(
        [sys.executable, "-I", wrapped, relabel_py, "--boot", "--file-contexts", fc]
        + ["--setfiles", failing, "--state", state, "--boots-fd", str(r_fd)],
        input=mountinfo,
        capture_output=True,
        text=True,
        pass_fds=(r_fd,),
    )
    os.close(r_fd)
    assert r.returncode == 1 and "(ffff) ran without SELinux" in r.stdout, (r.stdout, r.stderr)
    full, runs, out = boot(state, boots=listed.replace("0 bbbb", "0 ffff"))
    assert full and f"- {tree}" in runs, (runs, out)
    assert not boot(state, boots=listed.replace("0 bbbb", "0 ffff"))[0]
    # nothing in the journal, or no journal: no full pass
    assert not boot(state, boots="")[0]
    os.rmdir(journal)
    assert not boot(state, boots=listed.replace("0 bbbb", "0 dddd"))[0]
    os.makedirs(journal)
    # an empty list of boots with SELinux: no full pass
    open(os.path.join(state, "boots"), "w").close()
    assert not boot(state, boots=listed.replace("0 bbbb", "0 dddd"))[0]
    print("ok   a last boot without SELinux relabels everything")

    # a full pass counts an attempt (here: setfiles fails, the next boot
    # tries again)
    open(os.path.join(state, "autorelabel"), "w").close()
    r = subprocess.run(
        [sys.executable, "-I", wrapped, relabel_py, "--boot", "--file-contexts", fc]
        + ["--setfiles", failing, "--state", state],
        input=mountinfo,
        capture_output=True,
        text=True,
    )
    assert r.returncode == 1, (r.returncode, r.stdout, r.stderr)
    with open(attempts) as f:
        assert f.read() == "1\n"
    assert boot(state)[0] and not os.path.exists(attempts)
    print("ok   a full pass at boot counts an attempt")

    # after passes that never finished (the next would give up without a
    # walk), autorelabel on the kernel command line walks, with a new count
    with open(attempts, "w") as f:
        f.write("3\n")
    full, runs, out = boot(state, "autorelabel")
    assert full and f"- {tree}" in runs and not os.path.exists(attempts), (runs, out)
    print("ok   autorelabel on the kernel command line starts the count again")

    # given up without a walk: what activation rewrote (/etc, /bin) and new
    # homes are labelled on that boot too, or an enforcing machine refuses
    # logins until the next one
    state = os.path.join(tmp, "s4")
    gave_up = os.path.join(state, "relabel-gave-up")
    os.makedirs(state)
    with open(os.path.join(state, ".relabel-attempts"), "w") as f:
        f.write("3\n")
    full, runs, out = boot(state, code=1)
    assert full and every_boot(runs), (runs, out)
    assert os.path.exists(gave_up) and os.path.exists(os.path.join(state, ".relabelled"))
    full, runs, out = boot(state)
    assert not full and every_boot(runs), (runs, out)
    # and on each boot whose walk fails, the one that gives up included
    # (a setfiles that fails on the whole tree only)
    failing_walk = os.path.join(tmp, "setfiles-fail-walk")
    with open(fake) as f, open(failing_walk, "w") as g:
        g.write(f.read())
        g.write(f'case "$line" in "- {tree}") echo "Out of memory" >&2; exit 255 ;; esac\n')
    os.chmod(failing_walk, 0o755)
    state = os.path.join(tmp, "s5")
    gave_up = os.path.join(state, "relabel-gave-up")
    for attempt in (1, 2, 3):
        full, runs, out = boot(state, setfiles=failing_walk, code=1)
        assert full and every_boot(runs[-2:]) and f"- {tree}" in runs, (attempt, runs, out)
        assert os.path.exists(gave_up) == (attempt == 3), attempt
    # a home the passes never reached may hang or kill this boot too: given
    # up is recorded before it is walked
    dying = os.path.join(tmp, "setfiles-die-home")
    with open(fake) as f, open(dying, "w") as g:
        g.write(f.read())
        g.write(f'case "$line" in "F {new_home}") {kill_tool} ;; esac\n')
    os.chmod(dying, 0o755)
    state = os.path.join(tmp, "s7")
    os.makedirs(state)
    with open(os.path.join(state, ".relabel-attempts"), "w") as f:
        f.write("3\n")
    full, runs, out = boot(state, setfiles=dying, code=-9)
    assert every_boot(runs), runs
    assert os.path.exists(os.path.join(state, "relabel-gave-up"))
    assert os.path.exists(os.path.join(state, ".relabelled"))
    dying_list = os.path.join(tmp, "setfiles-list")
    with open(fake) as f, open(dying_list, "w") as g:
        g.write(f.read())
        g.write(f'case "$line" in "- {tree}") echo "Could not set context for {tree}/a:')
        g.write('  Operation not supported" >&2; exit 255 ;; esac\n')
    os.chmod(dying_list, 0o755)
    # neither the notice nor the list can be written (as on a full disk; here
    # a directory is in the way): the labels all the same, and an earlier
    # pass's .relabelled does not stay to say that this one went through
    for name, count in (("relabel-gave-up.tmp", 3), ("relabel-failures.tmp", 0)):
        state = os.path.join(tmp, "s8-" + name)
        os.makedirs(os.path.join(state, name))
        for f in (".relabelled", "autorelabel"):
            open(os.path.join(state, f), "w").close()
        with open(os.path.join(state, ".relabel-attempts"), "w") as f:
            f.write(f"{count}\n")
        full, runs, out = boot(state, setfiles=dying_list if count == 0 else fake, code=1)
        assert full and every_boot(runs[-2:]), (name, runs, out)
        assert boot(state)[0], name
    print("ok   a full pass that fails or is given up: /etc, /bin and new homes labelled")

    # a mount that is read-only: said in the log, no notice for it (in the
    # initrd and later); the root file system: listed
    state = os.path.join(tmp, "s6")
    failures = os.path.join(state, "relabel-failures")
    ro = os.path.join(tree, "ro")
    os.makedirs(ro)
    mounts = mountinfo + f"3 2 8:2 / /sysroot{ro} ro,relatime shared:2 - ext4 /dev/y ro\n"
    full, runs, out = boot(state, mounts=mounts)
    assert full and f"{ro}: on a file system mounted read-only" in out, out
    assert not os.path.exists(failures), open(failures).read()
    r = subprocess.run(
        [sys.executable, "-I", wrapped, relabel_py, "--late", "--sysroot", "/"]
        + ["--file-contexts", fc, "--setfiles", fake, "--state", state],
        input=mounts.replace("/sysroot", ""),
        capture_output=True,
        text=True,
    )
    assert r.returncode == 0 and f"{ro}: on a file system" in r.stdout, (r.stdout, r.stderr)
    assert not os.path.exists(failures), open(failures).read()
    os.unlink(os.path.join(state, ".relabelled"))
    boot(state, mounts="2 1 8:1 / /sysroot rw - ext4 /dev/x ro\n")
    with open(failures) as f:
        assert f.read().startswith("/: on a file system mounted read-only")
    print("ok   a read-only mount is logged and raises no notice; a read-only root does")

    # one asked for there that fails is tried again at the next boot, which
    # has no autorelabel on its command line
    assert boot(state, "autorelabel", setfiles=failing, code=1)[0]
    full, runs, out = boot(state)
    assert full and f"- {tree}" in runs and not boot(state)[0], (runs, out)
    print("ok   a pass asked for on the kernel command line that fails is tried again")

    # bind mounts made later, with '=' and a newline in their paths: kept
    # apart, in the plan and in the record of them (and one in the form
    # versions before kept is read)
    src = os.path.join(tree, "persist", "a=b\nc")
    os.makedirs(src)
    target = os.path.join(tree, "x=y")
    r = subprocess.run(
        [sys.executable, "-I", relabel_py, "--plan", "--file-contexts", fc, "--setfiles", fake]
        + ["--bind", src, target],
        input=mountinfo,
        capture_output=True,
        text=True,
    )
    assert r.returncode == 0, r.stderr
    shown_src = src.replace("\n", "\\x0a")
    assert f"{target} (from {shown_src})" in r.stdout, r.stdout
    spec = importlib.util.spec_from_file_location("relabel", relabel_py)
    relabel = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(relabel)
    state = os.path.join(tmp, "s2")
    os.makedirs(state)
    relabel.record(types.SimpleNamespace(state=state, file_contexts=fc), [(src, target)])
    applied = os.path.join(state, "applied")
    assert relabel.recorded_binds(applied) == {(src, target)}
    with open(os.path.join(applied, "binds"), "w") as f:
        f.write("/p/a=/a\n/p/b=/b\n")
    assert relabel.recorded_binds(applied) == {("/p/a", "/a"), ("/p/b", "/b")}
    print("ok   bind mounts with '=' and newlines in their paths")

    # the mount points of bind mounts made later: made (a directory or a
    # file, as the source is) and labelled; not through a symbolic link a
    # user put on the way, nor for a source that is a link
    state = os.path.join(tmp, "s3")
    os.makedirs(state)
    open(os.path.join(state, ".relabelled"), "w").close()
    p = os.path.join(tmp, "p")
    os.makedirs(os.path.join(p, "dir"))
    open(os.path.join(p, "file"), "w").close()
    os.symlink("/", os.path.join(p, "link"))
    outside = os.path.join(tmp, "outside")
    os.makedirs(outside)
    os.makedirs(os.path.join(tree, "u"))
    os.symlink(outside, os.path.join(tree, "u", "evil"))
    t = {k: os.path.join(tree, "m", k) for k in ("dir", "file", "link")}
    binds = [(os.path.join(p, k), t[k]) for k in t]
    binds.append((os.path.join(p, "dir"), os.path.join(tree, "u", "evil", "x")))
    full, runs, out = boot(state, extra=[x for b in binds for x in ("--bind", *b)])
    assert not full
    assert os.path.isdir(t["dir"]) and os.path.isfile(t["file"]), os.listdir(tree)
    assert not os.path.lexists(t["link"]) and os.listdir(outside) == [], out
    assert f"F {t['dir']} {t['file']}" in runs, runs
    print("ok   mount points of later bind mounts made without following links, labelled")

    # the bind mount itself, from and onto what was opened without following
    # a link a user could have put there (a user namespace, where unshare
    # works: CI and most machines; chrooted to a directory of the test, so
    # that its root owns all there is). A link owned by root, reached
    # through directories only root can change, is followed (as the kernel
    # would): impermanence setups have /persist -> /nix/persist or /home ->
    # /persist/home. Not one in a directory others can write, nor one below
    # one (a user could have moved root's directory with it there), nor
    # more than 40. (A user's own link: tests/relabel-run.py, as a user.)
    check = (
        "import importlib.util, os, sys\n"
        "spec = importlib.util.spec_from_file_location('relabel', sys.argv[1])\n"
        "r = importlib.util.module_from_spec(spec)\n"
        "spec.loader.exec_module(r)\n"
        "os.chroot(sys.argv[2])\n"
        "os.chdir('/')\n"
        "def bound(src, dst):\n"
        "    prepare = r.detached([], (src, dst))\n"
        "    rd, wr = os.pipe()\n"
        "    pid = os.fork()\n"
        "    if pid == 0:\n"
        "        try:\n"
        "            prepare()\n"
        "            os.write(wr, ' '.join(os.listdir('/dst')).encode())\n"
        "        except BaseException as e:\n"
        "            print(repr(e), file=sys.stderr)\n"
        "        finally:\n"
        "            os._exit(0)\n"
        "    os.close(wr)\n"
        "    os.waitpid(pid, 0)\n"
        "    with os.fdopen(rd) as f:\n"
        "        return f.read()\n"
        "assert bound('/src', '/dst') == 'f'\n"
        "os.symlink('/src', '/lnk')\n"
        "os.symlink('src', '/rel')\n"
        "os.makedirs('/sub')\n"
        "os.symlink('../dst', '/sub/up')\n"
        "assert bound('/lnk', '/dst') == 'f', 'root-owned link'\n"
        "assert bound('/rel', '/sub/up') == 'f', 'relative root-owned links'\n"
        "os.makedirs('/open/d')\n"
        "os.symlink('/src', '/open/lnk')\n"
        "os.symlink('/src', '/open/d/lnk')\n"
        "for mode in (0o777, 0o775):\n"
        "    os.chmod('/open', mode)\n"
        "    assert bound('/open/lnk', '/dst') == '', oct(mode)\n"
        "    assert bound('/open/d/lnk', '/dst') == '', 'below ' + oct(mode)\n"
        "os.chmod('/open', 0o1777)\n"
        "assert bound('/open/lnk', '/dst') == 'f', 'root-owned link in a sticky directory'\n"
        "os.symlink('loop2', '/loop1')\n"
        "os.symlink('loop1', '/loop2')\n"
        "for i in range(41):\n"
        "    os.symlink(f'c{i + 1}' if i < 40 else 'src', f'/c{i}')\n"
        "for bad in ('/loop1', '/c0'):\n"
        "    try:\n"
        "        r.open_nofollow(bad)\n"
        "        sys.exit(bad + ' opened')\n"
        "    except OSError as e:\n"
        "        assert e.errno == 40, e\n"
        "os.close(r.open_nofollow('/c1'))\n"
        "assert r.make('/lnk/new/x', True) and os.path.isdir('/src/new/x')\n"
        "os.chmod('/open', 0o777)\n"
        "assert not r.make('/open/lnk/y', True) and not os.path.exists('/src/y')\n"
    )
    d = os.path.join(tmp, "b")
    os.makedirs(os.path.join(d, "src"))
    os.makedirs(os.path.join(d, "dst"))
    os.chmod(d, 0o755)
    open(os.path.join(d, "src", "f"), "w").close()
    if subprocess.run(["unshare", "-Urm", "true"], capture_output=True).returncode == 0:
        r = subprocess.run(
            # (d a mount of its own: the new root, made private by detached)
            ["unshare", "-Urm", "sh", "-c", 'mount --bind "$0" "$0" && exec "$@"', d]
            + [sys.executable, "-I", "-c", check, relabel_py, d],
            capture_output=True,
            text=True,
        )
        assert r.returncode == 0, (r.stdout, r.stderr)
        print("ok   a bind mount made from what was opened; through root's links only")
    else:
        print("skip a bind mount (no user namespaces here)")

    # The first boot as nixos-init has it: a root with the store and the
    # machine's own directories, and neither /dev nor /proc (nothing was
    # labelled once, for want of a /dev/null). For real, chrooted: whatever
    # else the tool comes to need shows here.
    bare = os.path.join(tmp, "bare")
    for d in ("nix/store", "etc", "home/a", "var/lib", "tool"):
        os.makedirs(os.path.join(bare, d))
    for f in (relabel_py, os.path.join(os.path.dirname(relabel_py), "selinux_lib.py"), fc):
        shutil.copy(f, os.path.join(bare, "tool"))
    python = os.path.realpath(sys.executable)
    with open(os.path.join(bare, "tool", "setfiles"), "w") as f:
        f.write(
            f"#!{python} -I\nimport sys\nopen('/walked', 'a').write(sys.argv[-1] + '\\n')\n"
            "print('/x has no default label')\n"
        )
    os.chmod(os.path.join(bare, "tool", "setfiles"), 0o755)
    # (--rbind: in Nix's sandbox each store path is a mount of its own)
    enter = 'mount --rbind /nix/store "$0/nix/store" && exec chroot "$0" "$@"'
    if (
        python.startswith("/nix/store/")
        and subprocess.run(["unshare", "-Urm", "true"], capture_output=True).returncode == 0
    ):
        r = subprocess.run(
            ["unshare", "-Urm", "sh", "-c", enter, bare, python, "-I", "/tool/relabel.py", "--boot"]
            + ["--file-contexts", "/tool/file_contexts", "--setfiles", "/tool/setfiles"],
            input="2 1 8:1 / /sysroot rw,relatime - ext4 /dev/x rw\n",
            capture_output=True,
            text=True,
        )
        assert r.returncode == 0, (r.stdout, r.stderr)
        with open(os.path.join(bare, "walked")) as f:
            assert "/" in f.read().split("\n"), r.stdout
        assert os.path.exists(os.path.join(bare, "var/lib/selinux/.relabelled")), r.stdout
        assert "no default label" not in r.stdout, r.stdout
        print("ok   the first boot labels a root that has neither /dev nor /proc yet")
    else:
        print("skip a root without /dev (no user namespaces, or a Python outside the store)")
print("OK")
