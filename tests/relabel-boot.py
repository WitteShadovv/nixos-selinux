"""What tools/relabel.py --boot decides in the initrd, with a fake setfiles:
python3 -I tests/relabel-boot.py tools/relabel.py   (just test-applier)

- a full pass when none has gone through yet (no .relabelled), when the
  state directory's autorelabel or /.autorelabel is there, with autorelabel
  (or autorelabel=...) on the kernel command line, when the journal's last
  boot is not in the list of boots with SELinux (noticed once), when another
  version of the tool gave up, and when the record of the last pass does not
  have the label written in it (a copy);
  it is not done from its start on, and a full disk does not keep it away
- else: what activation rewrites (--label) with -F, then --since, then the
  home directories (--home) that exist and have no label yet
- a full pass counts an attempt; the others do not
- bind mounts whose paths hold '=' and newlines are kept apart
- the mount points of later bind mounts are made and labelled, not through
  a symbolic link; the bind mount is made from and onto what was opened
  without following one"""

import importlib.util
import os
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
    # relabel.py with /.autorelabel and the labels where the test has them (a
    # home "has a label" when its name says so; LABEL: that of .relabelled)
    wrapped = os.path.join(tmp, "wrapped.py")
    with open(wrapped, "w") as f:
        f.write(
            "import importlib.util, os, sys\n"
            "spec = importlib.util.spec_from_file_location('relabel', sys.argv.pop(1))\n"
            "relabel = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(relabel)\n"
            f"relabel.AUTORELABEL = {autorelabel!r}\n"
            "def label_of(p, real=relabel.label_of):\n"
            f"    if p.startswith({tree!r}):\n"
            "        return 'l' if p.endswith('labelled') else None\n"
            "    return os.environ.get('LABEL') or real(p)\n"
            "relabel.label_of = label_of\n"
            "since = os.environ.get('SINCE')\n"
            "if since:\n"
            "    relabel.since = lambda *a: int(since)\n"
            "sys.exit(relabel.main())\n"
        )
    mountinfo = f"2 1 8:1 / /sysroot{tree} rw,relatime shared:1 - ext4 /dev/x rw\n"
    new_home = os.path.join(tree, "home", "new")
    old_home = os.path.join(tree, "home", "labelled")
    for h in (new_home, old_home):
        os.makedirs(h)
    missing_home = os.path.join(tree, "home", "gone")
    label = [os.path.join(tree, "etc"), os.path.join(tree, "bin")]

    def boot(state, cmdline="", boots=None, extra=(), code=0, setfiles=True, **env):
        if os.path.exists(walked):
            os.unlink(walked)
        cmd = [sys.executable, "-I", wrapped, relabel_py, "--boot"]
        cmd += ["--file-contexts", fc, *(["--setfiles", fake] if setfiles else [])]
        cmd += ["--state", state, "--cmdline", cmdline, *extra]
        cmd += [f"--label={p}" for p in label]
        cmd += [f"--home={h}" for h in (new_home, old_home, missing_home)]
        kw = {"env": {**os.environ, **env}}
        if boots is not None:
            r_fd, w_fd = os.pipe()
            os.write(w_fd, boots.encode())
            os.close(w_fd)
            cmd += ["--boots-fd", str(r_fd)]
            kw["pass_fds"] = (r_fd,)
        r = subprocess.run(cmd, input=mountinfo, capture_output=True, text=True, **kw)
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
    assert full and f"F {tree}" in runs, (runs, out)
    assert os.path.exists(os.path.join(state, ".relabelled"))
    # then: what activation rewrites, --since (nothing changed), new homes
    full, runs, out = boot(state)
    assert not full and every_boot(runs), (runs, out)
    assert not os.path.exists(attempts)
    print("ok   the first boot relabels everything, the next ones what they need to")

    # the triggers of a full pass; each is used up by it
    for trigger in (os.path.join(state, "autorelabel"), autorelabel):
        open(trigger, "w").close()
        full, runs, out = boot(state)
        assert full and f"F {tree}" in runs and not os.path.exists(trigger), (trigger, runs)
        assert not boot(state)[0]
    for cmdline in ("quiet autorelabel", "autorelabel=1 ro", "autorelabel"):
        full, runs, out = boot(state, cmdline)
        assert full and "autorelabel on the kernel command line" in out, (cmdline, out)
    for cmdline in ("noautorelabel", "selinux.autorelabel=1", "quiet"):
        assert not boot(state, cmdline)[0], cmdline
    print("ok   autorelabel in the state directory, /.autorelabel, the kernel command line")

    # the journal's last boot: one with SELinux, one without
    with open(os.path.join(state, "boots"), "w") as f:
        f.write("aaaa\n bbbb \n")
    listed = "IDX BOOT ID FIRST ENTRY LAST ENTRY\n -1 cccc Mon x\n  0 bbbb Tue y\n"
    full, runs, out = boot(state, boots=listed)
    assert not full and every_boot(runs), (runs, out)
    full, runs, out = boot(state, boots=listed.replace("0 bbbb", "0 dddd"))
    assert full and "the last boot (dddd) ran without SELinux" in out, out
    # noticed once, not at every boot for as long as the journal on disk ends
    # with it (Storage=volatile); a later one is
    assert not boot(state, boots=listed.replace("0 bbbb", "0 dddd"))[0]
    assert boot(state, boots=listed.replace("0 bbbb", "0 eeee"))[0]
    # (nor does a full disk keep it from being answered: here, a file that
    # cannot be written)
    os.unlink(os.path.join(state, "boot-without"))
    os.makedirs(os.path.join(state, "boot-without", "x"))
    assert boot(state, boots=listed.replace("0 bbbb", "0 dddd"))[0]
    shutil.rmtree(os.path.join(state, "boot-without"))
    # nothing in the journal: no full pass
    assert not boot(state, boots="")[0]
    # an empty list of boots with SELinux: no full pass
    open(os.path.join(state, "boots"), "w").close()
    assert not boot(state, boots=listed.replace("0 bbbb", "0 dddd"))[0]
    print("ok   a last boot without SELinux relabels everything, once")

    # the record of the last pass holds its label: a copy made without labels
    # has the record, not the label
    def labelled(text):
        with open(os.path.join(state, ".relabelled"), "w") as f:
            f.write(text)

    labelled("a_label\n")
    assert not boot(state, LABEL="a_label")[0]
    full, _, out = boot(state, LABEL="another")
    assert full and "copied or restored without labels" in out, out
    labelled("")  # (as versions before kept it)
    assert not boot(state, LABEL="another")[0]
    print("ok   a copy without labels is relabelled")

    # the splash screen, which hides what follows, is quit before a full pass
    # only, and one that cannot be does not keep the pass from running
    quits = os.path.join(tmp, "quits")
    plymouth = os.path.join(tmp, "plymouth")
    with open(plymouth, "w") as f:
        f.write(f'#!/bin/sh\necho "$*" >> {quits}\nexit 1\n')
    os.chmod(plymouth, 0o755)
    assert not boot(state, extra=("--plymouth", plymouth))[0] and not os.path.exists(quits)
    assert boot(state, "autorelabel", extra=("--plymouth", plymouth))[0]
    with open(quits) as f:
        assert f.read() == "quit\n"
    assert boot(state, "autorelabel", extra=("--plymouth", "/nonexistent"))[0]
    print("ok   a full pass quits the splash screen")

    # a full pass counts an attempt (here: setfiles fails, the next boot
    # tries again)
    failing = os.path.join(tmp, "setfiles-fail")
    with open(failing, "w") as f:
        f.write("#!/bin/sh\necho 'Error obtaining file context handle' >&2\nexit 255\n")
    os.chmod(failing, 0o755)

    def fails(cmdline):
        r = subprocess.run(
            [sys.executable, "-I", wrapped, relabel_py, "--boot", "--file-contexts", fc]
            + ["--setfiles", failing, "--state", state, "--cmdline", cmdline],
            input=mountinfo,
            capture_output=True,
            text=True,
        )
        assert r.returncode == 1, (r.returncode, r.stdout, r.stderr)
        # not done, whatever asked for it: the next boot does it again
        assert not os.path.exists(os.path.join(state, ".relabelled")), os.listdir(state)
        with open(attempts) as f:
            return f.read()

    open(os.path.join(state, "autorelabel"), "w").close()
    assert [fails(""), fails("")] == ["1\n", "2\n"]
    # asked for anew: three times again
    assert fails("autorelabel") == "1\n"
    assert boot(state)[0] and not os.path.exists(attempts)
    print("ok   a full pass at boot counts an attempt")

    # given up on a disk so full that not even that goes on record (here: a
    # directory where the record's .tmp goes): no boot walks, until it is asked
    # for anew, as the notice says; then three times again, not for ever
    os.unlink(os.path.join(state, ".relabelled"))
    in_the_way = os.path.join(state, ".relabelled.tmp")
    os.mkdir(in_the_way)
    trigger = os.path.join(state, "autorelabel")
    for _ in range(2):
        open(trigger, "w").close()
        assert [fails("") for _ in range(3)] == ["1\n", "2\n", "3\n"]
        assert os.path.exists(os.path.join(state, "relabel-gave-up")), os.listdir(state)
        assert not os.path.exists(trigger), os.listdir(state)
        assert boot(state, code=1)[1] == []
    os.rmdir(in_the_way)
    open(trigger, "w").close()
    full, runs, out = boot(state)
    assert f"F {tree}" in runs, (runs, out)
    assert not os.path.exists(os.path.join(state, "relabel-gave-up")), os.listdir(state)
    print("ok   given up on a full disk: asked for again, it runs again")

    # given up: this version does not walk again, another one, which may have
    # the fix, does at its first boot
    os.unlink(os.path.join(state, ".relabelled"))
    assert [fails("") for _ in range(2)] == ["1\n", "2\n"]
    with open(attempts, "w") as f:
        f.write("3\n")
    gave_up = os.path.join(state, "relabel-gave-up")
    assert boot(state, code=1)[1] == [] and os.path.exists(gave_up)
    full, runs, out = boot(state)
    assert not full and every_boot(runs), (runs, out)
    with open(gave_up) as f:
        text = f.read()
    assert text.count(relabel_py) == 1, text
    with open(gave_up, "w") as f:
        f.write(text.replace(relabel_py, "/nix/store/x/relabel.py"))
    full, runs, out = boot(state)
    assert full and f"F {tree}" in runs and "an earlier version gave up" in out, (runs, out)
    assert not os.path.exists(gave_up) and not boot(state)[0]
    with open(gave_up, "w") as f:
        f.write(text.split("\n")[0] + "\n")  # (as versions before kept it)
    assert boot(state)[0] and not boot(state)[0]
    print("ok   given up: another version tries again")

    # bind mounts made later, with '=' and a newline in their paths: kept
    # apart, in the plan and in the record of them (and one in the form
    # versions before kept is read)
    src = os.path.join(tree, "persist", "a=b\nc")
    os.makedirs(src)
    target = os.path.join(tree, "x=y")
    spec = importlib.util.spec_from_file_location("relabel", relabel_py)
    relabel = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(relabel)
    walks = relabel.plan(relabel.parse_mountinfo(mountinfo), binds=[(src, target)])
    assert (target, src) in [(w[0], w[3]) for w in walks], walks
    state = os.path.join(tmp, "s2")
    os.makedirs(state)
    relabel.record(types.SimpleNamespace(state=state, file_contexts=fc), [(src, target)])
    applied = os.path.join(state, "applied")
    assert relabel.recorded_binds(applied) == {(src, target)}
    with open(os.path.join(applied, "binds"), "w") as f:
        f.write("/p/a=/a\n/p/b=/b\n")
    assert relabel.recorded_binds(applied) == {("/p/a", "/a"), ("/p/b", "/b")}
    # cut off by a power failure: all count as new, --since goes on
    with open(os.path.join(applied, "binds"), "w") as f:
        f.write('[["/p/a", "/a"], ["/p/')
    assert relabel.recorded_binds(applied) == set()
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

    # what does not depend on --since is done when that fails or crashes: new
    # homes; the mount points (without them no local-fs.target on a tmpfs root)
    full, runs, out = boot(state, code=1, SINCE="1")
    assert not full and every_boot(runs), (runs, out)
    t2 = os.path.join(tree, "m", "dir2")
    full, runs, out = boot(state, extra=("--bind", os.path.join(p, "dir"), t2), code=1, SINCE="x")
    assert os.path.isdir(t2) and f"F {t2}" in runs, (runs, out)
    # a record that cannot be read: not minutes of relabelling at every boot
    os.unlink(os.path.join(state, ".relabelled"))
    os.mkdir(os.path.join(state, ".relabelled"))
    full, runs, out = boot(state)
    assert not full and every_boot(runs), (runs, out)
    # a path is a name for setfiles, not a pattern; one that is not there to run
    # ends nothing
    full, runs, out = boot(state, extra=("--label", tree + "/{.,x}"))
    assert runs[0].startswith("F " + tree + "/\\{.,x\\} "), runs
    assert boot(state, extra=("--setfiles", "/nonexistent"), setfiles=False)[1] == []
    print("ok   a --since that fails or crashes keeps nothing else from being done")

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
        # the plan goes by names: a source behind root's link counts where it lies,
        # or it is walked there too (as default_t), and on a tmpfs root only there
        "import io, types\n"
        "os.makedirs('/nix/persist/home/a')\n"
        "os.makedirs('/home/a')\n"
        "os.symlink('nix/persist', '/persist')\n"
        "ran = {}\n"
        "def execute(args, runs, *a, **k):\n"
        "    ran.update({x[1]: (x[0][3], x[2]) for x in runs})\n"
        "    return True\n"
        "r.execute = execute\n"
        "os.makedirs('/fc')\n"
        "for root in ('ext4', 'tmpfs'):\n"
        "    sys.stdin = io.StringIO(\n"
        "        f'2 1 0:9 / /sysroot rw - {root} x rw\\n'\n"
        "        '3 2 8:1 / /sysroot/nix rw - ext4 /dev/x rw\\n')\n"
        "    ran.clear()\n"
        "    r.run(types.SimpleNamespace(\n"
        "        boot=False, late=False, since=False, plymouth=None, sysroot='/sysroot',\n"
        "        state='/state', file_contexts='/fc/file_contexts', setfiles='none',\n"
        "        bind=[['/persist/home/a', '/home/a']]))\n"
        "    left_out = [x for _, ex in ran.values() for x in ex]\n"
        "    assert ran.get('/home/a', [''])[0] == '/nix/persist/home/a', (root, ran)\n"
        "    assert '/nix/persist/home/a' in left_out, (root, ran)\n"
        "os.chmod('/open', 0o777)\n"
        "assert not r.make('/open/lnk/y', True) and not os.path.exists('/src/y')\n"
        "assert r.settled('/open/lnk') == '/open/lnk' and r.settled('/lnk') == '/src'\n"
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

    # The first boot as nixos-init has it: a root with the store and the machine's own
    # directories, and neither /dev nor /proc (nothing was labelled once, for want of a
    # /dev/null). For real, chrooted: whatever else the tool comes to need shows here.
    bare = os.path.join(tmp, "bare")
    for d in ("nix/store", "etc", "home/a", "var/lib", "tool"):
        os.makedirs(os.path.join(bare, d))
    for f in (relabel_py, os.path.join(os.path.dirname(relabel_py), "selinux_lib.py"), fc):
        shutil.copy(f, os.path.join(bare, "tool"))
    python = os.path.realpath(sys.executable)
    with open(os.path.join(bare, "tool", "setfiles"), "w") as f:
        f.write(f"#!{python} -I\nimport sys\nopen('/walked', 'a').write(sys.argv[-1] + '\\n')\n")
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
        print("ok   the first boot labels a root that has neither /dev nor /proc yet")
    else:
        print("skip a root without /dev (no user namespaces, or a Python outside the store)")
print("OK")
