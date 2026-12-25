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
- the one permissive boot (--first-boot): the first labelling of a machine,
  also after one that was cut off, failed or was given up, and never again:
  not with the state directory or the trigger files changed, nor where that
  directory is lost at each boot, nor on a machine that has labels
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

import errno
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
    # the mounts that have a label, and where the store's records are
    labels = os.path.join(tmp, "labels")
    open(labels, "w").close()
    store_state = os.path.join(tmp, "store-state")
    roots_links = os.path.join(tmp, "roots-links")
    journal = os.path.join(tmp, "journal")
    os.makedirs(journal)
    # relabel.py with /.autorelabel, the journal and the labels of homes
    # where the test has them (a home "has a label" when its name says so)
    wrapped = os.path.join(tmp, "wrapped.py")
    pid_file = os.path.join(tmp, "pid")
    covered, no_cover = os.path.join(tmp, "covered"), os.path.join(tmp, "no-cover")
    label_failed, synced = os.path.join(tmp, "label-failed"), os.path.join(tmp, "synced")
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
            f"relabel.STORE_STATE = {store_state!r}\n"
            f"listed = lambda: open({labels!r}).read().split()\n"
            "relabel.labelled_mount = lambda m: m.path in listed()\n"
            # (mounts nothing: the real one runs in a namespace, below)
            "def cover_config():\n"
            f"    if os.path.exists({no_cover!r}):\n"
            "        raise OSError('no cover')\n"
            f"    open({covered!r}, 'w').close()\n"
            "relabel.cover_config = cover_config\n"
            f"relabel.LABEL_FAILED = {label_failed!r}\n"
            # what is on disk before the tool goes on
            "real_fsync = os.fsync\n"
            "def fsync(fd):\n"
            f"    with open({synced!r}, 'a') as f:\n"
            "        f.write(os.readlink(f'/proc/self/fd/{fd}') + '\\n')\n"
            "    real_fsync(fd)\n"
            "os.fsync = fsync\n"
            "relabel.has_label = lambda p: p.endswith('labelled')\n"
            # (the links that count as root's: here all are the user's)
            f"roots = lambda: open({roots_links!r}).read().split()\n"
            "real_linked = relabel.linked\n"
            "relabel.linked = lambda p: None if p in roots() else real_linked(p)\n"
            "sys.exit(relabel.main())\n"
        )
    open(roots_links, "w").close()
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

    # The permissive boot of the first labelling. The state directory lies on
    # the machine's root (tree), or as `mounts` says.
    os.makedirs(store_state)
    copy = os.path.join(store_state, "first-boot")
    first = "--permissive-first-boot"

    def permissive(state, cmdline="quiet"):
        """--first-boot, as the initrd runs it after --boot: whether this boot
        is permissive, which needs the cover, and what it says"""
        if os.path.exists(covered):
            os.unlink(covered)
        r = subprocess.run(
            [sys.executable, "-I", wrapped, relabel_py, "--file-contexts", fc]
            + ["--setfiles", fake, "--state", state, first, "--first-boot"]
            + ["--cmdline", cmdline],
            capture_output=True,
            text=True,
        )
        assert r.returncode in (0, 1) and not r.stderr, (r.returncode, r.stdout, r.stderr)
        assert os.path.exists(covered) == (r.returncode == 0), r.stdout
        return r.returncode == 0, r.stdout

    def fresh(name, labelled=(), has_copy=False):
        """a state directory of a machine, whose mounts `labelled` have labels"""
        with open(labels, "w") as f:
            f.write("\n".join(labelled))
        if os.path.exists(copy):
            os.unlink(copy)
        if has_copy:
            put(copy, "used\n")
        state = os.path.join(tree, "states", name)
        os.makedirs(state)
        return state

    def put(path, text=""):
        with open(path, "w") as f:
            f.write(text)

    def tries(state):
        """the full passes counted so far, or None"""
        path = os.path.join(state, ".relabel-attempts")
        if not os.path.exists(path):
            return None
        with open(path) as f:
            return int(f.read())

    def came_up(state):
        """what a boot that came up with SELinux leaves (selinux-record-boot,
        and the labels)"""
        put(os.path.join(state, "boots"), "aaaa\n")
        put(labels, tree)

    failing = os.path.join(tmp, "setfiles-fail")
    put(failing, "#!/bin/sh\necho 'Error obtaining file context handle' >&2\nexit 255\n")
    dying = os.path.join(tmp, "setfiles-cut-off")
    put(dying, f"#!/bin/sh\n{kill_tool}\n")
    for f in (failing, dying):
        os.chmod(f, 0o755)

    state = fresh("new")
    assert boot(state, extra=[first])[0]
    open(synced, "w").close()
    ok, out = permissive(state)
    assert ok and "this boot is permissive, the next one enforces" in out, out
    assert "failed" not in out, out
    # (both notes are used up, on disk: each file, then the directory its
    # name is in)
    notes = [os.path.join(state, "first-boot"), copy]
    for path in notes:
        with open(path) as f:
            assert f.read() == "used\n", path
    with open(synced) as f:
        got = f.read().split("\n")[:-1]
    assert got == [x for p in notes for x in (p + ".tmp", os.path.dirname(p))], got
    # not twice, whatever asks for a full pass
    came_up(state)
    for trigger in (None, autorelabel, f"{state}/autorelabel"):
        if trigger:
            put(trigger, "-F")
        assert boot(state, extra=[first])[0] == bool(trigger) and not permissive(state)[0], trigger
    assert boot(state, "autorelabel", extra=[first])[0] and not permissive(state)[0]
    # a boot without SELinux in between (selinux-autorelabel-mark)
    os.unlink(os.path.join(state, ".relabelled"))
    assert boot(state, extra=[first])[0] and not permissive(state)[0]
    # a pass that fails, and one given up
    os.unlink(os.path.join(state, ".relabelled"))
    for attempt in (1, 2, 3):
        assert boot(state, extra=[first], setfiles=failing, code=1)[0] and not permissive(state)[0]
        assert tries(state) == (attempt if attempt < 3 else None), attempt
    assert os.path.exists(os.path.join(state, "relabel-gave-up")) and not permissive(state)[0]
    assert not boot(state, extra=[first])[0]
    # the state directory gone, or emptied and the note written anew
    shutil.rmtree(state)
    os.makedirs(state)
    full, _, out = boot(state, extra=[first])
    assert full and "was labelled before" in out and not permissive(state)[0], out
    note = os.path.join(state, "first-boot")
    # (the copy next to the store's records says it is used, or is gone too,
    # or a boot came up: the note alone is not enough)
    for copy_says, boots_file in (("used\n", False), (None, False), ("started\n", True)):
        for path, text in ((copy, copy_says), (state + "/boots", "aaaa\n" if boots_file else None)):
            if text:
                put(path, text)
            elif os.path.exists(path):
                os.unlink(path)
        put(note, "started\n")
        assert not permissive(state)[0] and not os.path.exists(note), (copy_says, boots_file)
    # cut off between using up the two notes: this one says "used" already
    put(copy, "started\n")
    put(note, "used\n")
    os.unlink(os.path.join(state, "boots"))
    assert not permissive(state)[0] and not permissive(state)[0]
    print("ok   one permissive boot for the first labelling, never again")

    # cut off (a power failure): that boot never came up, the next one is it
    state = fresh("cut-off")
    boot(state, extra=[first], setfiles=dying, code=-9)
    put(labels, tree)
    assert boot(state, extra=[first])[0] and permissive(state)[0]
    # cut off between the two notes, before anything was labelled
    state = fresh("cut-off-notes")
    put(copy, "started\n")
    assert boot(state, extra=[first])[0] and permissive(state)[0]
    # cut off three times: given up, and said what comes next. That boot tries
    # again, or it would enforce with nothing labelled
    state = fresh("cut-off-3")
    for attempt in (1, 2, 3):
        boot(state, extra=[first], setfiles=dying, code=-9)
        assert tries(state) == attempt
    boot(state, extra=[first], code=1)
    ok, out = permissive(state)
    assert ok and "labelling failed" in out and "tries it again and enforces" in out, out
    came_up(state)
    full, runs, _ = boot(state, extra=[first])
    assert full and f"- {tree}" in runs and not permissive(state)[0], runs
    assert not os.path.exists(os.path.join(state, "relabel-gave-up")) and not boot(state)[0]
    # failed, or killed by itself (no memory): permissive, and the next boot not
    for name, tool, code in (("failed", failing, 1), ("killed", dying, -9)):
        state = fresh(name)
        boot(state, extra=[first], setfiles=tool, code=code)
        ok, out = permissive(state)
        assert ok and "tries it again and enforces" in out, out
        came_up(state)
        boot(state, extra=[first], setfiles=tool, code=code)
        assert not permissive(state)[0], name
    print("ok   ... also when the labelling was cut off or failed, and says what comes next")

    # machines that had SELinux before, as far as can be seen: / emptied at
    # every boot and the state directory not kept (another file system has
    # labels, or only the records of the store are left); a disk with labels
    other = os.path.join(tree, "other")
    os.makedirs(other)
    disks = mountinfo + f"3 2 8:2 / /sysroot{other} rw shared:2 - ext4 /dev/y rw\n"
    state = fresh("emptied", labelled=[other])
    out = boot(state, extra=[first], mounts=disks)[2]
    assert other in out and not permissive(state)[0], out
    # ... but not the store's directory at a second place (/persist/nix/store),
    # which its own labeller labelled just before, nor one inside it. What
    # does count: another directory of that disk, one above the store, and
    # another disk
    for dev, root, permits in (
        ("8:4", "/nix/store", True),
        ("8:4", "/nix/store/x", True),
        ("8:4", "/nix/store-old", False),
        ("8:4", "/nix", False),
        ("8:5", "/nix/store", False),
    ):
        twice = mountinfo + "4 2 8:4 /nix/store /sysroot/nix/store rw shared:3 - ext4 /dev/z rw\n"
        twice += f"5 2 {dev} {root} /sysroot{other} rw shared:3 - ext4 /dev/z rw\n"
        state = fresh(f"store-twice-{dev}-{root}".replace("/", "_"), labelled=[other])
        out = boot(state, extra=[first], mounts=twice)[2]
        assert (other in out.partition("labelled before")[2]) != permits, (dev, root, out)
        assert permissive(state)[0] == permits, (dev, root, out)
    state = fresh("emptied-too", has_copy=True)
    assert boot(state, extra=[first])[0] and not permissive(state)[0]
    # one without labels, put into a machine that enforced
    state = fresh("disk", labelled=[tree])
    came_up(state)
    assert boot(state, extra=[first], mounts=disks)[0] and not permissive(state)[0]
    # the state directory on a tmpfs, or read-only: the note would be lost
    for name, fs in (("tmpfs", "tmpfs t rw"), ("ro", "ext4 /dev/z ro")):
        state = fresh(name)
        own = mountinfo + f"3 2 8:3 / /sysroot{state} rw shared:2 - {fs}\n"
        out = boot(state, extra=[first], mounts=own)[2]
        assert "is not kept across boots" in out and not permissive(state)[0], (name, out)
    # (kept, but its disk is at a second place too, where the homes are: that
    # is where its files are labelled)
    state = fresh("second-place")
    data = os.path.join(tree, "data")
    both = mountinfo + "".join(
        f"{i} 2 8:3 / /sysroot{at} rw shared:2 - ext4 /dev/z rw\n"
        for i, at in enumerate((state, data), 3)
    )
    out = boot(state, extra=[first, f"--user-home={data}/home/alice"], mounts=both)[2]
    assert f"{state}: shows files that are labelled at another path" in out, out
    assert "is not kept" not in out and permissive(state)[0], out
    # an enforcing machine whose files came back without labels (a backup):
    # each of its records tells
    for name in ("boots", "applied", "relabel-gave-up"):
        state = fresh("restored-" + name)
        put(os.path.join(state, name), "x\n")
        put(autorelabel)
        out = boot(state, extra=[first])[2]
        assert f"{state}/{name}" in out and not permissive(state)[0], (name, out)
    # the mode given at the boot menu decides, also when a first labelling
    # that was cut off left its notes. It uses nothing up
    for word in ("enforcing=1", "enforcing=0"):
        state = fresh("cmdline-" + word)
        cmdline = f"quiet {word}"
        assert boot(state, cmdline, extra=[first])[0] and not permissive(state, cmdline)[0]
        assert not os.path.exists(os.path.join(state, "first-boot"))
        state = fresh("cmdline-cut-off-" + word)
        boot(state, extra=[first], setfiles=dying, code=-9)
        assert boot(state, cmdline, extra=[first])[0] and not permissive(state, cmdline)[0], word
        assert permissive(state)[0], word
    # (only the word itself, as libselinux reads it)
    state = fresh("cmdline-other")
    other_word = "androidboot.enforcing=1 noenforcing=1"
    assert boot(state, other_word, extra=[first])[0] and permissive(state, other_word)[0]
    # a permissive configuration (no --permissive-first-boot) notes nothing
    state = fresh("permissive")
    assert boot(state)[0] and not os.path.exists(os.path.join(state, "first-boot"))
    # a note that cannot be used up: enforcing, now and later
    state = fresh("stuck")
    assert boot(state, extra=[first])[0]
    os.makedirs(os.path.join(state, "first-boot.tmp"))
    assert not permissive(state)[0] and not permissive(state)[0]
    # the cover cannot be made: enforcing, and the note is used up
    state = fresh("no-cover")
    assert boot(state, extra=[first])[0]
    put(no_cover)
    ok, out = permissive(state)
    assert not ok and "this boot enforces" in out and "enforcing=0" in out, out
    os.unlink(no_cover)
    assert not permissive(state)[0]
    # the store could not be labelled (selinux-label): said with its way out
    state = fresh("store-failed")
    assert boot(state, extra=[first])[0]
    put(label_failed)
    ok, out = permissive(state)
    assert ok and "labelling failed" in out and "enforcing=0" in out, out
    os.unlink(label_failed)
    print("ok   ... not on a machine that had labels, nor where the note would be lost")

    # -F asked for, and given up: the next boot tries again with -F
    state = fresh("gave-up-with-F")
    put(autorelabel, "-F")
    for _ in range(3):
        boot(state, extra=[first], setfiles=failing, code=1)
    assert permissive(state)[0] and not os.path.exists(autorelabel)
    assert f"F {tree}" in boot(state, extra=[first])[1]
    # ... and a pass not asked for with -F leaves nothing of an earlier one
    # behind, which failed
    put(autorelabel, "-F")
    boot(state, extra=[first], setfiles=failing, code=1)
    assert os.path.exists(os.path.join(state, "relabel-late-force"))
    put(autorelabel)
    boot(state, extra=[first])
    assert not os.path.exists(os.path.join(state, "relabel-late-force"))
    print("ok   -F lasts until a full pass has gone through with it, and no longer")

    open(labels, "w").close()
    state = os.path.join(tmp, "s1")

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
    # one made later from a symbolic link: the aliases know the link, not what
    # it leads to. Homes are not labelled as the other place, all else is
    os.symlink("home", os.path.join(tree, "homes"))
    os.symlink("a", os.path.join(tree, "link-a"))
    exports = {x: os.path.join(tree, "export", x) for x in ("homes", "link-a")}
    linked = [x for k, v in exports.items() for x in ("--bind", os.path.join(tree, k), v)]
    linked.append(f"--user-home={new_home}")

    def planned(extra, mounts):
        """the paths --plan names"""
        cmd = [sys.executable, "-I", wrapped, relabel_py, "--plan", "--file-contexts", fc]
        cmd += ["--setfiles", fake, *extra]
        r = subprocess.run(cmd, input=mounts, capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        return [x.split(" ")[0] for x in r.stdout.splitlines()]

    with open(roots_links, "w") as f:
        f.write("\n".join(os.path.join(tree, x) for x in ("homes", "link-a")))
    walks = planned(linked, mountinfo)
    assert exports["link-a"] in walks and exports["homes"] not in walks, walks
    with open(roots_links, "w") as f:
        f.write(os.path.join(tree, "homes"))
    full, runs, out = boot(os.path.join(tmp, "s-linked"), extra=linked)
    assert full and f"{exports['homes']}: shows files that are labelled at another" in out, out
    assert not [x for x in runs if exports["homes"] in x and not x.startswith("F ")], runs
    print("ok   homes mounted later from a symbolic link are left alone")
    # a disk at two places, with the homes seen at the second: what is made
    # from the first one later is walked where it will be, but for homes
    persist, data, log, srv = (os.path.join(tree, x) for x in ("persist", "data", "log", "srv"))
    both = mountinfo + "".join(
        f"{i} 2 8:3 / /sysroot{at} rw shared:2 - ext4 /dev/z rw\n"
        for i, at in enumerate((persist, data), 3)
    )
    binds = ["--bind", f"{persist}/log", log, "--bind", f"{persist}/home", srv]
    walks = planned([*binds, f"--user-home={data}/home/alice"], both)
    assert sorted(walks) == sorted([tree, data, log]), walks
    print("ok   ... and what else a disk with homes holds is labelled where it is used")
    # a home whose source another user swapped for a link to a mount of its own:
    # that mount is labelled all the same
    os.makedirs(log)
    swapped = os.path.join(tree, "swapped")
    os.symlink(log, swapped)
    apart = mountinfo + f"3 2 8:4 / /sysroot{log} rw shared:3 - ext4 /dev/l rw\n"
    bob = os.path.join(tree, "home", "bob")
    walks = planned(["--bind", swapped, bob, f"--user-home={bob}"], apart)
    assert log in walks, walks
    print("ok   a user's link keeps no other mount from being labelled")
    spec = importlib.util.spec_from_file_location("relabel", relabel_py)
    relabel = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(relabel)
    # whether a mount has a label: only a clear no is one
    m = types.SimpleNamespace(path="/x")
    getxattr = relabel.os.getxattr
    for error, want in ((errno.ENODATA, False), (errno.ENOENT, False), (errno.EIO, True)):

        def failing_getxattr(*a, error=error, **kw):
            raise OSError(error, os.strerror(error))

        relabel.os.getxattr = failing_getxattr
        assert relabel.labelled_mount(m) is want, error
    relabel.os.getxattr = lambda *a, **kw: b"x"
    assert relabel.labelled_mount(m)
    relabel.os.getxattr = getxattr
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
    elif os.environ.get("CI") == "true":
        # (CI allows them: just test-applier's first test needs them too)
        sys.exit("FAIL a bind mount: no user namespaces here, and CI has them")
    else:
        print("SKIPPED a bind mount (no user namespaces here)")

    # The cover of /etc/selinux that makes the boot permissive, for real: in a
    # namespace, chrooted to a root as the initrd has it (no /proc, /etc/selinux
    # links into the store), and read as PID 1 reads it, by the real libselinux
    # where LIBSELINUX names it (the dev shell does).
    cover = (
        "import contextlib, ctypes, importlib.util, io, os, sys\n"
        "lib = os.environ.get('LIBSELINUX')\n"
        "lib = lib and ctypes.CDLL(lib)\n"
        "spec = importlib.util.spec_from_file_location('relabel', sys.argv[1])\n"
        "r = importlib.util.module_from_spec(spec)\n"
        "spec.loader.exec_module(r)\n"
        "umount2 = ctypes.CDLL(None, use_errno=True).umount2\n"
        "os.chroot(sys.argv[2])\n"
        "os.chdir('/')\n"
        "conf = '/etc/selinux/config'\n"
        "def mode():\n"
        "    text = open(conf).read()\n"
        "    said = {'SELINUX=enforcing': 1, 'SELINUX=permissive': 0}[text.split('\\n')[1]]\n"
        "    assert 'SELINUXTYPE=targeted\\n' in text, text\n"
        "    if lib:\n"
        "        n = ctypes.c_int(-9)\n"
        "        assert lib.selinux_getenforcemode(ctypes.byref(n)) == 0 and n.value == said, n\n"
        "    return said\n"
        "def refused(why):\n"
        "    try:\n"
        "        r.cover_config()\n"
        "    except OSError as e:\n"
        "        assert why in str(e), e\n"
        "    else:\n"
        "        sys.exit('covered: ' + why)\n"
        "    assert mode() == 1 and not os.path.exists('/run/selinux-first-boot'), why\n"
        "assert mode() == 1\n"
        "store = open('/store/config').read()\n"
        "r.cover_config()\n"
        "assert mode() == 0\n"
        # everything else is there as before, and the store untouched
        "assert sorted(os.listdir('/etc/selinux')) == ['config', 'semanage.conf', 'targeted']\n"
        "assert open('/etc/selinux/targeted/policy/policy.35').read() == 'policy'\n"
        "assert os.readlink('/etc/selinux/semanage.conf') == '/etc/static/selinux/semanage.conf'\n"
        "assert open('/store/config').read() == store\n"
        "assert os.stat(conf).st_mode & 0o777 == 0o644\n"
        "assert os.stat('/etc/selinux').st_mode & 5 == 5\n"
        # what selinux-first-boot.service does
        "assert umount2(b'/etc/selinux', 2) == 0\n"
        "assert mode() == 1 and umount2(b'/etc/selinux', 2) != 0\n"
        # a second time (the initrd's /run is new at each boot; what is left of
        # another does not matter)
        "open('/run/selinux-first-boot/etc/other', 'w').close()\n"
        "r.cover_config()\n"
        "assert mode() == 0 and not os.path.exists('/etc/selinux/other')\n"
        "assert umount2(b'/etc/selinux', 2) == 0\n"
        # not with a policy that is not there: PID 1 would go on without any
        "os.rename('/store/policy/policy', '/store/policy/gone')\n"
        "refused('policy')\n"
        "os.rename('/store/policy/gone', '/store/policy/policy')\n"
        "os.rename('/store/policy/policy/policy.35', '/store/p')\n"
        "refused('no policy')\n"
        "os.rename('/store/p', '/store/policy/policy/policy.35')\n"
        # nor with a configuration it does not understand
        "os.rename('/store/config', '/store/config.0')\n"
        "open('/store/config', 'w').write('#\\nSELINUXTYPE=targeted\\n')\n"
        "conf = '/store/config.0'\n"
        "lib = None\n"
        "refused('SELINUX=')\n"
        "os.rename('/store/config.0', '/store/config')\n"
        # the mount fails (nothing in /run can be bind mounted): the boot
        # enforces, says so, and that was the one permissive boot
        "mount = ctypes.CDLL(None, use_errno=True).mount\n"
        "assert mount(None, b'/run', None, 0x20000, None) == 0\n"
        "conf = '/etc/selinux/config'\n"
        "refused('/etc/selinux')\n"
        "note = '/var/lib/selinux/first-boot'\n"
        "open(note, 'w').write('started\\n')\n"
        "sys.argv = ['relabel', '--file-contexts', '/none', '--setfiles', '/none']\n"
        "sys.argv += ['--first-boot']\n"
        "for says in ('SELinux: cannot make this boot permissive, so this boot enforces', ''):\n"
        "    out = io.StringIO()\n"
        "    with contextlib.redirect_stdout(out):\n"
        "        assert r.main() == 1\n"
        "    out = out.getvalue()\n"
        "    assert out.startswith(says) and bool(out) == bool(says), out\n"
        "    assert 'is permissive' not in out, out\n"
        "    assert open(note).read() == 'used\\n' and mode() == 1\n"
        "    assert not os.path.exists('/run/selinux-first-boot')\n"
        # nor on the disk: /run is not mounted, and would keep it
        "assert umount2(b'/run', 2) == 0\n"
        "refused('/run')\n"
        "assert os.listdir('/run') == []\n"
    )
    d = os.path.join(tmp, "c")
    for x in ("etc/selinux", "static/selinux", "store/policy/policy", "run", "var/lib/selinux"):
        os.makedirs(os.path.join(d, x))
    os.chmod(d, 0o755)
    os.symlink("/static", os.path.join(d, "etc", "static"))
    for name, target in (("config", "config"), ("semanage.conf", "s"), ("targeted", "policy")):
        os.symlink("/store/" + target, os.path.join(d, "static/selinux", name))
        os.symlink("/etc/static/selinux/" + name, os.path.join(d, "etc/selinux", name))
    put(os.path.join(d, "store/s"))
    put(os.path.join(d, "store/config"), "#\nSELINUX=enforcing\nSELINUXTYPE=targeted\n")
    put(os.path.join(d, "store/policy/policy/policy.35"), "policy")
    if subprocess.run(["unshare", "-Urm", "true"], capture_output=True).returncode == 0:
        r = subprocess.run(
            ["unshare", "-Urm", "sh", "-c"]
            + ['mount -t tmpfs none "$0/run" && exec "$@"', d]
            + [sys.executable, "-I", "-c", cover, relabel_py, d],
            capture_output=True,
            text=True,
        )
        assert r.returncode == 0, (r.stdout, r.stderr)
        asked = (
            "libselinux" if os.environ.get("LIBSELINUX") else "SKIPPED libselinux, only the file"
        )
        print(f"ok   the permissive boot's configuration, over /etc/selinux ({asked})")
    elif os.environ.get("CI") == "true":
        sys.exit(
            "FAIL the permissive boot's configuration: no user namespaces here, and CI has them"
        )
    else:
        print("SKIPPED the permissive boot's configuration (no user namespaces here)")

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
        print("SKIPPED a root without /dev (no user namespaces, or a Python outside the store)")
print("OK")
