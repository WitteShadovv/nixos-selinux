"""The fake setfiles of tests/relabel-run.py against the real one: what it
prints and the exit status it gives, for each case that test relies on.
python3 -I tests/setfiles-contract.py tools/relabel.py tests/relabel-run.py
(just test-applier; setfiles from PATH: the dev shell's is the module's own,
pkgs/setfiles, whose build looks at a link on the way with any nixpkgs)

For each case the real setfiles runs the way tools/relabel.py runs it (-C -q
-A -T, and -n -v for a dry run) on a scratch tree, and the fake's message
for it (quoted from tests/relabel-run.py, which must still hold it) is
filled in with the same path. Both must exit with the same status, and
relabel.py must read both the same way: the same kind of message, the same
file named, whether the run went through. (Names that are not literal, `*`
and the like, are tests/relabel-glob.py's.)

- dry run (-n -v): `Would relabel <path> from <old> to <new>` on stdout,
  status 0 (<old> is `<no context>` for a file without one); nothing when the
  label is right
- the walked directory cannot be read: `Could not read <dir>: <why>`, status
  1 (0 without SELinux), not gone through
- a directory below it cannot be opened: `Could not open <dir>: <why>.`,
  status 1, gone through, the directory named
- the walked directory is gone: `open(<dir>) failed: <why>`, status 255,
  gone through
- a link anywhere on the way: status 255, not gone through, and nothing
  behind it is looked at (`open(<dir>) failed: <why>`, since libselinux 3.12
  `<dir>: an intermediate path component is a symbolic link (not followed)`)
- a symbolic link given itself is labelled itself, wherever it leads
- no file contexts: status 255, not gone through
- without -C a file it could not label is status 255 (the fake refuses to
  run without -C)
- a directory cycle (a bind mount in a user namespace): status 255, since
  libselinux 3.12 a message, and the walk goes on without it
- an exclusion that does not exist: a warning relabel.py leaves out
- labelling for real (only without SELinux, so not on a machine that runs
  it: there the kernel would check and keep labels): a file it may not
  label is `Could not set context for <path>:  <why>`, status 1 or 0; one it
  labels is `Relabeled <path> from <old> to <new>` (a user namespace's tmpfs)

A case this cannot run here (root, no user namespaces, SELinux enabled) says
SKIPPED and why; with CI=true it fails instead."""

import errno
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tempfile

spec = importlib.util.spec_from_file_location("relabel", sys.argv[1])
relabel = importlib.util.module_from_spec(spec)
spec.loader.exec_module(relabel)
with open(sys.argv[2]) as f:
    FAKE = f.read()

real = shutil.which("setfiles")
assert real, "setfiles is not on PATH (nix develop)"
CI = os.environ.get("CI") == "true"
ENOENT = os.strerror(errno.ENOENT)
# relabel.py's options (run_setfiles' cmd)
FLAGS = ["-C", "-q", "-A", "-T", "1"]
skipped = []


def skip(name, why):
    if CI:
        print(f"FAIL {name}: cannot run here ({why}), and CI should be able to")
        sys.exit(1)
    print(f"SKIPPED {name}: {why}")
    skipped.append(name)


def setfiles(fc, *paths, dry=True, flags=FLAGS):
    cmd = [real, *flags, *(["-n", "-v"] if dry else []), fc, *paths]
    return subprocess.run(cmd, capture_output=True, text=True, errors="surrogateescape")


def fake(template, *args):
    """The fake's message, as tests/relabel-run.py prints it"""
    assert template in FAKE, f"tests/relabel-run.py's fake no longer prints {template!r}"
    return template.replace(r"\\n", "\n") % args


def first(stderr):
    """the first message, without the program's name in front (relabel.py's
    PREFIX); it must have that name in front"""
    line = next(x for x in stderr.split("\n") if x.strip())
    assert line.startswith(f"{real}: "), f"no program name in front: {line!r}"
    stripped = re.sub(relabel.PREFIX, "", line)
    assert stripped == line[len(real) + 2 :], (line, stripped)
    return stripped


def same(name, r, codes, template, *args, walked, went, kind=None, path=None):
    """the real run r (which walked `walked`) and the fake's message: a
    status the fake gives (codes), the same kind of message and reason, the
    same verdict for relabel.py; the real one names `path`"""
    msg = first(r.stderr)
    want = fake(template, *args)
    codes = codes if isinstance(codes, tuple) else (codes,)
    assert r.returncode in codes, f"{name}: real setfiles exits {r.returncode}, not {codes}: {r}"
    code = r.returncode
    k_real, k_fake = relabel.named(msg), relabel.named(want)
    pick = lambda k: k and (k[0], k[2])  # noqa: E731
    assert pick(k_real) == pick(k_fake), (name, msg, want, k_real, k_fake)
    if kind is not None:
        assert k_real and k_real[0] == kind and k_real[1] == path, (name, k_real)
    assert relabel.through(code, r.stderr, walked) is went, (name, code, r.stderr)
    assert relabel.through(code, want, walked) is went, (name, code, want)
    print(f"ok   {name}: status {code}, {msg!r}")


selinux_on = os.path.exists("/sys/fs/selinux/enforce")
root = os.geteuid() == 0

with tempfile.TemporaryDirectory() as tmp:
    tmp = os.path.realpath(tmp)
    top = os.path.join(tmp, "tree")
    os.makedirs(os.path.join(top, "a", "b"))
    os.makedirs(os.path.join(top, "u", "x"))
    for d in ("a", "a/b", "u/x"):
        open(os.path.join(top, d, "f"), "w").close()
    fc = os.path.join(tmp, "file_contexts")
    # (a context the policy of a machine with SELinux knows: setfiles checks)
    with open(fc, "w") as f:
        f.write(f"{re.escape(tmp)}/none(/.*)?\t<<none>>\n")
        f.write(f"{re.escape(tmp)}(/.*)?\tsystem_u:object_r:user_home_t:s0\n")

    # a dry run: what would change, on stdout; relabel.py's dry-run reading
    r = setfiles(fc, top)
    assert r.returncode == 0 and r.stderr == "", r
    fake_line = fake(r"Would relabel %s from a_t to b_t\\n", top).rstrip("\n")
    form = re.compile(r"^Would relabel (.+) from (.+) to (\S+)$")
    assert form.match(fake_line), fake_line
    lines = [x for x in r.stdout.split("\n") if x]
    seen = {m.group(1) for m in map(form.match, lines) if m}
    assert len(lines) == len(seen) and f"{top}/a/b/f" in seen and top in seen, r.stdout
    print("ok   dry run: 'Would relabel <path> from <old> to <new>' on stdout, status 0")
    # the label already right (the fake's SAME): nothing printed. Here that
    # needs files with a label; without SELinux that is the labelling below.
    try:
        ctx = os.getxattr(top, "security.selinux").rstrip(b"\0").decode()
    except OSError:
        ctx = None
    if ctx:
        right = os.path.join(tmp, "right")
        with open(right, "w") as f:
            f.write(f"{re.escape(top)}(/.*)?\t{ctx}\n")
        r = setfiles(right, os.path.join(top, "a"))
        assert (r.returncode, r.stdout, r.stderr) == (0, "", ""), r
        print("ok   dry run: nothing differs, nothing printed, status 0")

    # an exclusion that does not exist: a warning only, which relabel.py
    # leaves out (relabel.py passes the ones it needs)
    r = setfiles(fc, top, flags=[*FLAGS, "-e", os.path.join(top, "nope")])
    assert r.returncode == 0, r
    w = [x for x in r.stderr.split("\n") if x]
    assert w and all(relabel.EXCLUDE_WARNING.match(x) for x in w), r.stderr
    assert relabel.through(0, r.stderr, top), r.stderr
    print(f"ok   an exclusion that does not exist: {w[0]!r}, left out")

    # the walked directory gone; a symbolic link on the way to it
    gone = os.path.join(tmp, "gone")
    r = setfiles(fc, gone)
    same("gone", r, 255, r"open(%s) failed: %s\\n", gone, ENOENT, walked=gone, went=True)
    os.symlink(top, os.path.join(tmp, "lnk"))
    os.symlink("../a", os.path.join(top, "u", "rel"))
    for via in (os.path.join(tmp, "lnk", "a"), os.path.join(top, "u", "rel", "b", "f")):
        r = setfiles(fc, via)
        assert (r.returncode, r.stdout) == (255, ""), f"setfiles followed a link: {r}"
        msg = first(r.stderr)
        why = relabel.named(msg)
        assert (
            msg == f"{via}: an intermediate path component is a symbolic link (not followed)"
            or (why and why[:2] == ("open", via) and why[2] != ENOENT)
        ), r.stderr
        assert not relabel.through(255, r.stderr, via), r.stderr
        print(f"ok   a link on the way (the fake's eloop): status 255, {msg!r}")
    os.unlink(os.path.join(top, "u", "rel"))

    # a symbolic link given itself: labelled itself, not what it leads to
    os.symlink("private/none", os.path.join(tmp, "dangling"))
    for name in ("lnk", "dangling"):
        link = os.path.join(tmp, name)
        r = setfiles(fc, link)
        said = [m.group(1) for m in map(form.match, r.stdout.split("\n")) if m]
        assert (r.returncode, r.stderr, said) == (0, "", [link]), r
    print("ok   a symbolic link given itself: only the link, status 0")

    # no file contexts (the fake's fail): fatal
    r = setfiles(os.path.join(tmp, "missing"), top)
    assert r.returncode == 255 and r.stderr, r
    assert not relabel.through(255, r.stderr, top)
    want = fake("Error obtaining file context handle")
    assert not relabel.through(255, want, top)
    print(f"ok   no file contexts: status 255, {r.stderr.strip()!r}")

    # what cannot be read (as root it can)
    if root:
        skip("directories that cannot be read", "running as root")
    else:
        u = os.path.join(top, "u")
        os.chmod(u, 0)
        try:
            r = setfiles(fc, top)
            same(
                "a directory below the walked one cannot be opened",
                r,
                1,
                r"Could not open %s/a/b: Permission denied.\\n",
                top,
                walked=top,
                went=True,
                kind="reach",
                path=u,
            )
            assert first(r.stderr) in relabel.messages(r.stderr)[0], r.stderr
            # without -C: fatal (the fake will not run without it)
            r2 = setfiles(fc, top, flags=FLAGS[1:])
            assert r2.returncode == 255 and r2.stderr == r.stderr, (r, r2)
            print("ok   without -C a file it cannot label: status 255")
        finally:
            os.chmod(u, 0o755)
        os.chmod(top, 0)
        try:
            r = setfiles(fc, top)
            same(
                "the walked directory cannot be read",
                r,
                # (1 here, 0 on a machine without SELinux: the fake gives both)
                (0, 1),
                r"Could not read %s: Permission denied\\n",
                top,
                walked=top,
                went=False,
            )
        finally:
            os.chmod(top, 0o755)

    # a directory cycle (the fake's forged mode prints the message)
    assert "Directory cycle on %s." in FAKE
    if subprocess.run(["unshare", "-Urm", "true"], capture_output=True).returncode != 0:
        skip("a directory cycle", "no user namespaces here")
    else:
        loop = os.path.join(top, "a", "loop")
        os.makedirs(loop)
        # (the arguments of sh: $0 the tree, $1 the loop, then setfiles)
        r = subprocess.run(
            ["unshare", "-Urm", "sh", "-c", 'mount --bind "$0" "$1" && shift && exec "$@"']
            + [top, loop, real, *FLAGS, "-n", "-v", fc, top],
            capture_output=True,
            text=True,
        )
        msgs = [re.sub(relabel.PREFIX, "", x) for x in r.stderr.split("\n")]
        assert f"Directory cycle on {loop}." in msgs, r
        if r.returncode == 255:
            assert not relabel.through(255, r.stderr, top)
            print("ok   a directory cycle: status 255, not gone through")
        else:
            assert r.returncode == 0 and relabel.through(0, r.stderr, top), r
            seen = {m.group(1) for m in map(form.match, r.stdout.split("\n")) if m}
            assert f"{top}/a/b/f" in seen and f"{top}/u/x/f" in seen, r
            assert not any(x.startswith(loop + "/") for x in seen), r
            print("ok   a directory cycle: status 0, left out, the walk went on")
        os.rmdir(loop)

    # labelling for real: never where SELinux runs (the kernel's policy would
    # decide, and the labels would be real)
    if selinux_on:
        skip("labelling", "SELinux is enabled here: only dry runs")
    elif root:
        skip("a file it may not label", "running as root")
    else:
        # security.* without CAP_SYS_ADMIN: EPERM (the fake's immutable file)
        f = os.path.join(top, "a", "f")
        r = setfiles(fc, f, dry=False)
        same(
            "a file it may not label",
            r,
            # (0 without SELinux: -C gives 0 or 1 for files it could not label,
            # relabel.py reads both alike; the fake gives 1)
            (0, 1),
            r"Could not set context for %s/odd\\nname:  Operation not permitted\\n",
            # (the fake's file is named "odd\nname" and lies in the same directory)
            os.path.dirname(f),
            walked=f,
            went=True,
            kind="set",
            path=f,
        )
    if not selinux_on:
        if subprocess.run(["unshare", "-Urm", "true"], capture_output=True).returncode != 0:
            skip("labelling in a user namespace", "no user namespaces here")
        else:
            m = os.path.join(tmp, "m")
            os.makedirs(m)
            # labelled, its label read back, then a dry run that finds it right
            script = (
                'mount -t tmpfs t "$0" && : > "$0/f" && "$1" -C -q -A -T 1 -v "$2" "$0/f"'
                ' && getfattr -h --absolute-names --only-values -n security.selinux "$0/f" && echo'
                ' && "$1" -C -q -A -T 1 -n -v "$2" "$0/f"'
            )
            r = subprocess.run(
                ["unshare", "-Urm", "sh", "-c", script, m, real, fc],
                capture_output=True,
                text=True,
            )
            assert r.returncode == 0, r
            out = r.stdout.split("\n")
            done = rf"^Relabeled {re.escape(m)}/f from .+ to \S+:user_home_t:s0$"
            assert re.match(done, out[0]) and "user_home_t" in out[1], r
            # (the dry run after it: nothing)
            assert out[2:] == [""] and r.stderr == "", r
            print(f"ok   labelling: {out[0]!r}, status 0; then a dry run prints nothing")

print("OK" + (f" ({len(skipped)} SKIPPED)" if skipped else ""))
