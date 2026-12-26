"""The label manifest with hostile file names: what compute-labels.py writes and
what every reader (apply-labels.py, image-file-contexts.py, selinux-why.py,
predict-domains.py) accepts, with a fake store and fake file contexts. The
build-time readers refuse a manifest with a bad line; the ones that run on a
machine (apply-labels.py, selinux-why.py) drop the line and go on:
python3 -I tests/label-manifest.py tools   (just test-applier)

A file name can hold any byte but / and NUL, so a store path's file can be
named like a line break and another manifest entry. No such entry may ever
come out of a reader."""

import contextlib
import importlib.util
import io
import os
import random
import re
import subprocess
import sys
import tempfile

TOOLS = os.path.abspath(sys.argv[1])
CTX = "system_u:object_r:{}:s0"
DEFAULT = CTX.format("bin_t")
UNIT = CTX.format("systemd_unit_file_t")
# the test's own idea of a good entry, written apart from the tools' one
GOOD_CTX = re.compile(r"[a-z_]+:[a-z_]+:[a-z0-9_]+:s0(-s0)?(:c[0-9]+([.,]c[0-9]+)*)?")
BAD_CHAR = re.compile("[\x00-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff]")


def check(name, ok, detail=""):
    if not ok:
        print(f"FAIL {name}\n{detail}")
        sys.exit(1)
    print(f"ok   {name}")


def load(name):
    spec = importlib.util.spec_from_file_location(
        name.replace("-", "_"), os.path.join(TOOLS, f"{name}.py")
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def good_entry(path, ctx, store):
    rest = path[len(store) + 1 :] if path.startswith(store + "/") else None
    return (
        rest is not None
        and GOOD_CTX.fullmatch(ctx) is not None
        and not BAD_CHAR.search(path)
        and all(c not in ("", ".", "..") for c in rest.split("/"))
    )


def bad_entries(entries, store):
    return [(p, c) for p, c in entries.items() if not good_entry(p, c, store)]


lm = load("selinux_lib")
rng = random.Random(20261222)

# Pieces of a hostile name: line breaks of every kind, field separators,
# control characters, Unicode line separators and bytes that are not UTF-8.
HOSTILE = [b"\n", b"\r", b"\r\n", b"\t", b"\x0b", b"\x0c", b"\x1b", b"\x7f", b"\x01"]
HOSTILE += ["\x85".encode(), "\u2028".encode(), "\u2029".encode(), b"\xff", b"\xc3", b"\x80"]
PLAIN = [b"a", b"z", b"0", b".", b"-", b"_", b"+", b" ", b":", b"@", "\u00e9".encode()]


def random_name(hostile=0.3):
    while True:
        parts = []
        for _ in range(rng.randint(1, 10)):
            if rng.random() < hostile:
                parts.append(rng.choice(HOSTILE))
            elif rng.random() < 0.05:
                parts.append(f"{CTX.format('shadow_t')}\t/etc/shadow\n".encode())
            else:
                parts.append(rng.choice(PLAIN))
        name = b"".join(parts)
        if name not in (b".", b".."):
            return name


def decode(b):
    return b.decode("utf-8", "surrogateescape")


# -- the format itself --------------------------------------------------------

store = "/nix/store"
check(
    "a plain entry is one line",
    lm.manifest_line(UNIT, "/nix/store/a-x/y") == f"{UNIT}\t/nix/store/a-x/y\n",
)
for path in (
    "/nix/store/a-x/y\n" + CTX.format("shadow_t") + "\t/etc/shadow",
    "/nix/store/a-x/y\r",
    "/nix/store/a-x/\x85",
    "/nix/store/a-x/\u2028",
    "/nix/store/a-x/" + decode(b"\xff"),
    "/nix/store/a-x/../../etc/shadow",
    "/nix/store/a-x//y",
    "/nix/store",
    "/etc/shadow",
    "nix/store/a-x/y",
):
    try:
        lm.manifest_line(UNIT, path)
        check(f"refused to write {path!r}", False)
    except ValueError:
        pass
check("a path that cannot be one line is never written", True)
for ctx in ("", "bin_t", UNIT + "\t/etc/shadow", UNIT + " ", "a:b:c", "a:b:c:s0:x", "a:b:c:s0\n"):
    try:
        lm.manifest_line(ctx, "/nix/store/a-x/y")
        check(f"refused to write context {ctx!r}", False)
    except ValueError:
        pass
check("a context that is not plain is never written", True)

# A carriage return inside a name ends no line: read with universal newlines
# (Python's default, or newline=""), the line below would be two good entries.
with tempfile.TemporaryDirectory() as top:
    m = os.path.join(top, "manifest.tsv")
    with open(m, "w", encoding="utf-8", newline="") as f:
        f.write(f"{UNIT}\t/nix/store/a-x/y\r{UNIT}\t/nix/store/a-x/z\n")
        f.write(f"{UNIT}\t/nix/store/a-x/w\r\n")
        f.write(f"{UNIT}\t/nix/store/a-x/ok\n")
    entries, bad = lm.read_manifest(m)
    check(
        "a carriage return in a name splits no line",
        entries == {"/nix/store/a-x/ok": UNIT} and len(bad) == 2,
        f"{entries}\n{bad}",
    )

# Seeded random lines: a reader never returns a bad entry, keeps every line
# that is good, and says which lines it rejected.
with tempfile.TemporaryDirectory() as top:
    m = os.path.join(top, "manifest.tsv")
    for _ in range(300):
        lines = []
        for _ in range(rng.randint(0, 12)):
            path = "/nix/store/" + "/".join(decode(random_name()) for _ in range(rng.randint(1, 3)))
            ctx = rng.choice([UNIT, CTX.format("sshd_exec_t"), "x:y:z_t:s0-s0:c0.c1023"])
            if rng.random() < 0.2:
                ctx = ctx[: rng.randint(0, len(ctx))] + decode(random_name(0.5))
            lines.append(f"{ctx}\t{path}\n")
        if rng.random() < 0.1:
            lines.append("garbage without a newline")
        text = "".join(lines)
        with open(m, "w", encoding="utf-8", errors="surrogateescape", newline="") as f:
            f.write(text)
        entries, bad = lm.read_manifest(m)
        if bad_entries(entries, store):
            check("random lines: no bad entry is read", False, repr(bad_entries(entries, store)))
        # the test's own reading: each line feed ends a line; a line is good
        # if it has two fields that make a good entry
        physical = text.split("\n")
        tail = physical.pop()
        want = {}
        nbad = bool(tail)
        for one in physical:
            fields = one.split("\t")
            if len(fields) == 2 and good_entry(fields[1], fields[0], store):
                want[fields[1]] = fields[0]
            else:
                nbad += 1
        if entries != want or len(bad) != nbad:
            check("random lines: exactly the good lines are read", False, f"{text!r}\n{bad}")
        # what is read, written again, is read the same
        with open(m, "w", encoding="utf-8", errors="surrogateescape") as f:
            f.write("".join(lm.manifest_line(c, p) for p, c in entries.items()))
        again, bad2 = lm.read_manifest(m)
        if again != entries or bad2:
            check("random lines: what is read writes and reads the same", False, repr(bad2))
check("random lines: only good entries are read, the rest rejected", True)

# -- compute-labels.py on a store with hostile names ----------------------------

cl = load("compute-labels")


class FakeLabeler:
    """A file contexts' answer without libselinux: every file in a unit
    directory is a unit file. Like libselinux's patterns (DOTALL), it takes a
    newline in a name as any other character."""

    def __init__(self, *_):
        self.cache = {}

    def lookup(self, path, mode):
        if path.startswith("/usr/lib/systemd/system/") and len(path) > 24:
            return UNIT
        return None


with tempfile.TemporaryDirectory() as top:
    S = os.path.join(top, "store")
    units = os.path.join(S, "aaa-pkg", "lib", "systemd", "system").encode()
    os.makedirs(units)
    # the classic: a directory named like a line break and another entry
    trap = os.path.join(units, b"x\n" + CTX.format("shadow_t").encode() + b"\t")
    os.makedirs(os.path.join(trap, b"etc"))
    open(os.path.join(trap, b"etc", b"shadow"), "w").close()
    names = [random_name() for _ in range(400)] + [b"plain.service", b"with space.service"]
    made = set()
    for name in names:
        try:
            with open(os.path.join(units, name), "w") as f:
                f.write("[Unit]\n")
            made.add(os.path.join(units, name))
        except OSError:
            pass  # a name made twice
    hostile = [p for p in made if BAD_CHAR.search(decode(p))]
    safe = [p for p in made if not BAD_CHAR.search(decode(p))]
    check("the fake store has hostile and plain names", len(hostile) > 50 and len(safe) > 20)

    store_paths = os.path.join(top, "store-paths")
    with open(store_paths, "w") as f:
        f.write(os.path.join(S, "aaa-pkg") + "\n")
    keep = os.path.join(top, "keep-types")
    with open(keep, "w") as f:
        f.write("systemd_unit_file_t\n")
    manifest = os.path.join(top, "manifest.tsv")
    cl.STORE = S
    cl.FileContexts = FakeLabeler
    sys.argv = [
        "compute-labels",
        "--libselinux=fake",
        "--file-contexts=fake",
        f"--store-paths={store_paths}",
        f"--keep-types={keep}",
        f"--manifest-tsv={manifest}",
    ]
    cl.main()

    with open(manifest, "rb") as f:
        raw = f.read()
    lines = raw.split(b"\n")
    check("one line per plain unit file", len(lines) - 1 == len(safe), f"{len(lines) - 1} lines")
    check(
        "no line is anything but a unit file's label",
        all(line.startswith(UNIT.encode() + b"\t" + S.encode() + b"/") for line in lines[:-1]),
        repr([line for line in lines if not line.startswith(UNIT.encode())][:5]),
    )
    check("no injected label", b"shadow_t" not in raw and b"/etc/shadow\n" not in raw)
    entries, bad = lm.read_manifest(manifest, S)
    check("apply-labels' reader takes every line", not bad, "\n".join(bad[:5]))
    check("... and finds every plain unit file", set(entries) == {decode(p) for p in safe})
    check("... and nothing bad", not bad_entries(entries, S), repr(bad_entries(entries, S)[:5]))

    # apply-labels.py takes it (a dry run labels nothing)
    p = subprocess.run(
        [sys.executable, "-I", os.path.join(TOOLS, "apply-labels.py"), "--dry-run"]
        + [f"--store={S}", f"--manifest={manifest}", f"--default-context={DEFAULT}"]
        + [f"--state={top}/state", f"--tiers-state={top}/tiers"],
        capture_output=True,
        text=True,
    )
    check("apply-labels takes the manifest", p.returncode == 0, p.stdout + p.stderr)
    check("... with every plain unit file", f" specials={len(safe)} " in p.stdout, p.stdout)

# -- every reader, with seeded random manifests ---------------------------------

why = load("selinux-why")
pd = load("predict-domains")


def apply_labels(m, S, top, *extra):
    """apply-labels.py in a dry run: (exit status, {path: context it would set
    other than the default}, stdout, stderr)"""
    p = subprocess.run(
        [sys.executable, "-I", os.path.join(TOOLS, "apply-labels.py"), "--dry-run", "--verbose"]
        + [f"--store={S}", f"--manifest={m}", f"--default-context={DEFAULT}"]
        + [f"--state={top}/state", f"--tiers-state={top}/tiers", *extra],
        capture_output=True,
        text=True,
        errors="surrogateescape",
    )
    sets = {}
    for out in p.stdout.split("\n"):
        path, sep, change = out.rpartition(": ")
        if sep and " -> " in change and not change.endswith(f" -> {DEFAULT}"):
            sets[path] = change.split(" -> ")[1]
    return p.returncode, sets, p.stdout, p.stderr


def image_accepts(m, S, top):
    fc = os.path.join(top, "file_contexts")
    with open(fc, "w") as f:
        f.write("/nix/store/.+\t<<none>>\n")
    p = subprocess.run(
        [sys.executable, "-I", os.path.join(TOOLS, "image-file-contexts.py")]
        + [f"--file-contexts={fc}", f"--manifest={m}", f"--default-context={DEFAULT}"]
        + [f"--out={top}/out", f"--store={S}"],
        capture_output=True,
        text=True,
    )
    if p.returncode != 0:
        return False, p.stdout + p.stderr
    with open(os.path.join(top, "out", "file_contexts"), encoding="utf-8", newline="\n") as f:
        written = f.read().split("# the label manifest\n", 1)[1]
    # one specification per entry; no path breaks a line of it
    ok = all(len(line.split("\t")) == 2 for line in written.splitlines())
    return ok, written


with tempfile.TemporaryDirectory() as top:
    # apply-labels.py and image-file-contexts.py are told where the store is
    # (a dry run still walks it); the others read paths below /nix/store
    S = os.path.join(top, "store")
    os.makedirs(os.path.join(S, "aaa-pkg"))
    store = "/nix/store"
    m = os.path.join(top, "manifest.tsv")
    ms = os.path.join(top, "manifest-s.tsv")
    rejected = accepted = 0
    for i in range(120):
        lines = []
        for _ in range(rng.randint(1, 6)):
            hostile = rng.random() < 0.12
            name = "/aaa-pkg/" + decode(random_name(0.3 if hostile else 0))
            lines.append((rng.choice([UNIT, CTX.format("sshd_exec_t")]), name))
        for path, root in ((m, store), (ms, S)):
            with open(path, "w", encoding="utf-8", errors="surrogateescape", newline="") as f:
                f.write("".join(f"{c}\t{root}{n}\n" for c, n in lines))
        entries, bad = lm.read_manifest(m, store)
        clean = not bad
        rejected += not clean
        accepted += clean

        # apply-labels drops a bad line with a warning and goes on (it runs at
        # boot and before a switch, where a refusal would block the machine)
        rc, _, out, err = apply_labels(ms, S, top)
        if rc != 0 or err.count("rejected line") != len(bad):
            check(f"apply-labels on random manifest {i}: drops bad lines, goes on", False, err)
        if f" special_missing={len(lm.read_manifest(ms, S)[0])} " not in out:
            check(f"apply-labels on random manifest {i}: keeps every good line", False, out)
        ok, out = image_accepts(ms, S, top)
        if ok != clean:
            check(f"image-file-contexts on random manifest {i}: refused iff bad", False, out)
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                labels = pd.Labels(m, "bin_t")
            ok = True
        except SystemExit:
            ok = False
        if ok != clean or (ok and set(labels.by_path) != set(entries)):
            check(f"predict-domains on random manifest {i}: refused iff a line is bad", False)
        files = why.Files(manifest=m)
        with contextlib.redirect_stderr(io.StringIO()):
            files.manifest(store)
        for p in entries:
            if files.manifest(p) != entries[p]:
                check(f"selinux-why on random manifest {i}: reads the good lines", False)
        if bad_entries(files._manifest, store):
            check(f"selinux-why on random manifest {i}: no bad entry", False)
    check(
        f"every reader rejects what is bad, takes what is good ({rejected} bad, {accepted} good)",
        rejected > 20 and accepted > 20,
    )

# -- a manifest from before names were checked ----------------------------------

# selinux-pre-switch runs the running system's labeller on the manifest of the
# system switched to, which may be a generation built before compute-labels
# checked names. Its labeller applies the good lines and drops the rest.
with tempfile.TemporaryDirectory() as top:
    S = os.path.join(top, "store")
    pkg = os.path.join(S, "ccc-old", "bin").encode()
    os.makedirs(pkg)
    good = [b"plain", b"with space", "caf\u00e9".encode()]
    hostile = [b"a\tb", b"a\rb", "a\x85b".encode(), "a\u2028b".encode(), b"a\xe9b"]
    hostile += [b"x\n" + CTX.format("shadow_t").encode() + b"\t" + S.encode() + b"/../etc"]
    for name in good + hostile:
        with open(os.path.join(pkg, name.split(b"\n")[0]), "w") as f:
            f.write("x\n")
    m = os.path.join(top, "manifest.tsv")
    exe = CTX.format("sshd_exec_t")
    with open(m, "wb") as f:
        for name in good + hostile:  # the old writer: f"{ctx}\t{path}\n"
            f.write(exe.encode() + b"\t" + os.path.join(pkg, name) + b"\n")
    rc, sets, _, err = apply_labels(m, S, top, "--deep", "--add-only")
    check("an old writer's manifest: apply-labels goes on", rc == 0, err)
    # (the injected name is two lines: the first, naming .../x, is well formed)
    check(
        "... applies every good line",
        sets == {decode(os.path.join(pkg, n)): exe for n in good + [b"x"]},
        repr(sets),
    )
    check("... and warns of every line it drops", err.count("rejected line") == len(hostile), err)
    # the same generation as the one a switch leaves (--in-use): its labels are
    # kept where the record has them, its bad lines are dropped
    empty = os.path.join(top, "empty.tsv")
    open(empty, "w").close()
    rc, sets, out, err = apply_labels(empty, S, top, f"--in-use={m}")
    check("... also as the system switched from", rc == 0 and " specials=0 " in out, out + err)
    check("... with the same warnings", err.count("rejected line") == len(hostile), err)

# -- the tools leave their own directory alone ----------------------------------

# In the store, selinux_lib.py lies next to each tool. A bytecode cache
# written there (as root, with the store writable) would change a store path.
with tempfile.TemporaryDirectory() as top:
    copy = os.path.join(top, "tools")
    os.makedirs(copy)
    for name in ("selinux_lib.py", "apply-labels.py", "image-file-contexts.py"):
        with open(os.path.join(TOOLS, name)) as src, open(os.path.join(copy, name), "w") as dst:
            dst.write(src.read())
    S = os.path.join(top, "store")
    os.makedirs(S)
    m = os.path.join(top, "manifest.tsv")
    open(m, "w").close()
    p = subprocess.run(
        [sys.executable, "-I", os.path.join(copy, "apply-labels.py"), "--dry-run"]
        + [f"--store={S}", f"--manifest={m}", f"--default-context={DEFAULT}"]
        + [f"--state={top}/state", f"--tiers-state={top}/tiers"],
        capture_output=True,
        text=True,
    )
    check("apply-labels runs from a copy", p.returncode == 0, p.stdout + p.stderr)
    left = sorted(os.listdir(copy))
    check("... and writes nothing next to itself", "__pycache__" not in left, str(left))
