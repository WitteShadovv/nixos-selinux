"""Properties of the parsers that read what file names and programs can shape,
on seeded random input (deterministic; a seed can be given):
python3 -I tests/parser-props.py tools [seed]   (just test-applier)

- the label manifest (selinux_lib.manifest_line -> read_manifest): a name
  round-trips or is refused when written; no line reads as another entry;
- setfiles' messages (relabel.py messages, named, through, execute): names
  made to look like messages never decide whether a run went through, and no
  file outside the run's walk is ever acted on;
- audit records (selinux_lib.denials, selinux-why's selinux_errors): crafted
  comm=, name=, path=, exe=, cwd= values, encoded as the kernel encodes them,
  change no context, class or permission, and decode to what they were;
- bind mounts (relabel.py --bind SOURCE TARGET, and the applied/binds record
  a --since pass reads back): any path round-trips.

Then the mutation check: each MUTANTS entry is a copy of the tools with one
escape or check taken out, and the section that guards it must fail on it
(with `--only SECTION` this runs one section and no mutants)."""

import contextlib
import importlib.util
import io
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile

TOOLS = os.path.abspath(sys.argv[1])
args = sys.argv[2:]
ONLY = None
if args[:1] == ["--only"]:
    ONLY, args = args[1], args[2:]
SEED = int(args[0]) if args else 20261224


def check(name, ok, detail=""):
    if not ok:
        print(f"FAIL {name} (seed {SEED})\n{detail}")
        sys.exit(1)
    print(f"ok   {name}")


def load(name):
    spec = importlib.util.spec_from_file_location(
        name.replace("-", "_"), os.path.join(TOOLS, f"{name}.py")
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def decode(b):
    return b.decode("utf-8", "surrogateescape")


def random_bytes(rng, pieces, n=(1, 8), raw=0.4):
    """pieces and, with the chance raw, any byte but NUL"""
    return b"".join(
        bytes([rng.randrange(1, 256)]) if rng.random() < raw else rng.choice(pieces)
        for _ in range(rng.randint(*n))
    )


CTX = "system_u:object_r:{}:s0"


# -- the label manifest ---------------------------------------------------------


def manifest(rng):
    lib = load("selinux_lib")
    store = "/nix/store"
    # the test's own idea of a name that can be an entry, apart from the tools'
    bad_char = re.compile("[\x00-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff]")

    def entry_ok(path):
        rest = path[len(store) + 1 :]
        return (
            path.startswith(store + "/")
            and not bad_char.search(path)
            and all(c not in ("", ".", "..") for c in rest.split("/"))
        )

    pieces = [b"\t", b"\n", b"\r", b"\\", b"\\n", b"\\t", b"=", b" ", b"a", b"-", b".", b"/"]
    pieces += [b"\xff", b"\xc3", "\u2028".encode(), "\x85".encode(), b"\x1b", b"\x7f"]
    pieces += [f"\t{CTX.format('shadow_t')}\t".encode(), f"\n{CTX.format('shadow_t')}\t".encode()]
    pieces += [b"/nix/store/x-y/etc/shadow", "caf\u00e9".encode(), b".."]
    pieces += [b"a", b"b", b"=", b"\\", b"-", b"_", b"+", b"@", b":"] * 4
    contexts = [CTX.format("bin_t"), "u:r:a_t:s0-s0:c0.c1023", "system_u:object_r:x_t:s0:c1,c2"]
    written = refused = 0
    with tempfile.TemporaryDirectory() as top:
        m = os.path.join(top, "manifest.tsv")
        for _ in range(600):
            want, pairs, text = {}, set(), ""
            for _ in range(rng.randint(1, 6)):
                path = "/nix/store/aaa-x/" + decode(random_bytes(rng, pieces, (1, 4), 0.05))
                ctx = rng.choice(contexts)
                try:
                    line = lib.manifest_line(ctx, path)
                except ValueError:
                    refused += 1
                    if entry_ok(path):
                        check("manifest: a name that can be an entry is written", False, repr(path))
                    continue
                written += 1
                if not entry_ok(path):
                    check("manifest: a name that cannot be an entry is refused", False, repr(path))
                if line.count("\n") != 1 or line.count("\t") != 1:
                    check("manifest: an entry is one line of two fields", False, repr(line))
                want[path] = ctx
                pairs.add((path, ctx))
                text += line
            cut = rng.random() < 0.1 and text
            if cut:
                text = text[: rng.randrange(len(text))]
            with open(m, "w", encoding="utf-8", errors="surrogateescape", newline="") as f:
                f.write(text)
            entries, bad = lib.read_manifest(m)
            if cut:
                # a file cut short: no entry it did not have, a cut line refused
                if not set(entries.items()) <= pairs or (
                    text and not text.endswith("\n") and not bad
                ):
                    check("manifest: a file cut short reads no other entry", False, repr(text))
            elif entries != want or bad:
                check("manifest: what is written reads back the same", False, f"{text!r}\n{bad}")
    check(
        f"manifest: names round-trip or are refused ({written} written, {refused} refused)",
        written > 300 and refused > 300,
    )


# -- setfiles' messages -----------------------------------------------------------


def setfiles_messages(rng):
    relabel = load("relabel")
    sf = "/nix/store/0000-policycoreutils-3.11/bin/setfiles: "
    eperm, eacces, enoent, eio = (os.strerror(e) for e in (1, 13, 2, 5))
    reasons = [eperm, eacces, enoent, eio, os.strerror(95), os.strerror(40)]
    formats = {
        "set": "Could not set context for {}:  {}",
        "read": "Could not read directory {}: {}.",
        "stat": "Could not stat {}: {}.",
        "reach": "Could not open {}: {}.",
        "lstat": "lstat({}) failed: {}",
    }

    def pieces(d):
        out = ["a", "b c", ".", ":", ": ", ":  ", "=", "\\", "(", ")", "\t", "\r", "\udcff"]
        out += ["\n", "\n", "\n\n", sf, d, "/etc/shadow", d + "/x", "/"]
        out += [": " + r for r in reasons] + [":  " + r for r in reasons]
        out += [": " + r + "." for r in reasons] + [") failed: " + r for r in reasons]
        out += [f.format(d, r).split("{")[0] for f in formats.values() for r in (eperm,)]
        out += ["Could not set context for ", "Could not read ", "Could not open ", "open("]
        out += [f"Could not read {d}: {eacces}", f"open({d}) failed: {enoent}"]
        out += [f"Directory cycle on {d}.", "Error obtaining file context handle", "JUNK"]
        # a name that ends one message and starts another, about a file
        # outside the walk, whose reason the real message gives
        out += [f":  {eperm}\nCould not set context for /etc/shadow"]
        return out

    cache = {}

    def name(d, plain):
        if (d, plain) not in cache:
            cache[d, plain] = [p for p in pieces(d) if relabel.plain(p) or not plain]
        ps = cache[d, plain]
        while True:
            n = "".join(rng.choice(ps) for _ in range(rng.randint(1, 6)))
            if "\0" not in n:
                return d + "/" + n

    def text_of(d, plain):
        """(setfiles' stderr from messages about files below d, [(kind,
        path, why)] of those messages)"""
        msgs, said = [], []
        for _ in range(rng.randint(1, 6)):
            kind = rng.choice(list(formats))
            p, why = name(d, plain), rng.choice(reasons)
            said.append((kind, p, why))
            msgs.append((sf if rng.random() < 0.7 else "") + formats[kind].format(p, why))
        return msgs, said

    def lines_of(entries):
        return [x for e in entries for x in e.split("\n") if x.strip()]

    d = "/h"
    for i in range(600):
        plain = rng.random() < 0.4
        msgs, said = text_of(d, plain)
        warn = [f'{sf}Can\'t stat exclude path "/x", {enoent} - ignoring.'] * rng.randint(0, 1)
        text = "\n".join(warn + msgs) + "\n"
        got = relabel.messages(text)
        if lines_of(got) != [x for x in text.split("\n") if x.strip()]:
            check("setfiles: every line is in one message, in order", False, f"{text!r}\n{got}")
        if plain and "\n" not in "".join(p for _, p, _ in said):
            if [relabel.named(x) for x in got[len(warn) :]] != said:
                check("setfiles: a plain name is read as it was", False, f"{text!r}\n{got}")
        # whether the run went through: by the exit status and the first
        # message only, never by what names in later messages make
        for code, first, want in (
            (0, None, True),
            (1, None, True),
            (1, f"{sf}Could not read {d}: {eacces}", False),
            (0, f"Could not read {d}: {eacces}", False),
            (1, f"Could not read directory {d}: {eio}.", True),
            (255, None, False),
            (255, f"{sf}open({d}) failed: {enoent}", True),
            (255, f"open({d}) failed: {eacces}", False),
            (255, f"{sf}Directory cycle on {d}.", False),
            (255, "Error obtaining file context handle", False),
            (rng.choice([-9, 2, 127]), None, False),
        ):
            t = "\n".join(warn + ([first] if first else []) + msgs) + "\n"
            if relabel.through(code, t, d) != want:
                check(f"setfiles: run {i} went through iff {want}", False, f"{code}\n{t!r}")
    check("setfiles: names decide nothing, plain names read as they are", True)

    # execute(), with a fake setfiles: what it acts on lies in the run's walk
    asked, real_immutable = [], relabel.immutable

    def immutable(real, top):
        asked.append((real, top))
        return None

    relabel.immutable = immutable
    with tempfile.TemporaryDirectory() as tmp:
        d = os.path.join(tmp, "h")
        os.makedirs(d)
        state = os.path.join(tmp, "state")
        os.makedirs(state)
        fake = os.path.join(tmp, "setfiles")
        out = os.path.join(tmp, "stderr")
        with open(fake, "w") as f:
            f.write(f'#!/bin/sh\ncat {out} >&2\nexit "$FAKE_CODE"\n')
        os.chmod(fake, 0o755)
        a = type("Args", (), {})()
        a.state, a.setfiles, a.file_contexts = state, fake, os.path.join(tmp, "file_contexts")
        forged = 0
        for i in range(120):
            msgs, _ = text_of(d, rng.random() < 0.3)
            if i % 5 == 0:
                # the classic forgery, with the reason the real message gives
                msgs.append(
                    f"Could not set context for {d}/x:  {eperm}\n"
                    f"Could not set context for /etc/shadow:  {eperm}"
                )
            text = "\n".join(msgs) + "\n"
            forged += "/etc/shadow:  " + eperm in text
            with open(out, "w", encoding="utf-8", errors="surrogateescape") as f:
                f.write(text)
            code = rng.choice([0, 1])
            os.environ["FAKE_CODE"] = str(code)
            asked.clear()
            with (
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                went = relabel.execute(a, [((d, [], [], None), d, [], True)], 1)
            if not went:
                check(f"setfiles: run {i} with forged messages went through", False, repr(text))
            outside = [(p, top) for p, top in asked if not relabel.under(p, d) or top != d]
            if outside:
                check(
                    "setfiles: no flag is looked at outside the walk", False, f"{outside}\n{text!r}"
                )
        relabel.immutable = real_immutable
    check(f"setfiles: execute acts on files in the walk only ({forged} forged)", forged > 24)


# -- audit records ---------------------------------------------------------------


def audit(rng):
    lib = load("selinux_lib")
    why = load("selinux-why")

    def kernel(b):
        """audit_log_untrustedstring: hex (upper case) if any byte is a quote,
        a control character, a space or not ASCII; else in double quotes"""
        if any(c == 0x22 or c < 0x21 or c > 0x7E for c in b):
            return b.hex().upper()
        return '"' + decode(b) + '"'

    pieces = [b"scontext=u:r:evil_t:s0", b"tcontext=u:object_r:shadow_t:s0", b"tclass=file"]
    pieces += [b" scontext=x", b"permissive=1", b"msg=audit(9.9:99)", b"msg=audit(1.0:1):"]
    pieces += [b"avc:  denied  { write } for ", b"{", b"}", b"'", b'"', b"=", b" ", b"\n"]
    pieces += [b"\x1d", b"type=AVC ", b"node=x ", b"414243", b"ABCD", b"/etc/shadow", b"\xff"]
    pieces += [b"pid=1", b"uid=0", b"\\", b"/", b"a", b"x y", b"name=/", b"path=/"]
    types = ["init_t", "sshd_t", "httpd_t", "unconfined_t", "user_home_t", "shadow_t", "etc_t"]
    classes = ["file", "dir", "process", "capability", "unix_stream_socket", "dbus"]
    perms = ["read", "write", "open", "getattr", "execute", "search", "add_name", "send_msg"]

    def context(role):
        level = rng.choice(["s0", "s0-s0:c0.c1023", "s0:c1,c2"])
        return f"{rng.choice(['system_u', 'user_u', 'u'])}:{role}:{rng.choice(types)}:{level}"

    want_avc, want_err, lines, n_hostile = {}, {}, [], 0
    for serial in range(1, 400):
        head = f"msg=audit(1700000000.{serial % 1000:03d}:{serial})"
        node = "node=host " if rng.random() < 0.2 else ""
        comm, exe = random_bytes(rng, pieces, (1, 4)), b"/bin/" + random_bytes(rng, pieces)
        name, cwd = random_bytes(rng, pieces), b"/" + random_bytes(rng, pieces)
        n_hostile += any(c == 0x22 or c < 0x21 or c > 0x7E for c in name)
        records = []
        kind = rng.choice(["AVC", "AVC", "USER_AVC", "SELINUX_ERR"])
        s, t, c = context("system_r"), context("object_r"), rng.choice(classes)
        p = sorted(rng.sample(perms, rng.randint(1, 3)))
        if kind == "AVC":
            hint = rng.choice(["name", "path"])
            avc = (
                f"{node}type=AVC {head}: avc:  denied  {{ {' '.join(p)} }} for  pid={serial}"
                f' comm={kernel(comm)} {hint}={kernel(name)} dev="vda" ino={serial * 7}'
                f" scontext={s} tcontext={t} tclass={c} permissive={rng.choice([0, 1])}"
            )
            if rng.random() < 0.3:
                avc += '\x1dAUID="unset" UID="root" GID="root"'
            records.append(avc)
            paths = []
            for item in range(rng.randint(0, 2)):
                pname = random_bytes(rng, pieces)
                nt = rng.choice(["NORMAL", "PARENT", "CREATE"])
                records.append(
                    f"{node}type=PATH {head}: item={item} name={kernel(pname)} inode={item + 5}"
                    f" dev=fd:00 mode=0100644 ouid=0 ogid=0 rdev=00:00 obj={t} nametype={nt}"
                )
                paths.append((decode(pname), str(item + 5), nt))
            has_cwd = rng.random() < 0.5
            if has_cwd:
                records.append(f"{node}type=CWD {head}: cwd={kernel(cwd)}")
            records.append(
                f"{node}type=SYSCALL {head}: arch=c000003e syscall=257 success=no exit=-13"
                f" pid={serial} comm={kernel(comm)} exe={kernel(exe)} subj={s} key=(null)"
            )
            want_avc[serial] = {
                "perms": p,
                "scontext": s,
                "tcontext": t,
                "tclass": c,
                "comm": decode(comm),
                hint: decode(name),
                "paths": paths,
                "cwd": decode(cwd) if has_cwd else None,
            }
        elif kind == "USER_AVC":
            records.append(
                f"{node}type=USER_AVC {head}: pid=1 uid=81 auid=4294967295 ses=4294967295"
                f" subj=system_u:system_r:system_dbusd_t:s0 msg='avc:  denied  {{ {' '.join(p)} }}"
                f" for msgtype=method_call interface=org.x.Y member=Z dest=org.x spid=2 tpid=3"
                f" scontext={s} tcontext={t} tclass={c} permissive=0 exe={kernel(exe)}"
                f" sauid=0 hostname=? addr=? terminal=?'"
            )
            want_avc[serial] = {
                "perms": p,
                "scontext": s,
                "tcontext": t,
                "tclass": c,
                "comm": decode(exe),
            }
        else:
            records.append(
                f"{node}type=SELINUX_ERR {head}: op=security_compute_sid"
                f" invalid_context={kernel(name)} scontext={s} tcontext={t} tclass={c}"
            )
            records.append(
                f"{node}type=SYSCALL {head}: arch=c000003e syscall=59 success=no exit=-13"
                f" pid={serial} comm={kernel(comm)} exe={kernel(exe)} subj={s} key=(null)"
            )
            want_err[serial] = (lib.ctx_type(s), lib.ctx_type(t), c)
        lines.append((serial, records))

    # the records of events side by side, each event's in its order; the
    # parsers keep the events in the order they first appear
    flat, order = [], []
    while any(r for _, r in lines):
        serial, pick = rng.choice([x for x in lines if x[1]])
        if serial not in order:
            order.append(serial)
        flat.append(pick.pop(0) + ("\n" if rng.random() < 0.5 else ""))
    want_err = [want_err[x] for x in order if x in want_err]
    want_avc = [want_avc[x] for x in order if x in want_avc]
    got = [d for event in lib.events(flat) for d in lib.denials(event)]
    if len(got) != len(want_avc):
        check("audit: one denial per AVC record", False, f"{len(got)} != {len(want_avc)}")
    for g, w in zip(got, want_avc, strict=True):
        for k, v in w.items():
            if g[k] != v:
                check(f"audit: a denial's {k} is what was logged", False, f"{g[k]!r} != {v!r}\n{g}")
    logged = [x for event in lib.events(flat) for _, x in event if why.error_type(x)]
    errs = [(e["source"], e["target"], e["class"]) for e in why.selinux_errors(logged)]
    check("audit: an error's source, target and class are what was logged", errs == want_err)
    check(
        f"audit: crafted values change no context, class or permission ({n_hostile} hex names)",
        n_hostile > 50 and len(got) > 150,
    )


# -- bind mounts -------------------------------------------------------------------


def binds(rng):
    relabel = load("relabel")
    pieces = [b"=", b"\n", b" ", b"\t", b"[", b"]", b'"', b"'", b"\\", b"\\n", b",", b"-"]
    pieces += [b"--bind", b"\xff", "\u2028".encode(), b"a", b"/", b"=/etc/shadow", b"{}"]

    def path():
        return "/" + decode(random_bytes(rng, pieces))

    def old(p):
        return p.replace("\n", "").replace("\r", "")

    with tempfile.TemporaryDirectory() as tmp:
        fc_dir = os.path.join(tmp, "contexts")
        os.makedirs(fc_dir)
        with open(os.path.join(fc_dir, "file_contexts"), "w") as f:
            f.write("/.*\tsystem_u:object_r:default_t:s0\n")
        a = type("Args", (), {})()
        a.state, a.file_contexts = os.path.join(tmp, "state"), os.path.join(fc_dir, "file_contexts")
        seen = []
        real_run, real_argv, real_sync = relabel.run, sys.argv, os.sync
        relabel.run = lambda parsed: seen.append(parsed) or 0
        os.sync = lambda: None  # (record() syncs the whole machine)
        try:
            for i in range(300):
                bs = [(path(), path()) for _ in range(rng.randint(0, 4))]
                # the command line the module writes: --bind SOURCE TARGET
                sys.argv = ["relabel", "--file-contexts", "fc", "--setfiles", "sf"]
                for s, t in bs:
                    sys.argv += ["--bind", s, t]
                seen.clear()
                relabel.main()
                if [tuple(b) for b in seen[0].bind] != bs:
                    check(f"binds: --bind {i} parses as given", False, repr(bs))
                # what a pass records, a later --since reads back
                relabel.record(a, bs)
                back = relabel.recorded_binds(os.path.join(a.state, "applied"))
                if back != set(bs):
                    check(f"binds: record {i} reads back the same", False, f"{bs!r}\n{back!r}")
        finally:
            relabel.run, sys.argv, os.sync = real_run, real_argv, real_sync
        # what versions before kept: lines of SOURCE=TARGET (a source holds
        # no "=" and no line break there; the target may hold "=")
        os.makedirs(os.path.join(tmp, "old"))
        for _ in range(100):
            bs = {(old(path()).replace("=", ""), old(path())) for _ in range(3)}
            with open(os.path.join(tmp, "old", "binds"), "w", errors="surrogateescape") as f:
                f.write("".join(f"{s}={t}\n" for s, t in sorted(bs)))
            if relabel.recorded_binds(os.path.join(tmp, "old")) != bs:
                check("binds: an old record reads as it was written", False, repr(bs))
    check("binds: SOURCE TARGET and the record round-trip any path", True)


SECTIONS = {"manifest": manifest, "setfiles": setfiles_messages, "audit": audit, "binds": binds}

# (section, file, what is taken out, what stays): each must fail its section
MUTANTS = [
    (
        "manifest",
        "selinux_lib.py",
        "if not path.startswith(root) or UNSAFE.search(path):",
        "if not path.startswith(root):",
    ),
    ("manifest", "selinux_lib.py", 'text.endswith("\\n")\n                and ', ""),
    (
        "setfiles",
        "relabel.py",
        "why == os.strerror(1) and under(p, d) and not odd",
        "why == os.strerror(1) and not odd",
    ),
    (
        "setfiles",
        "relabel.py",
        "return not first.startswith(",
        "return all(x not in text for x in",
    ),
    (
        "audit",
        "selinux_lib.py",
        "if k in UNTRUSTED and v and len(v) % 2 == 0",
        "if False and k in UNTRUSTED",
    ),
    ("audit", "selinux_lib.py", "return v[1:-1]", "return v"),
    (
        "audit",
        "selinux_lib.py",
        'cwd = fields(EVENT.sub("", line, count=1), interpreted)',
        'cwd = fields(EVENT.sub("", line), interpreted)',
    ),
    (
        "binds",
        "relabel.py",
        "json.dumps(sorted(binds))",
        '"".join(f"{a}={b}\\n" for a, b in binds)',
    ),
]

for section, run in SECTIONS.items():
    if ONLY in (None, section):
        run(random.Random(f"{SEED} {section}"))

if ONLY is None:
    for section, name, old, new in MUTANTS:
        with tempfile.TemporaryDirectory() as tmp:
            copy = os.path.join(tmp, "tools")
            shutil.copytree(TOOLS, copy, ignore=shutil.ignore_patterns("__pycache__"))
            with open(os.path.join(copy, name)) as f:
                code = f.read()
            check(f"mutant of {name} applies: {old!r}", code.count(old) == 1)
            with open(os.path.join(copy, name), "w") as f:
                f.write(code.replace(old, new))
            p = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    os.path.abspath(__file__),
                    copy,
                    "--only",
                    section,
                    str(SEED),
                ],
                capture_output=True,
                text=True,
            )
            caught = p.returncode == 1 and "FAIL " in p.stdout
            check(
                f"mutant caught by {section}: {old!r} -> {new!r}",
                caught,
                p.stdout[-2000:] + p.stderr[-2000:],
            )
print("OK")
