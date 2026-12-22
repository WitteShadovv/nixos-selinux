"""What tools/image-file-contexts.py writes for a fake policy and manifest:
python3 -I tests/image-file-contexts.py tools/image-file-contexts.py   (just test-applier)"""

import os
import re
import subprocess
import sys
import tempfile

TOOL = sys.argv[1]
CTX = "system_u:object_r:{}:s0"
DEFAULT = CTX.format("bin_t")


def check(name, ok, detail=""):
    if not ok:
        print(f"FAIL {name}\n{detail}")
        sys.exit(1)
    print(f"ok   {name}")


def write(path, text=""):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)


def run(top, fc, manifest, *extra):
    out = os.path.join(top, "out")
    p = subprocess.run(
        [
            sys.executable,
            "-I",
            TOOL,
            "--file-contexts",
            fc,
            "--manifest",
            manifest,
            "--default-context",
            DEFAULT,
            "--out",
            out,
            "--store",
            os.path.join(os.path.dirname(manifest), "store"),
            *extra,
        ],
        capture_output=True,
        text=True,
    )
    return p, out


with tempfile.TemporaryDirectory() as top:
    policy = os.path.join(top, "policy", "file_contexts")
    write(
        policy,
        "/etc(/.*)?\t\tsystem_u:object_r:etc_t:s0\n"
        "/nix/store\t-d\tsystem_u:object_r:bin_t:s0\n"
        "/nix/store/.+\t\t\t<<none>>\n",
    )
    for name in ("homedirs", "local", "subs", "subs_dist"):
        write(f"{policy}.{name}", f"# {name}\n")
    # compiled: libselinux would prefer it to the changed text
    write(f"{policy}.bin", "compiled")

    store = os.path.join(top, "store")
    sshd = os.path.join(store, "aaa-openssh", "bin", "sshd")
    empty = os.path.join(store, "bbb-pkg", "share", "empty")
    spaced = os.path.join(store, "ccc-pkg", "share", "a file  with blanks")
    odd = os.path.join(store, "ddd-pkg-1.0", "lib", "a.b+c[1](x){y}|z^$?*\\w")
    accents = os.path.join(store, "ddd-pkg-1.0", "lib", "caf\u00e9\u00a0au\u2003lait")
    systemd = os.path.join(store, "eee-systemd", "lib", "systemd", "systemd")
    init = os.path.join(store, "fff-nixos-system", "init")
    for path in (sshd, spaced, odd, accents, systemd, init):
        write(path, "content")
    write(empty)
    link = os.path.join(store, "aaa-openssh", "bin", "link")
    os.symlink("/", link)
    manifest = os.path.join(top, "manifest.tsv")
    write(
        manifest,
        f"{CTX.format('sshd_exec_t')}\t{sshd}\n"
        f"{CTX.format('usr_t')}\t{empty}\n"
        f"{CTX.format('usr_t')}\t{spaced}\n"
        f"{CTX.format('lib_t')}\t{odd}\n"
        f"{CTX.format('ld_so_t')}\t{accents}\n"
        f"{CTX.format('init_exec_t')}\t{systemd}\n"
        f"{CTX.format('ssh_exec_t')}\t{link}\n"
        f"{CTX.format('ssh_home_t')}\t{store}/gone\n",
    )

    p, out = run(top, policy, manifest, "--alias", f"{init}={systemd}")
    check("runs", p.returncode == 0, p.stdout + p.stderr)
    with open(os.path.join(out, "file_contexts")) as f:
        text = f.read()
    lines = text.splitlines()
    specs = {}
    for line in lines:
        if line and not line.startswith("#"):
            fields = line.split()
            specs[fields[0]] = fields[-1]

    check("the store's <<none>> is gone", "<<none>>" not in text, text)
    check("the store's content gets the default", specs.get("/nix/store/.+") == DEFAULT, text)
    check("the rest of the policy is kept", specs.get("/etc(/.*)?") == CTX.format("etc_t"), text)
    check(
        "/nix/store itself is kept",
        "/nix/store\t-d\tsystem_u:object_r:bin_t:s0" in lines,
        text,
    )

    def spec_of(path):
        """the line written for path, unescaped as libselinux reads it"""
        for spec, ctx in specs.items():
            if re.fullmatch(spec, path):
                if spec not in ("/nix/store/.+", "/etc(/.*)?", "/nix/store"):
                    return spec, ctx
        return None, None

    spec, ctx = spec_of(sshd)
    check("a manifest path: its label", ctx == CTX.format("sshd_exec_t"), text)
    # nothing but escaped characters: libselinux takes it as a literal path
    check("... as a literal path", re.sub(r"\\(.)", r"\1", spec or "") == sshd, spec)
    check("an empty file: left to the default", spec_of(empty) == (None, None), text)
    # (left out are empty files, of which Nix makes one inode, nothing else)
    check("a symlink: its label", spec_of(link)[1] == CTX.format("ssh_exec_t"), text)
    check("a path that is not there: its label", spec_of(f"{store}/gone")[1], text)
    spec, ctx = spec_of(spaced)
    check("blanks in a path: one field, still exact", ctx == CTX.format("usr_t"), text)
    check("... written as character codes", spec and " " not in spec and "\t" not in spec, spec)
    check("... matching nothing else", not re.fullmatch(spec or "", spaced + "x"), spec)
    spec, ctx = spec_of(odd)
    check("regex characters in a path: escaped", ctx == CTX.format("lib_t"), text)
    check("... matching nothing else", not re.fullmatch(spec or "", odd[:-1] + "W"), spec)
    # libselinux refuses the whole file for one, and compares bytes
    check("no byte that is not ASCII", text.isascii(), text)
    spec = next((s for s, ctx in specs.items() if ctx == CTX.format("ld_so_t")), "")
    check(
        "... written as character codes",
        re.fullmatch(spec.encode("utf-8"), accents.encode("utf-8")),
        spec,
    )
    check(
        "an alias: the label of what it is a copy of", spec_of(init)[1] == CTX.format("init_exec_t")
    )

    copied = sorted(os.listdir(out))
    check(
        "the siblings are copied, not the compiled file",
        copied
        == [
            "file_contexts",
            "file_contexts.homedirs",
            "file_contexts.local",
            "file_contexts.subs",
            "file_contexts.subs_dist",
        ],
        str(copied),
    )

    # a manifest line that is not well formed (a name with a line break)
    bad = os.path.join(top, "bad.tsv")
    write(bad, f"{CTX.format('usr_t')}\t{store}/x\n{CTX.format('shadow_t')}\t/etc/shadow\n")
    p, _ = run(os.path.join(top, "third"), policy, bad)
    check("a manifest line that is not well formed: an error", p.returncode != 0, p.stdout)

    write(policy, "/etc(/.*)?\t\tsystem_u:object_r:etc_t:s0\n")
    p, _ = run(os.path.join(top, "second"), policy, manifest)
    check("a policy without the store's line: an error", p.returncode != 0, p.stdout)
