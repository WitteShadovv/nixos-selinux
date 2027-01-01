"""Commands the module's shell code calls where the PATH is short.

Each context (tests/checks/bare-commands.nix) gives a PATH, scripts to parse and text
that names scripts by store path. A command must be a shell builtin or keyword,
a function of the same script, an existing store path, or on that PATH. A
script named by store path (a writeShellScript, or a writeShellScriptBin's
bin/<name>) is checked as well, with its own PATH if it sets one, else with the
PATH of the code that names it. Once a bare sed in the activation script (whose
PATH has no sed) failed every switch.

With DUMP, each script it checks is also written there (DUMP/NNN.sh, and a line
"NNN.sh: where" in DUMP/index), for checks.generated-shell to lint.

usage: bare-commands.py SPEC.json BUILTINS SHFMT [DUMP]"""

import json
import os
import re
import subprocess
import sys

spec, builtins_file, shfmt, *dump = sys.argv[1:]
dump = dump[0] if dump else None
dumped = {}
BUILTINS = set(open(builtins_file).read().split())
STORE = re.compile(r"/nix/store/[a-z0-9]{32}-[^/\s\"'`;|&<>()$]+(?:/bin/[^/\s\"'`;|&<>()$]+)?")
problems = []


def words(node):
    """The literal text of a word, or None if any part of it is expanded."""
    out = ""
    for p in node.get("Parts", []):
        t = p.get("Type")
        if t in ("Lit", "SglQuoted"):
            out += p["Value"]
        elif t == "DblQuoted":
            inner = words(p)
            if inner is None:
                return None
            out += inner
        else:
            return None
    return out


def walk(node):
    if isinstance(node, dict):
        yield node
        for v in node.values():
            yield from walk(v)
    elif isinstance(node, list):
        for v in node:
            yield from walk(v)


def parse(text, where):
    r = subprocess.run(
        [shfmt, "-ln", "bash", "--to-json"], input=text, capture_output=True, text=True
    )
    if r.returncode != 0:
        problems.append(f"{where}: does not parse: {r.stderr.strip()}")
        return None
    return json.loads(r.stdout)


def resolve(path, dirs, inherited):
    """The directories a PATH value stands for (dirs: what /bin is, in the initrd)."""
    out = []
    for comp in path.split(":"):
        if comp in ("$PATH", "${PATH}"):
            out += inherited
        elif comp in dirs:
            out.append(dirs[comp])
        elif comp:
            out.append(comp)
    return out


def path_value(node):
    """The value of PATH=... or export PATH=..., if this node sets it."""
    assigns = node.get("Assigns", []) if node.get("Type") == "CallExpr" else []
    if node.get("Type") == "DeclClause":
        assigns = [a for a in node.get("Args", []) if "Name" in a]
    if node.get("Type") == "CallExpr" and node.get("Args"):
        return None  # PATH=... cmd: only for that command
    for a in assigns:
        if a.get("Name", {}).get("Value") == "PATH" and "Value" in a:
            v = words(a["Value"])
            if v is None:  # PATH=$PATH:/nix/store/...
                v = "".join(
                    p["Value"] if p.get("Type") == "Lit" else "$PATH" for p in a["Value"]["Parts"]
                )
            return v
    return None


def found(cmd, dirs):
    return any(os.access(os.path.join(d, cmd), os.X_OK) for d in dirs)


def check(text, where, path_dirs, dirs, functions=(), seen=None):
    seen = set() if seen is None else seen
    if dump and text not in dumped:
        dumped[text] = f"{len(dumped):03d}.sh"
        with open(os.path.join(dump, dumped[text]), "w") as f:
            f.write(text)
        with open(os.path.join(dump, "index"), "a") as f:
            f.write(f"{dumped[text]}: {where}\n")
    tree = parse(text, where)
    if tree is None:
        return
    nodes = list(walk(tree))
    funcs = set(functions) | {n["Name"]["Value"] for n in nodes if n.get("Type") == "FuncDecl"}
    for n in nodes:
        v = path_value(n)
        if v is not None:
            path_dirs = resolve(v, dirs, path_dirs)
            break
    for n in nodes:
        if n.get("Type") != "CallExpr" or not n.get("Args"):
            continue
        args = [words(a) for a in n["Args"]]
        # exec/command run their first argument that is no option
        while args and args[0] in ("exec", "command"):
            args = args[1:]
            while args and args[0] and args[0].startswith("-"):
                args = args[1:]
        if not args or args[0] is None:
            continue
        cmd = args[0]
        line = n["Pos"]["Line"]
        if cmd in BUILTINS or cmd in funcs:
            continue
        if cmd.startswith("/nix/store/"):
            if not os.access(cmd, os.X_OK):
                problems.append(f"{where}:{line}: {cmd}: no such program")
        elif "/" in cmd:
            # a path of the running system (/run/current-system/...): no PATH
            # involved; one in the initrd's /bin must be there
            d, b = os.path.split(cmd)
            if d in dirs and not found(b, [dirs[d]]):
                problems.append(f"{where}:{line}: {cmd}: no such program")
        elif not found(cmd, path_dirs):
            problems.append(f"{where}:{line}: {cmd}: not on the PATH here (call it by store path)")
    refs(text, path_dirs, dirs, seen)


def refs(text, path_dirs, dirs, seen):
    """Check the shell scripts a text names by store path."""
    for p in sorted(set(STORE.findall(text))):
        name, _, sub = p[len("/nix/store/") + 33 :].partition("/")
        if sub and sub != f"bin/{name}":
            continue  # a program of a package, not a script of the module's
        key = (p, tuple(path_dirs))
        if key in seen or not os.path.isfile(p):
            continue
        seen.add(key)
        with open(p, errors="replace") as f:
            body = f.read()
        first = body.split("\n", 1)[0]
        if first.startswith("#!") and re.search(r"/(ba)?sh\b", first):
            print(f"  {p}")
            check(body, p, path_dirs, dirs, seen=seen)


for ctx in json.load(open(spec)):
    print(f"{ctx['where']}, and the scripts it names:")
    dirs = ctx.get("dirs", {})
    functions = set()
    if "activation" in ctx:
        # NixOS's activation script: export PATH=/empty; for i in <packages>;
        # do PATH=$PATH:$i/bin:$i/sbin; done, and the functions of what it sources
        act = ctx["activation"]
        pkgs = re.search(r"export PATH=/empty\nfor i in ([^;\n]*); do", act).group(1).split()
        path_dirs = [f"{p}/{b}" for p in pkgs for b in ("bin", "sbin")]
        for n in walk(parse(act, "activation script")):
            if n.get("Type") == "CallExpr" and n.get("Args"):
                a = [words(x) for x in n["Args"]]
                if a[0] in ("source", ".") and len(a) > 1 and a[1]:
                    lib = parse(open(a[1]).read(), a[1])
                    functions |= {
                        f["Name"]["Value"] for f in walk(lib) if f.get("Type") == "FuncDecl"
                    }
    else:
        path_dirs = resolve(ctx["path"], dirs, [])
    for text in ctx.get("scripts", []):
        check(text, ctx["where"], path_dirs, dirs, functions)
    for text in ctx.get("refs", []):
        refs(text, path_dirs, dirs, set())

if problems:
    print("\n".join(sorted(set(problems))), file=sys.stderr)
    sys.exit(1)
