"""Check the names a configuration gives the policy build against the policy.

Usage: check-names.py POLICY < REQUESTS

Each request line is "<kind>\t<option>\t<name>", kind one of boolean, domain,
port type or user. Every name the policy does not have is reported on one line
naming the option, with the closest name the policy has; the exit status is
then 1. So is a type of another kind: the policy takes a file's type as a
permissive domain, or a domain as a port's type, without a word, and neither
does anything. An older name of a type (an alias) names today's.
"""

import difflib
import subprocess
import sys

FLAGS = {
    "boolean": ["-b"],
    "domain": ["-a", "domain", "-x"],
    "port type": ["-a", "port_type", "-x"],
    "type": ["-t"],
    "user": ["-u"],
}


def names(policy, kind, *name):
    out = subprocess.run(
        ["seinfo", "--flat", *FLAGS[kind], *name, policy],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    # (-a ... -x: a line "attribute <name>;", then its types)
    return {
        line.strip()
        for line in out.splitlines()
        if line.strip() and not line.startswith("attribute ")
    }


def main():
    policy = sys.argv[1]
    known = {}
    bad = 0
    for line in sys.stdin:
        if not line.strip():
            continue
        kind, option, name = line.rstrip("\n").split("\t")
        if kind not in known:
            known[kind] = names(policy, kind)
        if name in known[kind]:
            continue
        bad += 1
        typed = kind in ("domain", "port type")
        # seinfo -t <alias> names the type
        now = names(policy, "type", name) if typed else set()
        if now & known[kind]:
            print(f"{option}: {name} is now called {', '.join(sorted(now))}", file=sys.stderr)
            continue
        if now:
            hint = " (a denial's scontext= names one)" if kind == "domain" else ""
            print(f"{option}: {name} is not a {kind}{hint}", file=sys.stderr)
            continue
        close = difflib.get_close_matches(name, known[kind], n=1)
        hint = f" (did you mean {close[0]}?)" if close else ""
        print(f"{option}: the policy has no {kind} {name}{hint}", file=sys.stderr)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
