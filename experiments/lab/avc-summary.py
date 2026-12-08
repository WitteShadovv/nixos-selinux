#!/usr/bin/env python3
"""Summarise SELinux AVC denials from audit.log / journal / dmesg text.

usage: avc-summary.py [--by rule|source|target|class] [--top N] [--show-paths] FILE...

Groups denials so that systematic causes stand out. A "rule" is
(source type, target type, class) with the union of denied permissions.
"""

import argparse
import collections
import re
import sys

AVC = re.compile(
    r"avc:\s+denied\s+\{([^}]*)\}\s+for\s+(.*?)scontext=(\S+)\s+tcontext=(\S+)\s+tclass=(\S+)(?:\s+permissive=(\d))?"
)
KV = re.compile(r'(\w+)=("[^"]*"|\S+)')


def ctype(ctx):
    parts = ctx.split(":")
    return parts[2] if len(parts) > 2 else ctx


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="+")
    ap.add_argument("--by", choices=["rule", "source", "target", "class", "pair"], default="rule")
    ap.add_argument("--top", type=int, default=60)
    ap.add_argument(
        "--show-paths", action="store_true", help="show example comm/name/path per rule"
    )
    ap.add_argument("--source", help="only this source type")
    ap.add_argument("--target", help="only this target type")
    args = ap.parse_args()

    rules = collections.defaultdict(set)  # (s, t, c) -> perms
    counts = collections.Counter()
    examples = collections.defaultdict(list)
    total = 0
    seen = set()
    for fn in args.files:
        f = sys.stdin if fn == "-" else open(fn, errors="replace")
        for line in f:
            m = AVC.search(line)
            if not m:
                continue
            perms, rest, s, t, c, _ = m.groups()
            # the same record often shows up in both kmsg and audit.log
            ts = re.search(r"audit\((\d+\.\d+:\d+)\)", line)
            key = (ts.group(1) if ts else line, s, t, c, perms)
            if key in seen:
                continue
            seen.add(key)
            s, t = ctype(s), ctype(t)
            if args.source and s != args.source:
                continue
            if args.target and t != args.target:
                continue
            total += 1
            k = (s, t, c)
            rules[k].update(perms.split())
            counts[k] += 1
            if len(examples[k]) < 3:
                kv = dict(KV.findall(rest))
                ex = " ".join(f"{a}={kv[a]}" for a in ("comm", "name", "path", "dev") if a in kv)
                if ex and ex not in examples[k]:
                    examples[k].append(ex)

    print(f"{total} denials, {len(rules)} distinct (source,target,class) rules")
    if args.by == "rule":
        for k, n in counts.most_common(args.top):
            s, t, c = k
            print(f"{n:6d}  {s:32s} {t:32s} {c:16s} {{ {' '.join(sorted(rules[k]))} }}")
            if args.show_paths:
                for ex in examples[k]:
                    print(f"          {ex}")
    else:
        idx = {
            "source": lambda k: k[0],
            "target": lambda k: k[1],
            "class": lambda k: k[2],
            "pair": lambda k: (k[1], k[2]),
        }[args.by]
        agg = collections.Counter()
        nrules = collections.Counter()
        for k, n in counts.items():
            agg[idx(k)] += n
            nrules[idx(k)] += 1
        for key, n in agg.most_common(args.top):
            print(f"{n:6d} denials {nrules[key]:4d} rules  {key}")


if __name__ == "__main__":
    main()
