#!/usr/bin/env python3
"""Measure how far a service's state directories could be labelled without a
hand-written list (an experiment; nothing here changes a label).

For every unit that runs in a confined domain, the directories systemd creates
for it (StateDirectory=, RuntimeDirectory=, LogsDirectory=, CacheDirectory=,
ConfigurationDirectory=) are looked up as upstream's file_contexts would label
them. Each directory is then one of:

  ok          the domain may already write the type the path gets
  unambiguous the domain may not, but exactly one type it may create entries in
              is one upstream uses below the same base (/var/lib, /run, ...):
              that type could be inferred
  ambiguous   several such types: inference would have to guess
  none        no such type: neither the path nor inference helps

Usage: infer-state-labels.py --policy P --file-contexts FC --libselinux SO
           --units DIR --report report.json [--json out.json]
"""

import argparse
import collections
import ctypes
import json
import os
import re
import stat
import sys

import setools

BASES = {
    "StateDirectory": "/var/lib",
    "RuntimeDirectory": "/run",
    "LogsDirectory": "/var/log",
    "CacheDirectory": "/var/cache",
    "ConfigurationDirectory": "/etc",
}
# domains whose writes say nothing (unconfined, or the service manager's own)
UNCONFINED = {"unconfined_service_t", "init_t", "initrc_t", "unconfined_t", "kernel_t"}
# types every domain may write anyway, never an answer
GENERIC = {"tmp_t", "var_t", "var_lib_t", "var_run_t", "var_log_t", "etc_t", "user_tmp_t"}


class Labeler:
    def __init__(self, so, fc):
        self.lib = ctypes.CDLL(so)
        self.lib.selabel_open.restype = ctypes.c_void_p

        class Opt(ctypes.Structure):
            _fields_ = [("type", ctypes.c_int), ("value", ctypes.c_char_p)]

        opt = Opt(3, fc.encode())  # SELABEL_OPT_PATH
        self.h = self.lib.selabel_open(0, ctypes.byref(opt), 1)
        if not self.h:
            sys.exit("selabel_open failed")
        self.lib.selabel_lookup.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_char_p),
            ctypes.c_char_p,
            ctypes.c_int,
        ]

    def type_of(self, path, mode=stat.S_IFDIR):
        con = ctypes.c_char_p()
        if self.lib.selabel_lookup(self.h, ctypes.byref(con), path.encode(), mode) != 0:
            return None
        return con.value.decode().split(":")[2]


def unit_dirs(units):
    """{unit: [(setting, path)]} from the unit files"""
    out = collections.defaultdict(list)
    for name in sorted(os.listdir(units)):
        if not name.endswith(".service"):
            continue
        path = os.path.join(units, name)
        if not os.path.isfile(path):
            continue
        for line in open(path, errors="replace"):
            m = re.match(r"\s*(\w+Directory)\s*=\s*(.*)", line)
            if not m or m.group(1) not in BASES:
                continue
            for d in m.group(2).split():
                d = d.split(":")[0]  # "dir:mode" or "src:dst" forms
                out[name].append((m.group(1), os.path.join(BASES[m.group(1)], d)))
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for a in ("policy", "file-contexts", "libselinux", "units", "report"):
        ap.add_argument("--" + a, required=True)
    ap.add_argument("--json")
    args = ap.parse_args()

    pol = setools.SELinuxPolicy(args.policy)
    lab = Labeler(args.libselinux, args.file_contexts)
    # predict-domains.py's report: {unit: {"domain": ..., ...}}
    domains = {u: r.get("domain") for u, r in json.load(open(args.report)).items()}

    # types upstream uses below each base, from file_contexts
    below = collections.defaultdict(set)
    for line in open(args.file_contexts):
        parts = line.split()
        if len(parts) < 2 or parts[-1] == "<<none>>":
            continue
        t = parts[-1].split(":")[2] if parts[-1].count(":") >= 3 else None
        for base in set(BASES.values()):
            if t and parts[0].startswith(base + "/"):
                below[base].add(t)

    known = {str(t) for t in pol.types()}
    writable_cache = {}

    def writable(domain):
        if domain not in writable_cache:
            q = setools.TERuleQuery(
                pol, ruletype=["allow"], source=domain, tclass=["dir"], perms={"add_name"}
            )
            types = set()
            for r in q.results():
                for t in r.target.expand():
                    types.add(str(t))
            writable_cache[domain] = types
        return writable_cache[domain]

    rows = []
    for unit, dirs in unit_dirs(args.units).items():
        dom = domains.get(unit)
        if not dom or dom in UNCONFINED or dom not in known:
            continue
        for setting, path in dirs:
            cur = lab.type_of(path)
            w = writable(dom)
            if cur in w:
                verdict, cand = "ok", [cur]
            else:
                cand = sorted((w & below[BASES[setting]]) - GENERIC)
                verdict = {0: "none", 1: "unambiguous"}.get(len(cand), "ambiguous")
            rows.append(
                {
                    "unit": unit,
                    "domain": dom,
                    "setting": setting,
                    "path": path,
                    "type": cur,
                    "verdict": verdict,
                    "candidates": cand,
                }
            )

    count = collections.Counter(r["verdict"] for r in rows)
    print(f"confined units with *Directory= settings: {len({r['unit'] for r in rows})}")
    print(f"directories: {len(rows)}  " + "  ".join(f"{k}={v}" for k, v in sorted(count.items())))
    for v in ("unambiguous", "ambiguous", "none"):
        for r in rows:
            if r["verdict"] == v:
                c = ", ".join(r["candidates"][:6]) + (" ..." if len(r["candidates"]) > 6 else "")
                u, d, p = r["unit"], r["domain"], r["path"]
                print(f"{v:11s} {u:32s} {d:24s} {p:36s} {r['type']} -> {c}")
    if args.json:
        json.dump(rows, open(args.json, "w"), indent=1)


if __name__ == "__main__":
    main()
