"""On the target: one setfiles over a tree (-T 1, -T nproc) vs the split runs
of tools/relabel.py, each from a cold cache.
usage: relabel-timing.py relabel.py setfiles fc tree"""

import concurrent.futures
import importlib.util
import os
import subprocess
import sys
import time

rp, sf, fc, tree = sys.argv[1:5]
spec = importlib.util.spec_from_file_location("r", rp)
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)
n = os.cpu_count()


def cold():
    os.sync()
    open("/proc/sys/vm/drop_caches", "w").write("3\n")


def one(d, ex, threads):
    c = [sf, "-F", "-q", "-A", "-T", str(threads)] + sum((["-e", e] for e in ex), []) + [fc, d]
    return subprocess.run(c).returncode


for threads in (1, n):
    cold()
    t = time.time()
    code = one(tree, [], threads)
    print(f"one run -T {threads}: {time.time() - t:.1f} s (exit {code})", flush=True)
cold()
t = time.time()
runs = r.split(tree, [], n)
with concurrent.futures.ThreadPoolExecutor(n) as p:
    codes = set(p.map(lambda x: one(x[0], x[1], getattr(r, "THREADS", 1)), runs))
print(
    f"split, {len(runs)} runs, -T {getattr(r, 'THREADS', 1)}, on {n} CPUs:"
    f" {time.time() - t:.1f} s (exit codes {codes})",
    flush=True,
)
