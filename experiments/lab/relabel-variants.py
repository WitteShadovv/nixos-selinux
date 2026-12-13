"""On the target: variants of the relabel walk over a tree, each from a cold cache.
usage: relabel-variants.py relabel.py setfiles fc tree"""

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


os.makedirs("/tmp/empty", exist_ok=True)
t = time.time()
for _ in range(20):
    one("/tmp/empty", [], 1)
print(f"startup of one setfiles: {(time.time() - t) / 20 * 1000:.0f} ms", flush=True)


def split_run(per_cpu, threads, workers):
    r.RUNS_PER_CPU = per_cpu
    cold()
    t = time.time()
    runs = r.split(tree, [], n)
    with concurrent.futures.ThreadPoolExecutor(workers) as p:
        codes = set(p.map(lambda x: one(x[0], x[1], threads), runs))
    print(
        f"split {per_cpu}/cpu: {len(runs)} runs, -T {threads}, {workers} at once:"
        f" {time.time() - t:.1f} s {codes}",
        flush=True,
    )


for threads in (1, n):
    cold()
    t = time.time()
    one(tree, [], threads)
    print(f"one run -T {threads}: {time.time() - t:.1f} s", flush=True)
split_run(1, 1, n)
split_run(8, 1, n)
split_run(8, 1, 2 * n)
split_run(1, 2, n)
split_run(8, 2, n)
