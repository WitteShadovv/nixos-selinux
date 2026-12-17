"""The system call numbers tests/lab.py's build probes use, against each
architecture's kernel headers: a number taken from another architecture's
table calls something else, or nothing (ENOSYS), as on aarch64 (log §61).

usage: syscall-numbers.py tests/lab.py ARCH=HEADERS_DIR..."""

import ast
import os
import re
import sys

lab, pairs = sys.argv[1], sys.argv[2:]
tree = ast.parse(open(lab).read())
numbers = next(
    ast.literal_eval(n.value)
    for n in tree.body
    if isinstance(n, ast.Assign)
    and any(getattr(t, "id", "") == "SYSCALL_NUMBERS" for t in n.targets)
)
headers = dict(p.split("=", 1) for p in pairs)
assert set(numbers) == set(headers), f"tables for {sorted(numbers)}, headers for {sorted(headers)}"
bad = []
for arch, table in numbers.items():
    inc = os.path.join(headers[arch], "include")
    # x86_64's own table; aarch64's generated one (Linux 6.11+) or the generic one
    for rel in ("asm/unistd_64.h", "asm-generic/unistd.h"):
        path = os.path.join(inc, rel)
        if os.path.exists(path) and "__NR_keyctl" in open(path).read():
            break
    else:
        sys.exit(f"{arch}: no system call table in {inc}")
    text = open(path).read()
    for name, nr in table.items():
        m = re.search(rf"^#define __NR_{name}\s+(\d+)\s*$", text, re.M)
        got = int(m.group(1)) if m else None
        if got != nr:
            bad.append(f"{arch} {name}: {nr} in {lab}, {got} in {path}")
        else:
            print(f"ok   {arch} {name} = {nr}")
if bad:
    sys.exit("FAIL\n" + "\n".join(bad))
print("OK")
