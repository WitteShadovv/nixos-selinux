"""The file systems that keep labels are listed three times: in the module, in
the one-off relabel (tools/relabel.py) and in the VM tests' scan for files
without a label (tests/lab.py). A file system missing from one list is not
labelled, or not checked, and nothing else says so.

usage: labelled-fs.py modules/selinux.nix tools/relabel.py tests/lab.py   (just test-applier)"""

import re
import sys

# not for the relabel: a tmpfs is new at every boot (but as the root, which it
# walks), and an overlay's files are labelled in its layers
SCAN_ONLY = {"tmpfs", "overlay"}


def names(path, pattern):
    """The quoted names in the one list of `path` that `pattern` matches"""
    found = re.findall(pattern, open(path).read(), re.M | re.S)
    assert len(found) == 1, f"{path}: {len(found)} lists match {pattern}"
    return set(re.findall(r'"([^"]*)"', found[0]))


module, relabel, lab = sys.argv[1:]
want = names(module, r"^  labelledFsTypes = \[(.*?)\];")
assert "ext4" in want, f"{module}: {want}"
PYTHON = r"^LABELLED = \{(.*?)\}"
bad = []
for path, all_of in ((relabel, want), (lab, want | SCAN_ONLY)):
    got = names(path, PYTHON)
    if got != all_of:
        bad.append(f"{path}: missing {sorted(all_of - got)}, too many {sorted(got - all_of)}")
if bad:
    sys.exit(f"FAIL LABELLED is not labelledFsTypes of {module}:\n" + "\n".join(bad))
print("ok   the module, the relabel and the tests' scan know the same file systems")
