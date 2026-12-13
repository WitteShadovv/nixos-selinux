"""Properties of the split of a relabel walk into runs side by side
(tools/relabel.py split), on random directory trees:
python3 -I tests/relabel-split-props.py tools/relabel.py [seed]   (just test-applier)

setfiles is simulated: a run walks its directory, does not follow symbolic
links, does not cross into another file system and leaves out its excludes
(each with all below it). Every directory of the walk, but the excludes,
must be walked by exactly one run."""

import importlib.util
import os
import random
import sys
import tempfile

spec = importlib.util.spec_from_file_location("relabel", sys.argv[1])
relabel = importlib.util.module_from_spec(spec)
spec.loader.exec_module(relabel)
seed = int(sys.argv[2]) if len(sys.argv) > 2 else 20261212
rng = random.Random(seed)


def make_tree(top, rng):
    """random directories (some wide), files, symbolic links to directories"""
    dirs = [top]
    for _ in range(rng.randint(1, 120)):
        parent = rng.choice(dirs)
        if parent.count("/") - top.count("/") >= 6:
            continue
        d = os.path.join(parent, f"d{len(dirs)}")
        os.mkdir(d)
        dirs.append(d)
        if rng.random() < 0.3:
            open(os.path.join(d, "f"), "w").close()
    if rng.random() < 0.3:
        # one directory with more subdirectories than the split takes apart
        wide = rng.choice(dirs)
        for i in range(relabel.MAX_SUBDIRS + 1):
            os.mkdir(os.path.join(wide, f"w{i}"))
    for _ in range(rng.randint(0, 3)):
        os.symlink(rng.choice(dirs), os.path.join(rng.choice(dirs), f"l{rng.randint(0, 1 << 30)}"))


def all_dirs(top):
    out = []
    for d, subdirs, _ in os.walk(top):
        out.append(d)
        subdirs[:] = [s for s in subdirs if not os.path.islink(os.path.join(d, s))]
    return out


def walked(start, excludes):
    """the directories a setfiles run from start walks"""
    if any(relabel.under(start, e) for e in excludes):
        return []
    out = []
    for d, subdirs, _ in os.walk(start):
        out.append(d)
        subdirs[:] = [
            s
            for s in subdirs
            if not os.path.islink(os.path.join(d, s))
            and not any(relabel.under(os.path.join(d, s), e) for e in excludes)
        ]
    return out


cases = 0
for case in range(150):
    with tempfile.TemporaryDirectory() as tmp:
        top = os.path.join(tmp, "t")
        os.mkdir(top)
        make_tree(top, rng)
        dirs = all_dirs(top)
        excludes = sorted({rng.choice(dirs) for _ in range(rng.randint(0, 4))} - {top})
        cpus = rng.choice([1, 2, 4, 12, 64])
        # half the cases as a bind mount not made yet: listed at its source,
        # named at its target (which does not exist here)
        bind = rng.random() < 0.5
        name = "/var/lib/x" if bind else top
        ex = [name + e[len(top) :] for e in excludes] if bind else excludes
        runs = relabel.split(name, ex, cpus, top if bind else None)

        def real(p, top=top, name=name, bind=bind):
            return top + p[len(name) :] if bind else p

        assert len(runs) <= max(1, relabel.MAX_RUNS), (seed, case, len(runs))
        if cpus == 1:
            assert runs == [(name, ex)], (seed, case, runs)
        seen = {}
        for d, run_ex in runs:
            assert relabel.under(d, name), (seed, case, d)
            # a run's excludes are below it, and exist
            for e in run_ex:
                assert relabel.under(e, d) and e != d, (seed, case, d, e)
                assert os.path.lexists(real(e)), (seed, case, e)
            for w in walked(real(d), [real(e) for e in run_ex]):
                seen[w] = seen.get(w, 0) + 1
        want = [d for d in dirs if not any(relabel.under(d, e) for e in excludes)]
        twice = [d for d, n in seen.items() if n > 1]
        missed = [d for d in want if d not in seen]
        extra = [d for d in seen if d not in want]
        assert not twice, (seed, case, "walked twice", twice[:5])
        assert not missed, (seed, case, "not walked", missed[:5])
        assert not extra, (seed, case, "walked although excluded", extra[:5])
        cases += 1
print(f"ok   the split of a walk: {cases} random trees (seed {seed}), every directory once")
