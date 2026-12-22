# The research behind it

The question this started from: how should SELinux be done on NixOS, so that it can be
switched on like on other distributions and reuse the policies that already exist, with
any necessary adaptation done automatically? The notes record the answer, the
experiments behind it, and what is still open.

## Related work

The closest earlier work is [nix-selinux](https://github.com/alisonjenkins/nix-selinux)
(exact store paths, labels written from the initrd). [SENix](https://github.com/Naxdy/SENix)
takes a different route (labels in a FUSE layer, policy written for NixOS). Both are
compared in `01-prior-art.md`.

## Where things are

| Path | What |
|---|---|
| `03-roadmap.md` | **Status**: what is done, what is planned and what each item needs |
| `02-design.md` | **The proposed design**: how it works, why, what was verified, what was not, path to nixpkgs |
| `01-prior-art.md` | The existing attempts (SENix and at least five others) compared |
| `00-research-log.md` | Chronological log: everything looked at and tried, including dead ends and bugs |
| `prior-art-*-raw.md` | Raw survey reports written by research subagents (their claims carry their own verified/unverified marks; the ones the design rests on were re-checked) |
| `flake.nix`, `modules/`, `pkgs/`, `tools/`, `tests/` | The module, the policy build, the label tools and the VM tests (what users import) |
| `experiments/` | Scripts used along the way and `results/` with the raw logs behind most numbers (where a result is only a summary, the notes say so) |
| `upstream-proposals/` | The one change this design would ask of Nix: a patch with a test, not sent yet |

## Reproducing the research

Needs Nix with flakes on x86_64-linux and about 4 GB of free RAM. KVM is optional: the
timings in the notes were measured without it. A small test then takes about 10 minutes,
`enforcing` about an hour, on top of building the policy and the VM.

```sh
# the policy: Fedora's selinux-policy, unmodified, plus the NixOS add-on module
nix build .#policy

# the automated test: enforcing boot, domains, logins, passwd, confined user,
# switch + rollback, no unexpected denials, second boot relabels nothing
nix build .#checks.x86_64-linux.enforcing -L

# a lab: runs single subtests of tests/lab.py in seconds, and shell commands
nix build .#checks.x86_64-linux.enforcing-core.driver -o lab-driver
experiments/lab/start-lab.sh "$(readlink -f lab-driver)" /tmp/selinux-lab &
experiments/lab/wait-ready /tmp/selinux-lab
LAB=/tmp/selinux-lab experiments/lab/try-subtest "part of a subtest's name"
LAB=/tmp/selinux-lab experiments/lab/vmrun 'getenforce; cat /proc/1/attr/current'
touch /tmp/selinux-lab/quit
```

The build-time domain check over ~75 service modules at once, without booting anything:
`nix build .#service-matrix-domains` (report in `result/report.txt`).

The first experiments (other policies and labellings, real machines per file system) used
a flake of their own, `prototype/`, removed on 2026-12-22. The scripts in `experiments/`
that name it, and the notes, refer to commit
[`f094dea`](https://github.com/WitteShadovv/nixos-selinux/tree/f094dea).

## What is and is not established

`02-design.md` §7 (verified, and how) and §8 (not verified, known gaps); for users, the
[README](../README.md#status-and-limits). "No denials" always means "none during these tests".
