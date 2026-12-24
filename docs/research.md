# The research behind it

The question this started from: how should SELinux be done on NixOS, so that it can be
switched on like on other distributions and reuse the policies that already exist, with
any necessary adaptation done automatically? The notes record the answer, the
experiments behind it, and what is still open.

## Related work

The closest earlier work is [nix-selinux](https://github.com/alisonjenkins/nix-selinux)
(exact store paths, labels written from the initrd). [SENix](https://github.com/Naxdy/SENix)
takes a different route (labels in a FUSE layer, policy written for NixOS). Both are
compared in `notes/01-prior-art.md`.

## Where things are

| Path | What |
|---|---|
| `notes/03-roadmap.md` | **Status**: what is done, what is planned and what each item needs |
| `notes/02-design.md` | **The proposed design**: how it works, why, what was verified, what was not, path to nixpkgs |
| `notes/01-prior-art.md` | The existing attempts (SENix and at least five others) compared |
| `notes/00-research-log.md` | Chronological log: everything looked at and tried, including dead ends and bugs |
| `notes/prior-art-*-raw.md` | Raw survey reports written by research subagents (their claims carry their own verified/unverified marks; the ones the design rests on were re-checked) |
| `flake.nix`, `modules/`, `pkgs/`, `tools/`, `tests/` | The module, the policy build, the label tools and the VM tests (what users import) |
| `prototype/` | The research flake: lab VMs, the service matrix, the real-machine configurations |
| `experiments/` | Scripts used along the way and `results/` with the raw logs behind most numbers (where a result is only a summary, the notes say so) |
| `upstream-proposals/` | Drafts for nixpkgs, Fedora's policy and Nix; most would remove a workaround here. None is posted yet, and the one for Nix is an untested sketch |

## Reproducing the research

Needs Nix with flakes on x86_64-linux and about 4 GB of free RAM. KVM is optional: the
timings in the notes were measured without it. Each automated test then takes about 10
minutes of test time, on top of building the policy and the VM.

```sh
cd prototype

# the policy: Fedora's selinux-policy, unmodified, plus the NixOS add-on module
nix build .#policy-fedora

# the label manifest for the test system's closure (see stats.txt in the result)
nix build .#labels-fedora

# the automated test: enforcing boot, domains, logins, passwd, confined user,
# switch + rollback, no unexpected denials, second boot relabels nothing
nix build .#checks.x86_64-linux.selinux-fedora-enforcing -L
# the same with security.selinux.store.trust = "system" set explicitly (the default now)
nix build .#checks.x86_64-linux.selinux-fedora-enforcing-system-trust -L

# an interactive lab VM that serves shell commands (what the experiments used)
nix build .#lab-fedora-enforcing -o result-lab
../experiments/lab/start-lab.sh "$PWD/result-lab" /tmp/selinux-lab &
../experiments/lab/wait-ready /tmp/selinux-lab
LAB=/tmp/selinux-lab ../experiments/lab/vmrun 'getenforce; cat /proc/1/attr/current'
touch /tmp/selinux-lab/quit
```

Other labs: `lab-fedora-permissive`, `lab-fedora-enforcing-system-trust`,
`lab-fedora-faithful-permissive`, `lab-refpolicy-permissive`,
`lab-fedora-broad-permissive`, `lab-fedora-broad-enforcing` (~25 services),
`lab-fedora-desktop-permissive`, `lab-fedora-desktop-enforcing` (GNOME),
`lab-fedora-podman-enforcing`.

A lab of the module's own tests runs single subtests of `tests/lab.py` in seconds,
before a CI run:

```sh
nix build .#checks.x86_64-linux.enforcing-core.driver -o lab-driver
experiments/lab/start-lab.sh "$(readlink -f lab-driver)" /tmp/selinux-lab &
experiments/lab/wait-ready /tmp/selinux-lab
LAB=/tmp/selinux-lab experiments/lab/try-subtest "part of a subtest's name"
```

The build-time domain check over ~75 service modules at once, without booting anything,
from `prototype/`: `nix build .#service-matrix-domains` (report in `result/report.txt`).

The real-machine tests used `nixosConfigurations.cloud-*` (one per file system
layout), installed with [nixos-anywhere](https://github.com/nix-community/nixos-anywhere).
They need your SSH public key in `prototype/ssh-key.pub` (git-ignored) and, so that
Nix sees that untracked file, a `path:` flake reference, e.g. `nixos-anywhere --flake
"path:$PWD#cloud-selinux" --target-host root@<server>`.
