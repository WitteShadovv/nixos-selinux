# The research behind it

This project started with a question. Can SELinux on NixOS be switched on like on other
distributions, with the policies that already exist? The notes record the answer and
what is still open.

## Related work

The closest earlier work is [nix-selinux](https://github.com/alisonjenkins/nix-selinux)
(exact store paths, labels written from the initrd). [SENix](https://github.com/Naxdy/SENix)
takes a different route (labels in a FUSE layer, policy written for NixOS). The
[survey](https://github.com/WitteShadovv/nixos-selinux/blob/v0.1.0/notes/01-prior-art.md) compares both with the other attempts.

## Where things are

| Path | What |
|---|---|
| `notes/03-roadmap.md` | **Status**: what is done, what is planned and what each item needs |
| `notes/02-design.md` | The design: how it works, why, what was verified, what was not, path to nixpkgs |
| `flake.nix`, `modules/`, `pkgs/`, `tools/`, `tests/` | The module, the policy build, the label tools and the VM tests (what users import) |
| `upstream-proposals/` | Drafts for nixpkgs, Fedora's policy and Nix. Most would remove a workaround here. None is posted yet, and the one for Nix is a sketch |

These parts of the research are kept under the tag v0.1.0:

| Path | What |
|---|---|
| [`notes/00-research-log.md`](https://github.com/WitteShadovv/nixos-selinux/blob/v0.1.0/notes/00-research-log.md) | Chronological log of everything looked at and tried, dead ends and bugs included |
| [`notes/01-prior-art.md`](https://github.com/WitteShadovv/nixos-selinux/blob/v0.1.0/notes/01-prior-art.md) | The existing attempts compared |
| [`notes/prior-art-nix-raw.md`](https://github.com/WitteShadovv/nixos-selinux/blob/v0.1.0/notes/prior-art-nix-raw.md), [`notes/prior-art-other-distros-raw.md`](https://github.com/WitteShadovv/nixos-selinux/blob/v0.1.0/notes/prior-art-other-distros-raw.md) | Raw survey reports with their own verified and unverified marks. The claims the design rests on were checked again |
| [`prototype/`](https://github.com/WitteShadovv/nixos-selinux/tree/v0.1.0/prototype) | The research flake: lab VMs and the configurations of the real machines |
| [`experiments/`](https://github.com/WitteShadovv/nixos-selinux/tree/v0.1.0/experiments) | Scripts used along the way, and the raw logs behind most numbers in `results/` |

[docs/research.md](https://github.com/WitteShadovv/nixos-selinux/blob/v0.1.0/docs/research.md#reproducing-the-research)
under that tag says how to run the experiments again.

## A lab VM

A lab runs single subtests of `tests/lab.py` in seconds, before a CI run. It needs Nix with
flakes on x86_64-linux and about 4 GB of free RAM. KVM is optional but much faster.

```sh
nix build .#checks.x86_64-linux.enforcing-core.driver -o lab-driver
tests/lab/start-lab.sh "$(readlink -f lab-driver)" /var/tmp/selinux-lab &
tests/lab/wait-ready /var/tmp/selinux-lab
LAB=/var/tmp/selinux-lab tests/lab/try-subtest "part of a subtest's name"
LAB=/var/tmp/selinux-lab tests/lab/vmrun 'getenforce; cat /proc/1/attr/current'
touch /var/tmp/selinux-lab/quit
```

The build-time domain check covers about 200 service modules at once without booting
anything. CI runs it too. Build it with `nix build .#checks.x86_64-linux.service-matrix` and
read `result/report.txt`.

The check `service-access` asks the policy whether those services may use the directories and files
that they have on NixOS (`tests/service-access.py`). A finding is a line such as
`own kdc.service /var/lib/krb5kdc`. It needs an alias in `modules/selinux.nix` (`serviceAliases`),
or a line with the reason in `tests/service-access-known.txt`. Sockets, ports and paths that only
the program knows are for the VM test `service-paths`.

A finding that begins with `link` is about an alias that gives a service too much. A script of its
unit writes there as root, and the service could put a link in the place of the file. Give the
alias to the directories below that the service needs.
