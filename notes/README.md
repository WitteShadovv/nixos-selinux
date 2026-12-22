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
timings in the notes were measured without it. Each automated test then takes about 10
minutes of test time, on top of building the policy and the VM.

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

Established by running it (details and raw logs: `02-design.md` §7):

- unmodified Fedora policy builds in the Nix sandbox and loads on the stock NixOS kernel;
- an unattended first boot labels the store and the rest, and reaches enforcing
  multi-user with no failed units;
- 25 services exercised; those Fedora has policy for land in Fedora's domains. A
  build-time check predicts the domain of each service (224 units of ~75 modules) and
  flags those that would silently run unconfined. It currently reports tomcat (see
  [Known gaps](../README.md#known-gaps)); it cannot catch every such case (`02-design.md`
  §8). haproxy, which it cannot resolve (NixOS starts it through a symlink in `/run`),
  runs in `haproxy_t`, and rabbitmq in `rabbitmq_t` (VM tests);
- ssh, sudo, su, passwd (reaching `passwd_t` from the store), cron, nginx and
  unprivileged `nix-build` work under enforcement;
- switch to a generation with another confined service and back;
- GNOME enforcing with no denials observed (summary only, see design §8); podman and
  docker containers in `container_t` and libvirt guests in `svirt_t`, each with
  categories of its own (VM test `containers`);
- fresh installs on cloud VMs with ext4, XFS, btrfs, ZFS, a separate `/nix` and a tmpfs
  root, and enabling SELinux on an existing installation;
- NixOS' `/etc` overlay, mutable and immutable (with userborn), and nixos-init: boot
  enforcing, switch to another generation and back, and keep the labels across a
  reboot, with nothing of the overlay's image copied up (VM tests, 26.11 and unstable);
- an image built by `image.repart` whose store is an erofs partition, alone or as a
  dm-verity `/usr`, boots enforcing with the labels written while it was built, and
  nothing labels the store when it runs (VM tests);
- the same mechanism with the Reference Policy needs far more adaptation (34 denial
  rules at boot against 6).

Not established: bare metal beyond one desktop, large stores, desktops other than
GNOME, Plasma, Xfce and Niri, nixos-container, image-based NixOS beyond an erofs store
built by `image.repart` (and that only in VMs), systemd-sysusers in place of userborn,
use by many people over weeks, confined users who also use Nix (`nixForConfinedLogins =
true`, which undoes much of their confinement). "No denials" always means "none during
these tests".
