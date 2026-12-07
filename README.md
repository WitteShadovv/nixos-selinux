# SELinux on NixOS: research notes and prototype

Question: how should SELinux be done on NixOS, so that it can be switched on like on other
distributions and reuse the policies that already exist, with any necessary adaptation
done automatically?

## Short answer

Build an upstream policy unmodified (Fedora's works best), compute the labels of the
system closure at build time by looking every store file up under its FHS-equivalent
path, and write them as ordinary xattrs from the initrd before the policy is loaded.

A prototype doing this boots NixOS 26.11 in **enforcing** mode with **Fedora's targeted
policy unmodified**; daemons run in the domains Fedora gives them; the NixOS-specific
policy for the base system is 12 rule statements, 8 lines giving the Nix daemon a domain of
its own, and 15 file-context lines.

Verified in NixOS VM tests, on GNOME, with podman, and on real (cloud) machines with six
different file system layouts; not yet on bare metal or by anyone but me. This is a
**research prototype**, not something to run in production. Current status and what is
left: `notes/03-roadmap.md`; limits: `notes/02-design.md` §8.

## Where things are

| Path | What |
|---|---|
| `notes/03-roadmap.md` | **Status**: what is done, what is planned and what each item needs |
| `notes/02-design.md` | **The proposed design**: how it works, why, what was verified, what was not, path to nixpkgs |
| `notes/01-prior-art.md` | The existing attempts (SENix and at least five others) compared |
| `notes/00-research-log.md` | Chronological log: everything looked at and tried, including dead ends and my own bugs |
| `notes/prior-art-*-raw.md` | Raw survey reports written by research subagents (their claims carry their own verified/unverified marks; I re-checked the ones the design rests on) |
| `prototype/` | The working prototype (a flake): policy build, label computation, applier, NixOS module, VM labs and test |
| `experiments/` | Scripts used along the way and `results/` with the raw audit logs behind every number |
| `upstream-proposals/` | The one change this design would ask of Nix (a sketch, untested) |

## Reproducing

Needs Nix with flakes on x86_64-linux and about 4 GB of free RAM. KVM is optional: the
timings quoted in the notes were measured without it, where each automated test takes
about 10 minutes of test time on top of building the policy and the VM.

```sh
cd prototype

# the policy: Fedora's selinux-policy, unmodified, plus the NixOS add-on module
nix build .#policy-fedora

# the label manifest for the test system's closure (see stats.txt in the result)
nix build .#labels-fedora

# the automated test: enforcing boot, domains, logins, passwd, confined user,
# switch + rollback, no unexpected denials, second boot relabels nothing
nix build .#checks.x86_64-linux.selinux-fedora-enforcing -L
# the same with two tiers of store trust (security.selinux.store.trust = "system")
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

The build-time domain check over ~75 service modules at once, without booting anything:
`nix build .#service-matrix-domains` (report in `result/report.txt`).

The real-machine tests used `nixosConfigurations.hetzner-*` (one per file system layout),
installed with [nixos-anywhere](https://github.com/nix-community/nixos-anywhere). They
need your SSH public key in `prototype/hetzner-key.pub` (git-ignored) and, so that Nix
sees that untracked file, a `path:` flake reference, e.g.
`nixos-anywhere --flake "path:$PWD#hetzner-selinux" --target-host root@<server>`.

## What is and is not established

Established by running it (details and raw logs: `notes/02-design.md` §7):

- unmodified Fedora policy builds in the Nix sandbox and loads on the stock NixOS kernel;
- an unattended first boot labels the store and the rest, and reaches enforcing
  multi-user with no failed units;
- 25 services exercised; those Fedora has policy for land in Fedora's domains, and a
  build-time check predicts every service's domain (204 units, 0 warnings);
- ssh, sudo, su, passwd (reaching `passwd_t` across the nosuid store), cron, nginx and
  unprivileged `nix-build` work under enforcement;
- switch to a generation with another confined service and back;
- GNOME enforcing with 0 denials; podman with `container_t` and per-container MCS;
- fresh installs on real (cloud) machines with ext4, XFS, btrfs, ZFS, a separate `/nix`
  and a tmpfs root, and enabling SELinux on an existing installation;
- the same mechanism with the Reference Policy needs far more adaptation (34 denial
  rules at boot against 6).

Not established: bare metal, large stores, desktops other than GNOME, other container
setups (docker booted, libvirt, nixos-container), image-based NixOS, use by anyone but
me over weeks. "No denials" always means "none during these tests".
