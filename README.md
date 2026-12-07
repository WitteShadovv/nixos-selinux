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
its own, and 15 file-context lines. Verified in a VM only (no KVM, no real hardware, no
desktop); the limits are listed in `notes/02-design.md` §8.

## Where things are

| Path | What |
|---|---|
| `notes/02-design.md` | **The proposed design**: how it works, why, what was verified, what was not, path to nixpkgs |
| `notes/01-prior-art.md` | The existing attempts (SENix and at least five others) compared |
| `notes/00-research-log.md` | Chronological log: everything looked at and tried, including dead ends and my own bugs |
| `notes/prior-art-*-raw.md` | Raw survey reports written by research subagents (their claims carry their own verified/unverified marks; I re-checked the ones the design rests on) |
| `prototype/` | The working prototype (a flake): policy build, label computation, applier, NixOS module, VM labs and test |
| `experiments/` | Scripts used along the way and `results/` with the raw audit logs behind every number |
| `upstream-proposals/` | The one change this design would ask of Nix (a sketch, untested) |
| `prior-art/` | Clones of the projects and sources read (git-ignored; URLs and commits are in the notes) |

## Reproducing

Needs Nix with flakes on x86_64-linux. KVM is optional (everything here was run without).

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
nix build .#lab-fedora-enforcing -o lab
../experiments/lab/start-lab.sh "$PWD/lab" /tmp/selinux-lab &
../experiments/lab/wait-ready /tmp/selinux-lab
LAB=/tmp/selinux-lab ../experiments/lab/vmrun 'getenforce; cat /proc/1/attr/current'
touch /tmp/selinux-lab/quit
```

Other labs: `lab-fedora-permissive`, `lab-fedora-enforcing-system-trust`,
`lab-fedora-faithful-permissive`, `lab-refpolicy-permissive`,
`lab-fedora-broad-permissive`, `lab-fedora-broad-enforcing`.

## What is and is not established

Established by running it (details and raw logs: `notes/02-design.md` §7):

- unmodified Fedora policy builds in the Nix sandbox and loads on the stock NixOS kernel;
- an unattended first boot labels the store and the rest, and reaches enforcing
  multi-user with no failed units;
- 25 services exercised; those Fedora has policy for land in Fedora's domains;
- ssh, sudo, su, passwd (reaching `passwd_t` across the nosuid store), cron, nginx and
  unprivileged `nix-build` work under enforcement;
- switch to a generation with another confined service and back;
- the same mechanism with the Reference Policy needs far more adaptation (34 denial
  rules at boot against 6).

Not established: real hardware, large stores, desktops, containers, filesystems other
than ext4, image-based NixOS. "No denials" always means "none during these tests".
