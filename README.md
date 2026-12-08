# nixos-selinux: SELinux for NixOS

Switch SELinux on in NixOS the way other distributions have it: Fedora's targeted policy,
unmodified, with the labels for the Nix store computed at build time. Daemons run in the
domains Fedora gives them; no FUSE, no kernel patch, no policy to write.

> **Experimental.** Tested in VMs and on cloud machines, not yet on bare metal or by
> many people over weeks. Try it on a machine you can reinstall, or in a VM first.

## Quick start

In your flake:

```nix
{
  inputs.nixos-selinux.url = "github:WitteShadovv/nixos-selinux";
  inputs.nixos-selinux.inputs.nixpkgs.follows = "nixpkgs";

  outputs = { nixpkgs, nixos-selinux, ... }: {
    nixosConfigurations.myhost = nixpkgs.lib.nixosSystem {
      modules = [
        ./configuration.nix
        nixos-selinux.nixosModules.default
        {
          security.selinux.enable = true;
          # first boot: log what would be denied, block nothing
          security.selinux.mode = "permissive";
        }
      ];
    };
  };
}
```

systemd, PAM, OpenSSH and coreutils are rebuilt with SELinux support (and, on aarch64, the
kernel). CI builds them for nixos-unstable and nixos-26.11 and pushes them to a binary
cache; to use it, add to your configuration:

```nix
nix.settings = {
  extra-substituters = [ "https://nixos-selinux.cachix.org" ];
  extra-trusted-public-keys = [
    "nixos-selinux.cachix.org-1:wWf/bzd9aI5cugC+gBQiiQVGjwT9FEQwBQdTUmIVLxA="
  ];
};
```

The setting takes effect after the first rebuild; for that one, pass it on the command
line: `sudo nixos-rebuild boot --option extra-substituters https://nixos-selinux.cachix.org
--option extra-trusted-public-keys nixos-selinux.cachix.org-1:wWf/bzd9aI5cugC+gBQiiQVGjwT9FEQwBQdTUmIVLxA=`.
The cache has what CI built for the nixpkgs revisions it tested; with a different
nixpkgs revision (yours, followed) your machine compiles them itself (systemd: 10-30
minutes; the aarch64 kernel: about an hour).

Then `nixos-rebuild boot` and reboot (the kernel needs SELinux enabled at boot). The first
boot labels the file systems once (about 20 s for 150,000 files).

Check it, and use the machine as usual for a while:

```sh
getenforce                 # Permissive
ps -eZ | grep -E 'sshd|nginx'   # daemons in their Fedora domains (sshd_t, httpd_t, ...)
ausearch -m avc -ts boot   # what enforcing mode would have denied
```

If `ausearch` shows nothing for the services you use, remove the `mode` line (the
default is enforcing), `nixos-rebuild switch`, and `setenforce 1` (or reboot: the mode
is read at boot). If it shows
denials, please open an issue with them: each one is either a missing label in this
module or a known gap (below).

**If a machine does not come up** after enabling enforcing: in the boot menu, edit
the entry and add `enforcing=0` to the kernel command line (permissive for this boot),
or boot the previous generation. Then `ausearch -m avc -ts boot` shows what was denied.

Supported: NixOS 26.11 and unstable on x86_64-linux and aarch64-linux. CI runs the VM
tests (a server system, two store-trust settings, GNOME and KDE Plasma desktops with
printing and Bluetooth); aarch64 has also been installed on real hardware and deployed
to with deploy-rs and colmena. auditd is switched on, as on Fedora. To go back, boot
an older generation; turning SELinux on again later relabels what changed meanwhile.

The options you are most likely to need (all under `security.selinux`):

| Option | Default | What |
|---|---|---|
| `mode` | `"enforcing"` | or `"permissive"`: log denials, block nothing |
| `booleans` | `{ }` | Fedora's booleans, e.g. `{ httpd_can_network_connect = true; }` |
| `logins` | `{ }` | map users to confined SELinux users, e.g. `{ bob = "user_u"; }` |
| `pathAliases` | `{ }` | label a directory like another path, e.g. state you persist elsewhere |
| `relabelAfterSetup` | `true` | relabel what a service's NixOS setup script (`preStart`) created, before the service starts |
| `checks.domains` | `"warn"` | at build time, warn (or `"error"`) about services that would run unconfined |

Known gaps: some services Fedora confines still run unconfined here (rabbitmq, tomcat,
haproxy; the build-time check names them); confined users who may use Nix can undo much
of their confinement; desktops other than GNOME and Plasma are untested. Details:
`notes/02-design.md` §6 and §8.

## When something is denied

```sh
sudo ausearch -m avc,user_avc -ts recent   # what was denied, by whom, on what
ps -eZ | grep <service>                    # the domain the service runs in
ls -Z <file>                               # the label of the file it touched
sudo setenforce 0                          # permissive until reboot (or setenforce 1)
```

For a lasting workaround set `security.selinux.mode = "permissive"`: everything keeps
working, and every denial is still logged. Please report what you see with the
[denial report](https://github.com/WitteShadovv/nixos-selinux/issues/new?template=denial.yml)
template: the `ausearch` output is usually all it takes to tell a wrong label in this
module from a known gap.

If the system says `SELinux is configured but not active` at login (and the unit
`selinux-inactive` failed), the kernel runs without SELinux: a custom kernel built
without `CONFIG_SECURITY_SELINUX`, or `selinux=0` on the command line. Nothing is
enforced or labelled until that is fixed.

## How it works, and the research behind it

The question this started from: how should SELinux be done on NixOS, so that it can be
switched on like on other distributions and reuse the policies that already exist, with
any necessary adaptation done automatically? The notes record the answer, the
experiments behind it, and what is still open.

### Related work

The closest earlier work is [nix-selinux](https://github.com/alisonjenkins/nix-selinux)
(exact store paths, labels written from the initrd); [SENix](https://github.com/Naxdy/SENix)
takes a different route (labels in a FUSE layer, policy written for NixOS). Both are
compared in `notes/01-prior-art.md`.

### Short answer

Build an upstream policy unmodified (Fedora's works best), compute the labels of the
system closure at build time by looking every store file up under its FHS-equivalent
path, and write them as ordinary xattrs from the initrd before the policy is loaded.

A prototype doing this boots NixOS 26.11 in **enforcing** mode with **Fedora's targeted
policy unmodified**; daemons run in the domains Fedora gives them; the NixOS-specific
policy for the base system is 12 rule statements, 8 lines giving the Nix daemon a domain of
its own, and 15 file-context lines.

Verified in NixOS VM tests, on GNOME, with podman, and on cloud VMs (Hetzner) with six
different file system layouts; not yet on bare metal or by anyone else. Current status and what is
left: `notes/03-roadmap.md`; limits: `notes/02-design.md` §8.

### Where things are

| Path | What |
|---|---|
| `notes/03-roadmap.md` | **Status**: what is done, what is planned and what each item needs |
| `notes/02-design.md` | **The proposed design**: how it works, why, what was verified, what was not, path to nixpkgs |
| `notes/01-prior-art.md` | The existing attempts (SENix and at least five others) compared |
| `notes/00-research-log.md` | Chronological log: everything looked at and tried, including dead ends and bugs |
| `notes/prior-art-*-raw.md` | Raw survey reports written by research subagents (their claims carry their own verified/unverified marks; I re-checked the ones the design rests on) |
| `flake.nix`, `modules/`, `pkgs/`, `tools/`, `tests/` | The module, the policy build, the label tools and the VM tests (what users import) |
| `prototype/` | The research flake: lab VMs, the service matrix, the real-machine configurations |
| `experiments/` | Scripts used along the way and `results/` with the raw logs behind most numbers (where a result is only a summary, the notes say so) |
| `upstream-proposals/` | The one change this design would ask of Nix (a sketch, untested) |

### Reproducing the research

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

### What is and is not established

Established by running it (details and raw logs: `notes/02-design.md` §7):

- unmodified Fedora policy builds in the Nix sandbox and loads on the stock NixOS kernel;
- an unattended first boot labels the store and the rest, and reaches enforcing
  multi-user with no failed units;
- 25 services exercised; those Fedora has policy for land in Fedora's domains. A
  build-time check predicts the domain of each service (204 units of ~75 modules) and
  flags those that would silently run unconfined. It currently reports rabbitmq,
  tomcat and haproxy, which Fedora confines and this prototype does not yet; it cannot
  catch every such case (`notes/02-design.md` §8);
- ssh, sudo, su, passwd (reaching `passwd_t` across the nosuid store), cron, nginx and
  unprivileged `nix-build` work under enforcement;
- switch to a generation with another confined service and back;
- GNOME enforcing with no denials observed (summary only, see design §8); podman with
  `container_t` and per-container MCS;
- fresh installs on cloud VMs with ext4, XFS, btrfs, ZFS, a separate `/nix` and a tmpfs
  root, and enabling SELinux on an existing installation;
- the same mechanism with the Reference Policy needs far more adaptation (34 denial
  rules at boot against 6).

Not established: bare metal, large stores, desktops other than GNOME, other container
setups (docker booted, libvirt, nixos-container), image-based NixOS, use by anyone over
weeks, confined users who also use Nix (that currently undoes much of their
confinement). "No denials" always means "none during these tests".
