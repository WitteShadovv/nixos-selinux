# nixos-selinux: SELinux for NixOS

[![CI](https://github.com/WitteShadovv/nixos-selinux/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/WitteShadovv/nixos-selinux/actions/workflows/ci.yml?query=branch%3Amain)
[![Policy update](https://github.com/WitteShadovv/nixos-selinux/actions/workflows/policy-update.yml/badge.svg)](https://github.com/WitteShadovv/nixos-selinux/actions/workflows/policy-update.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Status: experimental](https://img.shields.io/badge/status-experimental-orange.svg)](#status-and-limits)
[![Nix flake](https://img.shields.io/badge/nix-flake-5277C3.svg?logo=nixos&logoColor=white)](https://wiki.nixos.org/wiki/Flakes)
[![NixOS module](https://img.shields.io/badge/NixOS-module-5277C3.svg?logo=nixos&logoColor=white)](#try-it)
[![nixpkgs: unstable | 26.11](https://img.shields.io/badge/nixpkgs-unstable%20%7C%2026.11-5277C3.svg?logo=nixos&logoColor=white)](https://github.com/WitteShadovv/nixos-selinux/actions/workflows/ci.yml)
[![Policy: Fedora targeted](https://img.shields.io/badge/policy-Fedora%20targeted-51A2DA.svg?logo=fedora&logoColor=white)](https://github.com/fedora-selinux/selinux-policy)
[![Platforms](https://img.shields.io/badge/platforms-x86__64%20%7C%20aarch64-lightgrey.svg)](#status-and-limits)
[![Binary cache: nixos-selinux.cachix.org](https://img.shields.io/badge/cachix-nixos--selinux-blue.svg)](https://nixos-selinux.cachix.org)
[![Built with Nix](https://builtwithnix.org/badge.svg)](https://builtwithnix.org)

Switch SELinux on in NixOS the way other distributions have it.

- The policy is Fedora's targeted policy, unmodified.
- The labels of the Nix store are computed at build time.
- Daemons run in the domains Fedora gives them. The D-Bus buses ask the policy who may
  talk to whom.
- No FUSE, no kernel patch, no policy to write.

**What it does not do:** it does not sandbox desktop applications one by one. Fedora
does not either. With a confined login all of that user's applications share one
domain. For per-application sandboxing, look at Flatpak-style tools; they complement
this.

Contents: [Status and limits](#status-and-limits) ·
[Try it](#try-it) · [Recovery](#recovery) · [Known gaps](#known-gaps) ·
[How it works](#how-it-works) · [Configuration](#configuration) ·
[When something is denied](#when-something-is-denied) ·
[The research behind it](#the-research-behind-it) ·
[Recipes for common problems](docs/recipes.md) ·
[State files and units](docs/state-and-units.md) ·
[The first boot](docs/first-boot.md) · [FAQ](docs/faq.md)

## Status and limits

**Experimental.** Try it on a machine you can reinstall, or in a VM first.

What has been tested:

- NixOS VM tests in CI, on x86_64, for nixos-unstable and nixos-26.11: a server system,
  two store-trust settings, GNOME, KDE Plasma and Xfce desktops (with printing and
  Bluetooth), containers, impermanence, the `/etc` overlay, image-based systems.
- Fresh installs on cloud machines (x86_64 and aarch64) with ext4, XFS, btrfs,
  ZFS, a separate `/nix` and a tmpfs root. Deploys with deploy-rs and colmena.
- aarch64 in CI: the enforcing VM test, under emulation (GitHub's arm runners have no
  KVM), for both nixpkgs versions, weekly and before a release. It has passed since
  2026-12-18 (`notes/00-research-log.md` §55, §62–§65); the other VM tests run on x86_64
  only.
- One desktop on bare metal, since December 2026.

What has not:

- Bare metal beyond that one machine. Large stores. Use by many people over weeks.
- aarch64 outside cloud machines: no boards, laptops or servers of our own.
- Desktops other than GNOME, Plasma, Xfce and Niri.

**Testers wanted.** Especially: laptops and desktops on bare metal (any vendor), aarch64
hardware (Raspberry Pi, Apple silicon with Asahi, ARM servers), ZFS and btrfs root
setups, and anyone who keeps it on for weeks. Please report what you see with the
[denial report](https://github.com/WitteShadovv/nixos-selinux/issues/new?template=denial.yml)
template, also when it just works.

### How this was made

Much of the code, the tests and the notes were written with an AI coding assistant
(Claude Code), under human direction. The notes name the test or experiment behind each
claim; the raw output of most is in the repository. CI runs about 35 VM test jobs on
every change.

CI (`.github/workflows/ci.yml`) runs on every pull request and on pushes to `main` and
`development`: lint, the builds for x86_64 and aarch64, and the x86_64 VM tests. These
gate a merge, through the one required check `ci-result`. The aarch64 VM test runs under
emulation for hours and gates nothing yet, so it runs only weekly, on a manual start and
on pull requests into `main` (a release).

What has been checked is the behaviour: it is tested on one desktop on bare metal,
and every problem found there becomes a VM test. No part has had an independent
line-by-line review yet.

This project changes how the machine boots, labels its files and logs users in. A
focused review of these parts is the most useful help:

| Part | Where |
|---|---|
| the store labeller (runs as root, in the initrd and on every switch) | `tools/apply-labels.py` |
| the full relabel in the initrd, and of mounts after it | `tools/relabel.py`; `modules/selinux.nix`: `relabel`, `selinux-relabel-mounts` |
| the switch: labelling before it, the activation step | `modules/selinux.nix`: `preSwitch`, `system.activationScripts.selinux` |
| the label computation at build time | `tools/compute-labels.py` |
| the policy added to Fedora's (NixOS-specific rules) | `modules/selinux.nix`, `pkgs/selinux-policy` |

## Try it

### 1. Add the module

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

### 2. Use the binary cache

systemd, PAM, OpenSSH, coreutils, sudo and D-Bus are rebuilt with SELinux support. On aarch64 the
kernel is too. CI builds them and pushes them to a binary cache. Add it:

```nix
nix.settings = {
  extra-substituters = [ "https://nixos-selinux.cachix.org" ];
  extra-trusted-public-keys = [
    "nixos-selinux.cachix.org-1:wWf/bzd9aI5cugC+gBQiiQVGjwT9FEQwBQdTUmIVLxA="
  ];
};
```

The setting takes effect after the first rebuild. For that one, pass it on the command
line:

```sh
sudo nixos-rebuild boot --flake .#myhost \
  --option extra-substituters https://nixos-selinux.cachix.org \
  --option extra-trusted-public-keys nixos-selinux.cachix.org-1:wWf/bzd9aI5cugC+gBQiiQVGjwT9FEQwBQdTUmIVLxA=
```

The cache only has what CI built for the nixpkgs revisions it tested. With another
nixpkgs revision your machine compiles these itself: systemd takes 10-30 minutes, the
aarch64 kernel about an hour.

What trusting the key means. Nix accepts any store path signed with this key, not only
this project's. So the key can sign everything your machine fetches from this cache,
including the SELinux rebuilds of systemd, PAM, OpenSSH, sudo and D-Bus, which run as
root. Nix cannot limit a key to some paths: you trust the cache for everything it
serves, or not at all. Cachix holds the signing key; only this repository's CI has the
token that uploads. Uploads are meant to come only from CI runs on `main` and
`development`. Until the repository restricts the token to those branches, a CI run for
any branch of this repository (not a fork) can upload as well.

The cache is optional. Without it your machine builds these packages itself (the times
above) and trusts only cache.nixos.org. To use it only for the first install, pass the
options on the command line as above and leave them out of `nix.settings`.
[SECURITY.md](SECURITY.md) lists everything else you trust when you use this project.

### 3. Reboot

Run `sudo nixos-rebuild boot --flake .#myhost` and reboot. The kernel needs SELinux
enabled at boot.

The first boot labels every file once, before the login screen. In our tests that took
about 15 s for 400,000 files on an SSD, plus up to a few minutes for the store. A big
`/home` (millions of files: source trees, game libraries, mail) or a hard disk takes
minutes. A boot splash or `quiet` hides the progress lines: press Esc to see them. Do
not power off during this pass: the next boot starts it again, and after three tries it
gives up ([The relabel gave up](#the-relabel-gave-up)). More: [docs/first-boot.md](docs/first-boot.md).

### 4. Check it

Use the machine as usual for a while, then:

```sh
getenforce                      # Permissive
ps -eZ | grep -E 'sshd|nginx'   # daemons in their Fedora domains (sshd_t, httpd_t, ...)
sudo selinux-why                # what enforcing mode would have denied, and what fixes it
sudo selinux-audit              # services not in their predicted domain, booleans not as configured
sudo selinux-why --service nginx   # what a service's domain may do, and how to widen it
```

`selinux-why` groups the denials of this boot. Each ends with a next step; denials
reviewed as harmless (such as GNOME's `/dev/udmabuf`) are marked "known and harmless".
See [When something is denied](#when-something-is-denied).

### 5. Enforce

When every denial `selinux-why` shows for the services you use is marked known and
harmless:

1. remove the `mode` line (the default is enforcing);
2. `sudo nixos-rebuild switch --flake .#myhost`. The switch enforces at once; use
   `boot` and reboot if you prefer.

For any other denial, check [docs/recipes.md](docs/recipes.md) first. If none fits,
please open a
[denial report](https://github.com/WitteShadovv/nixos-selinux/issues/new?template=denial.yml)
with the output of `sudo selinux-why --report`.

## Recovery

### The machine does not come up

If it boots but nobody can log in, see [docs/recipes.md](docs/recipes.md#nobody-can-log-in).

1. In the boot menu, edit the entry and add `enforcing=0` to the kernel command line.
   That boot is permissive. Or boot the previous generation. If that generation has no
   SELinux, the next boot with SELinux relabels every file again, as the first one did
   (it finds that boot in the journal).
2. `sudo selinux-why` shows what this boot would have denied, and what fixes it.
3. Fix the configuration, and `sudo nixos-rebuild switch`.

### Why a fix stays permissive until the next boot

A switch sets the mode only when the new generation declares a **different** mode than
the one it replaces. So:

- After booting with `enforcing=0`, a `nixos-rebuild switch` that fixes the problem
  keeps the system permissive. The next boot enforces again.
- The same holds after `setenforce 0`.

A switch does set the mode in these cases:

- the first switch from a generation built before the mode was recorded;
- a switch or rollback *to* such a generation;
- the switch after one that tried to change the mode and failed (because the policy did
  not load).

### A switch fails

A switch whose SELinux steps fail (the policy does not load, booleans or labels cannot
be set) still does what it can. It says what failed and exits non-zero, so
`nixos-rebuild` reports the failure.

### Upgrading from a version before 2026-12-16

This applies with `store.trust = "system"` (the default). The first rebuild still runs
the old labeller. It stops at the first file of a type the running policy does not know
(`OSError: [Errno 22] Invalid argument`), and no boot entry is written.

Run that one rebuild in permissive mode. The labeller runs as root, and in permissive
mode the kernel stores a label it does not know yet as it is (until the new policy is
loaded it reads as `unlabeled_t`):

```sh
sudo setenforce 0
sudo nixos-rebuild boot ...    # or nh os boot ..., or switch
sudo setenforce 1
```

Or, staying enforcing: the failed run has labelled the rest of the new system. Run its
switch directly, once:

```sh
# the path from "SELinux: labelling /nix/store/...-nixos-system-... before switching to it"
sudo nix-env -p /nix/var/nix/profiles/system --set /nix/store/...-nixos-system-...
sudo /nix/var/nix/profiles/system/bin/switch-to-configuration boot   # or switch
```

### The relabel gave up

A full relabel that fails or never finishes (out of memory, power loss) is counted.
After three, it gives up: it writes `/var/lib/selinux/relabel-gave-up`, the login
shells of root and of `wheel` members warn, and `selinux-relabel-mounts` fails at every
boot. Then (the files below are readable by root only: `sudo cat`; all of them are in
[docs/state-and-units.md](docs/state-and-units.md)):

- `/var/lib/selinux/relabel-failures` lists the files it could not label, and btrfs
  subvolumes it could not find;
- `/var/lib/selinux/relabel-report.json` has how long it took;
- `sudo touch /var/lib/selinux/autorelabel` and a reboot ask for a new pass.
  `/.autorelabel` works too, as on Fedora, but not on a tmpfs root (impermanence): it is
  gone before the next boot looks for it. `autorelabel` on the kernel command line asks
  for a pass for that boot only.

### `SELinux is configured but not active`

After the first `nixos-rebuild switch` to SELinux (instead of `boot`), logins say
`SELinux is configured and starts with the next boot`. That is expected: reboot.

If the warning shows after a reboot (and the unit `selinux-inactive` failed), the kernel
runs without SELinux. Causes: a custom kernel built without `CONFIG_SECURITY_SELINUX`, or an `lsm=`
on the command line that leaves selinux out (or `selinux=0`, where the kernel honours
it). Nothing is enforced or labelled until that is fixed.

The evaluation refuses what it can see in the configuration: `selinux=0` or an `lsm=`
without selinux in `boot.kernelParams`, and a systemd, PAM or D-Bus package built without
SELinux (a PAM without `pam_selinux.so` would stop every login). It warns about
`enforcing=0` in `boot.kernelParams` while `security.selinux.mode = "enforcing"` (set the
mode instead), and about sudo or OpenSSH built without SELinux. Each message names the
option to fix.

### Turning it off

Boot a generation without SELinux. Or rebuild with `security.selinux.enable = false`
(`nixos-rebuild boot`) and reboot.

What stays behind:

- the labels, as `security.selinux` extended attributes on every file. A kernel without
  SELinux ignores them;
- `/var/lib/selinux`, the module's state (relabel records and reports). Delete it if you
  do not turn SELinux on again;
- the flake input and the binary cache settings, until you remove them from your
  configuration.

Turning it on again later relabels everything at the first boot, as the first time.

Do not try SELinux in a specialisation (a second boot entry next to the one without
it). Every boot of the SELinux entry after a boot of the other one relabels everything
again. Turn it on in the configuration you boot, in permissive mode.

## Known gaps

- **Desktop applications are not confined one by one** (as on Fedora).
- **tomcat runs unconfined**, on purpose. Fedora confines it, but NixOS starts it and
  lays out its files differently, and mapping that would need upkeep. The build-time
  check does not fail or warn on it: it is listed only in
  `$toplevel/selinux/domains/report.txt` and `.../unconfined`. The same holds for
  libvirt's `libvirt-guests.service`, unconfined as on Fedora.
- **Untested:** desktops other than GNOME, Plasma and Xfce (Niri only on one bare-metal
  machine); Plasma with a
  `staff_u` login; nixos-container; systemd-sysusers in place of userborn.
- **The protection against the store optimiser is a stopgap.** `nix-store --optimise`
  hard-links identical files, and a hard link has one label. Any user could add a copy
  of a daemon's program to the store and strip its confinement that way. The labeller
  prevents it by putting the system's files into `/nix/store/.links` itself. That relies
  on the layout of `.links`, an internal of Nix. It stays until Nix itself keeps files
  with different labels apart (`upstream-proposals/`). A Nix that changed that layout
  would keep the labels right but lose the protection.
- **The Nix daemon refuses confined logins** by default (`nixForConfinedLogins`).
  Letting them in undoes much of their confinement.
- **File systems mounted with `x-systemd.automount`** are never relabelled
  automatically. Run `restorecon -R <mount point>` by hand. One with `nofail` may not be
  mounted when the relabel runs.
- **Image-based systems:** no squashfs store; specialisations inside an image carry the
  default system's labels only; a read-only root holding `/etc` together with
  `system.etc.overlay` is untested; no `/usr/share/zoneinfo` on a verity store.
- **MariaDB without native AIO:** nixpkgs builds it with liburing instead of Fedora's
  libaio, and `mysqld_t` may not use io_uring. Each start logs a denial and InnoDB runs with `innodb_use_native_aio=OFF`.
- **GNOME's programs are refused `/dev/udmabuf`** (`dma_device_t`, Fedora's own denial). They work
  without it.
- **Encrypted disk and the first boot:** the full relabel runs in the initrd. On that
  boot, what uses the passphrase systemd caches after unlocking (for about two and a
  half minutes) misses it: GDM's
  autologin cannot unlock the GNOME keyring, which asks for its password once.
- **`/etc/selinux` is read-only.** `semanage` and `setsebool -P` do not change the
  policy; declare the same in the configuration ([table](#fedoras-commands-and-their-options-here)).

Details: `notes/02-design.md` §6 and §8.

## How it works

Short version: build an upstream policy unmodified (Fedora's works best). Compute the
labels of the system closure at build time, by looking every store file up under its
FHS-equivalent path. Write them as ordinary xattrs from the initrd, before the policy is
loaded.

The NixOS-specific policy is small: a few dozen rule statements for the base system and
a few services, about a dozen giving the Nix daemon a domain of its own, about 70
confining its builds (`nix_build_t`, `nix_hook_t`), and about 15 file-context lines (more with some options).

### What differs from Fedora

Details: `notes/02-design.md` §6.

- **Only the system counts as installed software** (`store.trust = "system"`, the
  default since December 2026). On Fedora only what root installed does. What a user
  adds to the store is `nix_store_t` until a system generation containing it is
  activated, and a confined daemon does not execute it. Each switch labels the new
  paths of its closure. The first boot labels all of it, in the initrd: for a desktop
  (about 120,000 files) a few minutes in a VM without KVM, much less on hardware.
  `store.trust = "everything"` makes every store path installed software, so switches
  skip that work. A machine that had the old default relabels its store once, at the
  first boot after the upgrade.
- **Transitions under NoNewPrivileges are allowed for everything but login users**
  (`policy.nnpTransitions`). NixOS sets `NoNewPrivileges=` on far more units than the
  policy was written for. A sandboxed application of a user stays in its domain.

### What differs from NixOS without SELinux

Besides the labels: auditd is switched on, as on Fedora. `/usr/share/zoneinfo` exists, a link to `/etc/zoneinfo`. Most domain
transitions start the new program with AT_SECURE, and glibc then ignores `TZDIR`. It
looks a zone name in `TZ` up in that directory instead.

### Policy updates

The policy is a Fedora release tag from Fedora's rawhide line, because NixOS ships newer
software than the latest released Fedora. A weekly workflow:

- moves it, container-selinux and the per-package modules (`policy.packageModules`) to
  their newest tags that are a week old;
- moves the per-package modules without a usable tag (fail2ban's, frr's and grafana's,
  kept in Fedora's packages, and usbguard's) to the newest commit of their branch,
  without that delay;
- runs all of CI on the result;
- opens a pull request with what changes in the compiled policy (`sediff`).

It is merged by hand, after a look at the new rules.

### Labels across switches and boots

- Generations with SELinux share their labels. Switching between them, or booting an
  older one, labels only the store paths new to it. It relabels only what a change of
  the file contexts touches, never everything (VM test `enforcing`).
- A generation whose policy brings new types (a policy update, a new per-package module)
  is labelled before the switch, while the old policy is still loaded. Files of the new
  types keep their old label for that moment (with `store.trust = "system"`, the
  untrusted one). They get their own once the new policy is loaded: during activation
  with `switch`, at the next boot with `boot`. The labeller says how many it left
  (`... path(s) deferred`).
- When a policy update changes the file contexts, each switch and boot relabels only
  the directories the changed specs can match. A change that can match too much (`/`,
  `/home`, `/var` and the like, or more than 50 directories) is not applied by itself.
  The switch says so, and the login shells of root and of `wheel` members warn (from
  `/var/lib/selinux/relabel-pending`), until `sudo touch /var/lib/selinux/autorelabel`
  and a reboot apply it. That full relabel resets labels set by hand and the labels
  podman or docker gave volumes (`:z`, `:Z`); see below.
- `nixos-enter` and `nixos-install` leave the host's policy, booleans and mode alone.
  The installation they enter is labelled when it boots (VM test `nixos-enter`).

### The full relabel

The next boot with SELinux relabels everything if a boot in between ran without it. A
generation with this module records that itself. For one from before SELinux was turned
on, the journal's record of that boot tells (with a persistent journal, the default).
The first boot with SELinux does the same pass.

- It walks every file outside the store, once. Its cost depends on how many files there
  are, not on the store.
- It sets every label to what the policy says, as `fixfiles -F onboot` does on Fedora.
  A label set with `chcon` does not survive it, also not one of the types Fedora's
  relabel keeps (`customizable_types`, such as `container_file_t`). Declare a label
  that is to stay in `policy.extraFileContexts`.
- It reaches every file system the initrd mounts, and the btrfs subvolumes in them that
  are not mount points. It leaves out, each with a line in the log: read-only
  subvolumes (such as a snapper snapshot), which cannot take labels; and snapshots,
  whose files keep the labels of what they were taken of (as on Fedora, whose setfiles
  stops at every subvolume).
- File systems mounted only after the initrd (a `/home` that is not `neededForBoot`,
  ZFS datasets that `zfs-mount.service` mounts) are labelled by
  `selinux-relabel-mounts.service` in the same boot, after `local-fs.target` and before
  `sysinit.target`. It walks each one once after every full pass (and once on systems
  upgraded from a version without it). `/var/lib/selinux/relabelled-mounts` records what
  has been walked. If a walk fails, it is not retried, and the shells of root and
  `wheel` warn until a full pass goes through. A file system first mounted later is
  walked at the next boot that has it mounted by then.
- That means every file system mounted at boot that keeps labels, whatever is on it: a
  second disk in `fileSystems`, such as another Linux system's root (dual boot) or a
  backup disk, gets this system's labels too. Mount such a disk only when you need it
  (`noauto`), or with `context=`: a file system mounted with `context=` shows one label
  for all its files, cannot be relabelled, and is left out.

### Impermanence

- Persist `/var/lib/selinux`, the record of what has been labelled.
- The one-off relabel runs in the initrd, before impermanence's bind mounts exist. It
  finds them in `fileSystems` and `systemd.mounts`, and labels each persisted directory
  at the path where it is used (`/var/lib/NetworkManager`, not
  `/persistent/var/lib/NetworkManager`).
- What a switch writes into a persisted directory below `/etc` (NetworkManager's
  dispatcher scripts in `/etc/NetworkManager`) is labelled after activation, as the rest of `/etc` is, and again
  on every boot, once those directories are mounted.
- The source of every bind mount is an alias of its mount point
  (`file_contexts.subs`). Whatever labels it by the source's path gives it the label of
  the place it is used: a tmpfiles `z /persistent/home/<user> ...` rule, or a
  `restorecon -R /persistent`.

Fixed recently, corrected by one `nixos-rebuild switch` (or `nh os switch`) and a reboot:
before 2026-12-18 such a tmpfiles rule left a persisted home `default_t`; before
2026-12-21 a label that a `boot` and reboot left below `/etc` stayed until the next
switch.

### The `/etc` overlay and nixos-init

NixOS' `/etc` overlay (`system.etc.overlay.enable`, mutable or immutable) and nixos-init
(`system.nixos-init.enable`) work (VM tests `etc-overlay`, `etc-overlay-immutable`,
`nixos-init`).

- The module builds the overlay's image itself, with the labels in it, by NixOS' own
  steps. Should nixpkgs change those, the build stops and says so.
- What is written to a mutable `/etc` is labelled as `/etc`, and so are userborn's files.
- Switch as nixos-rebuild does (it runs the switch through systemd). The switch mounts
  `/etc` anew, and the overlay checks every access also against whoever mounted it.
- On an immutable `/etc`, sshd cannot create its host keys in `/etc/ssh`. Keep them
  elsewhere, labelled like `/etc/ssh`:

```nix
services.openssh.hostKeys = [
  { type = "ed25519"; path = "/var/lib/ssh/ssh_host_ed25519_key"; }
];
security.selinux.pathAliases."/var/lib/ssh" = "/etc/ssh";
```

systemd-sysusers in place of userborn is set up the same way, but not tested.

### Store file names and labels

Store files get their type from their name. So any package that ships a program called
`passwd`, `su`, `mount`, `sshd`, ... gets that program's privileged type.
`$toplevel/selinux/labels/collisions.tsv` lists every store file that got such a type
(those programs' exec types and the `*shadow*` types). It marks `COLLISION` where
packages of different names got the same one. It is a report; nothing fails on it.
The build and every switch print the `COLLISION` lines, except a short list that
ordinary systems have (`expectedCollisions` in `modules/selinux.nix`: PAM's and tcb's
`unix_chkpwd`, the `login` of shadow and util-linux, file systems' `mount` helpers,
the SELinux tools, `su` and Kerberos' `ksu`). That list matches the package name, which
a package chooses itself, so it only keeps the warning short.
`unexpected-collisions.tsv` next to it holds the lines that are printed.

A file whose name has a control character (a line break, a tab), a Unicode line
separator or a byte that is not UTF-8 never gets a type of its own: it keeps the store
default. Such a name could not be written as one line of the label manifest. Every tool
that reads the manifest takes a line only if it is one context and one path below the
store. At build time any other line stops the build. On a machine (the labeller at boot,
activation and before a switch, and `selinux-why`) such a line is dropped with a warning
and its path keeps the store default; the rest is applied. So a switch back to a
generation built before names were checked still works. The labeller also drops such a
line from its own record of earlier runs and leaves that path alone.
The format is in `tools/selinux_lib.py`.

### Fedora's per-package policy modules

Fedora keeps the policy of some services in a package of its own: `mysql-selinux` for
MariaDB, `fail2ban-selinux`, `flatpak-selinux`, `cockpit-ws-selinux`, `frr-selinux`,
`grafana-selinux`, `usbguard-selinux`. Here their modules are built into the policy,
unmodified, whether the service is enabled or not (`policy.packageModules`).

- These services run in Fedora's domains: MariaDB in `mysqld_t` (VM test `enforcing`);
  fail2ban, grafana, cockpit, frr, usbguard and flatpak's system helper in theirs (VM
  test `package-modules`).
- MariaDB's server and usbguard's rule files each need a path equivalence in the
  module, as NixOS puts them elsewhere.
- Left out: `tpm2-abrmd-selinux` (nixpkgs' tpm2-abrmd is a wrapper script its domain may
  not run) and `passt-selinux` (nixpkgs' `pasta` is a symlink to `passt`, so it would
  get passt's label). See `notes/02-design.md` §8.
- Evaluating the flake fetches these sources too, cockpit's and flatpak's whole trees
  (about 40 MB) among them.

### Containers and guests

They are kept apart as on Fedora. podman's and docker's containers run in
`container_t`, libvirt's guests in `svirt_t`, each with categories of its own. A volume
given with `:Z` is labelled for its container alone.

With SELinux enabled, the module turns on docker's SELinux support (`selinux-enabled`)
and builds libvirt with its SELinux driver, which nixpkgs leaves out. libvirt then comes
from your build (or the project's cache), not from nixpkgs' cache.

## Configuration

The options you are most likely to need (all under `security.selinux`):

| Option | Default | What |
|---|---|---|
| `mode` | `"enforcing"` | or `"permissive"`: log denials, block nothing |
| `booleans` | `{ }` | Fedora's booleans, e.g. `{ httpd_can_network_connect = true; }` |
| `logins` | `{ }` | map users to confined SELinux users, e.g. `{ bob = "user_u"; }` |
| `ports` | `[ ]` | port labels, e.g. `[ { port = 2222; type = "ssh_port_t"; } ]` for sshd on 2222 |
| `permissiveDomains` | `[ ]` | domains that log instead of refusing while the rest enforces, e.g. `[ "httpd_t" ]` |
| `nixForConfinedLogins` | `false` | the Nix daemon refuses confined logins (through it they could have anything run unconfined); `true` lets them in |
| `nixBuildDomain` | `true` with Nix, `false` with Lix | builds run in a confined domain, `nix_build_t`: the store, their output and build directory, the sandbox's devices, the network; not home directories, other files, other processes or labels (`notes/02-design.md` §6) |
| `pathAliases` | `{ }` | label a directory like another path, e.g. state you persist elsewhere |
| `relabelAfterSetup` | `true` | relabel what a service's NixOS setup script (`preStart`) created, before the service starts |
| `checks.domains` | `"error"` | fail the build if a service would run unconfined although Fedora has a domain for its program, or would be refused (`"warn"`: list them on activation; `checks.ignoreUnits` to accept one). It cannot catch every case, and some it only reports (`report.txt`). Every service that runs unconfined is listed in `$toplevel/selinux/domains/unconfined` |
| `policy.packageModules` | Fedora's per-package modules | policy modules Fedora ships with the package they confine (MariaDB, fail2ban, ...); `{ cockpit = null; }` leaves one out |

### Confining your own login

Logins are `unconfined_u` unless mapped otherwise, as on Fedora. What you run runs in
`unconfined_t`, which the policy does not restrict. Fedora's confined administrator is
`staff_u`:

```nix
security.selinux.logins.alice = "staff_u";
users.users.alice.uid = 1000;   # a mapped login needs a fixed uid
```

What changes for her:

- Her logins, her desktop session, its applications and the units that run as her run
  in `staff_t`. `staff_t` may not change the system or read other users' or services'
  files.
- `sudo` takes her to `sysadm_t`, `staff_u`'s administrator role. The module gives sudo
  `Defaults:alice role=sysadm_r, type=sysadm_t`. A `%group` or `__default__` mapped to
  `staff_u` gets such a line for the group or for `ALL`, without the users and groups
  that get another SELinux user. A user in two mapped groups gets the first by name
  (`%admins` before `%wheel`), as in seusers. A declared normal user with a uid in two
  mapped groups must be mapped by name: the policy build refuses it, so the evaluation
  fails first and names them. System users without a login shell get no line: a service's sudo would
  ask for `system_u` with `sysadm_r`, which the policy refuses, so it would fail
  completely. The same holds for a service that runs as a `staff_u` user (or as root
  mapped to `staff_u`) and calls sudo: its sudo fails. A system user with a login shell
  (a deploy account in `wheel`) gets the line like a normal user.
- She upgrades with `sudo nixos-rebuild switch`, `nh os switch` (which runs each step
  with sudo) or `sudo nh os switch -R` (nh refuses root without `-R`). VM test
  `enforcing` runs the first two the way they run as root.
- What only works unconfined: `sudo -r unconfined_r -t unconfined_t <command>`.
- `user_u` (`user_t`) is the same without `sudo`.
- As on Fedora, `staff_t` leaves its confinement, without `sudo`, by running a container
  runtime (`podman`, `runc`, `crun`): their domain, `container_runtime_t`, is unconfined.
  `user_t` may do so only with the boolean `user_t_run_containers` (off by default;
  `notes/02-design.md` §8).
- Tested with GNOME (VM test `desktop-staff`) and on one bare-metal Niri desktop. Plasma
  as `staff_u` is not tested.

What the module allows a confined login beyond Fedora, and why:

- **Session buses.** The bus Home Manager starts at boot may start dconf's service, and
  her buses may follow `~/.nix-profile` to the services of her profile
  (`notes/00-research-log.md` §38).
- **Text relocations.** Programs that change their own code pages (Bun's single-file
  executables, such as Claude Code) need `execmod` on their file. Fedora's
  `selinuxuser_execmod` (on by default) allows it for files in the home directory, where
  such programs are installed there. Here what a login installs is in the store, so the
  module extends the same boolean to the store's types. `setsebool -P
  selinuxuser_execmod off` takes it away from both.
- **Watching the store.** Fedora lets a login watch `/usr` and `/etc` with inotify (an
  editor its configuration, a desktop program the time zone). Here those files are in
  the store, so a login may watch the store.
- **Locking user namespaces in a sandbox.** bubblewrap's `--disable-userns` (as Flatpak
  uses it) lowers `max_user_namespaces` inside its own user namespace, which the kernel
  allows only there. Fedora gives `/proc/sys/user` the same type as the rest of
  `/proc/sys`, which a login may not write. Here it has a type of its own
  (`nixos_sysctl_user_t`) that a login may write. Every other sysctl stays as on Fedora.
- **Sandboxed user units.** Her own systemd user units may sandbox themselves
  (`PrivateTmp=`, `ProtectSystem=`, `InaccessiblePaths=`, as NixOS' `systembus-notify`
  does). Fedora's policy refuses three steps of that to a confined login; the module
  allows them to `staff_t`. Not to `user_t`, as on Fedora: a `user_u` login's own
  sandboxed units do not start (`notes/00-research-log.md` §66).

What stays closed:

- **The Nix daemon** refuses her (`nixForConfinedLogins = false`). Its builds run in
  `nix_build_t`, which may read the whole store and use the network, and the daemon
  itself is unconfined. Through it she would get more than `user_t` may do. The build
  fails if `nix.settings` or `nix.extraOptions` lets her in after all (`allowed-users`,
  `trusted-users`). Other ways to set those (an `include`d file, `NIX_CONFIG`) are not
  checked. Her `sudo` keeps Nix.
- `nixForConfinedLogins = true` lets her use the daemon and undoes much of her
  confinement. She needs it for a profile of her own (`nix-env`, `nix profile`), and so
  for Home Manager, which activates through that profile (the VM test `desktop-staff`
  sets it).
- **`crontab`** refuses her: vixie cron would run her jobs unconfined. systemd user
  timers run in her domain.

**Which logins get their context.** A login gets its context from `pam_selinux` in the
PAM service it goes through: here `login`, `sshd`, systemd's user manager, `run0` and
GDM (through `login`). A session opened through another service (cockpit, xrdp, a
display manager that does not use `login`'s rules) does not. The build warns of each
such service while `logins` confines anyone. `security.selinux.pamServices = [ "cockpit"
]` gives it `pam_selinux` as Fedora does.

**Units that run as a login user** (`User=` an account with `isNormalUser`) and run only
their own scripts (`script =`, or a script of their own in the store) run as that user's
login would: `unconfined_t` for an unconfined user, `staff_t` or `user_t` for a confined
one, as `systemd --user` does. The module gives them a PAM session with `pam_selinux`
alone, which takes the context from the policy. What they start gets the user's domains
(a session bus `unconfined_dbusd_t` or `staff_dbusd_t`). A unit of a login
user that runs a program keeps the domain the policy gives the program
(`unconfined_service_t` if none), as on Fedora. So **Home Manager as a NixOS module**
needs nothing: `home-manager-<user>.service` runs as the user, as it would with
`home-manager.startAsUserService = true`. Until 2026-12-13 its script ran as an init
script (`initrc_t`), and the session bus it starts for dconf became the system bus
(`system_dbusd_t`), which cannot enter homes: `dconf.settings` failed to load. Details:
`notes/00-research-log.md` §30, §36 and §37.

### Image-based systems

An image built with nixpkgs' `image.repart`, whose store is an erofs partition, gets its
labels while it is built: `mkfs.erofs` labels the store from the policy's file contexts
and the label manifest. The module does this by itself once the configuration imports
the repart module. Nothing is labelled in the store at run time (it is read-only);
everything outside it is labelled as on any other system.

A store partition of its own, next to a writable root (the other partitions as in
nixpkgs' `appliance-repart-image` test):

```nix
{ config, modulesPath, ... }:
{
  imports = [ "${modulesPath}/image/repart.nix" ];
  security.selinux.enable = true;
  fileSystems."/nix/store" = {
    device = "/dev/disk/by-partlabel/nix-store";
    fsType = "erofs";
  };
  image.repart = {
    enable = true;
    name = "my-image";
    partitions."20-store" = {
      storePaths = [ config.system.build.toplevel ];
      nixStorePrefix = "/";
      repartConfig = {
        Type = "linux-generic";
        Format = "erofs";
        Label = "nix-store";
        Minimize = "best";
      };
    };
    # partitions."10-esp" (boot loader, UKI) and the root: as nixpkgs' test
  };
}
```

- `nix build .#nixosConfigurations.<host>.config.system.build.image` builds it.
- `image.repart.verityStore` (the store as a dm-verity protected `/usr`) works the same
  way.
- To label, the module sets `image.repart.package` (a systemd-repart that finds an
  erofs-utils with SELinux support) and `image.repart.mkfsOptions.erofs`. With a package
  of your own, put such an erofs-utils first on its `PATH`.
- Another image builder gets the file contexts from
  `security.selinux.store.imageFileContexts` (`mkfs.erofs
  --file-contexts=<that>/file_contexts --mount-point=/nix/store`).
- `security.selinux.store.readOnlyImage` (derived from the store's file system) turns
  the store labelling at boot and on a switch off.

What is not covered is under [Known gaps](#known-gaps). Details: `notes/02-design.md`
§3.13 and §8.

## When something is denied

If anything says `Permission denied` and the file permissions look right, run
`sudo selinux-why`. [docs/recipes.md](docs/recipes.md) has fixes for the common cases:
reverse proxies, moved data, secrets, container volumes, backups, SSH keys, and what
to do when nobody can log in. It also says what has been tested with which setup.

```sh
sudo selinux-why --report                  # this boot's denials as a block for a denial report
sudo selinux-why --service <unit>          # what the unit's domain may do, and the lines that widen it
sudo selinux-audit                         # services not in the predicted domain, booleans not as configured
sudo ausearch -m avc,user_avc -ts recent   # what was denied, by whom, on what
sudo ausearch -m selinux_err,user_selinux_err -ts recent   # contexts the policy refused
sudo selinux-why                           # this boot's denials: wrong label, boolean, or policy
ps -eZ | grep <service>                    # the domain the service runs in
ls -Z <file>                               # the label of the file it touched
sudo setenforce 0                          # permissive until reboot (see Recovery)
```

`selinux-why` groups identical denials. For each, it prints only what it checked:

- the file's label against the one the file contexts (in the store: the label manifest)
  give it, with the `restorecon` that would fix it;
- for a file the file contexts give a generic type (`default_t`, `var_t`, ...), as data
  moved to `/data/pg` or `/srv/site` has: up to 3 `pathAliases` lines that label its
  directory like a path whose type the domain may use, e.g.
  `security.selinux.pathAliases."/data/pg" = "/var/lib/pgsql";`;
- for a service on a port no service has (nginx on 8888): a ready `ports` line with a
  port type the domain may bind, e.g. `{ port = 8888; type = "http_port_t"; }`;
- the booleans that would allow exactly that access, with their values now. A boolean
  whose rule is for a group of domains (`nis_enabled` lets every name-lookup daemon bind
  any unreserved port) is marked broad;
- otherwise, that no label or boolean allows it;
- last, the stopgap for that domain alone: `security.selinux.permissiveDomains`.

Denials reviewed as harmless (`tools/known-denials.txt`) are marked "known and harmless".
Each denial ends with a next step, and a last line counts them by fix. Reading this boot's
log, a header first shows the mode, a pending or failed relabel, and booleans set at run
time, with the Nix line that keeps each. `selinux-audit` prints one line when all is fine.

It also prints the SELinux errors that are not denials (`SELINUX_ERR`,
`USER_SELINUX_ERR`), as they were logged. The policy refused a context or a transition:
an invalid context, a `logins` entry with a role its SELinux user may not have, a bad
`SELinuxContext=`, or a refused bounded transition. A login or a service then fails with
no denial in the log. Without `sudo` it cannot read the audit log: it says so and exits
with an error.

It reads `ausearch` output or `audit.log` lines too (`selinux-why FILE`, or `-` for
stdin); `--json` prints the same as JSON. It makes no guesses: what it cannot check, it
says it could not check.

Denials hidden by the policy's `dontaudit` rules are not logged at all.
`security.selinux.policy.disableDontaudit = true` shows them. The enforcing tests switch
to such a policy and check that it logs only denials reviewed as harmless (log §48).

**A lasting workaround:** make the refused domain permissive
(`security.selinux.permissiveDomains = [ "httpd_t" ];`), or the whole system
(`security.selinux.mode = "permissive"`). Everything keeps working, and every denial is
still logged. Please report it with the
[denial report](https://github.com/WitteShadovv/nixos-selinux/issues/new?template=denial.yml)
template and the output of `sudo selinux-why --report`. It has the versions, the mode,
the relabel state and the denials, and leaves out your paths and names unless you add
`--include-paths`.

### Fedora's commands and their options here

`/etc/selinux` is part of the system generation and read-only. The tools that change the
installed policy do not work. Declare under `security.selinux` what they would record:

| On Fedora | Here |
|---|---|
| `setsebool -P httpd_can_network_connect 1` | `booleans.httpd_can_network_connect = true;` |
| `semanage login -a -s staff_u alice` | `logins.alice = "staff_u";` |
| `semanage port -a -t ssh_port_t -p tcp 2222` | `ports = [ { port = 2222; type = "ssh_port_t"; } ];` |
| `semanage permissive -a httpd_t` | `permissiveDomains = [ "httpd_t" ];` |
| `semanage fcontext -a -e /var/www /srv/www` | `pathAliases."/srv/www" = "/var/www";` |
| `semanage fcontext -a -t <type> '<path>'` | `policy.extraFileContexts` (`<path> gen_context(system_u:object_r:<type>,s0)`) |
| `semodule -i local.pp` | `policy.extraModules = [ ./local.pp ];`, or the rules in `policy.extraRules` |
| `dnf install mysql-selinux` (a policy module in source form) | `policy.packageModules.foo = ./dir;` (`./dir/foo.te`, and `foo.if`, `foo.fc` if it has them) |
| `semodule -DB` | `policy.disableDontaudit = true;` |
| `fixfiles onboot` | `touch /var/lib/selinux/autorelabel` (also on a tmpfs root), or `/.autorelabel` (or `autorelabel` on the kernel command line) |
| `setsebool httpd_can_network_connect 1` | the same: until the next boot, or a switch that changes the boolean's declared value or its default in the policy |

`extraRules` takes policy text as `audit2allow` prints it. Keep it to what you
understand.

Fedora's tools for looking are installed. They read this system's policy and store:

```sh
sudo audit2why -a                          # each denial: missing rule, boolean, or constraint
sudo audit2allow -a                        # the rules that would allow them
sudo audit2allow -a -M local               # ... as local.pp, for policy.extraModules
sudo audit2allow -a -R                     # ... as calls of the policy's interfaces
sudo semanage boolean -l                   # booleans, their values and descriptions
sudo semanage port -l -C                   # what security.selinux.ports declares
sudo semodule -l                           # the modules linked into the policy
sudo sepolicy booleans -b httpd_can_network_connect
sudo sepolicy manpage -d httpd_t -p /tmp   # /tmp/httpd_selinux.8, made on demand
sudo sepolicy interface -l                 # the interfaces audit2allow -R can call
```

- `semanage`'s commands that would change the store (`-a`, `-m`, `-d`, `import`,
  `module --remove`, ...) stop with a message that points to the options above.
- Where audit2why advises `setsebool -P`, set the boolean in `security.selinux.booleans`.
- Also as usual: `getsebool -a`, `seinfo --portcon 2222`, `seinfo --permissive`,
  `sestatus -v`, `restorecon -n -v <path>`.
- `restorecon` and `matchpathcon` work outside the store only. `/nix/store` is
  `<<none>>` in the file contexts: its labels come from the label manifest each
  generation carries.
- `sudo selinux-relabel-store` applies the running generation's manifest again. With two
  tiers, `sudo selinux-relabel-store /run/current-system --deep` also checks every entry
  of the system's paths, not only their top-level label.

Not available here:

- `audit2allow -R -M` (a module made of interface calls): it needs Fedora's
  `/usr/share/selinux/devel/Makefile`, which is not installed. Put what
  `audit2allow -R` prints in `policy.extraRules` instead.
- Building what `sepolgen` (`sepolicy generate`) writes, for the same reason. It also
  leaves out the library calls it would find with `nm` (binutils), which is not
  installed either.
- Fedora's prebuilt man pages for each domain (`sepolicy manpage -a`). Make one with the
  command above.

## The research behind it

The question this started from: how should SELinux be done on NixOS, so that it can be
switched on like on other distributions and reuse the policies that already exist, with
any necessary adaptation done automatically? The notes record the answer, the
experiments behind it, and what is still open.

### Related work

The closest earlier work is [nix-selinux](https://github.com/alisonjenkins/nix-selinux)
(exact store paths, labels written from the initrd). [SENix](https://github.com/Naxdy/SENix)
takes a different route (labels in a FUSE layer, policy written for NixOS). Both are
compared in `notes/01-prior-art.md`.

### Where things are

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
| `upstream-proposals/` | The one change this design would ask of Nix (a sketch, untested) |

### Reproducing the research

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

### What is and is not established

Established by running it (details and raw logs: `notes/02-design.md` §7):

- unmodified Fedora policy builds in the Nix sandbox and loads on the stock NixOS kernel;
- an unattended first boot labels the store and the rest, and reaches enforcing
  multi-user with no failed units;
- 25 services exercised; those Fedora has policy for land in Fedora's domains. A
  build-time check predicts the domain of each service (over 200 units of about 75
  modules) and flags those that would silently run unconfined. It currently reports tomcat (see
  [Known gaps](#known-gaps)); it cannot catch every such case (`notes/02-design.md`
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
