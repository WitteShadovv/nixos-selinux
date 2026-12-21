# nixos-selinux: SELinux for NixOS

[![CI](https://github.com/WitteShadovv/nixos-selinux/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/WitteShadovv/nixos-selinux/actions/workflows/ci.yml?query=branch%3Amain)
[![Policy update](https://github.com/WitteShadovv/nixos-selinux/actions/workflows/policy-update.yml/badge.svg)](https://github.com/WitteShadovv/nixos-selinux/actions/workflows/policy-update.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Status: experimental](https://img.shields.io/badge/status-experimental-orange.svg)](#nixos-selinux-selinux-for-nixos)
[![Nix flake](https://img.shields.io/badge/nix-flake-5277C3.svg?logo=nixos&logoColor=white)](https://wiki.nixos.org/wiki/Flakes)
[![NixOS module](https://img.shields.io/badge/NixOS-module-5277C3.svg?logo=nixos&logoColor=white)](#quick-start)
[![nixpkgs: unstable | 26.11](https://img.shields.io/badge/nixpkgs-unstable%20%7C%2026.11-5277C3.svg?logo=nixos&logoColor=white)](https://github.com/WitteShadovv/nixos-selinux/actions/workflows/ci.yml)
[![Policy: Fedora targeted](https://img.shields.io/badge/policy-Fedora%20targeted-51A2DA.svg?logo=fedora&logoColor=white)](https://github.com/fedora-selinux/selinux-policy)
[![Platforms](https://img.shields.io/badge/platforms-x86__64%20%7C%20aarch64-lightgrey.svg)](#quick-start)
[![Binary cache: nixos-selinux.cachix.org](https://img.shields.io/badge/cachix-nixos--selinux-blue.svg)](https://nixos-selinux.cachix.org)
[![Built with Nix](https://builtwithnix.org/badge.svg)](https://builtwithnix.org)

Switch SELinux on in NixOS the way other distributions have it: Fedora's targeted policy,
unmodified, with the labels for the Nix store computed at build time. Daemons run in the
domains Fedora gives them, and the D-Bus buses ask the policy who may talk to whom; no
FUSE, no kernel patch, no policy to write.

> **Experimental.** Tested in VMs and on cloud machines (x86_64 and aarch64), not yet on
> bare metal or by many people over weeks. Try it on a machine you can reinstall, or in a
> VM first.

What differs from Fedora by default, and why (details: `notes/02-design.md` §6):

- **Only the system counts as installed software** (`store.trust = "system"`), as on
  Fedora only what root installed does: what a user adds to the store is `nix_store_t`
  until a system generation containing it is activated, and a confined daemon does not
  execute it. Each switch labels the new paths of its closure, and the first boot labels
  all of it, in the initrd: for a desktop (about 120,000 files) a few minutes in a VM
  without KVM, much less on hardware. `store.trust = "everything"` makes every store path
  installed software, so switches skip that work.
  (`"system"` is the default since December 2026; a machine that had the old default
  relabels its store once, at the first boot after the upgrade.)
- **Transitions under NoNewPrivileges are allowed for everything but login users**
  (`policy.nnpTransitions`), because NixOS sets `NoNewPrivileges=` on far more units than
  the policy was written for; a sandboxed application of a user stays in its domain.
- **Desktop applications are not confined per application**, as on Fedora: with a
  confined user (`logins`) they all share that user's domain.

What differs from NixOS without SELinux, besides the labels: `/usr/share/zoneinfo` exists,
a link to `/etc/zoneinfo`. Most domain transitions start the new program with AT_SECURE,
and glibc then ignores `TZDIR`; it looks a zone name in `TZ` up in that directory instead
(not on an image whose `/usr` is the read-only verity store).

The policy is a Fedora release tag (Fedora's rawhide line, because NixOS ships newer
software than the latest released Fedora). A weekly workflow moves it, container-selinux and
the per-package modules (`policy.packageModules`) to their newest tags that are a week
old, and the per-package modules without a usable tag (fail2ban's, frr's and grafana's,
kept in Fedora's packages, and usbguard's) to the newest commit of their branch, without
that delay. It runs all of CI on the result (every build and VM test) and opens a pull
request with it and with what changes in the compiled policy (`sediff`); it is merged by
hand, after a look at the new rules.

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
A switch sets the mode only when the new generation declares another one than the
generation switched from, so a `nixos-rebuild switch` made to fix the problem keeps the
system permissive until the next boot (as does one after `setenforce 0`). It does set the
mode, ending that, on the first switch from a generation built before the mode was
recorded, on a switch or rollback to such a generation, and on the switch after one that
had to change the mode and could not (the policy did not load).

Supported: NixOS 26.11 and unstable on x86_64-linux and aarch64-linux. CI runs the VM
tests on x86_64 (a server system, two store-trust settings, GNOME, KDE Plasma and Xfce desktops
with printing and Bluetooth). On aarch64 CI is set up to boot the server system only
(test `enforcing`), with QEMU emulating the CPU (TCG, slow), because GitHub's arm
runners have no KVM; that job has not been seen passing yet (log §55). aarch64 was also installed on a cloud machine (Hetzner) and deployed to
with deploy-rs and colmena. auditd is switched on, as on Fedora.

Generations that have SELinux share their labels: switching between them, or booting an
older one, labels the store paths that are new to it and relabels only what a change of
the file contexts touches (below), never everything (VM test `enforcing`). A switch
whose SELinux steps fail (the policy does not load, booleans or labels cannot be set)
still does the steps that can be done, says what failed and exits non-zero, so
`nixos-rebuild` reports the failure.
`nixos-enter` and `nixos-install` run on a machine with SELinux leave that machine's
policy, booleans and mode alone; the installation they enter is labelled when it boots
(VM test `nixos-enter`).

A generation whose policy brings new types (a policy update, a per-package module added)
is labelled before the switch, while the running policy, which does not know them, is
still loaded. The files of those types are left as they are for that moment, so with
`store.trust = "system"` they keep the untrusted label they were born with. They get
their own labels once the new policy is loaded: during activation with `switch`, or at
the next boot with `boot`. The labeller says how many it left (`... path(s) deferred`).
**Upgrading from a version before this** (2026-12-16) with `store.trust = "system"`: the
first rebuild still runs the old labeller, which stops at the first such file
(`OSError: [Errno 22] Invalid argument`), and no boot entry is written. Run that one
rebuild in permissive mode: the labeller runs as root, and in permissive mode the kernel
stores a label it does not know yet as it is (until the new policy is loaded it reads
as `unlabeled_t`).

```sh
sudo setenforce 0
sudo nixos-rebuild boot ...    # or nh os boot ..., or switch
sudo setenforce 1
```

Or, without permissive mode: the failed run has labelled the new closure apart from those
files, so its switch can be run directly, once:

```sh
# the path from "SELinux: labelling /nix/store/...-nixos-system-... before switching to it"
sudo nix-env -p /nix/var/nix/profiles/system --set /nix/store/...-nixos-system-...
sudo /nix/var/nix/profiles/system/bin/switch-to-configuration boot   # or switch
```

To go back, boot an older generation. The next boot with SELinux relabels everything if
a boot in between ran without it: a generation with this module marks that itself, and
for one from before SELinux was turned on the journal's record of that boot tells (with
a persistent journal, the default). That pass walks every file outside the store, once
(the first boot with SELinux does the same): what it costs depends on how many files
there are, not on the store. Files it cannot label are listed in
`/var/lib/selinux/relabel-failures`; how long it took and how much memory it needed is in
`/var/lib/selinux/relabel-report.json`. A pass that does not finish (the machine runs out
of memory or loses power) is counted: after three passes that failed or never finished it
gives up, writes `/var/lib/selinux/relabel-gave-up`, and root's shells warn until a pass
asked for with `touch /.autorelabel` goes through. `autorelabel` on the kernel command line
(edit the entry in the boot menu) asks for one too, for that boot only, as on Fedora.
A full pass sets every label to what the policy says, as `fixfiles -F onboot` does on
Fedora: one set with `chcon` does not survive it, also not one of the types Fedora's
relabel keeps (`customizable_types`, such as `container_file_t`). Declare a label that
is to stay in `policy.extraFileContexts` (below).

When a policy update changes the file contexts, each switch and boot relabels what the
change touches (the directories the changed specs can match) and nothing else. A change
that can match too much (`/`, `/home`, `/var` and the like, or more than 50 directories)
is not applied by itself: the switch says so, and so do root's shells (from
`/var/lib/selinux/relabel-pending`) until
`touch /.autorelabel` and a reboot apply it.

So do not try SELinux out in a specialisation (a second boot entry next to the one
without it): every boot of the entry with SELinux that follows a boot of the other one
relabels everything again. Turn it on in the configuration you boot, in permissive mode
(above); to be rid of it again, boot a generation without it, or rebuild with
`security.selinux.enable = false` (`nixos-rebuild boot`) and reboot.

The pass reaches every file system the initrd mounts, and the btrfs subvolumes in them
that are not mount points. Two kinds of subvolume are left out, each with a line in the
log: a read-only one (such as a snapper snapshot), which cannot take labels, and a
snapshot, whose files keep the labels of what it was taken of (as on Fedora, whose
setfiles stops at every subvolume). File systems the system mounts only
after the initrd, such as a `/home` partition that is not `neededForBoot` or ZFS datasets
that `zfs-mount.service` mounts, are labelled by `selinux-relabel-mounts.service` in the
same boot, after `local-fs.target` and before `sysinit.target`, once per boot (a live
switch does not run it again); it walks each one once
after every full pass, and once on systems upgraded from a version without it, which
resets the labels on such a `/home` as a full pass would.
`/var/lib/selinux/relabelled-mounts` records what has been walked; if a walk fails, it is
not tried again and root's shells warn (`relabel-gave-up`) until a full pass goes through.
A file system that the running system mounts for the first time later is walked at the
next boot that has it mounted by then. One with `nofail` may not be mounted by then; one
with `x-systemd.automount` never is (only its autofs mount point is), so it is not
walked: label it by hand, `restorecon -R <mount point>`.

The boot that does this pass runs it in the initrd, before anything else starts. On a
machine with an encrypted disk, whatever uses the passphrase systemd caches after
unlocking it (for about two and a half minutes) misses it on that boot: GDM's autologin
then cannot unlock the GNOME login keyring, which asks for its password once.

With impermanence, persist `/var/lib/selinux` (the record of what has been labelled). The
one-off relabel runs in the initrd, before impermanence's bind mounts exist: it finds
them in `fileSystems` and `systemd.mounts`, keeps its record in the persisted directory, and labels each
persisted directory at the path where it is used (`/var/lib/NetworkManager`, not
`/persistent/var/lib/NetworkManager`). What a switch writes into a persisted directory
below `/etc` (NetworkManager's dispatcher scripts in `/etc/NetworkManager`) is labelled
after activation, as the rest of `/etc` is, and again on every boot, once those
directories are mounted: a label a `boot` and reboot (or an older version) left there
is corrected by the next boot.

The source of every bind mount is an alias of its mount point (`file_contexts.subs`), so
whatever labels it by the source's path gives it the label of the place it is used: a
tmpfiles `z /persistent/home/<user> ...` rule (which restores the label of the path it
names), a `restorecon -R /persistent`. Until 2026-12-18 such a rule left a persisted home
`default_t`, and nothing could be created directly in it; one `nixos-rebuild switch` (or
`nh os switch`) and a reboot correct it.

NixOS' `/etc` overlay (`system.etc.overlay.enable`, mutable or immutable) and nixos-init
(`system.nixos-init.enable`) work too (VM tests `etc-overlay`, `etc-overlay-immutable`,
`nixos-init`). The module builds the overlay's image itself, with the labels in it, by
NixOS' own steps; should nixpkgs change those, the build stops and says so. What is
written to a mutable `/etc` is labelled as `/etc`, and so are userborn's files. On an
immutable `/etc` sshd cannot create its host keys in `/etc/ssh`; keep them elsewhere,
labelled like `/etc/ssh`:

```nix
services.openssh.hostKeys = [
  { type = "ed25519"; path = "/var/lib/ssh/ssh_host_ed25519_key"; }
];
security.selinux.pathAliases."/var/lib/ssh" = "/etc/ssh";
```

systemd-sysusers in place of userborn is set up the same way, but not tested. Switch as
nixos-rebuild does (it runs the switch through systemd): the switch mounts `/etc` anew,
and the overlay checks every access also against whoever mounted it.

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
| `checks.domains` | `"error"` | fail the build if a service would run unconfined or be refused (`"warn"`: list them on activation; `checks.ignoreUnits` to accept one); every service that runs unconfined anyway is listed in `$toplevel/selinux/domains/unconfined` |
| `policy.packageModules` | Fedora's per-package modules | policy modules Fedora ships with the package they confine (MariaDB, fail2ban, ...); `{ cockpit = null; }` leaves one out |

Store files get their type from their name, so any package that ships a program called
`passwd`, `su`, `mount`, `sshd`, ... gets that program's privileged type.
`$toplevel/selinux/labels/collisions.tsv` lists every store file that got such a type
(those programs' exec types and the `*shadow*` types) and marks `COLLISION` where packages
of different names got the same one. It is a report; nothing fails on it.

Fedora keeps the policy of some services out of selinux-policy, in a package of its own
that the service's package pulls in: `mysql-selinux` for MariaDB, `fail2ban-selinux`,
`flatpak-selinux`, `cockpit-ws-selinux`, `frr-selinux`, `grafana-selinux`,
`usbguard-selinux`. Their modules are built into the policy here, unmodified, whether the
service is enabled or not (`policy.packageModules`), so these services run in Fedora's
domains: MariaDB in `mysqld_t` (VM test `enforcing`), fail2ban, grafana, cockpit, frr,
usbguard and flatpak's system helper (VM test `package-modules`) in theirs. MariaDB's
server and usbguard's rule files need a path equivalence each in the module, as NixOS
puts them elsewhere. nixpkgs builds MariaDB with liburing instead of Fedora's libaio;
`mysqld_t` may not use io_uring, so each start logs a denial and InnoDB runs without
native AIO (`innodb_use_native_aio=OFF`, notes/02-design.md §8). `tpm2-abrmd-selinux`
and `passt-selinux` (podman's pasta) are left out: nixpkgs' tpm2-abrmd is a wrapper
script its domain may not run, and nixpkgs' `pasta` is a symlink to `passt`, so it
would get passt's label, not pasta's (notes/02-design.md §8). Evaluating the flake
fetches these sources too, cockpit's and flatpak's whole trees (about 40 MB) among them.

Known gaps: tomcat, which Fedora confines, runs unconfined here, on purpose: NixOS
starts it and lays out its files differently, and mapping that would need upkeep (the
build-time check names it); desktops other than GNOME, Plasma and Xfce are untested. Details:
`notes/02-design.md` §6 and §8.

Containers and guests are kept apart as on Fedora: podman's and docker's containers run
in `container_t`, libvirt's guests in `svirt_t`, each with categories of its own, and a
volume given with `:Z` is labelled for its container alone. With SELinux enabled the
module turns on docker's SELinux support (`selinux-enabled`) and builds libvirt with its
SELinux driver, which nixpkgs leaves out: libvirt then comes from your build (or the
project's cache), not from nixpkgs' cache.

### Confining your own login

Logins are `unconfined_u` unless mapped otherwise, as on Fedora: what you run runs in
`unconfined_t`, which the policy does not restrict. Fedora's confined administrator is
`staff_u`:

```nix
security.selinux.logins.alice = "staff_u";
users.users.alice.uid = 1000;   # a mapped login needs a fixed uid
```

Her logins, her desktop session and its applications, and the units that run as her
(below) then run in `staff_t`, which may not change the system or read other users' or
services' files. `sudo` takes her to `sysadm_t`, `staff_u`'s administrator role (the
module gives sudo `Defaults:alice role=sysadm_r, type=sysadm_t`), and `sudo
nixos-rebuild switch` works from there (VM test `enforcing`: a build, the system profile
and the switch, as nixos-rebuild runs them as root). What only works unconfined: `sudo
-r unconfined_r -t unconfined_t <command>`. `user_u` (`user_t`) is the same without
`sudo`. As on Fedora, `staff_t` leaves its confinement, without `sudo`, by running a
container runtime (`podman`, `runc`, `crun`): their domain, `container_runtime_t`, is
unconfined (`user_t` only with the boolean `user_t_run_containers`, off by default;
`notes/02-design.md` §8). Tested with GNOME (VM test `desktop-staff`); Plasma as `staff_u` is not.

Two rules of the module's own let a confined login's session buses work as NixOS uses
them: the bus Home Manager starts at boot may start dconf's service, and her buses may
follow `~/.nix-profile` to the services of her profile (`notes/00-research-log.md` §38).
One denial stays, Fedora's own: GNOME's programs are refused `/dev/udmabuf`
(`dma_device_t`), and work without it.

Programs that change their own code pages (text relocations; Bun's single-file
executables, such as Claude Code) need `execmod` on their file. Fedora's
`selinuxuser_execmod` (on by default) allows it to `user_t` and `staff_t` for what is in
their home directory, where such programs are installed there; here what a login
installs is in the store, so the module extends the same boolean to the store's types.
`setsebool -P selinuxuser_execmod off` takes it away again, from both. As on Fedora,
where a login may watch `/usr` and `/etc` with inotify (an editor its configuration, a
desktop program the time zone), it may watch the store, where those files are here.

A sandbox of hers may lock user namespaces inside itself (bubblewrap's
`--disable-userns`, as flatpak uses it): it lowers `max_user_namespaces` in its own user
namespace, which the kernel allows only there. Fedora gives `/proc/sys/user` the type
of what is left of `/proc/sys`, which a login may not write; here it has a type of its
own (`nixos_sysctl_user_t`) that a login may write, and every other sysctl stays as on
Fedora.

Her own systemd user units may sandbox themselves (`PrivateTmp=`, `ProtectSystem=`,
`InaccessiblePaths=`, as NixOS' `systembus-notify` does): her service manager, which runs
in her domain, builds their mount namespace inside a user namespace of its own. Three
steps of that Fedora's policy refuses a confined login, and the unit then fails; the
module allows them to `staff_t`. Not to `user_t`, as on Fedora: systemd labels the unit's
private `/tmp` as `system_u`'s, and `user_t` may not change a file's SELinux user, so a
`user_u` login's own sandboxed units do not start (`notes/00-research-log.md` §66).

The Nix daemon refuses her (`nixForConfinedLogins = false`, the default): its builds run
in `nix_build_t`, which may read the whole store and use the network, and the daemon
itself is unconfined, so through it she would get more than `user_t` may do. The build
fails if `nix.settings` or `nix.extraOptions` lets her in after all (`allowed-users`,
`trusted-users`); other ways to set those (an `include`d file, `NIX_CONFIG`) are not
checked (`notes/02-design.md` §8). Her `sudo` keeps Nix, as root
does whatever it is mapped to, so she upgrades with `sudo nixos-rebuild switch`, `nh os
switch` (which runs each step with sudo) or `sudo nh os switch -R` (nh refuses root
without `-R`). `nixForConfinedLogins = true` lets her
use the daemon and undoes much of her confinement; she needs it for a profile of her own
(`nix-env`, `nix profile`), and so for Home Manager, which activates through that profile
(the VM test `desktop-staff` sets it). `crontab` refuses her: vixie cron
would run her jobs unconfined, and the policy keeps her `crontab` from its files.
systemd user timers run in her domain.

A login gets its context from `pam_selinux` in the PAM service it goes through: here
`login`, `sshd`, systemd's user manager, `run0` and GDM (through `login`). A session
opened through another one (cockpit, xrdp, a display manager that does not take `login`'s
rules) does not get the login's context: the build warns of each such service while
`logins` confines anyone, and `security.selinux.pamServices = [ "cockpit" ]` gives it
`pam_selinux` as Fedora does.

### Image-based systems

An image built with nixpkgs' `image.repart` whose store is an erofs partition gets its
labels while it is built: `mkfs.erofs` labels the store from the policy's file contexts
and the label manifest. The module does this by itself once the configuration imports the
repart module; nothing is labelled in the store when the system runs (it is read-only),
and everything outside it is labelled as on any other system. A store partition of its
own, next to a writable root (the other partitions as in nixpkgs' `appliance-repart-image`
test):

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

`nix build .#nixosConfigurations.<host>.config.system.build.image` builds it.
`image.repart.verityStore` (the store as a dm-verity protected `/usr`) works the same way.
To label, the module sets `image.repart.package` (a systemd-repart that finds an
erofs-utils with SELinux support) and `image.repart.mkfsOptions.erofs`; with a package of
your own, put such an erofs-utils first on its `PATH`. Another image builder gets the file
contexts from `security.selinux.store.imageFileContexts`
(`mkfs.erofs --file-contexts=<that>/file_contexts --mount-point=/nix/store`).
`security.selinux.store.readOnlyImage` (derived from the store's file system) is what
turns the store labelling at boot and on a switch off.

Not covered: a squashfs store (mksquashfs cannot label from file contexts; `image.repart`
refuses it), specialisations inside an image (it carries the default system's labels
only), a read-only root holding `/etc` (that needs `system.etc.overlay`, see
above; the two together are not tested), and `/usr/share/zoneinfo` on the verity store
(its `/usr` is read-only: a program started with AT_SECURE does not find a zone name).
Details: `notes/02-design.md` §3.13 and §8.

## When something is denied

```sh
sudo selinux-audit                         # services not in the domain the build predicted
sudo ausearch -m avc,user_avc -ts recent   # what was denied, by whom, on what
sudo selinux-why                           # this boot's denials: wrong label, boolean, or policy
ps -eZ | grep <service>                    # the domain the service runs in
ls -Z <file>                               # the label of the file it touched
sudo setenforce 0                          # permissive until reboot (or setenforce 1), also across a switch to the same declared mode
```

`selinux-why` groups identical denials and prints, for each, only what it checked: the
file's label against the one the file contexts (in the store: the label manifest) give
it, with the `restorecon` that would fix it; the booleans that would allow exactly that
access, with their values now; and otherwise that no label or boolean allows it. It
reads `ausearch` output or `audit.log` lines too (`selinux-why FILE`, or `-` for stdin),
and `--json` prints the same as JSON. It makes no guesses: a path it cannot find or a
type the policy does not have, it says it could not check. Denials the policy's
`dontaudit` rules hide are not logged at all; `security.selinux.policy.disableDontaudit
= true` shows them. The enforcing tests switch to such a policy and check that what it
logs is only denials reviewed as harmless (notes, log §48).

`/etc/selinux` is part of the system generation and read-only, so the usual tools that
change the installed policy do not work here. What they record is declared instead, under
`security.selinux`:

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
| `fixfiles onboot` | `touch /.autorelabel` (or `autorelabel` on the kernel command line) |
| `setsebool httpd_can_network_connect 1` | the same: until the next boot, or a switch that changes the boolean's declared value or its default in the policy |

`extraRules` takes policy text as `audit2allow` prints it; keep it to what you understand.
Fedora's tools for looking are installed and read this system's policy and store:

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

`semanage`'s commands that would change the store (`-a`, `-m`, `-d`, `import`,
`module --remove`, ...) stop with a message that points to the options above. Where
audit2why advises `setsebool -P`, set the boolean in `security.selinux.booleans`. Also as
usual: `getsebool -a`, `seinfo --portcon 2222`, `seinfo --permissive`, `sestatus -v`,
`restorecon -n -v <path>`.
`restorecon` and `matchpathcon` work outside the store only: `/nix/store` is `<<none>>` in
the file contexts (its labels come from the label manifest each generation carries), so
they neither check nor fix a store path.
`sudo selinux-relabel-store` applies the running generation's manifest again (with two
tiers, `sudo selinux-relabel-store /run/current-system --deep` also looks at every entry
of the system's paths, not only at their top-level label); `selinux-why` compares a
store file's label with the manifest.

Not available here:

- `audit2allow -R -M` (a module made of interface calls): it builds the module with
  Fedora's `/usr/share/selinux/devel/Makefile`, which is not installed. Put what
  `audit2allow -R` prints in `policy.extraRules` instead.
- Building what `sepolgen` (`sepolicy generate`) writes: it writes the `.te`, `.if` and
  `.fc` skeleton of a new policy module, but its build script needs Fedora's
  `/usr/share/selinux/devel/Makefile`, which is not installed. It also leaves out the
  library calls it would find with `nm` (binutils), which is not installed either.
- Fedora's prebuilt man pages for each domain (`sepolicy manpage -a`). Make one with the
  command above.

For a lasting workaround make the domain that is refused permissive
(`security.selinux.permissiveDomains = [ "httpd_t" ];`), or the whole system
(`security.selinux.mode = "permissive"`): everything keeps working, and every denial is
still logged. Please report what you see with the
[denial report](https://github.com/WitteShadovv/nixos-selinux/issues/new?template=denial.yml)
template: the `ausearch` output is usually all it takes to tell a wrong label in this
module from a known gap.

**Units that run as a login user** (`User=` an account with `isNormalUser`) and run
nothing but their own scripts (`script =`, or a script of their own in the store) run as
that user's login would when systemd starts it, as `systemd --user` does: `unconfined_t`
for an unconfined user, `staff_t` or `user_t` for a confined one. The module gives them a
PAM session with `pam_selinux` alone, which takes the context from the policy; what they
start gets the user's domains (a session bus `unconfined_dbusd_t` or `staff_dbusd_t`).
A unit of a login user that runs a program keeps the domain the policy gives the program
(`unconfined_service_t` if none), as on Fedora. So **Home Manager as a NixOS module**
needs nothing: its `home-manager-<user>.service` runs as the user, as it would with
`home-manager.startAsUserService = true`. Until 2026-12-13 its script ran as an init
script (`initrc_t`), and the session bus it starts for `dconf` when no session is running
yet became the system bus (`system_dbusd_t`), which cannot enter homes: the
`dconf.settings` failed to load (a timeout). Details: `notes/00-research-log.md` §30,
§36 and §37.

If the system says `SELinux is configured but not active` at login (and the unit
`selinux-inactive` failed), the kernel runs without SELinux: a custom kernel built
without `CONFIG_SECURITY_SELINUX`, or a later `lsm=` on the command line that leaves
selinux out (or `selinux=0`, where the kernel honours it). Nothing is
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
policy for the base system is 12 rule statements, 13 lines giving the Nix daemon a domain of
its own, 67 confining its builds (`nix_build_t`, `nix_hook_t`), and 16 file-context lines.

Verified in NixOS VM tests, on GNOME, Plasma and Xfce, with podman, and on cloud VMs (Hetzner,
x86_64 and aarch64) with six different file system layouts; not yet on bare metal or by
anyone else. Current status and what is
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
  flags those that would silently run unconfined. It currently reports tomcat, which
  Fedora confines and this module leaves unconfined on purpose; it cannot catch every
  such case (`notes/02-design.md` §8). haproxy, which it cannot resolve (NixOS starts
  it through a symlink in `/run`), runs in `haproxy_t`, and rabbitmq in `rabbitmq_t`
  (VM tests);
- ssh, sudo, su, passwd (reaching `passwd_t` from the store), cron, nginx and
  unprivileged `nix-build` work under enforcement;
- switch to a generation with another confined service and back;
- GNOME enforcing with no denials observed (summary only, see design §8); podman and
  docker containers in `container_t` and libvirt guests in `svirt_t`, each with
  categories of its own (VM test `containers`);
- fresh installs on cloud VMs with ext4, XFS, btrfs, ZFS, a separate `/nix` and a tmpfs
  root, and enabling SELinux on an existing installation;
- NixOS' `/etc` overlay, mutable and immutable (with userborn), and nixos-init: boot
  enforcing, switch to another generation and back, and keep the labels across a reboot,
  with nothing of the overlay's image copied up (VM tests, 26.11 and unstable);
- an image built by `image.repart` whose store is an erofs partition, alone or as a
  dm-verity `/usr`, boots enforcing with the labels written while it was built, and
  nothing labels the store when it runs (VM tests);
- the same mechanism with the Reference Policy needs far more adaptation (34 denial
  rules at boot against 6).

Not established: bare metal, large stores, desktops other than GNOME, Plasma and Xfce, nixos-container, image-based NixOS beyond an erofs store
built by `image.repart` (and that only in VMs), systemd-sysusers in place of userborn,
use by anyone over
weeks, confined users who also use Nix (`nixForConfinedLogins = true`, which undoes much
of their confinement). "No denials" always means "none during these tests".
