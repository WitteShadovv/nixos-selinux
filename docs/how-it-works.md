# How it works

The mechanism in more detail, and the main differences from Fedora and from NixOS
without SELinux. The rules that allow more than Fedora's are listed in
[status.md](status.md#rules-beyond-fedora). The design and its evidence: `notes/02-design.md`.

The module builds an upstream policy unmodified, by default Fedora's. At build time it looks
every file of the system up under the path it would have on Fedora and records its label. The
initrd writes those labels as ordinary xattrs before the policy loads. There is no FUSE layer
and no kernel patch.

The NixOS-specific policy is small: a few dozen rule statements for the base system and a
few services, about a dozen giving the Nix daemon a domain of its own, about 70 confining
its builds (`nix_build_t`, `nix_hook_t`), and about 20 file-context lines (more with some
options).

## What differs from Fedora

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
- **Nix's database has a type of its own** (`/nix/var/nix/db`, `nix_db_t`). Root's
  unconfined programs and the Nix daemon write it. Confined logins can't write it. They read it
  only with `nixForConfinedLogins = true`, for programs such as `nh` that compare two systems.
  Confined services can't write it. The exceptions are systemd-tmpfiles, and rsync if you
  turn on the boolean `rsync_full_access`.
- **Fewer services may change programs.** Fedora lets a few confined domains change
  programs too. Examples are `chronyc_t`, the system bus and GlusterFS, and FTP and Samba
  servers with `ftpd_full_access` or `samba_export_all_rw`. Here they can't change files
  labelled as programs, unit files, kernel modules or new store paths. They can still read
  them. A rule in `policy.extraRules` can't give the right back. If a share holds such a file,
  give it the label of the share.
- **They can't replace the links in `/etc` either.** On NixOS most names there are links into
  the store, `/etc/systemd/system` among them. These domains can't change a link labelled
  `etc_t` or as a unit file. They can't rename a directory with these labels. Files that a
  service writes in `/etc` are not affected.
- **systemd-sleep only runs its hooks unconfined** (`nixos_sleep_hook_exec_t`). Fedora lets
  it start any ordinary program that way. Declare a hook as
  `environment.etc."systemd/system-sleep/<name>"`, so that it gets this label. Use one entry
  per hook. A hook you link there by hand does not run. `powerManagement.resumeCommands` and
  the like are units and work as before.
- **The system bus starts no program itself.** dbus-broker, NixOS' default, has systemd start
  the services on the bus. So `system_dbusd_t` may enter no other domain here. This needs
  dbus-broker. If a script that a system unit runs calls `dbus-run-session`, that session
  bus runs in the same domain, so it can't start services either. Set
  `serviceConfig.SELinuxContext = "system_u:system_r:unconfined_service_t:s0"` on such a
  unit.
- **The secrets of sops-nix and agenix have a type of their own** (`nixos_secret_t`).
  Services may read them. Confined logins, virtual machines, containers and builds may not
  ([more](recipes.md#secrets)).
- **So have the keys of `security.acme`** (`nixos_acme_key_t`). The same domains may read
  them ([more](recipes.md#certificates-from-acme)).

## What differs from NixOS without SELinux

Besides the labels: auditd is switched on, as on Fedora. `/usr/share/zoneinfo` exists, a
link to `/etc/zoneinfo`. Most domain transitions start the new program with AT_SECURE, and
glibc then ignores `TZDIR`. It looks a zone name in `TZ` up in that directory instead.

## Policy updates

The policy is a Fedora release tag from Fedora's rawhide line, because NixOS ships newer
software than the latest released Fedora. A weekly workflow:

- moves it, container-selinux and the per-package modules (`policy.packageModules`) to
  their newest tags that are a week old
- moves the per-package modules without a usable tag to the newest commit of their branch, without
  that delay (fail2ban, frr, grafana and usbguard)
- runs all of CI on the result
- opens a pull request with what changes in the compiled policy (`sediff`).

It is merged by hand, after a look at the new rules.

## Labels across switches and boots

- Generations with SELinux share their labels. Switching between them, or booting an
  older one, labels only the store paths new to it. It relabels only what a change of
  the file contexts touches, never everything (VM test `enforcing`).
- A switch keeps the labels of files that only the system before it has, because programs may
  still use them. Home Manager stops the units that changed only after the activation. The labels
  also stay when the same switch is done again or the store is labelled in between. The next
  switch to another system, or a boot, resets them. Those of the booted system stay until the next
  boot, because the kernel still loads its modules from there. Files that are also in the new
  system get its labels at once.
- A generation whose policy brings new types (a policy update, a new per-package module)
  is labelled before the switch, while the old policy is still loaded. Files of the new
  types keep their old label for that moment (with `store.trust = "system"`, the
  untrusted one). They get their own once the new policy is loaded: during activation
  with `switch`, at the next boot with `boot`. The labeller says how many it left
  (`... path(s) deferred`).
- When a policy update changes the file contexts, each switch and boot relabels only
  the directories the changed specs can match. A change that can match too much (`/`,
  `/home`, `/var` and the like, or more than 50 directories) is not applied by itself.
  The switch says so, and [administrators' shells](state-and-units.md) warn (from
  `/var/lib/selinux/relabel-pending`), until `sudo touch /var/lib/selinux/autorelabel`
  and a reboot apply it. That full relabel resets labels set by hand, see below.
- `nixos-enter` and `nixos-install` leave the host's policy, booleans and mode alone.
  The installation they enter is labelled when it boots (VM test `nixos-enter`).
- An upgrade from an earlier version of `main` and a rollback to it work. The VM test
  `upgrade-rollback` boots a small enforcing server with the module of that version, pinned
  in `flake.nix` (the one-off relabel runs), switches to this version, reboots, rolls back
  with `switch` and reboots into the old generation, then upgrades again. At each step it
  checks: enforcing, no failed unit, no full relabel after the first boot, no relabel
  failure, the relabel records readable by the tools of the running version, the login
  notice, logins in their SELinux users, `selinux-audit` clean, no denial but the known
  ones. It covers that one version only, not older ones, and the module's state, not your
  own configuration changes. The test emulates the boot loader (it boots the chosen
  generation's kernel, initrd and init).

## The full relabel

The next boot with SELinux relabels everything if a boot in between ran without it. A
generation with this module records that itself. For one from before SELinux was turned
on, the journal's record of that boot tells (with a persistent journal, the default).
The first boot with SELinux does the same pass.

- It walks every file outside the store, once. Its cost depends on how many files there
  are, not on the store.
- It sets every label to what the policy says, as `fixfiles onboot` does on Fedora. A
  type set with `chcon -t` does not survive it, a level set with `chcon -l` does. Declare a
  label that is to stay in `policy.extraFileContexts`.
- Like Fedora's, it keeps the types listed in the policy's `customizable_types`: container
  volumes (`:z`, `:Z`), VM disks and `~/bin`. In system directories such as `/etc`,
  `/usr`, `/nix/var` and `/var/lib/selinux` it resets these too. It also resets them on programs
  that start a confined domain, if the policy names their exact path.
- To reset them everywhere, put `-F` in the file that asks for the relabel, as
  `fixfiles -F onboot` does: `echo -F | sudo tee /var/lib/selinux/autorelabel`.
- It reaches every file system the initrd mounts, and the btrfs subvolumes in them that
  are not mount points. It leaves out read-only subvolumes, which cannot take labels.
  It also leaves out snapshots. Their files keep the labels of what they were taken of. Each
  one gets a line in the log.
- File systems mounted only after the initrd (a `/home` that is not `neededForBoot`, ZFS
  datasets that `zfs-mount.service` mounts) are labelled by `selinux-relabel-mounts.service`
  in the same boot, after `local-fs.target` and before `sysinit.target`. It walks each one
  once after every full pass (and once on systems upgraded from a version without it).
  `/var/lib/selinux/relabelled-mounts` records what has been walked. If a walk fails, it is
  not retried, and [administrators' shells](state-and-units.md) warn until a full pass goes
  through. A file system first mounted later is walked at the next boot that has it mounted
  by then.
- That means every file system mounted at boot that keeps labels, whatever is on it: a
  second disk in `fileSystems`, such as another Linux system's root (dual boot) or a
  backup disk, gets this system's labels too. Mount such a disk only when you need it
  (`noauto`), or with `context=`: a file system mounted with `context=` shows one label
  for all its files, cannot be relabelled, and is left out.

## Impermanence

An example: [examples/impermanence.nix](../examples/impermanence.nix).

- Persist `/var/lib/selinux`, the record of what has been labelled.
- The one-off relabel runs in the initrd, before impermanence's bind mounts exist. It
  finds them in `fileSystems` and `systemd.mounts`, and labels each persisted directory
  at the path where it is used (`/var/lib/NetworkManager`, not
  `/persistent/var/lib/NetworkManager`).
- What a switch writes into a persisted directory below `/etc` (NetworkManager's dispatcher
  scripts in `/etc/NetworkManager`) is labelled after activation, as the rest of `/etc` is,
  and again on every boot, once those directories are mounted.
- A persisted directory gets the labels of its mount point, also when something labels it
  at its source. Examples are a tmpfiles `z /persistent/home/<user> ...` rule and
  `restorecon -R /persistent`.

If you upgrade from a version before 2026-12-21, a persisted home or a file below `/etc` can
have a wrong label. One `nixos-rebuild switch` and a reboot fix it.

## Files that are mounted twice

A bind mount shows the same files at two paths, and a file has only one label. The module
picks one of the paths and labels the files as it would label them there
(`file_contexts.subs`):

1. Homes stay homes. With `/home` bound to `/export/home` or to `/var/ftp`, the files keep
   the labels of `/home`. This covers `/home`, `/root` and the homes of declared users.
2. Otherwise the path that the policy knows best wins. `/persist/var/log` bound to
   `/var/log` gets the labels of `/var/log`. So does `/var/log` bound to `/srv/logs`.
3. If the policy knows both equally well, the mount point wins. With two such mount points
   neither wins, and each path keeps the label that belongs to it.

This works for `bind` and `rbind` in `fileSystems` and `systemd.mounts`. It also works for a
disk or subvolume that you mount at two places. `pathAliases` overrides it.

A service's directory can also be a declared home or hold one. Say a user's home is
`/data/www/site` and you bind `/data/www` to `/var/www`. The files then keep the labels of
`/data/www` and the web server can't read them. If the server should read them, add
`pathAliases."/data/www" = "/var/www"`.

Some services have no type of their own for their directory in the policy, such as Jellyfin.
If you bind such a directory to a new place below `/home`, it gets the labels of a home too.
With `/var/lib/jellyfin` at `/home/media`, for example, add
`pathAliases."/home/media" = "/var/lib/jellyfin"`.

The module only knows paths as the configuration writes them. It does not know these mounts:

- A mount whose source is a symbolic link. Write the real path instead.
- A mount made by hand or by a script.

The relabel recognises the homes of declared users there too and leaves their labels alone.
Other files can get the labels of the second path. So can homes if you run `restorecon` on
that path.

## The `/etc` overlay and nixos-init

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

systemd-sysusers in place of userborn is set up the same way. CI does not cover it.

## Store file names and labels

Store files get their type from their name. So any package that ships a program called
`passwd`, `su`, `mount`, `sshd`, ... gets that program's privileged type.
`$toplevel/selinux/labels/collisions.tsv` lists every store file that got such a type
(those programs' exec types and the `*shadow*` types). It marks `COLLISION` where
packages of different names got the same one. It is a report and nothing fails on it.
The build and every switch print the `COLLISION` lines, except a short list that
ordinary systems have (`expectedCollisions` in `modules/selinux.nix`: PAM's and tcb's
`unix_chkpwd`, the `login` of shadow and util-linux, the SELinux tools, `su` and
Kerberos' `ksu`). That list matches the package name, which a package chooses itself,
so it only keeps the warning short. `mount_exec_t` is expected from any package:
Fedora gives it to every program whose name starts with `mount` or `umount`, so file
systems' helpers (NFS, ZFS, FUSE) have it there too.
`unexpected-collisions.tsv` next to it holds the lines that are printed.

A file whose name has a control character (a line break, a tab), a Unicode line
separator or a byte that is not UTF-8 never gets a type of its own: it keeps the store
default. Such a name could not be written as one line of the label manifest. Every tool
that reads the manifest takes a line only if it is one context and one path below the
store. At build time any other line stops the build. On a machine (the labeller at boot,
activation and before a switch, and `selinux-why`) such a line is dropped with a warning
and its path keeps the store default. The rest is applied. So a switch back to a
generation built before names were checked still works. The labeller also drops such a
line from its own record of earlier runs and leaves that path alone.
The format is in `tools/selinux_lib.py`.

## Fedora's per-package policy modules

Fedora keeps the policy of some services in a package of its own: `mysql-selinux` for
MariaDB, `fail2ban-selinux`, `flatpak-selinux`, `cockpit-ws-selinux`, `frr-selinux`,
`grafana-selinux`, `usbguard-selinux`. Here their modules are built into the policy,
unmodified, whether the service is enabled or not (`policy.packageModules`).

- These services run in Fedora's domains. The VM test `enforcing` checks MariaDB in
  `mysqld_t`. The VM test `package-modules` checks fail2ban, grafana, cockpit, frr, usbguard
  and flatpak's system helper.
- MariaDB's server and usbguard's rule files each need a path equivalence in the
  module, as NixOS puts them elsewhere.
- Left out: `tpm2-abrmd-selinux` (nixpkgs' tpm2-abrmd is a wrapper script its domain may
  not run) and `passt-selinux` (nixpkgs' `pasta` is a symlink to `passt`, so it would
  get passt's label). See `notes/02-design.md` §8.
- Evaluating the flake fetches these sources too, cockpit's and flatpak's whole trees
  (about 40 MB) among them.

## Containers and guests

They are kept apart as on Fedora. podman's and docker's containers run in
`container_t`, libvirt's guests in `svirt_t` (`svirt_tcg_t` without KVM), each with
categories of its own. A volume
given with `:Z` is labelled for its container alone. The container runtimes themselves are
unconfined, as on Fedora, and `--privileged` turns the separation off. nixos-container is
not covered.

With SELinux enabled, the module turns on docker's SELinux support (`selinux-enabled`)
and builds libvirt with its SELinux driver, which nixpkgs leaves out. libvirt then comes
from your build (or the project's cache), not from nixpkgs' cache.
