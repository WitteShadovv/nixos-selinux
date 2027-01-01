# Changelog

Each release has a section here. The git history has the details.

## Unreleased

More services whose files and sockets NixOS has in other places than Fedora.

### Changed

- `selinux-why` prints one entry for all denials of one kind. It names up to three of the files
  and one `restorecon` for each directory. Of files that are gone it says only that. A busy
  desktop used to get pages for the same fix. `--json` still has every denial and every file.
- `selinux-why` says when files in a home are labelled `default_t`, with the one command that
  fixes the whole home.
- The docs show how to write [a rule of your own](docs/recipes.md#a-rule-of-your-own) with
  `policy.extraRules`, for a program that a confined login is refused. The example is built in CI.
  [#189](https://github.com/WitteShadovv/nixos-selinux/issues/189), asked for by d0s1s.
- CI runs the enforcing test on the newest kernel in nixpkgs too. It fails if any unit fails or
  an unexpected access is refused there.

### Fixed

- MIT's Kerberos server, syslog-ng, Postgrey and Nagios start.
- Nagios can ping. Its plugins run in the domains Fedora has for them.
- Open vSwitch saves bridges and ports.
- svnserve serves the repositories in its default directory `/repos`. If you have set
  `services.svnserve.svnBaseDir` to a directory with only repositories in it, give it the label
  with `security.selinux.pathAliases."/your/directory" = "/var/svn"`.
- ddclient reads its configuration and remembers the address it has sent.
- open-iscsi saves the disks it finds, which it needs to log in to them.
- munin-cron writes its pages to `/var/www/munin`, and a web server may show them.
- `ntpctl` reaches OpenNTPD, which saves the drift of the clock now.
- babeld saves its state, and hddtemp reads its list of drives.
- WireGuard tunnels with `networking.wg-quick.interfaces.<name>.configFile` start. The copy of the
  file, with the private key in it, has a type of its own that only WireGuard and the tools for the
  whole system may read.
- WireGuard tunnels with DNS servers start with openresolv, NixOS' default for `resolv.conf`. The
  servers may come from `dns` or from a `DNS =` line in the file.
- dnsmasq gets the DNS servers of NetworkManager and of WireGuard tunnels, if it answers the queries
  of the machine itself (`services.dnsmasq.resolveLocalQueries`, the default). Before, it kept those
  from the boot.
- A line of yours in `policy.extraFileContexts` counts for the directories of services that the
  module labels itself, such as `/var/lib/postfix/queue`. Before, the module's label won. A line for
  a path in such a directory turns the module's labels off for the whole directory. Its service may
  then no longer be able to write there, so the build warns about it. To label only that path, use
  `fileAliases` instead. A line for a path that the module has its own line for, such as
  `/dev/ntsync`, replaces that one.
- The domain report gives a unit whose script starts several programs the domain of the last one.
  Before, the order of the store paths decided.
- A configuration with `services.brltty` or `services.xl2tpd` builds without an entry in
  `checks.ignoreUnits`.
- Admin prompts work for `staff_u` and `user_u` logins. polkit starts the helper that checks
  the password through a socket now, and the policy refused the prompt that connection.
  [#153](https://github.com/WitteShadovv/nixos-selinux/issues/153). Thanks to d0s1s, who reported this and
  the next points from a COSMIC desktop with Steam.
- `systemd-coredumpd.service` starts on kernels from 6.19, and crashes are recorded there.
- Sandboxed builds may run a sandbox of their own such as bubblewrap. Test suites do that.
- The accessibility bus starts when a login's session bus is a `dbus-daemon`, for example with
  `dbus-run-session`. It runs in the login's domain.
- `staff_u` and `user_u` logins can use `/dev/ntsync` (Wine), joysticks, `/dev/dma_heap`,
  `/dev/udmabuf` and `userfaultfd`. The file's mode still decides who may open a device.
  Restart after the update, so that `/dev/ntsync` gets its label.
  [#153](https://github.com/WitteShadovv/nixos-selinux/issues/153), reported by d0s1s.
- `run0` and `systemd-run` work from a `staff_u` login, with an administrator's password. The
  command runs as root without SELinux's limits, as after `sudo run0`. In a terminal window the
  password counts for five minutes for other programs from the same shell. With
  `security.run0.wheelNeedsPassword = false`, or a polkit rule that allows `manage-units`
  without a password, these logins now become root without one. Until now SELinux refused that.
  A `user_u` login can't use `run0` or `machinectl`.
  [#153](https://github.com/WitteShadovv/nixos-selinux/issues/153), thanks to d0s1s.
- User units of a `staff_u` login start when they have credentials and a sandbox. For a unit with
  `PrivateDevices=` or `ProtectKernelTunables=`, such as oo7's keyring, there is a
  [recipe](docs/recipes.md#a-user-unit-with-privatedevices).
  [#153](https://github.com/WitteShadovv/nixos-selinux/issues/153), reported by d0s1s.
- Apps from flatnix 0.4.1 and later start in enforcing `staff_u` and `user_u` logins. The policy
  refused how their sandbox mounts files and the sockets of X11 and PipeWire. Programs from
  nixpkgs' `buildFHSEnv`, such as `steam-run`, may hide glibc's `etc` there even if they come
  from a login's own profile.
  [#153](https://github.com/WitteShadovv/nixos-selinux/issues/153), reported by d0s1s.
- `selinux-why` recognises a secret of sops-nix or agenix by its label, also with your own
  `age.secretsMountPoint`. If a service may not read it, you get the line for
  `security.selinux.secretReaders`. Before, it suggested an alias from an old recipe or only said
  that the policy denies this.
- `selinux-why` names `security.selinux.secretReaders` for a denial on a key of `security.acme`
  too. That list decides who may read these keys. Before, it said that the policy denies this on
  purpose.
- `selinux-why` goes by the label a file has now if that changed after the denial. If the policy
  allows the access with it, there is nothing left to do and it says so. Before, it said that the
  policy denies this on purpose.

## 0.2.2

Update if you use nixos-26.11, which has libselinux 3.12 now.

### Fixed

- Relabelling before a service starts keeps to the service's own paths with libselinux 3.12 too.

## 0.2.1

Update if you use Lix or have Nix turned off on an installed system. 0.2.0 does not build there.

### Fixed

- The policy builds again with Lix, with `nix.enable = false` and with `nixBuildDomain` or
  `nixDaemonDomain` turned off. In 0.2.0 the build stopped there with "Failed to resolve filecon
  statement".
- Every file in a store image has its own label if the image was built on a machine whose store is
  optimised (`nix.settings.auto-optimise-store` or `nix.optimise`). Before, identical files shared
  one label and a program could miss its domain. If you build images with `mkfs.erofs` yourself,
  add `--hard-dereference`.
- From a normal login (`unconfined_u`), `run0` starts programs that have a label of their own, such
  as `run0 journalctl`, `run0 nix` and `run0 ssh`. Before, they were refused, as on Fedora, and
  only a shell or an ordinary program worked. Reported by d0s1s in
  [#153](https://github.com/WitteShadovv/nixos-selinux/issues/153).

## 0.2.0

Fixes for services whose files, sockets and ports NixOS has in other places than Fedora. The
options that 0.1.0 announced as going away are gone.

### Fixed

- Builds can make links, FIFOs and sockets in `/dev/shm`. Four tests of coreutils need that. The
  module builds coreutils itself, so an update failed on an enforcing machine if your nixpkgs
  revision was not in the binary cache.
- dnsmasq starts again after its first start. systemd has to give the files in its directory
  back to root each time, which the policy refused. Other services need that after a restored
  backup.
- systemd may create a unit's socket outside `/run` too, such as Incus' in `/var/lib/incus`.
  [#175](https://github.com/WitteShadovv/nixos-selinux/issues/175), reported by d0s1s.
- Services with `DynamicUser=` get the labels Fedora has for them. Their files are in
  `/var/lib/private`, which Fedora's policy hardly knows. Icecast and Tang work now. If you have
  lines of your own for paths in there, nothing changes for that directory. If you go back to
  0.1.1 later, BitlBee and Glance may not start. Delete the link `/var/lib/bitlbee` or
  `/var/lib/glance` then and start the service again.
- Kea, LibreSpeed and other services that keep their directory in `/run/private` start.
- Caddy starts and reloads. It may open its admin port 2019 now, which has a type of its own.
- Tang starts on its default port 7654.
- OpenDKIM starts. Its key has the label that Fedora has for it.
- The Zabbix agent starts. It may write its pid file in `/tmp`.
- Caddy can get certificates over ACME. The module turns on the boolean
  `httpd_graceful_shutdown` for that, which lets web servers connect to web ports.
- `prosodyctl shell` reaches Prosody.
- A desktop that asks systemd-localed to change the keyboard layout of X11 no longer causes a denial
  in the log. The layout stays the one from `services.xserver.xkb`.
  [#176](https://github.com/WitteShadovv/nixos-selinux/issues/176), reported by d0s1s.
- PHP pages no longer show a warning about memory for regular expressions. The module turns PHP's
  JIT for them off unless `booleans.httpd_execmem` is on. On an enforcing machine the policy
  refused it anyway.
- Munin's plugins run in the domains Fedora has for them. The graphs for apcupsd, hddtemp and Tomcat
  no longer disappear. Plugins that run as root can save their state.
- A directory in `pathAliases` keeps the owner and the mode that you give it in
  `systemd.tmpfiles.settings`.
- `selinux-why` no longer says "logged, not refused" about something that was refused to systemd, a
  build, a container or a confined login.
- `selinux-why` leaves out a line of `ausearch` about IMA's records.
- `selinux-audit` no longer reports a service whose `preStart` still runs.
- An update also sets the label of a symbolic link that leads nowhere. Before, the link kept its old
  label and was listed in `/var/lib/selinux/relabel-failures`.
- An update that adds a bind mount and a new label for the same path no longer fails to relabel.

### Removed

Delete the options below from your configuration. They are all under `security.selinux`. If one
is still set, even to its old default, the build stops with a message that says what to do.

- `policy.flavor` and `type`. The policy is always Fedora's targeted policy. The build of the
  Reference Policy is gone.
- `relabelBeforeStart`. `relabelAfterSetup` covers what a service's `preStart` script creates.
  For other paths add a `restorecon` to the service
  ([how](docs/recipes.md#state-that-a-setup-command-creates)).
- `store.labeling`, `store.defaultType` and `store.extraFunctionalTypes`. The store is always
  labelled as with the old default `"uniform"`.
- `store.allowSuidMount`. The store is always mounted without `nosuid`, so that programs in it
  enter their domains. If you had set it to `false`, build with `nixos-rebuild boot` and
  reboot. After a switch, logins and some services would fail until the reboot.
- The option `--untrusted-type` of `selinux-relabel-store`. Nothing used it.
- The directories `prototype/` and `experiments/`, the research log and the raw survey notes
  are gone. You find them under the tag
  [v0.1.0](https://github.com/WitteShadovv/nixos-selinux/tree/v0.1.0). The scripts for a lab
  VM are now in `tests/lab/`.

## 0.1.1

Fixes for switches, confined logins and upgrades. No options changed.

### Fixed

- Systems with linux-pam 1.7.4 build again, which nixos-unstable has since late December 2026.
  A patch in nixpkgs for PAM with SELinux does not apply to that version. The module brings its
  own until nixpkgs has the fix.
  [#163](https://github.com/WitteShadovv/nixos-selinux/issues/163), reported by d0s1s, who also
  sent the fix to nixpkgs.
- `auditd` starts with audit 4.2.2, which nixos-unstable has since December 2026. That version
  also reads `/var`, and the policy refused it.
- `acme-setup.service` starts when systemd has to correct the owner of `/var/lib/acme`. Since
  December 2026 nixpkgs puts a link to the account next to each certificate, also in NixOS 26.11,
  and the policy did not let systemd change the owner of that link.
- `system.autoUpgrade` builds through the Nix daemon now. Before, a nightly upgrade could fail
  when it had to build `hwdb.bin` or run another program that has a domain of its own. Limits
  such as `MemoryMax=` on `nixos-upgrade.service` no longer reach the builds.
  [The recipe](docs/recipes.md#a-unit-that-builds-with-nix-as-root) has the details, also for
  units of your own that build as root.
- Home Manager can stop and restart the user units that a switch changed, also for `staff_u` and
  `user_u` logins. A switch now keeps the labels of the system before it until the next switch to
  another system or the next boot. If Home Manager fails the first time, you can do the same
  switch again.
- After a switch to a system with another kernel, the running kernel can still load its modules.
  The labels of the booted system stay until the next boot.
- New labels go on record before the first one is set. If a power cut stops the run, the next boot
  or switch knows them and resets those that the system does not want.
- Logins with `nixForConfinedLogins = true` can read Nix's database now, but not write it. `nh`
  reads it to compare two systems. Without that access it printed two warnings and asked the Nix
  daemon.
- Sandboxes such as flatnix start for `staff_u` and `user_u` logins when they replace a file in
  `~/.config`, or hide `~/.local/share/flatpak`, `~/.gnupg` or the Nix daemon's socket.
- A user's `.path` unit works for `staff_u` and `user_u` logins with a file that a service
  leaves in `/run`.
- The check for a mapping that leaves no administrator also finds one with `staff_u` who can
  only use doas, because doas changes no role. Its message names `staff_u` only if sudo gives
  that login the role.
- `selinux-audit` and the check after each boot no longer stop at a program whose name was cut
  inside a character. They show such a name escaped. `selinux-why --known` also reads a list
  that is not UTF-8.
- `selinux/apply-labels --help` in a system prints its help. It used to label the store. It
  also refuses a first argument that is an option or no NixOS system.
- With `nix.enable = false`, `nix.daemon.enable = false` or `security.enableWrappers = false`
  the module left a broken unit without `ExecStart=`.
- `selinux-why` needs much less memory for a large log. For 200 MB of different denials it took
  over 2 GB and now takes 300 to 450 MB. Such a log takes about a quarter longer to read. The
  output is the same.

## 0.1.0

The first numbered release. It lists what changed since 22 December 2026. Some of the fixes
reached `main` earlier.

Reboot once after the update. Before it, look for the entry in Changed or Security if one of
these applies to you. Each needs a step from you.

- You mount homes at a second place.
- You set `nix.settings.allowed-users`.
- You use sleep hooks, or a system unit of yours calls `dbus-run-session`.
- You use sops-nix or agenix and a confined login or a login program reads a secret, or you
  followed the old recipe for them.
- You share files over FTP, Samba or GlusterFS that are labelled as programs or unit files.

If your version is from before 16 December 2026,
[run the first rebuild permissive](docs/recovery.md#upgrading-from-a-version-before-2026-12-16).
Going back with `switch` takes [one more step](docs/recovery.md#after-a-live-rollback-to-an-older-release)
for the secrets of sops-nix and agenix.

### Added

- The first boot labels all files and now runs permissive by itself. The next boot enforces.
  Machines that already run with SELinux see no change, and images with a read-only store
  enforce from the first boot. `enforcing=1` in `boot.kernelParams` skips it.
- A check after each boot and switch compares the domains of your services with those the build
  predicted. It logs each difference once.
- Confined services can read the secrets of sops-nix and agenix. `secretReaders` says which
  ones may. `labelSecrets = false` turns the label off.
- Confined services can read the certificates of `security.acme`. They can't read the
  account keys. `secretReaders` also says who may read the keys of the certificates. Confined
  logins, virtual machines and builds may not.
- `selinux-why` has advice for containers, secrets, sockets and programs that don't belong to
  the system. `selinux-why --all` looks at every boot in the audit log.
- `selinux-why` says so if no full relabel has gone through or the store could not be labelled.
- ccache and binfmt builds work with `nixBuildDomain`.
- `nix run github:WitteShadovv/nixos-selinux#demo-vm` starts a demo VM.
- A flake template and an `examples/` folder. The template pins the release and starts
  permissive, as the examples for a machine do.
- Recipes for secrets and container volumes.
- A warning names container volumes that have no label.

### Changed

- `selinux-why` shows known and harmless denials first, in two lines each. If the mode or a
  boolean differs from your configuration, it says how to go back.
- A confined login can't read a secret of sops-nix or agenix any more, even one it owns.
  Label that secret `user_home_t` with a line in `policy.extraFileContexts`
  ([recipe](docs/recipes.md#secrets)).
- Remove the `fileAliases` line and the tmpfiles rule for `/run/secrets.d` or
  `/run/agenix.d` if you have them from the old recipe. The line keeps the old label
  `cert_t`, which far more programs may read. The build warns about it. If a login program
  reads a secret, add it to `secretReaders`.
- Builds are faster. The check of which domain each service runs in took minutes on a system
  with many services and now takes seconds.
- A full relabel keeps the labels of container volumes and VM disks, as on Fedora. To reset
  them too, write `-F` into the file that asks for the relabel.
- Your own `nix.settings.allowed-users` is used as you wrote it. The module used to add every
  declared user who is not confined. If someone loses Nix after the update, add them to your
  list.
- Fedora's policy moves from v45.27 to v45.34.
- `selinux-why` and `selinux-audit` tell you when they could not check something.
- The build stops with a message when port entries overlap or a path alias is not a plain
  absolute path. It also stops when a user is in two mapped groups and has no mapping of
  their own.
- The build also stops at these settings. Each message says what to change.
  - A misspelled boolean, or a type in `permissiveDomains` or `ports` that is no domain or no
    port type. These used to be ignored.
  - `selinux=0`, or an `lsm=` without selinux, in `boot.kernelParams`.
  - A systemd, PAM or D-Bus package of your own without SELinux support. The same goes for sudo
    if a login is mapped to `staff_u`.
  - sudo-rs if a group or `__default__` is mapped to `staff_u`.
  - `filter-syscalls = false` or `allow-new-privileges = true` in `nix.extraOptions`.
  - A mapping that leaves no administrator who could change the system.

### Fixed

- Postfix, Samba, OpenLDAP, Tor and NUT (`power.ups`) didn't work while enforcing, and a
  Redis server with a name of its own lost its label. NixOS keeps their files in other
  places than Fedora. A new VM test covers them.
- Print jobs on a Samba share whose directory is `/var/spool/samba` were refused.
- Dovecot, squid and the NFS server could not write some of their own files.
- A service with `confinement.enable = true` or a `RootDirectory=` didn't start while
  enforcing. systemd may now bind the journal's sockets into it.
- `selinux-why` reads a disk once for all denials. With several denials about deleted files it
  could stop before it found the files that still exist.
- `selinux-why --service` finds units with a dot in their name and instances of a template.
- `selinux-why` no longer suggests `restorecon` on a file system where the mount gives every
  file its label.
- The policy loads on LTS kernels.
- Confined logins can manage their Home Manager services.
- Shutdown with NixOS' nftables or Plymouth no longer causes denials.
- Builds that patch their own programs in memory work again.
- The relabel works with `/` and `/nix` on btrfs subvolumes. It also recovers better after a
  pass that did not finish.

### Security

- Homes that you mount a second time keep their labels. With `/home` bound to `/export/home`
  they got the label of `/export`, which every service may read. Only the file modes still
  protected `~/.ssh`. The same happened with `rbind`, with a home bound to a place like
  `/var/ftp`, and with a disk mounted at two places. If you have such a mount, relabel once
  after the update: run `sudo touch /var/lib/selinux/autorelabel` and reboot. This resets
  types that you set with `chcon`, but not those of container volumes (`:z`, `:Z`) and VM
  disks.
- If homes were bound to a place for container volumes, such as `/srv/containers`, that
  relabel is not enough. Run `echo -F | sudo tee /var/lib/selinux/autorelabel` and reboot.
  It resets the labels of all container volumes and VM disks too.
- With such a mount a service can lose access if its directory is a declared home or holds
  one. An alias gives the service's label back
  ([how](docs/how-it-works.md#files-that-are-mounted-twice)).
- A list in `nix.settings.allowed-users` now keeps out whom you left out. The module had let
  them in again.
- Any user could hold the store labeller's lock and so block every `nixos-rebuild switch`.
  Only root can open it now. Reboot once after the update, or end the process that
  `sudo lslocks` shows on `/nix/var/nix/selinux`.
- The policy let a few confined domains change programs, unit files and kernel modules in the
  store, such as `chronyc_t` and the system bus. Only the files' owner and the read-only mount
  protected them. The policy refuses it now, wherever files with these labels lie. This also
  holds for GlusterFS, and for FTP and Samba servers with `ftpd_full_access` or
  `samba_export_all_rw`. If a share holds such a file, give it the label of the share.
- Some of these services could also replace links in `/etc`, such as the one to your unit files.
  The policy refuses it now. They can still write their own files there.
- The policy let certmonger and OpenLMI write every unit file. nixpkgs has neither, so the
  right is gone.
- systemd-sleep could start any program unconfined. Now only its hooks run that way. Declare
  each one as `environment.etc."systemd/system-sleep/<name>"`. A hook that is linked into
  that directory by hand does not run any more.
- The system bus no longer starts programs itself. With dbus-broker, the default, systemd
  does. If a script that a system unit runs calls `dbus-run-session`, that session can't
  start services on its bus any more ([fix](docs/how-it-works.md#what-differs-from-fedora)).
- About 190 confined domains could create files in the folder of Nix's database. The
  database now has a type of its own that confined services can't write.
- A user could redirect the full relabel with a crafted directory name. The relabel now
  escapes every path.
- Confined daemons could write the store labeller's records. The records now have a type
  that only administration tools may write.
- A crafted file name in a denial could mislead `selinux-why`. It now reads the contexts from
  the end of the record.
- A container could pass for a host service in `selinux-audit`.
- An extra policy module could silently replace one of Fedora's. The build now refuses it.
- Pull requests can no longer upload to the public binary cache.

### Going away in the next version

The next version removes `policy.flavor`, `type`, `relabelBeforeStart`,
`store.labeling = "faithful"`, `store.defaultType`, `store.extraFunctionalTypes` and
`store.allowSuidMount`, all under `security.selinux`.
