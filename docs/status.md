# Status

What CI tests, what it doesn't, and the known gaps.

## What is tested

Every change runs about 40 VM test jobs on x86_64, for nixos-unstable and nixos-26.11:

- a server system with switches, rollbacks and reboots
- both settings of `store.trust`
- the newest kernel in nixpkgs, where no unit may fail and no unexpected access may be refused
- GNOME, KDE Plasma and Xfce, with printing and Bluetooth
- podman, docker and libvirt
- impermanence, the `/etc` overlay and image-based systems
- the first switch of an existing system to SELinux

aarch64 is built on every change. Its enforcing VM test runs weekly and before a release.
It runs under emulation because GitHub's arm runners have no KVM.

It was also installed on x86_64 and aarch64 cloud machines. They covered ext4, XFS, btrfs,
ZFS, a separate `/nix` and a tmpfs root. Deploying with deploy-rs and colmena worked. It
also runs on real machines.

CI does not cover:

- desktops other than GNOME, Plasma and Xfce
- Plasma with a `staff_u` login
- nixos-container
- systemd-sysusers in place of userborn (two ways NixOS creates users)
- libvirt guests with KVM (`svirt_t`). The test uses one without KVM (`svirt_tcg_t`).
- very large stores
- aarch64 boards and laptops

"No denials" in these docs means none during these tests.

If you run it on something from this list, or keep it on for a few weeks, please
[tell us](https://github.com/WitteShadovv/nixos-selinux/issues/new?template=denial.yml).
Reports that it works help too.

## What gates a merge

CI runs lint, the builds for x86_64 and aarch64, and the x86_64 VM tests. All of them must
pass (the check is called `ci-result`). The aarch64 VM test takes hours, so it only runs
weekly, before a release and on demand. It does not block a merge.

Two long VM tests, `enforcing-trust-everything` and `etc-overlay`, run on nixos-unstable for
every change. On nixos-26.11 they run after the merge, every night and before a release.

## What the tests show

- Fedora's policy builds unmodified in the Nix sandbox and loads on the stock x86_64 kernel.
- The first boot labels everything automatically with no failed units. The next one enforces.
- 61 services are checked in VMs, 56 of them in a confining domain
  ([the list](tested-services.md)). The build predicts a domain for about 390 units, and
  about 240 of them land in a confining one.
- ssh, sudo, su, passwd, cron, nginx and unprivileged `nix-build` work while enforcing.
- Switching to another generation and back works, also with the `/etc` overlay and
  nixos-init.
- GNOME, Plasma and Xfce run enforcing in CI with no denials except known harmless ones.
- podman and docker containers run in `container_t`, each with categories of its own.
- An image built by `image.repart` with an erofs store runs enforcing. Its labels are
  written at build time. A dm-verity `/usr` works too.

`notes/02-design.md` §7 has the details and links the raw logs.

## Known gaps

- Some services run unconfined although Fedora has a policy. tomcat does because NixOS
  lays it out differently. `libvirt-guests.service` does on Fedora too. The build check
  can't catch every such case. It lists the services without a domain of
  their own in `$toplevel/selinux/domains/unconfined`. Services in Fedora's unconfined
  domains, such as cron, are not in that list.
- Confined logins can't use the Nix daemon by default. `nixForConfinedLogins = true`
  lets them in and undoes much of their confinement.
- File systems with `x-systemd.automount` are never relabelled automatically. Run
  `restorecon -R <mount point>`. One with `nofail` may not be mounted when the relabel runs.
- Image-based systems can't use a squashfs store. Specialisations inside an image only
  carry the default system's labels. There is no `/usr/share/zoneinfo` on a verity store.
  A read-only root that holds `/etc` has no test together with `system.etc.overlay`.
- MariaDB runs without native AIO. nixpkgs builds it with liburing and `mysqld_t` may
  not use io_uring. Each start logs a denial and InnoDB sets `innodb_use_native_aio=OFF`.
- GDM autologin may not unlock the GNOME keyring on the first boot of an encrypted
  machine. systemd caches the passphrase for about two and a half minutes and the relabel
  can take longer. The keyring then asks for its password once.
- The store optimiser needs a workaround. `nix-store --optimise` hard-links identical
  files, and a hard link has one label. A user could add a copy of a daemon's program to the
  store and strip its confinement that way. The labeller prevents this by putting the
  system's files into `/nix/store/.links` itself (`store.canonicalLinks`, on by default).
  If Nix changed that directory's layout, the labels would stay right but this protection
  would be lost. A fix for Nix is drafted in `upstream-proposals/`.

Details are in `notes/02-design.md` §6 and §8.

## Where a review helps most

These parts change how the machine boots, label
its files or run as root:

| Part | Where |
|---|---|
| the store labeller (runs as root, in the initrd and on every switch) | `tools/apply-labels.py` |
| the full relabel in the initrd, and of mounts after it | `tools/relabel.py`, `modules/selinux.nix`: `relabel`, `selinux-relabel-mounts` |
| the switch: labelling before it, the activation step | `modules/selinux.nix`: `preSwitch`, `system.activationScripts.selinux` |
| the label computation at build time | `tools/compute-labels.py` |
| the policy added to Fedora's (NixOS-specific rules) | `modules/selinux.nix`, `modules/selinux/policy/`, `pkgs/selinux-policy` |

## Rules beyond Fedora

The NixOS module adds rules to Fedora's policy. These allow more than Fedora or stock NixOS
does with the default options (`store.trust = "system"` among them):

| What | Why | Option |
|---|---|---|
| The store is mounted without `nosuid`, like Fedora's `/usr`. Stock NixOS mounts it with `nosuid`. A build without the sandbox could make its output setuid to its build user while it runs | programs in the store enter their domains, as from `/usr` | none |
| Every process outside a login, confined daemons included, keeps the domain transitions the policy gives it under `NoNewPrivileges=` | NixOS sets it on far more units than the policy was written for | `policy.nnpTransitions` (`"init"`: the service manager only) |
| Every domain may read and map all store content (`bin_t`, and `nix_store_t`, what users added), and watch store directories. Libraries, data and generated configuration share one type, so Fedora's per-service configuration types do not apply in the store. Running a program still needs Fedora's rules for it | libraries and data share one type in the store. The store is world-readable anyway | none |
| Confined logins may use text relocations (`execmod`) on every store file, libraries included, and on other `bin_t` files | Fedora allows it on home-directory files, where such programs live there | the boolean `selinuxuser_execmod` |
| Logins may run store paths that are not part of a system generation (`nix_store_t`), as Fedora lets them run their own home-directory files | `nix run`, `nix-shell`, a `result` link | the booleans `user_exec_content`, `staff_exec_content`, ... |
| Confined logins may watch store files with inotify | Fedora lets them watch `/usr` and `/etc`, which are in the store here | none |
| Logins may write `/proc/sys/user` | bubblewrap's `--disable-userns` (Flatpak) | none |
| `staff_t` may build the mount sandbox of its own user units | `PrivateTmp=`, credentials and the like in user units | none |
| A login's domain can be entered through every installed program (`exec_type`), and the service manager may start each of them there. Fedora allows shells, `bin_t` and a few others | `run0 journalctl`. systemd starts the program without a shell | none |
| `staff_t` may ask the service manager to start a unit that has no file. polkit then asks for an administrator's password. In a terminal window it counts for five minutes for programs from the same shell | `run0` and `systemd-run` from a `staff_u` login. The command runs as root without SELinux's limits, as after `sudo run0` | none |
| Logins may mount on their `~/.config`, `~/.cache` and `~/.local` directories (`config_home_t`, `cache_home_t`, `gconf_home_t`). Fedora allows `~` and `~/.local/share` | a bubblewrap sandbox binding `~/.config/dconf`. Also `CacheDirectory=`, `StateDirectory=` and `LogsDirectory=` with `ProtectHome=read-only` in user units | none |
| `user_t` and `staff_t` may mount on `/dev/null`, on sockets in their home and on directories of store paths that aren't installed. They can only do it in a mount namespace of their own. Fedora lets them mount on `/dev` and `/usr` there | flatnix, which puts `/dev/null` below the files and sockets that it mounts. Programs from nixpkgs' `buildFHSEnv` in a login's own profile, which hide glibc's `etc` | none |
| `staff_t`, `sysadm_t` and the greeter may connect to polkit's helper (`policykit_auth_t`), which systemd starts for a socket now | the password in an admin prompt. Fedora lets the same logins start the helper itself | none |
| Confined logins may use `/dev/ntsync`, joysticks, `/dev/dma_heap`, `/dev/udmabuf` and `userfaultfd`, if the file's mode and the kernel let them | games and video. Fedora has no type for `/dev/ntsync` | none |
| systemd-coredumpd may make its socket in `/run/systemd/coredumpd` and read the resource limits of the program that crashed | it starts that way on Linux 6.19 and later | none |
| The two programs of the accessibility bus have the label of an ordinary program | a `dbus-daemon` as session bus starts them in the login's domain. Fedora's own type for them leads to a domain that no login's role has | none |
| Builds (`nix_build_t`) may mount what a sandbox of their own needs: `/proc`, `/dev/pts` and bind mounts. They may read the state of their network in `/proc/net`, which is the machine's in a fixed-output build and in one without Nix's sandbox | test suites that use bubblewrap | none |
| Confined logins may start, stop, reload and query their transient and generated user units in `/run/user/<uid>/systemd` (`user_tmp_t`) | `systemd-run --user`, a desktop's `app-*.scope`. Fedora gives them this on unit files only | none |
| A unit file that is a store path of its own, as Home Manager builds them, is labelled `systemd_unit_file_t`. Fedora labels `~/.config/systemd/user` and `/usr/lib/systemd/user` that way | a confined login may manage its Home Manager user units | none |
| A login's session bus starts its services without `AT_SECURE`, and may follow `~/.nix-profile` | GLib ignores the bus address under `AT_SECURE`. NixOS puts the profile in `XDG_DATA_DIRS` | none |
| The service manager may delete files of every temporary type. systemd-tmpfiles may set the immutable flag | a unit's private `/tmp` is removed when it stops. NixOS marks `/var/empty` immutable | none |
| The service manager may set the owner and the mode of files of every type that is not for security, and create and remove sockets with these types. Daemons may follow links in `/var/log` | systemd gives a unit's directory to the unit's user. Incus has its socket in `/var/lib`. `DynamicUser=` units have links in `/var/log` | none |
| The service manager may bind the journal's sockets into a service's root directory, and delete links in runtime directories | `confinement` and `RootDirectory=`. A stopped service's `RuntimeDirectory=` is removed with all that is in it | none |
| With Postfix on, its master may change the mode of the queue's and the configuration's directories, and logins, mail programs and the mail plugins of Nagios and Munin may pass through its data directory. So may Mailman's web pages, pppd and Redis | NixOS sets the modes on every start and keeps the queue and the configuration below the data directory | none |
| With Samba on, its RPC helpers (`samba_dcerpcd_t`) may manage the print jobs in `/var/spool/samba` | the helper `rpcd_spoolss` receives and prints them. Fedora's policy lets only smbd use them | none |
| With Caddy on, web servers may connect to the web ports of every host, and to port 2019. That is the port of Caddy's admin API, which has no password by default | Caddy gets its certificates over ACME and reloads through that API. Nginx, Apache and PHP pools are in the same domain, `httpd_t` | the boolean `httpd_graceful_shutdown` for the web ports, none for 2019 |
| With Prosody on, `sysadm_t` may connect to its admin socket | `prosodyctl shell` | none |
| With OpenLDAP on, the service manager may create the database's directory inside slapd's | NixOS has the unit create both | none |
| With `power.ups` on, a UPS driver may give its socket to another group | NixOS has a group of the UPS users | none |
| The domains in `secretReaders` may read the secrets of sops-nix and agenix and the keys of `security.acme`. By default these are Fedora's daemons and their helpers ([trade-off](recipes.md#secrets)) | both have a type of their own here | `secretReaders`, `labelSecrets` |
| The service manager may mount these secrets, these keys and Nix's database in a unit's sandbox | `BindReadOnlyPaths=` and `ReadWritePaths=` | none |
| With `security.acme` on, the service manager may add entries to the certificates' directories and set the owner and mode of the files in them, keys included | NixOS' units have it create the directories and give the files to the certificate's group | none |
| With auditd on, which is the default, the service manager may create `/var/log/audit` and set the owner and the mode of it and of the logs in it | NixOS' unit has it create the directory | none |
| With NetworkManager and resolvconf on, NetworkManager may create and delete directories labelled `net_conf_t`. With Avahi on it may also read Avahi's pid file | openresolv locks with a directory in `/run/resolvconf` and has a hook for Avahi | none |
| With a tunnel of `networking.wg-quick` and resolvconf on, WireGuard may write files and directories labelled `net_conf_t`, such as `/etc/resolv.conf` and dnsmasq's list of servers (`/etc/dnsmasq-resolv.conf`), and ask whether a process runs (signal 0) | wg-quick has openresolv set the tunnel's DNS servers, which locks with a directory in `/run/resolvconf` | none |
| With dnsmasq answering the machine's own queries and resolvconf on, WireGuard and NetworkManager may rewrite dnsmasq's configuration files (`dnsmasq_etc_t`) | openresolv writes the servers for single domains to `/etc/dnsmasq-conf.conf` | none |
| With colord on, it may run its own programs. With Avahi on it may also talk to Avahi over D-Bus | nixpkgs builds colord with its scanner helper, which looks for network scanners | none |
| `journalctl` may log as a log client. Login programs may read the lastlog directory | `systemd-run --wait` (nh). nixpkgs' SQLite syncs directories | none |
| The Nix daemon and its build hook run unconfined, in domains of their own | so that the policy can say who may connect to the daemon | `nixDaemonDomain` |
| Nix builds (`nix_build_t`) are confined, but may do a lot. They may bind and connect to any port. A fixed-output build uses the host's network, so it reaches local services but cannot bind below 1024. Builds may use `execmem`, `/dev/kvm`, and `execmod` on their own new store paths. They have every capability inside their own user namespaces, may mount a tmpfs and `/proc` there, and may read every program and unit file | fixed-output builds fetch, test suites run servers and sandboxes | `nixBuildDomain` |
| With `programs.ccache` and its directory in `nix.settings.extra-sandbox-paths`, builds may read and write that directory (`/var/cache/ccache`, labelled as their build directories). Every build shares it. So any user of the daemon can change the objects that later builds take from the cache, and with them what ends up in those builds. That includes root's system builds. Without SELinux the `nixbld` group allows the same. To keep builds from it, leave the directory out of the sandbox paths | the compiler cache, as NixOS' wiki sets it up | `nixBuildDomain`, `extra-sandbox-paths` |

The rules are in `modules/selinux.nix` (search for `nixos.te`) and in the files of
`modules/selinux/policy/`, with comments that say why.
`notes/02-design.md` §6 discusses them.

## Security fixes

The newest version and `main` get security fixes. Several landed in December 2026, so update
if your `flake.lock` pins an older revision. They are listed with their commits in the
[research log](https://github.com/WitteShadovv/nixos-selinux/blob/v0.1.0/notes/00-research-log.md), §68. [SECURITY.md](../SECURITY.md) says how to report a problem.
