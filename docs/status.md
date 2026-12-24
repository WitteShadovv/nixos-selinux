# Status: what is tested, what is not, known gaps

**Experimental.** Try it on a machine you can reinstall, or in a VM first.

What has been tested:

- NixOS VM tests in CI, on x86_64, for nixos-unstable and nixos-26.11: a server system,
  two store-trust settings, GNOME, KDE Plasma and Xfce desktops (with printing and
  Bluetooth), containers, impermanence, the `/etc` overlay, image-based systems.
- Fresh installs on cloud machines (x86_64 and aarch64) with ext4, XFS, btrfs,
  ZFS, a separate `/nix` and a tmpfs root. Deploys with deploy-rs and colmena.
- aarch64 in CI: the enforcing VM test, under emulation (GitHub's arm runners have no
  KVM), for both nixpkgs versions, weekly and before a release. It has passed since
  2026-12-18 (`notes/00-research-log.md` §55, §62, §63, §65; the CI runs before each
  release since); the other VM tests run on x86_64 only.
- One desktop on bare metal (Niri), since December 2026.

What has not:

- Bare metal beyond that one machine. Large stores. Use by many people over weeks.
- aarch64 outside cloud machines: no boards, laptops or servers of our own.
- Desktops other than GNOME, Plasma, Xfce and Niri.

**Testers wanted.** Especially: laptops and desktops on bare metal (any vendor), aarch64
hardware (Raspberry Pi, Apple silicon with Asahi, ARM servers), ZFS and btrfs root
setups, and anyone who keeps it on for weeks. Please report what you see with the
[denial report](https://github.com/WitteShadovv/nixos-selinux/issues/new?template=denial.yml)
template, also when it just works.

## How this was made

Written mostly by LLM coding agents (Claude Code), directed, reviewed and tested by one
maintainer: that covers the code, the tests and the notes. The maintainer reviews the
direction and the results, not every line. Changes are often merged by the agents once
CI passes; changes to the policy, the labelling and the tools that run as root get an
extra, independent review by an LLM agent first. A person does not read every change. The notes
name the test or experiment behind each claim; the raw output of most is in the
repository. CI runs about 35 VM test jobs on every change.

CI (`.github/workflows/ci.yml`) runs on every pull request, on pushes to `main` and
`development`, daily and on a manual start: lint, the builds for x86_64 and aarch64, and the x86_64 VM tests. These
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
  policy; declare the same in the configuration ([table](denials.md#fedoras-commands-and-their-options-here)).

Details: `notes/02-design.md` §6 and §8.

## What is and is not established

Established by running it (details and raw logs: `notes/02-design.md` §7):

- unmodified Fedora policy builds in the Nix sandbox and loads on the stock NixOS kernel;
- an unattended first boot labels the store and the rest, and reaches enforcing
  multi-user with no failed units;
- 30 services checked in VM tests, 25 of them in a confining domain ([tested
  services](tested-services.md)); those Fedora has policy for land in Fedora's domains. A
  build-time check predicts the domain of each service (over 200 units of about 75
  modules) and flags those that would silently run unconfined. It currently reports tomcat (see
  [Known gaps](#known-gaps)); it cannot catch every such case (`notes/02-design.md`
  §8). haproxy, which it cannot resolve (NixOS starts it through a symlink in `/run`),
  runs in `haproxy_t`, and rabbitmq in `rabbitmq_t` (VM tests);
- ssh, sudo, su, passwd (reaching `passwd_t` from the store), cron, nginx and
  unprivileged `nix-build` work under enforcement;
- switch to a generation with another confined service and back;
- GNOME enforcing with no denials observed (summary only, see design §8); podman and
  docker containers in `container_t` and a libvirt guest without KVM in `svirt_tcg_t`,
  each with categories of its own (VM test `containers`). A guest with KVM runs in
  `svirt_t` by Fedora's rules; that is not tested;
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

## Rules beyond Fedora

Fedora's policy is built from unmodified sources. The NixOS-specific module adds rules,
and some of them allow more than Fedora does, or than stock NixOS does. With the default
options (`store.labeling = "uniform"`, `store.trust = "system"`):

| What | Why | Option |
|---|---|---|
| The store is mounted without `nosuid` (stock NixOS mounts it `nosuid`; Fedora's `/usr` is not either). A build without the sandbox could make its output setuid to its build user while it runs | programs in the store enter their domains, as from `/usr` | `store.allowSuidMount` |
| Every process outside a login, confined daemons included, keeps the domain transitions the policy gives it under `NoNewPrivileges=` | NixOS sets it on far more units than the policy was written for | `policy.nnpTransitions` (`"init"`: the service manager only) |
| Every domain may read and map all store content (`bin_t`, and `nix_store_t`, what users added), and watch store directories. Libraries, data and generated configuration share one type, so Fedora's per-service configuration types do not apply in the store. Running a program still needs Fedora's rules for it | libraries and data share one type in the store; the store is world-readable anyway | `store.labeling` |
| Confined logins (`user_t`, `staff_t`) may use text relocations (`execmod`) on every store file, libraries included, and on other `bin_t` files | Fedora allows it on home-directory files, where such programs live there | the boolean `selinuxuser_execmod` |
| Logins may run store paths that are not part of a system generation (`nix_store_t`), as Fedora lets them run their own home-directory files | `nix run`, `nix-shell`, a `result` link | the booleans `user_exec_content`, `staff_exec_content`, ... |
| Confined logins may watch store files with inotify | Fedora lets them watch `/usr` and `/etc`, which are in the store here | none |
| Logins may write `/proc/sys/user` | bubblewrap's `--disable-userns` (Flatpak) | none |
| `staff_t` may build the mount sandbox of its own user units | `PrivateTmp=` and the like in user units | none |
| Logins may mount on their `~/.config`, `~/.cache` and `~/.local` directories (`config_home_t`, `cache_home_t`, `gconf_home_t`); Fedora allows `~` and `~/.local/share` | a bubblewrap sandbox binding `~/.config/dconf`; `CacheDirectory=`, `StateDirectory=` and `LogsDirectory=` with `ProtectHome=read-only` in user units | none |
| Confined logins (`user_t`, `staff_t`) may start, stop, reload and ask the status of their transient and generated user units (`user_tmp_t`, in `/run/user/<uid>/systemd`) | `systemd-run --user`, a desktop's `app-*.scope`; Fedora gives them this on unit files only | none |
| A unit file alone at the top of a store path of the system (as Home Manager builds them) is labelled as a unit file (`systemd_unit_file_t`), as Fedora labels `~/.config/systemd/user` and `/usr/lib/systemd/user`; before, it was `bin_t` | a confined login may manage its Home Manager user units | none |
| A login's session bus starts its services without `AT_SECURE`, and may follow `~/.nix-profile` | GLib ignores the bus address under `AT_SECURE`; NixOS puts the profile in `XDG_DATA_DIRS` | none |
| The service manager may delete files of every temporary type; systemd-tmpfiles may set the immutable flag | a unit's private `/tmp` is removed when it stops; NixOS marks `/var/empty` immutable | none |
| `journalctl` may log as a log client; login programs may read the lastlog directory | `systemd-run --wait` (nh); nixpkgs' SQLite syncs directories | none |
| The Nix daemon and its build hook run unconfined, in domains of their own | so that the policy can say who may connect to the daemon | `nixDaemonDomain` |
| Nix builds (`nix_build_t`) are confined, but broadly: any port to bind or connect to (a fixed-output build uses the host's network, so it reaches local services' ports, though it cannot bind below 1024), `execmem`, `execmod` on their own new store paths, every capability inside their own user namespaces, `/dev/kvm`, reading every program and unit file | fixed-output builds fetch, test suites run servers and sandboxes | `nixBuildDomain` |
| With `programs.ccache` and its directory in `nix.settings.extra-sandbox-paths`, builds may read and write that directory (`/var/cache/ccache`, labelled as their build directories). Every build shares it: a build any user of the daemon asks for can change the objects later builds take from the cache, root's system builds included, and so what goes into their store paths. Without SELinux the `nixbld` group allows the same. Root opts in by giving builds the directory; leaving it out of the sandbox paths keeps builds from it | the compiler cache, as NixOS' wiki sets it up | `nixBuildDomain`, `extra-sandbox-paths` |

The rules themselves are in `modules/selinux.nix` (search for `nixos.te`), each with a
comment that says why. The design notes discuss them: `notes/02-design.md` §6.

## Security bugs fixed

Among the bugs reviews of the code by LLM agents found in December 2026, and that are fixed:

- A file name with a line break in a package of the system could add lines to the label
  manifest, and so give any path any label, as root, before the policy loads (219031c).
- The relabel followed symbolic links a user could place in a bind-mount source (with
  impermanence), and so could relabel `/etc` or `/` (7a04255, df26995; 92e3104 on
  `development`).
- `selinux-why` printed fix commands with file names unquoted; pasting one as root could
  run a command hidden in a file name (5592940).
- An `allowed-users` or `trusted-users` line in `nix.extraOptions` let confined logins
  into the unconfined Nix daemon without a warning (d40ae19). The policy did not refuse
  them the daemon either; `nix.conf` did, unless configured otherwise (30b9e7c).

More of this kind are likely. Please report one as [SECURITY.md](../SECURITY.md) says.
