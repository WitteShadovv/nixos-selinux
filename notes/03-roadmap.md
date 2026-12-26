# Roadmap: from prototype to the way SELinux is done on NixOS

Written 2026-12-07 from a review of what a complete solution would take: a list of
requirements written by a second, independent review by an LLM agent, checked against the state of the
repository (where that list was wrong: "Disagreements" below).
Each item says whether it is **done**, **in this repository now**, or **planned** (with
what it needs). Status is kept up to date in this file; the evidence is in
the [research log](https://github.com/WitteShadovv/nixos-selinux/blob/v0.1.0/notes/00-research-log.md)
(cited as "log §n") and in
[`experiments/results/`](https://github.com/WitteShadovv/nixos-selinux/tree/v0.1.0/experiments/results), both under
the tag v0.1.0.

## A. Foundations (before anything goes upstream)

| # | Item | Status |
|---|---|---|
| A1 | Optimiser rule in Nix/Lix/Determinate Nix: never hard-link files whose `security.selinux` differs, and adopt the labelled file as canonical | **planned**: turn `upstream-proposals/` into a compiled, tested patch against Nix (libstore `optimisePath`), with a VM test that mounts the attack of results `12-*` against a patched Nix; then propose upstream. Longest lead time, so started early |
| A2 | Labeller as a compiled tool (C or Rust), parallel, `.links` hash from libstore, measured on millions of files | **planned**: after the design is agreed with nixpkgs maintainers. Needs: one binary with two front ends (manifest computation at build time, applier at run time), benchmarks on a synthetic store of 1M/5M files (first boot, switch, `--deep`) |
| A3 | File systems as a tested matrix | **done** on a real machine: ext4, XFS, btrfs subvolumes, separate `/nix`, ZFS, tmpfs root, each enforcing across a reboot (log §26, results `22-*`). The tmpfs root needed post-policy relabelling by PID 1. bcachefs left out. Impermanence needs no declarations: the one-off relabel takes its later bind mounts from `fileSystems` and `systemd.mounts` and labels each source as the path it will appear at (VM test `impermanence`, in CI) |
| A4 | Two tiers and deploy tools | **done**: two tiers (`store.trust = "system"`) are the default. nixos-rebuild's start of `switch-to-configuration` through PID 1 (`systemd-run --unit=nixos-rebuild-switch-to-configuration`) works: a drop-in labels the new system's closure before it runs. Tools that run the program directly over SSH (as root, `unconfined_t`) are not affected: deploy-rs (magic rollback included) and colmena verified on aarch64 (log §29); `nixos-anywhere --build-on remote` refuses the target's unsigned derivations (`--phases kexec,disko` and `nixos-install` on the target work) |
| A5 | Recover after a boot without SELinux (autorelabel mark) | **done** (verified on a real machine, log §24) |

## B. Where NixOS boot is heading

| # | Item | Status |
|---|---|---|
| B1 | systemd initrd | **done** (the module requires it; the scripted initrd is gone in 26.11) |
| B2 | `system.etc.overlay`, `nixos-init` | **done** (2026-12-13): the overlay's image is built with every entry labelled as its `/etc` path (NixOS' steps plus one, the build compares the unlabelled result with NixOS' own image and stops when nixpkgs changes); the upper directory labelled as `/etc`; userborn's and systemd-sysusers' files labelled where they are; nixos-init: the initrd units find the system themselves, systemd labels `/bin/sh` and `/usr/bin/env` after the policy load, the store is mounted without `nosuid`. VM tests `etc-overlay` (mutable, the whole enforcing test on it), `etc-overlay-immutable`, `nixos-init` (design 3.12, log §33). Not covered: systemd-sysusers is untested (it creates no normal users, the test system has some); an immutable `/etc` needs sshd's host keys elsewhere, with `/etc/ssh`'s labels (`pathAliases`) |
| B3 | Image-based systems (`image.repart`, erofs/composefs) | **done for an erofs store** (design 3.13, log §34): `image.repart` labels the store partition from the policy's file contexts and the manifest (`mkfs.erofs --file-contexts`, an erofs-utils with SELinux through `image.repart.package`), alone or as the dm-verity `/usr`; the module recognises the read-only store (`store.readOnlyImage`) and labels nothing in it at run time. VM tests `image-store`, `image-store-verity`. Not covered: squashfs (no file contexts in mksquashfs; refused), specialisations inside an image, a composefs store; with the `/etc` overlay (B2) untested |
| B4 | Labelling in `stage-2`/`initrd.nix` proper; the label of the wrapper mount | the wrapper directory is labelled by `restorecon /run/wrappers` before the wrappers are created, **not** by `rootcontext=` on the mount (a kernel without SELinux refuses that option, and then there are no wrappers, results 28); the move into nixpkgs' own files is part of upstreaming |

## C. Scale across ~2,000 service modules

| # | Item | Status |
|---|---|---|
| C1 | Domain prediction as a gate | **done**: the option (`checks.domains = "error"`) and the service matrix (~75 modules, 216 services counting the instances of template units; `tests/service-matrix.nix`, built in CI as check `service-matrix`). It found the missing container module and an unconfined slapd (log §25). It reports tomcat, unconfined on purpose (log §35), and two programs it cannot resolve: haproxy's (started through a symlink in `/run`), which runs in `haproxy_t` (VM test), and `lvm-devices-import`'s `/usr/sbin/vgimportdevices`, absent on NixOS: 3 warnings (2026-12-13; rabbitmq, reported until then, runs in `rabbitmq_t`). With Fedora's per-package modules built in (2026-12-14) eight units of the matrix move into Fedora's domains, and no new warnings; the matrix now also has cockpit, flatpak, frr and tpm2-abrmd, 224 units (log §45). Until 2026-12-22 the matrix lived only in the research flake, on an old nixpkgs, and CI did not build it, so the gate guarded nothing. Now CI builds it against the flake's nixpkgs with `checks.domains = "error"`, so a new UNCONFINED or DENIED service fails the pull request. On nixos-unstable (2026-12-22) it has 225 units, no problems, and the same 3 warnings (tomcat, haproxy, `lvm-devices-import`). `checks.domains = "warn"` did not evaluate from 2026-12-08 to 2026-12-13 (log §35; now in check `domain-check`). Template units are checked through their named instances (check `domain-templates`) |
| C2 | Derive equivalences automatically (match unit names and ExecStart programs against upstream units and entrypoint types) | **started**: the checker's `MISPLACED` warning looks a program up by name in distributions' install locations and prints the equivalence (`suggested-equivalences.json`); its one finding is applied. Next: match unit *names* against Fedora's units, and run it over all of nixpkgs' service modules in CI |
| C3 | Enforcing VM test with a denial check across a reboot, per confined service module | **planned** for nixpkgs; `tests/lab.py` is the template |
| C4 | Single-script `ExecStart=` as init scripts | **done** (firewall, log §22) |
| C5 | Policy module for the Nix daemon and builders | builders **done** (log §53): everything the daemon executes for a build runs in `nix_build_t` (store, output, build directory, sandbox devices, network; 67 lines of policy and 11 constraints, 4 of them new or changed), told apart from the daemon's own hooks by Nix's `no_new_privs`, without changing Nix; VM subtest in `enforcing`. The daemon itself stays unconfined (**planned**: its domain needs the store, `/nix/var`, substituters' network, build users, namespaces and mounts) |

## D. Coverage people expect

| # | Item | Status |
|---|---|---|
| D1 | Desktops enforcing | GNOME, KDE Plasma and Xfce **done**, GNOME also with a `staff_u` login (VM tests in CI, the desktop's timers run one by one; log §29, §31); Flatpak **done** on aarch64 (runs `unconfined_t`, as on Fedora; log §29); a browser **planned** |
| D2 | Containers: podman/docker with container-selinux, libvirt/sVirt, nixos-container | podman, docker and libvirt **done** (enforcing: `container_t`/`svirt_t` with per-container MCS, `:Z`; podman rootless too; VM test `containers`, log §25, §42); nixos-container planned |
| D5 | Confined users and the Nix daemon: keep logins mapped to a confined SELinux user out of `nix.settings.allowed-users` by default (config only, nothing to maintain; closes the gap of design §6) | **done**, the default since log §41 (`nixForConfinedLogins = false`, log §32; a confined administrator upgrades through `sudo`). VM test `enforcing` runs with it, `enforcing-trust-everything` with `true`; the "what a user builds" checks already build as an unconfined user |
| D3 | Admin workflow (userspace 3.12, `semanage`/`setsebool -P`/`semodule -i` on a mutable overlay), packages' own policy modules, `staff_u` with sudo, two-tier cron | what those tools record is declared instead: booleans, logins, port labels, permissive domains, path equivalences, extra modules (**done**, log §40); `staff_u` with sudo **done** (log §38); changing them at run time **planned**: needs the userspace bump in nixpkgs first |
| D4 | SELinux flags on by default in nixpkgs (coreutils, procps, util-linux, shadow, dbus-broker) so enabling never rebuilds the world | **planned**: a nixpkgs change; check closure size and the coreutils bootstrap issue. Until then the module rebuilds coreutils with SELinux itself (`selinuxCoreutils`, on by default) |

## E. Not technical, but decisive

- Real hardware and real users for weeks.
- Committed maintainers for the policy side (Fedora's policy follows Fedora's versions).
- Talk to the nix-selinux author first: their mechanism is close; one effort, not a sixth.
- An RFC (Nix change plus nixpkgs-wide flags).

These need people, not code.

## Disagreements with that list

- "Support the systemd initrd": already required.
- "Two tiers currently breaks colmena, deploy-rs, nixos-anywhere, morph": only a start
  through PID 1 (`systemd-run`) is refused; root running `switch-to-configuration`
  directly is not. nixos-anywhere installs, it does not switch. To be checked per tool,
  not assumed broken.
- "SENix is ahead on desktops": not verified here.
- Missing from the list: **real installations as a test tier**. Both bugs found on
  2026-12-07 (`/var/empty` immutable; `setfiles` not crossing into a separate `/nix`)
  are invisible in VM images.
