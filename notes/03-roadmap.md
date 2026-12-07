# Roadmap: from prototype to the way SELinux is done on NixOS

Written 2026-12-07 from a review of what "the solution" would take (an outside list,
checked against the state of the repository; corrections in "Disagreements" below).
Each item says whether it is **done**, **in this repository now**, or **planned** (with
what it needs). Status is kept up to date in this file; the evidence is in
`00-research-log.md` and `experiments/results/`.

## A. Foundations (before anything goes upstream)

| # | Item | Status |
|---|---|---|
| A1 | Optimiser rule in Nix/Lix/Determinate Nix: never hard-link files whose `security.selinux` differs, and adopt the labelled file as canonical | **planned**: turn `upstream-proposals/` into a compiled, tested patch against Nix (libstore `optimisePath`), with a VM test that mounts the attack of results `12-*` against a patched Nix; then propose upstream. Longest lead time, so started early |
| A2 | Labeller as a compiled tool (C or Rust), parallel, `.links` hash from libstore, measured on millions of files | **planned**: after the design is agreed with nixpkgs maintainers. Needs: one binary with two front ends (manifest computation at build time, applier at run time), benchmarks on a synthetic store of 1M/5M files (first boot, switch, `--deep`) |
| A3 | File systems as a tested matrix | **in progress**: ext4, btrfs subvolumes done on a real machine; XFS, separate `/nix` partition, ZFS, tmpfs root (impermanence) next; bcachefs only if the kernel in nixpkgs still has it |
| A4 | Two tiers and deploy tools | **decided**: one tier stays the default until `switch-to-configuration` can be started by PID 1 under two tiers (nixos-rebuild: one list element). Tools that run the program directly over SSH (as root, `unconfined_t`) are not affected; each tool still to be checked |
| A5 | Recover after a boot without SELinux (autorelabel mark) | **done** (verified on a real machine, log §24) |

## B. Where NixOS boot is heading

| # | Item | Status |
|---|---|---|
| B1 | systemd initrd | **done** (the prototype requires it; the scripted initrd is gone in 26.11) |
| B2 | `system.etc.overlay`, `nixos-init` | **planned**: with an `/etc` overlay there are no `/etc` symlinks; label the overlay's lower layer at build time (composefs dump carries xattrs) |
| B3 | Image-based systems (`image.repart`, erofs/composefs) | **planned**: feed the build-time manifest to the image writer (`mkfs.erofs --file-contexts`, xattrs in the composefs dump); no first-boot labelling at all |
| B4 | Labelling in `stage-2`/`initrd.nix` proper; `rootcontext=` on the wrapper mount | **in this repository now** (`rootcontext=`); the move into nixpkgs' own files is part of upstreaming |

## C. Scale across ~2,000 service modules

| # | Item | Status |
|---|---|---|
| C1 | Domain prediction as a gate | **done** as an option (`checks.domains = "error"`); **in this repository now**: a "service matrix" system that enables many nixpkgs services at once and runs the prediction over all of them, without booting, to find the ones that silently lose confinement |
| C2 | Derive equivalences automatically (match unit names and ExecStart programs against upstream units and entrypoint types) | **planned**, fed by C1's findings |
| C3 | Enforcing VM test with a denial check across a reboot, per confined service module | **planned** for nixpkgs; the prototype's `tests/lab.py` is the template |
| C4 | Single-script `ExecStart=` as init scripts | **done** (firewall, log §22) |
| C5 | Policy module for the Nix daemon and builders | **planned**: the one substantial piece of policy NixOS owns. Needs: build users' domain, sandbox, substituter network access, `/nix/var` |

## D. Coverage people expect

| # | Item | Status |
|---|---|---|
| D1 | Desktops enforcing | GNOME **done** (0 denials, results `21-*`); KDE Plasma, Flatpak, a browser **planned** |
| D2 | Containers: podman/docker with container-selinux, libvirt/sVirt, nixos-container | podman **in this repository now**; the others planned |
| D3 | Admin workflow (userspace 3.12, `semanage`/`setsebool -P`/`semodule -i` on a mutable overlay), packages' own policy modules, `staff_u` with sudo, two-tier cron | **planned**: needs the userspace bump in nixpkgs first |
| D4 | SELinux flags on by default in nixpkgs (coreutils, procps, util-linux, shadow, dbus-broker) so enabling never rebuilds the world | **planned**: a nixpkgs change; check closure size and the coreutils bootstrap issue |

## E. Not technical, but decisive

- Real hardware and real users for weeks.
- Committed maintainers for the policy side (Fedora's policy follows Fedora's versions).
- Talk to the nix-selinux author first: their mechanism is close; one effort, not a sixth.
- An RFC (Nix change plus nixpkgs-wide flags).

These need the owner of this work; nothing in this repository can do them.

## Disagreements with the outside list

- "Support the systemd initrd": already required.
- "Two tiers currently breaks colmena, deploy-rs, nixos-anywhere, morph": only a start
  through PID 1 (`systemd-run`) is refused; root running `switch-to-configuration`
  directly is not. nixos-anywhere installs, it does not switch. To be checked per tool,
  not assumed broken.
- "SENix is ahead on desktops": not verified here.
- Missing from the list: **real installations as a test tier**. Both bugs found on
  2026-12-07 (`/var/empty` immutable; `setfiles` not crossing into a separate `/nix`)
  are invisible in VM images.
