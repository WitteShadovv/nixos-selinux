# Changelog

Each release has a section here. The git history has the details.

## Unreleased

### Added

- The first boot labels all files and now runs permissive by itself. The next boot enforces.
  Machines that already run with SELinux see no change. `enforcing=1` in `boot.kernelParams`
  skips it.
- A check after each boot and switch compares the domains of your services with those the build
  predicted. It logs each difference once.

### Changed

- A full relabel keeps the labels of container volumes and VM disks, as on Fedora. To reset
  them too, write `-F` into the file that asks for the relabel.

## 0.1.0

The first numbered release. It lists what changed since 22 December 2026. Some of the fixes
reached `main` earlier.

### Added

- ccache and binfmt builds work with `nixBuildDomain`.
- `nix run github:WitteShadovv/nixos-selinux#demo-vm` starts a demo VM.
- A flake template and an `examples/` folder.
- Recipes for secrets and container volumes.
- A warning names container volumes that have no label.

### Changed

- Fedora's policy moves from v45.27 to v45.34.
- `selinux-why` and `selinux-audit` tell you when they could not check something.
- The build stops with a message when port entries overlap or a path alias is not a plain
  absolute path. It also stops when a user is in two mapped groups and has no mapping of
  their own.
- The build refuses a configuration in which no administrator could change the system any
  more.

### Fixed

- The policy loads on LTS kernels.
- Confined logins can manage their Home Manager services.
- Shutdown with NixOS' nftables or Plymouth no longer causes denials.
- Builds that patch their own programs in memory work again.
- The relabel works with `/` and `/nix` on btrfs subvolumes. It also recovers better after a
  pass that did not finish.

### Security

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
