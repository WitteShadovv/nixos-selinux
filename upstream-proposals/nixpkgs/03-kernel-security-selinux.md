# linux/common-config: enable SECURITY_SELINUX

Patch: `03-kernel-security-selinux.patch` (against the nixpkgs revision in flake.lock).
Base branch: `staging` (changes every kernel's config; check with the kernel maintainers).

---

x86 kernels already have SELinux, through the x86 defconfig. arm64's defconfig leaves it out, and nixpkgs does not add it, so on aarch64 `security.lsm = [ "selinux" ]` (or `lsm=selinux`) has no effect, and using SELinux needs a custom kernel build. `SECURITY_SELINUX` is a bool, so it cannot be a module.

This sets `SECURITY_SELINUX = yes` next to `SECURITY_APPARMOR`. It also sets `AUDIT = yes`, which SELinux depends on and which not every architecture's defconfig enables (x86 and arm64 do). SELinux stays inactive unless it is listed in `lsm=`; the default LSM order is unchanged. `SECURITY_NETWORK`, its other dependency, is already on (#592829 relies on it).

Debian, Ubuntu, Fedora and Arch enable SELinux in their arm64 kernels.

How tested: the patched config evaluates on x86_64-linux with both options set. An external NixOS module (github.com/WitteShadovv/nixos-selinux) adds the same option on aarch64 through `boot.kernelPatches` and boots the result enforcing in its VM tests; with this change its users no longer build their own aarch64 kernel. `nixosTests.selinux` could then run on aarch64 as well.

AI disclosure: drafted with the help of an LLM; reviewed and tested by me.

## Things done

- [x] Fits [CONTRIBUTING.md], [pkgs/README.md], [maintainers/README.md] and other READMEs.
- [x] Follows the [automation/AI policy].
- Built on platform:
  - [ ] x86_64-linux
  - [ ] aarch64-linux
  - [ ] aarch64-darwin
- Tested, as applicable:
  - [ ] [NixOS tests] in [nixos/tests].
