# sudo: allow building with SELinux support

Patch: `02-sudo-selinux.patch` (against the nixpkgs revision in flake.lock).
Base branch: `master` (default off, so no rebuild).

---

Adds a `withSelinux` flag (default `false`) to build `sudo` with SELinux support (`--with-selinux`), as Fedora builds it.

With it, sudo can change the SELinux role and type of the command it runs (`ROLE=`/`TYPE=` in sudoers, `sudo -r`/`-t`). Without it, a confined user's sudo runs the command as root but still in that user's own domain, so confined administrators cannot work.

The name follows `openssh` (#570124) and `linux-pam` (#591351), and the package's own `withInsults`/`withSssd`. The default stays `false`.

How tested: the package evaluates with the flag on (`--with-selinux`, libselinux in `buildInputs`), and with the flag off its derivation is unchanged. An external NixOS module (github.com/WitteShadovv/nixos-selinux) builds sudo with these settings and in its VM tests a confined administrator's `sudo` moves from `staff_r:staff_t` to `sysadm_r:sysadm_t`.

AI disclosure: drafted with the help of an LLM; reviewed and tested by me.

## Things done

- [x] Fits [CONTRIBUTING.md], [pkgs/README.md], [maintainers/README.md] and other READMEs.
- [x] Follows the [automation/AI policy].
- Built on platform:
  - [ ] x86_64-linux
  - [ ] aarch64-linux
  - [ ] aarch64-darwin
- Tested, as applicable:
  - [ ] Basic functionality of all binary files, usually in `./result/bin/`.
