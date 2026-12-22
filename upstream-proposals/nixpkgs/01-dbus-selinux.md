# dbus: allow building with SELinux support

Patch: `01-dbus-selinux.patch` (against the nixpkgs revision in flake.lock).
Base branch: `master` (default off, so no rebuild).

---

Adds a `withSelinux` flag (default `false`) to build `dbus` with SELinux support, and resolves the `# ToDo: optional selinux?` in the package.

With it, dbus-daemon asks the loaded SELinux policy whether a process may own a bus name or send a message to another (the `dbus` class: `acquire_svc`, `send_msg`). Without it these checks never happen, even on a system that enforces a policy with D-Bus rules.

The name follows `openssh` (#570124), `linux-pam` (#591351) and `systemd`, which use `withSelinux` as well. The default stays `false`, like theirs.

How tested: the package evaluates with the flag on (`-Dselinux=enabled`, libselinux in `buildInputs`), and with the flag off its derivation is unchanged. An external NixOS module (github.com/WitteShadovv/nixos-selinux) builds dbus with these settings and runs it under an enforcing policy in its VM tests on x86_64 and aarch64.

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
