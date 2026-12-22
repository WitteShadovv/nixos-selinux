# Changes that need something from you

Only what an update of the flake input asks you to do or to know. Everything else is in
the git history.

## 2026-12-22

- The build stops for a daemon that Fedora confines and whose program is installed where
  nothing labels it (`MISPLACED` in the report). It names the `fhsEquivalents` entry that
  fixes it.
- Options that did nothing useful are gone; the build names each one that you still set,
  and what replaces it.
- Wrong settings stop the build instead of being ignored: unknown booleans and port
  types, `checks.ignoreUnits` without `.service`, `nixForConfinedLogins` without
  `nixDaemonDomain`, a systemd or sudo package without SELinux support.
- The ports of `services.openssh` are labelled by themselves (not 80 and 443). An entry
  of yours in `security.selinux.ports` goes first.
- `nixForConfinedLogins = false` no longer edits `nix.settings.allowed-users`: the policy
  alone keeps confined logins from the Nix daemon, so not in permissive mode.
- The build and a switch name many of the confined services that may not write to their own
  directories (`STATE`), with the `pathAliases` entry that fixes it.
- `selinux-audit` exits with status 1 when the system is configured to enforce and does
  not, and names booleans changed since the boot.
- A switch says which services lose their confinement, and which are confined from now
  on (an update of the policy can do that): the first suspect if such a service fails.
- The audit log is rotated (5 files of 8 MB, as on Fedora). It used to grow without end.

## Upgrading from a version before 2026-12-16

This applies with `store.trust = "system"` (the default). The first rebuild still runs
the old labeller. It stops at the first file of a type the running policy does not know
(`OSError: [Errno 22] Invalid argument`), and no boot entry is written.

Run that one rebuild in permissive mode. The labeller runs as root, and in permissive
mode the kernel stores a label it does not know yet as it is (until the new policy is
loaded it reads as `unlabeled_t`):

```sh
sudo setenforce 0
sudo nixos-rebuild boot ...    # or nh os boot ..., or switch
sudo setenforce 1
```

Or, staying enforcing: the failed run has labelled the rest of the new system. Run its
switch directly, once:

```sh
# the path from "SELinux: labelling /nix/store/...-nixos-system-... before switching to it"
sudo nix-env -p /nix/var/nix/profiles/system --set /nix/store/...-nixos-system-...
sudo /nix/var/nix/profiles/system/bin/switch-to-configuration boot   # or switch
```
