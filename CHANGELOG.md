# Changes that need something from you

Only what an update of the flake input asks you to do or to know. Everything else is in
the git history.

## 2026-12-22

### What to do

- **Security, if somebody you do not trust can log in, or a service can write to a home
  directory:** update. They could have the relabel at boot give other files the labels of that
  home (with `/home` or the home a file system or btrfs subvolume of its own, or bound from a
  persistent volume), or make every relabel fail. With a copy of a daemon's program in the
  store and `nix.optimise`, a switch could take the label off that program, and the daemon did
  not start again before a reboot. No way to become root is known. After the
  update, have everything labelled once more: `sudo touch /var/lib/selinux/autorelabel`, and
  reboot. It takes minutes, and resets labels set by hand. Others have nothing to do.
- **If `/home`, `/var/www` or the like is bind mounted into another place too** (NFS'
  `/export/home`, a chroot in `/srv`): since 2026-12-18 the files got the labels of the second
  place. SELinux lets every service read `/export`, and sshd reads no key labelled as `/srv`.
  After the update: `sudo restorecon -RF /home` (or what you had bound elsewhere).
- **If the build stops:** its message has the line to write or to delete. It does so for options
  that did nothing useful and are gone, for a daemon that Fedora confines and whose program is
  installed where nothing labels it (`MISPLACED`), and for settings that were ignored until
  now: unknown port types and domains, `checks.ignoreUnits` without `.service`,
  `nixForConfinedLogins` without `nixDaemonDomain`, a `staff_u` login whose sudo is built
  without SELinux, `nix.daemonUser`, Nix's `build-dir` in `/tmp` or `/var/tmp`, a path in
  `policy.extraFileContexts` or `pathAliases` that the policy looks up under another name
  (`/var/run/x`, which is `/run/x`), and a `.pp` in `policy.extraModules` that took the place
  of one of Fedora's modules.
- **Kernels before 6.17** (`linuxPackages_6_12`, many boards'): no policy was loaded, so
  permissive mode logged nothing. Now one is. Reboot, and look at `sudo selinux-audit` again
  before you enforce.
- **A directory in `pathAliases` that has a tmpfiles rule of its own** gets the owner and mode
  of that rule. Until now it became root's, 0755, if the rule was read after the module's:
  look at yours if a service complains.
- **Monitoring that runs `selinux-audit`:** it exits with status 1 when the system is configured
  to enforce and does not, and when not all files have their labels.
- **The audit log** is limited to 5 files of 8 MB, as on Fedora; older entries are deleted. To
  keep them all: `security.auditd.settings.max_log_file_action = "KEEP_LOGS";`.
- **`nixForConfinedLogins = false`** no longer edits `nix.settings.allowed-users`: the policy
  alone keeps confined logins from the Nix daemon, so not in permissive mode.
- `audit2allow -R` and `sepolicy interface` are gone: use `audit2allow -r`.

### What to know

- **btrfs with `/` and `/nix` as subvolumes of one file system:** since 2026-12-09 the relabel
  could not label `/` (`cannot run setfiles`), and gave up after three boots. Where it gave
  up, the first boot after the update labels everything by itself, for minutes.
- With Lix, the Nix daemon runs in `nix_daemon_t`. Until now it ran unconfined, and nothing
  said so: builds could choose the labels of their output.
- The ports of `services.openssh` are labelled by themselves (not 80 and 443). An entry
  of yours in `security.selinux.ports` goes first.
- HAProxy and PHP-FPM run their regular expressions without PCRE's JIT, as on Fedora: the
  policy refuses it, and HAProxy did not start. HAProxy is built for this (a minute, if no
  cache has it); `services.haproxy.package = pkgs.haproxy;` has nixpkgs' own again.
- Paths in `policy.extraFileContexts` with a word of m4's in them (`/srv/index(/.*)?`) get their
  label now.
- A file system that was made anew, or rolled back to before SELinux, is labelled at the next
  boot wherever it is mounted, not only directly below `/`.
- A switch, and `sudo nixos-rebuild dry-activate` before it, names the services that gain or
  lose a domain, a newer policy of Fedora's, and the domains it no longer keeps permissive.
- `selinux-audit` ends with what to look at before you enforce. `selinux-why <service>` shows
  what was refused to one service, `selinux-why --service <unit>` what it may do, and
  `selinux-why --report` a block for a denial report, without your file names, host name and
  accounts.
- New warnings, each with what to write: among them ssh host keys that sshd may not read (it
  would not start), and homes on NFS or outside `/home`.
- A home or another directory on a tmpfs of its own gets its label at every boot.
- New in the [recipes](docs/recipes.md): a machine nobody watches, and one stricter than
  Fedora's default.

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

A version from before 2026-12-11 kept no record of the labels it gave. After the update, once:
`sudo touch /var/lib/selinux/autorelabel`, and reboot.
