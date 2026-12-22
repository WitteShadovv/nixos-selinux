# Changes that need something from you

Only what an update of the flake input asks you to do or to know. Everything else is in
the git history.

## 2026-12-22

- **Security, update:** a user who may write to their home directory could have the relabel
  at boot give other files the labels of that home (with `/home` or the home a file system
  or btrfs subvolume of its own, or bound from a persistent volume), or make every relabel
  fail. No way to become root is known. To label everything once more after the update:
  `sudo touch /var/lib/selinux/autorelabel`, and reboot.
- The build stops for a daemon that Fedora confines and whose program is installed where
  nothing labels it (`MISPLACED` in the report). It names the `fhsEquivalents` entry that
  fixes it.
- Options that did nothing useful are gone; the build names each one that you still set,
  and what replaces it. So are `audit2allow -R` and `sepolicy interface`: use
  `audit2allow -r`.
- Wrong settings stop the build instead of being ignored: unknown booleans and port
  types, `checks.ignoreUnits` without `.service`, `nixForConfinedLogins` without
  `nixDaemonDomain`, a systemd, PAM or D-Bus package without SELinux support (sudo's too
  with a `staff_u` login),
  `selinux=0` or a last `lsm=` without `selinux` in `boot.kernelParams`, `nix.daemonUser`, and Nix's
  `build-dir` in `/tmp` or `/var/tmp`. `nix.extraOptions` is read as well.
- A path in `policy.extraFileContexts` or `pathAliases` that the policy looks up under another
  name (`/var/run/x`, which is `/run/x`) stops the build: it did nothing. Paths in
  `extraFileContexts` with a word of m4's in them (`/srv/index(/.*)?`) get their label now.
- A `.pp` in `policy.extraModules` that has the name of one of Fedora's modules inside stops
  the build: it took that module's place.
- `selinux-audit` ends with what to look at before you enforce, and
  `selinux-why <service>` shows what concerns one service. `selinux-why --service <unit>`
  lists what a service may do, and `selinux-why --report` prints a block for a denial
  report, without your file names, host name and accounts.
- **btrfs with `/` and `/nix` as subvolumes of one file system:** since 2026-12-09 the relabel
  could not label `/` (`cannot run setfiles`), and gave up after three boots. If
  `sudo selinux-audit` says that it gave up: update, `sudo touch
  /var/lib/selinux/autorelabel`, and reboot.
- **Bind mounts of `/home`, `/var/www` and the like into another place** (NFS'
  `/export/home`, a chroot in `/srv`): since 2026-12-18 the files got the labels of the
  second place. SELinux lets every service read `/export`, and sshd reads no key labelled as
  `/srv`. After the update: `sudo restorecon -RF /home` (or what you had bound elsewhere).
- `selinux-audit` names the services that are confined. Docker, libvirtd, cron and a few more,
  to which Fedora's policy allows everything, are no longer among them. Nothing changed for
  them.
- USBGuard starts with the nixpkgs-unstable of 2026-12-22, which has it read
  `/var/lib/usbguard/rules.d` too.
- `audit2why` and `audit2allow -M` name the option to declare instead of `setsebool -P` and
  `semodule -i`, which do not work here. New in the recipes: a system stricter than Fedora's
  default.
- A directory in `pathAliases` that has a tmpfiles rule of its own gets the owner and mode
  of that rule. Until now it became root's, 0755, if the rule was read after the module's:
  look at yours if a service complains.
- The audit log is limited to 5 files of 8 MB, as on Fedora; older entries are deleted. To
  keep them all: `security.auditd.settings.max_log_file_action = "KEEP_LOGS";`.
- The ports of `services.openssh` are labelled by themselves (not 80 and 443). An entry
  of yours in `security.selinux.ports` goes first.
- `nixForConfinedLogins = false` no longer edits `nix.settings.allowed-users`: the policy
  alone keeps confined logins from the Nix daemon, so not in permissive mode.
- `selinux-audit` exits with status 1 when the system is configured to enforce and does
  not, and when not all files have their labels (the relabel gave up, or is still to be
  done): monitoring that runs it will tell you.
- With a file `/var/lib/selinux/denials-seen`, `selinux-audit` also exits with 1 when something
  was refused since the file's date (recipe "A machine nobody watches").
- Each new terminal of root and `wheel` says so while the configuration is permissive.
- With Lix, the Nix daemon runs in `nix_daemon_t`. Until now it ran unconfined, and nothing
  said so: builds could choose the labels of their output.
- A file system that was made anew, or rolled back to before SELinux, is labelled at the next
  boot wherever it is mounted, not only directly below `/`.
- A switch says when Fedora's policy is a newer one, and which domains it no longer keeps
  permissive (what was only logged for them is then refused). `sudo nixos-rebuild
  dry-activate` says it before the switch, with the services that gain or lose a domain.
- New warnings: ssh host keys that sshd may not read (it would not start), `audit=0` on the
  kernel command line (it hides every denial), homes on NFS, CIFS or sshfs (sshd needs a
  boolean to read the keys there) or outside `/home`, members of `wheel` whose SELinux user
  has no sudo, ly, lemurs and xrdp with confined logins, Determinate Nix, a store on a file
  system without labels, a tmpfs root that does not keep `/var/lib/selinux`, and
  `fs.protected_hardlinks = 0`.
- HAProxy and PHP-FPM run their regular expressions without PCRE's JIT, as on Fedora: the
  policy refuses it, and HAProxy did not start. HAProxy is built for this (a minute, if no
  cache has it); `services.haproxy.package = pkgs.haproxy;` has nixpkgs' own again.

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
