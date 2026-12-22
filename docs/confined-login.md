# Confining your own login

Logins are `unconfined_u` unless mapped otherwise, as on Fedora. What you run runs in
`unconfined_t`, which the policy does not restrict. Fedora's confined administrator is
`staff_u`:

```nix
security.selinux.logins.alice = "staff_u";
users.users.alice.uid = 1000;   # the uid she has now: id -u alice
```

Try it first: with `security.selinux.permissiveDomains = [ "staff_t" ];` nothing is
refused her yet, and after some days `sudo selinux-why --all` says what would be. Then
remove that line.

It takes effect at her next login. If she has lingering units (`users.users.alice.linger`),
reboot: they keep the old domain until then. Keep a root shell open during the switch:
`sudo` in a session from before it fails, as that session cannot take the new role.

What changes for her:

- Her logins, her desktop session, its applications and the units that run as her run
  in `staff_t`. `staff_t` may not change the system or read what the policy protects:
  `/etc/shadow`, a database's files.
- It does not separate users: all homes have the same labels, and file permissions keep
  them apart (NixOS makes them 0700). Nor her programs from each other: her browser may
  read her `~/.ssh`. And what the policy does not know below `/var/lib` she may read if
  the permissions let her.
- A server she starts on a port that belongs to some service in the policy (3000, 5000,
  8080 and others) needs `security.selinux.booleans.selinuxuser_tcp_server = true;`.
- Developing: gdb, strace, JITs, and what pip, npm or cargo put into her home are allowed.
  Dev shells and `nix build` need `nixForConfinedLogins = true` (below), virtual machines of
  her own `booleans.staff_use_svirt = true`, `perf` needs `sudo`. Refused, as on Fedora: USB
  serial adapters (`/dev/ttyUSB0`), ROCm's `/dev/kfd`, the unix socket of a service that
  Fedora has no policy for (`tailscale status`), and starting `postgres` or another confined
  daemon of the system's packages herself.
- `sudo` takes her to `sysadm_t`, `staff_u`'s administrator role. The module gives sudo
  `Defaults:alice role=sysadm_r, type=sysadm_t`.
- She upgrades with `sudo nixos-rebuild switch`, `nh os switch` (which runs each step
  with sudo) or `sudo nh os switch -R` (nh refuses root without `-R`). VM test
  `enforcing` runs the first two the way they run as root.
- What only works unconfined: `sudo -r unconfined_r -t unconfined_t <command>`.
- `user_u` (`user_t`) has no `sudo` and may listen on TCP ports only with
  `booleans.selinuxuser_tcp_server`. Do not map someone to
  `sysadm_u` who logs in over ssh: sshd refuses that role (`ssh_sysadm_login`).
- `nixos-rebuild --target-host alice@host` fails at the copy, as she may not use the Nix
  daemon there. Deploy as root or with an unconfined user.
- Her configuration is a way to root: a program that may write her files can add a line to
  a NixOS configuration in her home, and her next rebuild runs it as root. Keep it in
  `/etc/nixos`, owned by root (`sudoedit`), or read the changes before you rebuild.
- Stricter: map the everyday account to `user_u`, without `wheel`, and administer from a
  second one mapped to `staff_u`, logged in on its own (not with `su`). A program of the
  first can then not wait for a `sudo`. For everyone on a machine:
  [Stricter than Fedora's default](recipes.md#stricter-than-fedoras-default).
- As on Fedora, `staff_t` leaves its confinement, without `sudo`, by running a container
  runtime (`podman`, `runc`, `crun`): their domain, `container_runtime_t`, is unconfined.
  So does access to a running one (the group `docker`). If she needs no containers, close
  the first way: `security.selinux.policy.extraModules = [ ./no-containers.cil ];`, with
  `(deny staff_t container_runtime_t (process (transition)))` in that file. It does not
  close everything that Fedora leaves open to `staff_t`.
  `user_t` may do so only with the boolean `user_t_run_containers` (off by default;
  `notes/02-design.md` §8).
- Tested enforcing with GNOME (VM test `desktop-staff`), and with `staff_t` permissive on
  one Niri desktop; not with Plasma.

Beyond Fedora, the module lets her use the D-Bus services of her profile, watch files in
the store, run programs there that change their own code pages (`execmod`;
`security.selinux.booleans.selinuxuser_execmod = false` takes that away), and lower the
limits of a user namespace of her own. `staff_t` may also sandbox its user units
(`PrivateTmp=`, `ProtectSystem=`, `ProtectHome=yes`), but not with `PrivateDevices=`,
`ProtectKernelTunables=`, `ProtectKernelLogs=`, `ProtectHome=tmpfs` or
`TemporaryFileSystem=`: such a unit (Home Manager's `davmail`, `radicle`) fails with
`226/NAMESPACE` until the option is off. Why: `notes/00-research-log.md` §38, §66 and §67.

What stays closed:

- **The Nix daemon**: the policy does not let her connect to it
  (`nixForConfinedLogins = false`). Its builds run in `nix_build_t`, which may read the
  whole store and use the network, and the daemon itself is unconfined. Through it she
  would get more than `user_t` may do. Her `sudo` keeps Nix.
- `nixForConfinedLogins = true` lets every confined login use the daemon and undoes much
  of their confinement. She needs it for a profile of her own (`nix-env`, `nix profile`), and so
  for Home Manager, which activates through that profile (the VM test `desktop-staff`
  sets it).
- **`crontab`** refuses her: vixie cron would run her jobs unconfined. systemd user
  timers run in her domain.

**Which logins get their context.** A login gets its context from `pam_selinux` in the
PAM service it goes through: here `login`, `sshd`, systemd's user manager, `run0`, and
GDM, SDDM, LightDM and greetd (through `login`). A session opened through another service
does not. The build warns of each such service while `logins` confines anyone. For cockpit,
`security.selinux.pamServices = [ "cockpit" ];` adds `pam_selinux`, as on Fedora. ly, lemurs
and xrdp have no domain in the policy: with them a confined login is not confined, or cannot
log in.

**Units that run as a login user** (`User=` an account with `isNormalUser`) and run only
their own scripts run as that user's login would: `unconfined_t` for an unconfined user,
`staff_t` or `user_t` for a confined one. A unit that runs a program keeps the domain the
policy gives the program (`unconfined_service_t` if none), as on Fedora. So **Home Manager as
a NixOS module** needs nothing for an unconfined login (a confined one:
`nixForConfinedLogins`, above). Details: `notes/00-research-log.md` §30, §36 and §37.
