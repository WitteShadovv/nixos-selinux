# Configuration

The options you are most likely to need, confined logins, and image-based systems.
Every option is under `security.selinux`; the full list with descriptions is in
`modules/selinux.nix`.

## The main options

| Option | Default | What |
|---|---|---|
| `mode` | `"enforcing"` | or `"permissive"`: log denials, block nothing |
| `booleans` | `{ }` | Fedora's booleans, e.g. `{ httpd_can_network_connect = true; }` |
| `logins` | `{ }` | map users to confined SELinux users, e.g. `{ bob = "user_u"; }` |
| `ports` | `[ ]` | port labels, e.g. `[ { port = 2222; type = "ssh_port_t"; } ]` for sshd on 2222 |
| `permissiveDomains` | `[ ]` | domains that log instead of refusing while the rest enforces, e.g. `[ "httpd_t" ]` |
| `nixForConfinedLogins` | `false` | the Nix daemon refuses confined logins (through it they could have anything run unconfined); `true` lets them in |
| `nixBuildDomain` | `true` with Nix, `false` with Lix | builds run in a confined domain, `nix_build_t`: the store, their output and build directory, the sandbox's devices, the network; not home directories, other files, other processes or labels (`notes/02-design.md` §6). A sandbox path outside the store gets a warning; `programs.ccache` and `boot.binfmt.emulatedSystems` work |
| `pathAliases` | `{ }` | label a directory like another path, e.g. state you persist elsewhere |
| `relabelAfterSetup` | `true` | relabel what a service's NixOS setup script (`preStart`) created, before the service starts |
| `checks.domains` | `"error"` | fail the build if a service would run unconfined although Fedora has a domain for its program, or would be refused (`"warn"`: list them on activation; `checks.ignoreUnits` to accept one). It cannot catch every case, and some it only reports (`report.txt`). Every service that runs unconfined is listed in `$toplevel/selinux/domains/unconfined` |
| `policy.packageModules` | Fedora's per-package modules | policy modules Fedora ships with the package they confine (MariaDB, fail2ban, ...); `{ cockpit = null; }` leaves one out |

## Confining your own login

Logins are `unconfined_u` unless mapped otherwise, as on Fedora. What you run runs in
`unconfined_t`, which the policy does not restrict. Fedora's confined administrator is
`staff_u` (a whole example: [examples/confined-admin.nix](../examples/confined-admin.nix)):

```nix
security.selinux.logins.alice = "staff_u";
users.users.alice.uid = 1000;   # a mapped login needs a fixed uid
```

What changes for her:

- Her logins, her desktop session, its applications and the units that run as her run
  in `staff_t`. `staff_t` may not change the system or read services' files. It does
  not keep users apart: every home directory is `user_home_t`, so only the file
  permissions (mode bits) keep her out of another login's home, and the other way
  round, whether that login is `staff_u`, `user_u` or unconfined.
- `sudo` takes her to `sysadm_t`, `staff_u`'s administrator role. The module gives sudo
  `Defaults:alice role=sysadm_r, type=sysadm_t`. A `%group` or `__default__` mapped to
  `staff_u` gets such a line for the group or for `ALL`, without the users and groups
  that get another SELinux user. A user in two mapped groups gets the first by name
  (`%admins` before `%wheel`), as in seusers. A declared normal user with a uid in two
  mapped groups must be mapped by name: the policy build refuses it, so the evaluation
  fails first and names them. System users without a login shell get no line: a service's sudo would
  ask for `system_u` with `sysadm_r`, which the policy refuses, so it would fail
  completely. The same holds for a service that runs as a `staff_u` user (or as root
  mapped to `staff_u`) and calls sudo: its sudo fails. A system user with a login shell
  that may use sudo (a deploy account in `wheel` or named by a sudo rule) gets the line
  like a normal user; a service account that only has a shell (`postgres`) gets none. A
  rule the module cannot read (by uid, `ALL`, sudo's `extraConfig`) does not count: map such
  an account by name in `security.selinux.logins`.
- Mapping root or a system user to `staff_u` by name gives a warning: sudo run by a service as
  that user (in a root service: every `sudo -u <user>`) then fails.
- She upgrades with `sudo nixos-rebuild switch`, `nh os switch` (which runs each step
  with sudo) or `sudo nh os switch -R` (nh refuses root without `-R`). VM test
  `enforcing` runs the first two the way they run as root.
- What only works unconfined: `sudo -r unconfined_r -t unconfined_t <command>`.
- `user_u` (`user_t`) is the same without `sudo`. An administrator (in `wheel`, or named
  by a sudo or doas rule) who gets `user_u`, `guest_u` or `xguest_u`, by name, a
  `%group` or `__default__`, loses `sudo nixos-rebuild` once enforcing. The evaluation
  warns and names them: map them to `staff_u` or `unconfined_u`. In enforcing mode,
  with `users.mutableUsers = false` and no password or SSH key for root, it fails
  instead when no other administrator keeps a role: nobody could change the
  configuration back. For this, an administrator is one with a password or
  SSH key whom a rule lets run any command, or `nixos-rebuild`, as root.
- As on Fedora, `staff_t` leaves its confinement, without `sudo`, by running a container
  runtime (`podman`, `runc`, `crun`): their domain, `container_runtime_t`, is unconfined.
  `user_t` may do so only with the boolean `user_t_run_containers` (off by default;
  `notes/02-design.md` §8).
- Tested with GNOME (VM test `desktop-staff`) and on one bare-metal Niri desktop. Plasma
  as `staff_u` is not tested.

What the module allows a confined login beyond Fedora, and why:

- **Session buses.** The bus Home Manager starts at boot may start dconf's service, and
  her buses may follow `~/.nix-profile` to the services of her profile
  (`notes/00-research-log.md` §38).
- **Text relocations.** Programs that change their own code pages (Bun's single-file
  executables, such as Claude Code) need `execmod` on their file. Fedora's
  `selinuxuser_execmod` (on by default) allows it for files in the home directory, where
  such programs are installed there. Here what a login installs is in the store, so the
  module extends the same boolean to the store's types. `setsebool -P
  selinuxuser_execmod off` takes it away from both.
- **Watching the store.** Fedora lets a login watch `/usr` and `/etc` with inotify (an
  editor its configuration, a desktop program the time zone). Here those files are in
  the store, so a login may watch the store.
- **Locking user namespaces in a sandbox.** bubblewrap's `--disable-userns` (as Flatpak
  uses it) lowers `max_user_namespaces` inside its own user namespace, which the kernel
  allows only there. Fedora gives `/proc/sys/user` the same type as the rest of
  `/proc/sys`, which a login may not write. Here it has a type of its own
  (`nixos_sysctl_user_t`) that a login may write. Every other sysctl stays as on Fedora.
- **Sandboxed user units.** Her own systemd user units may sandbox themselves
  (`PrivateTmp=`, `ProtectSystem=`, `InaccessiblePaths=`, as NixOS' `systembus-notify`
  does). Fedora's policy refuses three steps of that to a confined login; the module
  allows them to `staff_t`. Not to `user_t`, as on Fedora: a `user_u` login's own
  sandboxed units do not start (`notes/00-research-log.md` §66).
- **Mounts on her configuration, cache and state directories.** A login may mount on
  her `~/.config`, `~/.cache` and `~/.local`, in her own mount namespace. Fedora allows
  `~` and `~/.local/share` only. Needed by a bubblewrap sandbox that binds
  `~/.config/dconf`, and by `CacheDirectory=`, `StateDirectory=` and `LogsDirectory=`
  with `ProtectHome=read-only` in user units.
- **Her transient and generated user units.** `user_t` and `staff_t` may start, stop,
  reload and ask the status of units in `/run/user/<uid>/systemd` (`systemd-run --user`,
  a desktop's `app-*.scope`). Fedora allows this for unit files only.

What stays closed:

- **The Nix daemon** refuses her (`nixForConfinedLogins = false`). Its builds run in
  `nix_build_t`, which may read the whole store and use the network, and the daemon
  itself is unconfined. Through it she would get more than `user_t` may do. The build
  fails if `nix.settings` or `nix.extraOptions` lets her in after all (`allowed-users`,
  `trusted-users`). Other ways to set those (an `include`d file, `NIX_CONFIG`) are not
  checked. Her `sudo` keeps Nix.
- `nixForConfinedLogins = true` lets her use the daemon and undoes much of her
  confinement. She needs it for a profile of her own (`nix-env`, `nix profile`), and so
  for Home Manager, which activates through that profile (the VM test `desktop-staff`
  sets it).
- **`crontab`** refuses her: vixie cron would run her jobs unconfined. systemd user
  timers run in her domain.

**Which logins get their context.** A login gets its context from `pam_selinux` in the
PAM service it goes through: here `login`, `sshd`, systemd's user manager, `run0` and
GDM (through `login`). A session opened through another service (cockpit, xrdp, a
display manager that does not use `login`'s rules) does not. The build warns of each
such service while `logins` confines anyone. `security.selinux.pamServices = [ "cockpit"
]` gives it `pam_selinux` as Fedora does.

**Units that run as a login user** (`User=` an account with `isNormalUser`) and run only
their own scripts (`script =`, or a script of their own in the store) run as that user's
login would: `unconfined_t` for an unconfined user, `staff_t` or `user_t` for a confined
one, as `systemd --user` does. The module gives them a PAM session with `pam_selinux`
alone, which takes the context from the policy. What they start gets the user's domains
(a session bus `unconfined_dbusd_t` or `staff_dbusd_t`). A unit of a login
user that runs a program keeps the domain the policy gives the program
(`unconfined_service_t` if none), as on Fedora. So **Home Manager as a NixOS module**
needs nothing: `home-manager-<user>.service` runs as the user, as it would with
`home-manager.startAsUserService = true`. Until 2026-12-13 its script ran as an init
script (`initrc_t`), and the session bus it starts for dconf became the system bus
(`system_dbusd_t`), which cannot enter homes: `dconf.settings` failed to load. Details:
`notes/00-research-log.md` §30, §36 and §37.

## Image-based systems

An image built with nixpkgs' `image.repart`, whose store is an erofs partition, gets its
labels while it is built: `mkfs.erofs` labels the store from the policy's file contexts
and the label manifest. The module does this by itself once the configuration imports
the repart module. Nothing is labelled in the store at run time (it is read-only);
everything outside it is labelled as on any other system.

A store partition of its own, next to a writable root (the other partitions as in
nixpkgs' `appliance-repart-image` test):

```nix
{ config, modulesPath, ... }:
{
  imports = [ "${modulesPath}/image/repart.nix" ];
  security.selinux.enable = true;
  fileSystems."/nix/store" = {
    device = "/dev/disk/by-partlabel/nix-store";
    fsType = "erofs";
  };
  image.repart = {
    enable = true;
    name = "my-image";
    partitions."20-store" = {
      storePaths = [ config.system.build.toplevel ];
      nixStorePrefix = "/";
      repartConfig = {
        Type = "linux-generic";
        Format = "erofs";
        Label = "nix-store";
        Minimize = "best";
      };
    };
    # partitions."10-esp" (boot loader, UKI) and the root: as nixpkgs' test
  };
}
```

- `nix build .#nixosConfigurations.<host>.config.system.build.image` builds it.
- `image.repart.verityStore` (the store as a dm-verity protected `/usr`) works the same
  way.
- To label, the module sets `image.repart.package` (a systemd-repart that finds an
  erofs-utils with SELinux support) and `image.repart.mkfsOptions.erofs`. With a package
  of your own, put such an erofs-utils first on its `PATH`.
- Another image builder gets the file contexts from
  `security.selinux.store.imageFileContexts` (`mkfs.erofs
  --file-contexts=<that>/file_contexts --mount-point=/nix/store`).
- `security.selinux.store.readOnlyImage` (derived from the store's file system) turns
  the store labelling at boot and on a switch off.

What is not covered is under [Known gaps](status.md#known-gaps). Details: `notes/02-design.md`
§3.13 and §8.
