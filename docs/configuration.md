# Configuration

The options you are most likely to need, confined logins, and image-based systems. Every
option is under `security.selinux`. The full list with descriptions is in
`modules/selinux.nix`.

## The main options

| Option | Default | What |
|---|---|---|
| `mode` | `"enforcing"` | or `"permissive"`: log denials, block nothing. With `"enforcing"`, the [first boot](first-boot.md#it-enforces-from-the-second-boot-on) is permissive by itself, once |
| `booleans` | `{ }` | Fedora's booleans, e.g. `{ httpd_can_network_connect = true; }` |
| `logins` | `{ }` | map users to confined SELinux users, e.g. `{ bob = "user_u"; }` |
| `ports` | `[ ]` | port labels, e.g. `[ { port = 2222; type = "ssh_port_t"; } ]` for sshd on 2222 |
| `permissiveDomains` | `[ ]` | domains that log instead of refusing while the rest enforces, e.g. `[ "httpd_t" ]` |
| `policy.extraRules` | `""` | rules of your own, for example for a program that a confined login is refused ([recipe](recipes.md#a-rule-of-your-own)). `policy.extraModules` takes compiled modules |
| `nixForConfinedLogins` | `false` | let confined logins use the Nix daemon. Through it they could run anything unconfined, so it refuses them by default |
| `nixBuildDomain` | `true` with Nix, `false` with Lix | builds run in a confined domain, `nix_build_t`. They may use the store, their output and build directory, the sandbox's devices and the network. They can't reach home directories, other files, other processes or labels (`notes/02-design.md` §6). A sandbox path outside the store gets a warning. `programs.ccache` and `boot.binfmt.emulatedSystems` work |
| `pathAliases` | `{ }` | label a directory like another path, e.g. state you persist elsewhere |
| `fhsEquivalents` | `[ ]` | label a store file like another path, for a program whose place in the store doesn't say what it is, e.g. `[ { path = "${pkgs.nsncd}/bin/nsncd"; fhs = "/usr/bin/nscd"; } ]` |
| `labelSecrets` | `true` | let confined services read the secrets of sops-nix and agenix ([trade-off](recipes.md#secrets)) |
| `secretReaders` | Fedora's daemons and their helpers | the confined domains that may read these secrets and the keys of `security.acme`. A list of your own replaces it, e.g. `[ "httpd_t" "postgresql_t" ]` |
| `relabelAfterSetup` | `true` | relabel what a service's NixOS setup script (`preStart`) created, before the service starts |
| `checks.domains` | `"error"` | fail the build if a service would run unconfined although Fedora has a domain for its program, or would be refused. `"warn"` lists them on activation instead. `checks.ignoreUnits` accepts single units. It can't catch every case, and some it only reports (`report.txt`). Services without a domain of their own are listed in `$toplevel/selinux/domains/unconfined` |
| `policy.packageModules` | Fedora's per-package modules | policy modules Fedora ships with the package they confine (MariaDB, fail2ban, ...). `{ cockpit = null; }` leaves one out |

## Confining your own login

Logins are `unconfined_u` unless mapped otherwise, as on Fedora. What you run runs in
`unconfined_t`, which the policy does not restrict. Fedora's confined administrator is
`staff_u` (a whole example: [examples/confined-admin.nix](../examples/confined-admin.nix)):

```nix
security.selinux.logins.alice = "staff_u";
users.users.alice.uid = 1000;   # a mapped login needs a fixed uid
```

What changes for her:

- Her logins, her desktop session, its applications and the units that run as her run in
  `staff_t`. `staff_t` may not change the system or read services' files. It does not keep
  users apart: every home directory is `user_home_t`, so only the file permissions (mode
  bits) keep her out of another login's home, and the other way round, whether that login is
  `staff_u`, `user_u` or unconfined.
- `sudo` takes her to `sysadm_t`, `staff_u`'s administrator role. The module gives sudo
  `Defaults:alice role=sysadm_r, type=sysadm_t`. A `%group` or `__default__` mapped to
  `staff_u` gets such a line for the group or for `ALL`, without the users and groups that
  get another SELinux user. A user in two mapped groups gets the first by name (`%admins`
  before `%wheel`), as in seusers. A declared normal user with a uid in two mapped groups
  must be mapped by name: the policy build refuses it, so the evaluation fails first and
  names them. System users without a login shell get no line: a service's sudo would ask for
  `system_u` with `sysadm_r`, which the policy refuses, so it would fail completely. The
  same holds for a service that runs as a `staff_u` user (or as root mapped to `staff_u`)
  and calls sudo: its sudo fails. A system user with a login shell that may use
  sudo gets the line like a normal user. That is a deploy account in `wheel` or one that a
  sudo rule names. A service account that only has a shell (`postgres`) gets none. The
  module can't read rules by uid, rules for `ALL` and sudo's `extraConfig`. Map such an
  account by name in `security.selinux.logins`.
- `run0` works with an administrator's password. The command runs as root without SELinux's
  limits, as after `sudo run0`. polkit's prompt names the unit and not the command, so type the
  password only if you started `run0` yourself. In a terminal window it also counts for five
  minutes for other programs that you start from the same shell, as with sudo. That includes a
  password typed for `systemctl`. A graphical program that asked keeps the permission for
  itself, without a terminal. With `security.run0.persistentAuth.enable` and `enableRemote`
  the password counts in a shell over ssh too.
- With `security.run0.wheelNeedsPassword = false` every program of an administrator's login can
  become root through `run0`, so keep the password. The same goes for a polkit rule of your own
  that answers `org.freedesktop.systemd1.manage-units` with `YES`, for a `user_u` login as well.
  A rule for a name pattern gives root too, because a unit made at runtime may take any free
  name that matches. A rule for the exact name of a unit that has a file is safe if it also
  checks that `action.lookup("verb")` is `start`, `stop` or `restart`. systemd asks the same
  question before it mounts a directory of the caller into the running service.
- Mapping root or a system user to `staff_u` by name gives a warning. Sudo then fails when a
  service runs it as that user, for root also `sudo -u <user>`.
- She upgrades with `sudo nixos-rebuild switch`, `nh os switch` (which runs each step with
  sudo) or `sudo nh os switch -R` (nh refuses root without `-R`). VM test `enforcing` runs
  the first two the way they run as root.
- What only works unconfined: `sudo -r unconfined_r -t unconfined_t <command>`. So `staff_u`
  confines the account, not root. Whoever can use her `sudo` can become unconfined.
- `user_u` (`user_t`) is the same without `sudo`, `run0` and admin prompts. An administrator (in
  `wheel`, or named by a sudo or doas rule) who gets `user_u`, `guest_u` or `xguest_u`, by name,
  a `%group` or `__default__`, loses `sudo nixos-rebuild` once enforcing. So does one with
  `staff_u` whom only doas lets run any command, because doas changes no role. The evaluation
  warns and names them: map them to `unconfined_u`, or to `staff_u` if they use sudo. In
  enforcing mode, with `users.mutableUsers = false` and no password or SSH key for root, it
  fails instead when no other administrator keeps a role: nobody could change the configuration
  back. Rules in `security.sudo.extraConfig` are text that the check doesn't read. With one
  there, it stays quiet about `staff_u`. For this, an administrator is one with a password or
  SSH key whom a rule lets run any command, or `nixos-rebuild`, as root.
- As on Fedora, `staff_t` leaves its confinement, without `sudo`, by running a container
  runtime (`podman`, `runc`, `crun`). Their domain, `container_runtime_t`, is unconfined.
  `user_t` may only do so with the boolean `user_t_run_containers`, which is off by default.
- CI tests this with GNOME (VM test `desktop-staff`), not with Plasma.

What the module allows a confined login beyond Fedora, and why:

- The bus Home Manager starts at boot may start dconf's service, and her buses may follow
  `~/.nix-profile` to the services of her profile ([research log](https://github.com/WitteShadovv/nixos-selinux/blob/v0.1.0/notes/00-research-log.md) §38).
- Programs that change their own code pages need `execmod` on their file. Bun's single-file
  executables do. Fedora's `selinuxuser_execmod` (on by default) allows it for files in the
  home directory, where such programs are installed there. Here what a login installs is in
  the store, so the module extends the same boolean to the store's types. Set
  `booleans.selinuxuser_execmod = false;` to take it away from both.
- Fedora lets a login watch `/usr` and `/etc` with inotify. Here those files are in
  the store, so a login may watch the store. She may also watch what services leave in
  `/run`, which Fedora only lets her read. A user's `.path` unit needs that.
- bubblewrap's `--disable-userns` (as Flatpak uses it) lowers `max_user_namespaces` inside
  its own user namespace, which the kernel allows only there. Fedora has no type for
  `/proc/sys/user`. It gets the general `sysctl_t`, which a login may not write. Here it has a type
  of its own (`nixos_sysctl_user_t`) that a login may write. Every other sysctl stays as on
  Fedora.
- Her own systemd user units may sandbox themselves (`PrivateTmp=`, `ProtectSystem=`,
  `InaccessiblePaths=`, as NixOS' `systembus-notify` does). Fedora's policy refuses some
  steps of that to a confined login, and the module allows them to `staff_t`. For units with
  `PrivateDevices=` there is [a recipe](recipes.md#a-user-unit-with-privatedevices). For `user_t`
  it stays as on Fedora, so a `user_u` login's own sandboxed units do not start
  ([research log](https://github.com/WitteShadovv/nixos-selinux/blob/v0.1.0/notes/00-research-log.md) §66).
- A login may mount on nearly everything in her home that she may write, and on the
  directory of the Nix daemon's socket, in her own mount namespace. Fedora allows `~` and
  `~/.local/share` only. A bubblewrap sandbox such as flatnix needs it to bind
  `~/.config/dconf` or to hide `~/.gnupg`. So do `CacheDirectory=`, `StateDirectory=` and
  `LogsDirectory=` with `ProtectHome=read-only` in user units. `user_t` and `staff_t` may also
  mount on `/dev/null`, which flatnix puts below the files and sockets that it mounts. The same
  goes for directories of store paths that aren't installed. Programs from nixpkgs'
  `buildFHSEnv` such as `steam-run` hide glibc's `etc` there.
- `user_t` and `staff_t` may start, stop, reload and ask the status of units in
  `/run/user/<uid>/systemd` (`systemd-run --user`, a desktop's `app-*.scope`). Fedora allows
  this for unit files only.
- Admin prompts work for `staff_u` as on Fedora. The program that shows the prompt may connect to
  polkit's helper, which systemd starts and which checks the password in `policykit_auth_t`. In a
  `user_u` login every prompt fails, unlike on Fedora. Use an administrator's login instead.
- Games and video get `/dev/ntsync`, joysticks, `/dev/dma_heap` and `/dev/udmabuf`. NixOS and
  the file's mode still decide who may open them. `userfaultfd` works as the kernel allows it
  without privileges, for faults in user mode only.

What stays closed, unless you [allow it yourself](recipes.md#a-rule-of-your-own):

- The Nix daemon refuses her (`nixForConfinedLogins = false`). Its builds run in
  `nix_build_t`, which may read the whole store and use the network, and the daemon itself
  is unconfined. Through it she would get more than `user_t` may do. The build fails if
  `nix.settings` or `nix.extraOptions` lets her in after all (`allowed-users`,
  `trusted-users`). Other ways to set those (an `include`d file, `NIX_CONFIG`) are not
  checked. Her `sudo` keeps Nix. If you set `nix.settings.allowed-users` yourself, name
  every user who needs Nix. Your list replaces the module's. To add someone to the module's
  list, use `nix.settings.extra-allowed-users`.
- `nixForConfinedLogins = true` lets her use the daemon and undoes much of her confinement.
  She needs it for a profile of her own (`nix-env`, `nix profile`), and so for Home Manager,
  which activates through that profile (the VM test `desktop-staff` sets it). It also lets her
  read Nix's database, which `nh` does to compare two systems.
- `crontab` refuses her because vixie cron would run her jobs unconfined. systemd user
  timers run in her domain.

### Which logins get their context

A login gets its context from `pam_selinux` in the PAM service it goes through. `login`,
`sshd`, systemd's user manager, `run0` and cockpit have it. GDM uses it through `login`. A
session opened through another service (xrdp, a display manager that does not use `login`'s
rules) does not. The build warns of each such service while `logins` confines anyone.
`security.selinux.pamServices = [ "xrdp-sesman" ]` gives it `pam_selinux`.

### Units that run as a login user

This is about units whose `User=` is an account with `isNormalUser`. If such a unit only
runs its own scripts (`script =`, or a script of its own in the store), it runs as that
user's login would. That is `unconfined_t` for an unconfined user and `staff_t` or `user_t`
for a confined one. The module gives these units a PAM session with `pam_selinux` alone,
which takes the context from the policy. What they start gets the user's domains. A unit of a
login user that runs a program keeps the domain the policy gives the program
(`unconfined_service_t` if none), as on Fedora.

Home Manager as a NixOS module works without extra settings. Its unit
`home-manager-<user>.service` runs as the user. A confined login also needs
`nixForConfinedLogins = true`, see above. Details are in the
[research log](https://github.com/WitteShadovv/nixos-selinux/blob/v0.1.0/notes/00-research-log.md), §30, §36 and §37.

## Image-based systems

An image built with nixpkgs' `image.repart`, whose store is an erofs partition, gets its
labels while it is built: `mkfs.erofs` labels the store from the policy's file contexts and
the label manifest. The module does this by itself once the configuration imports the repart
module. Nothing is labelled in the store at run time (it is read-only). Everything outside
it is labelled as on any other system.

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
  erofs-utils with SELinux support) and `image.repart.mkfsOptions.erofs`. With a package of
  your own, put such an erofs-utils first on its `PATH`.
- Another image builder gets the file contexts from
  `security.selinux.store.imageFileContexts` (`mkfs.erofs --hard-dereference
  --file-contexts=<that>/file_contexts --mount-point=/nix/store`).
- `security.selinux.store.readOnlyImage` (derived from the store's file system) turns
  the store labelling at boot and on a switch off.

What is not covered is under [Known gaps](status.md#known-gaps). Details:
`notes/02-design.md` §3.13 and §8.
