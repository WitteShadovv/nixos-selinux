# nixos-selinux: SELinux for NixOS

[![CI](https://github.com/WitteShadovv/nixos-selinux/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/WitteShadovv/nixos-selinux/actions/workflows/ci.yml?query=branch%3Amain)
[![Policy update](https://github.com/WitteShadovv/nixos-selinux/actions/workflows/policy-update.yml/badge.svg)](https://github.com/WitteShadovv/nixos-selinux/actions/workflows/policy-update.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Status: experimental](https://img.shields.io/badge/status-experimental-orange.svg)](#status-and-limits)
[![nixpkgs: unstable | 26.11](https://img.shields.io/badge/nixpkgs-unstable%20%7C%2026.11-5277C3.svg?logo=nixos&logoColor=white)](https://github.com/WitteShadovv/nixos-selinux/actions/workflows/ci.yml)
[![Policy: Fedora targeted](https://img.shields.io/badge/policy-Fedora%20targeted-51A2DA.svg?logo=fedora&logoColor=white)](https://github.com/fedora-selinux/selinux-policy)
[![Binary cache: nixos-selinux.cachix.org](https://img.shields.io/badge/cachix-nixos--selinux-blue.svg)](https://nixos-selinux.cachix.org)

Switch SELinux on in NixOS the way other distributions have it.

- A service that is broken into (nginx, PostgreSQL) reaches only what Fedora's
  policy gives it, even as root. Your own programs run as before.
- The policy is Fedora's targeted policy, unmodified. No policy to write, no kernel patch.
- It costs a reboot that labels every file (minutes), and builds of systemd, PAM and sudo
  with SELinux: from this project's cache, or on your machine after nixpkgs updates.

A *label* is the type of a file, a *domain* that of a process. A *denial* is an access
the policy refuses: *permissive* mode only logs it, *enforcing* blocks it.

**What it does not do:** it does not sandbox desktop applications one by one. Fedora
does not either. By default the programs you start are not confined at all. With a
[confined login](#confining-your-own-login) they share one domain: the system is protected from
them, but each may read all of that user's files, SSH and GPG keys included, and use the
camera, the microphone and the network. Flatpak-style sandboxes are for that; they
complement this.

It does not confine what Fedora has no policy for either: Traefik, Forgejo, Vaultwarden,
Jellyfin, Prometheus and many others run unconfined
(`/run/current-system/selinux/domains/unconfined` names them); systemd's own hardening
options still matter there (`systemd-analyze security` rates each service). And every
domain may read the Nix store: a label does not protect a secret in it.

Contents: [Status and limits](#status-and-limits) ·
[Try it](#try-it) · [Recovery](#recovery) · [Known gaps](#known-gaps) ·
[How it works](#how-it-works) · [Configuration](#configuration) ·
[When something is denied](#when-something-is-denied) ·
[The research behind it](#the-research-behind-it) ·
[Recipes for common problems](docs/recipes.md)

## Status and limits

**Experimental.** Try it on a machine you can reinstall, or in a VM first.

What has been tested:

- NixOS VM tests in CI, on x86_64, for nixos-unstable and nixos-26.11: a server system,
  two store-trust settings, GNOME, KDE Plasma and Xfce desktops (with printing and
  Bluetooth), docker and podman (rootless podman once, by hand), Flatpak's system helper,
  the activation steps of Home Manager as a NixOS module, impermanence, the `/etc` overlay,
  image-based systems.
- Fresh installs on cloud machines (x86_64 and aarch64) with ext4, XFS, btrfs,
  ZFS, a separate `/nix` and a tmpfs root. Deploys with deploy-rs and colmena.
- aarch64 in CI: the enforcing VM test, under emulation (GitHub's arm runners have no
  KVM), for both nixpkgs versions, weekly and before a release. It has passed since
  2026-12-18 (`notes/00-research-log.md` §55, §62–§65); the other VM tests run on x86_64
  only.
- One desktop on bare metal (GDM and Niri, impermanence), since December
  2026. The system is enforcing; the login is mapped to `staff_u`, but `staff_t` is still
  permissive there: its denials are logged, not refused. A confined desktop login is
  enforced only in the GNOME VM test.

What has not:

- Bare metal beyond that one machine. Large stores. Use by many people over weeks.
- aarch64 outside cloud machines: no boards, laptops or servers of our own.
- Desktops other than GNOME, Plasma, Xfce and Niri; NVIDIA drivers; Steam; flatnix.

**Testers wanted.** Especially: laptops and desktops on bare metal (any vendor), aarch64
hardware (Raspberry Pi, Apple silicon with Asahi, ARM servers), ZFS and btrfs root
setups, and anyone who keeps it on for weeks. Please report what you see with the
[denial report](https://github.com/WitteShadovv/nixos-selinux/issues/new?template=denial.yml)
template, or say that
[it works](https://github.com/WitteShadovv/nixos-selinux/issues/new?template=works.yml):
nothing else tells this project so.

Much of this was written with an AI coding assistant (Claude Code), under human
direction, and nobody independent has reviewed it line by line yet. A review of the parts
that boot the machine and label its files is the most useful help:
[what to review first](MAINTAINING.md#what-to-review-first).

## Try it

Before you start:

- You need NixOS 26.11 or unstable, and a way to the boot menu (on a server: the
  provider's console).
- A new machine can have it from its first boot: `nixos-install` and nixos-anywhere take the
  two `--option` lines of step 2. The installer itself needs no SELinux.
- To try it in a VM, install NixOS in one. `nixos-rebuild build-vm`, ISO and netboot
  images keep the store in an overlay, which cannot take labels well. If you use `build-vm`
  for other tests, leave SELinux out of it:
  `virtualisation.vmVariant.security.selinux.enable = lib.mkForce false;`.
- Not together with AppArmor: the kernel runs one of the two.
- With a root that is wiped at boot (impermanence), persist `/var/lib/selinux`
  ([Impermanence](#impermanence)).
- If something goes wrong: [Recovery](#recovery).

### 1. Add the module

In your flake:

```nix
{
  inputs.nixos-selinux.url = "github:WitteShadovv/nixos-selinux";
  inputs.nixos-selinux.inputs.nixpkgs.follows = "nixpkgs";

  outputs = { nixpkgs, nixos-selinux, ... }: {
    nixosConfigurations.myhost = nixpkgs.lib.nixosSystem {
      modules = [
        ./configuration.nix
        nixos-selinux.nixosModules.default
        {
          security.selinux.enable = true;
          # first boot: log what would be denied, block nothing
          security.selinux.mode = "permissive";
        }
      ];
    };
  };
}
```

Without flakes for your system, the `flakes` feature of Nix is enough:

```nix
imports = [
  (builtins.getFlake "github:WitteShadovv/nixos-selinux/<commit>").nixosModules.default
];
```

With npins, `${(import ./npins).nixos-selinux.revision}` in place of `<commit>` takes the
one it keeps (niv: `.rev`). A commit written by hand gets no fixes, and nothing tells you.

### 2. Use the binary cache

systemd, PAM, OpenSSH, sudo, D-Bus and coreutils are rebuilt with SELinux support. On aarch64 the
kernel is too. CI builds them and pushes them to a binary cache. Add it:

```nix
nix.settings = {
  extra-substituters = [ "https://nixos-selinux.cachix.org" ];
  extra-trusted-public-keys = [
    "nixos-selinux.cachix.org-1:wWf/bzd9aI5cugC+gBQiiQVGjwT9FEQwBQdTUmIVLxA="
  ];
};
```

The setting takes effect after the first rebuild. For that one, pass it on the command
line. Run it with `dry-build` in place of `boot` first: what it lists as "will be built"
your machine compiles (`systemd-` 10-30 minutes, on aarch64 `linux-` about an hour).
Leave out `--flake` if your system has none.

```sh
sudo nixos-rebuild boot --flake .#myhost \
  --option extra-substituters https://nixos-selinux.cachix.org \
  --option extra-trusted-public-keys nixos-selinux.cachix.org-1:wWf/bzd9aI5cugC+gBQiiQVGjwT9FEQwBQdTUmIVLxA=
```

Using the cache means trusting this project's key as you trust NixOS' own: Nix cannot
limit a key to certain packages, and what it signs may be installed as root. With the
command line alone you trust it for one rebuild. Without it, your machine builds them.
What counts is the machine that builds: if that is your laptop (`--target-host`, colmena,
deploy-rs, nixos-anywhere), the setting belongs there. From a user who is not in its
`trusted-users`, Nix ignores the two options with a warning.

The build stops if a service runs a program that Fedora confines, and would run it
unconfined. `security.selinux.checks.domains = "warn"` turns that into a warning.

**A small machine** (1-2 GB of memory, a Raspberry Pi) can evaluate and hold it: no more
memory for `nixos-rebuild` than before, about 150 MB of disk, up to 40 MB of logs, some
seconds more for every rebuild. It cannot compile systemd or, on aarch64, a kernel, and the
cache has only NixOS' default kernel, not a board vendor's. If `dry-build` lists them, build
on another computer of its architecture: `nixos-rebuild boot --target-host root@<machine>`.

The cache only has what CI built for the nixpkgs revisions it tested. For a first try on
unstable you can take the revision CI builds, with `inputs.nixpkgs.follows =
"nixos-selinux/nixpkgs";` in place of your `inputs.nixpkgs.url` and of step 1's `follows`
line. It moves once a month, and so do your security updates.

### 3. Reboot

Reboot into the generation step 2 built. The kernel needs SELinux enabled at boot. The
first boot labels the store and all other files before anyone can log in. That takes from
under a minute to several minutes, by the disk and the number of files; the console shows
the progress (Plymouth's splash screen ends for it), and a server does not answer SSH until
it is done: do not reset it before. `df -i` counts the files beforehand; a cloud machine
labelled 10,000 a second, a spinning disk is slower. If it is cut off, the next boot starts
over (three times at most); the generation from before still boots.

### 4. Check it

Use the machine as usual for a few days. Then:

```sh
sudo selinux-audit
```

At the end it lists what to look at before you enforce, and the command that explains it.
Go on when nothing on that list concerns something you use. It knows only what has run so far.
Until you enforce, each new terminal of root and `wheel` reminds you of it.

See [What servers usually need](#what-servers-usually-need) or
[What laptops and desktops need](#what-laptops-and-desktops-need) first.

### 5. Enforce

Try it first: `sudo setenforce 1`, and use the machine: a new login, `sudo`, your
services. A reboot undoes it.

On a machine you only reach over the network, have it undone by itself, in case you
lock yourself out:

```sh
sudo systemd-run --on-active=15min --unit=undo-enforcing setenforce 0
sudo setenforce 1
sudo systemctl restart sshd   # it reads its host keys only when it starts; open logins stay
# once a new login and sudo work:
sudo systemctl stop undo-enforcing.timer
```

If sshd does not start, `sudo setenforce 0` and start it again from the login that is still
open; `sudo selinux-why sshd` has the reason. What only a boot shows (the network, a tunnel),
you can try in one that a reset undoes:
[A machine you only reach over ssh](docs/recipes.md#a-machine-you-only-reach-over-ssh).

Then remove the `mode` line (the default is enforcing) and run `sudo nixos-rebuild
switch`. The switch itself starts enforcing, and so does every boot after it. Keep a root
shell open meanwhile, and reboot once while you can reach the boot menu: the permissive
generation is still there.

[CHANGELOG.md](CHANGELOG.md) says what a later update needs from you.

**Several machines:** put `enable`, booleans, ports and aliases into the module they share,
and only `mode = "permissive"` into each host. Remove that line where `selinux-audit` has
nothing left to look at. To be told when one of them stops enforcing or lacks labels:
[A machine nobody watches](docs/recipes.md#a-machine-nobody-watches).

If something is denied, see [When something is denied](#when-something-is-denied), and
please report it. It is a missing label in this module, or a known gap.

## Recovery

### The machine does not boot, or nobody can log in

If a text console (`Ctrl+Alt+F3`) or ssh still lets you in: `sudo setenforce 0`, and go on
with step 3.

1. Choose the previous generation in the boot menu. After [Try it](#try-it), that is the
   permissive one.
2. Or edit the entry (`e` in systemd-boot and GRUB) and add `enforcing=0 autorelabel` to
   the kernel command line. That boot is permissive and labels every file again, which
   takes minutes. If the next normal boot works, labels were missing, and you are done.
   A board with U-Boot (Raspberry Pi) has no editor: put its card into another Linux computer
   and add them to the first `APPEND` line of its `/boot/extlinux/extlinux.conf`.
   Where the editor is turned off or the command line is signed: boot a rescue system,
   `nixos-enter`, set `security.selinux.mode = "permissive";`, `nixos-rebuild boot`.
3. `sudo selinux-why --all` explains what was denied, in the boot that failed too. If that
   one died early: `sudo journalctl -k -b -1 | sudo selinux-why -`.
   Common causes and their fixes: [docs/recipes.md](docs/recipes.md).
4. Fix the configuration, and `nixos-rebuild switch`. If you cannot find the cause, set
   `security.selinux.mode = "permissive";`, rebuild, and
   [report it](https://github.com/WitteShadovv/nixos-selinux/issues/new?template=denial.yml).
5. Files you write from a rescue system may lack labels. `nixos-enter` has the next boot
   relabel everything. Without it, run `touch /mnt/.autorelabel`.

### Why a fix stays permissive until the next boot

A switch changes the mode only if the new generation declares another one than the last.
After `enforcing=0` or `setenforce 0`, a switch that fixes the problem therefore keeps the
system permissive, and the next boot enforces again.

### A switch fails

A switch whose SELinux steps fail (the policy does not load, booleans or labels cannot
be set) still does what it can. It says what failed and exits non-zero, so
`nixos-rebuild` reports the failure. It does not go from permissive to enforcing then,
nor while the relabel of the first boot is not done. The next boot of that system does
enforce, so repair that first. `nh` and deploy-rs go back to the old system when a switch
fails: repair, and switch again.

### The relabel gave up

A full relabel that fails or never finishes (out of memory, power loss) is counted.
After three, it gives up: it writes `/var/lib/selinux/relabel-gave-up`, new terminals of
root and `wheel` members warn, `selinux-audit` exits with 1, and `selinux-relabel-mounts`
fails at every boot. Then:

- `/var/lib/selinux/relabel-failures` lists the files it could not label, and btrfs
  subvolumes it could not find;
- `/var/lib/selinux/relabel-report.json` has how long it took.

### Moving to another disk, or labelling everything again

- **After any restore, copy or repair, when in doubt:** `sudo touch /var/lib/selinux/autorelabel`,
  and reboot. Everything is labelled again; labels set by hand are lost.
  Fedora's `/.autorelabel` works too, but not on a root that is wiped at boot.
  `autorelabel` on the kernel command line does it for that boot.
- For files restored into a running system, `sudo restorecon -R <path>` is enough. A copy of
  the whole system without labels is noticed at boot, and labelled without your doing.
- To keep the labels in a copy, as root: `rsync -aX`, `cp -a`, or `tar --xattrs
  --xattrs-include='*'` to pack and to unpack (NixOS' tar ignores `--selinux`).
- An overlay's `upperdir`, `workdir` and `lowerdir` in a place the policy does not know
  (`/data/home` for an overlay on `/home`) are left out, and the log names them. With
  `security.selinux.pathAliases."/data/home" = "/home";` that directory is labelled too.

### `SELinux is configured but not active`

After the first `nixos-rebuild switch` to SELinux (instead of `boot`), logins say
`SELinux is configured and starts with the next boot`. That is expected: reboot.

If the warning shows after a reboot (and the unit `selinux-inactive` failed), the kernel
runs without SELinux. Causes: a custom kernel built without `CONFIG_SECURITY_SELINUX`, or an `lsm=`
on the command line that leaves selinux out (or `selinux=0`, where the kernel honours
it). Nothing is enforced or labelled until that is fixed.

The evaluation refuses what it can see in the configuration: `selinux=0` or an `lsm=`
without selinux in `boot.kernelParams`, and a systemd, PAM or D-Bus package built without
SELinux (a PAM without `pam_selinux.so` would stop every login). It warns about
`enforcing=0` in `boot.kernelParams` while `security.selinux.mode = "enforcing"` (set the
mode instead), and about sudo or OpenSSH built without SELinux. Each message names the
option to fix.

### Turning it off

Remove the module and its options (for a while only: set `security.selinux.enable = false`),
run `nixos-rebuild boot`, and reboot. Or boot a generation without SELinux. After a live
`switch` the kernel runs SELinux until you reboot, in permissive mode. deploy-rs, colmena
and others that do not use `nixos-rebuild` or `nh` (or with `NIXOS_REBUILD_NO_SYSTEMD_RUN`
or `NH_NO_SYSTEMD_RUN` set): do not switch live to a generation without this module; it
stays enforcing, and nobody may be able to log in.

What stays does no harm: the labels, `/var/lib/selinux`, `/nix/var/nix/selinux` and
`/var/log/audit` (up to 40 MB). The first boot after you turn it on again labels
everything, as the first time.

Do not try SELinux in a specialisation (a second boot entry next to the one without
it). Every boot of the SELinux entry after a boot of the other one relabels everything
again. Turn it on in the configuration you boot, in permissive mode.

## When something is denied

```sh
sudo selinux-why nginx   # what this service was refused, and what would allow it
sudo selinux-why         # everything refused in this boot (--all: in every boot on record)
sudo selinux-audit       # the whole system: mode, labels, services outside their domain
sudo setenforce 0        # is it SELinux at all? permissive until reboot (see Recovery)
```

A service that logs "Permission denied" although owner and mode are right was probably
refused by SELinux; its own log does not say so. [docs/recipes.md](docs/recipes.md) has
the fixes for the common cases: reverse proxies, moved data, secrets, container volumes,
backups, SSH keys.

`selinux-why` checks the file's label, `pathAliases`, `ports` and the booleans, and prints
the line that would allow the access, that none does, or that the denial is known and
harmless (`tools/known-denials.txt`). Its last resort is to stop confining that one
service (`permissiveDomains`). Reading this boot's log, it first shows the mode, a pending
or failed relabel, and booleans set at run time. The last line counts the denials by fix.
It reads `ausearch` output or `audit.log` lines too (`selinux-why FILE`, or `-` for
stdin; a name that is a service's is the service, `./name` the file); `--json` prints the
same as JSON. It makes no guesses: what it cannot check, it says it could not check.

It also prints SELinux errors that are no denials, as they were logged: the policy refused
a context or a transition (a `logins` entry with a role its SELinux user may not have, a
bad `SELinuxContext=`), and a login or a service fails with no denial in the log.

Denials hidden by the policy's `dontaudit` rules are not logged at all.
`security.selinux.policy.disableDontaudit = true` shows them. The enforcing tests switch
to such a policy and check that it logs only denials reviewed as harmless (log §48).

**Your own scripts** (a unit's `script`): a program in them that Fedora confines as a
service runs in that service's domain: a backup's `rsync` may not read home directories
([recipe](docs/recipes.md#backups-with-rsync)).

**A lasting workaround:** make the refused domain permissive
(`security.selinux.permissiveDomains = [ "httpd_t" ];`), or the whole system
(`security.selinux.mode = "permissive"`). Everything keeps working, and every denial is
still logged; `selinux-audit` names those domains. Please report it with the
[denial report](https://github.com/WitteShadovv/nixos-selinux/issues/new?template=denial.yml)
template: the output of `sudo selinux-why` is usually enough to tell a wrong label from a known gap.

### What servers usually need

Nothing for Jellyfin, Immich, Vaultwarden, Home Assistant, Forgejo, Paperless, Matrix,
Traefik, AdGuard Home, Transmission, Prometheus, restic, borg and most other applications:
Fedora has no policy for them, so they run unconfined, on any port and with data in any
directory. Confined is what they stand on: nginx, Caddy, HAProxy, PHP, databases, Redis,
Samba, DNS and mail servers, Grafana, containers. These may need a line (below
`security.selinux`):

| You run | Line |
|---|---|
| nginx or Caddy in front of an application's port; PHP that uses the network (Nextcloud's apps, mail) | `booleans.httpd_can_network_connect = true;` |
| Caddy, for its admin port | `ports = [ { port = 2019; type = "http_port_t"; } ];` |
| HAProxy in front of an application's port | `booleans.haproxy_connect_any = true;` |
| Redis with a name (`services.redis.servers.<name>`, as Nextcloud, Immich and Paperless make one) | the two `pathAliases` that the build prints (`STATE`) |
| MongoDB | `pathAliases."/var/db/mongodb" = "/var/lib/mongodb";` |
| Samba shares | `booleans.samba_export_all_rw = true;` |
| rsync shares | `booleans.rsync_export_all_ro = true;` |
| Grafana with Prometheus | `booleans.grafana_can_tcp_connect_prometheus_port = true;` |
| Grafana with Loki | `ports = [ { port = 3100; type = "grafana_port_t"; } ];` |
| unbound or dnsmasq on another port, behind AdGuard Home | `ports = [ { port = 5335; type = "dns_port_t"; } ];` |
| a confined service whose data is on another disk or in an unusual place | `pathAliases."/tank/mysql" = "/var/lib/mysql";`, see [the recipe](docs/recipes.md#data-in-another-place) |

- **nginx:** if all your applications are on 8080, 8123, 8443 or 9000,
  `httpd_can_network_relay` is enough, and does not open databases or mail. An application
  that runs unconfined behind a unix socket is refused with every boolean; use a port
  (PHP-FPM runs in nginx's domain and is not affected).
- **Containers:** a host directory needs `:Z` (this container alone) or `:z` (several), or
  an alias if the host's services use it too: [recipe](docs/recipes.md#container-volumes).
- **Containers that need the host:** one that talks to `docker.sock`, `podman.sock` or the
  host's Nix daemon, or runs programs from the host's store, needs
  `--security-opt label=disable` (compose: `security_opt: [ "label=disable" ]`). So does a
  devcontainer under docker, which mounts the project without `:Z`:
  `"runArgs": [ "--security-opt=label=disable" ]`.
- **Secrets below `/run`** (`/run/keys`, sops-nix, agenix): many confined daemons may not read
  them yet, nginx (`basicAuthFile`) among them. **ACME certificates:** nginx, Caddy, Apache
  and Dovecot may read them, HAProxy and others not yet. Look for both in `selinux-why`
  before you enforce ([recipe](docs/recipes.md#secrets)).
- **SFTP:** NixOS' default works. `internal-sftp` in a `ChrootDirectory` may not transfer
  files: Fedora's policy gives sshd's own process no access to them. Stay permissive, or
  add the rules that `sudo audit2allow -a -r` prints to `policy.extraRules`. Without a chroot
  it may write to home directories only.
- **A forwarded ssh agent** works for a login that has a `~/.ssh` directory, not for
  confined logins.
- **OpenVPN** reads its configuration and keys from `/etc/openvpn`, not from `/root`.
- **extra-container, microvm.nix** and other tools that have systemd start what is not
  part of the system configuration: `security.selinux.store.trust = "everything";`.

### What laptops and desktops need

Usually nothing: what you start after a normal login runs unconfined, as on Fedora.
What to know:

- **A security key** (`security.pam.u2f`) works for login and `sudo`. In the desktop's own
  administrator prompt (polkit) the policy refuses it: type the password there.
- **Warnings of a failing disk** (`services.smartd`) do not reach your terminals, since
  the policy hides the list of logins from smartd. On a desktop add
  `services.smartd.notifications.systembus-notify.enable = true;`.
- **MPD as a system service** that plays from your home:
  `security.selinux.booleans.mpd_enable_homedirs = true;`.
- **External disks, and a home that is only opened at login**, keep the labels they have,
  or none. Your own login does not mind. A confined one (`staff_u`) may be refused there:
  `sudo restorecon -R <directory>`.

### Your own services

A service that Fedora's policy does not know runs unconfined, as on Fedora. systemd's
hardening options (`ProtectSystem=`, `NoNewPrivileges=` ...) work as ever. Its program has
to come from the configuration: systemd may not start one from `/home`, `/srv` or
`/var/lib`, nor one you have just built
([recipe](docs/recipes.md#a-program-you-built-run-from-a-unit)).

To confine it, copy [`examples/myapp`](examples/myapp) (two short files), put your
program's name for `myapp`, and add:

```nix
security.selinux.policy.packageModules.myapp = ./myapp;
security.selinux.permissiveDomains = [ "myapp_t" ];   # until the rules are complete
```

The file contexts name `/usr/bin/myapp`, not the store path: the module applies them to
`bin/myapp` of a package. Use the service, add the rules that `sudo selinux-why --all`
shows to be missing (`audit2allow -R` writes them), and remove the second line. The build
says in which domain the service will run.

A program that happens to have the name of a daemon Fedora knows (`router`, `motion`) gets
that daemon's domain. `security.selinux.fhsEquivalents = [ { path =
"${pkg}/bin/router"; fhs = "/usr/bin/my-router"; } ];` gives it another name.

A unit of your own around a program that Fedora confines (`redis-server`, `postgres`, `nginx`)
runs in that daemon's domain, with its directories and ports only. For one that works in a
project directory take a user unit (`systemd.user.services`): it runs as what you start
yourself. The system's nginx, PostgreSQL and Redis do not see `/home` at all, whatever
SELinux allows (`ProtectHome=`, and no denial is logged). A site you work on goes below
`/srv/www`, which the policy knows; run `sudo restorecon -R /srv/www` after you made it.

### Fedora's commands and their options here

`/etc/selinux` is part of the system generation and read-only. The tools that change the
installed policy do not work. Declare under `security.selinux` what they would record:

| On Fedora | Here |
|---|---|
| `setsebool -P httpd_can_network_connect 1` | `booleans.httpd_can_network_connect = true;` |
| `semanage login -a -s staff_u alice` | `logins.alice = "staff_u";` |
| `semanage port -a -t http_port_t -p tcp 8900` | `ports = [ { port = 8900; type = "http_port_t"; } ];` |
| `semanage permissive -a httpd_t` | `permissiveDomains = [ "httpd_t" ];` |
| `semanage fcontext -a -e /var/www /srv/www` | `pathAliases."/srv/www" = "/var/www";` |
| `semanage fcontext -a -t <type> '<path>'` | `policy.extraFileContexts` (`<path> gen_context(system_u:object_r:<type>,s0)`) |
| `semodule -i local.pp` | `policy.extraModules = [ ./local.pp ];`, or the rules in `policy.extraRules` |
| `dnf install mysql-selinux` (a policy module in source form) | `policy.packageModules.foo = ./dir;` (`./dir/foo.te`, and `foo.if`, `foo.fc` if it has them) |
| `semodule -DB` | `policy.disableDontaudit = true;` |
| `fixfiles onboot` | `touch /var/lib/selinux/autorelabel`, or `/.autorelabel` (or `autorelabel` on the kernel command line) |
| `setsebool httpd_can_network_connect 1` | the same: until the next boot, or a switch that changes the boolean's declared value or its default in the policy |

`extraRules` takes policy text as `audit2allow -r` or `-R` prints it. Keep it to what you
understand.

Fedora's tools for looking are installed. They read this system's policy and store:

```sh
sudo audit2why -a                          # each denial: missing rule, boolean, or constraint
sudo audit2allow -a -r                     # the rules that would allow them
sudo audit2allow -a -M local               # ... as local.pp, for policy.extraModules
sudo audit2allow -a -R                     # ... as calls of the policy's interfaces
sudo semanage boolean -l                   # booleans, their values and descriptions
sudo semanage port -l -C                   # what security.selinux.ports declares
sudo semodule -l                           # the modules linked into the policy
sudo sepolicy booleans -b httpd_can_network_connect
sudo sepolicy manpage -d httpd_t -p /tmp   # /tmp/httpd_selinux.8, made on demand
sudo sepolicy interface -l                 # the interfaces audit2allow -R can call
```

- `semanage`'s commands that would change the store (`-a`, `-m`, `-d`, `import`,
  `module --remove`, ...) stop with a message that points to the options above.
- Where audit2why advises `setsebool -P`, set the boolean in `security.selinux.booleans`.
- Also as usual: `getsebool -a`, `seinfo --portcon 2222`, `seinfo --permissive`,
  `sestatus -v`, `restorecon -n -v <path>`.
- `restorecon` and `matchpathcon` work outside the store only. `/nix/store` is
  `<<none>>` in the file contexts: its labels come from the label manifest each
  generation carries.
- `sudo selinux-relabel-store` applies the running generation's manifest again.
  `sudo selinux-relabel-store /run/current-system --deep` also checks every entry of the
  system's paths, not only their top-level label.

Not available here:

- `audit2allow -R -M` (a module made of interface calls): it needs Fedora's
  `/usr/share/selinux/devel/Makefile`, which is not installed. Put what
  `audit2allow -R` prints in `policy.extraRules` instead.
- Building what `sepolgen` (`sepolicy generate`) writes, for the same reason. It also
  leaves out the library calls it would find with `nm` (binutils), which is not
  installed either.
- Fedora's prebuilt man pages for each domain (`sepolicy manpage -a`). Make one with the
  command above.

## Known gaps

- **Postfix does not deliver mail in enforcing mode.** NixOS keeps its queue in
  `/var/lib/postfix`, where the policy does not expect it, and part of that is not even
  logged. On a mail server, or one that sends its alerts through Postfix, stay permissive.
- **Some domains are permissive in Fedora's policy itself** (`seinfo --permissive` lists
  them). The one most machines have is `dhcpc_hook_t`, the scripts dhcpcd runs.
- **tomcat runs unconfined**, on purpose. Fedora confines it, but NixOS starts it and
  lays out its files differently, and mapping that would need upkeep. `selinux-audit`
  names it.
- **Untested:** Plasma with a `staff_u` login; systemd-sysusers in place of userborn; and
  what [Status and limits](#status-and-limits) lists.
- **The protection against the store optimiser is a stopgap.** `nix-store --optimise`
  hard-links identical files, and a hard link has one label. Any user could add a copy
  of a daemon's program to the store and strip its confinement that way. The labeller
  prevents it by putting the system's files into `/nix/store/.links` itself. That relies
  on the layout of `.links`, an internal of Nix. It stays until Nix itself keeps files
  with different labels apart (`upstream-proposals/`). A Nix that changed that layout
  would keep the labels right but lose the protection.
- **Waydroid does not work in enforcing mode.** Android's programs talk through `binder`,
  which the policy allows nobody. Fedora allows it in a package of its own
  (`waydroid-selinux`), which is not included here.
- **`services.envfs`** makes `/bin` and `/usr/bin` a FUSE file system. Logins may use it,
  many confined services may not, `/bin/sh` included (PostgreSQL's `archive_command`).
  `programs.nix-ld` has no such problem.
- **File systems mounted with `x-systemd.automount`** are never relabelled
  automatically. Run `restorecon -R <mount point>` by hand. One with `nofail` may not be
  mounted when the relabel runs.
- **Image-based systems:** no squashfs store; specialisations inside an image carry the
  default system's labels only; a read-only root holding `/etc` together with
  `system.etc.overlay` is untested; no `/usr/share/zoneinfo` on a verity store.
- **Encrypted disk and the first boot:** the full relabel runs in the initrd. On that
  boot, what uses the passphrase systemd caches after unlocking (for about two and a
  half minutes) misses it: GDM's
  autologin cannot unlock the GNOME keyring, which asks for its password once.

Details: `notes/02-design.md` §6 and §8.

## How it works

Short version: build Fedora's policy unmodified. Compute the
labels of the system closure at build time, by looking every store file up under its
FHS-equivalent path. Write them as ordinary xattrs from the initrd, before the policy is
loaded.

The NixOS-specific policy for the base system is small: some general rules, a
domain for the Nix daemon, one for its builds (`nix_build_t`, `nix_hook_t`), and a few
file contexts (`modules/selinux.nix`).

### What differs from Fedora

Details: `notes/02-design.md` §6.

- **Only the system counts as installed software** (`store.trust = "system"`, the
  default since December 2026). On Fedora only what root installed does. What a user
  adds to the store is `nix_store_t` until a system generation containing it is
  activated, and a confined daemon does not execute it. Each switch labels the new
  paths of its closure. The first boot labels all of it, in the initrd: for a desktop
  (about 120,000 files) a few minutes in a VM without KVM, much less on hardware.
  `store.trust = "everything"` makes every store path installed software, so switches
  skip that work.
- **Transitions under NoNewPrivileges are allowed for everything but login users**
  (`policy.nnpTransitions`). NixOS sets `NoNewPrivileges=` on far more units than the
  policy was written for. A sandboxed application of a user stays in its domain.

### What differs from NixOS without SELinux

Besides the labels: auditd is switched on, as on Fedora. Without it
(`security.auditd.enable = false;`) denials are in the kernel log only:
`sudo journalctl -k -b | sudo selinux-why -`. The store is mounted without
`nosuid`, as domain transitions need that (Nix keeps setuid files out of the store). `/usr/share/zoneinfo` exists, a link to `/etc/zoneinfo`. Most domain
transitions start the new program with AT_SECURE, and glibc then ignores `TZDIR`. It
looks a zone name in `TZ` up in that directory instead.

### Policy updates

The policy is the build that the newest released Fedora ships in its stable updates,
pinned by commit. So are container-selinux and the per-package modules
(`policy.packageModules`). A weekly workflow:

- moves them to that Fedora's newest stable updates (`tools/fedora-stable.py`);
- runs all of CI on the result;
- opens a pull request with what changes in the compiled policy (`sediff`).

It is merged by hand, after a look at the new rules.

### Labels across switches and boots

- Generations with SELinux share their labels. Switching between them, or booting an
  older one, labels only the store paths new to it. It relabels only what a change of
  the file contexts touches, never everything (VM test `enforcing`).
- A generation whose policy brings new types (a policy update, a new per-package module)
  is labelled before the switch, while the old policy is still loaded. Files of the new
  types keep their old label for that moment (with `store.trust = "system"`, the
  untrusted one). They get their own once the new policy is loaded: during activation
  with `switch`, at the next boot with `boot`. The labeller says how many it left
  (`... path(s) deferred`).
- When a policy update changes the file contexts, each switch and boot relabels only
  the directories the changed specs can match. A change that can match too much (`/`,
  `/home`, `/var` and the like, or more than 50 directories) is not applied by itself.
  The switch says so, and new shells of root and `wheel` members warn (from
  `/var/lib/selinux/relabel-pending`), until `sudo touch /var/lib/selinux/autorelabel`
  and a reboot apply it.
- `nixos-enter` and `nixos-install` leave the host's policy, booleans and mode alone.
  The installation they enter is labelled when it boots (VM test `nixos-enter`).

### The full relabel

The next boot with SELinux relabels everything if a boot in between ran without it. A
generation with this module records that itself. For one from before SELinux was turned
on, the journal's record of that boot tells (with a persistent journal, the default).
The first boot with SELinux does the same pass.

- It walks every file outside the store, once. Its cost depends on how many files there
  are, not on the store.
- It sets every label to what the policy says, as `fixfiles -F onboot` does on Fedora.
  A label set with `chcon` does not survive it, also not one of the types Fedora's
  relabel keeps (`customizable_types`, such as `container_file_t`). Declare a label
  that is to stay in `policy.extraFileContexts`.
- It reaches every file system the initrd mounts, and the btrfs subvolumes in them that
  are not mount points. It leaves out, each with a line in the log: read-only
  subvolumes (such as a snapper snapshot), which cannot take labels; and snapshots,
  whose files keep the labels of what they were taken of (as on Fedora, whose setfiles
  stops at every subvolume).
- File systems mounted only after the initrd (a `/home` that is not `neededForBoot`,
  ZFS datasets that `zfs-mount.service` mounts) are labelled by
  `selinux-relabel-mounts.service` in the same boot, after `local-fs.target` and before
  `sysinit.target`. It walks each one once after every full pass (and once on systems
  upgraded from a version without it). `/var/lib/selinux/relabelled-mounts` records what
  has been walked. If a walk fails, it is not retried, and logins are told until a
  full pass goes through. A file system first mounted later is walked at the next boot
  that has it mounted by then.

### Impermanence

- Persist `/var/lib/selinux`, the record of what has been labelled.
- The one-off relabel runs in the initrd, before impermanence's bind mounts exist. It
  finds them in `fileSystems` and `systemd.mounts`, and labels each persisted directory
  at the path where it is used (`/var/lib/NetworkManager`, not
  `/persistent/var/lib/NetworkManager`).
- What a switch writes into a persisted directory below `/etc` (NetworkManager's
  dispatcher scripts in `/etc/NetworkManager`) is labelled after activation, as the rest of `/etc` is, and again
  on every boot, once those directories are mounted.
- The source of every bind mount is an alias of its mount point
  (`file_contexts.subs`). Whatever labels it by the source's path gives it the label of
  the place it is used: a tmpfiles `z /persistent/home/<user> ...` rule, or a
  `restorecon -R /persistent`.

### The `/etc` overlay and nixos-init

NixOS' `/etc` overlay (`system.etc.overlay.enable`, mutable or immutable) and nixos-init
(`system.nixos-init.enable`) work (VM tests `etc-overlay`, `etc-overlay-immutable`,
`nixos-init`).

- Not with nixpkgs' `bashless` profile: the module's scripts are bash, and the profile
  refuses a system with bash in it when it is built.
- The module builds the overlay's image itself, with the labels in it, by NixOS' own
  steps. Should nixpkgs change those, the build stops and says so.
- What is written to a mutable `/etc` is labelled as `/etc`, and so are userborn's files.
- Switch as nixos-rebuild does (it runs the switch through systemd). The switch mounts
  `/etc` anew, and the overlay checks every access also against whoever mounted it.
- On an immutable `/etc`, sshd cannot create its host keys in `/etc/ssh`. Keep them
  elsewhere, labelled like `/etc/ssh`:

```nix
services.openssh.hostKeys = [
  { type = "ed25519"; path = "/var/lib/ssh/ssh_host_ed25519_key"; }
];
security.selinux.pathAliases."/var/lib/ssh" = "/etc/ssh";
```

systemd-sysusers in place of userborn is set up the same way, but not tested.

### Store file names and labels

Store files get their type from their name. So any package that ships a program called
`passwd`, `su`, `mount`, `sshd`, ... gets that program's privileged type.
`$toplevel/selinux/labels/collisions.tsv` lists every store file that got such a type
(those programs' exec types and the `*shadow*` types). It marks `COLLISION` where
packages of different names got the same one. It is a report; nothing fails on it.

A file whose name has a control character (a line break, a tab), a Unicode line
separator or a byte that is not UTF-8 never gets a type of its own: it keeps the store
default. Such a name could not be written as one line of the label manifest. Every tool
that reads the manifest takes a line only if it is one context and one path below the
store. At build time any other line stops the build. On a machine (the labeller at boot,
activation and before a switch, and `selinux-why`) such a line is dropped with a warning
and its path keeps the store default; the rest is applied. So a switch back to a
generation built before names were checked still works. The labeller also drops such a
line from its own record of earlier runs and leaves that path alone.
The format is in `tools/selinux_lib.py`.

### Fedora's per-package policy modules

Fedora keeps the policy of some services in a package of its own: `mysql-selinux` for
MariaDB, `fail2ban-selinux`, `flatpak-selinux`, `cockpit-ws-selinux`, `frr-selinux`,
`grafana-selinux`, `usbguard-selinux`. Here their modules are built into the policy,
unmodified, whether the service is enabled or not (`policy.packageModules`).

- These services run in Fedora's domains: MariaDB in `mysqld_t` (VM test `enforcing`);
  fail2ban, grafana, cockpit, frr, usbguard and flatpak's system helper in theirs (VM
  test `package-modules`).
- MariaDB's server and usbguard's rule files each need a path equivalence in the
  module, as NixOS puts them elsewhere.
- Left out: `tpm2-abrmd-selinux` (nixpkgs' tpm2-abrmd is a wrapper script its domain may
  not run) and `passt-selinux` (nixpkgs' `pasta` is a symlink to `passt`, so it would
  get passt's label). See `notes/02-design.md` §8.
- Evaluating the flake fetches these sources too, cockpit's and flatpak's whole trees
  (about 40 MB) among them.

### Containers and guests

They are kept apart as on Fedora. The containers of podman (also rootless) and of the
system's docker run in `container_t`, libvirt's guests in `svirt_t`, each with categories
of its own. A volume given with `:Z` is labelled for its container alone. **Containers
made before SELinux was on stay unconfined** until you make them anew
(`docker compose up -d --force-recreate`): `selinux-audit` lists them, and those that run
with `--privileged`. Not confined either: the containers of rootless docker, NixOS
containers (`containers.<name>`), and the pods of k3s, containerd and CRI-O, whose own
SELinux setting is off by default (`enable_selinux`, `selinux`).

**Guests run as root on NixOS**, on Fedora as the user `qemu`. Fedora's policy lets a guest's
process write to FAT file systems (`virt_use_usb`), and `/boot` is usually one: a guest that
breaks out of qemu could replace the host's kernel. For guests you do not trust, set
`virtualisation.libvirtd.qemu.runAsRoot = false;` (its text says what existing guests need).

With SELinux enabled, the module turns on docker's SELinux support (`selinux-enabled`)
and builds libvirt with its SELinux driver, which nixpkgs leaves out. libvirt then comes
from your build (or the project's cache), not from nixpkgs' cache.

## Configuration

The options you are most likely to need (all under `security.selinux`):

| Option | Default | What |
|---|---|---|
| `mode` | `"enforcing"` | or `"permissive"`: log denials, block nothing |
| `booleans` | `{ }` | Fedora's booleans, e.g. `{ httpd_can_network_connect = true; }` |
| `logins` | `{ }` | map users to confined SELinux users, e.g. `{ bob = "user_u"; }` |
| `ports` | `[ ]` | port labels, e.g. `[ { port = 8900; type = "http_port_t"; } ]` for nginx on 8900; the ports of `services.openssh` get theirs by themselves |
| `permissiveDomains` | `[ ]` | domains that log instead of refusing while the rest enforces, e.g. `[ "httpd_t" ]` |
| `nixForConfinedLogins` | `false` | the policy keeps confined logins from the Nix daemon (through it they could have anything run unconfined); `true` lets them in |
| `nixBuildDomain` | `true` with Nix, `false` with Lix | builds run in a confined domain, `nix_build_t`: the store, their output and build directory, the sandbox's devices, the network; not home directories, other files, other processes or labels (`notes/02-design.md` §6). `false` for builds that need more: a GPU, NixOS tests with `containers`, `sandbox-paths` |
| `pathAliases` | `{ }` | label a directory like another path, e.g. state you persist elsewhere |
| `relabelAfterSetup` | `true` | relabel what a service's NixOS setup script (`preStart`) created, before the service starts |
| `checks.domains` | `"error"` | fail the build if a service would run unconfined or be refused (`"warn"`: list them on activation; `checks.ignoreUnits` to accept one); the services without a domain of their own are listed in `$toplevel/selinux/domains/unconfined` |
| `policy.packageModules` | Fedora's per-package modules | policy modules Fedora ships with the package they confine (MariaDB, fail2ban, ...); `{ cockpit = null; }` leaves one out |

### Confining your own login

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
  serial adapters (`/dev/ttyUSB0`), the unix socket of a service that Fedora has no policy
  for (`tailscale status`), and starting `postgres` or another confined daemon of the
  system's packages herself.
- `sudo` takes her to `sysadm_t`, `staff_u`'s administrator role. The module gives sudo
  `Defaults:alice role=sysadm_r, type=sysadm_t`.
- She upgrades with `sudo nixos-rebuild switch`, `nh os switch` (which runs each step
  with sudo) or `sudo nh os switch -R` (nh refuses root without `-R`). VM test
  `enforcing` runs the first two the way they run as root.
- What only works unconfined: `sudo -r unconfined_r -t unconfined_t <command>`.
- `user_u` (`user_t`) has no `sudo` and may listen on no port. Do not map someone to
  `sysadm_u` who logs in over ssh: sshd refuses that role (`ssh_sysadm_login`).
- `nixos-rebuild --target-host alice@host` fails at the copy, as she may not use the Nix
  daemon there. Deploy as root or with an unconfined user.
- Her configuration is a way to root: a program that may write her files can add a line to
  a NixOS configuration in her home, and her next rebuild runs it as root. Keep it in
  `/etc/nixos`, owned by root (`sudoedit`), or read the changes before you rebuild.
- Stricter: map the everyday account to `user_u`, without `wheel`, and administer from a
  second one mapped to `staff_u`, logged in on its own (not with `su`). A program of the
  first can then not wait for a `sudo`.
- As on Fedora, `staff_t` leaves its confinement, without `sudo`, by running a container
  runtime (`podman`, `runc`, `crun`): their domain, `container_runtime_t`, is unconfined.
  So does access to a running one (the group `docker`). If she needs no containers, close
  the first way: `security.selinux.policy.extraModules = [ ./no-containers.cil ];`, with
  `(deny staff_t container_runtime_t (process (transition)))` in that file. It does not
  close everything that Fedora leaves open to `staff_t`.
  `user_t` may do so only with the boolean `user_t_run_containers` (off by default;
  `notes/02-design.md` §8).
- Tested enforcing with GNOME (VM test `desktop-staff`), and with `staff_t` permissive on
  one Niri desktop. Plasma
  as `staff_u` is not tested.

Beyond Fedora, the module lets her use the D-Bus services of her profile, watch files in
the store, run programs there that change their own code pages (`execmod`;
`security.selinux.booleans.selinuxuser_execmod = false` takes that away), and lower the
limits of a user namespace of her own. `staff_t` may also sandbox its user units. Why:
`notes/00-research-log.md` §38, §66 and §67.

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
needs nothing for an unconfined login (a confined one: `nixForConfinedLogins`, above): `home-manager-<user>.service` runs as the user, as it would with
`home-manager.startAsUserService = true`. Details:
`notes/00-research-log.md` §30, §36 and §37.

### Image-based systems

An image built with nixpkgs' `image.repart`, whose store is an erofs partition (alone or
as a dm-verity `/usr`), gets its labels while it is built, by itself. An example and the
details: [`notes/image-based-systems.md`](notes/image-based-systems.md).

## The research behind it

`notes/` has the design (`02-design.md`), the status (`03-roadmap.md`), the earlier
attempts compared (`01-prior-art.md`) and the log of everything tried; start with
[`notes/README.md`](notes/README.md). The closest earlier work is
[nix-selinux](https://github.com/alisonjenkins/nix-selinux) (exact store paths, labels
written from the initrd). [SENix](https://github.com/Naxdy/SENix) takes a different route
(labels in a FUSE layer, policy written for NixOS).
