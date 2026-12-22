# nixos-selinux: SELinux for NixOS

[![CI](https://github.com/WitteShadovv/nixos-selinux/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/WitteShadovv/nixos-selinux/actions/workflows/ci.yml?query=branch%3Amain)
[![Policy update](https://github.com/WitteShadovv/nixos-selinux/actions/workflows/policy-update.yml/badge.svg)](https://github.com/WitteShadovv/nixos-selinux/actions/workflows/policy-update.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Status: experimental](https://img.shields.io/badge/status-experimental-orange.svg)](#status-and-limits)
[![nixpkgs: unstable | 26.11](https://img.shields.io/badge/nixpkgs-unstable%20%7C%2026.11-5277C3.svg?logo=nixos&logoColor=white)](https://github.com/WitteShadovv/nixos-selinux/actions/workflows/ci.yml)
[![Policy: Fedora targeted](https://img.shields.io/badge/policy-Fedora%20targeted-51A2DA.svg?logo=fedora&logoColor=white)](https://github.com/fedora-selinux/selinux-policy)
[![Binary cache: nixos-selinux.cachix.org](https://img.shields.io/badge/cachix-nixos--selinux-blue.svg)](https://nixos-selinux.cachix.org)

Switch SELinux on in NixOS the way other distributions have it.

- A service that is broken into (nginx, BIND) reaches only what Fedora's
  policy gives it, even as root. Your own programs run as before.
- The policy is Fedora's targeted policy, unmodified. No policy to write, no kernel patch.
- It costs a reboot that labels every file (minutes), and builds of PAM, sudo, D-Bus and
  coreutils with SELinux after nixpkgs updates (about ten minutes, or this project's cache).

A *label* is the type of a file, a *domain* that of a process. A *denial* is an access
the policy refuses: *permissive* mode only logs it, *enforcing* blocks it.

**What a service that is broken into still reaches**, by the policy's rules (owner and mode
count as well; all of them read most of `/etc` and the Nix store):

| | Files | Connects to |
|---|---|---|
| nginx, Caddy, Apache and all PHP applications, together | the data of all of them; what unconfined services keep in `/var/lib` | DNS and Kerberos only, until you set a boolean |
| PostgreSQL, Redis, Grafana, Samba | their own | a few kinds of ports |
| MariaDB, BIND, Dovecot | their own; Dovecot also homes and what unconfined services keep in `/var/lib` | nearly all ports |
| containers of docker and podman | their volumes | all ports |
| what Fedora has no policy for (Jellyfin, Home Assistant, ...), or one that allows everything (docker, libvirtd and cron themselves) | what their user may | all ports |

But for the last row and Dovecot's homes, none of them reads homes, `/root`, password hashes,
ssh host keys or another's database, or talks to docker's socket or the Nix daemon. So it is
worth most where a web server with PHP, databases, Samba or containers face others, and little
on a machine that only has services of the last row. For yours: `sudo selinux-audit` and
`sudo selinux-why --service nginx`.

**What it does not do:** it does not sandbox desktop applications one by one. Fedora
does not either. By default the programs you start are not confined at all. With a
[confined login](#confining-your-own-login) they share one domain: the system is protected from
them, but each may read all of that user's files, SSH and GPG keys included, and use the
camera, the microphone and the network. Flatpak-style sandboxes are for that; they
complement this.

For the services of the last row (`/run/current-system/selinux/domains/unconfined` names
them) systemd's own hardening options matter
([recipe](docs/recipes.md#a-service-that-runs-unconfined)). Nor does it confine the
setup scripts NixOS gives a confined service (`preStart`): one that uses files the service
may write is a way out of the domain at its next start. And every domain may read the Nix
store: a label does not protect a secret in it.

Contents: [Status and limits](#status-and-limits) ·
[Try it](#try-it) · [Recovery](#recovery) · [Known gaps](#known-gaps) ·
[How it works](#how-it-works) · [Configuration](#configuration) ·
[When something is denied](#when-something-is-denied) ·
[If you know SELinux from Fedora](#fedoras-commands-and-their-options-here) ·
[The research behind it](#the-research-behind-it) ·
[Recipes for common problems](docs/recipes.md) ·
[Confining your own login](docs/confined-login.md)

## Status and limits

**Experimental.** Try it on a machine you can reinstall, or in a VM first.

What has been tested:

- NixOS VM tests in CI, on x86_64, for nixos-unstable and nixos-26.11: a server system,
  two store-trust settings, GNOME, KDE Plasma and Xfce desktops (with printing and
  Bluetooth), docker and podman (rootless podman once, by hand), Flatpak's system helper,
  flatnix with a confined login (once, by hand: all but `network = "no-lan"`),
  the activation steps of Home Manager as a NixOS module, impermanence, the `/etc` overlay,
  image-based systems.
- Fresh installs on cloud machines (x86_64 and aarch64) with ext4, XFS, btrfs,
  ZFS, a separate `/nix` and a tmpfs root. Deploys with deploy-rs and colmena.
- aarch64 in CI: the enforcing VM test, under emulation (GitHub's arm runners have no
  KVM), for both nixpkgs versions, weekly and before a release; the other VM tests run on
  x86_64 only.
- One desktop on bare metal (GDM and Niri, impermanence), since December
  2026. The system is enforcing; the login is mapped to `staff_u`, but `staff_t` is still
  permissive there: its denials are logged, not refused. A confined desktop login is
  enforced only in the GNOME VM test.

What has not:

- Bare metal beyond that one machine. Large stores. Use by many people over weeks.
- aarch64 outside cloud machines: no boards, laptops or servers of our own.
- Desktops other than GNOME, Plasma, Xfce and Niri; NVIDIA drivers; Steam.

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
  two `--option` lines of step 2, if you want them. The installer itself needs no SELinux.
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

Without flakes, keep it as you keep your other sources (npins, niv, or a channel of
`https://github.com/WitteShadovv/nixos-selinux/archive/main.tar.gz`), so that it is updated
with them, and import it in one of these ways:

```nix
imports = [ (import (import ./npins).nixos-selinux).nixosModules.default ];
imports = [ (import <nixos-selinux>).nixosModules.default ];   # a channel of that name
```

### 2. Build it

systemd, PAM, OpenSSH, sudo, D-Bus and coreutils are needed with SELinux support, on aarch64
the kernel too. NixOS' own cache has this systemd and OpenSSH (December 2026: for unstable and
26.11), and the small ones compile in about ten minutes. See whether a large one is left (leave
out `--flake` if your system has none):

```sh
nixos-rebuild dry-build --flake .#myhost 2>&1 | grep -E 'error|/.{32}-(systemd|linux)-[0-9.]+\.drv'
```

If that prints nothing, you need no other cache:

```sh
sudo nixos-rebuild boot --flake .#myhost
```

If it prints one of the two, your machine compiles that (`systemd-` 10-30 minutes, on aarch64
`linux-` about an hour), or takes it from this project's binary cache, which has what CI built
for the nixpkgs revisions it tested:

```sh
sudo nixos-rebuild boot --flake .#myhost \
  --option extra-substituters https://nixos-selinux.cachix.org \
  --option extra-trusted-public-keys nixos-selinux.cachix.org-1:wWf/bzd9aI5cugC+gBQiiQVGjwT9FEQwBQdTUmIVLxA=
```

Using the cache means trusting this project's key as you trust NixOS' own: Nix cannot
limit a key to certain packages, and what it signs may be installed as root. The command line
trusts it for one rebuild, these lines for every one:

```nix
nix.settings = {
  extra-substituters = [ "https://nixos-selinux.cachix.org" ];
  extra-trusted-public-keys = [
    "nixos-selinux.cachix.org-1:wWf/bzd9aI5cugC+gBQiiQVGjwT9FEQwBQdTUmIVLxA="
  ];
};
```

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

**Several machines:** put `enable`, booleans, ports and aliases into the module they share,
and only `mode = "permissive"` into each host. Remove that line where `selinux-audit` has
nothing left to look at. To be told when one of them refuses something, stops enforcing or
lacks labels: [A machine nobody watches](docs/recipes.md#a-machine-nobody-watches).

If something is denied, see [When something is denied](#when-something-is-denied), and
please report it. It is a missing label in this module, or a known gap.

### 6. Update

`nix flake update`, and a switch as always: it labels what is new, and needs no reboot of its
own. When an update needs something from you, the switch says so and names
[CHANGELOG.md](CHANGELOG.md). Seeing what one changes before you switch, and going back with
the policy alone: [An update](docs/recipes.md#an-update).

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
   **A server without a console:** from the provider's rescue system (any Linux), mount what
   the server has at `/boot` on `/mnt` (where that is no partition of its own, the root:
   `/mnt/boot/...` below), and add them there. This holds for every boot until the next
   `nixos-rebuild boot` or `switch`, which writes the entries anew:

   ```sh
   sed -i '/^options /s/$/ enforcing=0 autorelabel/' /mnt/loader/entries/nixos-*.conf  # systemd-boot
   sed -i '/^ *linux /s/$/ enforcing=0 autorelabel/' /mnt/grub/grub.cfg                # GRUB
   ```

   Where the editor is turned off or the command line is signed: boot a rescue system,
   `nixos-enter`, set `security.selinux.mode = "permissive";`, `nixos-rebuild boot`.
3. `sudo selinux-why --all` explains what was denied, in the boot that failed too. If that
   one died early: `sudo journalctl -k -b -1 | sudo selinux-why -`.
   What keeps sshd or a login from working:
   [A machine you only reach over ssh](docs/recipes.md#a-machine-you-only-reach-over-ssh).
   Everything else: [docs/recipes.md](docs/recipes.md).
4. Fix the configuration, and `nixos-rebuild switch`. After `enforcing=0` or `setenforce 0`
   the system stays permissive until the next boot. If you cannot find the cause, set
   `security.selinux.mode = "permissive";`, rebuild, and
   [report it](https://github.com/WitteShadovv/nixos-selinux/issues/new?template=denial.yml).
5. Files you write from a rescue system may lack labels. `nixos-enter` has the next boot
   relabel everything. Without it, run `touch /mnt/.autorelabel` (a root that is wiped at
   boot loses that: add `autorelabel` to the kernel command line).

### A switch fails

A switch whose SELinux steps fail (the policy does not load, booleans or labels cannot
be set) still does what it can. It says what failed and exits non-zero, so
`nixos-rebuild` reports the failure. It does not go from permissive to enforcing then,
nor while the relabel of the first boot is not done (`stays permissive for now`). The next
boot of that system does enforce (`systemctl soft-reboot` too, which labels nothing), so
repair that first. After a failed switch `nh` adds no boot entry, so the next boot starts
the old system; deploy-rs goes back to it at once. Repair, and switch again.

### The relabel gave up

A full relabel that fails or never finishes (out of memory, power loss) is tried three
times. Then new terminals of root and `wheel` members warn, `selinux-audit` exits with 1, and
`selinux-relabel-mounts` fails at every boot. `/var/lib/selinux/relabel-failures` (readable
by root) lists what it could not label. To try again:
`sudo touch /var/lib/selinux/autorelabel`, and reboot. After an update of this module that
changes the relabel, the next boot tries again by itself.

### Moving to another disk, or labelling everything again

- **After any restore, rollback to a snapshot, copy or repair, when in doubt:**
  `sudo touch /var/lib/selinux/autorelabel`, and reboot. Everything is labelled again;
  labels set by hand are lost.
  Fedora's `/.autorelabel` works too, but not on a root that is wiped at boot.
  `autorelabel` on the kernel command line does it for that boot.
- For files restored into a running system, `sudo restorecon -R <path>` is enough. A copy of
  the whole system without labels is noticed at boot, and labelled without your doing.
- **A disk or `/home` that a system without SELinux writes to as well** (dual boot): its files
  have no label, and nothing here notices. What you start yourself may use them; sshd,
  services and a confined login may not. After it: `sudo restorecon -R /home`. Fedora gives
  its files the labels this system expects.
- To keep the labels in a copy, as root: `rsync -aX`, `cp -a`, or `tar --xattrs
  --xattrs-include='*'` to pack and to unpack (NixOS' tar ignores `--selinux`). restic and
  borg keep them too, rclone does not.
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

What can be seen in the configuration stops the build or gives a warning, which names the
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
harmless. Its last resort is to stop confining that one service (`permissiveDomains`). It
also shows a pending or failed relabel, and contexts and logins the policy refused without a
denial (a bad `SELinuxContext=`, a `logins` entry with a role its SELinux user may not have).
It reads a file too (`selinux-why FILE`, or `-` for stdin), and `--json` prints JSON.
`selinux-why --service nginx` lists what nginx may do now: its ports, the directories it
may write, and the booleans that would give it more.

Denials hidden by the policy's `dontaudit` rules are not logged at all.
`security.selinux.policy.disableDontaudit = true` shows them.

**Your own scripts** (a unit's `script`): a program in them that Fedora confines as a
service runs in that service's domain: a backup's `rsync` may not read home directories
([recipe](docs/recipes.md#backups-with-rsync)).

**A lasting workaround:** make the refused domain permissive
(`security.selinux.permissiveDomains = [ "httpd_t" ];`), or the whole system
(`security.selinux.mode = "permissive"`). Everything keeps working, and every denial is
still logged; `selinux-audit` names those domains. Please report it with the
[denial report](https://github.com/WitteShadovv/nixos-selinux/issues/new?template=denial.yml)
template: `sudo selinux-why --report` prints what it asks for, without your file names,
host name and accounts.

### What servers usually need

Nothing for Jellyfin, Immich, Vaultwarden, Home Assistant, Forgejo, Paperless, Matrix,
Traefik, AdGuard Home, Transmission, Prometheus, restic, borg and most other applications:
Fedora has no policy for them, so they run unconfined, on any port and with data in any
directory. Confined is what they stand on: nginx, Caddy, HAProxy, PHP, databases, Redis,
Samba, DNS and mail servers, Grafana, containers. These may need a line (below
`security.selinux`):

| You run | Line |
|---|---|
| nginx or Caddy in front of an application's port; PHP that uses the network (Nextcloud's apps, mail) | `booleans.httpd_can_network_connect = true;`, or less: see below |
| Caddy, for its admin port | `ports = [ { port = 2019; type = "http_port_t"; } ];` |
| HAProxy in front of an application's port | `booleans.haproxy_connect_any = true;` |
| Redis with a name (`services.redis.servers.<name>`, as Nextcloud, Immich and Paperless make one) | the two `pathAliases` that `sudo selinux-audit` prints (`STATE`) |
| MongoDB | `pathAliases."/var/db/mongodb" = "/var/lib/mongodb";` |
| Open vSwitch (`virtualisation.vswitch`) | `pathAliases."/var/db/openvswitch" = "/var/lib/openvswitch";` |
| Incus | `policy.extraFileContexts = ''/var/lib/incus/unix\.socket(\.user)? -s gen_context(system_u:object_r:container_var_run_t,s0)'';` |
| Samba shares | `policy.extraFileContexts = "/srv/share(/.*)? gen_context(system_u:object_r:samba_share_t,s0)";`; homes: `booleans.samba_enable_home_dirs = true;` |
| rsync shares, to read | `pathAliases."/tank/mirror" = "/srv/rsync";` |
| Grafana with Prometheus | `booleans.grafana_can_tcp_connect_prometheus_port = true;` |
| Grafana with Loki | `ports = [ { port = 3100; type = "grafana_port_t"; } ];` |
| unbound or dnsmasq on another port, behind AdGuard Home | `ports = [ { port = 5335; type = "dns_port_t"; } ];` |
| a confined service whose data is on another disk or in an unusual place | `pathAliases."/tank/mysql" = "/var/lib/mysql";`, see [the recipe](docs/recipes.md#data-in-another-place) |

- **nginx:** `httpd_can_network_connect` lets the web server and all PHP connect to every port
  of every machine: databases, mail, ssh. `httpd_can_network_relay` opens web ports only
  (80, 443, 8080, 8123, 8443, 9000, those from 32768, and a few more). It is enough if you
  label the port of each unconfined application that is not among them:
  `ports = [ { port = 8096; type = "http_port_t"; } ];`. PHP's mail needs
  `httpd_can_sendmail`. An application that runs unconfined behind a unix socket is refused
  with every boolean; use a port (PHP-FPM runs in nginx's domain and is not affected).
- **Samba and rsync:** `samba_export_all_rw` and `rsync_export_all_ro` spare you the label, but
  open nearly every file of the system to the daemon, `/root` and the ssh host keys included:
  one that is broken into is then hardly confined. Samba on a directory that containers use
  too (`/srv/containers`) needs only `samba_enable_home_dirs`.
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
- **extra-container**, virtual machines made with the `microvm` command, and other tools
  that have systemd start what is not part of the system configuration:
  `security.selinux.store.trust = "everything";`. The machines that your configuration
  declares (`microvm.vms`) do not need it.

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

### A machine for computing

CUDA, ROCm, ollama, llama.cpp, Jupyter, Slurm's jobs, huge pages, and `perf`, bpftrace and
bcc as root need nothing: they run unconfined, NVIDIA's own services too. (By the policy's
rules; no test here has a GPU.) What to know:

- **Containers with a GPU:** nothing with docker or podman as root. In podman without root,
  NVIDIA needs `booleans.container_use_xserver_devices = true;`, ROCm
  `booleans.container_use_devices = true;` (which allows every device node your user may use).
- **Builds with a GPU** (`programs.nix-required-mounts`): `nixBuildDomain = false;`.
- **PostgreSQL** does not start with `io_method = "io_uring"`; its default is not affected.
- **A confined login** may use NVIDIA's devices, not `/dev/kfd` (ROCm).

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
shows to be missing (`audit2allow -r` writes them), and remove the second line. The switch
names the service as confined from now on.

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
installed policy fail. Declare under `security.selinux` what they would record; the switch
also sets the labels, so no `restorecon` after it:

| On Fedora | Here |
|---|---|
| `sealert -a /var/log/audit/audit.log` | `sudo selinux-why --all` |
| `SELINUX=permissive` in `/etc/selinux/config` | `mode = "permissive";` (`disabled`: `enable = false;`). The file is made anew at every boot and switch |
| `setsebool -P httpd_can_network_connect 1` | `booleans.httpd_can_network_connect = true;` (`-P` fails, but the value is set until the next boot) |
| `semanage login -a -s staff_u alice` | `logins.alice = "staff_u";` (`__default__` too) |
| `semanage port -a -t http_port_t -p tcp 8900` | `ports = [ { port = 8900; type = "http_port_t"; } ];` |
| `semanage permissive -a httpd_t` | `permissiveDomains = [ "httpd_t" ];` |
| `semanage fcontext -a -e /var/www /data/www` | `pathAliases."/data/www" = "/var/www";` |
| `semanage fcontext -a -t <type> '<path>'` | `policy.extraFileContexts` (`<path> gen_context(system_u:object_r:<type>,s0)`) |
| `semodule -i local.pp` | `policy.extraModules = [ ./local.pp ];`, or the rules in `policy.extraRules` |
| `dnf install mysql-selinux` (a policy module in source form) | `policy.packageModules.foo = ./dir;` (`./dir/foo.te`, and `foo.if`, `foo.fc` if it has them) |
| `semodule -DB` | `policy.disableDontaudit = true;` |
| `fixfiles onboot` | `touch /var/lib/selinux/autorelabel`, or `/.autorelabel` (or `autorelabel` on the kernel command line) |
| `setsebool httpd_can_network_connect 1` | the same: until the next boot, or a switch that changes the boolean's declared value or its default in the policy |
| `setenforce 0`, `enforcing=0` on the kernel command line | the same: until the next boot |
| `chcon -t <type> <path>` | the same: until files are relabelled, below `/etc` at every boot and switch. Not in the store |
| `fixfiles restore <path>`, `fixfiles check <path>` | `restorecon -R <path>`, `restorecon -R -n -v <path>` |

`extraRules` takes policy text as `audit2allow -r` prints it. Keep it to what you understand.

Fedora's tools for looking are installed. They read this system's policy and store:

```sh
sudo audit2why -a                          # each denial: missing rule, boolean, or constraint
sudo audit2allow -a -r                     # the rules that would allow them
sudo audit2allow -a -M local               # ... as local.pp, for policy.extraModules
sudo semanage boolean -l                   # booleans, their values and descriptions
sudo semanage port -l -C                   # what security.selinux.ports declares
sudo semodule -l                           # the modules linked into the policy
sudo sepolicy booleans -b httpd_can_network_connect
sudo sepolicy manpage -d httpd_t -p /tmp   # /tmp/httpd_selinux.8, made on demand
```

- `semanage`'s commands that would change the store (`-a`, `-m`, `-d`, `import`,
  `module --remove`, ...) stop with a message that points to the options above.
- Also as usual: `getsebool -a`, `seinfo --portcon 2222`, `seinfo --permissive`,
  `sestatus -v`, `restorecon -n -v <path>`, and `ls`, `ps`, `id`, `stat` and `cp` with `-Z`
  or a context. `ss -Z` and `find -context` say that SELinux is not enabled: NixOS builds
  both without it.
- `restorecon` and `matchpathcon` work outside the store only. `/nix/store` is
  `<<none>>` in the file contexts: its labels come from the label manifest each
  generation carries.
- `sudo selinux-relabel-store` applies the running generation's manifest again.
  `sudo selinux-relabel-store /run/current-system --deep` also checks every entry of the
  system's paths, not only their top-level label.

Not available here: Fedora's prebuilt man pages (make one as above), and what needs its
`selinux-policy-devel` (`audit2allow -R`, `sepolicy interface` and `generate`).

## Known gaps

- **Postfix does not deliver mail in enforcing mode.** NixOS keeps its queue in
  `/var/lib/postfix`, where the policy does not expect it, and part of that is not even
  logged. On a mail server, or one that sends its alerts through Postfix, stay permissive.
- **Some domains are permissive in Fedora's policy itself** (`seinfo --permissive` lists
  them). Most machines have two kinds: systemd's generators, which run at boot, and
  `dhcpc_hook_t`, the scripts dhcpcd runs.
- **tomcat runs unconfined**, on purpose. Fedora confines it, but NixOS starts it and
  lays out its files differently, and mapping that would need upkeep. `selinux-audit`
  names it.
- **The protection against the store optimiser is a stopgap.** `nix-store --optimise` turns
  identical files into one file with one label; any user could strip a daemon of its
  confinement that way. The labeller prevents it by means of an internal of Nix
  (`/nix/store/.links`). If Nix changes that, labels stay right but the protection is lost.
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
  stops at every subvolume). One from before SELinux has none, and the log says so:
  `sudo restorecon -R <path>` if you use it.
- File systems mounted only after the initrd (a `/home` that is not `neededForBoot`,
  ZFS datasets that `zfs-mount.service` mounts) are labelled by
  `selinux-relabel-mounts.service` in the same boot, after `local-fs.target` and before
  `sysinit.target`: each one once after every full pass, and again when it was made anew or
  rolled back to before SELinux (its top has no label then). If that fails, it is not
  retried, and logins are told until a full pass goes through. A file system first mounted
  later is labelled at the next boot that has it mounted by then.
- That is every file system mounted at boot, whatever is on it: a second disk in
  `fileSystems`, such as another Linux system's root or a backup disk, gets this system's
  labels too. Mount such a disk only when you need it (`noauto`), or with `context=`, which
  shows one label for all its files: it is left out.
- Below `/mnt/<disk>` and `/media/<disk>` Fedora's policy sets no labels: files there keep
  what they have, and those of a disk from before SELinux have none, which confined
  services may not read. Give what a service uses there the label of its usual place
  ([Data in another place](docs/recipes.md#data-in-another-place)), or mount the disk with
  `context=`.

### Impermanence

- Persist `/var/lib/selinux`, the record of what has been labelled.
- The one-off relabel runs in the initrd, before impermanence's bind mounts exist. It
  finds them in `fileSystems` and `systemd.mounts`, and labels each persisted directory
  at the path where it is used (`/var/lib/NetworkManager`, not
  `/persistent/var/lib/NetworkManager`).
- The source of every bind mount is an alias of its mount point
  (`file_contexts.subs`). Whatever labels it by the source's path gives it the label of
  the place it is used: a tmpfiles `z /persistent/home/<user> ...` rule, or a
  `restorecon -R /persistent`. (Not of single files: impermanence's `files` get the right
  label where they are mounted.)
- A file that is used through a link (`environment.etc."machine-id".source =
  "/persist/etc/machine-id"`, preservation's `how = "symlink"`) needs
  `security.selinux.pathAliases."/persist/etc" = "/etc";`: a warning names the line.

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

A file whose name has a line break, another control character or a byte that is not UTF-8
keeps the store default: such a name does not fit on one line of the label manifest
(`tools/selinux_lib.py`).

### Fedora's per-package policy modules

Fedora keeps the policy of some services in a package of its own: `mysql-selinux` for
MariaDB, `fail2ban-selinux`, `flatpak-selinux`, `cockpit-ws-selinux`, `frr-selinux`,
`grafana-selinux`, `usbguard-selinux`. Here their modules are built into the policy,
unmodified, whether the service is enabled or not (`policy.packageModules`).

- These services run in Fedora's domains: MariaDB in `mysqld_t` (VM test `enforcing`);
  fail2ban, grafana, cockpit, frr, usbguard and flatpak's system helper in theirs (VM
  test `package-modules`).
- Left out: `tpm2-abrmd-selinux` (nixpkgs' tpm2-abrmd is a wrapper script its domain may
  not run) and `passt-selinux` (nixpkgs' `pasta` is a symlink to `passt`, so it would
  get passt's label). See `notes/02-design.md` §8.

### Containers and guests

They are kept apart as on Fedora. The containers of podman (also rootless) and of the
system's docker run in `container_t`, libvirt's guests in `svirt_t`, each with categories
of its own. A volume given with `:Z` is labelled for its container alone. **Containers
made before SELinux was on stay unconfined** until you make them anew
(`docker compose up -d --force-recreate`): `selinux-audit` lists them, and those that run
with `--privileged`. Not confined either: the containers of rootless docker, distrobox,
toolbox, Incus and LXC, NixOS containers (`containers.<name>`), and the pods of k3s,
containerd and CRI-O, whose own SELinux setting is off by default (`enable_selinux`,
`selinux`). Leave k3s' `--selinux` off: with it, no pod can read its image, unless the policy
has the module k3s-selinux, which is not part of this one. Guests that do not run
under the system's libvirtd are not confined: GNOME Boxes, quickemu, microvm.nix, Incus,
or qemu started by hand or by a service.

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

Read [docs/confined-login.md](docs/confined-login.md) first: how to try it, what changes for
her (`sudo`, development tools, containers), and what stays closed (the Nix daemon, `crontab`).

### Image-based systems

An image built with nixpkgs' `image.repart`, whose store is an erofs partition (alone or
as a dm-verity `/usr`), gets its labels while it is built, by itself. An example and the
details: [`notes/image-based-systems.md`](notes/image-based-systems.md).

## The research behind it

[`notes/README.md`](notes/README.md) leads to the design, the status, the earlier attempts
and the log of everything tried. The closest earlier work is
[nix-selinux](https://github.com/alisonjenkins/nix-selinux);
[SENix](https://github.com/Naxdy/SENix) takes a different route (labels in a FUSE layer,
policy written for NixOS).
