# Recipes: common problems and their fixes

The error you see rarely says "SELinux". If something says `Permission denied` and the
file permissions look right, run `sudo selinux-why` first.
`sudo selinux-why --service <unit>` shows what a service's domain may do (ports, file
types, booleans) and the line that widens each, before anything is denied.

All options here are under `security.selinux`. Until you have a fix,
`permissiveDomains = [ "<domain>" ];` keeps one service working while the rest enforces. Its
denials are still logged.

Contents: [Web server and reverse proxy](#web-server-and-reverse-proxy) ·
[Data in another place](#data-in-another-place) · [Secrets](#secrets) ·
[Certificates from ACME](#certificates-from-acme) ·
[Container volumes](#container-volumes) · [Backups with rsync](#backups-with-rsync) ·
[SSH keys in another place](#ssh-keys-in-another-place) ·
[A program you built, run from a unit](#a-program-you-built-run-from-a-unit) ·
[A user unit with PrivateDevices=](#a-user-unit-with-privatedevices) ·
[A rule of your own](#a-rule-of-your-own) ·
[pathAliases creates directories](#pathaliases-creates-directories) ·
[Nobody can log in](#nobody-can-log-in) ·
[Does it work with my setup?](#does-it-work-with-my-setup)

## Web server and reverse proxy

**What you see:** nginx returns `502 Bad Gateway`. Its error log says
`connect() ... failed (13: Permission denied)`.

**Why:** nginx runs in `httpd_t`. Fedora's policy does not let it connect to other
ports unless a boolean allows it.

```nix
security.selinux.booleans.httpd_can_network_connect = true;
```

This lets nginx connect to every TCP port, databases included. You can also allow less.
Label the application's port as a web port, here 3000. The boolean below then only allows web
and proxy ports, a few similar ones and the ephemeral range (32768 to 60999):

```nix
security.selinux.ports = [ { port = 3000; type = "http_port_t"; } ];
security.selinux.booleans.httpd_can_network_relay = true;
```

The same goes for Caddy and Apache. Caddy gets its own certificates without any of this.

A whole server with nginx in front of an application:
[examples/server.nix](../examples/server.nix).

**A port the policy does not know.** A daemon that listens on an unusual port fails to
start with `bind() ... failed (13: Permission denied)`. Label the port with the type of
the service:

```nix
security.selinux.ports = [ { port = 8888; type = "http_port_t"; } ];
```

`seinfo --portcon 8888` shows a port's type, and `sudo selinux-why --service nginx`
the port types nginx may bind. Do not turn on `nis_enabled` for this: it
lets many domains bind any unreserved port.

**A web root elsewhere** (`/srv/site`, `/data/www`) gives `403 Forbidden`. Alias it, see
the next recipe (`/var/www`).

**Check:** `getsebool httpd_can_network_connect` says `on`, and the page loads.

## Data in another place

**What you see:** a service that keeps its data somewhere other than the default fails
with `Permission denied`. Examples: `services.postgresql.dataDir = "/data/pg"`, a web
root in `/srv/site`, state on a second disk.

**Why:** files get their label from their path. A path the policy does not know gets a
generic label (`default_t`, `var_t`, `var_lib_t`) that the service may not use.

**Fix:** tell the module which known path it stands for. The right-hand side is the path
Fedora uses:

```nix
security.selinux.pathAliases."/data/pg" = "/var/lib/postgresql";
```

| What you moved | Right-hand side |
|---|---|
| PostgreSQL `dataDir` | `/var/lib/postgresql` (or Fedora's `/var/lib/pgsql`) |
| MariaDB/MySQL `dataDir` | `/var/lib/mysql` |
| a web root | `/var/www` |
| Nextcloud's data | `/var/lib/nextcloud` |
| Redis' data | `/var/lib/redis` |
| sshd host keys | `/etc/ssh` (see [SSH keys](#ssh-keys-in-another-place)) |
| a home directory root (`/data/home`) | `/home` |

The right-hand sides come from Fedora's file contexts. The VM tests cover the default
paths, not these moves.

Bind mounts need nothing. A persisted directory gets the labels of its mount point. Homes and
standard directories that you mount a second time keep their own. A directory on a big
`/home` disk, such as `/home/log` bound to `/var/log`, gets the labels of `/var/log`. See
[Files that are mounted twice](how-it-works.md#files-that-are-mounted-twice).

An alias for one path of a bind mount changes the labels at both paths, because the files
are the same. With `/home/alice` bound to `/srv/share`, an alias for `/srv/share` also changes
the labels of Alice's home.

The module takes only declared users' directories for homes. If Bob is not in `users.users`
and you bind `/home/bob` to `/var/www/bob`, web servers can read it. An alias keeps it a home:
`pathAliases."/var/www/bob" = "/home/bob"`.

Files that exist already keep their old label until you relabel them:
`sudo restorecon -R /data/pg`.

**Check:** `matchpathcon /data/pg` shows what the policy says, and `ls -dZ /data/pg`
shows the service's type (`postgresql_db_t`).

## State that a setup command creates

A directory that a service's `preStart` script names gets the right label before the service
starts (`relabelAfterSetup`). So do the unit's `StateDirectory=` and similar directories. A
path that the script computes, or that another `ExecStartPre=` command creates, keeps a
generic label, and the service may be refused. Relabel it after those commands:

```nix
systemd.services.myapp.serviceConfig.ExecStartPre = lib.mkAfter [
  "+${pkgs.policycoreutils}/bin/restorecon -R /srv/myapp"
];
```

The `+` runs it as root. `restorecon` follows a symlink in the directories above the path, so
use a path whose parent directories only root can change. If the policy doesn't know the
path, add an alias as in [Data in another place](#data-in-another-place).

**Check:** `sudo restorecon -R -n -v /srv/myapp` prints nothing once the service runs.

## Secrets

sops-nix and agenix need no setup. When your configuration declares secrets with one of
them, the module labels their folder `nixos_secret_t`. That is `/run/secrets.d` for
sops-nix and `age.secretsMountPoint` for agenix. Confined services may read files with this
label. Confined logins, virtual machines, containers, desktop programs and Nix builds may
not.

**The trade-off:** SELinux then lets about 470 confined domains read all of these secrets,
nginx and the databases among them. The owner and mode of each file still decide who reads
it, as they do without SELinux.

sops-nix and agenix give a secret to root with mode `0400` unless you say otherwise. Every
service in one of these domains that runs as root can read such a secret. Give each secret
to the user of its service.

On a server you can name the domains that need secrets:

```nix
security.selinux.secretReaders = [ "httpd_t" "postgresql_t" ];
```

`ps -eZ` shows the domain of each service. systemd and services that are not confined can
always read the secrets. So can about nine system tools that may read nearly every file,
among them systemd-tmpfiles, AIDE, Bacula and Snapper.

To add a domain, keep the default list. The programs that log you in are not in it. Add them
if `pam_u2f` reads its `authfile` from a secret:

```nix
{ options, ... }:
{
  security.selinux.secretReaders = options.security.selinux.secretReaders.default ++ [
    "xdm_t" # the display manager
    "local_login_t" # the text console
  ];
}
```

To turn the label off:

```nix
security.selinux.labelSecrets = false;
```

This takes effect at the next boot. Until then the folder keeps its label, also for new
secrets.

- A label of your own wins. A line for the folder in `pathAliases`, `fileAliases` or
  `policy.extraFileContexts` replaces the module's. A line in `policy.extraFileContexts`
  for one secret in it works too ([example](#container-volumes)). With userborn or
  systemd-sysusers, sops-nix can restart a service before such a secret has its label, so
  restart the service once more after the switch.
- A confined login cannot read a secret, even one of its own. Label that secret
  `user_home_t` with such a line.
- The password hashes of sops-nix (`neededForUsers`) are left out. agenix keeps all
  secrets in one folder, so password hashes there get the label too.
- A secret that agenix copies elsewhere (`symlink = false` with a `path`) keeps the
  label of that place.

**Secrets you put on disk yourself**

**What you see:** a daemon cannot open a password file or a TLS key in
`/var/lib/secrets`. It logs `could not open file ...: Permission denied`.

**Why:** the folder is `var_lib_t`, which most confined daemons may not read.

**Fix:** label it the same way. The same trade-off applies.

```nix
security.selinux.policy.extraFileContexts = ''
  /var/lib/secrets(/.*)? gen_context(system_u:object_r:nixos_secret_t,s0)
'';
```

- The next switch labels the folder and what is in it. If you create the folder later, run
  `sudo restorecon -R /var/lib/secrets` once.
- New files take the label of their folder, so a new generation of secrets works before
  the next relabel.
- A secret that systemd reads for the daemon (`EnvironmentFile=`) needs none of this:
  systemd may read `/var/lib` and `/run`. The tests do not cover systemd's
  `LoadCredential=`.

The VM test `containers` checks this with `httpd_t` (nginx) and `postgresql_t`. Both read a
secret of agenix, one from a folder set up as sops-nix does it and one in
`/var/lib/secrets`. A domain outside the list is refused all three. QEMU and a container are
refused too.

**Check:** `ls -Z /run/secrets/` (through the link) shows `nixos_secret_t`.

## Certificates from ACME

Certificates from `security.acme` need no setup. When a certificate is declared,
`/var/lib/acme` gets `cert_t`, the type Fedora gives Let's Encrypt's certificates.
PostgreSQL, MariaDB, Redis and most other confined services may then read them, as far as
the file modes allow.

The keys have a type of their own, `nixos_acme_key_t`. These are `key.pem`, and `full.pem`
with the key in it. The domains in [`secretReaders`](#secrets) may read them. Confined
logins, virtual machines and builds may not. If you set that list, name each server that
reads a key:

```nix
# nginx and Postfix
security.selinux.secretReaders = [ "httpd_t" "postfix_domain" ];
```

Containers read certificates and these keys only with
`security.selinux.booleans.container_read_certs = true;`.

The account keys in `/var/lib/acme/.lego` get `certmonger_var_lib_t`, which none of these
services may read.

A line of your own for `/var/lib/acme` itself turns all these labels off. That is
`/var/lib/acme` in `pathAliases` or `fileAliases`, or `/var/lib/acme(/.*)?` in
`policy.extraFileContexts`. A line for one certificate or file in it changes only that one.

**Check:** `sudo ls -Z /var/lib/acme/<name>` shows `nixos_acme_key_t` for the keys and `cert_t`
for the rest.

## Container volumes

**What you see:** a podman or docker container that uses a host directory crash-loops,
and the app inside logs `Permission denied`. Nothing on the host mentions SELinux.
Typical cases: `virtualisation.oci-containers.containers.<name>.volumes =
[ "/var/lib/app:/data" ]`, compose's `./src:/app`, a media library on `/mnt`.

**Why:** containers run in `container_t`, which may not use host files with their usual
labels. The module turns on docker's SELinux support. podman has it on by itself.

**Fix:** add `:z` (shared by several containers) or `:Z` (one container only) to the
volume:

```nix
virtualisation.oci-containers.containers.app.volumes = [ "/var/lib/app:/data:Z" ];
```

- Never use `:Z` or `:z` on your home, `/`, `/etc`, `/var/lib` or other system
  directories. It relabels the whole tree for containers, and the system then cannot
  use it. To undo it, ask for a full relabel [with `-F`](how-it-works.md#the-full-relabel).
- A full relabel keeps these labels, unless it was asked for with
  [`-F`](how-it-works.md#the-full-relabel). After that, podman puts a `:Z` label back at each `podman run`. docker does it only when the
  container is created.
- A switch resets these labels on a secret of sops-nix or agenix. The container then
  cannot open the secret until it restarts. Mount it without `:z` and label it in the
  configuration instead. `environmentFiles` needs no label, because podman or docker
  reads the file itself.

  ```nix
  security.selinux.policy.extraFileContexts = ''
    /run/secrets\.d/[0-9]+/app-password gen_context(system_u:object_r:container_file_t,s0)
  '';
  ```

  For agenix the path begins with `/run/agenix\.d/`. Every container may read a secret
  with this label.
- NFS and SMB shares need the booleans `virt_use_nfs` or `virt_use_samba`.

**A directory of its own for containers**, with no `:z` on each volume: label it as
Fedora's `/srv/containers`. Every container may then use it, as with `:z`.

```nix
security.selinux.pathAliases."/srv/media" = "/srv/containers";
```

This also suits compose files and devcontainers, whose volumes you do not set in
NixOS. Files there already: `sudo restorecon -R /srv/media`.

**A socket or a system path** (`/run/docker.sock`, `/`): no label fits. Run that one
container without SELinux separation, as `spc_t`:
`extraOptions = [ "--security-opt=label=disable" ];` (`--security-opt label=disable` in
compose or on the command line). SELinux then does not restrict that container, as
without SELinux.

**The build warns** about a `virtualisation.oci-containers` volume whose host side is a path
outside the store and `/etc` and that has neither `:z` nor `:Z`. It doesn't warn if the path
is below a `pathAliases` or `fileAliases` path, or if the container runs with
`label=disable`. Files below `/etc` and the store need nothing: containers may read them.

**Check:** `ls -dZ /var/lib/app` shows `container_file_t`.

## Backups with rsync

**What you see:** a backup unit that runs `rsync` exits with code 23, or succeeds with
some files missing. Its log has `Permission denied (13)` for each such file.

**Why:** a program that a unit starts enters the domain Fedora has for it. rsync runs in
`rsync_t`, which may not read homes or most of the system. The same holds for other tools
with a domain of their own, such as `mount`, `lvm`, `iptables` and `ssh-keygen`.

**Fix**, one of:

- `security.selinux.booleans.rsync_export_all_ro = true;` lets rsync read everything.
- `security.selinux.booleans.rsync_full_access = true;` lets it read and write
  everything.
- Use restic or borg. They have no domain of their own here and run unconfined, as the
  unit does.

**Check:** run the unit (`systemctl start <unit>`), then `sudo selinux-why` shows no new
`rsync_t` denials.

## SSH keys in another place

**What you see:** with impermanence, host keys in `/persist/etc/ssh` without a bind
mount: **sshd does not start.** On a remote machine this locks you out. Keys in
`/var/lib/ssh-keys/%u` or a home outside `/home`: `Permission denied (publickey)`.

**Why:** these paths get a generic label that sshd may not read.

**Fix:** alias the directory to `/etc/ssh`:

```nix
services.openssh.hostKeys = [
  { type = "ed25519"; path = "/persist/etc/ssh/ssh_host_ed25519_key"; }
];
security.selinux.pathAliases."/persist/etc/ssh" = "/etc/ssh";
```

The same with `/var/lib/ssh` in place of `/persist/etc/ssh` is in the VM tests. A bind
mount of the directory to `/etc/ssh` (impermanence's `directories`) needs nothing.

For an `AuthorizedKeysFile` elsewhere, alias its directory to
`/etc/ssh/authorized_keys.d` (not covered by CI). For a home outside `/home`, see the table in
[Data in another place](#data-in-another-place).

**Before you enforce on a remote machine:** boot it permissive once, log in over SSH, and
run `sudo selinux-why`. It must succeed, and name no denial and no SELinux error of
`sshd`, its `sshd_` domains or your login. (A search for the denials of the command `sshd`
misses refused logins, systemd's denials and sshd's other programs.)

**Check:** `ls -Z /persist/etc/ssh` shows `sshd_key_t` on the keys, and
`systemctl status sshd` is running.

## A program you built, run from a unit

**What you see:** a unit fails with `status=203/EXEC` and `Failed to execute ...:
Permission denied`. Its `ExecStart=` is a program you built yourself:
`/home/alice/app/result/bin/server`, `/root/.nix-profile/bin/tool`, or
`systemd-run ./result/bin/x`.

**Why:** with `store.trust = "system"` (the default), only what is in an activated
system generation counts as installed software. The service manager does not start
other store programs itself. The same program works from a unit's `script =`.

**Fix**, one of:

- Put the program in the system configuration (a package in `environment.systemPackages`,
  or `ExecStart = "${pkgs.mything}/bin/server"`), and switch.
- Start it through an installed program: `systemd-run env /home/alice/app/result/bin/server`.
- `security.selinux.store.trust = "everything";` makes every store path installed
  software (see [What differs from Fedora](how-it-works.md#what-differs-from-fedora)).

**Check:** `systemctl status <unit>` is running.

## A user unit with PrivateDevices=

**What you see:** you log in as `staff_u`, and a unit of your own service manager fails with
`status=226/NAMESPACE`. The keyring `oo7-daemon` does. `sudo selinux-why` shows denials
with `device_t`.

**Why:** for `PrivateDevices=yes` systemd makes a small `/dev` for the unit and labels it like the
real one. For `ProtectKernelTunables=yes` it mounts something over `/proc/kcore`. Only the
system's service manager may do either. `ProtectKernelLogs=yes`, `ProtectHome=tmpfs` and
`TemporaryFileSystem=` fail in the same way.

**Fix:** turn the settings off that the unit has of these. The rest of its sandbox stays:

```nix
systemd.user.services.oo7-daemon.serviceConfig = {
  PrivateDevices = false;
  ProtectKernelTunables = false;
};
```

**Check:** `systemctl --user status oo7-daemon` is running.

## A rule of your own

**What you see:** a program is refused something, and `sudo selinux-why` finds no label and no
boolean for it. This happens in a `staff_u` login with the window of LACT, which sets the clocks
of the graphics card:

```text
denied 1x: staff_t -> var_run_t sock_file { write } (by .lact-wrapped)
denied 1x: staff_t -> unconfined_service_t unix_stream_socket { connectto } (by .lact-wrapped)
```

**Why:** the window asks LACT's daemon to change the card, and the daemon runs as root. By
default a confined login may not talk to such a service.

**Fix:** allow it with a rule. Each line above becomes one `allow` line with the domain, the
type, the class and the permission. `gen_require` names the types:

```nix
security.selinux.policy.extraRules = ''
  gen_require(`
    type staff_t, var_run_t, unconfined_service_t;
  ')
  allow staff_t var_run_t:sock_file write;
  allow staff_t unconfined_service_t:unix_stream_socket connectto;
'';
```

A rule is for a domain and a type, not for one program. With this one every program of a
`staff_u` login may talk to LACT's daemon. The same goes for all other services that have no
domain of their own. File permissions still apply. gamemode is a similar case. A rule for
`sysctl_kernel_t` lets all that runs as root in `staff_t` change the kernel's settings. Only allow
what every program of the login may do.

You may need more than one round, because a program often stops at the first refusal. To see
everything at once, set `permissiveDomains = [ "staff_t" ];`, use the program and run
`sudo selinux-why`. Take the line out again afterwards. Until then nothing in the login is
refused.

`sudo audit2allow -a -r` writes such rules from the log. If you have a compiled module or one in
CIL, use `policy.extraModules = [ ./local.cil ];` instead.

**Check:** the program works, and `sudo selinux-why` has no new denial for it.

## A unit that builds with Nix as root

**What you see:** a build fails without a useful message when a unit runs it, for example
your own upgrade script. The same build works from your shell. `sudo selinux-why` shows a
denial with `nix_store_t`, such as `systemd_hwdb_t` for `hwdb.bin`.

**Why:** root's `nix` writes the store itself and doesn't ask the Nix daemon. The build then
runs in the domain of the unit. Some programs leave that for the domain they have as a
service, and that one may not write the build's files.

**Fix:** send the unit's builds through the daemon:

```nix
systemd.services.my-upgrade.environment.NIX_REMOTE = "daemon";
```

The module does this for `system.autoUpgrade`. The unit's limits and environment, such as
`Nice=`, `MemoryMax=` or credentials for a binary cache, then no longer reach the builds and
downloads. Set them on `nix-daemon.service`. If you use `--build-host`, keep root in
`nix.settings.trusted-users`, as it is by default. To go back, set `NIX_REMOTE = "local"`.

If you log in as `staff_u`, the same can happen under `sudo`. Use
`sudo NIX_REMOTE=daemon nixos-rebuild switch` there.

**Check:** the unit's build finishes, and `sudo selinux-why` has no new denial.

## "path ... is not valid" while the labels are built

**What you see:** `nixos-rebuild` stops with `error: path '/nix/store/...' is not valid`
before it builds `selinux-labels`.

**Why:** an installed package keeps a reference to a `.drv` file. The module needs the list of
all installed store paths (`closureInfo`). For a `.drv` in it Nix also wants what that file
would build. If that was never built, Nix stops. Disk images made with nixpkgs fail the same
way.

**Fix:** find the package and update or remove it. This prints the store paths of a package
that refer to a `.drv` file:

```sh
nix-store -qR $(nix-build '<nixpkgs>' --no-out-link -A mypackage) | grep -v '\.drv$' |
  while read -r p; do nix-store -q --references "$p" | grep -q '\.drv$' && echo "$p"; done
```

The launchers that deferred-apps v0.6.1 makes for unfree apps are an example.

## pathAliases creates directories

Every left-hand path in `pathAliases` is created as a directory at boot and on each
switch (a tmpfiles `d` line), labelled. That is meant for state directories.

- An alias below a disk that is not mounted creates the directory on the root disk. The
  disk then hides it when it is mounted, and a service may write to the root disk until
  then.
- For a single file, use `fileAliases`: it creates nothing.

## Nobody can log in

**What you see:** the machine boots, but the login screen loops, or a confined
(`staff_u`) login fails.

1. Switch to a text console: `Ctrl+Alt+F3`.
2. Log in as root or a `wheel` user.
3. `sudo setenforce 0`: permissive until the next boot.
4. `sudo selinux-why` shows what was refused. Fix the configuration and switch.

If no login works at all, make one boot permissive: add `enforcing=0` to the kernel
command line in the boot menu.

- GRUB: select the entry, press `e`, add it to the `linux` line, then `Ctrl+X`.
- systemd-boot: select the entry, press `e`, add it, then `Enter`. This needs
  `boot.loader.systemd-boot.editor` (on by default).
- lanzaboote (Secure Boot): the command line is signed and cannot be edited, so this
  does not work. Keep a way in that does not need it, such as a root password on the
  text console, before you enforce.

Booting the previous generation works too. If it is from before you turned SELinux on, the
next boot with SELinux relabels every file again, which can take as long as the first boot.

**Check:** `getenforce` says `Permissive`.

## Does it work with my setup?

With the default login (`unconfined_u`), everything you run runs in `unconfined_t`,
which the policy does not restrict. So your own applications behave as without SELinux.
The table is about the rest: daemons, file labels and the boot.

| Setup | Status |
|---|---|
| Docker, podman (rootful) | tested in CI (VM test `containers`). Host volumes need `:z`/`:Z`, see [above](#container-volumes) |
| Rootless podman | tested by hand once ([research log](https://github.com/WitteShadovv/nixos-selinux/blob/v0.1.0/notes/00-research-log.md) §25) |
| Flatpak | its system helper is tested in CI (VM test `package-modules`). Apps run as your login |
| flatnix and bubblewrap sandboxes | bubblewrap's `--disable-userns` is tested in CI, flatnix itself is not |
| AppArmor (`security.apparmor`) | not together with SELinux: the evaluation refuses both |
| Home Manager as a NixOS module | its activation steps are tested in CI, also for a `staff_u` login (a confined login needs `nixForConfinedLogins = true`, which undoes much of the confinement) |
| Home Manager standalone | not covered by CI. With an unconfined login it runs as you |
| ZFS | tested on fresh cloud installs. Datasets mounted late are labelled at boot |
| impermanence | tested in CI (VM test `impermanence`) |
| GNOME, KDE Plasma, Xfce | tested in CI |
| Niri, Hyprland, Sway, other compositors | not covered by CI |
| NVIDIA drivers | not covered by CI |
| Steam | not covered by CI |

Please report what you find, also when it just works, with the output of
`sudo selinux-why --report` and the
[denial report](https://github.com/WitteShadovv/nixos-selinux/issues/new?template=denial.yml)
template.
