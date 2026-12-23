# Recipes: common problems and their fixes

The error you see rarely says "SELinux". If something says `Permission denied` and the
file permissions look right, run `sudo selinux-why` first.
`sudo selinux-why --service <unit>` shows what a service's domain may do (ports, file
types, booleans) and the line that widens each, before anything is denied.

Each recipe gives what you see, why, the line to add, and how to check it. All options
are under `security.selinux`. Until a fix is in place, `permissiveDomains = [ "<domain>" ];`
keeps one service working while the rest enforces; every denial is still logged.

Contents: [Web server and reverse proxy](#web-server-and-reverse-proxy) ·
[Data in another place](#data-in-another-place) · [Secrets](#secrets) ·
[Container volumes](#container-volumes) · [Backups with rsync](#backups-with-rsync) ·
[SSH keys in another place](#ssh-keys-in-another-place) ·
[A program you built, run from a unit](#a-program-you-built-run-from-a-unit) ·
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
| a home directory root (`/data/home`) | `/home` (untested) |

The right-hand sides come from Fedora's file contexts. The VM tests cover the default
paths, not these moves.

Bind mounts need nothing: the source of every bind mount is an alias of its mount point
already (this covers impermanence).

Files that exist already keep their old label until you relabel them:
`sudo restorecon -R /data/pg`.

**Check:** `matchpathcon /data/pg` shows what the policy says, and `ls -dZ /data/pg`
shows the service's type (`postgresql_db_t`).

## Secrets

**What you see:** a daemon cannot open a password file or a TLS key from sops-nix,
agenix or `/var/lib/secrets`: `could not open file ...: Permission denied`.

**Why:** `/run/secrets` and `/run/agenix` are `var_run_t`, and the files on their
ramfs are `tmpfs_t`. `/var/lib/secrets` is `var_lib_t`. Most confined daemons
(PostgreSQL, MariaDB, Redis, sshd, postfix and others) may read none of these. They may
read `cert_t` and `etc_t`.

**What works today:**

- A secret that systemd reads for the daemon, with `EnvironmentFile=`, works: systemd
  itself is not confined.
- `permissiveDomains = [ "<the daemon's domain>" ];` keeps it working, with denials
  logged.
- Other routes (systemd's `LoadCredential=`, an alias to a `cert_t` path) are not tested
  yet.

A label for secret directories that the module sets by itself is not decided yet.

**Check:** `ps -eZ | grep <daemon>` shows its domain; `sudo selinux-why` lists what it
was refused.

## Container volumes

**What you see:** a podman or docker container that uses a host directory crash-loops,
and the app inside logs `Permission denied`. Nothing on the host mentions SELinux.
Typical cases: `virtualisation.oci-containers.containers.<name>.volumes =
[ "/var/lib/app:/data" ]`, compose's `./src:/app`, a media library on `/mnt`.

**Why:** containers run in `container_t`, which may not use host files with their usual
labels. The module turns on docker's SELinux support; podman has it on by itself.

**Fix:** add `:z` (shared by several containers) or `:Z` (one container only) to the
volume:

```nix
virtualisation.oci-containers.containers.app.volumes = [ "/var/lib/app:/data:Z" ];
```

- Never use `:Z` or `:z` on your home, `/`, `/etc`, `/var/lib` or other system
  directories. It relabels the whole tree for containers, and the system then cannot
  use it.
- A full relabel (`/var/lib/selinux/autorelabel`, `/.autorelabel`) resets these labels.
  podman puts a `:Z` label back at each `podman run`. docker does it only when the
  container is created.
- NFS and SMB shares need the booleans `virt_use_nfs` or `virt_use_samba`.

**Check:** `ls -dZ /var/lib/app` shows `container_file_t`.

## Backups with rsync

**What you see:** a backup unit that runs `rsync` exits with code 23, or succeeds with
some files missing. Its log has `Permission denied (13)` for each such file.

**Why:** a unit's `script =` (and its `ExecStart=`) enters the domain Fedora has for each
program it starts. rsync runs in `rsync_t`, which may not read homes or most of the
system. The same holds for other tools with a domain of their own, such as `mount`,
`lvm`, `iptables` and `ssh-keygen`.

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
`/etc/ssh/authorized_keys.d` (untested). For a home outside `/home`, see the table in
[Data in another place](#data-in-another-place).

**Before you enforce on a remote machine:** boot it permissive once, and check
`sudo ausearch -m avc -ts boot -c sshd` is empty.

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

Booting the previous generation works too. If it is one from before you turned SELinux
on, the next boot with SELinux relabels every file again, as the first boot did: plan
for that time.

**Check:** `getenforce` says `Permissive`.

## Does it work with my setup?

With the default login (`unconfined_u`), everything you run runs in `unconfined_t`,
which the policy does not restrict. So your own applications behave as without SELinux.
The table is about the rest: daemons, file labels and the boot.

| Setup | Status |
|---|---|
| Docker, podman (rootful) | tested in CI (VM test `containers`); host volumes need `:z`/`:Z`, see [above](#container-volumes) |
| Rootless podman | tested by hand once (`notes/00-research-log.md` §25) |
| Flatpak | its system helper is tested in CI (VM test `package-modules`); apps run as your login |
| flatnix and bubblewrap sandboxes | bubblewrap's `--disable-userns` is tested in CI; flatnix itself is untested |
| Home Manager as a NixOS module | its activation steps are tested in CI, also for a `staff_u` login |
| Home Manager standalone | untested; with an unconfined login it runs as you |
| ZFS | tested on fresh cloud installs; datasets mounted late are labelled at boot |
| impermanence | tested in CI (VM test `impermanence`) and on one bare-metal desktop |
| GNOME, KDE Plasma, Xfce | tested in CI |
| Niri | tested on one bare-metal desktop |
| Hyprland, Sway, other compositors | untested |
| NVIDIA drivers | untested |
| Steam | untested |

Please report what you find, also when it just works, with the output of
`sudo selinux-why --report` and the
[denial report](https://github.com/WitteShadovv/nixos-selinux/issues/new?template=denial.yml)
template.
