# Recipes: common problems and their fixes

The error you see rarely says "SELinux". If something says `Permission denied` and the
file permissions look right, run `sudo selinux-why` first.

Each recipe gives what you see, why, the line to add, and how to check it. All options
are under `security.selinux`. Until a fix is in place, `permissiveDomains = [ "<domain>" ];`
keeps one service working while the rest enforces; every denial is still logged.

Contents: [Web server and reverse proxy](#web-server-and-reverse-proxy) ·
[Data in another place](#data-in-another-place) · [Secrets](#secrets) ·
[Container volumes](#container-volumes) · [Backups with rsync](#backups-with-rsync) ·
[SSH keys in another place](#ssh-keys-in-another-place) ·
[A program you built, run from a unit](#a-program-you-built-run-from-a-unit) ·
[A service that runs unconfined](#a-service-that-runs-unconfined) ·
[A machine you only reach over ssh](#a-machine-you-only-reach-over-ssh) ·
[A machine nobody watches](#a-machine-nobody-watches) ·
[Stricter than Fedora's default](#stricter-than-fedoras-default) ·
[An update](#an-update).
Nobody can log in: the README's
[Recovery](../README.md#the-machine-does-not-boot-or-nobody-can-log-in).

## Web server and reverse proxy

**What you see:** nginx returns `502 Bad Gateway`. Its error log says
`connect() ... failed (13: Permission denied)`.

**Why:** nginx runs in `httpd_t`. Fedora's policy does not let it connect to other
ports unless a boolean allows it.

```nix
security.selinux.booleans.httpd_can_network_connect = true;
```

**A port the policy does not know.** A daemon that listens on an unusual port fails to
start with `bind() ... failed (13: Permission denied)`. Label the port with the type of
the service:

```nix
security.selinux.ports = [ { port = 8888; type = "http_port_t"; } ];
```

`seinfo --portcon 8888` shows a port's type. Do not turn on `nis_enabled` for this: it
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
| Nextcloud's `datadir`; the `/var/lib/<name>` of any PHP application that writes there | `/var/lib/nextcloud` |
| Redis' data | `/var/lib/redis` |
| sshd host keys | `/etc/ssh` (see [SSH keys](#ssh-keys-in-another-place)) |
| homes (`/data/home`), else sshd may not read their `authorized_keys` | `/home` (untested) |
| media that containers share with Samba, Jellyfin and the like (then no `:z`) | `/srv/containers` |
| docker's `data-root` | `/var/lib/docker` |
| podman's storage, also below a service user's home in `/var/lib` | `/var/lib/containers` |
| virtual mailboxes (`/var/vmail`) | `/var/spool/mail` |
| what PostgreSQL's `archive_command` writes | `/var/lib/pgsql/backups` |
| `.snapshots` of a subvolume that snapper keeps, other than `/`, `/home` and `/var` (make it first) | `/.snapshots` |

`selinux-why` names the line for a directory it sees refused, and `selinux-audit` for one in
a unit's `ReadWritePaths=` (`STATE`), as nixpkgs has it for databases.

The right-hand sides come from Fedora's file contexts. The VM tests cover the default
paths, not these moves.

Bind mounts need nothing: the source of every bind mount is an alias of its mount point
already (this covers impermanence). One that shows `/home`, `/var/www` or the like in a
second place (NFS' `/export/home`, a chroot in `/srv`) is an alias the other way round: the
files keep the labels of the first.

The switch also labels the files that are already there. It creates the directory if there
is none: on the root disk, if the disk it belongs on is not mounted then.

**Check:** `matchpathcon /data/pg` shows what the policy says, and `ls -dZ /data/pg`
shows the service's type (`postgresql_db_t`).

## Secrets

**What you see:** a daemon cannot open a password file or a TLS key from sops-nix,
agenix or `/var/lib/secrets`: `could not open file ...: Permission denied`.

**Why:** `/run/secrets` and `/run/agenix` are `var_run_t`, and the files on their
ramfs are `tmpfs_t`. `/var/lib/secrets` and ACME's certificates are `var_lib_t`. Most
confined daemons (PostgreSQL, MariaDB, Redis, HAProxy, sshd, postfix and others) may read
none of these; nginx, Caddy, Apache and Dovecot may read the last. All may read `cert_t`
and `etc_t`.

**What works today:**

- A secret that systemd reads for the daemon, with `EnvironmentFile=`, works: systemd
  itself is not confined.
- `permissiveDomains = [ "<the daemon's domain>" ];` keeps it working, with denials
  logged.
- `LoadCredential=` does not help: a confined daemon may not read its credentials either.

sops-nix's own key, which opens all of a machine's secrets, is safest as the ssh host key
(`sops.age.sshKeyPaths`) or below `/root`: below `/var/lib` the policy lets CUPS, Dovecot,
Apache and others read it.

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
  docker and podman put a `:Z` label back at the next start of the container.
- A directory that services of the host use too, or that a tmpfiles rule makes (which resets
  the label at a switch): no `:Z`, but an alias to `/srv/containers`, which all containers
  may use.
- NFS and SMB shares need the booleans `virt_use_nfs` or `virt_use_samba`.

**Check:** `ls -dZ /var/lib/app` shows `container_file_t`.

## Backups with rsync

**What you see:** a backup unit that runs `rsync` exits with code 23, or succeeds with
some files missing. Its log has `Permission denied (13)` for each such file.

**Why:** a unit's `script =` (and its `ExecStart=`) enters the domain Fedora has for each
program it starts. rsync runs in `rsync_t`, which may not read homes or most of the
system. The same holds for other tools with a domain of their own, such as `mount`,
`lvm`, `iptables` and `ssh-keygen`.

**Fix**, by where the copy goes (below `security.selinux.booleans`; from the policy's rules,
not tested):

- to another disk: `rsync_full_access = true;` (read and write all but password files);
- to another machine over ssh: `rsync_export_all_ro = true;` (read everything) and
  `rsync_client = true;` (start ssh);
- or use restic or borg: they run unconfined, as the unit does.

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

**Check:** `ls -Z /persist/etc/ssh` shows `sshd_key_t` on the keys. Before you enforce,
`sudo systemctl restart sshd`: `sudo selinux-why sshd` shows no new denial.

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
- Start it through an installed program: `sudo systemd-run -d env ./result/bin/server`.
- `security.selinux.store.trust = "everything";` makes every store path installed
  software (see the README, "What differs from Fedora").

**Check:** `systemctl status <unit>` is running.

## A service that runs unconfined

**What you see:** the build's list names your service. SELinux does not limit it, as on
Fedora. systemd can; this rates each service on the list (10 is worst):

```sh
systemd-analyze security --no-pager |
  grep -Ff <(cut -f1 /run/current-system/selinux/domains/unconfined)
```

Start with those that listen on the network and rate above 7. Many of nixpkgs' modules set
all they can. For the others, and for your own:

```nix
systemd.services.myapp.serviceConfig = {
  DynamicUser = true;            # not root (or a User of its own); /tmp of its own; the
                                 # system is read-only
  StateDirectory = "myapp";      # the one place it may write to
  ProtectHome = true;
  PrivateDevices = true;
  ProtectKernelTunables = true;
  CapabilityBoundingSet = "";    # CAP_NET_BIND_SERVICE for a port below 1024
  RestrictAddressFamilies = [ "AF_INET" "AF_INET6" "AF_UNIX" ];
};
```

**Check:** the service still works, and `systemd-analyze security myapp` gives a lower
number. For a domain of its own see the README's
[Your own services](../README.md#your-own-services).

## A machine you only reach over ssh

**What can cost you the login** once it enforces:

- sshd's host keys outside `/etc/ssh`, and homes outside `/home`: see
  [above](#ssh-keys-in-another-place). The build warns of a host key sshd may not read, and
  of homes there.
- Homes on NFS, SMB or sshfs: sshd reads the keys there only with
  `security.selinux.booleans.use_nfs_home_dirs = true;` (`use_samba_home_dirs`,
  `use_fusefs_home_dirs`). The build warns of these too.
- `services.openssh.authorizedKeysCommand` with a program that asks a server (Google's OS
  Login does). It runs in sshd's domain, which may not connect.
  `security.selinux.booleans.authlogin_yubikey = true;` opens ports 80 and 443 to it, and to
  the other programs that log people in (from the policy's rules, not tested).
- A WireGuard tunnel of systemd-networkd whose `PrivateKeyFile=` is below `/run` or
  `/var/lib`: networkd may not read it there, but below `/etc`.
  `networking.wireguard.interfaces` is not affected.

**Boot enforcing once.** While the configuration still says `mode = "permissive"`, and after
the README's step 5 has gone well, start the same system with `enforcing=1`, past the boot
loader. If it does not come back, reset it from the provider's panel: the boot loader knows
nothing of this, and starts it permissive. As root:

```sh
p=$(readlink -f /run/current-system)
umask 077
cp --no-preserve=mode $p/initrd /run/trial-initrd
# the initrd's own ssh host keys and other secrets, if it has any
[ ! -e $p/append-initrd-secrets ] || $p/append-initrd-secrets /run/trial-initrd
kexec --load $p/kernel --initrd=/run/trial-initrd \
  --append="init=$p/init $(cat $p/kernel-params) enforcing=1"
rm /run/trial-initrd
systemctl kexec
```

After a reset, `sudo selinux-why --all` says what was refused. If all went well, remove the
`mode` line and switch. (Not with `security.protectKernelImage`, which forbids kexec.)

**Deploying:** `nixos-rebuild --target-host`, `system.autoUpgrade`, colmena, deploy-rs and
comin need nothing. deploy-rs' `magicRollback` (on by default) is a net of its own: it goes
back unless a new ssh login works after the switch (over a `ControlMaster` connection it is not
a new one), also from enforcing to permissive.

**Updates nobody attends:** with systemd-boot, NixOS can leave a generation that does not
boot well (its own feature, not tested here):

```nix
boot.loader.systemd-boot.bootCounting.enable = true;
# a boot is good once sshd runs
systemd.services.sshd = {
  requiredBy = [ "boot-complete.target" ];
  before = [ "boot-complete.target" ];
};
```

After three boots without sshd the one before is started. Nothing resets the machine for
you, and sshd running does not mean that a login works.

**Locked out:** a rescue system is enough, see
[Recovery](../README.md#the-machine-does-not-boot-or-nobody-can-log-in), step 2.

## A machine nobody watches

**What you see:** nothing. New terminals of root and `wheel` say when files lack labels or
the mode is not the configured one, but nobody opens one there.

**Fix:** run `selinux-audit` every night. It exits with 1 when SELinux is off or permissive
against the configuration, when files lack labels, when a service runs outside its domain, and
when something was refused since the date of the file in the last line. That is a failed unit
like any other:

```nix
systemd.services.selinux-audit = {
  startAt = "daily";
  after = [ "multi-user.target" ];   # not while services still start
  serviceConfig.ExecStart = "/run/current-system/sw/bin/selinux-audit";
  # onFailure = [ "tell-me.service" ];   # a unit of yours
};
systemd.timers.selinux-audit.timerConfig.Persistent = true;   # also if it is off at midnight
systemd.tmpfiles.rules = [ "f /var/lib/selinux/denials-seen" ];
```

- `systemctl --failed` lists it, and `journalctl -u selinux-audit` has the reason.
- **After a denial** it fails every night until you say that you have looked
  (`sudo selinux-why --all`): `sudo touch /var/lib/selinux/denials-seen`. What is known to be
  harmless, allowed by now, or only logged does not count.
- **A denial that does no harm** but comes back every day: have it no longer logged. That
  allows nothing. `sudo audit2allow -a -D -r` prints a `dontaudit` line for each denial on
  record; put the one you mean, with its `require`, into `security.selinux.policy.extraRules`,
  and please report it.
- **Logs in one place** (Loki, Elasticsearch): denials are in the journal too. Look for
  `avc:  denied` (two spaces) with `permissive=0`.
- **Prometheus:** `services.prometheus.exporters.node.enabledCollectors = [ "systemd" ];`,
  and an alert on `node_systemd_unit_state{state="failed"} == 1`. For the mode alone:
  `node_selinux_enabled == 0 or node_selinux_current_mode != node_selinux_config_mode`
  (without SELinux only the first of the three exists).
- **Try the alarm once, in enforcing mode.** Mail that a unit sends through msmtp runs in
  `sendmail_t`, which may not read a password below `/run`, although the same mail goes out
  from your shell.

**`system.autoUpgrade`:** watch `nixos-upgrade.service` too. It fails when an update does not
build, or when its policy or labels could not be applied. The build also stops for a service
that the update would leave unconfined, and then every later update stops with it, security
fixes included. `security.selinux.checks.domains = "warn";` installs it and warns in the log.

## Stricter than Fedora's default

For a server with several people on it. From the policy's rules, not tried in a VM: start
with `mode = "permissive"`.

```nix
security.selinux = {
  logins.__default__ = "user_u";        # 1. everyone is confined,
  logins.alice = "staff_u";             #    and alice may use sudo
  booleans.user_exec_content = false;   # 2. they run only what is installed
  booleans.deny_ptrace = true;          # 3. no process traces another one
};
```

1. Whoever has no entry of their own has no `sudo` and may not use the Nix daemon. Root
   stays unconfined, so deploying as root works. **Costs:** what
   [confined logins](confined-login.md) cost. It also meets the accounts that a service logs
   people in as: a `git push` to Forgejo over ssh fails, since `user_t` may not write to
   `/var/lib`. Such an account needs `logins.forgejo = "unconfined_u";`, and
   `users.users.forgejo.uid` set to the uid it has.
2. Programs in their homes, in `/tmp` and in store paths outside the system do not start
   (`staff_exec_content` for `staff_u`). It is a hurdle: a script still runs as
   `bash script`. **Costs:** what they build or download themselves.
3. **Costs:** gdb and strace, for root too. Nix builds keep them.

An account that only stores files, or pushes to git repositories in its home, can be `guest_u`:
as `user_u`, and it opens no TCP connections (but to Kerberos).

**Without dhcpcd:** Fedora's policy keeps the domain of its scripts permissive: nothing is
refused there. `networking.useNetworkd = true;` or NetworkManager does without dhcpcd. No option
takes out Fedora's other permissive domains (mostly systemd's generators, at boot) or its
module `unconfined`, in which every service without a policy of its own runs.

**Leave these booleans alone:**

| Boolean | What it does here |
|---|---|
| `secure_mode_policyload` | Policy, booleans and mode are fixed until the next boot. So every `nixos-rebuild switch` fails at the policy, and one to a system without SELinux leaves a machine nobody can log in to; only `boot` and a reboot work. It does not hold root, who can change what boots |
| `secure_mode_insmod` | No kernel module loads once the policy is there, the network card's neither. `security.lockKernelModules = true;` does it when the machine is up |
| `unconfined_login = false` | Root, and whoever is not confined, can log in neither over ssh nor on the console or the rescue shell |
| `deny_execmem` | No program makes memory it can write and run: expect browsers, Java and Node to fail, as services too |

**Check:** `sudo semanage login -l`, `getsebool deny_ptrace`, and as one of them `id -Z`.

## An update

**Before it.** Which Fedora policy it brings, and what that changes for this machine:

```sh
nixos-rebuild build --flake .#myhost                 # makes ./result
nix store diff-closures /run/current-system ./result # selinux-policy-...: two dates
sudo nixos-rebuild dry-activate --flake .#myhost     # changes no service
```

The last one names the services that would gain or lose their domain, and the domains that the
new policy no longer keeps permissive. Fedora has a new domain only log for some months. Then
what was logged for it is refused: `sudo selinux-why --all` shows it. The switch says all this
too, and names [CHANGELOG.md](../CHANGELOG.md) when it has something new for you;
`nixos-rebuild boot` does not. The whole difference:
`nix run github:WitteShadovv/nixos-selinux#policy-diff -- /run/current-system/selinux/policy
./result/selinux/policy`.

**A service fails after it:** `sudo selinux-why <service>`. If it is the policy, keep that one
domain permissive (`permissiveDomains`) and report it.

**Going back:** an older generation (`nixos-rebuild switch --rollback`, or the boot menu) has
its own policy and puts its own labels back. To go back with SELinux alone and keep the newer
nixpkgs, pin one of these in your flake:

```nix
# this module, and the policy it had. The revision is in the flake.lock from
# before the update, at nixos-selinux
inputs.nixos-selinux.url = "github:WitteShadovv/nixos-selinux/<revision>";

# or Fedora's policy alone, which your machine then builds (some minutes)
inputs.nixos-selinux.inputs.fedora-selinux-policy.url =
  "github:fedora-selinux/selinux-policy/<commit>";
```

The commit is in the `flake.lock` from before the update, at `fedora-selinux-policy`. A pin
gets no fixes, security ones included: remove it once the reason is gone.
