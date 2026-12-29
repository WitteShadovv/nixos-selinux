# Why SELinux on NixOS?

This page is for NixOS users who haven't used SELinux before. SELinux limits what a system
service can do if someone takes it over. It works next to what NixOS already does.

## What NixOS already does

- Most daemons run as a user of their own.
- `/nix/store` is read-only, so a service can't change an installed program.
- Many service modules turn on systemd's sandbox options, such as `ProtectSystem=`,
  `ProtectHome=` and `NoNewPrivileges=`. nginx's module does. `systemd-analyze security
  <unit>` shows how sandboxed a unit is.

Not every module does this. Fewer than a third of the files under `nixos/modules/services`
in nixpkgs set `ProtectHome=` (nixos-unstable, December 2026).

## What SELinux adds

With Unix permissions, a file's owner decides who may use it and root may use everything.
SELinux adds a central policy that is loaded at boot. An access has to be allowed by both. File owners can't change it. Neither can a process that became root inside a confined
service.

Every process and every file has a label:

- A process's label is its **domain**. nginx runs in `httpd_t`.
- A file's label is its **type**. `/etc/shadow` is `shadow_t`.
- The policy lists what each domain may do with each type. In a **confined** domain,
  everything else is refused. An **unconfined** domain may do almost everything.
- A **boolean** switches a group of extra rules on or off, for example
  `security.selinux.booleans.httpd_can_network_connect = true;`.

This project builds Fedora's targeted policy unmodified and adds a module for NixOS. That
module also [widens some rules](status.md#rules-beyond-fedora).

Compared to systemd sandboxing:

1. The domain comes from the label of the program a unit starts. It is the same whether or
   not the module sets sandbox options. A unit can ask for another domain with
   `SELinuxContext=` where the policy allows it. A unit that starts its daemon through a
   wrapper script may end up unconfined. [Tested services](tested-services.md) shows which
   domain each service runs in.
2. Rules go by type instead of path. SSH keys in a home, in `/root/.ssh` and in
   `/var/lib/*/.ssh` all have the type `ssh_home_t`, and one rule covers them. The type is
   stored on the file, so a bind mount or a link shows the same one. A new file gets the
   type of its directory. A moved file keeps its old type.
3. Root is not enough. A process that becomes root in a confined domain still only has that
   domain's rules.

### A concrete example: a compromised nginx

nginx runs in `httpd_t`. Say an attacker runs code in it and even gets to root. What can
they read? This is what the policy says:

| File | Its type | May `httpd_t` read it? |
|---|---|---|
| `/etc/shadow` | `shadow_t` | no: no rule allows it |
| sshd's host keys (`/etc/ssh/ssh_host_*_key`) | `sshd_key_t` | no: no rule allows it |
| files in `/root` | `admin_home_t` | no: it may pass through the directory, not read the files in it |
| files in a user's home | `user_home_t` | only with the boolean `httpd_read_user_content`, off by default |
| `~/.ssh`, `/root/.ssh` | `ssh_home_t` | the same: only with `httpd_read_user_content` |
| `~/public_html` | `httpd_user_content_t` | only with the boolean `httpd_enable_homedirs` (or `httpd_unified`), both off by default |
| PostgreSQL's data (`/var/lib/postgresql`) | `postgresql_db_t` | no: no rule allows it |
| `/var/lib/<a service Fedora does not know>` | `var_lib_t` | **yes**, as far as the file modes allow |
| certificates and keys in `/etc/pki`, certificates from ACME | `cert_t` | **yes**, as far as the file modes allow |
| keys from ACME | `nixos_acme_key_t` | **yes**, as far as the file modes allow, unless you leave it out of `secretReaders` |
| [secrets of sops-nix and agenix](recipes.md#secrets) | `nixos_secret_t` | **yes**, as far as the file modes allow, unless you leave it out of `secretReaders` |

`httpd_t` has the `dac_override` capability, so as root it may skip Unix permissions. It
still can't read the files marked "no". It can read the ones marked "yes", and SELinux
doesn't help there. A few services Fedora knows are readable too, such as Samba's state
and fail2ban's.

Every domain may read everything in `/nix/store`. Keep secrets out of it and use `*File`
options, sops-nix or agenix.

`httpd_t` may also start programs that run in other domains. One of those domains,
`httpd_unconfined_script_t`, is unconfined. It is for programs an administrator labels
`httpd_unconfined_script_exec_t`. Booleans you turn on widen `httpd_t` further.

You can check the table yourself:

```sh
nix shell nixpkgs#setools
sesearch -A -s httpd_t -t sshd_key_t -c file -p read /etc/selinux/targeted/policy/policy.*
sesearch -A -s httpd_t -t user_home_t -c file -p read /etc/selinux/targeted/policy/policy.*
sesearch -A -s httpd_t -c process -p transition /etc/selinux/targeted/policy/policy.*
```

The first search prints nothing. The second prints one rule marked
`[ httpd_read_user_content ]:True`, so it only applies when that boolean is on. The third
lists the domains nginx may start programs in. Without the module installed, build the
policy with `nix build .#packages.x86_64-linux.policy` in this repository. The file is in
`result/etc/selinux/targeted/policy/`.

nginx's unit already has `ProtectHome=true`, so homes are hidden from it anyway. SELinux
matters more where the sandbox leaves things visible. `ProtectSystem=strict` makes `/etc`
read-only, but root can still read the host keys in it. SELinux also covers services whose
module sets no sandbox.

The VM test `enforcing` checks part of the table. It runs a program as root in `httpd_t`.
That program is refused `/etc/shadow`, an sshd host key and files in `/root`, in a user's
home and in its `~/.ssh`. The test doesn't exploit nginx itself. The demo VM runs the same
script as `sudo break-in`. With `--compare` it runs again without SELinux enforcing for a
moment, and then every read succeeds. The VM test `package-modules` covers the two ACME rows
and `containers` the `nixos_secret_t` row. The other rows come from the policy only.

## Where it stops

- Your own login is not confined by default, as on Fedora. Neither is root's. You can
  [confine a login](configuration.md#confining-your-own-login), but it then can't use the
  Nix daemon, except through `sudo`. `nixForConfinedLogins = true` allows it and undoes much
  of the confinement.
- An administrator can turn it off. Root in a normal `sudo` can run `setenforce 0`. Anyone
  at the boot menu can add `enforcing=0` or boot an older generation. Fedora's boolean
  `secure_mode_policyload` forbids `setenforce 0`, but our tests don't cover it.
- Desktop applications all share your login's domain. Use Flatpak or bubblewrap to sandbox
  them.
- sshd, the display manager and the console login are confined, but the sessions they start
  are not.
- Services Fedora has no policy for run in `unconfined_service_t`. Some of Fedora's own
  domains are unconfined too, such as cron, udev, udisks and the container runtimes. So is
  the Nix daemon. Its builds are confined with Nix but not with Lix.
- Fedora marks about 30 domains permissive, so their denials are only logged. Most are
  systemd generators and new helpers such as libvirt's `virtqemud_t`. `seinfo --permissive`
  lists them.
- A kernel bug can bypass SELinux because it is part of the kernel.

## What it costs

- The first boot labels every file. In our tests that took from seconds to a few minutes,
  and up to about 20 minutes for a large `/home` on a slow disk
  ([the first boot](first-boot.md)). It happens again after you boot a generation without
  SELinux.
- Sometimes the policy refuses something you need. The message is often just
  `Permission denied`. `sudo selinux-why` explains the denial and shows a fix if there is
  one. The policy hides some denials with `dontaudit` rules.
  `security.selinux.policy.disableDontaudit = true` shows them.
- systemd, PAM and a few other packages are rebuilt with SELinux support. The
  [binary cache](install.md#2-use-the-binary-cache) has them.
- It is a little slower. In one benchmark of the early prototype, booting took about 5%
  longer and most file and process operations 4 to 12% longer. `ls -l` took about 2.6 times
  as long. It hasn't been measured since
  ([benchmark](https://github.com/WitteShadovv/nixos-selinux/blob/v0.1.0/experiments/results/27-bench-summary.md)).
- `semanage` and `setsebool -P` can't make lasting changes. You set the same things in your
  configuration. If you moved a data directory, it needs a `pathAliases` line.

## How it compares

| | What confines a daemon | Coverage on NixOS | Cost |
|---|---|---|---|
| systemd sandboxing alone | the unit's own options | what each module, or you, set for each unit | low |
| AppArmor on NixOS | a profile per program, matched by path | a handful of nixpkgs modules ship a profile | low to moderate. You write the profiles you need |
| SELinux with this project | a domain per service from Fedora's policy, rules by file type | about 120 units predicted confined. 45 services checked in VMs, 40 of them confined ([list](tested-services.md)) | moderate. First-boot relabel, denials to sort out, rebuilt core packages |
| Fedora or RHEL | the same policy on the distribution it was written for | what Fedora has policy for, used by many people for years | you leave NixOS |

Keep systemd's sandboxing on, since the two work together. SELinux and AppArmor can't both
be on. The module refuses that configuration.

AppArmor profiles are shorter and easier to read. They match programs by path, and upstream
profiles name paths like `/usr/sbin/<daemon>`, so they have to be written for NixOS. The
module is
[`nixos/modules/security/apparmor.nix`](https://github.com/NixOS/nixpkgs/blob/master/nixos/modules/security/apparmor.nix).

Use Fedora or RHEL if you need vendor support or a setup many people have used for years.

To read more about SELinux, start with the
[SELinux Notebook](https://github.com/SELinuxProject/selinux-notebook).
[Fedora's policy](https://github.com/fedora-selinux/selinux-policy) is the one this project
builds. [Other SELinux projects for NixOS](research.md#related-work) are in the research
notes.

## Try it

Run the demo VM, or start in permissive mode on your machine. The
[README](../README.md#try-it) has the steps. Try it on a less important machine first, because the first
boot can be long and a denial can stop a service until you fix it.
[Turning it off](recovery.md#turning-it-off) is a rebuild and a reboot.
