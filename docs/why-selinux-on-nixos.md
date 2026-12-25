# Why SELinux on NixOS?

This page is for NixOS users who have not used SELinux before. It says what SELinux
adds to what NixOS already does, what it does not do, what it costs, and how it
compares with the alternatives. Most claims link to the code, a test or upstream
documentation.

**In short:** SELinux limits what a system service can do if someone takes it over
([an example with nginx](#a-concrete-example-a-compromised-nginx)). It does not sandbox
your desktop applications. This project is experimental: try it in a
VM, or on a machine you can reinstall.

## What NixOS already does

NixOS is not unprotected without SELinux:

- **Unix permissions.** Most daemons run as a user of their own, and files belong to
  users and groups.
- **A read-only store.** `/nix/store` is mounted read-only: services cannot change an
  installed program.
- **systemd sandboxing.** Many nixpkgs service modules switch on systemd's sandbox
  options for their unit: `ProtectSystem=`, `ProtectHome=`, `PrivateTmp=`,
  `NoNewPrivileges=`, a system call filter, fewer capabilities. nginx's module sets all
  of these. `systemd-analyze security <unit>` scores how sandboxed a unit is
  ([systemd-analyze](https://www.freedesktop.org/software/systemd/man/latest/systemd-analyze.html),
  [systemd.exec](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)).
  Not every module does this: fewer than a third of the files under
  `nixos/modules/services` in nixpkgs set `ProtectHome=` (nixos-unstable, December 2026).

SELinux does not replace any of this. It adds a second layer that works differently.

## What SELinux adds

With Unix permissions, a file's owner decides who may use it, and root may use
everything. SELinux is **mandatory access control** (MAC): a central policy, loaded
into the kernel at boot, must also allow each access. Owners cannot change it, and neither can a
process that has become root inside a confined service.

SELinux puts a label on every process and every file. A process's label is its
**domain**: nginx runs in `httpd_t`. A file's label is its **type**: `/etc/shadow` is
`shadow_t`. The policy lists what each domain may do to each type. In a **confined**
domain, anything not listed is refused. Other domains are **unconfined**: the policy
allows them almost everything. Your login and services the policy does not know run
in unconfined domains.

A **boolean** is an on/off switch in the policy that allows a group of extra rules.
Here you set booleans in your Nix configuration, for example
`security.selinux.booleans.httpd_can_network_connect = true;`.

This project builds Fedora's targeted policy, unmodified, and adds a module for NixOS.
So a daemon gets Fedora's rules for its domain. The add-on also widens some rules for
NixOS (every domain may read and map everything in the store, while running a program
from it still needs Fedora's rules; a service may change domain
when it starts a program even under `NoNewPrivileges=`; the Nix daemon and builds; `modules/selinux.nix`). It is not identical to a Fedora system.

What this adds to systemd sandboxing:

1. **The domain comes from the program, not from sandbox options.** A unit's domain is
   chosen by the label of the program it starts. A module that sets no sandbox
   options, or a sandbox option you switched off, does not change it. (A unit can ask
   for another domain with `SELinuxContext=`, where the policy allows that; a unit that
   starts its daemon through a wrapper script may end up unconfined. The
   [tested services](tested-services.md) page shows where each service lands.)
2. **Rules are by type, not by path.** Fedora gives SSH keys in every home, in
   `/root/.ssh` and in `/var/lib/*/.ssh` the same type, `ssh_home_t`, and one rule
   covers them all. A file's type is stored on the file, so every path to it (a bind
   mount, a hard link, a symbolic link) sees the same type. A new file takes its type
   from its directory; a moved file keeps its old type.
3. **Root is not enough.** A process that becomes root inside a confined domain still
   has only the rules of that domain.

### A concrete example: a compromised nginx

nginx runs in `httpd_t` (checked in the VM tests, see
[tested services](tested-services.md)). Suppose an attacker gets code execution in
nginx. nixpkgs runs nginx as its own user with few capabilities; suppose the attacker
also gets past that, to root. What may `httpd_t` read? We asked the policy this
repository builds (`nix build .#packages.x86_64-linux.policy`) with `sesearch`, from
setools:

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
| certificates and keys in `/etc/pki` and from ACME, and [secrets of sops-nix and agenix](recipes.md#secrets) | `cert_t` | **yes**, as far as the file modes allow |

`httpd_t` holds the `dac_override` capability: as root it may skip the Unix
permissions. It still cannot read the files marked "no", because no SELinux rule allows
it. For the two rows marked "yes", SELinux does not help: an attacker who is root in
`httpd_t` reads them. A few services Fedora knows are open to it too, such as Samba's
state (`samba_var_t`) and fail2ban's (`fail2ban_var_lib_t`).

Not in the table: everything in `/nix/store`. Every domain may read the store; it is
world-readable by design. A secret written into the store is not protected, so keep
secrets out of it (`*File` options, sops-nix, agenix).

Other rules are part of the picture too. `httpd_t` may start other programs, and some
of those run in other domains: `sesearch -A -s httpd_t -c process -p transition` lists
them. One is `httpd_unconfined_script_t`, an unconfined domain, for programs an
administrator labels `httpd_unconfined_script_exec_t`. Booleans you turn on widen
`httpd_t` further.

To check the table yourself (on a machine without the module, the policy file is in the
result of the `nix build` above, under `etc/selinux/targeted/policy/`):

```sh
nix shell nixpkgs#setools
sesearch -A -s httpd_t -t sshd_key_t -c file -p read /etc/selinux/targeted/policy/policy.*
sesearch -A -s httpd_t -t user_home_t -c file -p read /etc/selinux/targeted/policy/policy.*
```

The first prints nothing. The second prints one rule, marked
`[ httpd_read_user_content ]:True`: it applies only when that boolean is on.

How this fits with what NixOS does already: nixpkgs' nginx unit has
`ProtectHome=true`, so home directories are hidden from it anyway. SELinux is the
second layer there. It matters most where the sandbox leaves things visible:
`ProtectSystem=strict` makes `/etc` read-only, not unreadable, so without SELinux the
host keys are protected by their Unix permissions and by the unit's user and
capabilities. SELinux still holds if those are bypassed, for example through a kernel
bug, or in a unit that runs as root.
It also matters for the many services whose module sets no sandbox.

The table is what the policy says. The VM test `enforcing` checks part of it: a program
run as root in `httpd_t`, in place of a taken-over nginx, is refused `/etc/shadow`, a
host key of sshd, and files in `/root`, in a user's home and in its `~/.ssh`, although
the file modes allow the read. The test does not exploit nginx itself. The other rows
are read from the policy only, except `cert_t`: the VM test `containers` reads such a
secret from `httpd_t`.

## What it does not do

- **It does not confine your own programs by default.** A normal login, root's
  included, runs in `unconfined_t`, as on Fedora. Confined logins (`staff_u`,
  `user_u`) exist, but they cannot use the Nix daemon (`nix build`, `nix shell`)
  unless you allow it, and allowing it undoes much of their confinement
  ([Confining your own login](configuration.md#confining-your-own-login)).
- **It does not stop an administrator.** Root in an unconfined domain (a normal
  `sudo`) can switch SELinux to permissive with `setenforce 0` until the next boot.
  Fedora's boolean `secure_mode_policyload` forbids that; this project has not tested
  it. SELinux limits a compromised confined service, not a compromised admin.
- **It does not sandbox desktop applications one by one.** Fedora does not either. All
  of a user's applications share one domain. Sandboxes such as Flatpak or bubblewrap
  do that job.
- **A login daemon confines itself, not your session.** sshd, the display manager and
  the console login start sessions in `unconfined_t`, as on Fedora. Their domains
  confine the daemon, not what it logs you into.
- **It confines only what has a confined domain.** Services Fedora has no policy for
  run in `unconfined_service_t`. Some of Fedora's own domains are unconfined too: cron,
  udev, udisks and the container runtimes, for example. The Nix daemon runs in a domain
  of this project's own that is unconfined; builds are confined. The
  [tested services](tested-services.md) page lists which service runs where, and
  whether that domain confines it.
- **Some of Fedora's domains are permissive.** About 30 domains in this policy are
  marked permissive by Fedora (mostly systemd generators and new helpers, such as
  libvirt's `virtqemud_t`): their denials are logged, not enforced. `seinfo
  --permissive` lists them.
- **It does not stop kernel exploits.** SELinux is part of the kernel; a kernel bug can
  bypass it.
- **It is not a firewall or an update policy.** You still need both.

## What it costs

- **A first boot that labels every file.** The first boot gives every file its label,
  before the login screen. In our tests that took from seconds to a few minutes, and up
  to about 20 minutes for a large `/home` on a slow disk
  ([The first boot](first-boot.md)). Booting a generation without SELinux makes the
  next SELinux boot do it again.
- **Denials to understand.** Sometimes the policy refuses something you need, and the
  message is often only `Permission denied`. `sudo selinux-why` explains each denial
  and the line of configuration that fixes it ([recipes](recipes.md)). Some denials
  are hidden by the policy's `dontaudit` rules and not logged at all;
  `security.selinux.policy.disableDontaudit = true` shows them. One domain can be made
  permissive (`permissiveDomains`) until the fix is in place.
- **Rebuilt core packages.** systemd, PAM, OpenSSH, coreutils, sudo and D-Bus are
  rebuilt with SELinux support, and on aarch64 the kernel too. The project's binary
  cache (`nixos-selinux.cachix.org`, filled by CI) has them; what trusting it means is
  in [SECURITY.md](../SECURITY.md). Without it you build them yourself.
- **A little speed.** In one benchmark on a cloud machine, done with the research
  prototype (the code has changed since; it was not measured again), booting took about 5% longer, and most file and process operations 4 to
  12% longer. `ls -l` took about 2.6 times as long: it reads each file's extended
  attributes, and labelled files have some
  ([benchmark](../experiments/results/27-bench-summary.md)).
- **Less flexibility.** `/etc/selinux` is read-only: `semanage` and `setsebool -P`, the
  commands Fedora uses to change the policy, cannot make lasting changes. You set the
  same in the Nix configuration. Fedora's policy expects Fedora's file layout, so a
  data directory you moved needs one line of configuration (`pathAliases`).
- **An experimental project.** See [below](#about-this-project).

## How it compares

| | What confines a daemon | Coverage on NixOS | Cost |
|---|---|---|---|
| **systemd sandboxing alone** | the unit's own options: namespaces, read-only paths, capabilities, system call filters | what each nixpkgs module, or you, set for each unit | low |
| **AppArmor on NixOS** | a profile per program, matched by its path | nixpkgs has `security.apparmor`, and a handful of its modules ship a profile; most services have none | low to moderate; you write and keep up the profiles you need |
| **SELinux with this project** | a domain per service from Fedora's policy, rules by file type | many services Fedora has a confined domain for, where NixOS starts them as Fedora expects, without writing policy: about 120 units predicted confined; 30 checked in VM tests, 25 of them confined ([tested services](tested-services.md)) | moderate: first-boot relabel, denials to triage, rebuilt core packages, an experimental project |
| **Fedora or RHEL** | the same policy, on the distribution it was written for | the services Fedora has policy for, used by many people for years | not NixOS: no declarative configuration, no generations |

Notes on the table:

- **systemd sandboxing and SELinux work together.** Keep both.
- **SELinux and AppArmor cannot both be on.** The module refuses a configuration that
  also enables `security.apparmor`.
- **AppArmor** confines programs by profiles ([apparmor.net](https://apparmor.net/)).
  A profile attaches to a program by its path, and upstream profiles name FHS paths
  such as `/usr/sbin/<daemon>`. On NixOS programs live under `/nix/store`, so a profile
  must be written for NixOS. The nixpkgs module is
  [`nixos/modules/security/apparmor.nix`](https://github.com/NixOS/nixpkgs/blob/master/nixos/modules/security/apparmor.nix).
  AppArmor profiles are shorter and easier to read; Fedora's SELinux policy already
  covers far more services.
- **Fedora** is the better choice if you want SELinux that many people have used for
  years, and do not need NixOS. This project is for people who want NixOS and the
  policy Fedora already has.

More on SELinux itself: the [SELinux Notebook](https://github.com/SELinuxProject/selinux-notebook)
explains the concepts, and [Fedora's policy](https://github.com/fedora-selinux/selinux-policy)
is the one this project builds.

## About this project

- **Experimental.** NixOS VM tests run in CI on every change, for GNOME, Plasma and
  Xfce desktops and for servers. It has also run on cloud machines and on one desktop
  on bare metal. It has not been used by many people over
  weeks.
- **Written mostly by LLM coding agents** (Claude Code), directed, reviewed and tested
  by one maintainer, who reviews the direction and the results, not every line. No part
  has had an independent line-by-line review by a person yet
  ([How this was made](status.md#how-this-was-made)).
- **Bugs found by review.** Review passes, many of them by LLM agents with a
  security focus, found bugs in the tools that run as root. Each fix came with a
  regression test. Two examples from December 2026:
  - The full relabel bind-mounted a user's directory in a way that follows symbolic
    links. A user who replaced the directory with a link to `/` or `/etc/ssh` could
    have that tree labelled as home files at the next full relabel. It now opens each
    name without following a link, unless root owns the link and only root can change
    the path to it (PR #87, follow-up #93).
  - The relabel read `setfiles`' messages to decide whether a pass went through. A
    file name with line breaks in it could make it misread them, count a good pass as
    failed and, after three passes, give up. It now uses `setfiles`' exit status
    (PR #97).
- **Security reports** go through private reporting ([SECURITY.md](../SECURITY.md)).

## Who should wait

- You need each desktop application sandboxed: use Flatpak or bubblewrap.
- You need a track record of many users over years: use Fedora or RHEL.
- You cannot afford a long first boot, or a service that stops working until you fix a
  denial, on this machine.

## Try it

1. Try it in a VM first, or on a machine you can reinstall.
2. Start in permissive mode (`security.selinux.mode = "permissive"`): the policy logs
   what it would refuse and blocks nothing.
3. Follow the README's [Try it](../README.md#try-it) steps, check `sudo selinux-why`, then enforce.

To turn it off, boot a generation without SELinux, or set
`security.selinux.enable = false` and rebuild ([Turning it off](recovery.md#turning-it-off)).
