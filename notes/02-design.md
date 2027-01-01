# SELinux on NixOS: proposed design

This is the design the research converged on. It is backed by the module in this
repository (`modules/`, `pkgs/`, `tools/`), automated VM tests (section 7), and experiments.
Their raw logs are in
[`experiments/results/`](https://github.com/WitteShadovv/nixos-selinux/tree/v0.1.0/experiments/results) under the tag v0.1.0
(files are cited as "results `nn`"). Section 7 says exactly what was verified and section 8 what was
not. The chronological record, including dead ends and my own bugs, is the
[research log](https://github.com/WitteShadovv/nixos-selinux/blob/v0.1.0/notes/00-research-log.md) under the same tag (sections are cited as
"log §n"). "Prior art" is the
[comparison of the existing attempts](https://github.com/WitteShadovv/nixos-selinux/blob/v0.1.0/notes/01-prior-art.md) there.

## 1. What you get

```nix
{ security.selinux.enable = true; }
```

- NixOS boots in **enforcing** mode with **Fedora's targeted policy, unmodified**: built
  from Fedora's source as Fedora's spec builds it, plus one module of NixOS rules. The
  deviations in the build: container-selinux's `container` module is enabled in the same
  build (Fedora ships it as a separate package), and the modules Fedora ships with the
  package of the service they confine (`mysql-selinux`, `fail2ban-selinux`, ...) are
  built in whether the service is enabled or not (3.1, `policy.packageModules`).
- Services Fedora has policy for run in Fedora's domains, as long as their programs get
  the upstream label (most do with no per-package work; not all, see 6 and 8).
  Seen under enforcement in their upstream domains (observed in the labs; a full process
  listing was not kept, the build-time prediction for each is in results `23`): sshd, nginx, chronyd, cron, atd,
  dbus-broker, journald, rsyslog, logind, udevd, auditd, nscd (nsncd), NetworkManager,
  avahi, CUPS, unbound, PostgreSQL, redis, memcached, MariaDB (VM test `enforcing`).
  Under enforcement too, with Fedora's per-package modules (3.1): fail2ban, grafana,
  cockpit, frr, usbguard and flatpak's system helper (VM test `package-modules`).
- Logins (ssh, console, su, sudo) get `unconfined_u:unconfined_r:unconfined_t`, as on
  Fedora. Users can be mapped to confined SELinux users (`user_u`, `staff_u`); by
  default the Nix daemon refuses them (`nixForConfinedLogins = false`), since using it
  would undo much of their confinement; `true` lets them in (6).
- Switching generations, rolling back live or by booting an older generation,
  `nix build` (also by unprivileged users), `nix-store --verify`, `--optimise` keep
  working.
- The NixOS-specific policy is small: a few dozen rule statements for the base system
  (counting each macro call once; they expand to more), 13 lines for the Nix daemon, 67
  confining its builds (`nix_build_t`), about 15 file-context lines, and a few rules
  for single services (auditd, NetworkManager, colord), each only when that service
  is enabled (3.7).
- A service whose NixOS module does things differently from upstream is adapted with a
  line or two in that module (3.8). Of the 26 services and base components in that table,
  15 needed nothing, 3 only a generic mechanism, 6 a line or two, one (postfix, which
  relocates everything) about ten, and one (fail2ban) has its policy in a package of
  its own, built in as Fedora's package would install it.
- By default (`store.trust = "system"`, two tiers), only what an activated system
  generation contains counts as installed software; what users build is a type of its own that
  confined daemons cannot execute (3.3, 6).

## 2. The idea in seven sentences

1. **Translate the path, not the policy.** A store path is a little `/usr`:
   `/nix/store/<hash>-openssh/bin/sshd` is looked up in the *unmodified* upstream
   `file_contexts` as `/usr/bin/sshd`, by the real libselinux, at build time.
2. **NixOS already knows the FHS name of everything that does not look like `/usr`.**
   `environment.etc."ssh/sshd_config".source` *is* `/etc/ssh/sshd_config`;
   `systemd.units."sshd.service".unit` *is* `/usr/lib/systemd/system/sshd.service`; a
   generated `unit-script-foo-start` is a shell script, which PID 1 runs as it runs a
   shell (`/usr/bin/bash`). The module system states these
   equivalences; nobody writes them by hand.
3. **Only exact paths of the administrator's own closure get a type that carries
   privilege**, via a manifest computed when the system is built. Building a store path
   that merely looks like `…/bin/sshd` gets you nothing.
4. **Everything else in the store has one type (or two, by trust), inherited at
   creation.** A path Nix creates five seconds from now is labelled the moment it exists,
   and the manifest is small.
5. **Labels are ordinary xattrs, written from the initrd before the policy is loaded**,
   and re-checked on every boot and switch in a second or two; the policy is then loaded
   by the real root's systemd exactly as on Fedora.
6. **A labelled file is made the store optimiser's canonical copy of its contents**, so
   that hard-linking identical files can never hand it somebody else's label.
7. **The policy does not depend on the system closure**, so it is built once and reused;
   the closure-dependent part is the manifest.

## 3. How it works

### 3.1 Policy: upstream source, built in three derivations

`pkgs/selinux-policy/default.nix`

| Stage | What | Cost here (2 cores) | Depends on |
|---|---|---|---|
| `modules` | compile every upstream module to `.pp`, exactly as Fedora's spec does (`bare`, `conf`, their `modules.conf`/`booleans.conf`/`users`, `base.pp`, `modules`) | ~1 min | upstream source only |
| `extraModulesPp` | compile the NixOS add-on module against the policy's installed headers, as Fedora's per-package modules are (below) | seconds | `modules`, the NixOS options |
| `linked` | `semodule -n -p $out` links them into `policy.NN`, `file_contexts`, `seusers`, `file_contexts.homedirs`; applies declared booleans, login mappings, path aliases; records every boolean's value | ~25 s | `modules`, a few NixOS options |

Output layout is what a distribution installs: `$out/etc/selinux/targeted/...` and the
module store under `$out/var/lib/selinux`. `environment.etc."selinux/targeted"` points at
it. There is no mutable policy store at run time (see 9 for how
SELinux 3.12 allows one on top).

Local customisation goes where the stock tools put it: booleans into `booleans.local`,
login mappings into `seusers.local`, port labels into `ports.local` (libsemanage puts them
ahead of the policy's own, so one for a port the policy labels takes its place, as
`semanage port -m`), and the real libsemanage rebuilds the policy from the module store.
A permissive domain is a module of its own, `permissive_<type>` holding
`(typepermissive <type>)`, as `semanage permissive -a` installs it (log §40). `semanage.conf` is Red Hat's in the points that matter
(`usepasswd=False`, `ignoredirs=/root;/bin;...`, `optimize-policy=true`).

Pitfalls found by building it (all handled in the derivation):

- tool paths must come from the environment, because Fedora's Makefile does
  `CHECKMODULE += -M` without `override`;
- Fedora's base module needs `container.{te,if,fc}` from `containers/container-selinux`;
- Fedora's per-package modules (`mysql-selinux`, ...; `policy.packageModules`, one flake
  input each) cannot join the tree as `container` does: frr's `.if` carries guarded
  copies of interfaces of `sysnetwork`, for older policies, and the tree reads its
  `.if` files sorted by name, so frr's copy comes first and the real one is then a
  duplicate, a fatal error. They are built as their packages build them, with the
  policy's development Makefile against its installed headers, where a module's own
  `.if` is read last; the `.if` that selinux-policy keeps for each ("left over for
  backwards compatibility") is taken out of the headers first, as the module's own
  replaces it, as installing the package does on Fedora. The development Makefile
  fixes its tool paths (`CHECKMODULE :=`), so they are given on its command line,
  with `-M` as for `mcs`. A derivation of their own, on a copy of the headers: leaving
  one out recompiles only them, not the policy's ~400 modules. The NixOS add-on module
  is built the same way, so a configuration change does not compile them either: the
  `modules` derivation depends only on the upstream source, and a binary cache serves it
  to every configuration;
- Fedora's `modules.conf` has no trailing newline (appending a line silently drops its
  last module);
- libsemanage must be told where `setfiles`, `sefcontext_compile`, `load_policy` and the
  HLL compiler are, and `semodule` must run under `fakeroot`;
- libsemanage derives `file_contexts.homedirs` from the password database. In the sandbox
  that is the build's: root's home is `/build` and declared users do not exist. The
  derivation hands it the entries of the system being built through `nss_wrapper`
  (log §17).

### 3.2 Store labels: a manifest computed at build time

`tools/compute-labels.py`, driven from `modules/selinux.nix`

Input: the closure of what the system refers to (`etc`, `system.path`, the systemd
package, the kernel modules, everything the activation script references), the linked
policy's `file_contexts`, and a list of equivalences.

For every file, find its FHS-equivalent path and ask libselinux (through `ctypes`, so it
is the same code `restorecon` runs):

| Store content | Looked up as | Source of the equivalence |
|---|---|---|
| `<pkg>/bin/x`, `<pkg>/lib/y`, `<pkg>/share/z` | `/usr/bin/x`, `/usr/lib/y`, `/usr/share/z` | generic |
| `<pkg>/etc/y` | `/etc/y` | generic |
| `<pkg>/etc/init.d/x`, `<pkg>/etc/rc.d/x` (SysV init scripts) | `/usr/share/etc/...`, a plain file | generic (NixOS runs no SysV scripts) |
| source of `environment.etc.<n>` | `/etc/<n>` | `config.environment.etc` |
| `unit-foo.service/foo.service` | `/usr/lib/systemd/system/foo.service` | `config.systemd.units` |
| `unit-script-foo-start/bin/foo-start` | `/usr/bin/bash` (the shell that runs it) | `config.systemd.services.*.jobScripts` |
| `<systemd>/example/...` (where nixpkgs puts upstream units) | `/usr/lib/...` | one line in the module |
| `<nsncd>/bin/nsncd` | `/usr/bin/nscd` | one line (NixOS runs nsncd as its nscd) |
| `<nix>/bin/nix` | `/usr/bin/nix-daemon` | one line (`nix-daemon` is a link to `nix`) |
| `<toplevel>/init` | the systemd binary (it is a byte copy of it) | applier alias |
| single-file store path | generic program or generic data, by its exec bit | generic |

An equivalence is about content: if the path it names is a symlink (nixpkgs' `nix`
assembles its `bin/` from links into component packages), it also applies to what the
link resolves to.

Then decide what to keep:

- **directories and symlinks always get the store default.** In an immutable,
  world-readable store their own label carries no information, and a specific one only
  makes other domains fail to traverse or follow them;
- **a regular file keeps the upstream type only if that type has a function**: it is an
  entrypoint, a unit file, or a kernel module. Which types those are is read off the
  policy itself (`seinfo -a entry_type`, `-a systemd_unit_file_type`), minus the types
  the policy already lets every domain read (`base_ro_file_type`); no hand-kept list;
- everything else gets the default type, `bin_t`.

Output: `manifest.tsv` (`context<TAB>path`, only the non-default entries; a path with a
control character or a byte that is not UTF-8 is never one, see `tools/selinux_lib.py`) and
`trusted-paths` (the closure itself). For the base test system the manifest has about
8,100 lines, 7,294 of them kernel modules; the rest are about 800 unit files and entrypoints.
Computing it takes ~2 s.

Why `bin_t` as the default: upstream keys "a service with no policy of its own" on it
(`init_t` executing `bin_t` gives `unconfined_service_t`), every domain may read it, and
some 400 rules let confined domains execute it. With the two rules in 3.7 it also serves
for libraries.

Why unit scripts are labelled as the shell: in Fedora's policy only members of
`initrc_domain` have transitions into daemon domains. A NixOS `script = ''…''` wrapper
left as `bin_t` runs in `unconfined_service_t`, which has none, so the daemon it starts
stays unconfined without any error (observed with `atd`). As `shell_exec_t` it runs in
`initrc_t` (`type_transition init_t shell_exec_t:process initrc_t`, the rule that puts a
Fedora unit's `ExecStart=/bin/sh …` there), which is unconfined *and* transitions
onward. Until 2026-12-14 the scripts were labelled as init scripts (`/etc/rc.d/init.d`,
`initrc_exec_t`), which PID 1 also runs in `initrc_t`. But Fedora lets several confined
domains enter `initrc_t` by running an init script (`NetworkManager_t`,
`system_dbusd_t`, `logrotate_t`, ...), and a unit script takes `PATH` and `BASH_ENV`
from whoever runs it: every unit script was a way out of those domains (log §44). The
transitions the policy keys on `shell_exec_t` are the ones each domain has by running
bash itself. Hand-written single-script `ExecStart=` programs
(`tools/compute-labels.py`, `unit_start_scripts`) get the same label.

Not for units that run as a login user (`User=` an account with `isNormalUser`): their
script is that user's program, and stays `bin_t`. Onward transitions from `initrc_t`
lead into *system* domains, which do not fit a user's program: Home Manager's activation
(`home-manager-<user>.service`) starts a session bus with `dbus-run-session`, which
became `system_dbusd_t`, could not enter the user's home, and dconf timed out (log §30,
§36). Such a unit that runs nothing but its own scripts (NixOS' `script =` and friends,
or a script of its own in the store) runs as the user's login would when systemd starts
it, the way `user@.service` runs `systemd --user`: the module gives it a PAM session
(`PAMName=selinux-login-unit`, a drop-in) whose only module is `pam_selinux`, which
sets the context the policy gives that login from `init_t` (`contexts/users/<SELinux
user>`: `unconfined_t`, `staff_t`, `user_t`). Nothing in the module names a role or a
type; a confined user's units are confined as the user is. A unit of a login user that
runs a program keeps the domain the policy gives the program, `unconfined_service_t` if
none, as on Fedora: a login's domain may enter `bin_t`, `shell_exec_t` and a few more,
not a daemon's program, so the program would fail to start (log §37).

Up to 0.1.0 there was a second mode in which every entry got exactly upstream's type
(`bin_t`, `lib_t`, `usr_t`, `etc_t`, ...). It worked equally well on denials. It is gone
because it is fragile with hard links and because new store paths would not be born
correct (see 5).

### 3.3 Applying labels

`tools/apply-labels.py` (Python; section 9 says why it stays Python). It needs neither a loaded policy nor libselinux, only
`lgetxattr`/`lsetxattr`. The VM tests check it.

1. **Bulk.** Every top-level store entry with no label is labelled recursively with the
   default, the top-level entry last (so its label doubles as the "done" marker). On a
   running system this finds nothing, because new paths inherit their label from
   `/nix/store`. ("No label" means no xattr, or `unlabeled_t`: with a policy loaded the
   kernel answers with that instead of an error.)
2. **Stale.** Labels that an earlier run applied and the current manifest no longer wants
   are reset (needed for rollback: otherwise a file could keep a type the older policy
   does not define, which the kernel treats as unlabelled). A file on record that reads
   as unlabelled is reset as well: after a switch back to a policy without its type,
   that is what the kernel reports for it. `selinux-pre-switch` skips this step
   (`--add-only`, 3.6), and keeps the record of earlier runs besides what it applied.
3. **Specials.** Each manifest entry is compared with what is on disk and fixed if it
   differs. An empty file never gets a special label (all empty files are one inode in an
   optimised store).
4. **Canonical links** (`store.canonicalLinks`, default on). Each specially labelled
   regular file is entered into `/nix/store/.links` under the hash of its contents: what
   `nix-store --optimise` would do with it. If an identical file is already the canonical
   one, the special file is linked to it now and the shared inode gets the label. See 6
   for the attack this closes.

**Two tiers** (`store.trust = "system"`, the default since log §41; `"everything"` keeps
one). Then the store has two
defaults:

- `nix_store_t` is the label of `/nix/store` itself, so everything Nix creates is born
  with it: readable by every domain, executable by login users (under the booleans that
  govern their home directories) and by domains that are not confined with respect to
  files, by nobody else;
- `bin_t` is given, recursively, to the paths in `trusted-paths` plus the system itself
  and what its top-level links point to, the first time a system containing them is
  activated (step 1 does this "raising"; the top-level label is again the marker);
- nothing is ever lowered: a path that an activated system contained stays `bin_t`.
  The exception is the first boot with two tiers after one (in the initrd): what
  one tier labelled `bin_t` outside the booted closure is lowered once, apart from a file
  that is one inode with a file of the closure (the optimiser's doing; also when the
  path outside is a single file);
- step 4 covers every regular file of a raised path, so that the optimiser cannot swap a
  system file for an identical untrusted one. `--deep` (used on switch and after the
  optimiser) re-checks every entry of every trusted path.

It runs in three places, always the same code:

- **initrd**, before activation, chrooted into the closure being booted
  (`$toplevel/selinux/apply-labels`). Every generation therefore labels with its own
  manifest, the initrd does not grow, and the store is still writable there;
- **activation on switch**, in a private mount namespace with the store remounted
  read-write (what the Nix daemon does);
- **`selinux-relabel-store`** (in the system path): after `nix-optimise.service`
  (`ExecStartPost=`), and by hand after `nix-store --repair-path`.

### 3.4 Everything outside the store

Stock tools and the unmodified contexts:

- first boot (or `/.autorelabel`, or `/var/lib/selinux/autorelabel`, which a tmpfs root
  keeps): `setfiles` over all filesystems except the store, from the initrd after
  activation has run (`tools/relabel.py`). One run per file system
  tree, planned from mountinfo's device and root: setfiles stops only where the device
  number changes, and a bind mount of the same file system has the same one. So each run
  leaves out the store wherever it can be reached (also through the directory a store
  bind mount comes from: an impermanence setup's `/persistent/nix/store`, which a walk
  of `/persistent` would otherwise label `default_t`), and the directories other mounts
  of the same file system come from, which are labelled at the path where they are
  used. A file that refuses its label because it is immutable gets the flag lifted for
  the moment (not one whose name holds a control character, which setfiles' messages
  cannot name for sure, nor one reached through a symbolic link; the file is noted
  first, and the next run sets the flag again if this one died). Files and directories
  that still cannot be labelled are listed in
  `/var/lib/selinux/relabel-failures` and do not make the pass count as failed; a
  failure of setfiles itself, or a directory to walk that it cannot open, is retried on
  the next boots, three times at most. Then it gives up, and
  `selinux-relabel-mounts.service` fails at every boot until a full pass goes through. Bind
  mounts the system makes only after the initrd (impermanence's persisted directories)
  are taken from `fileSystems` and `systemd.mounts` and made for their own run, in its mount namespace, so
  that their files too are labelled where they are used; the record of the pass
  (`/var/lib/selinux`) is read and written at such a mount's source. A btrfs subvolume
  that is not a mount point has a device number of its own as well, where setfiles stops,
  and is not in mountinfo: the pass lists the subvolumes (the ioctls `btrfs subvolume
  list` uses) and walks each at the path where it is seen; a read-only one cannot take
  labels, and a snapshot (one with a parent UUID) keeps the labels of what it was taken
  of, as on Fedora: both are left out, with a line in the log (log §59). Users can
  make and nest subvolumes, so a subvolume whose place cannot be found is logged and
  listed in `relabel-failures` instead of stopping the pass, and the planning grows with
  the number of subvolumes, not with its square. The attempt is counted before
  anything else runs, so a pass that crashes counts too. File systems
  mounted only after the initrd (a `/home` partition not needed for boot, ZFS datasets
  that `zfs-mount.service` mounts) are walked by `selinux-relabel-mounts.service` in
  the same boot, after `local-fs.target` and before `sysinit.target`, where Fedora's
  `selinux-autorelabel` relabels all file systems: once per boot (`RemainAfterExit`, so
  that a live switch, which starts `sysinit.target` again, does not walk what has been
  mounted by hand since), once after every full pass, kept
  track of by statvfs' fsid and path (`/var/lib/selinux/relabelled-mounts`), so that a
  file system mounted for the first time is walked once too. A walk that fails is not
  tried again; it writes `relabel-gave-up`, which the logins of root and wheel warn about. The store labeller in turn
  treats a store path whose label is neither tier's type as not done, and relabels it;
- every boot: `setfiles` over what activation re-creates before any policy exists, where
  a new file gets no label at all: `/etc`, `/var/lib/nixos`, `/bin/sh`, `/usr/bin/env`,
  and home directories it has just made (recognised by having no label). Forgetting
  `/bin/sh` breaks every confined daemon that runs a shell, from the second boot on
  (log §21);
- `/usr/share/zoneinfo`, a link to `/etc/zoneinfo` made by tmpfiles (`locale_t`, as the
  file contexts say). It is glibc's built-in zone directory (nixpkgs builds glibc with
  `zonedir=/usr/share/zoneinfo`), where a program looks a zone name in `TZ` up when
  `TZDIR` is not set. NixOS sets `TZDIR` instead; but most domain transitions start the
  new program with AT_SECURE (the policy refuses `noatsecure`), glibc's loader then
  drops `TZDIR`, and such a program took `TZ=Europe/Amsterdam` for UTC (log §50). Not on
  the verity store, whose `/usr` is read-only (8);
- one line in `file_contexts.local`, `/etc/.* -l etc_t`, makes every symlink below `/etc`
  generic while regular files keep `shadow_t`, `selinux_config_t`, etc. (entries from later
  context files take precedence; checked against libselinux);
- mounts that activation creates below `/run` are listed in
  `/run/systemd/relabel-extra.d/`, which systemd processes right after loading the policy;
  so is `/` when the root is a tmpfs. **Labels written to a tmpfs before a policy is
  loaded are lost at the load** (every existing tmpfs inode becomes `tmpfs_t`; verified on
  a real machine, log §26), so anything on a tmpfs must be labelled afterwards, by PID 1;
- the setuid-wrapper tmpfs is mounted by systemd *after* policy load with
  `rootcontext=`, so its root has the right type before `suid-sgid-wrappers.service`
  fills it;
- state directories that NixOS keeps somewhere else than upstream are aliased
  (`file_contexts.subs`) and pre-created by tmpfiles, which looks the label up;
- `/nix/store/.+` is `<<none>>` in `file_contexts`: `restorecon`, `fixfiles` and systemd
  leave the store to the one tool that owns it.

The general fact behind the last three points: on Fedora the package manager lays files
down already labelled; on NixOS they are created at run time by activation and by unit
scripts, with plain `mkdir`. Something has to apply the label, and tmpfiles and systemd's
`StateDirectory=` already do. And what a unit script creates gets its type from the
policy's *type transitions*, which can differ from what the file contexts say (4, row 5).

### 3.5 Boot

```
kernel (lsm=selinux,...)          SELinux initialised, no policy yet
initrd systemd                    finds no /etc/selinux in the initrd -> loads nothing
  mount /sysroot
  selinux-label.service           chroot /sysroot $toplevel/selinux/apply-labels   (store)
  initrd-nixos-activation         NixOS activation, as always
  selinux-relabel.service         setfiles on what activation wrote; relabel-extra.d
  switch-root
real systemd                      loads policy from /etc/selinux, computes its own label
                                  from the label of its binary -> init_t,
                                  relabels /dev, /run and relabel-extra.d paths
units start                       each exec transitions by the labels put there above
```

The policy is loaded by systemd in stage 2, as on Fedora and RHEL. Nothing NixOS-specific
is in the trusted path between "policy loaded" and "first unit".

Cost, measured under emulation (no KVM; upper bounds): first boot of the test system
labels 596 store paths and 48,500 entries in 19 s, 38 s with canonical links (hashing the
185 MB of special files), 98 s with two tiers (hashing every file of the system closure).
Every later boot: 2 to 3 s, read-only.

### 3.6 Switch, rollback, nixos-rebuild

Activation, when SELinux is live: `load_policy`; `setsebool` for the booleans whose
value in the new generation's linked policy differs from the one in the generation
switched from (the kernel keeps running boolean values across a reload, so the others
keep theirs: a `setsebool` without `-P` lasts until the next boot, as on Fedora, unless
a switch changes that boolean's declared value or its default in the policy); `setfiles`
on `/etc` and what a change of the file contexts touches (`relabel --since`); apply the
new manifest; set the mode, the same way as the booleans: only when the new generation
declares another mode than the generation switched from (`$systemConfig/selinux/mode`),
so a mode set at run time (`setenforce 0`, or `enforcing=0` on the kernel command line
for recovery) lasts until the next boot, as on Fedora; the switch says so. `setfiles`
does not cross mount points, so each writable file
system mounted below `/etc` is named as a walk of its own: impermanence persisting
`/etc/NetworkManager`, where activation copies NetworkManager's dispatcher scripts. The
initrd does not see such a directory (impermanence mounts it later), so a script copied
there keeps the label this walk gives it across boots (log §60). Each such file system
is walked whole at every switch, a persisted `/etc/nixos` checkout too (one measured has
about 250 files with `.git`; the first boot labels 216,000 files in 21 s, log §29), and
gets the types of the paths below `/etc`: a directory bind mounted at `/etc/foo` that is
also used elsewhere under another type is set to `/etc/foo`'s type, as the one-off
relabel already does for persisted directories. Rolling back is the
same with the old generation. Without `/run/current-system/selinux/policy/booleans`
or `.../selinux/mode` (a generation from before this module, or before the mode was
recorded) all booleans, or the mode, are set.

Activation that does not run on the running system's root is not a live switch, though
`/sys/fs/selinux` is there: `nixos-enter` (and `nixos-install`, which goes through it)
bind-mounts the host's `/sys` and `/proc` and runs the target's activation in a chroot.
The snippet recognises that by `/` not being `/proc/1/root`; only where that link cannot
be read, by `IN_NIXOS_ENTER`, which nixos-enter sets for the activation (so a variable
left over in a shell of the running system does not skip a switch). It says so and
touches nothing: the host's policy, booleans and mode stay, and the target is labelled
when it boots (the initrd labels the store and `/etc`; a new installation's first boot
relabels all file systems).

A step that fails is reported, the steps after it still run, and the snippet fails, so
that `switch-to-configuration` exits non-zero (with `switch`, the boot entry is written
before activation and stays; nh runs `test` first and then adds no boot entry). If the
policy does not load, nothing but `/etc`'s labels is touched. Lenient on purpose: single
files `relabel --since` cannot label (listed in `relabel-failures`, as at boot, 3.4),
file-context changes too broad for a switch (`relabel-pending`), and home directories
that do not exist. Not lenient: a file below `/etc`, `/bin` or `/usr/bin` that refuses
its label fails every switch until it is fixed. Those are what activation has just
written and what the new generation's services read at once, and a wrong label there
is no stale leftover of an old policy but a broken generation; the switch's message
says which step failed, and setfiles names the file.

Activation moves `/run/current-system` to the new generation also when the snippet
fails, so after a switch whose booleans were not applied (the policy did not load, or
`setsebool` failed) it names booleans that are not the running ones. Such a switch
leaves `/run/selinux-booleans-unapplied`; while it exists, the next switch sets all
booleans (a `setsebool` without `-P` from before is then reset) and removes it once that
worked. The mode has its own file, `/run/selinux-mode-unapplied`, left only by a switch
that had to change the mode (the generation declares another one than the one switched
from) and could not (the policy did not load, or the write failed); while it exists, the
next switch sets the mode and removes it. A failed switch that would have kept the mode
so does not end a `setenforce` from before. Both live in `/run`, so a boot, which sets
all booleans and the mode anyway, clears them.
Booting an older generation from the boot loader goes through 3.5 with that generation's
manifest (tested: 12 labels reset, 3 set, 2 s).

`nixos-rebuild` starts `<new system>/bin/switch-to-configuration` as a transient unit
(`systemd-run`). With one tier that works as it is (tested with the exact command line of
nixos-rebuild-ng). With two tiers PID 1 does not execute it: the program is a file of a
system that has never been activated. The unit always has the same name
(`nixos-rebuild-switch-to-configuration`), and systemd applies drop-ins to transient units
too: the module's drop-in runs `selinux-pre-switch` first, which reads the unit's
`ExecStart=`, and labels that system's closure with its own manifest and the running
system's labeller, which is what its activation would do a moment later. Only who may
start units gets there, the same who may activate a system. (An earlier version set
`NIXOS_REBUILD_NO_SYSTEMD_RUN=1` instead; nixos-rebuild reads that where it runs, so sudo
and `--target-host` lost it.)

nixos-rebuild runs `boot`, `test` and `dry-activate` through the same unit, and a switch
can fail before its activation: the system that runs keeps running then, until the next
boot. So the pre-switch only adds labels (`--add-only`): it resets none (step 2 is
skipped, and step 1 leaves a path alone that still carries the label on record), and
leaves the running system's labels on record. The activation that follows a `switch` or `test`, and
the initrd at the next boot, label with the whole manifest of the system that then runs
and reset what is stale. The activation leaves two more sets of labels in place and on
record (`--in-use`, `selinux-relabel-store`): those of the system it switches from, whose
user units Home Manager's sd-switch asks for and stops only after the activation (the user
manager checks the label of the unit file), and those of the booted system, whose kernel
loads modules from its closure (a confined domain may load `modules_object_t` only). The
manifests are those of `/run/current-system`, still the old system then, and
`/run/booted-system`. A later run for the same system (the switch done again after Home Manager
failed, `nix-optimise.service`, by hand) has to know the old system too. So the activation
writes the link `/run/selinux-switched-from` before it labels, and only if the system changes
(`tools/in-use.sh`). `/run` is root's and new at each boot, and Nix looks for garbage collector
roots elsewhere, so the link neither outlives the boot nor holds the system: one that is
collected has no manifest and keeps nothing. `boot` and `dry-activate` run no activation and
leave the link alone. A kept file can be one inode with a file of the new system, which wants
the default then. The link count tells whether an inode has names nobody has looked at. They
are looked for in `.links` and in the store paths of the same package (any version), and only
if one is still missing is the closure walked. In a made-up store with a closure of 550000
entries and 6200 kept files, that is 1 s for the run in place of 3.4 s, and 3.8 s with the
walk (all of it cached). A path on record can also be one inode with a file of the new system
that has a label there. It gets that label and stays on record, because the booted system may
still need it after the next switch. The old system can be collected before the next run while
its inode lives on in a user's copy or in another system. The optimiser makes such links through
`.links`, and Nix keeps an entry there for as long as the inode has another name. So the entry of
each kept file is on record as well. If the file has none, it is entered then, like the files of
the new system (`canonicalLinks`). To an older labeller, after a rollback, an entry is a path on
record like any other: it is reset with the rest. A label the two systems give one path
differently is set to the new system's by the pre-switch (the old system's program then runs in
the new type's domain until the switch); not seen in practice, where an update gives a program a
new store path. A system without the module (it is turned off, or a generation from before
it) has no labels of its own; its closure (`nix-store -qR`) is raised all the same, so
that PID 1 executes its `switch-to-configuration`. The drop-in sets
`TimeoutStartSec=infinity`: the pre-switch counts against the unit's start timeout
(systemd's default 90 s; nixos-rebuild and nh set none), and labelling a large update, or
waiting for another labeller, can take longer.

### 3.7 The NixOS add-on policy, abridged

The rules themselves are in `modules/selinux.nix` (the modules `nixos`, `nixos_builds`
and `nixos_sysctl_user`, and per-service rules near the end) and in the files it reads
from `modules/selinux/policy/`; these are what counts.
This section groups them and gives the reason; it is not complete.

```
# NixOS units set NoNewPrivileges= far more often than upstream's
# (policy.nnpTransitions = "services"; login users' domains excluded)
allow { domain -userdomain } domain:process2 nnp_transition;
# libraries carry the store type
allow domain bin_t:file { execute map };
allow domain bin_t:dir watch;
# NixOS marks /var/empty immutable from tmpfiles
allow systemd_tmpfiles_t self:capability linux_immutable;
# NixOS sets PrivateTmp= on far more units; systemd removes the private /tmp at stop
delete_dirs_pattern(init_t, tmpfile, tmpfile)        # and files, links, fifos, sockets
# a login's own bus (dbus-run-session; Fedora's dbus-broker has systemd start services)
# starts services in the login's domain; in a secure exec GLib ignores the bus address
allow staff_dbusd_t staff_t:process noatsecure;      # and user, sysadm, xguest
# NixOS puts ~/.nix-profile/share in XDG_DATA_DIRS; the link is user_home_t
allow session_bus_type user_home_t:lnk_file read_lnk_file_perms;
# nixpkgs' SQLite syncs directories (Red Hat's does not); pam_lastlog2 uses SQLite
allow login_pgm lastlog_t:dir read;
# NixOS' auditd unit lets systemd create /var/log/audit        (from the auditd module)
allow init_t auditd_log_t:dir { create getattr setattr };
```

Also in the base module, not shown rule by rule:

- `execmod` on the store's types for `user_t` and `staff_t`, under Fedora's
  `selinuxuser_execmod` (what a login installs is in the store, not its home);
- `staff_t` may `mounton` and `create` a directory of `init_var_run_t` and `relabelto`/`rmdir`
  `tmp_t` (a confined login's own sandboxed user units);
- `staff_t` may `start` on `init_t:system`, which PID 1 checks for a unit without a file
  before polkit asks for a password (`run0`, `systemd-run`);
- `user_t` and `staff_t` may `mounton` everything in the home (`user_home_type`: `dir`, `file`,
  `sock_file`). The same for `null_device_t:chr_file`, because flatnix puts `/dev/null` where a
  file or a socket goes and mounts it on top (Fedora allows `device_t:dir`), and for
  `nix_store_t:dir`, because `buildFHSEnv` and flatnix cover glibc's `etc` (Fedora allows
  `/usr`);
- logins may `watch` the store's types (Fedora lets them watch `/usr` and `/etc`);
- `staff_t`, `sysadm_t` and the greeter may connect to polkit's helper (`policykit_auth_t`),
  which systemd starts for a socket (polkit 127 and later); Fedora lets them execute it, and
  `user_t` too, but here `user_u` logins get no admin prompts;
- `user_t` and `staff_t` may use `/dev/ntsync` (`nixos_ntsync_device_t`), joysticks
  (`mouse_device_t`), `/dev/dma_heap` and `/dev/udmabuf` (`dma_device_t`) and userfaultfd;
- `systemd_coredump_t` may make its socket in its runtime directory (Linux 6.19 and later);
- `journalctl_t` may log as a syslog client and notify the login that ran
  `systemd-run --wait` (nh);
- `nixos_sysctl_user.cil`: a type for `/proc/sys/user`, which logins may write;
- per-service rules, each only when that service is enabled: NetworkManager and
  wg-quick with openresolv (`/run/resolvconf`, avahi's pid file), colord (its SANE
  helper, avahi over D-Bus), the auditd rule above, and a `dontaudit` for `init_t` on udevd's kernel uevent socket.

```

# the Nix daemon: unconfined, but in a domain of its own, which only its unit enters
# (SELinuxContext=): init_daemon_domain() without its transition, since the daemon's
# program is also `nix`, which other services run as any program (unconfined_service_t)
type nix_daemon_t;  type nix_daemon_exec_t;  type nix_var_run_t;
typeattribute nix_daemon_t daemon;  typeattribute nix_daemon_exec_t direct_init_entry;
domain_type(nix_daemon_t)  domain_entry_file(nix_daemon_t, nix_daemon_exec_t)
unconfined_domain(nix_daemon_t)
domain_entry_file(unconfined_service_t, nix_daemon_exec_t)
type_transition init_t nix_daemon_exec_t:process unconfined_service_t;
files_pid_file(nix_var_run_t)
can_exec(userdomain, nix_daemon_exec_t)
stream_connect_pattern(sysadm_usertype, nix_var_run_t, nix_var_run_t, nix_daemon_t)
# user_t and staff_t: only with nixForConfinedLogins; else they may open the socket
# (Nix then names it in its error) but not connect
stream_connect_pattern({ user_usertype staff_usertype }, ...)   # or write_sock_files_pattern

# builds (nixBuildDomain): what the daemon executes leaves its domain; its own
# program (the build hook, hooks given as store paths) for nix_hook_t, unconfined
type nix_hook_t;  domain_entry_file(nix_hook_t, nix_daemon_exec_t)  unconfined_domain(nix_hook_t)
type_transition nix_daemon_t nix_daemon_exec_t:process nix_hook_t;
# anything else for nix_build_t (two types with a transition from unconfined_domain left out)
type nix_build_t;  allow nix_build_t { entry_type nix_store_t }:file entrypoint;
type_transition nix_daemon_t { entry_type nix_store_t -nix_daemon_exec_t ... }:process nix_build_t;
allow nix_daemon_t nix_build_t:process2 nnp_transition;
allow nix_build_t nix_daemon_t:fd use;  ...fifo_file, sigchld
allow nix_build_t self:process { every permission but transition dyntransition setcurrent setexec set*create };
allow nix_build_t self:{ sockets, IPC, cap_userns, cap2_userns, user_namespace, key } { every permission };
  (each named: one a later kernel adds is not granted without review)
corecmd_exec_all_executables  domain_read_all_entry_files  systemd_read_unit_files
files_read_kernel_modules     can_exec(nix_store_t)          (the store, 3.2)
manage_*_pattern(nix_build_t, <new path type>)               (its output, chroot, build dir)
allow nix_build_t <new path type>:file { execute execute_no_trans map execmod }  (execmod: code patched in memory, wrapBuddy)
dev_rw_null  dev_rw_zero  dev_read_rand  dev_read_urand  dev_rw_kvm  dev_read_sysfs
term_use_controlling_term  term_use_generic_ptys  term_use_ptmx
fs_manage_tmpfs_{dirs,files,symlinks,sockets}  fs_map_tmpfs_files  fs_read_cgroup_files  fs_getattr_all_fs
kernel_read_system_state  kernel_read_all_sysctls
corenet_tcp_connect_all_ports  corenet_{tcp,udp}_bind_generic_node
allow nix_build_t port_type:{ tcp_socket udp_socket } name_bind;   (no host net_bind_service)
sysnet_dns_name_resolve  auth_read_passwd
kernel_io_uring_use(_inherited)  kernel_userfaultfd_use(_inherited)   (test suites)
fs_mount_tmpfs  fs_unmount_tmpfs  fs_mounton_tmpfs  kernel_{mount,unmount,mounton}_proc
fs_{remount,unmount}_xattr_fs  term_mount_pty_fs  fs_read_nsfs_files  kernel_read_network_state
allow nix_build_t tmpfs_t:file mounton;
allow nix_build_t <new path type>:dir mounton;               (nested sandboxes)
manage_fifo_files_pattern(nix_build_t, tmpfs_t, tmpfs_t)
allow nix_build_t <new path type>:fifo_file watch;
```

`nixos_builds.cil` (constraints, 6.): no `relabelto` and no `setfscreate` for the three
Nix domains; no transition out of them (the daemon: into `nix_build_t` and `nix_hook_t`);
`nnp_transition` from the daemon only into `nix_build_t`; no `execute_no_trans` for the
daemon. File contexts: `/nix/var/nix/builds(/.*)?` (or the `build-dir` set) gets a new
store path's type.

The untrusted tier's type, declared with one tier too (so that a label a two-tier
generation wrote is never unknown to the policy):

```
type nix_store_t;
files_type(nix_store_t)
allow domain nix_store_t:dir list_dir_perms;
allow domain nix_store_t:file { read_file_perms map };
allow domain nix_store_t:lnk_file read_lnk_file_perms;
```

With two tiers (the default), in addition:

```
tunable_policy(`user_exec_content', `can_exec(user_usertype, nix_store_t)')   # and staff, sysadm, guest, xguest
```

File contexts: `/nix`, `/nix/store`, `/nix/store/.+` (`<<none>>`), `/nix/var` and four
subtrees, `/usr/bin/nix-daemon`, `/run/current-system`, `/run/booted-system`,
`/run/wrappers`, `/run/resolvconf`, `/run/nixos/network`; plus the `/etc` symlink line.

The first rule and the store mount deserve a word:

- NixOS mounts the store `nosuid`, and every program lives there, so a transition on
  exec would need `nosuid_transition` everywhere. Instead the store is mounted without
  `nosuid`: the initrd clears that one flag once
  NixOS has mounted the store, leaving the other options as they are, and the unit
  `selinux-store-suid` fails if the store is nosuid all the same. Nix registers no store
  file setuid, setgid or with capabilities, so the flag protected nothing there. The
  rule `allow domain domain:process2 nosuid_transition;` would hold for every nosuid
  mount.
- `nnp_transition` needs the ordinary transition rule too. NoNewPrivileges is inherited
  by everything below a unit; without this, a helper started by a hardened unit stays in
  the daemon's domain (observed: dhcpcd's hook; the refusal is logged). The Reference
  Policy grants it for transitions out of `init_t` only (`nnpTransitions = "init"`);
  Fedora grants it per daemon. The default leaves out login users' domains, where NNP is
  what a sandboxed application (bubblewrap, a browser) relies on; `"all"` includes
  them. See 6.

### 3.8 How a NixOS service module adapts its service

Four small hooks, all optional, all declarative:

```nix
# 1. "this store path is that FHS path"                 (labels; store content)
security.selinux.fhsEquivalents = [
  { path = "${pkgs.nsncd}/bin/nsncd"; fhs = "/usr/bin/nscd"; }
];
# 2. "my state directory is upstream's ..."             (labels; mutable paths)
#    also pre-creates the directory, labelled, via tmpfiles
security.selinux.pathAliases."/var/lib/cups" = "/etc/cups";
# 3. "restore contexts here after my setup, before I start": automatic for what preStart
#    names (relabelAfterSetup); for anything else a command of the service's own
systemd.services.cups.serviceConfig.ExecStartPre = lib.mkAfter [
  "+${pkgs.policycoreutils}/bin/restorecon -R /var/lib/cups"
];
# 4. rules for behaviour that really is different       (policy)
security.selinux.policy.extraRules = ''
  create_dirs_pattern(NetworkManager_t, net_conf_t, net_conf_t)
'';
```

What the services tried actually needed (the 25 of the broad system minus smartd, which
cannot be assessed without SMART devices, plus console login and scripted networking):

| needed | services |
|---|---|
| nothing | sshd, chronyd, cron, dbus-broker, journald, logind, udevd, oomd, unbound, PostgreSQL, redis, memcached, rsyslog, firewall, getty/login |
| only a generic mechanism of the module | atd (unit script labelled as the shell), dhcpcd (NNP; its hook domain is permissive upstream), nginx (private `/tmp` clean-up) |
| one line in "its" module | nsncd (hook 1), auditd (hook 4, one rule), avahi (one tmpfiles line), NetworkManager with openresolv (hook 4, one rule), CUPS (hooks 2 and 3), scripted networking (one file context, one tmpfiles line) |
| more than that | postfix, about ten lines: three aliases, hook 3, a tmpfiles line, one named type transition for the directory its setup script re-creates on every start, three allow rules (log §21) |
| policy in a package of its own (`policy.packageModules`), nothing else | fail2ban, grafana, cockpit, frr, flatpak's system helper |
| that, and equivalences for NixOS' paths | MariaDB (its server), usbguard (its rule files in `/var/lib/usbguard`) |
| NixOS-owned policy | nix-daemon (own domain, unconfined) |

### 3.9 Users

- `pam_selinux` in the `login`, `sshd`, `systemd-user` and `systemd-run0` stacks, as on
  Fedora (without it `systemd --user` stays in `init_t`); GDM's take it from `login`.
  `security.selinux.pamServices` adds it to others; while a login is confined, the build
  warns of every PAM service that starts sessions without it (cockpit, xrdp: their
  sessions would not get the login's context; log §40).
- `security.selinux.logins.<name> = "user_u"` is what `semanage login -a -s` records
  elsewhere, and has the same effect: libsemanage regenerates
  `file_contexts.homedirs` with entries for that user's home directory and
  `/run/user/<uid>`. Those name the uid, so a mapped user needs a static one
  (assertion). Without the per-user entries a `user_u` session cannot create its own
  D-Bus socket (log §15, §17).
- A login mapped to `staff_u` gets the administrator role Fedora documents for it:
  `Defaults:<name> role=sysadm_r, type=sysadm_t` in sudo's configuration, so `sudo`
  runs commands in `sysadm_t` (log §38).
- `pam_selinux` alone, as the PAM service of the units of login users that run only
  their own scripts (3.2, log §37).
- The Nix daemon runs in `nix_daemon_t`. The policy lets confined login users (not the
  guest users) connect to it, but by default (`nixForConfinedLogins = false`) the daemon
  refuses them through `nix.settings.allowed-users`; with `true`, `nix build` works for
  them (6).

### 3.10 Userland

- systemd `withSelinux` (already in the binary cache), linux-pam `withSelinux`, openssh
  `withSelinux`, each through its NixOS package option, so nothing else is rebuilt;
- the D-Bus buses with SELinux (dbus-broker `-Dselinux=true -Daudit=true`, dbus
  `-Dselinux=enabled`, through `services.dbus.brokerPackage`/`dbusPackage`): without it
  the policy's `dbus` class (acquire_svc, send_msg) is never checked, so a good part of
  what the targeted policy controls on Fedora does not happen; and sudo with
  `--with-selinux` (`security.sudo.package`), so that a confined administrator's sudo
  changes role (`Defaults:<user> role=sysadm_r, type=sysadm_t`, as Fedora documents);
- these are `mkDefault`, so another module or the configuration can replace them. The
  module's `fallOpen` list checks the result at evaluation, without building: a package
  counts as built with SELinux when libselinux is among its build inputs. Fatal (an
  assertion): PAM (no `pam_selinux.so`, every login fails), systemd (no policy is
  loaded), the bus that runs (the `dbus` class is never checked), and `selinux=0` or an
  `lsm=` without selinux in `boot.kernelParams` (the kernel runs without SELinux). A
  warning: sudo and OpenSSH without SELinux (a confined administrator's sudo stays in their own role;
  logins depend on pam_selinux alone), and `enforcing=0` with mode `"enforcing"`, which
  may be deliberate for a while but should be `mode = "permissive"`;
- coreutils with SELinux in the system path (`ls -Z`, `id -Z`; `selinuxCoreutils`, on
  by default, VM test `enforcing`);
- still missing: procps with SELinux (`ps -Z`), `shadow` and
  `util-linux` flags (login contexts come from pam_selinux either way), and a cron that
  sets a job's context (vixie cron cannot: a user's crontab runs as system_cronjob_t,
  unconfined). A confined login cannot make one: its `crontab` runs as `crontab_t`, which
  the policy keeps from vixie cron's `/var/cron` (`var_t`, no entry of Fedora's), so
  `crontab` cannot read `cron.deny` and lets only root in (log §41; the enforcing test
  asserts it).
- Fedora's Python tools (nixpkgs' `selinux-python`: audit2allow, audit2why, semanage,
  sepolicy, chcat), with libselinux's Python bindings built so that they compile with
  SWIG 4.4 (log §47). `/var/lib/selinux/<type>/active` (Fedora's path) is a link to
  the running system's module store, read-only, next to the lock files libsemanage
  writes even to read; semanage's commands that would change it stop and name the
  options to set instead. The policy's `policy.xml` (descriptions of booleans) is in
  the system profile, where the patched sepolicy looks for it. The index of the
  policy's interfaces (`audit2allow -R`, `sepolicy interface`) is built with the
  policy by `sepolgen-ifgen`, from the headers plus the per-package modules' `.if`,
  and linked at `/run/current-system/selinux/interface_info`; it is not in the label
  manifest, so it keeps `nix_store_t` (log §52).

### 3.11 Build-time check: which domain each service will run in

`tools/predict-domains.py`, option `security.selinux.checks.domains`
(`"error"` by default: fails the build; `"warn"` lists the findings on activation),
report in `$toplevel/selinux/domains`. Only `UNCONFINED` and `DENIED` fail or warn.
`UPSTREAM-POLICY` (a service runs unconfined although the policy has a daemon domain of
its name, such as tomcat) and `UNRESOLVED` (a program the check cannot find) are only in
`report.txt`. The module itself puts `libvirt-guests.service` into
`checks.ignoreUnits` when libvirtd is enabled (Fedora runs that script unconfined too).

From the unit files, the label manifest and the linked policy, it follows each service's
exec chain the way the kernel will (file label, `type_transition`, script interpreter,
one level into the script including commands found through the unit's `PATH=`) and
warns when a unit runs a program that upstream confines in a daemon domain but the
chain never reaches it (`UNCONFINED`), or when a step is not allowed (`DENIED`).

Checked against the VM: on the base and the 25-service system every daemon is predicted
in the domain observed under enforcement; with the unit-script rule of 3.2 undone it
flags atd and seven others (log §22). It found one case nobody had noticed: the firewall
(see 8).

The check compares with the policy that is linked, so a service whose policy is not in
it looks fine to it; with Fedora's per-package modules built in (3.1) MariaDB, fail2ban
and grafana are no longer such services. What runs unconfined anyway, in
`unconfined_service_t` or as an init script (`initrc_t`), is listed in
`$toplevel/selinux/domains/unconfined` (unit, domain, type, program), as information:
47 of the service matrix's 224 units, many of them Fedora runs the same way
(log §45).

Its counterpart at run time, `selinux-audit`, compares the domains services really run
in with that prediction, and names every program left in `kernel_t` (started before the
policy was loaded and never left the kernel's domain, which Debian's
check-selinux-installation looks for too; the kernel's own threads run no program).

### 3.12 NixOS' `/etc` overlay, and nixos-init

With `system.etc.overlay.enable`, `/etc` is an overlay whose lower layer is an erofs
image of `/etc`'s entries (composefs: metadata only, a larger file's data stays in the
store); a mutable `/etc` writes to `/.rw-etc/upper`. NixOS builds the image without
labels, so that every entry would be `file_t`, and it is read-only. Labelling through
the overlay, as `setfiles -F /etc` does without it, would copy every entry up into the
upper directory, a link into the store whole, where it would hide for good what later
generations bring.

So the module builds the image itself, with the labels in it: NixOS' own steps
(`build-composefs-dump.py`, `mkcomposefs`) and one between them that gives each entry
of the dump the `security.selinux` its `/etc` path has, looked up with the entry's file
type (`tools/label-etc-image.py`, through libselinux). It replaces
`system.build.etcMetadataImage`, which the bootspec hands to the initrd and a switch
mounts. The same derivation also builds the image without labels and compares it with
NixOS' own: if nixpkgs changes its steps, the build stops and says so, instead of the
two drifting apart unnoticed. (Taking NixOS' image apart instead does not work:
`composefs-info dump` prints the payloads, the data's paths, mangled.)

The upper directory is labelled as `/etc` (alias `/.rw-etc/upper` = `/etc`), and never
through the overlay: the initrd labels `/.rw-etc` directly on every boot, and
`tools/relabel.py` leaves `/etc` (another file system that is not walked itself) out of
the root file system's walk, which reaches the upper directory where it lies. A switch
mounts the new generation's image and then runs `setfiles -F /etc` as without the
overlay: every entry of the image has its label already, so that labels what was
written to the upper directory and copies nothing up (asserted by the VM tests: no link
into the store, no metadata copy in the upper directory, after switches and a reboot).
The image is mounted below `/run`, read-only and labelled as `/etc`: systemd's relabel
of `/run` does not cross into it, `relabel-extra.d` leaves it out, and its paths are
`<<none>>` in `file_contexts.local`, so that `restorecon -R /run` leaves it alone too,
as it does the store.

Users: userborn, in its unit's domain (`unconfined_service_t`), writes `passwd`, `group`
and `shadow` as `etc_t`; a `restorecon` of its files right after it gives them
`passwd_file_t` and `shadow_t` (with or without the overlay). With an immutable `/etc`
userborn keeps them in `/var/lib/nixos` and systemd-sysusers in `/var/lib/nixos/etc`;
aliases label them as their `/etc` paths.

nixos-init activates in the initrd's `initrd-switch-root.service`, in the very process
that then switches root, and NixOS' activation scripts do not run at boot. There is no
unit after activation to label what it made, and no `/nixos-closure`. The initrd units
find the system the way nixos-init does (the last `init=` of the kernel command line,
resolved inside `/sysroot`) and run before it; `/bin` and `/usr`, where nixos-init makes
`/bin/sh` and `/usr/bin/env` anew on every boot, are listed for systemd to label right
after it has loaded the policy (`relabel-extra.d`). nixos-init also applies
`boot.nixStoreMountOpts` in that process, after which nothing can clear `nosuid`: the
module hands it the list without `nosuid` (its bootspec extension). Activation scripts
still run at a switch, so the live switch of 3.6 is the same.

### 3.13 A read-only store image (`image.repart`)

An image-based system's store is a file system image built ahead of time, read-only when
the system runs (erofs; dm-verity on top with `image.repart.verityStore`). 3.3 cannot
label it, so the image writer does, from the same manifest (log §34):

- **The file contexts** (`tools/image-file-contexts.py`, option
  `security.selinux.store.imageFileContexts`): the policy's `file_contexts`, with the line
  that leaves the store's content to the labeller (`/nix/store/.+ <<none>>`) replaced by
  the store default, and every path of the manifest as a literal specification of its own
  (blanks in a name written as `\x20`). libselinux takes an exact path before every
  regular expression, so the manifest wins wherever it says something. As in 3.3, empty
  files keep the default and `$toplevel/init` gets systemd's label (it is a copy of the
  program). The siblings (`.subs`, `.homedirs`, `.local`) are copied, the compiled `.bin`
  files are not: libselinux would prefer them to the changed text.
- **The writer**: nixpkgs builds erofs-utils without libselinux, and `systemd-repart` finds
  `mkfs.erofs` on its `PATH`. The module sets `image.repart.package` to a wrapper of
  systemd-repart that puts one with SELinux support first, and `mkfsOptions.erofs` to
  `--file-contexts=...`, with `--mount-point=` the path the partition's root has when the
  system runs: `/nix/store` for a store partition alone (`nixStorePrefix = "/"`), none for
  a root file system, `/usr` for the verity store. mkfs.erofs looks every file up as
  `<mount point>/<path in the image>`, so whatever else such a partition holds gets the
  label setfiles would give it there.
- **The verity store** is mounted at `/usr` and its `nix/store` bind mounted to
  `/nix/store`: an alias `/usr/nix = /nix` (`fileAliases`, in `file_contexts.subs`) makes
  `/usr/nix/store/...` look up as the store, in mkfs.erofs and in `restorecon` alike.
  `/usr` itself is `usr_t`. Being read-only, it gets no `/usr/share/zoneinfo` link (3.4).
- **At run time** (`store.readOnlyImage`, derived: the file system the store is on is
  erofs or squashfs, following bind mounts, or `verityStore` is on): no `selinux-label`
  in the initrd, no store labelling on a switch or after the optimiser, no pre-switch
  drop-in, no `selinux-relabel-store` command. The initrd checks that `$toplevel/init`
  carries a label and says so on the console if the image has none. Everything outside
  the store is labelled as on any system (3.4): an empty root partition gets the one-off
  relabel on its first boot, a tmpfs root on every boot (where no file system keeps
  labels across a reboot, the initrd no longer asks to persist `/var/lib/selinux`:
  there is nothing to persist it on).

The whole image carries `bin_t` (two tiers included): everything in it was
put there by whoever built the system, which is what that type stands for. `/nix/store`
itself still gets `newPathType`, as the policy says.

## 4. Where NixOS differs from Fedora, and what each difference cost

Reusing a policy written for another distribution means every difference between the
two is a potential denial. The differences found, by kind:

| # | Kind of difference | Examples found | How it is absorbed |
|---|---|---|---|
| 1 | where files are | everything in `/nix/store`; `/etc` a symlink farm | path translation and equivalences (3.2); one `file_contexts.local` line |
| 2 | how units are written | `script =` wrappers; `NoNewPrivileges=`, `PrivateTmp=` nearly everywhere; systemd creating `ConfigurationDirectory=`/`LogsDirectory=` | scripts labelled as the shell; two general rules (NNP, private `/tmp` clean-up); one rule or tmpfiles line per case (auditd, avahi) |
| 3 | where state is | postfix, CUPS below `/var/lib`; `/run/resolvconf` | `pathAliases` + tmpfiles + `relabelAfterSetup` |
| 4 | how packages are built | SQLite with directory sync (`login` and `lastlog`); nginx scratch directories in `/tmp`; nsncd for nscd; `nix-daemon` a link to `nix` | one rule; covered by 2; one equivalence each |
| 5 | names that collide with upstream's named type transitions | `/run/nixos/network` becomes `dnsmasq_var_run_t` (upstream: a directory called "network" created in `/run`) | one file context plus tmpfiles line, so the directory exists before a script creates it |
| 6 | how the policy tooling is configured | `semanage.conf` (`ignoredirs`), per-user contexts from the password database | Red Hat's configuration; `nss_wrapper` at build time |
| 7 | Nix itself | nosuid store; the optimiser's hard links; who may put content into the store; the daemon | store mounted without nosuid; canonical links; two tiers; a domain for the daemon |
| 8 | when files come into being | activation runs in the initrd, before any policy, on every boot (`/etc`, `/bin/sh`, `/usr/bin/env`, new home directories); setup scripts `mkdir` state at run time | a relabelling pass after activation; tmpfiles; and an audit to check that the list is complete |

Kinds 1, 6, 7 and 8 are solved once. Kinds 2 to 5 recur per service, are small each
time, and belong in the service's NixOS module. Kind 5 is the nastiest to find: nothing
predicts it, and the denial showed up only at shutdown. Two tools find these before a
user does: a denial check that spans a reboot, and a **label audit**
(`restorecon -R -n -v`, which lists everything on disk whose label differs from what the
contexts say). On the 25-service system the audit lists three harmless files; it is what
found the missing `/bin/sh`. Both are in the automated test. A third is linking the
policy without `dontaudit` rules (`policy.disableDontaudit`): upstream silences exactly
the denials a relocated layout produces (postfix: `sendmail` says "Permission denied"
and nothing is logged).

## 5. Why these choices

| Decision | Alternative | Why not the alternative | Evidence |
|---|---|---|---|
| Fedora's policy by default | Reference Policy | same mechanism: 34 denial rules at boot vs 6; refpolicy's are mostly "trails current systemd"; refpolicy has no "every domain may read" base rules and is not sbin-merged | log §12(b) |
| translate paths at build time | rewrite `.fc` regexes to `/nix/store/[^/]+/...` | forgeable; breaks upstream precedence; one giant regex node | log §3 |
| | wildcard `file_contexts.subs` (`/nix/store/* /usr`, libselinux 3.12) at run time | forgeable when applied to arbitrary paths; does not cover store-path roots or single files. Fine as an implementation detail of a *build-time* lookup | log §7 |
| exact-path manifest outside the policy | exact rules inside the policy's `file_contexts` | policy rebuild for every package change; evaluation cycles | SENix, nix-selinux |
| labels as on-disk xattrs | FUSE overlay with in-memory labels | userspace FS in every program's path, relabel every boot, kernel patch | prior art A |
| | EROFS metadata overlay | right for image-based systems, wrong for a store Nix keeps writing to | prior art C |
| | no labels, `SELinuxContext=` only | cannot reuse upstream policy at all | prior art D |
| one default type, inherited | upstream's `bin_t`/`lib_t`/`usr_t`/`etc_t` by path | 52 content-level hard-link conflicts and 66 empty files wanting a special type vs 1 and 0; manifest 35k vs 8k; new paths not born correct | log §12(c) |
| second tier is a new type `nix_store_t` | reuse `usr_t` | Fedora grants "may run programs" on the attribute `base_ro_file_type`, which `usr_t` is in: 626 types may execute it | log §19 |
| PID 1 does not execute `nix_store_t` | transition to `unconfined_service_t` as for `bin_t` | a system program that lost its label would start unconfined instead of failing; Fedora behaves the same for `~/program` | log §19, §20 |
| canonical links from the labeller | wait for a change in Nix; or only re-label after the optimiser | the attack works today; re-labelling afterwards leaves a window | log §18 |
| label in the initrd, load policy in stage 2 | load the policy in the initrd before activation | needs the policy in the initrd or a custom loader; activation then runs under policy and still needs fixing up. Standard systemd path is simpler and identical to Fedora's | log §3, §9 |
| unit scripts labelled as the shell (`shell_exec_t`) | leave them `bin_t` | daemon started through a script stays unconfined, silently (`atd`) | log §13, §16 |
| | label them as init scripts (`initrc_exec_t`) | confined daemons Fedora lets run init scripts (`NetworkManager_t`, ...) reach `initrc_t` through any of them, with their own `PATH` | log §44 |
| | `SELinuxContext=` `initrc_t` on units, scripts `bin_t` | one context for every command of a unit: a daemon's program listed next to a script could not be entered | log §44 |
| drop `nosuid` from the store (initrd remount) | `nosuid_transition` rule | the rule would hold for every nosuid mount; the flag protects nothing in the store (no setuid files there) | log §10 (`passwd_t` observed) |
| per-user contexts by the real libsemanage | expand `homedir_template` by hand | same code as every other distribution; found a second defect on the way (`/build`) | log §17 |

## 6. Security analysis

**What is enforced.** Whatever Fedora's targeted policy enforces for a service it knows,
with the same domains and the same rules, **provided the service's program got its
upstream label** and the userland that asks the policy is there: the D-Bus buses (who may
own or message which service) and sudo (role changes) are built with SELinux by the
module; vixie cron, shadow and util-linux are not (3.10). When NixOS installs it somewhere neither the path lookup nor an
equivalence covers, the service runs unconfined. The build-time check (3.11) fails the
build on such cases by default (`checks.domains = "error"`), but finds many, not all: of the service matrix, tomcat runs
unconfined although Fedora confines it, on purpose (section 8).

**Forgery.** A user who can build store paths cannot obtain a privileged type by
imitation: special labels come only from the manifest of the system closure, which only
the administrator's configuration determines. Tested: a store path containing `bin/sshd`
added at run time carries the store default.

This is about users, not about the closure itself. The FHS mapping gives *every*
package's `bin/<name>` the name `/usr/bin/<name>`, so if some dependency in the closure
ships its own `bin/passwd` or `bin/su`, that file gets the privileged entrypoint type
too. The manifest computation lists every such collision in `collisions.tsv` next to
the manifest (flake check `collisions`); it does not refuse them.

**The store optimiser (demonstrated, then worked around).** Preconditions: root runs the
optimiser (by hand, `nix.optimise.automatic`, or `auto-optimise-store`), and the outcome
is that one daemon loses its confinement; exploiting that daemon is still needed for any
gain. `nix-store --optimise` replaces
identical files by hard links to whichever of them it met first, and a hard link has one
label. An unprivileged user can add a byte-identical copy of a daemon's program under a
name that sorts before the original; after the next optimiser run the program is a link
to the copy, carries the copy's label, and the daemon starts in `unconfined_service_t`
with no error anywhere (results `12-*`: nginx). The labeller now enters every
special file into `.links` itself, so the copy becomes a link to the program; the
automated test mounts the attack and checks that inode, label and domain are unchanged.
This leans on the layout of `.links`, an internal of Nix, verified here against
`nix-hash` and against `nix-store --verify --check-contents`; a Nix that changed it would
leave the canonical entries unused (the labels stay right, the protection against the
copy goes). There is no lock between the labeller and the optimiser: `nix-optimise.service`
is followed by a relabel of the running system, but `auto-optimise-store` links during
builds, where nothing can be locked, so a race there lasts until labels are next applied
(boot, switch, `selinux-relabel-store`). The fix at the right place is in Nix
(`upstream-proposals/`). The canonical links are a stopgap until then, not part of the
design: they are removed once a Nix that keeps differently labelled files apart is
released.

**What user-built store content can do.** With one tier it is born `bin_t`, like software
an administrator installed. A confined daemon made to execute a path of the attacker's
choosing then runs attacker-supplied code in its own domain, where on Fedora it could
only run what root installed. Tested, as a statement of fact: PostgreSQL told to run a
script that a user added to the store (`COPY ... FROM PROGRAM`) runs it, in
`postgresql_t`. With two tiers the same statement is refused, while a program of the
system runs; that is also tested. The price of two tiers: activation relabels the new
paths of a closure (and hashes them once unless `auto-optimise-store` already has), and
PID 1 does not execute a never-activated system's `switch-to-configuration`: the module's
drop-in for nixos-rebuild's transient unit labels the new closure first
(`selinux-pre-switch`, with the running system's labeller), so `nixos-rebuild` works
unchanged, locally, through sudo and with `--target-host`. It trusts the closure of
whatever system the unit is to switch to, one without the module included: whoever may
start that unit may activate any system anyway. It only adds labels (3.6), so a `boot`
or `dry-activate` leaves the running system's daemons their entrypoint types; before,
it reset those that the new system did not label, and a daemon restarted before the
reboot ran as `unconfined_service_t` (log §56).

**Executing and mapping `bin_t`.** The add-on lets every domain execute and `mmap` with
`PROT_EXEC` any `bin_t` file, because libraries have that type here (on
Fedora they are `lib_t`). With one tier, every file a user adds to the store is `bin_t`
too, so a confined domain may load user-supplied code as a library, where on Fedora
`lib_t` is only what root installed. Two tiers narrow this to the system closure. Keeping
a separate library type would be the stricter alternative.

**`nnp_transition` for services.** A service process under NoNewPrivileges can still
enter another SELinux domain by executing its entrypoint; setuid bits and file
capabilities remain ignored. The domains reachable are exactly those the policy already
lets that process reach without NNP. Login users' domains are left out, so what a
sandboxed application starts stays in its domain. `"init"` would close it for services
too, at the cost of helpers below hardened units staying in the parent's domain.

**A login's session buses.** A confined login's bus starts services in the login's
domain, with this add-on without a secure exec (`noatsecure`, 3.7). The bus is the
login's own (the login starts it and hands it its environment), and whoever controlled
the bus would already choose the program it starts and its arguments; the environment
adds nothing. Session buses may also read `user_home_t` links, a part of what they may
already do with `user_home_t` directories (add, rename and remove entries).

**A suid-capable store.** With `sandbox = false` a build writes its output in the store
while it runs, as its build user, and could make it setuid to that user meanwhile; Nix
clears the bits when it registers the path. Nothing beyond that build user is at stake.

**The Nix daemon is unconfined; its builds are not** (`nix_daemon_t` is declared the way
upstream declares `unconfined_service_t`; `nixBuildDomain`, the default, puts builds in
`nix_build_t`). Fedora's package manager (`rpm_t`) is unconfined too, but it installs
signed packages; the Nix daemon runs whatever derivation an allowed user hands it. Nix's
sandbox (a chroot with the inputs only, namespaces, a seccomp filter, `no_new_privs`) is
the first barrier; the domain is the one that holds when it does not: a sandbox escape,
a build without the sandbox (`sandbox = false`, `relaxed`, a trusted user's `--option
sandbox false`), or paths made visible with `sandbox-paths`.

*How a build gets its domain, without changing Nix.* Nix has no SELinux support (no
`setexeccon`; the sources mention SELinux only for the xattrs it ignores). The policy
attaches to the `execve` of the builder: every file the daemon executes leaves its
domain (`type_transition nix_daemon_t <every entrypoint type and nix_store_t>:process
nix_build_t`, and the constraint that `nix_daemon_t` executes nothing without a
transition). The daemon also executes programs that are not builds: the build hook
(`nix __build-remote`, started for every build, which opens the store's database and,
for remote builds, copies their outputs into the store) and `pre-build-hook`,
`post-build-hook`, `diff-hook`. Nix starts these without `no_new_privs`, and every
builder with it (`allow-new-privileges = false`, the default; also without the sandbox).
Under `no_new_privs` the kernel lets an exec change domain only where `nnp_transition`
allows. So the daemon's own program (`nix_daemon_exec_t`) leads into `nix_hook_t`,
unconfined like the daemon, and the constraint allows `nnp_transition` from the daemon
into `nix_build_t` only: a builder that executes `nix` (to load a library of its choosing
into it, say) fails, the build hook runs. How (the kernel's code, and the VM test's log):
the kernel refuses `nnp_transition`, falls back to the daemon's domain and checks whether
the daemon may run the program there (`execute_no_trans`); only the constraint on that
makes the exec fail, without it the builder's `nix` would run in `nix_daemon_t`.
Hooks given as store paths are labelled as the daemon's program (an equivalence) and
run in `nix_hook_t` too. The assertion refuses `allow-new-privileges = true`, under
which a builder could enter `nix_hook_t`, in `nix.settings` and in `nix.extraOptions`
(the same holds for `filter-syscalls = false`). It cannot see the command line: a trusted user
can pass `--option allow-new-privileges true` (or hooks of their own) for their own
builds, which are then not confined. Trusted users are root-equivalent anyway.

*Only the daemon is in `nix_daemon_t`.* `nix_daemon_exec_t` is the label of `nix`, the
multi-call program that is also the daemon, so a transition from PID 1 or a unit's script
on executing it (what `init_daemon_domain()` declares) would put every service that runs
`nix` as root (`nixos-upgrade.service`, a script calling `nix-collect-garbage`) into
`nix_daemon_t`, and with it all that `nix` executes: `git` for `fetchGit` and `git+https`
flake inputs, the programs of `nix run` and `nix shell`, `builtins.exec`. These would run
in `nix_build_t` or not at all. So the policy declares what `init_daemon_domain()` does
but its transition; the daemon's unit enters `nix_daemon_t` by `SELinuxContext=`, and
`nix` from PID 1 enters `unconfined_service_t`, as any `bin_t` program does on Fedora;
from a unit's script it stays in `initrc_t` (tested in the subtest of `enforcing`).

*What a build may do.* Read and run the store, whatever the labels there (entrypoint
types, unit files, kernel modules, the store's types: 3.2, through Fedora's
`corecmd_exec_all_executables`, `domain_read_all_entry_files`, `systemd_read_unit_files`,
`files_read_kernel_modules`); create and change what is born in the store (its output,
the sandbox's chroot in `/nix/store/<drv>.chroot`) and its build directory
(`/nix/var/nix/builds`, or Nix's `build-dir` if set, which gets a new store path's type;
tmpfiles creates and labels a `build-dir` of one's own); use the devices of the
sandbox (`null`, `zero`, `full`, `random`, `urandom`, `tty`, `kvm`, a `tmpfs` on
`/dev/shm`, a `devpts` of its own), `/proc`, `/sys`, sysctls, cgroups (read); connect to
any port and bind any (below 1024 only in a network namespace of its own: in the host's
the policy grants no capability for it, so not even a build running as root may), look names up; anything to its own processes,
sockets, IPC and keys (a session keyring of its own; the one the daemon inherits from
PID 1, `init_t`, is refused), io_uring and userfaultfd (Fedora's `kernel_io_uring_use`,
`kernel_userfaultfd_use`); capabilities inside a user namespace of its own, and in one
the mounts of a nested sandbox (bubblewrap): a `tmpfs`, `/proc`, bind mounts onto its own
directories (`uid-range` builds, not tested). Not allowed: other files
(home directories, `/root`, `/etc/shadow`, other services' state and keys, `/tmp`),
other domains' processes (signals, `ptrace`, their `/proc`), labels (`relabelto`,
`setfscreate`, also by constraint), the policy and its booleans, capabilities outside its
own user namespace, any other domain. The policy is 67 lines in `nixos.te` plus the
constraints.

*What it does not do.*
- **The network.** A fixed-output derivation needs it and the policy cannot tell it from
  another build (same daemon, same builder types), so `nix_build_t` has it. Builds other
  than fixed-output ones have a network namespace with loopback only: that limit is the
  sandbox's. Without the sandbox every build has the network.
- **One tier.** A new store path's type is the store's type, `bin_t`, that of installed
  software: `nix_build_t` may write it, so a build that escapes the sandbox as root may
  change installed programs. With two tiers it writes `nix_store_t` only. The same holds
  for what runs as root in `nix_build_t` without being a build (a hook given as a path
  outside the store, below): it owns the store and may rewrite it through the daemon's
  mount namespace, so the domain protects nothing there against uid 0. Not a path for an
  attacker (the administrator chose the hook), but no protection either.
- **Builtin builders** (`builtin:fetchurl`, `builtin:buildenv`, `builtin:unpack-channel`)
  run in the forked daemon without an exec, in `nix_daemon_t`, with Nix's code and the
  user's inputs.
- **Lix.** Lix sets up the sandbox and starts the build hook through helper programs of
  its own (`launch-builder`, `run-build-hook`, in its `libexec`), which its daemon
  executes without `no_new_privs`: the policy cannot tell them from a build, and the
  helpers need what a build may not (mounts, the store's database; read in the sources of
  Lix 2.95.4, not run). `nixBuildDomain` is off by default with Lix (`nix.package` not
  named `nix`); Determinate Nix was not looked at.
- **Root's builds without the daemon** (NixOS points only other users at it; `sudo` too)
  run in root's domain: `unconfined_t`, or `sysadm_t` for a confined administrator.
- **The daemon's other programs.** Everything the daemon executes but its own program and
  hooks in the store runs in `nix_build_t`. That includes `ssh`, which the daemon runs
  itself for `ssh://` and `ssh-ng://` substituters; `nix_build_t` may not read the keys,
  so such substituters do not work. Remote builds should: the build hook runs `ssh`, in
  `nix_hook_t` (not tested). A hook given as another path runs in `nix_build_t` (a program
  reached through `/run/current-system`) or not at all (`/etc/nix/hook`, `etc_t`: no
  transition, and the daemon may execute nothing without one). The module warns about
  hooks in `nix.settings` that are not store paths.
- **`sandbox-paths`** that are not store paths (a `ccache` directory, `/run/...`) and
  `recursive-nix` (a daemon socket in the build directory) are refused; such set-ups need
  a rule of their own or `nixBuildDomain = false`. Without the sandbox a build may not
  write `/tmp` either (Nix points `TMPDIR` at its build directory).
- **The breadth of nixpkgs.** The tests build with Python and bash, compile a C program
  with `make` and `gcc` in the build directory, and probe what test suites use (io_uring,
  userfaultfd, keys, nested namespaces with mounts, a port below 1024), with the sandbox
  and without; no real nixpkgs package and no NixOS VM test was built in `nix_build_t`. A
  build that needs something not listed above is refused in enforcing
  mode, which `security.selinux.permissiveDomains = [ "nix_build_t" ]` turns into log
  entries.

The consequence for confined users stays: a `user_u` or `staff_u` user who may talk to
the daemon has code of their choosing run in `nix_build_t`, which may read the whole
store and use the network, more than `user_t` may do, and feeds Nix's builtin builders
in the unconfined daemon. Fedora's booleans for those users' network
(`selinuxuser_tcp_server` and the like) do not apply to that path. A fixed-output build
runs in the host's network namespace, so it may listen on any port of 1024 or above,
whatever its label: it can take a service's port (a database's, a web cache's) while that
service is down or not yet started, and receive what its clients send, credentials
included. It may also connect to any local port, such as a database without a password
on localhost.
So **giving a confined user Nix access still undoes part of that user's confinement**,
and the default does not (`nixForConfinedLogins = false`, since log §41). `true` exists
because confined users otherwise cannot use Nix at all; it should not be read as
"confined and fully functional".

`security.selinux.nixForConfinedLogins = false` closes this with configuration alone,
nothing to maintain: the daemon refuses every login that pam_selinux maps to a confined
SELinux user (own entry, `%group` or `__default__`; a system user only by its own entry,
see 8). Nix only has allow lists, so the
module sets `nix.settings.allowed-users` to every other user declared in `users.users`;
users declared nowhere (created imperatively, `DynamicUser=`) are refused as well, and the
build fails if `*`, a confined login or a group of one is in `allowed-users` or
`trusted-users` (or their `extra-` variants) after all, in `nix.settings` or in a line of
`nix.extraOptions` (nix.conf has those lines after the settings, so theirs win; log §58).
What the check does not see is in 8. Those users can still run what is
in the store, but not add, build or fetch, as Fedora's confined users cannot install
software; a confined administrator upgrades through `sudo` (`sysadm_t`, as root, which
builds without the daemon). The policy refuses them too: with `false`, `user_t` and
`staff_t` may not connect to the daemon's socket (`nix_daemon_t`, so only with
`nixDaemonDomain`); `sysadm_t` (root through `sudo`) may. nix.conf alone would be one
gate, with the gaps listed in 8; the policy is a second one, and it refuses the login
domain, not the uid, so a system user's confined login is refused while its service
(not a login domain) keeps the daemon. Tested in `enforcing`: bob (`user_u`) and carol
(`staff_u`) are refused with a `connectto` denial, alice and root are not, and carol's `sudo` builds and
switches a system; `enforcing-trust-everything` tests `true`.

**Builds labelling their own output.** Nix keeps a `security.selinux` xattr a build sets
on its output (it is in Nix's `ignored-acls`); the labeller leaves an already labelled
path alone. Nix's seccomp filter (`filter-syscalls`) refuses `setxattr`, `lsetxattr` and
`fsetxattr`, but not `setxattrat` (Linux 6.13), io_uring, or a creation context the
builder writes to `/proc/self/attr/fscreate`, which is an ordinary write. Any of these let
a user's build give its output an entrypoint type or the trusted store type, voiding both
tiers (found by an independent review, 2026-12-09; the automated test now mounts all
three). `nix_build_t` is granted none of `relabelfrom`, `relabelto` or `setfscreate`, and
the policy constrains all three Nix domains as well (`nixos_builds.cil`, CIL because only
CIL modules can carry constraints): no `relabelto` on any file class, no `setfscreate`,
and no domain transition but the daemon's into the other two, since the policy would
otherwise let the unconfined ones enter `container_runtime_t`, also unconfined, by running
a container runtime. A constraint holds against every allow rule and whatever the system
call, so these hold for the builds `nixBuildDomain = false` leaves in the daemon's domain
too. The daemon itself never labels anything (Nix does not use libselinux). Two cases
stay open: builds root runs without the daemon (NixOS points only non-root users at it),
which run in root's domain, and `nixDaemonDomain = false`, where builds run in
`unconfined_service_t` (the module warns). `filter-syscalls` remains required: it also
keeps builds from creating setuid files.

**Labels that can still be lost.** `nix-store --repair-path` rewrites files, which are
then born with the store's label; the next boot, switch or `selinux-relabel-store` puts
the special label back. In between, with one tier the program would start unconfined;
with two tiers it does not start.

**Before policy load.** The initrd phase is not enforced, as on Fedora with dracut.

**Unit scripts are `initrc_t`.** NixOS' generated unit scripts (`script =`, `preStart`)
are labelled as the shell (3.2), so PID 1 runs them in `initrc_t`, which is unconfined in
the targeted policy, as Fedora's own init scripts and `ExecStart=/bin/sh` units are. That
is the price of letting them start the daemon in its domain. Any other domain that runs
one goes where it would go by running bash. For `NetworkManager_t` and the other
confined domains that may run init scripts into `initrc_t`, that is their own domain
(none has a transition on `shell_exec_t`), so they cannot use them to reach `initrc_t`
(log §44). Packages' SysV init scripts, which the generic `/etc` rule would make init
scripts, are looked up under `/usr/share/etc` for the same reason (3.2). It also means a
unit script that pipes into a program whose domain only talks to specific callers can be
refused: the postfix denials of log
§21 (`postdrop_t`/`postqueue_t` on a pipe from `initrc_t`) came from the test's shell,
but a NixOS service script piping into `sendmail` would hit the same. The scripts of
units that run as a login user are the exception: that login's domain, or
`unconfined_service_t` next to a program (3.2).

## 7. What was verified

The tables below: QEMU without KVM, NixOS 26.11 (nixpkgs dd3cfca), Fedora
selinux-policy rawhide 2f55041 (v45.27 + 9 commits), SELinux userspace 3.11, kernel 6.18.66, Nix 2.35.6, ext4
root with the store on it. Beyond them: GNOME enforcing (log §23, §24, results `18`;
the enforcing run is recorded as a summary line and a screenshot, its raw log was not
kept, results `21`,
`21`), podman (log §25), real machines with six file system layouts and enabling on an
existing installation (log §24, §26, results `19`, `20`, `22`), the service matrix
(results `23`), a final run of both automated tests on the published code (results
`24`: 507 s and 562 s), and image-based systems whose store is an erofs image built by
`image.repart`, as a partition of its own and as a dm-verity `/usr` (3.13, log §34; VM
tests `image-store`, `image-store-verity`).

**Automated** (`nix build .#checks.x86_64-linux.<name>`, sandboxed, `tests/lab.py`;
the list of tests with one line each is in `flake.nix`): `enforcing` (two tiers, the
default, and `nixForConfinedLogins = false`) and `enforcing-trust-everything` (one tier,
`nixForConfinedLogins = true`) run the same groups of assertions, by now dozens of subtests
today; the table below is the original 15 groups, which they still cover. Timings of
the first runs without KVM: results `13-*`, `14-*`. Other VM tests: `desktop`,
`desktop-staff`, `desktop-plasma`, `desktop-xfce`, `containers`, `package-modules`,
`impermanence`, `relabel-mounts`, `etc-overlay`, `etc-overlay-immutable`, `nixos-init`,
`first-switch`, `nixos-enter`, `upgrade-rollback`, `image-store`, `image-store-verity`; plus flake checks
without a VM (`domain-check`, `collisions`, `bare-commands`: no bare command where
the PATH is short, the neverallow check and others).

| # | Group | Asserts |
|---|---|---|
| 1 | enforcing | `getenforce`, PID 1 is `init_t`, system reaches `running` |
| 2 | domains | ten daemons in the upstream domain; nginx answers |
| 3 | label audit | outside the store nothing is labelled differently from what the contexts say (one known socket excepted) |
| 4 | labels | sshd `sshd_exec_t`, `/etc/shadow` `shadow_t`, wrappers `bin_t`; a new path and a fake `bin/sshd` are born with the store's label; `nix-store --verify --check-contents` |
| 5 | logins | ssh as a user and as root -> `unconfined_t`; `systemd --user` in `unconfined_t`; sudo; `systemd-run --pipe` over ssh |
| 6 | setuid wrapper | `passwd` reaches `passwd_t` from the store (mounted without nosuid) and changes the password |
| 7 | confined user | `user_u` login is `user_t`, cannot read `/etc/shadow` or sudo; home and session-bus socket carry `user_u`; `systemctl --user` works; `nix-store --add` works, daemon is `nix_daemon_t` |
| 8 | what a user builds | who may run it: its builder, a confined user, PID 1 (one tier) or PID 1 only through a launcher (two tiers) |
| 9 | optimiser attack | planted copy + `nix-store --optimise`: inode, label and domain of nginx unchanged |
| 10 | console login | typed on the VM's keyboard: `local_login_t` -> `unconfined_t`, tty relabelled |
| 11 | switch | started as nixos-rebuild does; policy, boolean, labels and a new confined service (PostgreSQL) follow; PostgreSQL may run a system program, and a user's program only with one tier; switch back |
| 12 | denials | none except `dhcpc_hook_t` (permissive upstream) and those on the test's list (`KNOWN` in `tests/lab.py`): the ones the test provokes and ones Fedora logs on Fedora too; each entry names source and target type, class, permissions and, where the types alone say too little, the file or process name, and matches only exactly that |
| 13 | older generation | boot it after the newer one was active: labels reset, booleans, domains, no denials (shutdown included) |
| 14 | steady state | second boot writes nothing; what activation re-created is labelled (audit of `/bin`, `/usr`, `/etc`, `/nix/var`); no denials |
| 15 | hidden denials | after a switch to the same system with the policy linked without `dontaudit` rules (specialisation `nodontaudit`), the daemons restarted and used, logins over ssh with sudo, Nix builds (daemon, and root's local store under sudo), a user's program run by users and PID 1, D-Bus and crontab refusals, a console login, the timers' units: every denial logged is on a reviewed list (`HIDDEN`), none caused by a NixOS path or label; a login shell started with AT_SECURE still finds its locale and time zones, a zone name also without `TZDIR` (log §48, §50). Boot, switches and the administrator's rebuild run only with `dontaudit` rules loaded |

NixOS' `/etc` overlay and nixos-init have VM tests of their own (3.12, log §33):
`etc-overlay` runs the groups above on a mutable overlay, then a switch and a reboot;
`etc-overlay-immutable` and `nixos-init` (the same system, booted by nixos-init) check
the overlay's labels, the daemons' domains, a switch and back, and a reboot, without
denials.

A confined administrator (log §38): the server test logs carol (`staff_u`) in as
`staff_t`, takes her to `sysadm_t` with sudo, and has her build, set the system profile
and switch from there as `nixos-rebuild` does; `desktop-staff` runs the GNOME test with
alice mapped to `staff_u`: session, applications, Home Manager's activation and the
session bus it starts in her domains (with two rules for her session buses, 3.7), and
sudo.

**By hand, in lab VMs** (raw logs: the results above):

| Claim | How | Where |
|---|---|---|
| Fedora's policy builds unmodified in the Nix sandbox | derivation | `pkgs/selinux-policy` |
| labels for 48k-70k entries from unmodified contexts in ~2 s | derivation | `selinux-labels` |
| nothing NixOS-specific hidden by `dontaudit` | policy linked with `-D` | results `04-*`; since log §48 automated (group 15) |
| the Reference Policy, and upstream's type for every store entry, under the same mechanism (both are gone after 0.1.0) | permissive | results `05-*`, `06-*` |
| 13 more services: per-service needs as in 3.8 | permissive, then enforcing | results `07-*`, `09-*` to `11-*`, `15-*` to `17-*` |
| broad system (25 services) under enforcement: 0 denials at boot after the fixes of log §21 (observed; the last raw log kept, `17-*`, predates those fixes and shows 5); function checks and a restart of eleven services; mail delivered by postfix | enforcing | log §16, §21 |
| label audit of the broad system: 3 harmless differences outside the store | enforcing | results `15b-*` |
| `systemd-run --pty`, `--pipe` and `run0` from a console login | enforcing, typed on the VM's keyboard | results `15b-*` |
| the optimiser attack works without the defence | enforcing | results `12-*` |
| full `nix-store --optimise` on the labelled store | enforcing | log §12(d) |
| enabling SELinux on a fully optimised store whose system programs share inodes with a user's copies: labels on the shared inodes, daemons in their domains, `--verify --check-contents` clean, again after a second optimise and a reboot; the confined user cannot execute his copies | enforcing, real machine | log §28, results `26` |
| overhead against plain NixOS on the same machine: +5% boot, +4-12% on store-heavy work (one unexplained outlier, `ls -l`); the same table for SENix | enforcing, real machine | log §28, results `27` |

Numbers under emulation are upper bounds. Native read-side cost measured on the research
host: top-level check of 580 store paths 2-6 ms; steady-state manifest check ~0.1 s for
35k entries; full walk of 53k entries under 1 s (Python).

## 8. What was not verified, and known gaps

Known defects and limits:

- **Builds in `nix_build_t`** were tested with Python, bash, `make` and `gcc` builders and
  probes of what test suites use (6); real nixpkgs packages, NixOS VM tests run as builds
  (`kvm`), binfmt-emulated builds, `uid-range` builds, remote builds and `sandbox-paths`
  were not.
- **Two tiers and confined users' cron jobs**: `cronjob_t` may not execute `nix_store_t`.
- `systemd-run --pipe` from a service's shell (as opposed to a login session) fails:
  PID 1 will not take over that shell's descriptors. Seen only with the test driver.
- The applier is single-threaded Python. Python stays the language of the tools
  (decided 2026-12-08, after a neutral comparison): the two that analyse the policy need
  setools, which has no Rust counterpart; compute-labels runs only at build time, next
  to setools anyway; the applier costs about 0.1 s per boot, and NixOS systems carry
  python3 already (nixos-rebuild-ng). A Rust applier (as with switch-to-configuration-ng)
  becomes worth it if systems without Python are to be supported, or if the first
  labelling of a large store (millions of files, two tiers with canonical links) is
  measured to be too slow.
- Login mappings need static uids.
- **A file system mounted below `/etc` in the initrd** (`neededForBoot`, or
  `x-initrd.mount`) is not walked at boot: what boot activation writes into it has no
  label until the next switch. impermanence mounts its persisted directories below `/etc`
  only after the initrd (3.6), so it is not affected; this layout was not tested.
- chrony's NetworkManager dispatcher script gets Fedora's type through an alias by name
  (`03userscriptNNNN` to `20-chrony-onoffline`, log §23, §60): nixpkgs names the
  script's store path `10-chrony-onoffline`, which no context of Fedora's matches, and
  NixOS installs every dispatcher script as `03userscriptNNNN`.
- **Activation in a chroot without `/proc`** (or where `/proc/1/root` cannot be read)
  and without `IN_NIXOS_ENTER` is taken for a live switch (3.6): it loads the chroot's
  policy into the running kernel, sets its booleans and mode and labels. nixos-enter and
  nixos-install are not affected (they mount `/proc`, and set the variable).
- **Who reaches the Nix daemon** with `nixForConfinedLogins = false` (6). The build-time
  check reads `nix.settings` and the lines of `nix.extraOptions`. It does not read a file
  an `include` or `!include` line names (often a secrets file with `access-tokens`), and
  the daemon also reads `NIX_CONFIG` from its environment, root's `~/.config/nix/nix.conf`
  and `/etc/xdg/nix/nix.conf`: an `allowed-users` or `trusted-users` line in any of these
  lets confined logins in, unchecked; so does a nix.conf set by other means
  (`environment.etc."nix/nix.conf"` overridden, or `nix.enable = false` with a file
  of one's own), or a newline inside another setting's value. A system user (not `isNormalUser`)
  is left in `allowed-users` even when `%group` or `__default__` confines its logins (a
  deploy account with a shell): the daemon sees only a uid and cannot tell its login from
  the service that may need Nix. With `nixDaemonDomain` (the default) the policy closes all
  of these: `user_t` and `staff_t` may not connect to the daemon, whatever nix.conf says,
  so such a system user's confined login is refused and its service is not. Without
  `nixDaemonDomain`, nix.conf is the only gate.
- **Shell scripts that keep an entrypoint type.** A launcher script whose target is a
  generic `.X-wrapped` program keeps the type of the program it stands for, and so does a
  script that is a program of its own (the review named iptables' `iptables-apply`,
  `iptables_exec_t`, and nixpkgs' `system-sendmail`, whose `bin/sendmail` runs `sendmail`
  from `PATH`; its label was not checked). bash reads `BASH_ENV` and `PATH` from its
  caller whenever the uid does not change, so a caller with a transition into that
  type's domain (`user_t` into `user_mail_t` through `sendmail_exec_t`, for example) runs
  code of its own there, under its own uid. The same holds for unit scripts, which is why
  those are labelled as the shell (3.2). Found by review (2026-12-17); whether one of these
  reaches a domain that may do more than its caller was not shown (iptables-apply is a
  script on Fedora too). Not changed: following such launchers to their target is the
  general store-labelling rule left unwritten (tpm2-abrmd below).
- **`staff_t` into `container_runtime_t`.** Fedora's policy has
  `type_transition staff_t container_runtime_exec_t:process container_runtime_t`, and
  `container_runtime_t` is unconfined (`unconfined_domain_type`, `can_setenforce`,
  `can_load_policy`) with `noatsecure` towards every user domain: a `staff_u` login that
  runs `podman` (`podman unshare sh`), `runc`, `crun` or a `docker*` program leaves its
  confinement under its own uid, without `sudo`, as on Fedora. For `user_t` the same rule
  depends on the boolean `user_t_run_containers`, off by default. The FHS mapping gives
  `container_runtime_exec_t` to any package's `bin/runc`, `bin/crun`, `bin/docker*`,
  `bin/lxc-*` and `libexec/docker/*`, a few more programs than Fedora has. Checked with
  `sesearch`/`seinfo` on the built policy; not run in a VM.
- **What the pre-switch changes for the running system.** It never resets a label (3.6),
  but a path that both the running and the new system contain and label differently gets
  the new label before the switch, or for good with `boot` until the reboot. Not seen in
  practice (an update gives a program a new store path); not tested. The optimiser's
  `selinux-relabel-store` after a `boot` resets the labels that only the system to be
  booted wants; that boot labels them again in the initrd.
- **The store labeller's robustness** (found in review, log §56, not fixed): a labeller killed between the two steps of making a file a link to its canonical
  copy leaves a `.tmp-selinux-link-<pid>` in that store path; it walks the store by path
  name, so with `--force` a build that swaps a directory of its own output for a symlink
  while the walk runs could redirect a label outside the store; and an I/O or permission
  error on one store entry stops the whole run.
- **Inner store labels are re-checked only in part.** Every run of the labeller looks
  at each store path's top-level label (the "done" marker) and at every manifest entry;
  the entries inside a path whose top-level label is right are looked at only with two
  tiers and `--deep` (switch, after the optimiser, `selinux-pre-switch`), and then only
  for a missing or untrusted label. Nothing re-checks them at boot. A post-boot `--deep`
  pass was considered (log §46) and not added: it would cost a walk of every file of the
  closure on every boot, with one tier it checks nothing, and the cases it would catch
  that a switch or the optimiser's run does not catch are an offline edit of the store
  or a `nix-store --optimise` by hand (`selinux-relabel-store` afterwards, README). An
  inner label of neither tier's type (one that a build running in root's domain wrote
  itself) is not reset by `--deep` either.
- **NixOS' `/etc` overlay** (3.12): on an immutable `/etc` nothing can write to
  `/etc/ssh`, so sshd's host keys have to be kept elsewhere (`services.openssh.hostKeys`)
  with `/etc/ssh`'s labels (`pathAliases`). A switch mounts `/etc` anew, and overlayfs
  checks each access to its layers also against the context of whoever mounted it: the
  switch has to run where nixos-rebuild runs it, in a domain that is not confined (a
  confined administrator running `switch-to-configuration` directly was not tested).
  The module builds the overlay's image by NixOS' steps: when nixpkgs changes them, the
  build stops until the module follows.

Not tested at all:

- **Stores with millions of files** (first-boot labelling scales with file count; with
  two tiers also with bytes), and bare metal beyond a single desktop. The real machines
  of log §24, §26 were cloud VMs.
- **Desktops other than GNOME, Plasma and Xfce**: GNOME on Wayland with GDM, PipeWire, udisks, the portal
  ran enforcing with no denials observed (log §23, §24); the raw log of that run was not
  kept, so there is only the permissive run's log (results `18`) and a summary.
  KDE Plasma has since been tested the same way in CI, and Flatpak on aarch64 (log §29);
  Xfce on X11 with LightDM too (log §41), with nothing to change in the module.
  a browser was not run. A confined login (`staff_u`) was tested on GNOME only (log
  §38).
- **Services Fedora confines that run unconfined here**: tomcat in the service matrix,
  on purpose. Fedora runs `/usr/libexec/tomcat/server` in the foreground and keeps its
  files in `/var/lib/tomcat`, `/var/cache/tomcat` and `/var/log/tomcat`; NixOS forks
  `startup.sh` and assembles one tree, `/var/tomcat` (`baseDir`), from links into the
  store at every start. Confining it would take an equivalence between programs that
  do different things and aliases for a layout NixOS' tomcat module owns and may change:
  upkeep, which this module avoids (log §35). The checker reports it (results `23`), but
  only because its unit name matches a policy domain; a service whose name does not
  would slip through. rabbitmq, listed here until 2026-12-13, runs in `rabbitmq_t`: one
  equivalence in the module, the program its unit starts being Fedora's
  `/usr/lib/rabbitmq/lib/rabbitmq_server-<version>/sbin/rabbitmq-server` (nixpkgs
  installs the package as upstream's Erlang application directory, as Fedora does;
  asserted by the VM tests that share `enforcing`'s system). haproxy, listed here
  until 2026-12-13 as well, runs in `haproxy_t`:
  NixOS starts it through the symlink `/run/haproxy/haproxy`, which the check cannot
  follow at build time (UNRESOLVED), but the kernel takes the domain from the store
  program it points to (`bin/haproxy`, `haproxy_exec_t`; asserted by the VM tests
  `enforcing` and `enforcing-trust-everything`). Template units (`*@.service`) are checked through the instances
  the configuration names (check `domain-templates`); a template none of whose
  instances is named is not.
- **A real `nixos-rebuild switch`** (the test runs its `systemd-run` command line, not
  the tool: the VM has no nixpkgs to evaluate).
- **Containers**: podman and docker are verified enforcing (`container_t`, per-container
  MCS, `:Z`, a host file not given refused; podman rootless too, log §25), libvirt's
  guests too (`svirt_tcg_t` with categories, VM test `containers`, log §42);
  `nixos-container` open.
- **File systems**: ext4, XFS, btrfs subvolumes, separate `/nix`, ZFS and a tmpfs root
  are verified on a real machine (log §26); an erofs store image in a VM (3.13); btrfs
  subvolumes that are not mount points, and an ext4 `/home` and a btrfs file system
  mounted only after the initrd, in a VM (`relabel-mounts`, log §59). bcachefs and
  9p/virtiofs are not. (bcachefs gives every subvolume the file system's device number,
  so setfiles walks into them; read in its source, not run.)
- **File systems mounted after the initrd** (3.4) are labelled when
  `selinux-relabel-mounts.service` runs, after `local-fs.target`. One mounted later
  than that (`nofail`, which local-fs.target does not wait for, or by hand) is walked at
  the first boot that has it mounted by then; until then its files keep the labels they
  have. One with `x-systemd.automount` is never walked (at that point only its autofs
  mount point is there): `restorecon -R <mount point>` by hand. A file system whose fsid
  changes is walked again, once. One made anew on the same device at the same path is
  not, where the fsid is the device number (XFS, f2fs; ext4's comes from the UUID,
  btrfs' from the subvolume): restored from a backup without labels, it keeps
  `unlabeled_t` until `touch /.autorelabel` or `restorecon -R`. Non-legacy ZFS datasets
  are covered by reasoning only, not by a test: `zfs-mount.service` is ordered before
  `local-fs.target`. A change of the file contexts that the boot's `--since` finds below
  such a file system is applied there by the same unit, not in a snapshot or read-only
  subvolume.
- **btrfs subvolumes that are not snapshots** are labelled by the path where they are
  seen. That is what the file contexts say for that path, but a container engine's
  btrfs storage keeps its image layers in such subvolumes (docker:
  `/var/lib/docker/btrfs/subvolumes/*`; the first layer of an image is made empty, the
  others are snapshots): a full pass gives the first `container_var_lib_t`, where
  Fedora, whose setfiles stops at subvolumes, leaves the label the engine set. Not
  tested.
- **Image-based systems** (3.13): an erofs store built by `image.repart`, as a partition of
  its own or as the verity `/usr`, is verified enforcing in a VM across a reboot (VM tests
  `image-store`, `image-store-verity`). Not covered:
  - a **squashfs** store: mksquashfs has no file contexts, only xattrs per file from a
    pseudo file, and its `-xattrs-add` default for all files cannot be combined with
    those. `image.repart` refuses it (assertion); another builder's squashfs store gets
    a warning, and its programs enter no domains. (gensquashfs, from squashfs-tools-ng,
    takes a label file, `--selinux`, when built with libselinux, which nixpkgs does not
    do; neither systemd-repart nor nixpkgs' `make-squashfs` uses it);
  - a store image built **without the file contexts** by another image builder; mounted
    as the store, the initrd says so on the console. `virtualisation.useNixStoreImage`
    (an erofs image made when the VM starts) and the installer ISO (squashfs) put a
    writable overlay on top: not tried. The module would label through the overlay,
    which copies each file it labels up into the upper layer, in memory. Without the
    overlay (`virtualisation.writableStore = false`) the store is the bare erofs image,
    taken for a read-only image (no labels, and the initrd says so);
  - **specialisations** inside an image: the image is labelled with the default
    system's manifest and init only;
  - an image whose store is in a subvolume (`nixStorePrefix = "/@nix/nix/store"`) or in
    several erofs partitions mounted differently (assertion);
  - another erofs partition next to the store's: systemd-repart's mkfs options are per
    file system type, not per partition, so it is labelled as if it were mounted where
    the store partition is;
  - a read-only root with `/etc` in it: NixOS then needs `system.etc.overlay` (3.12);
    the two together are not tested.
  - on the **verity store**, `/usr` is the read-only image and has no `/usr/share/zoneinfo`
    (3.4): a program started with AT_SECURE does not find a zone name in `TZ` (it gets
    UTC). An image could carry the link in its `/usr` partition; not done.
- **`system.etc.overlay`, `system.nixos-init`**: supported and tested (3.12, log §33), but
  not with systemd-sysusers in place of userborn: it is set up the same way, but creates
  no normal users, and the test system has some. Nor userborn's static mode (its files
  then are in the image, labelled with it), nor nixos-init on a mutable `/etc`.
- **Enabling SELinux on an existing installation** worked on a fresh-ish server (log §24,
  results `19-*`) and on one with a fully optimised store (log §28, results `26`); a
  long-lived system has more state lying around.
- **Wrappers around confined programs.** Works when the domain may re-execute its own
  entrypoint type (PostgreSQL). A shell wrapper needs the domain to run a shell. A
  build-time check with `sesearch` could warn; not implemented.
- **Fedora's per-package policy modules** (`policy.packageModules`): each confined
  service was run once, doing its main job (log §45), not every feature: cockpit's
  login and its bridge, fail2ban's other actions, flatpak installing anything, frr with
  a real routing set-up were not. Against nixos-26.11 (what CI also builds) they were
  not run here.
  Left out (log §45): tpm2-abrmd's, because nixpkgs starts `bin/tpm2-abrmd`, a
  makeWrapper script that runs `.tpm2-abrmd-wrapped`: the script gets
  `tabrmd_exec_t`, the program `bin_t`, so the daemon's domain would have to run a
  shell, which it may not (the build-time check says DENIED and fails the build).
  Labelling such a `.X-wrapped` program like its script would be a general rule of
  the store labelling, not written (a project decision). passt's (passt, pasta,
  passt-repair, pesto): nixpkgs installs `bin/pasta` as a symlink to `bin/passt`, as
  passt's Makefile does, so podman's pasta runs `passt_exec_t` and is not confined by
  `pasta.te` (Fedora's spec copies the binary for this reason); the module would
  confine only a `passt` started directly, which nothing here does or tests. Making
  nixpkgs copy it would be an override of one package (a project decision). swtpm's (file contexts filled in by its build), xrdp's (a few
  allow rules for `unconfined_service_t`, nothing confined), greetd's (only file
  contexts, its module source written by Fedora's spec), and those for software NixOS
  has no service for.
- **MariaDB without native AIO.** nixpkgs builds MariaDB (10.6 and later) with liburing
  and without libaio; Fedora builds it with libaio and without liburing. At start
  nixpkgs' MariaDB asks for an io_uring, which neither `mysql-selinux` nor
  selinux-policy grants `mysqld_t` (Fedora grants io_uring per domain, to bind, mpd,
  samba, sssd and a few others; there is no boolean for it). The denial is logged at
  each start, and InnoDB runs with `innodb_use_native_aio=OFF`: its I/O goes through its
  own threads, where Fedora's uses libaio. It works (VM test `enforcing`), but is not
  Fedora's I/O path. Making it Fedora's would take a rebuild of MariaDB with libaio (an
  override of one package) or a rule for `mysqld_t` of the module's own; neither is done
  (log §51).
- **MLS**.
- The Nix optimiser proposal is a sketch; it was not compiled.
- **aarch64 in CI**: CI boots only the `enforcing` test, under TCG (GitHub's arm runners
  have no `/dev/kvm`), weekly and before a release; it passes, but it is not a merge
  gate (not in `ci-result`); the desktop, container, image and other layout tests run on
  x86_64 only (log §55). aarch64 was also booted on an arm64 cloud machine by hand
  (log §29).

And a caveat on every "no denials" above: it means none during those tests. 25 services
were exercised, lightly, in a VM; 204 units were only checked at build time. Each time the test was made stricter it found
something (log §15, §17, §20).

## 9. Path to nixpkgs

1. Bump the SELinux userspace to 3.12. It brings `ro-store-root` and the configuration
   fallback directory, which allow a declarative base policy in the store *and*
   `semanage`/`setsebool -P`/`semodule -i` on a small mutable overlay, i.e. the normal
   admin workflow of other distributions.
2. Package Fedora's `selinux-policy` (two-stage, as here) next to `selinux-refpolicy`.
3. The labeller as a small compiled tool with two front ends: build-time manifest
   computation and the run-time applier. Take the `.links` hash from libstore.
4. The module: options as in `modules/selinux.nix`. Put the initrd units into
   `stage-2`/`initrd.nix` proper (label before the store is bind-mounted read-only) and
   label the wrapper directory before the wrappers are created (`restorecon`, as the
   module does; `rootcontext=` on the mount breaks a kernel without SELinux).
5. `nixos-rebuild`: start `switch-to-configuration` through `env` (one list element in
   `SWITCH_TO_CONFIGURATION_CMD_PREFIX` handling); the module's drop-in that labels the
   new closure first (two tiers, the default) is then no longer needed.
6. VM tests (`tests/lab.py` is the starting point). The existing
   `nixosTests.selinux` stays as the smoke test. Run the denial check across a reboot.
7. Per-service hooks (3.8) added to service modules as they are tested, starting with the
   ones found here (nscd, auditd, avahi, NetworkManager/resolvconf, cups, postfix, nginx,
   scripted networking).
8. A `nix` policy module owned by NixOS that confines the daemon (the builds are, in
   `nix_build_t`, 6).
9. Propose the optimiser change to Nix, Lix and Determinate Nix.
10. SELinux flags for coreutils (works around the bootstrap evaluation problem as
    nix-selinux does), procps, util-linux, shadow, dbus-broker.

An unconditional, tiny unit should also exist in *every* NixOS system that has ever had
SELinux enabled: when booted without SELinux, mark that a full relabel is due (Fedora's
`selinux-autorelabel-mark.service` touches `/.autorelabel`). Otherwise files created
while booted into a non-SELinux generation stay unlabelled when the user boots back.
This module has one (`selinux-autorelabel-mark`): it removes the record that the relabel
is done, which also works where `/` is read-only or a tmpfs.

## 10. Ideas recorded but not pursued

- **Image-based NixOS** (since done): feed the same manifest to the image writer. Done for an erofs
  store (`mkfs.erofs --file-contexts`, 3.13) and for the `/etc` overlay's image (xattrs in
  its composefs dump, 3.12): labels then cost nothing at boot, and hard links are
  irrelevant.
- **`defcontext=` for a separate `/nix` filesystem**: files without an xattr are then the
  default type and the first-boot bulk pass disappears.
- **Build-time policy checks**: the domain-chain part is implemented (3.11), and a flake
  check links the policy with neverallow checking on (Android checks neverallow rules
  at build time; Fedora does not: `expand-check = 0`): the module's own policy breaks
  none (Fedora's breaks 13 of base's, through container-selinux's module). Still an
  idea: list the named type transitions of the policy whose file name matches a path
  NixOS creates (kind 5 in section 4); the neverallow check as an option for a user's
  own rules.
- **`SELinuxContext=` generated for confined units**, so that a lost label fails closed
  with one tier too. Does not work as is: it applies to every `Exec*=` line of the unit,
  and NixOS units have `preStart` scripts.
- **A shield link in `.links`** to stop the optimiser re-linking a file: rejected, it
  breaks `nix-store --verify --check-contents`. (Canonical links are the legitimate form
  of the same idea: the entry is the file itself, under its true hash.)
- **Labelling with libselinux's own wildcard substitution** instead of the labeller's path
  translation: equivalent for the generic rule once 3.12 is packaged, and would let
  `matchpathcon` explain a label. Must stay a build-time aid.
- **From the comparison with other distributions (log §40)**, not done:
  - *A full relabel that keeps customizable types.* Fedora's autorelabel runs `fixfiles
    restore`, which leaves the types `customizable_types` names (`container_file_t`,
    `svirt_image_t`, `httpd_user_*`, ...) alone unless `/.autorelabel` holds `-F`; here
    every full pass forces (`tools/relabel.py`), so a recovery relabel resets a user's
    `chcon -t`. Kept so (a project decision, 2026-12-14): a relabel then repairs every
    label, also a wrong customizable one (podman's `:Z` on a home directory makes it all
    `container_file_t`, and Fedora's plain autorelabel leaves that); it resets the user,
    role and level too; and the labels stay those the build computes. podman labels its
    `:z`/`:Z` volumes again when a container starts. A label that is to stay is declared
    (`policy.extraFileContexts`); the README says so.
  - *`semanage user -m -R` (roles of SELinux users, `users.local`)*: nobody has asked.
  - *Disabling a policy module (`semodule -d`)*: modules use each other's types (pki
    tomcat's); worth it with a real need.
  - *setroubleshoot*: its advice (`setsebool -P`, `semanage`) does not apply here.
  - *restorecond*: its watch list names paths; `relabelAfterSetup` instead.
  - *pam_namespace* (polyinstantiated `/tmp`, in Fedora's login and sshd stacks): NixOS'
    PAM module has no support for it.
  - *The SELinux user's MLS range for a login* (`semanage login -r`): every mapping
    gets `s0`, which in the targeted policy restricts nothing (only container, sandbox
    and svirt types are MCS-constrained).
  - *udica, per-application modules, a Nix daemon domain written as Guix writes one*:
    own policy, which the project does not write (section 5).
