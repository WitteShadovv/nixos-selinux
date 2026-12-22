# Research log: SELinux on NixOS

Chronological record of what was looked at, tried, and learned. Newest entries at the bottom.
This is a lab notebook, written as the work went. Entries are marked **[verified]** when the
thing was observed directly (command output, source read, test run) and **[unverified]**
when it is recall, inference, or something a third party claims.

## Goal

- Find out how SELinux could be done properly on NixOS.
- Look at existing attempts (e.g. https://github.com/Naxdy/SENix); a lot is probably missing.
- Ideal: `enable = true` like on other distros, **reuse the policies/profiles that already
  exist** (refpolicy, Fedora), and if they need changes for NixOS, make those changes
  **automatically**.
- Write down what was tried and the ideas, so nothing is lost.

## Environment this research runs in

**[verified]** 2026-12-06:

- Host: NixOS 26.11 (Zokor), nixpkgs rev `dd3cfcafd3168dacca0c76edcb40f60247041ade`,
  kernel 6.18.66, Nix 2.35.6.
- 2 cores, 3.7 GiB RAM, 69 GiB free disk.
- No `/dev/kvm` (no vmx/svm flags) -> any VM test runs under QEMU TCG, i.e. slow.
- The research ran as an unprivileged user (`uid=1000`), not in `trusted-users`. Flakes enabled.
  Substituter: cache.nixos.org only.
- Running kernel config: `CONFIG_SECURITY_SELINUX=y`, `..._BOOTPARAM=y`, `..._DEVELOP=y`,
  `CONFIG_AUDIT=y`, `CONFIG_LSM="landlock,lockdown,yama,loadpin,safesetid,selinux,smack,tomoyo,apparmor,ipe,bpf"`.
  Booted with `lsm=landlock,yama,bpf`, so SELinux is compiled in but not active.
  => The stock NixOS kernel needs **no rebuild** for SELinux, only a kernel parameter.
- Network access to github.com and cache.nixos.org works.

## Log

### 1. First read of SENix (Naxdy/SENix @ 1f046a4, 2026-12-01)

**[verified]** by reading `README.md`, `AGENTS.md`, `nixos/default.nix`, `nixos/build.nix`,
`nixos/modules/{custom,targeted}/**`. Cloned to `prior-art/SENix`.

What it does:

- `security.selinux.enable`, policy built at Nix build time from refpolicy, exposed via
  `environment.etc."selinux/targeted"`. Default mode is **permissive**; README says the user
  is expected to go through `audit2allow` themselves before switching to enforcing.
- Labels are **not** stored on disk. A bespoke FUSE filesystem (`metafs`, Rust, not yet
  benchmarked per its README) is mounted over `/nix/store` from the initrd and
  keeps `security.selinux` xattrs in an in-memory map, with synthetic per-path inode numbers so
  that hard-linked store files can carry different labels.
  - Consequence 1: the whole store is relabelled **on every boot**.
  - Consequence 2: needs FUSE passthrough plus a kernel patch (`fuse-passthrough-fadvise`,
    upstream in 7.4) -> kernel rebuild on current NixOS.
  - Consequence 3: inotify does not work on FUSE, so `restorecond` cannot watch the store; a
    Nix `post-build-hook` relabels built paths instead (does not fire for substituted paths).
- refpolicy is **transcribed into NixOS module options** by a tool (`sepol2nix`), 444 generated
  files under `nixos/modules/base`. NixOS adaptations are **hand-written** per module under
  `nixos/modules/targeted` (~1.9k lines). File contexts are written per concrete store path
  (`@systemd@/lib/systemd/systemd-logind` -> expanded to the escaped store path), so the policy
  derivation depends on the system closure, which creates eval cycles they break with an
  `exclusions` option and a placeholder-hash hack for the policy's own path.
- Policy is loaded in the initrd by a custom `selinux-init` unit; PID1 only becomes `init_t`
  after switch-root.
- Rebuilds systemd/pam/openssh/... with SELinux via an overlay.

What its hand-written modules reveal about NixOS-vs-FHS friction (each is a thing a generic
solution has to handle *systematically*):

| Friction | Where SENix handles it by hand |
|---|---|
| File contexts assume `/usr/bin/x`; NixOS has `/nix/store/<hash>-pkg/bin/x` | every `fileContext.rules` block, one per module |
| `/nix/store` is mounted `nosuid` -> exec transitions need `process2 nosuid_transition` | `corecommands.nix`, `authlogin.nix`, `init.nix`, `systemd.nix` |
| `/etc/*` are symlinks into the store -> domains need `lnk_file read` on types upstream never expected to be symlinks | `selinuxutil.nix`, `init.nix` |
| NixOS-only paths: `/run/current-system`, `/run/booted-system`, `/run/wrappers`, `/nix/var`, `/lib64` | `kernel/files.nix` |
| Files created by activation before the policy is loaded end up mislabelled | `kernel/files.nix` comments, `logging.nix` |
| Single-file store paths (`/nix/store/<hash>-foo.conf`) match no FHS rule | `kernel/files.nix` (`/nix/store/[^/]+` -> `usr_t`) |
| tmpfiles manages far more of the tree on NixOS | `systemd_tmpfiles_manage_all` boolean |

Gap versus the stated goal: nothing is automatic. The path translation, the nosuid grants and
the symlink grants are all per-module manual work, and the default is permissive (an
enforcing test exists for a small system, `tests/selinux-enforce`).

### 2. What nixpkgs already has (rev dd3cfca)

**[verified]** by reading the nixpkgs source in the store and `nix build --dry-run`:

- Userspace at 3.11: `libselinux`, `libsepol`, `libsemanage`, `policycoreutils`, `checkpolicy`,
  `semodule-utils`, `selinux-python`, `selinux-sandbox`, `setools` 4.7.1, and
  `selinux-refpolicy` 2.20250923 (built with `DISTRO=nixos SYSTEMD=y UBAC=y`). Grouped as
  `selinuxPackages`.
- `security.lsm` NixOS option exists (builds the `lsm=` kernel parameter).
- **No** `security.selinux` NixOS module, no NixOS test mentioning SELinux.
- Optional SELinux build flags, all default off: `systemd` (`withSelinux`), `linux-pam`
  (`withSelinux`), `openssh` (`withSelinux`), `coreutils` (`selinuxSupport`).
  `dbus` hardcodes `-Dselinux=disabled`. `util-linux`, `shadow`, `sudo`, `procps`,
  `dbus-broker`, `cronie`, `polkit` have no flag at all.
- Binary cache: `systemd.override { withSelinux = true; }`
  (`/nix/store/04w6wjlp...-systemd-262.2`, references `libselinux-3.11`) **is in
  cache.nixos.org**, signed. So is SELinux-enabled openssh and all the userspace tools.
  `linux-pam.override { withSelinux = true; }` needs one local build.
  `coreutils.override { selinuxSupport = true; }` fails to evaluate
  (`called with unexpected argument 'nativeBuildInputs'`, a bootstrap `fetchurlBoot` issue).

### 3. Primary-source checks (systemd, libselinux, Nix, NixOS boot)

All **[verified]** by reading the exact sources nixpkgs dd3cfca builds from
(`nix build nixpkgs#<pkg>.src`), unless marked otherwise.

**NixOS 26.11 boot order** (`nixos/modules/system/boot/stage-2-init.sh`, `systemd/initrd.nix`):

- The scripted initrd is gone ("Scripted initrd has been removed"); stage 1 is always systemd.
- `initrd-nixos-activation.service` runs `chroot /sysroot $closure/prepare-root`, which
  (a) bind-mounts `/nix/store` with `boot.nixStoreMountOpts` (default
  `x-initrd.mount ro nodev nosuid`), (b) runs the activation script, (c) creates
  `/run/booted-system`. Only then `systemctl switch-root`.
- => Everything activation creates (`/etc` links, `/etc/passwd`, `/run/current-system`,
  `/run/wrappers`) exists **before** any policy is loaded, i.e. is born unlabelled.
- There is also an opt-in bashless `system.nixos-init` (requires `system.etc.overlay` and
  userborn/sysusers). Not the default; noted as a second integration target.

**systemd 262.2** (`src/core/selinux-setup.c`, `src/shared/mount-setup.c`):

- In the initrd, policy load is skipped unless `/etc/selinux` exists there.
- On the real root PID1 calls `selinux_init_load_policy()`, then computes its own context via
  `mac_selinux_get_create_label_from_exe(SYSTEMD_BINARY_PATH)` and `setcon_raw()`s into it.
  `SYSTEMD_BINARY_PATH` is a store path on NixOS, so **the label on the systemd binary in
  the store decides whether PID1 becomes `init_t`**. Labels must be on disk before stage 2.
- After a policy load it relabels `/dev`, `/dev/shm`, `/run` and every path listed in
  `/run/systemd/relabel-extra.d/*.relabel`. That is the hook for fixing up what
  activation created pre-policy (e.g. `/etc`).

**libselinux 3.11** (`src/label_file.c`):

- Lookup: specs live in a tree keyed by leading path components (depth 3). In the deepest
  node a *literal* spec wins outright; otherwise regex specs are tried last-in-file-first,
  walking up to parents, and the regex that is **latest in file order** wins.
- `file_contexts.subs` / `.subs_dist`: literal prefix aliasing, linear scan, later lines
  win; local subs are applied first, then dist subs to the result (max. one of each).
- Consequence: rewriting upstream regexes to `/nix/store/[^/]+/...` would put thousands of
  regexes into a single tree node (slow bulk relabel) and turns upstream literal specs
  (absolute precedence) into ordinary regexes. **Translating the path and looking it up in
  the unmodified upstream `file_contexts` keeps upstream precedence exactly.**

**Upstream is growing the exact primitive we need.** Fedora's current
`config/file_contexts.subs_dist` uses wildcard sources such as `/etc/extensions/* /`, and
SELinuxProject/selinux commit `3340da2` ("libselinux: allow a '*' wildcard in
file_contexts.subs_dist/.subs", Stephen Smalley, 2026-09-03) implements them: a `*` matches
exactly one path component; a trailing `*` only applies when something follows it.
Not in 3.11 (checked the source); patch saved, 254 lines. With it,

    /nix/store/*      /usr
    /nix/store/*/etc  /etc

in `file_contexts.subs` would make `restorecon`, `setfiles`, `matchpathcon`, systemd etc. all
treat `/nix/store/<hash>-openssh/bin/sshd` as `/usr/bin/sshd`. (Must be the *local* subs
file so that Fedora's dist subs such as `/usr/sbin -> /usr/bin` still apply afterwards.)

**Nix 2.35.6** (`src/libstore/posix-fs-canonicalise.cc`, `local-settings.hh`,
`linux-derivation-builder.cc`, `optimise-store.cc`):

- Registration strips all xattrs from store paths *except* `ignored-acls`, default
  `security.selinux system.nfs4_acl security.csm`. On-disk SELinux labels survive Nix.
- Builders are seccomp-denied every `*xattr` syscall (ENOTSUP): a build cannot label its
  own output.
- The optimiser hard-links identical regular files with no regard to labels. One inode =
  one label, so hard links are the real hazard for any path-dependent labelling.

**Policy sources** (refpolicy 2.20250923; fedora-selinux/selinux-policy 2f55041 = rawhide, v45.27 + 9 commits; the tree's VERSION file is stale and says 41.34):

- Neither mentions Nix/NixOS. `DISTRO=nixos` in the nixpkgs refpolicy package is a no-op.
- Generic services: Fedora `init_t` --exec `bin_t`--> `unconfined_service_t`
  (`unconfined_server_domtrans(init_t)`); refpolicy --> `initrc_t`
  (`corecmd_bin_domtrans(init_t, initrc_t)`). Either way **the executable must be `bin_t`**.
- Fedora grants *every* domain read access to `base_ro_file_type`
  (`etc_t usr_t bin_t shell_exec_t lib_t textrel_shlib_t src_t boot_t ...`) plus search and
  symlink-read on `base_file_type` (`var_run_t root_t var_t ...`). refpolicy's `domain`
  only gets shared-library access. Fedora's base rules already match "the store is public,
  read-only content"; refpolicy would need equivalent rules added.
- Fedora >= 42 merged `/usr/sbin` into `/usr/bin` (all fc entries say `/usr/bin/x`, with
  `/usr/sbin /usr/bin` in subs_dist). Nix packages are also effectively sbin-merged.
  refpolicy still has many `/usr/sbin/x` entries, so it needs the same conversion
  applied automatically.
- Fedora's Makefile does `CHECKMODULE += -M` without `override`, so tool paths must be passed
  via the environment (make command-line assignments silently drop `-M`). Found by failing.

### 4. Design ideas so far (not yet tested)

1. **A store path is a little `/usr`.** `P/bin/x` is looked up as `/usr/bin/x`, `P/etc/y` as
   `/etc/y`, using unmodified upstream `file_contexts`. Zero per-package policy work, and any
   third-party module with ordinary FHS paths in its `.fc` just works.
2. **NixOS already knows the FHS name of the non-FHS-shaped paths**:
   `environment.etc."ssh/sshd_config".source` *is* `/etc/ssh/sshd_config`;
   `systemd.units."sshd.service".unit` *is* `/usr/lib/systemd/system/sshd.service`.
   Generate those equivalences from the module system instead of hand-writing them.
3. **Compute labels at build time, apply at activation/boot.** The closure is known when the
   system is built, so a derivation can emit a manifest of the (few) files needing a
   non-default label. Applying it is O(manifest), idempotent, and works before the policy is
   loaded (plain `lsetxattr`), so it can run from the initrd and covers rollback.
4. **Keep the policy derivation independent of the closure** (unlike SENix, whose policy
   embeds concrete store paths and must be rebuilt for any package bump).
5. **Uniform default type for generic store content** vs. faithful `bin_t`/`lib_t`/`usr_t`:
   a single default (e.g. `bin_t`) is hard-link-safe, is inherited automatically by every
   new store path the moment Nix creates it, and makes generic services transition
   correctly even for single-file `writeShellScript` paths. To be decided with data.
6. `nosuid` on the store blocks/skips domain transitions unless `process2 nosuid_transition`
   is allowed. Either drop `nosuid` under SELinux or add the permission mechanically for
   every existing `process transition` rule.

### 5. Experiment 01: build Fedora's targeted policy, unmodified, with the nixpkgs toolchain

Script: `experiments/01-build-fedora-policy-by-hand.sh`. **[verified]** it produces
`policy.35` (3.8 MB), `file_contexts` (409 KB, 6.6k specs) and the module store.

- Compiling base + ~450 modules: **~50 s** on this 2-core box. Linking (`semodule`): **17 s**.
  So policy iteration is cheap; my fear that it would take many minutes was wrong.
- Pitfalls found by failing, each now handled in the script:
  1. tool paths via environment, not make arguments (drops `-M` otherwise);
  2. Fedora's policy is **not self-contained**: base calls `container_spc_stream_connect()`
     from `containers/container-selinux` (Fedora's spec untars it as `Source4`);
  3. libsemanage needs `[setfiles]`, `[sefcontext_compile]`, `[load_policy]` sections
     pointing at store paths (defaults are `/sbin/...`);
  4. `semodule` wants to chown -> run under `fakeroot`;
  5. `Error obtaining file context handle` during linking is benign: libsemanage tries to
     open the *build host's* file contexts to relabel its own output
     (`semanage_store.c` -> `selinux_restorecon_default_handle()`).
  6. Fedora's spec installs `config/file_contexts.subs_dist` by hand; `make load` does not.

### 6. Experiment 02: label a real NixOS closure by path translation

Tool: `prototype/tools/compute-labels.py` (ctypes into the real `libselinux.so.1`, so the
answers come from the same code `restorecon` uses). Input: the closure of
`nixosConfigurations.baseline` (506 store paths, 1.23 GB, 138,412 entries; sshd, nginx,
chrony, cron, sudo) and Fedora's **unmodified** `file_contexts`. **[verified]**

- Runtime: **3.1 s** for all 138k entries (Python; 131k distinct lookups).
- Result: 123 distinct types assigned with zero manual work, including every entrypoint
  that matters: `sshd_exec_t` (openssh/bin/sshd), `httpd_exec_t` (nginx), `chronyd_exec_t`,
  `crond_exec_t`, `dbusd_exec_t` (dbus-broker, dbus-daemon), `passwd_exec_t`, `su_exec_t`,
  `sudo_exec_t`, `chkpwd_exec_t` (unix_chkpwd), `login_exec_t`, `getty_exec_t`,
  `mount_exec_t`, `kmod_exec_t`, `syslogd_exec_t` (systemd-journald),
  `systemd_logind_exec_t`, `init_exec_t` (systemd), `shell_exec_t` (bash), kernel modules
  as `modules_object_t`, ~40 systemd helper/generator types.
  This is what SENix transcribes by hand, module by module.
- `chkpwd_exec_t` etc. only match because Fedora >= 42 is sbin-merged like Nix packages.
- Distribution (faithful): `usr_t` 109.5k, `lib_t` 10.0k, `modules_object_t` 8.6k,
  `locale_t` 5.3k, `bin_t` 3.3k, `man_t` 0.9k, `etc_t` 0.3k, everything else < 100 each.
- Uniform mode (collapse `bin_t lib_t usr_t etc_t` into one default): 89% of entries are
  default; 15.2k non-default, of which 14.8k are kernel modules/locale/man (compressible
  to a handful of subtree rules). The genuinely special set is a few hundred files.

Things the plain "P = /usr" translation does *not* get right (expected, need the
NixOS-knows-the-FHS-name equivalences):

- NixOS unit files `/nix/store/<h>-unit-foo.service/foo.service` -> `usr_t`, should be the
  unit type of `/usr/lib/systemd/system/foo.service`.
- `<toplevel>/init` is a **copy** of the systemd binary
  (`cp "$systemd/lib/systemd/systemd" $out/init`, `top-level.nix`) -> must be `init_exec_t`.
- single-file store paths (92 in this closure, 2 executable) have no FHS shape at all.

Wrappers (`X` -> `.X-wrapped`): only 12 in this closure and only one (`mandb`) wraps a
confined program. But **[verified in Fedora's source]** there is a subtler trap:
`type_transition initrc_domain <exec_t>:process <domain>` exists only for `initrc_domain`
(= `init_t`, `initrc_t`, ...). A `bin_t` script started by systemd runs as
`unconfined_service_t`, which is *not* in that attribute, so a NixOS
`unit-script-foo-start` or shell wrapper would silently leave the daemon it execs
unconfined. Labelling such scripts `initrc_exec_t` ("init script", which is what they are)
sends them through `initrc_t`, which does transition onward. NixOS can enumerate them
(`systemd.services.*.jobScripts`, `Exec*=` lines).

Hard-link conflicts, measured by grouping the closure's 84,135 regular files by content
(what a fully optimised store would link):

| mode | distinct contents | contents wanting >1 type |
|---|---|---|
| faithful | 81,873 | 68 (64x `lib_t` vs `usr_t`, plus `init_exec_t` vs `usr_t` = the init copy) |
| uniform  | 81,873 | 4 |

So conflicts are rare here even in faithful mode (0.08%), but they are real, they would
grow with desktop closures, and in faithful mode `restorecon` would flip-flop them.

### 7. The prior-art survey came back and changed the picture

Raw report: `notes/prior-art-nix-raw.md` (subagent; its own claims are marked
VERIFIED/UNVERIFIED there). What follows is what **I re-checked myself**:

- **[verified]** nixpkgs *master* has `nixos/tests/selinux/default.nix` (maintainer
  tomfitzhenry): 83-line custom policy, empty `file_contexts`, unlabelled store, confinement
  only via `SELinuxContext=`; policy is put into the initrd so systemd loads it in stage 1.
  It uses `systemd.override { withSelinux = true; }` and the same for openssh, which is why
  both are in the binary cache. Mechanism test only; no policy reuse.
- **[verified]** SELinux userspace **3.12** (tag `v3.12`, 2026-12-02; nixpkgs has 3.11):
  - wildcard `*` in `file_contexts.subs` (the commit from section 3);
  - `SELINUXFALLBACKDIRS "/usr/lib/selinux/"`: config, policy and contexts are looked up
    under `/etc/selinux` first, then a build-time-configurable fallback directory;
  - libsemanage `ro-store-root`: extra **read-only module store roots**, with a local
    `store-root` on top (a local module shadows a vendor one; `semodule -r` on a vendor
    module is refused, `-d` disables it);
  - `setfiles -j`: skip files with multiple hard links.
  The last three are built for immutable systems. For NixOS they would allow "declarative
  base policy in the Nix store + the normal admin tools (`semanage`, `setsebool -P`,
  `semodule -i`) on a small mutable overlay".
- **[verified by reading its docs and policy]** `alisonjenkins/nix-selinux` (single commit,
  2026-11-30; README: "prototype, proven in VM tests only ... not been tried on a real
  machine") is the closest existing design to what I was converging on:
  - real xattrs set from outside Nix; per-store-path marker xattr `trusted.nixos-selinux`;
  - **generic types by regex, privileged types only by exact hashed path** (answers the
    RFC 41 objection that pattern-assigned entrypoint labels can be forged by anyone who can
    build a store path with the right layout);
  - FHS lookup of refpolicy's own file contexts (`selabel_lookup -k /usr/<rel>`), but only
    for executables of an explicit package list (`fhsLabelledPackages`: systemd and dbus by
    default, "128 programs");
  - everything else runs in `initrc_t`, **made unconfined**; "confinement is opt-in per
    service". Even `login` and `sshd` run there unless opted in, so `initrc_t` is also
    exempted from SELinux user/role-change constraints;
  - 504 lines of hand-written `nixos.te` for refpolicy: blanket
    `allow domain domain:process2 nosuid_transition`, every domain reads
    `nix_store_t`/`etc_t`/`usr_t` and several symlink types, plus many systemd rules
    refpolicy lacks ("behaviour of systemd releases newer than the policy");
  - exact rules are appended to the policy's `file_contexts`, so the policy derivation
    depends on the closure;
  - policy loaded in the initrd by its own tool before activation;
  - hard links: mitigated reactively (re-apply exact rules, a systemd path unit watching
    every exact-rule file, `SELinuxContext=` pinning so a lost label fails closed).

**Consequence for this research.** The mechanics (on-disk xattrs, exact paths, initrd
labelling) are no longer the open question; two independent people got there. What nobody
has is the goal of this research: *enable it and get the upstream confinement of
ordinary daemons, with adaptations derived automatically*. Every existing project either
hand-ports policy per module (SENix), or confines opt-in on top of an unconfined default
(nix-selinux, nixpkgs test). The hypothesis worth testing is therefore:

> Fedora's policy (not refpolicy) + FHS lookup for the **whole** closure + the equivalences
> the module system already knows = upstream confinement for free, with only a small,
> generic NixOS module.

Fedora rather than refpolicy because (a) its `domain` base rules already treat
`usr_t/bin_t/lib_t/etc_t` as readable by everyone, (b) it is sbin-merged like Nix
packages, (c) it tracks current systemd.

**The forgery objection applied to my own ideas:**

- A build-time manifest of exact paths, computed from the administrator's system closure,
  is not forgeable. Good.
- The wildcard substitution `/nix/store/* /usr` used at *run time* (e.g. `restorecon -R`
  on arbitrary store paths) **is** forgeable: any `…/bin/passwd` would become
  `passwd_exec_t`. So that mechanism is only acceptable for build-time lookups over trusted
  paths, never as a blanket runtime rule. I had been leaning toward it; corrected.
- Open hardening idea: two-tier trust. Paths in an activated system closure get system
  types; everything else Nix creates gets an "untrusted store content" type that confined
  daemons may read but not execute.

### 8. Hard links, properly (read from the Nix source)

**[verified]** `optimise-store.cc`, `local-store.cc`, `gc.cc` in Nix 2.35.6:

- No size threshold: **all empty files in an optimised store are one inode** (per exec bit).
- A file is skipped only if `st_nlink > 1` and its inode is already in `.links`
  (`loadInodeHash()` takes every entry of `.links`, whatever its name).
- Otherwise it is replaced by a hard link to `.links/<hash>`; its own xattrs are gone.
- `nix-store --verify --check-contents` requires every `.links` entry to be *named* by its
  content hash.

Consequences:

1. Setting a special label on a shared inode leaks it to every other path with that content.
   Harmless for a real program (identical bytes are the same program). Harmful for trivial
   content: an empty `file_contexts.local` labelled `file_context_t` would relabel every
   empty file in the store.
2. Giving the special file a private inode avoids the leak, but the next full
   `nix-store --optimise` links it back to the generic inode and the label is lost.
   (`auto-optimise-store` alone only touches newly added paths, so it does not undo it.)
3. Idea tried and **rejected**: add a second `.links` entry pointing at the private inode so
   the optimiser considers it "already linked". It would work against the optimiser but
   `--verify --check-contents` reports such an entry as "link was modified" and `--repair`
   deletes it.
4. The structural fix is in Nix: do not hard-link two files whose `security.selinux`
   differs (about ten lines in `optimisePath_`; Nix already special-cases that xattr in
   `ignored-acls`). Proposal to write up; not built or tested here.
5. Until then: put *entrypoint* types on the shared inode (robust against the optimiser, no
   harmful leak), and do not use restrictive *data* types for store content at all, since
   the store is public anyway. Unit-file types are the awkward middle case.

### 9. Experiment 03: boot it (QEMU without KVM, ext4 root with the store on it)

Harness: `prototype/flake.nix` (`labs.*`), `prototype/tests/lab.py`,
`experiments/lab/{start-lab.sh,vmrun,avc-summary.py}`. The VM's root is an ext4 image
built by `nixos/lib/make-ext4-fs.nix` (no VM needed to build it), so the store is on an
ordinary writable filesystem and nothing is labelled before first boot. Boot to
multi-user takes 55-75 s even under TCG, so iteration is cheap.

**Run 1 (v0, labels applied by hand because of a bug of mine).** **[verified]**

- Stock NixOS kernel + `lsm=selinux,...` initialises SELinux; the real root's systemd
  (`+SELINUX`) loads Fedora's policy from `/etc/selinux` ("Successfully loaded SELinux
  policy"). With an unlabelled store PID 1 stays `kernel_t`, as predicted from the source.
- After applying the build-time manifest and running stock `setfiles` on the rest, and
  rebooting: **PID 1 `init_t`; sshd `sshd_t`, nginx `httpd_t`, chronyd `chronyd_t`, cron
  `crond_t`, dbus-broker `system_dbusd_t`, journald `syslogd_t`, logind
  `systemd_logind_t`, udev `udev_t`, dhcpcd `dhcpc_t`, getty `getty_t`, auditd `auditd_t`,
  systemd-oomd `systemd_oomd_t`.** No per-package policy work of any kind.
- Stock `setfiles` with the unmodified contexts labels the mutable tree correctly:
  `/etc/shadow` `shadow_t`, `/etc/passwd` `passwd_file_t`, host keys `sshd_key_t`,
  `/root` `admin_home_t`, `/home/alice` `user_home_dir_t`, `/etc/machine-id` `machineid_t`.
- Permissive denials for a whole boot: **42, in 24 rules**
  (`experiments/results/01-*`). They are not per-package noise; they fall into causes:

| # | Cause | Example denial | Systematic fix |
|---|---|---|---|
| 1 | uniform labelling makes shared libraries `bin_t` | `systemd_logind_t bin_t:file { execute map }` | one rule: every domain may map the store type (upstream already says so for `lib_t`) |
| 2 | NixOS runs `nsncd` as its nscd, so it is `unconfined_service_t` and every NSS client is denied | `sshd_t unconfined_service_t:unix_stream_socket connectto` | one equivalence: `nsncd` *is* `/usr/bin/nscd` |
| 3 | `NoNewPrivileges=` in NixOS units | `init_t chronyd_t:process2 nnp_transition` | one rule |
| 4 | `/etc/x` is a symlink carrying the specific type of `x` | `syslogd_t selinux_config_t:lnk_file read` | one line in `file_contexts.local` |
| 5 | data types in the store restrict readers for no benefit | `dhcpc_hook_t dhcp_etc_t:file read` | uniform mode keeps only functional types |
| 6 | NixOS-only paths | `init_t var_lib_t:sock_file create` (nix-daemon socket) | NixOS file contexts |
| 7 | upstream units live in `$systemd/example/systemd/system` | `systemd_logind_t bin_t:service start` | one equivalence |
| 8 | tmpfs mounted below `/run` after policy load is `tmpfs_t` | `sshd_t tmpfs_t:file execute` (`/run/wrappers/.../unix_chkpwd`) | label the mount root (`rootcontext=`) |
| 9 | no `pam_selinux` | `systemd --user` runs as `init_t` | PAM wiring as on Fedora |
| 10 | genuinely different behaviour of a NixOS service | dhcpcd hook, auditd `LogsDirectory=`, tmpfiles immutable flag | a few lines contributed by that NixOS module |

Other things observed in run 1:

- A store path built through the daemon (as root and as an unprivileged user) is **born
  `bin_t`**, inherited from `/nix/store`. No relabel hook needed for the default label.
- nix-daemon and builders run in `unconfined_service_t`, i.e. what Fedora does with any
  service it has no policy for.
- With a policy loaded, reading `security.selinux` of a never-labelled file returns a
  synthesized `...:unlabeled_t` instead of ENODATA. The applier must treat both as
  "not labelled yet" (bug found and fixed).
- The initrd unit must test `-L`, not `-x`, on `$closure/selinux/apply-labels`: it is a
  symlink with an absolute target that only resolves inside the chroot (bug found, fixed).

**Run 2 (v1: causes 1-9 fixed generically; the system labels itself).** **[verified]**

- First boot, unattended: initrd unit labels 547 store paths (39,157 default + 8,098
  special) in 17 s (Python, under TCG), one-off `setfiles` of the rest 0.3 s, policy load
  1.6 s, systemd relabels `/run` "and additional files". Multi-user after ~75 s.
- `nsncd` now `nscd_t`. SSH logins are `unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023`
  (identical to Fedora); `systemd --user` runs in the user's domain.
- Denials for the boot: **9, in 6 rules.** Denials added by ssh logins, user sessions, su,
  sudo, ping, an nginx request, a user's `nix-build`, crontab + cron run, service
  restarts/reloads: **2, both repeats** (`experiments/results/02-*`).
- All six remaining rules are cause 10 or NNP-below-a-unit. Three of them have source
  `dhcpc_hook_t`, which **Fedora's own policy declares permissive**
  (`sysnetwork.te:319`), so they are not enforced on Fedora either.
- The manifest shrank to 8,099 entries: 7,294 kernel modules, ~800 unit files and
  entrypoints. 29 upstream data types fold into the default. Content-level hard-link
  conflicts in this closure: 1.
- Which types are "functional" is read off the policy: members of `entry_type` and
  `systemd_unit_file_type`, minus `base_ro_file_type` (Fedora's own "every domain may read
  this" set). No hand-kept list.
- Verified with the real libselinux before relying on it: one `file_contexts.local` line
  (`/etc/.* -l etc_t`) makes every symlink under `/etc` generic while regular files keep
  `shadow_t`, `selinux_config_t`, ...; upstream literal specs still win.
- Wrong assumption corrected: I expected `relabel-extra.d` to fix `/run/wrappers`. In
  26.11 that tmpfs is a systemd mount unit filled by `suid-sgid-wrappers.service` *after*
  policy load, so its root is born `tmpfs_t`. `relabel-extra.d` does work for the mounts
  activation creates in the initrd (`/run/keys` came out `var_run_t`).

### 10. Experiment 04: enforcing

**Run 3 (v2 = v1 + NNP for all allowed transitions, tmpfiles `linux_immutable`, init may
create the audit log directory, wrapper-directory root labelled before it is filled).**
Configuration: `labs.fedora-enforcing`. **[verified]**, evidence in
`experiments/results/03-*`.

NixOS 26.11 with **unmodified Fedora targeted policy (rawhide 2f55041, v45.27+9) in enforcing mode**:

- First boot (unattended, includes labelling everything): multi-user after 70 s under TCG.
  `getenforce` = Enforcing, PID 1 `init_t`, `systemctl is-system-running` = `running`,
  0 failed units. sshd, nginx, chronyd, cron, dbus-broker, journald, logind, udevd,
  dhcpcd, nsncd, auditd, systemd-oomd each active in its Fedora domain.
- Audit log for the boot: 6 denials in 3 rules, all from `dhcpc_hook_t`, the domain
  Fedora itself ships permissive.
- Functional checks under enforcement, all passing with **no additional denials**:
  - SSH login as a user and as root -> `unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023`;
  - `systemd --user` in the user's domain; session registered with logind;
  - `sudo` with password (PAM -> setuid `unix_chkpwd` wrapper -> `chkpwd_t`);
  - `su - alice`;
  - user changes own password: the real `passwd` runs in `passwd_t` (observed on the live
    process) after the setuid wrapper execs it across the `ro,nosuid,nodev` store mount;
    `/etc/shadow` is rewritten and still `shadow_t`;
  - a new `~/.ssh/authorized_keys` is born `ssh_home_t` (upstream named transitions work);
  - nginx serves a request; ping;
  - unprivileged `nix-build` through the daemon; output born `bin_t`;
  - `nix-store --verify --check-contents` passes on the labelled store;
  - user crontab installed and executed by cron;
  - restart of nginx, sshd, chronyd, cron, nscd, dbus-broker; nginx reload.
- Second boot (steady state): the applier checks 550 store paths and 8,100 special labels
  and writes nothing, **2.2 s** under TCG in Python; boot 51 s; same clean state.

Not yet tested at this point: switching generations, rollback, GC/optimise interplay,
confined users, a console login, any service beyond this set, refpolicy, and whether
`dontaudit` rules hide breakage (nothing failed functionally, but I have not looked with
dontaudit disabled). Cosmetic gap: `id -Z`/`ls -Z` do not work because nixpkgs' coreutils
is built without SELinux support.

### 11. Experiment 05: switch, rollback, a confined user (all under enforcement)

Setup: generation 2 is a NixOS `specialisation` of the enforcing lab that adds PostgreSQL,
one package and a policy boolean, so both generations are in one image. **[verified]**

- Before the switch: generation 2's store paths are plain `bin_t` (born that way / bulk
  default); its manifest already says `postgres`, `pg_ctl` -> `postgresql_exec_t` and the
  unit -> `postgresql_unit_file_t`, derived from Fedora's contexts with no input.
- `switch-to-configuration test` to generation 2: new policy loaded, applier sets 10
  labels and resets 3 stale ones in **0.8 s**, PostgreSQL starts **in `postgresql_t`**,
  answers SQL, its `StateDirectory` is created `postgresql_db_t`. 0 denials, 0 failed units.
- Back to generation 1: PostgreSQL stopped, its binary back to `bin_t` (10 stale labels
  reset, 3 restored), old policy loaded, still 0 denials.
- **Bug found:** the boolean changed in generation 2 stayed `off` after the switch. The
  policy file is right (`seinfo` shows `true`); the kernel preserves running boolean
  values across a policy reload. A declarative switch must set them explicitly. Fixed by
  shipping the linked policy's full boolean list and running `setsebool` with it.
- **Wrapper observed in the wild:** NixOS starts
  `postgresql-and-plugins/bin/postgres`, a compiled `makeBinaryWrapper` that got
  `postgresql_exec_t` from its FHS name and execs the real binary (same type). Works
  because Fedora has `can_exec(postgresql_t, postgresql_exec_t)`. A domain without that
  rule would fail here; whether it has it is checkable at build time with `sesearch`.
- Confined user: `bob` mapped to `user_u` (new `security.selinux.logins` option) logs in
  as `user_u:user_r:user_t:s0`, can list the store, run store programs, use his home;
  `sudo`, `/etc/shadow`, `dmesg` are denied; his `systemd --user` is `user_t`.
  Not working for him: the Nix daemon socket (`user_t var_run_t:sock_file write`).
  Giving confined users access to Nix needs a NixOS-owned policy module with a real
  `nix_daemon_t`; no upstream policy has one.

### 12. Experiment 06: is anything hidden, and were my choices right? (comparisons)

All **[verified]**; raw logs in `experiments/results/04-*`, `05-*`, `06-*`.

**(a) Enforcing with `dontaudit` rules removed** (`semodule -D` at link time, as a
specialisation; switched to live, then restarted nginx, sshd, chronyd, cron, nscd, dhcpcd,
logind, journald, udevd, dbus-broker and did ssh login + sudo + password change):
56 denials, 12 rules. All of the kind every Fedora system hides: `noatsecure rlimitinh
siginh` on transitions, `capability net_admin` probes, PAM reading `shadow_t` before
falling back to the helper, journald writing `memory.pressure`. **Nothing store-related
or NixOS-specific is being hidden by dontaudit rules.**

**(b) Reference Policy under the identical mechanism** (same labeller, same equivalences,
same NixOS module plus the one rule refpolicy obviously needs, "every domain may read the
store type"; permissive):

| policy | boots, daemons in their domains | boot denials | distinct rules |
|---|---|---|---|
| Fedora rawhide 2f55041 (v1) | yes | 9 | 6 |
| refpolicy 2.20250923 | yes (systemd-oomd stays `init_t`: no domain for it) | **383** | **34** |

The refpolicy rules are, almost one for one, what SENix and nix-selinux each fixed by
hand: journald/logind `memory.pressure` (`cgroup_t`), logind's `io.systemd.Login` socket,
`systemd-machine-id-setup` on pidfs/nsfs + `getcap`, credential directories (`tmpfs_t`),
udev's inherited kernel socket and memfd, journald creating `/var/log`, tmpfiles managing
other domains' state, `nscd_t getsched`, `initrc_t execmem`, `etc_t` symlinks. They are
"refpolicy trails current systemd" and "no broad base rules", not store problems.
=> The mechanism is policy-agnostic, and **Fedora's policy is the right default upstream.**

**(c) Faithful vs. uniform store labelling** (Fedora, permissive):

| | uniform (default `bin_t`) | faithful (default `usr_t`) |
|---|---|---|
| boot denials (rules) | 9 (6) at v1; 6 (3) at v2 | 7 (3) |
| extra allow rules needed | 2 (`map`/`execute` and `watch` on the store type) | 0 |
| manifest entries | 8,100 | 35,166 |
| content-level hard-link conflicts | 1 | 52 |
| empty files wanting a non-default type | 0 | 66 |
| what a newly built store path is born as | correct (`bin_t`) | `usr_t`, so its programs are not `bin_t` until relabelled |

Both work. Uniform is the robust default; faithful is a legitimate option for people who
want upstream's exact types and do not optimise the store.

**(d) A full `nix-store --optimise` on the labelled store** (8,741 files linked):
no special label lost (applier dry run: nothing to do); 183 paths gained a special label
they did not ask for, all benign (byte-identical unit files in the second systemd build,
`init` copies of other generations). No special label is wanted on an empty file in this
closure. Guard added to the applier anyway: never put a special label on an empty file.

**(e) Boolean handling** re-verified after the fix: off at boot, on after switching to the
generation that declares it, off again after rolling back.

### 13. Experiment 07: does it generalise? A broader, server-like system

To check that the results are not an artefact of twelve daemons: `labs.fedora-broad-permissive`
adds NetworkManager, the firewall, avahi, unbound, postfix, CUPS, fail2ban, PostgreSQL,
redis, memcached, rsyslog, atd and smartd (804 store paths, 69.6k entries). **[verified]**,
`experiments/results/07-*`.

- First boot labels 59,939 default + 8,349 special entries in 27 s under TCG.
- With no per-service work the new daemons land in Fedora's domains: `avahi_t`,
  `cupsd_t` (cupsd and cups-browsed), `memcached_t`, `named_t` (unbound),
  `NetworkManager_t`, `postfix_master_t` / `postfix_pickup_t` / `postfix_qmgr_t` (the
  master's children transition correctly), `postgresql_t`, `redis_t`, `syslogd_t` (rsyslog).
- Denials for the whole boot: **51, in 8 rules.** Seven of the eight have one new cause:

| # | Cause | Denial | Generic fix |
|---|---|---|---|
| 11 | NixOS keeps a service's mutable state in a different directory than upstream | `postfix_master_t var_lib_t:{dir file sock_file}` (`/var/lib/postfix/queue` instead of `/var/spool/postfix`); `cupsd_t var_lib_t` (`/var/lib/cups` instead of `/etc/cups`) | a path alias in `file_contexts.subs`, one line in the service's module (new option `security.selinux.pathAliases`) |
| 12 | a runtime directory created by whoever comes first inherits a generic type | `NetworkManager_t var_run_t:file` (`/run/resolvconf`) | a tmpfiles entry, so it is created labelled |
| 10 | unit options that make systemd create directories | `init_t avahi_conf_t:dir add_name` | a line in that module |

- Two services came up **unconfined**, and both are instructive:
  - `fail2ban`: Fedora's base policy has no fail2ban module (Fedora ships it separately as
    `fail2ban-selinux`). Unconfined is the faithful result. Packages that carry their own
    policy module are a follow-up (`extraModules` exists for it).
  - `atd`: the binary is correctly `crond_exec_t`, but NixOS starts it through a generated
    `unit-script-atd-start` shell script. That script is `bin_t`, so it runs in
    `unconfined_service_t`, which has no onward transitions (`sesearch` confirms:
    `type_transition initrc_t crond_exec_t:process crond_t` exists, nothing for
    `unconfined_service_t`). **The silent-loss-of-confinement case predicted in §6,
    observed.** Fix, in the same mechanism: generated unit scripts are equivalent to
    `/etc/rc.d/init.d/<name>` (-> `initrc_exec_t` -> `initrc_t`, which is unconfined *and*
    transitions onward).
- smartd failed for an unrelated reason (no SMART devices in the VM).

So thirteen more services added one new *category* (relocated state directories), not
thirteen sets of rules.

### 14. Generic fixes from the broad run, and an automated test

- Implemented: generated unit scripts (`systemd.services.*.jobScripts`) are equivalent to
  `/etc/rc.d/init.d/<name>` and so become `initrc_exec_t`; new option
  `security.selinux.pathAliases` (written to `file_contexts.subs`); tmpfiles entry for
  `/run/resolvconf`. **[verified]** on the enforcing base system: still 0 failed units and
  0 denials; unit scripts (e.g. the test backdoor, sshd's pre-start) now run in `initrc_t`.
- **[verified]** `policy.package`'s add-on module for the enforcing base system, printed
  from the build: 6 allow rules, 12 file-context specs, plus 1 line in
  `file_contexts.local`.
- **[verified]** `pkgs.coreutils.override { selinuxSupport = true; inherit (pkgs) libselinux
  libsepol; }` evaluates (the plain override does not: bootstrap `fetchurlBoot` issue);
  procps with `--enable-libselinux` evaluates too. Neither was built here.
- `tests/lab.py` now carries an automated version of the manual checks
  (`checks.x86_64-linux.selinux-fedora-enforcing`). Two bugs in the *test*, not the system,
  found while getting it to pass in the sandbox:
  1. it looked for the `passwd` process after the ssh session that owned it had ended;
  2. its audit-log filter assumed every matching line has an `scontext=` field.
- Native read-side timing on the research host (Python, 2 slow cores, a build running):
  top-level check of 580 store paths 2-6 ms; steady-state check of a 35k-entry manifest
  0.12 s; full walk + `lgetxattr` of 53k entries 0.3-0.8 s.

### 15. A real gap found by the automated test: confined users and per-user contexts

Symptom: the switch step of the test failed intermittently with exit code 4:
`Error: Failed to open dbus connection` / `warning: user activation for bob failed`.
It only failed when `bob`'s `systemd --user` was still alive at the time of the switch.

Root cause, **[verified]** step by step:

1. `bob` is mapped to `user_u`; his `systemd --user` runs as `user_u:user_r:user_t:s0`.
2. The denial is `user_t session_dbusd_tmp_t:sock_file { create }` for `/run/user/1001/bus`.
3. The policy *allows* it: `user_t` is in `login_userdomain`, and
   `allow login_userdomain session_dbusd_tmp_t:sock_file { ... create ... }` exists
   (`seinfo`, `sesearch` on the built policy).
4. But there is a constraint:
   `constrain sock_file { create relabelfrom relabelto } (u1 == u2 or t1 == can_change_object_identity)`.
5. The context systemd asks for comes from `file_contexts.homedirs`, and the build-time
   file says `/run/user/[0-9]+/bus -s unconfined_u:object_r:session_dbusd_tmp_t:s0` for
   every uid: `unconfined_u`, not `user_u`.

So this is a defect of the prototype's `security.selinux.logins` option, not of Fedora's
policy: it only appends to `seusers`. On other distributions `semanage login -a` makes
libsemanage regenerate `file_contexts.homedirs` with entries per mapped user
(`/run/user/<uid>/...`, `/home/<name>/...` with that user's SELinux identity).

Consequences for the design:

- declared login mappings must also expand the policy's `homedir_template` per user.
  That needs the user's home (known at evaluation time) **and uid** (known only for users
  with a static uid; NixOS assigns the others at activation). So the last step has to
  happen at activation, into a context file that is not in the store. SELinux 3.12's
  per-file fallback lookup may make that easy; not checked.
- until then, a `user_u`/`staff_u` user has no session bus, and NixOS' per-user activation
  on switch fails for him while he is logged in, which makes `switch-to-configuration`
  report failure. The targeted default (everyone `unconfined_u`) is not affected:
  `unconfined_t` is exempt from the constraint, and the generic entries already say
  `unconfined_u`.

The test now ends bob's session before the switch step and says why.

(Two further failures on the way were flaws in the test itself: `str.splitlines()` splits
auditd's enriched records at their 0x1d separator, which produced fragments without
`scontext=`.)

### 16. The automated test passes; the broad system under enforcement

**Automated test.** `nix build .#checks.x86_64-linux.selinux-fedora-enforcing` succeeds in
the Nix sandbox (266 s without KVM). **[verified]**, excerpt in
`experiments/results/08-*`. Its nine groups: enforcing and PID 1 `init_t`; ten daemons in
their upstream domains; labels (exact special, new path born default, fake `bin/sshd`
stays `bin_t`, `nix-store --verify --check-contents`); login contexts and sudo; `passwd`
in `passwd_t` across the nosuid store; confined user; switch to the PostgreSQL generation
and back (policy, boolean, labels, service domain); no denials except `dhcpc_hook_t`
(permissive upstream) and `user_t` (the confined user being denied things); second boot
relabels nothing.

**Broad system, second round** (unit scripts as init scripts, path aliases).
**[verified]**, `experiments/results/09-*`, `10-*`, `11-*`.

- `atd` now runs in `crond_t`. The unit-script equivalence works.
- Path aliases alone changed nothing, and the reason is worth keeping: `matchpathcon`
  answered correctly (`postfix_spool_t`, `postfix_public_t`, `cupsd_rw_etc_t`), but the
  directories are created by NixOS setup scripts with `mkdir` and inherit `var_lib_t`.
  On Fedora the package manager lays them down labelled. `restorecon -R` plus a restart
  made the CUPS and postfix-queue denials disappear (tested by hand in the VM).
  => relocated state needs something that *applies* the label:
  - automatically: a tmpfiles `d <alias key> - - - -` line per alias, so the directory
    exists and is labelled before the service's script runs;
  - explicitly: `security.selinux.relabelBeforeStart.<unit>` (restorecon as the last
    `ExecStartPre=`).
- **Enforcing boot of the broad system, first attempt:** `avahi-daemon` and
  `postfix-setup` failed. Three denial rules in total:
  `NetworkManager_t net_conf_t:dir create` (735 retries: NixOS has NM drive openresolv,
  which takes a lock directory), `init_t avahi_conf_t:dir add_name`
  (`ConfigurationDirectory=avahi/services`), `postfix_master_t var_lib_t:dir write`.
- **Second attempt**, with the automatic tmpfiles lines plus three per-service fragments
  (one allow rule for NM/openresolv; one tmpfiles line for avahi; aliases + relabel hook
  for CUPS and postfix): avahi `avahi_t`, NetworkManager, CUPS `cupsd_t`, unbound
  `named_t`, PostgreSQL, redis, memcached, rsyslog, `atd` all active and confined;
  fail2ban active and unconfined (no upstream module). **One denial in the whole boot**,
  and it is postfix: its setup script deletes and recreates `/var/lib/postfix/conf` on
  every start, so pre-creation cannot help and the script itself needs one
  `restorecon` line. `postfix-setup` therefore still fails under enforcement. Left as the
  documented example of a service that needs a change in its NixOS module.
- Functional checks on that system under enforcement, **0 denials**: `redis-cli ping`,
  memcached `stats`, a PostgreSQL query, `nmcli` (connected), `lpstat -r`, an `at` job
  that ran, an nginx request, a message through rsyslog, the firewall ruleset present.

**Tally for the 25 services exercised** (12 base + 13 added):

| needed | services |
|---|---|
| nothing | sshd, nginx, chronyd, cron, dbus-broker, journald, logind, udevd, oomd, unbound, PostgreSQL, redis, memcached, rsyslog, firewall |
| only a generic mechanism of the module | atd (unit script), dhcpcd (NNP; its hook domain is permissive upstream) |
| one line in "its" module | nsncd (equivalence), auditd (1 rule), avahi (1 tmpfiles line), NetworkManager+openresolv (1 rule), CUPS (1 alias + relabel hook) |
| more than that | postfix (3 aliases, relabel hook, and a `restorecon` in its setup script; not finished) |
| no upstream policy, runs unconfined | fail2ban, nix-daemon |
| not assessable in a VM | smartd (no SMART devices) |

### 17. Making the test stricter: three more defects, and console login

All found by turning "known gap" comments in the test into assertions.

**(a) Per-user file contexts (the gap of §15) fixed.** `security.selinux.logins` now goes
where `semanage login -a` puts it (`seusers.local` in the module store) and the policy is
rebuilt by the real libsemanage, which derives `file_contexts.homedirs` from the login
mappings and the password database. In the sandbox that database is the build's, so the
derivation hands libsemanage the entries of the system being built through `nss_wrapper`
(root, plus name/uid/gid/home of each mapped user). A mapped user therefore needs a static
uid (assertion). **[verified]** in the automated test: `/home/bob` is
`user_u:object_r:user_home_dir_t`, `/run/user/1001/bus` exists as
`user_u:object_r:session_dbusd_tmp_t`, bob's `systemd --user` runs as `user_t`,
`systemctl --user` and `busctl --user list` work, and a switch with bob's manager running
succeeds.

**(b) A defect nobody had noticed.** The same code path had been producing 194 entries for
`/build/...` in `file_contexts.homedirs`: root's home directory *in the sandbox*. Harmless
only by accident (`/root` is covered by the base contexts). With the real password entry
libsemanage first produced 194 `/root/...` entries, which is not what Fedora has either:
there `/root` is `admin_home_t` from the base policy. The reason is Red Hat's
`semanage.conf`: `ignoredirs=/root;/bin;/boot;/dev;/etc;/lib;/lib64;/proc;/run;/sbin;/sys;/tmp;/usr;/var`
([checked] against CentOS Stream's `rpms/libsemanage`). Adopted verbatim, together with
`usepasswd=False` and `optimize-policy=true`. Now: `/root` -> `admin_home_t`,
`/root/.ssh` -> `ssh_home_t`, no `/build`, per-user entries only for bob. Lesson: reusing a
distribution's policy includes reusing its *libsemanage configuration*.

**(c) Console login.** **[verified]** by typing on the VM's keyboard (lab) : `agetty` in
`getty_t`, `login` in `local_login_t`, password accepted, shell in
`unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023`, `/dev/tty1` relabelled to
`user_tty_device_t` for the session and back afterwards. One denial:
`local_login_t lastlog_t:dir { read }`. Cause, traced: `pam_lastlog2` keeps an SQLite
database; nixpkgs builds SQLite with directory syncs, Red Hat with
`-DSQLITE_DISABLE_DIRSYNC=1` ([checked]: nixpkgs `sqlite/default.nix` has no such flag;
CentOS Stream `sqlite.spec` line 189 has it). SQLite opens the directory read-only to
fsync it, and Fedora's policy grants `login_pgm` everything on that directory except
`read`. One rule added to the NixOS module: `allow login_pgm lastlog_t:dir read;`.
A second kind of "NixOS differs from Fedora": not layout, not unit files, but a compile
flag of a library.

**(d) Two test-harness facts worth knowing.** NixOS tests give root an empty password
(`test-instrumentation.nix`), so a console login as root asks for none; and on a slow VM
the first `login:` prompt is scrolled away by late kernel messages, so the test restarts
the getty before it looks for the prompt.

### 18. The store optimiser can strip a label: demonstrated, then closed

§12(d) noted in theory that `nix-store --optimise` could replace a specially labelled file
by a hard link to an identical generic one. This is now **[verified] as an attack an
unprivileged user can mount** (`experiments/results/12-*`):

1. alice adds a byte-identical copy of the nginx binary to the store (`nix-store --add`,
   through the daemon), choosing a name whose store path sorts before nginx's;
2. the optimiser runs (it visits paths in sorted order; the first file with given contents
   becomes `/nix/store/.links/<hash>`, later ones are replaced by links to it);
3. the system's nginx binary is now a link to alice's inode and carries its label, `bin_t`;
4. on its next start nginx runs in `unconfined_service_t`. No denial, no error.

It lasts until labels are next applied (boot, switch). Responses, in order of strength:

- **Canonical links (implemented, `security.selinux.store.canonicalLinks`, default on).**
  When the labeller gives a regular file a special label it also enters it into `.links`
  under its content hash, exactly as the optimiser would (hard link named by the SHA-256 of
  the file's NAR form in Nix base-32; the 30-line implementation agrees with `nix-hash` on
  every sample and with the host's own `.links`). From then on any copy becomes a link *to
  the program*. If a copy is already canonical, the program is linked to it at once and the
  shared inode gets the label. Cost: hashing the special files once, 185 MB for the test
  system (823 programs and units, 7,294 kernel modules). Unit-tested without root
  (a script, since removed: a user namespace with a tmpfs accepts `security.*`
  xattrs). VM test: see §20.
- **Hook on `nix-optimise.service`** (`ExecStartPost=selinux-relabel-store`).
  **[verified]**: restores both labels in 2 s. Belt and braces now.
- **`selinux-relabel-store`** in the system path, for use after a manual optimise or
  `--repair-path`.
- **The structural fix remains a change in Nix** (never merge files whose security labels
  differ), see `upstream-proposals/`. With canonical links it is no longer a precondition.

This relies on an internal of Nix (the layout of `.links`). It has been stable for more
than a decade and is trivially checkable, but a real implementation should get the hash
from libstore rather than re-implement it.

### 19. Two tiers of store trust (`security.selinux.store.trust = "system"`)

The objection that stays after §3's manifest: with one default type, *everything* in the
store is `bin_t`, including what any user of the Nix daemon builds. To the policy that is
installed software. On Fedora a confined daemon can execute what root installed and not
what a user dropped into `/tmp` or `$HOME`; here it could execute a user's store path.

**What the policy says about candidate types** (queries on the built policy, **[verified]**):

- Fedora implements "may execute programs" as execute permission on the attribute
  `base_ro_file_type` (`bin_t`, `usr_t`, `lib_t`, `etc_t`, `shell_exec_t`, ...): about 400
  rules with domains like `httpd_t`, `postgresql_t`, `postfix_*`, `NetworkManager_t` as
  source. So `usr_t` is no "data only" tier: 626 types may execute it, 943 `bin_t`.
- `init_t` transitions to `unconfined_service_t` on `bin_t` *and* on `usr_t`.
- `user_home_t` is executable by 120 types; for login users under the `*_exec_content`
  booleans (all on by default).
- 88 domains are in `files_unconfined_type` (may do anything with any file type):
  `unconfined_t`, `unconfined_service_t`, `initrc_t`, `crond_t`, `rpm_t`, `kmod_t`, ...

=> a second tier needs a type of its own. That is the one place where NixOS introduces a
type, and it is for a concept only NixOS has.

**Design.**

- `nix_store_t`: label of `/nix/store` itself, so everything Nix creates is born with it.
  Rules: every domain may read it (3 rules, the store is world-readable anyway); login
  users may execute it under the same booleans that govern their home directories
  (5 conditional rules); nothing else. Domains unconfined for files may execute it because
  they may execute anything.
- `bin_t` (the existing default) is given, recursively, to the closure of a system when
  it is activated: at boot from the initrd, on switch from the activation script. The
  manifest derivation already knows that closure (`trusted-paths`). The top-level entry
  is relabelled last and is the marker, so the steady-state check is still one
  `lgetxattr` per closure path.
- Nothing is ever lowered. A path that an activated system contained stays `bin_t`.
- Hard links across the tiers (identical files): the trusted label wins, in whichever
  order things happen. Giving a user's copy of a system file the system file's label
  gives nothing away.

**PID 1 and untrusted content: decided against.** A first draft let `init_t` execute
`nix_store_t` with a transition to `unconfined_service_t`, as upstream has for `bin_t` and
`usr_t`, because `nixos-rebuild` starts `switch-to-configuration` of a not yet activated
system through `systemd-run`. Dropped, for two reasons: on Fedora `systemd-run ~/tool`
fails the same way (PID 1 does not execute `user_home_t`), and without the rule a system
program that has lost its label (§18) fails to start instead of starting unconfined.
Cost: `nixos-rebuild` must start `switch-to-configuration` through a launcher that is
installed software, e.g. `systemd-run ... env <toplevel>/bin/switch-to-configuration`
(`SWITCH_TO_CONFIGURATION_CMD_PREFIX` in nixos-rebuild-ng, one list element). Not done in
the prototype; its tests call `switch-to-configuration` directly.

**The optimiser again.** With two tiers the hazard of §18 extends to every file of the
system closure (an untrusted twin as canonical inode makes, say, a library of the system
unusable for confined domains: fail-closed, but an outage). So with two tiers
`canonicalLinks` enters *every* regular file of a path into `.links` when the path is
raised (files that already have more than one link have been through the optimiser and
are skipped). Cost: hashing new system paths once at activation; nothing when
`auto-optimise-store` is on, since Nix has linked every file already. `--deep` (used on
switch and after the optimiser) additionally re-checks every entry of every trusted path.

VM verification: §20.

**A domain for the Nix daemon (`security.selinux.nixDaemonDomain`, default on).** Until
now the daemon ran in `unconfined_service_t` with every other service upstream has no
policy for, and a confined login user could not reach it: allowing `user_t` to connect to
`unconfined_service_t` would have opened every such service's sockets. Now:
`nix_daemon_t` (declared exactly like upstream declares `unconfined_service_t`:
`init_daemon_domain` + `unconfined_domain`), `nix_daemon_exec_t` on the `nix` program
(through the equivalence "`<nix>/bin/nix` is `/usr/bin/nix-daemon`": `nix-daemon` is a
symlink to the multi-call program), `nix_var_run_t` on the daemon socket, and connect
permission for `user_usertype`, `staff_usertype`, `sysadm_usertype`. Not for the guest
users: the daemon fetches from the network for its clients, which they may not do
themselves. Queries on the built policy **[verified]**: the only transitions keyed on
`nix_daemon_exec_t` are from `init_t` and the `initrc` domains, so a user running `nix`
stays in his own domain. This is the seed of the one policy module NixOS has to own; the
daemon and the builds are still unconfined. VM result: §20.

**Test-harness lessons (cost: two one-hour runs).**

- A `nix` indented string that ends a shell line with `\` followed by an interpolation
  that can be empty (`''${lib.optionalString ...}`) silently ends the command there. The
  applier script lost its last arguments that way for one run; the test for the optimiser
  attack then failed, which doubled as a negative control (without canonical links the
  planted copy does displace the program). The script now builds a bash array.
- An `ssh` without `-n` started from the test driver's shell reads the driver's command
  channel. One background `ssh` (the `passwd` test) swallowed a command in one run and the
  test hung until the global timeout. All test `ssh` calls now use `-n`.
- Reading a unit's context right after `systemctl restart` can still see the forked child
  in `init_t`; the test now waits for the expected domain.
- `systemd-run --pipe` from the driver's shell fails with "Connection reset by peer" (PID 1
  will not take that shell's descriptors); from an ssh session it works
  (`systemd-run --wait --pipe --quiet echo` returns its output). The test uses
  `StandardOutput=file:` where it needs a transient unit's output.

### 20. VM results for §17 to §19

Interim, from the automated test run with `store.trust = "system"` (enforcing):

- boots enforcing, PID 1 `init_t`, daemons in their upstream domains; first boot labels
  596 store paths: 547 trusted, the rest `nix_store_t`; every regular file of the trusted
  closure entered into `.links` (`links_checked=30241 links_made=28261 links_adopted=1980`,
  95 s under emulation against 38 s with one tier and 19 s without canonical links);
- a path added at run time is born `nix_store_t`; so is a fake `bin/sshd`;
  `nix-store --verify --check-contents` is clean, which also proves the `.links` entries
  the labeller made carry the right names (Nix checks them);
- **confined user and the Nix daemon:** bob (`user_t`) runs `nix-store --add`; the daemon
  is in `nix_daemon_t`. First attempt failed with "cannot connect to socket: Permission
  denied": `<nix>/bin/nix` is itself a symlink into a component package, so the equivalence
  named a link and the program stayed `bin_t`. `compute-labels` now applies an equivalence
  also to what a named link resolves to (one new manifest entry, nothing else changed);
- **who may run what a user built:** alice (unconfined) yes, bob (`user_t`,
  `user_exec_content`) yes, `systemd-run <path>` no (203/EXEC),
  `systemd-run env <path>` yes, in `unconfined_service_t`;
- **the optimiser attack fails:** after `nix-store --optimise` the planted copy is a link
  to nginx's inode, the label is `httpd_exec_t`, nginx restarts into `httpd_t`;
- **console login** as alice with password: `local_login_t` -> `unconfined_t`, tty
  relabelled.

A consequence of "PID 1 does not execute untrusted content" that reading had not shown:
`<toplevel>/bin/switch-to-configuration` is not a link into a package but a wrapper
script *in the toplevel*, so for a new generation it is always untrusted, and
`nixos-rebuild`'s `systemd-run <toplevel>/bin/switch-to-configuration` always fails with
203/EXEC under two tiers (seen in the test). Until nixos-rebuild starts it through a
launcher (`systemd-run ... env <path>`: seen to work), the module sets
`NIXOS_REBUILD_NO_SYSTEMD_RUN=1`, which nixos-rebuild-ng honours by running the program
itself.

Next run of the same test, **[verified]**: the switch subtest passes with two tiers:
PID 1 refuses `<gen2>/bin/switch-to-configuration` (203/EXEC), accepts it behind `env`;
activation raises the new closure (PostgreSQL's program goes from `nix_store_t` to
`postgresql_exec_t`, `psql` to `bin_t`); PostgreSQL runs in `postgresql_t`; **told to run a
program (`COPY ... FROM PROGRAM`), it runs `/run/current-system/sw/bin/echo` and is
refused the script alice built** (with one tier the same script runs, in `postgresql_t`:
asserted by the one-tier variant of the test); switch back resets the labels.

**One more NixOS difference, found because the test now restarts nginx:**
`init_t httpd_tmp_t:dir { rmdir }`, 5 per stop. nixpkgs builds nginx with its five scratch
directories in `/tmp` (`--http-*-temp-path=/tmp/nginx_*`, relying on `PrivateTmp=`);
Fedora's are below `/var/lib/nginx/tmp`. When the unit stops, systemd removes the private
`/tmp`, and Fedora's policy lets `init_t` unlink `httpd_tmp_t` *files* only. Without the
permission the directories leak. Since NixOS sets `PrivateTmp=` on far more units than
upstream, this is solved generally: `init_t` may delete `tmpfile`-typed directories and
files (five `delete_*_pattern` lines in the NixOS module). Third kind of difference after
"layout" and "compile flags": *hardening options in unit files*.

Run after that, **[verified]**: everything up to and including "no denials" passes with
two tiers; booting the older generation after the newer one had been active works
(`stale_reset=12`, `special_set=3`, 3 s). The denial check after that reboot (the audit
log survives it, so it also sees what happened during shutdown) found one more:

`ifconfig_t dnsmasq_var_run_t:file { read }`, `comm="ip"`,
`path="/run/nixos/network/addresses/eth1"`, at shutdown.

Two things at once. (1) Why is NixOS' network state `dnsmasq_var_run_t`? Because upstream
has a *named type transition*: `type_transition initrc_t var_run_t:dir dnsmasq_var_run_t
"network"` (meant for libvirt's dnsmasq), and NixOS' scripted networking, whose unit
scripts now run in `initrc_t` (§13), does `mkdir /run/nixos/network`. The file contexts
say `var_run_t` for that path; a label given at creation by a transition is not what
`matchpathcon` predicts. (2) The denial itself is an inherited descriptor: the stop script
runs `ip` inside `while read ...; done < "$state"`, and on entering `ifconfig_t` the
kernel revalidates the open file. Fix in the module that owns the path: a file context
entry `/run/nixos/network(/.*)? net_conf_t` (which `ifconfig_t` may read) and a tmpfiles
line creating the directory, so the script's `mkdir -p` finds it there, labelled.

Lesson: named type transitions in the upstream policy are keyed on bare file names
("network", "conf", ".ssh", ...) and so can fire on NixOS-specific paths that happen to
share a name. Only a denial check that spans a full boot/shutdown cycle finds these.

**Both automated checks pass** (`experiments/results/13-*`, `14-*`), 13 groups of
assertions each at this point (14 after §21): one tier in 511 s, two tiers in 580 s of test time (without KVM). The
table in `02-design.md` §7 lists what each group asserts. (They were re-run after the
changes of §21; see the note at the end of that section.)

### 21. Broad system again, a label audit, and what the second boot hid

Broad system (25 services), enforcing, with the state of the module after §20.
Raw: `experiments/results/15-*` to `17-*`.

**postfix finished.** What its NixOS module needs, found by one enforcing boot, two passes
in permissive mode for the complete list, and a reboot:

| what | why |
|---|---|
| three path aliases (queue, data, conf) | NixOS keeps all three below `/var/lib/postfix` |
| relabel hook on `/var/lib/postfix`, `/var/spool/mail`, `/var/mail` | created by the setup script with `mkdir`/`ln` |
| tmpfiles line for `/var/spool/mail` | exists on other distributions as part of the base system |
| named type transition `initrc_t` + `postfix_data_t` -> `postfix_etc_t` for a directory `conf` | the script deletes and re-creates it on every start |
| `allow { postfix_domain user_mail_domain sendmail_t } postfix_data_t:dir search` | queue and configuration are *inside* the data directory; upstream hides the denial with `dontaudit`, so `sendmail` just says "Permission denied" and nothing is logged |
| `allow postfix_master_t self:capability { fowner fsetid }` and `setattr` on four directory types | NixOS runs `postfix set-permissions` on every start; elsewhere the package manager does it once, unconfined |

With that: postfix active in `postfix_master_t`, mail to root delivered into
`/var/spool/mail/root/new/` under enforcement. **[verified]** on the first boot; second
start **[verified]** below. This is the honest upper end of "a line or two per service":
about ten lines, for a module that relocates everything and re-does installation work on
every start.

**Whole system, first boot, enforcing: 0 denials at boot, 0 failed units except smartd**
(no SMART devices in a VM). Function checks (redis, PostgreSQL, NetworkManager, CUPS,
nginx, an `at` job, rsyslog, a user's `nix-store --add` with the daemon in
`nix_daemon_t`), then a restart of eleven services: no failures, and the only denials are
two that the test shell causes itself (`postfix_postdrop_t`/`postfix_postqueue_t` writing
to the shell's pipe).

**On a real terminal** (root logged in on tty1): `systemd-run --pty`, `systemd-run --pipe`
and `run0` work; the transient unit is `unconfined_service_t`. So PID 1 does accept the
descriptors of a login session; the failures seen earlier were the test driver's shell.

**A label audit.** `restorecon -R -n -v` lists everything on disk whose label differs
from what the file contexts say, whether or not anything has tripped over it yet. On the
broad system: 12 entries on the first try, 7 of them postfix's mail spool, 2 the
prototype's own marker file (created after the relabelling pass: fixed), and three
harmless ones (`/etc/at/at.deny`, `/var/log/mail`, a systemd socket). After the fixes: 3.
In other words, outside the store a 25-service NixOS system carries the labels the
unmodified upstream contexts ask for, almost to the file.

**What the second boot hid.** The same audit after a reboot, extended to `/bin` and
`/usr`: `/bin/sh` and `/usr/bin/env` are `unlabeled_t`. NixOS activation replaces both on
*every* boot, in the initrd, where no policy is loaded and a new file gets no label; the
prototype relabelled only `/etc` and `/var/lib/nixos` on boots after the first. The
effect was already in the log of that boot: `NetworkManager_t unlabeled_t:lnk_file
{ read }` name="sh". Every confined daemon that runs `/bin/sh` would have failed from the
second boot on; the base test had not noticed because nothing confined runs a shell
there after a reboot. Fixed: the every-boot pass covers `/bin` and `/usr/bin`, and home
directories that activation has just created (recognised by having no label). The
labeller's own state files were unlabelled for the same reason; it now rewrites them only
when they change and labels them like their directory.

Both findings came from the audit, not from a denial. It is now part of the automated
test, after the first boot and after the last one.

Lessons for the design:

- "label what activation creates" needs a complete list of what activation creates, per
  boot. The audit is the way to check that list; guessing is not.
- `dontaudit` rules of the upstream policy hide exactly the denials a relocated layout
  produces (directory `search` on a type that upstream never has in the path). A policy
  linked without them (`policy.disableDontaudit`) belongs in the workflow for adapting a
  service.

**Re-run after these changes, [verified]:** both automated checks pass with 14 groups each
(the label audit is the new one): one tier in 521 s, two tiers in 562 s of test time.
Logs: `experiments/results/13-*`, `14-*`; both were checked to be the build of the
current source (`nix eval` of the check's output path equals the GC root).

### 22. Second session (2026-12-07): bookkeeping, and predicting domains at build time

Bookkeeping first: the §7 status placeholder of `02-design.md` is filled in, `results/14-*`
is replaced by the log of the passing 14-group run, and the README's numbers and section
references now match the design. The NixOS add-on policy, counted from the built
`nixos.te`/`nixos.fc` of the one-tier test: 12 rule statements for the base system
(7 `allow`, 5 `delete_*_pattern`), 8 lines for the Nix daemon's domain, 14 file-context
lines plus the `/etc` symlink line.

**Build-time domain prediction** (`prototype/tools/predict-domains.py`, option
`security.selinux.checks.domains`, report in `$toplevel/selinux/domains`). Section 4
said that the per-service surprises are only found by booting. Most of them have one
shape: a daemon that upstream confines ends up unconfined, without any error. That
is decidable from what the build already has: the unit files, the label manifest and
the linked policy (setools' Python API, so attributes are expanded). For each service
the tool follows exec as the kernel does: the label of the resolved program,
`type_transition <domain> <type>:process`, the interpreter of a script, and one level
into the script (store paths it names, and the command word of each line looked up in
the unit's `PATH=`). It warns:

- `UNCONFINED`: the unit runs a program whose type upstream starts in a daemon domain
  (a `type_transition` from `init_t` or `initrc_t`), but the predicted chain never gets
  there;
- `DENIED`: a step lacks `execute`, `transition` or `entrypoint`.

Validation **[verified]**:

- base test system: 88 services, 0 warnings; the ten daemons the VM test checks are
  predicted in exactly the domains the VM test observes; `nix-daemon` in
  `nix_daemon_t`, NixOS unit scripts in `initrc_t`;
- broad system (25 services): every daemon predicted in the domain observed in the VM
  (§16, §21), including atd -> `crond_t`, unbound -> `named_t`, smartd ->
  `fsdaemon_t`, fail2ban -> `unconfined_service_t`;
- the same system with the §13 fix undone (unit scripts left `bin_t`): 8 warnings,
  among them **atd** (the bug that took a VM run to find in §13), sshd-keygen
  (`ssh_keygen_t`), prepare-kexec (`kdump_t`), scripted networking (`ifconfig_t`),
  postfix-setup (`postfix_master_t`).

The first version missed atd: its unit script says `atd`, not a store path, and the
program is found through the unit's `PATH=`. Hence the command-word lookup.

**New finding from it:** `firewall.service` loads the rules unconfined. Its
`ExecStart=` is a `writeShellScript` of its own, not a NixOS `script =`, so the
"unit scripts are init scripts" rule does not reach it; the iptables/nft programs it
runs stay in `unconfined_service_t`, where upstream's `initrc_t` would transition to
`iptables_t`. Harmless for function (which is why §16 saw nothing), a loss of
confinement nonetheless. The general fix: treat *any* shell script that is a unit's
`ExecStart=` and lives in a store path of its own as an init script, not only
`jobScripts`. Not done yet.

Limits: programs reached through variables or shell functions are not followed; only
one level of script is followed; it predicts the main process, not helpers.

**Desktop lab** (`labs.fedora-desktop-{permissive,enforcing}`): GNOME on Wayland with
GDM and autologin, Fedora Workstation's default. Pitfall on the way: the test driver
spins at 100 % CPU forever if its VDE switch dies, and the switch dies when the path of
its control socket exceeds the 108 bytes of `sun_path` (it resolves symlinks first, so
a short link does not help). Labs now run from a short path (here `.lab/` in the
repository, git-ignored; the README uses `/tmp/selinux-lab`).

### 23. A desktop: GNOME on Fedora's policy (permissive) [verified]

`labs.fedora-desktop-permissive`: the test system plus GNOME (Wayland, GDM, autologin of
alice), with what GNOME's NixOS module pulls in (NetworkManager, PipeWire/WirePlumber,
udisks, upower, power-profiles-daemon, colord, geoclue, accounts-daemon, polkit, rtkit,
avahi, gvfs, localsearch, xdg-desktop-portal, ibus). Under emulation: multi-user after
~4 min, the session a minute later, the shell settled after ~20 min.

**Domains**, as on Fedora Workstation: the session (gnome-shell, gnome-session,
gvfs, keyring, PipeWire, portals, apps) `unconfined_u:unconfined_r:unconfined_t`, its
D-Bus `unconfined_dbusd_t`; gdm `xdm_t`; accounts-daemon `accountsd_t`, polkitd
`policykit_t`, colord `colord_t`, rtkit `rtkit_daemon_t`, upowerd `devicekit_power_t`,
udisksd `devicekit_disk_t`, power-profiles-daemon `powerprofiles_t`, NetworkManager
`NetworkManager_t`, the dispatcher `NetworkManager_dispatcher_t`, avahi `avahi_t`. GDM's
own PAM stacks needed nothing: the session is started by `systemd --user`, whose PAM
stack has `pam_selinux` already (§9 of the design).

**Exercised**: Console, Files, Settings, Text Editor, System Monitor open (screenshot
taken through `org.gnome.Shell.Screenshot`); `wpctl status` (PipeWire, WirePlumber,
GNOME's media keys client); `udisksctl status`; `powerprofilesctl get`; `upower -e`;
GeoClue on the system bus.

**Denials: 9, five rules** (`experiments/results/18-*`), all in services, none in the
session:

| rule | cause | kind (design §4) | fix, in the module, when the service is enabled |
|---|---|---|---|
| `NetworkManager_t net_conf_t:dir { create rmdir }` | openresolv's lock directory (known from §16) | 3 | the rule from the broad lab, now in the module |
| `init_t avahi_conf_t:dir add_name` | `ConfigurationDirectory=` (known) | 2 | the tmpfiles line, now in the module |
| `NetworkManager_t avahi_var_run_t:file read` | openresolv's avahi hook reads avahi's pid file | 3 | one rule |
| `colord_t colord_exec_t:file execute_no_trans` | nixpkgs builds colord with its SANE helper | 4 | `can_exec(colord_t, colord_exec_t)` |
| `chronyd_t NetworkManager_dispatcher_custom_t:unix_dgram_socket sendto` | chrony's dispatcher script is installed as `03userscript0001`; Fedora's policy knows it as `20-chrony-*` and gives it `NetworkManager_dispatcher_chronyc_t` | 1 (a name) | `security.selinux.fileAliases` (new: label lookup only, no tmpfiles); upstream: a `name` for `dispatcherScripts` |

So a GNOME desktop added two new one-line fixes and one name, on top of what the
server work had found. Not yet done: the same system **enforcing** (next), Flatpak,
a browser, printing from an app, Bluetooth, KDE.

### 24. Real machines (cloud VMs), enforcing desktop, and two bugs VMs could not show

Machines: a 16-core builder that runs builds, VM tests and nixos-anywhere, and
a small target (BIOS boot, about 40 GB disk) installed and reinstalled from it.
Configurations: `prototype/nixos/cloud.nix` (keys only, no passwords; public IP).

**Enabling SELinux on an existing installation** [verified]: plain NixOS installed,
used (a user's file, a store path added), switched to `cloud-selinux` (the running
kernel has no SELinux: the switch installs the policy and nothing else), rebooted: back
in 42 s, enforcing, no failed units, first-boot labelling 21 s for 676 store paths /
148,432 files, daemons in their upstream domains, nix-daemon in `nix_daemon_t`; only
denials `dhcpc_hook_t` (permissive upstream). Results `19-*`.

**Bug 1, `/var/empty`**: NixOS' tmpfiles marks it immutable; on an installation that ran
before, the first relabel cannot label it ("Operation not permitted"). Fixed: the one-off
pass lifts the flag around `setfiles`. First attempt used `grep`, which the initrd does
not have; second found that `lsattr`/`chattr` are only in the system closure when the
root is ext* (the module now adds e2fsprogs).

**Bug 2, separate file systems**: btrfs with `/` and `/nix` as subvolumes, installed with
SELinux from the start, did not come back. Rescue system: labels in the store correct,
no persistent journal. Booted once with `enforcing=0` (edited GRUB from rescue): 23
denials, all `<daemon> unlabeled_t:dir search` on `/nix` (results `20-*`). `setfiles /`
does not descend into another file system, so the root of the `/nix` subvolume and
`/nix/var` were never labelled. Fixed as fixfiles does it: the one-off pass names every
mounted file system that stores labels. Then: enforcing, running, 0 denials after
boot other than `dhcpc_hook_t`, label audit clean. A separate `/nix` partition is the
same case.

**Autorelabel mark** (roadmap A5) [verified]: `selinux-autorelabel-mark.service`, in
every system with the module, SELinux on or off: with SELinux off and the
`.relabelled` marker present it touches `/.autorelabel`. Test on the btrfs machine:
booted a generation without SELinux (mark set), created a file in `/root`, a directory in
`/var/lib`, a store path; booted back: relabel ran (1 s), `admin_home_t`, `var_lib_t`,
`bin_t`, label audit clean.

**GNOME enforcing** [verified] (`labs.fedora-desktop-enforcing`, on the builder): two
boots, autologin, five apps, PipeWire, udisks, power-profiles, upower, GeoClue
(`geoclue_t`), the portal, reboot: **0 denials** (results `21-*`). Xwayland in
`xserver_t` as on Fedora.

**Automated tests** with the firewall change: both pass on the builder (two tiers 534 s,
one tier 496 s after a fix to the test: the console-login subtest must wait until the
user's manager has stopped, or the following switch fails "user activation for alice",
a race the faster machine exposed; 0 denials in that run).

## 25. Roadmap work: wrapper mount, service matrix, containers (2026-12-07)

**B4, `rootcontext=` on `/run/wrappers`** [verified]. The `restorecon` in
`suid-sgid-wrappers.preStart` is gone; a drop-in for `run-wrappers.mount` (shipped via
`systemd.packages`, because nixpkgs already defines the unit's text) mounts the tmpfs
with `rootcontext=system_u:object_r:bin_t:s0`. The automated tests now assert the label
of `/run/wrappers` and the option in `findmnt`; both pass (one tier, two tiers). In
nixpkgs this is one more entry in the mount options of `security/wrappers`.

**C1, service matrix** [verified]. `nixos/service-matrix.nix` enables ~75 service modules
at once (web, mail, DNS, DHCP, databases, file sharing, directory, printing, monitoring,
containers, virtualisation, desktop daemons). It is never booted:
`nix build .#service-matrix-domains` runs the build-time domain prediction over its
204 units. Three modules dropped because they need mandatory settings (opendkim,
snmpd, zabbixAgent), nsd because its module does not evaluate with defaults, varnish
and iscsid because the options do not exist under those names.

Findings, in order:
1. **The container policy was missing.** container-selinux's `container.te` was copied
   into the source tree but never enabled in Fedora's `modules.conf` (Fedora ships it
   as a separate package, priority 200). podman, docker and their helper units would
   have run in `unconfined_service_t` with containers in `spc_t`/unconfined. Fixed in
   the policy package (`container = module`): 429 modules, `container_runtime_t` for all
   7 container units.
2. **slapd** is installed in `libexec/` by nixpkgs; on Fedora it is `/usr/sbin/slapd`
   (`slapd_exec_t`). The service ran unconfined. A new check found it: when a service
   runs unconfined and its program's label says nothing, the checker asks libselinux
   what a program of that *name* would be in the places distributions install daemons
   (`/usr/sbin`, `/usr/bin`, `/usr/libexec[/<pkg>]`, `/usr/lib/<pkg>`), and if that is
   an entrypoint of a daemon domain it warns `MISPLACED` and prints the
   `fhsEquivalents` line that fixes it (also written as `suggested-equivalences.json`,
   the start of roadmap C2). The suggested line is now in the module; `openldap.service`
   → `slapd_t`.
3. **libvirt-guests**: a false positive. Fedora runs `/usr/libexec/libvirt-guests.sh` as
   `bin_t` too, so the script and the `virsh` it calls are unconfined there as well.
   Accepted in the module (`checks.ignoreUnits`), with the reason next to it.
4. A first version of the name lookup also looked at programs a unit script *calls*
   (`postgresql-setup` calling `psql`); that over-reports. It now looks only at the
   unit's own program.

Result at the time: 204 services, **0 warnings**; 33 `unconfined_service_t`. The claim
made here, that each of those is a daemon Fedora's policy has no module for either, was
wrong: rabbitmq and tomcat have Fedora modules (and haproxy, reported as unresolved,
too). See §27, where the check was extended to catch them.

**D2, podman** [verified] (`labs.fedora-podman-enforcing`, enforcing, image built by
`dockerTools`): `conmon` in `container_runtime_t`, each container in `container_t` with
its own MCS pair (`s0:c271,c896` vs `s0:c215,c738`), root file system
`container_file_t` with the same pair. A host directory bind-mounted without `:Z` is
refused (`container_t var_t:file read`, the one denial of the run besides
`dhcpc_hook_t`); with `:Z` it is relabelled `container_file_t:s0:c30,c962` and readable.
Rootless podman as alice: `container_t` too.

## 26. File system matrix on a real machine (2026-12-07)

Fresh installs with nixos-anywhere + disko on the target, SELinux enforcing from
the first boot, each checked after the first boot and after a reboot
(`experiments/lab/fs-test.sh` and `fs-check.sh`: state, failed units, denials, label
audit, daemon domains; results `22-cloud-fs-*`).

| Layout | Result |
|---|---|
| XFS root | enforcing, running, both boots |
| ext4 `/` + separate ext4 `/nix` partition | enforcing, running, both boots |
| tmpfs `/` ("impermanence"), ext4 `/nix`, state bind-mounted from `/nix/persist` | enforcing, running, both boots, after two fixes (below) |
| ZFS (`rpool/root`, `rpool/nix`, `xattr=sa`) | enforcing, running, both boots |
| ext4 (one partition) | enforcing, running, both boots |
| btrfs (subvolumes `/` and `/nix`) | enforcing, running, both boots |

Label audit (`restorecon -n -R` per mounted file system, outside the store): clean on
all six except `/etc/resolv.conf.bak`, written by the permissive `dhcpc_hook_t` as
`etc_runtime_t` instead of `net_conf_t` (harmless). sshd, nginx, chronyd, cron, auditd
in their Fedora domains on every layout.

The only denials in all of them are `dhcpc_hook_t` (dhcpcd's resolvconf hook), a
domain Fedora's own policy declares permissive: logged, never enforced.

**tmpfs root, three attempts.**
1. Unreachable. Journal (persisted on `/nix`, read from the rescue system): the one-off
   pass listed `file systems: /nix /var/log /var/lib/nixos`. tmpfs was not in the list
   of types it relabels, so `/etc` and the rest of `/` stayed unlabelled: 204 denials,
   sshd, nsncd, journald refused their configuration. And because the marker lives on the
   tmpfs, every boot is a "first" boot.
2. `/` added when it is a tmpfs: `file systems: / /nix ...`, but still 193 denials,
   all on `tmpfs_t`. **Labels written to a tmpfs before the policy is loaded do not
   survive the load**: the kernel gives every existing tmpfs inode `tmpfs_t` (tmpfs is
   `fs_use_trans`; the xattr written before is not consulted). This is why systemd
   relabels `/dev` and `/run` itself right after loading the policy.
3. The tmpfs root is handed to the same mechanism: the initrd service writes `/` into
   `/run/systemd/relabel-extra.d/nixos.relabel` when the root is a tmpfs; PID 1 relabels
   it after loading the policy, before any service starts, and does not cross into
   `/nix` ("Relabeled /dev/, /dev/shm/, /run/, and additional files in 30 ms").
   Down to 11 denials: `ssh_keygen_t` may not write the host key to
   `/nix/persist/ssh` (`default_t`). That is configuration: persisted state must be
   labelled as the path it stands in for. `pathAliases` does it
   (`/nix/persist/ssh` → `/etc/ssh`, and the same for `/var/log`, `/var/lib/nixos`,
   which the one-off pass over `/nix` had otherwise labelled `default_t` again). An
   impermanence module would declare this for every path it persists (roadmap item).

**Harness lessons.** Installing over a running system kexecs into the installer; from a
tmpfs-root system on a 4 GB machine that never came back, so the matrix now goes
through the provider's rescue system (with the builder's key added) after a failed or
tmpfs layout.

## 27. A critical review before publishing, and what it changed (2026-12-07)

An independent review of the published state looked for what a critical SELinux or
NixOS reader would object to. What it found, checked one by one, and what was done:

**The confined-user test did not test SELinux.** It asserted that bob cannot read
`/etc/shadow` or run `sudo`; both are refused by Unix permissions alone (bob is not in
`wheel`), and the results showed no `user_t` denial at all. Replaced: bob may append to
a world-writable file of type `etc_t` by permissions, and the policy must refuse it with
an AVC; alice, unconfined, may. Both tests now record `user_t was denied:
['etc_t:file { append }']`.

**The denial filter was too wide.** It dropped every `user_t` denial and every
`init_t`/`postgresql_t` denial on `nix_store_t`, the very denial a two-tier system
produces when a program loses its label. It now drops only denials the test provokes
on purpose, recognised by the file or process involved: the probe file, the program a
user built, and PID 1 refusing the `switch-to-configuration` of a never-activated
generation. The first run with the narrow filter failed on exactly that last refusal
(the test asserts it; the old filter had hidden it among everything else); with it
listed, both tests pass: one tier 639 s, two tiers 743 s (results `25-*`).

**"204 units, 0 warnings" was overstated.** rabbitmq and tomcat run unconfined although
Fedora has modules for them, and haproxy's program is not found at build time; the
checker saw none of it, because an unresolved program never warned and its name lookup
does not know their install locations. Two new warnings: `UNRESOLVED`, and
`UPSTREAM-POLICY` when a service runs unconfined while the policy has a daemon domain of
the unit's own name. A first version also tried the first word of the unit name and
flagged helper units (`NetworkManager-wait-online`, `fwupd-refresh`) that are
unconfined on Fedora too; dropped. Now 4 warnings: rabbitmq, tomcat, haproxy, and
`lvm-devices-import`, whose upstream unit calls `/usr/sbin/vgimportdevices`, absent on
NixOS (results `23`). Template units are still not checked; the report says so.

**Evidence that was not in the repository.** The GNOME enforcing run is a summary line
and a screenshot; the last raw log of the 25-service system predates its fixes. Claims
now say so (design §7, §8, `experiments/results/README.md`).

**Also fixed:** the one-off relabel was marked done even when `setfiles` failed (now it
runs again next boot); a live switch ignored failures of `load_policy`, `setfiles` and
the store relabel silently (now reported); the module refuses `filter-syscalls = false`,
on which the trust in user-built content rests; the policy version was given as 45.28,
a release that does not exist (it is rawhide 2f55041, v45.27 + 9 commits); the prior-art
notes misstated SENix as permissive-only and quoted its README unfairly; the design's
security section now states what a critical reader would raise (confined users with
Nix access, executing and mapping `bin_t`, name collisions in the closure, the
`initrc_t` unit scripts).

## 28. Migration of an optimised store, and an overhead benchmark (2026-12-08)

Two questions from the Discourse thread, tested on cloud VMs (a 16-core builder, a
target with 4 dedicated vCPUs). Scripts: `experiments/lab/migrate-optimised.sh`,
`experiments/bench/`.

**Enabling SELinux on a store that is already full of hard links** [verified], results
`26`. Plain NixOS installed; bob (an ordinary user) adds byte-identical copies of the
programs of sshd, nginx, chronyd, cron and auditd, and an empty file; a full
`nix-store --optimise` links each program to his copy (one inode each, 3 links; the
empty file shares an inode with 73 others). Then switched to `cloud-selinux` and
rebooted (a new boot id is required, see below):

- every program carries its Fedora entrypoint type, on the inode it shares with bob's
  copy (`httpd_exec_t`, `chronyd_exec_t`, ...); the empty file is `bin_t`;
- the five daemons run in their domains; enforcing; no denials but `dhcpc_hook_t`;
- `nix-store --verify --check-contents`: clean;
- the same after a second full optimise with the daemons restarted, and after a reboot;
- bob, logged in over SSH as `user_u:user_r:user_t`, runs his copies of nginx and sshd:
  `Permission denied` for both, with no AVC record. The policy says why:
  `dontaudit user_usertype exec_type:file { execute execute_no_trans }`; confined users
  may not execute any entrypoint type at all, and the refusal is not logged on purpose.
  A copy that shares a daemon's label is therefore useless to a confined user, and an
  unconfined user may enter any domain anyway (`sesearch`: `allow unconfined_t
  domain:process transition`).

The first two attempts were spoilt by the harness, not the system: the wait for SSH gave
up early or connected before the machine had gone down, and `systemctl restart` of five
units including auditd (which refuses manual restarts) restarted none. Now every
connection attempt is logged, a reboot only counts with a new boot id, and auditd is left
out of the restart. NixOS's coreutils have no SELinux support (`ls -Z` prints `?`), so
labels are read with `getfilecon`.

**Overhead, this prototype and SENix against plain NixOS** [verified], results `27`, table
in `27-bench-summary.md`. The same machine installed four times: plain and with SELinux,
on this prototype's nixpkgs and on SENix's (1f046a4, permissive: its documented starting
state). This prototype costs +5% boot and +4-12% on store-heavy work, with one outlier:
`ls -l` 2.6× with a wide spread, not explained. SENix costs 9× at boot (its relabel of
the whole store, which its README describes; the journal is silent from the switch root
to 93 s) and 2-20× on store-heavy work. SENix is an early prototype whose FUSE layer is
not yet tuned and which logged 14,736 denials during the run; the numbers describe its
current state, not what the design can reach.

## 29. Importable flake: aarch64 on real hardware, deploy tools, desktops in CI (2026-12-08)

**aarch64** [verified], results `28`. An arm64 cloud VM (Ampere Altra, UEFI) installed from
`experiments/user-flake`, the flake a user would write (`nixos-selinux` from GitHub,
nixpkgs followed, one line to enable). The first install came up without SELinux and
refused SSH logins. Two causes: arm64's defconfig lacks `CONFIG_SECURITY_SELINUX` (x86's
has it; nixpkgs' shared config only adds AppArmor), and the `rootcontext=` option on
the `/run/wrappers` tmpfs fails on a kernel without SELinux, so no setuid wrappers, so
`unix_chkpwd` missing, so PAM refuses. The module now builds the kernel with
`SECURITY_SELINUX` on non-x86 platforms (x86 keeps the stock kernel, hash unchanged) and
labels the wrappers with `restorecon` again, which degrades gracefully; a unit
`selinux-inactive` fails visibly when SELinux is configured but the kernel runs without.
After that: enforcing, the daemons in their Fedora domains, SSH logins
`unconfined_t`, 0 denials; the first boot labels 216,000 files in 21 s, a reboot finds
nothing to do (0.6 s).

One label differed from the policy: `/etc/resolv.conf.bak` (`etc_runtime_t`, expected
`net_conf_t`). openresolv copies resolv.conf there on its first update of a boot; the
unit now relabels both files after it runs.

**Deploy tools** [verified]. deploy-rs (magic rollback included) and colmena, both
building on the target, deploy the next generations (PostgreSQL in `postgresql_t`, a
boolean); the activation labels the new store paths; every check passes before and
after a reboot. The only constraint found: `nixos-anywhere --build-on remote` refuses
the target's unsigned derivations; `--phases kexec,disko` and `nixos-install` on the
target work.

**Flatpak** [verified]. A Flathub runtime installs and runs as a user; bwrap and the
sandboxed shell run as `unconfined_t`, as on Fedora with the targeted policy (Flatpak is
not confined there either). `/var/lib/flatpak` is `var_lib_t`, as on Fedora.

**`ls -l` (the open item of §28)** [verified, cause narrowed]. Not the policy:
enforcing and permissive time the same. Not exec. `ls -l` makes one `llistxattr` per
file (gnulib's ACL check), and a labelled file answers it with a non-empty list; the
module's SELinux-aware `ls` adds one `lgetxattr` per file (about +25% on 896
symlinks). `ls -1`, which skips both, costs what `true` does. So the cost is per-file
extended-attribute work that any SELinux system pays, Fedora included; where in the
kernel the remaining factor comes from (inline versus external xattr blocks on ext4,
say) was not separated.

**Desktops** [verified, CI with KVM]. The desktop test now also covers KDE Plasma
(SDDM, Wayland, with NetworkManager as on Fedora KDE), printing to a PDF queue
(cups-pdf) and Bluetooth (bluez' controller emulator `btvirt` through `/dev/vhci`; a
controller made by opening `/dev/vhci` alone answers nothing). Both desktops pass on
unstable and 26.11: session, apps, printing, Bluetooth, the service domains, no
denials across a reboot. Printing found two real gaps:

- NixOS keeps CUPS' configuration in `/var/lib/cups` (`/etc/cups` is a symlink to it)
  and recreates the spool on every start as `init_t`, so cupsd could write neither and
  did not start. `/var/lib/cups` is now upstream's `/etc/cups` (`pathAliases`), and
  the three directories are relabelled before cupsd starts.
- nixpkgs runs the cups-pdf backend through a shell script at the backend's path,
  which runs the setuid wrapper, which runs the real backend. Labelled by its path,
  the script entered `cups_pdf_t` itself, and the real backend could then not be run
  from within it (`execute_no_trans`; reproduced on the aarch64 machine, with
  `dontaudit` off). The labeller now treats such *launchers* generically: a shell
  script that only sets variables and execs one program, whose target (a setuid
  wrapper resolved to its store program) carries the same type, is plain store
  content, and the domain is entered at the program, as upstream does. A launcher
  whose target is generic (makeWrapper's `.foo-wrapped`) keeps its type, since it is
  then the only place the domain can be entered. Across both desktop closures the
  rule catches exactly this one script. cups-pdf's output directory,
  `/var/spool/cups-pdf-<instance>`, is Fedora's `/var/spool/cups-pdf`.

Three failures on the way were the test's, not SELinux': nixpkgs wraps
`gnome-shell` and `plasmashell` (the process is `.gnome-shell-wr`), so `pgrep -x`
waited out its hour; `pgrep -f` also matched the `su` that launched an app
(`initrc_t`); the bare `/dev/vhci` controller above. One harmless denial seen once in the two-tier test, PID 1 failing to
`getattr` a uevent socket udevd created in the initrd before the policy (and kept in
PID 1's descriptor store), is now `dontaudit`.

**CI and cache.** GitHub Actions: lint, build on x86_64 and aarch64 for unstable and
26.11, and the VM tests with KVM [verified: the first fully green run has all 16 jobs].
GitHub's aarch64 runners have no `/dev/kvm`: there the build runs and the VM test is
skipped; aarch64 is booted on a cloud machine instead. The job logs need a login,
so failures were reproduced on an x86 cloud machine without KVM (slow, but with the
whole log). What CI builds goes to the binary cache `nixos-selinux.cachix.org`
(signed by Cachix), which helps users whose nixpkgs revision CI has built; hence a
daily run. Dependabot updates the Fedora policy inputs, which now follow branches.

Not changed, on purpose: no upstream proposals (the kernel option belongs in nixpkgs'
shared config) until the module has users.

## 30. Who reads `~/.nix-profile` as `system_dbusd_t`, and the `jaq` denial (2026-12-12)

**What was seen** [verified by the owner, a desktop, GNOME, permissive]: `system_dbusd_t`
denied `read` on a user's `~/.nix-profile` (`user_home_t`, `lnk_file`), and `jaq` in
`initrc_t` denied `map` on a pipe. Odd, because the session bus runs as
`unconfined_dbusd_t` and the system bus never looks at homes.

**Sources read** [verified]. dbus-broker's launcher (`src/launch/launcher.c`) reads
`XDG_DATA_DIRS` only for `<standard_session_servicedirs/>`, the session scope; the system
scope uses fixed directories, not the environment. nixpkgs' `makeDBusConf` strips the
standard directories from `system.conf` and keeps them in `session.conf` ("because it
includes XDG dirs and therefore user Nix profile"). So the reader is a *session* bus that
runs in the system bus' domain. Fedora's policy has `dbusd_exec_t` lead to
`system_dbusd_t` from `init_t` and `initrc_t` (and to `unconfined_dbusd_t` from
`unconfined_t`). The owner's configuration uses Home Manager as a NixOS module:
`home-manager-<user>.service` is a system unit with `User=<user>` whose `ExecStart=` is a
one-file shell script (`hm-setup-env`, a login shell, so `XDG_DATA_DIRS` holds
`$HOME/.nix-profile/share`). The module labels such a script as an init script
(`compute-labels.py`, `unit_start_scripts`), so it runs as `initrc_t`. Its dconf step runs
`dbus-run-session dbus-daemon … dconf load` when no session runs yet (boot), and that
`dbus-daemon --session` enters `system_dbusd_t`. Its herdr settings merge runs
`jaq --slurpfile x <(…)`, and jaq tries to `mmap` the `/dev/fd/63` pipe.

**Reproduced** [verified, desktop VM test, `item8-desktop-4`]. The GNOME test gives
alice a `~/.nix-profile` with `nix-env --set` (gnome-text-editor, which has
`share/dbus-1/services` and `share/applications`) and runs a stand-in for Home Manager's
unit (`home-activation-alice`, `tests/lib.nix`: the same kind of `ExecStart=` script, the
same dbus-run-session and jaq calls):

- The script runs as `initrc_t`; the bus it starts is `system_dbusd_t`.
- Enforcing: **`dconf load` fails** ("Timeout was reached", while activating
  `ca.desrt.dconf`); the bus logs "Cannot set up inotify for
  `/home/alice/.local/share/dbus-1/services`: Permission denied". No AVC at all for the
  bus: `dontaudit application_domain_type non_security_file_type:dir { getattr open
  search }` hides that it may not enter the home. jaq: `map` denied on its own pipe
  (`initrc_t` → `initrc_t`, `fifo_file`, `mmap` returns `EACCES`); jaq then reads the pipe
  and succeeds.
- Permissive (as on the owner's machine): the silent directory denial lets the bus pass,
  and the next step is audited, exactly what the owner saw:
  `comm=dbus-daemon exe=…/dbus-1.16.4/bin/dbus-daemon syscall=openat
  name=/home/alice/.nix-profile/share/dbus-1/services`, `avc: denied { read }` on
  `.nix-profile` (`user_home_t`, `lnk_file`) and on `profile` in
  `~/.local/state/nix/profiles` (`gconf_home_t`, `lnk_file`); dconf load works. jaq:
  `mmap` returns `ENODEV`, as without SELinux (a pipe cannot be mapped).
- The same steps in alice's user manager (`systemd-run --user`, which is what
  `home-manager.startAsUserService = true` does): `unconfined_t`, the session's own bus,
  dconf and jaq work, no denial. The test asserts this.
- alice's GNOME session with the profile (D-Bus activation, `ReloadConfig` and a reload
  of both buses, a reboot): no denial. The session bus (`unconfined_dbusd_t`) reads
  `~/.nix-profile` freely.

**Verdict.**
- The `~/.nix-profile` denial is a symptom, not the problem: a per-user session bus
  started from a system unit lands in `system_dbusd_t`, which may not enter homes at all.
  A label on `.nix-profile` would not help (the bus may not even search the home, and
  the chain continues through `~/.local/state`); no label fix exists. In enforcing mode
  the real effect is that Home Manager's dconf settings fail to load at boot (Home
  Manager runs its activation with `set -eu`, so the rest of that activation would stop
  there too [unverified: not run with Home Manager itself]).
- The fix is configuration, in the user's flake, not here:
  `home-manager.startAsUserService = true`. Documented in the README ("When something
  is denied"). Keeping the module's init-script rule but exempting units with a
  non-root `User=` was considered and not done: such a script would then run as
  `unconfined_service_t`, and daemons it starts would no longer enter their domains;
  exempting Home Manager by unit name is per-application configuration. **Revised on
  2026-12-13 (§36)**: the module now exempts units that run as a *login* user, which
  leaves the units of system users, whose daemons that objection is about, as they were.
- jaq: harmless. A pipe cannot be mapped (`ENODEV` without the denial); jaq falls back to
  reading it. It also disappears with `startAsUserService`.

**For the owner** [open]: on that desktop, to confirm it is the same,
`sudo ausearch -m avc,syscall -i -c dbus-daemon` and `sudo ausearch -m avc,syscall -i -c jaq`
(the PROCTITLE should read `dbus-daemon --nofork --print-address 4 --session` and
`jaq … --slurpfile … /dev/fd/63`), and `systemctl status home-manager-<user>.service`.

## 31. Timers, odd files, a race at nsncd's socket: what the 2026-12-12 tests found (2026-12-12)

Seven additions were tested together (timers' units run in the VM tests, odd files
through the full relabel, template units in the prediction, a collisions report,
`selinux-why`, `policy-diff`, the `~/.nix-profile` record of §30). Four real defects
came out; each is fixed with a test.

- **update-locatedb failed every night in enforcing mode.** NixOS writes the database to
  `/var/cache/locatedb`; updatedb (`locate_t`) creates the new one in `/var/cache`
  (`var_t`), which it may not write. Found by running the timers' units. The database
  now defaults to Fedora's place, `/var/lib/<plocate|mlocate>/` (`locate_var_lib_t`).
- **The full relabel died on an immutable file whose name is not UTF-8**
  (`UnicodeDecodeError` reading lsattr), and counted a file with a newline in its name as
  failed (setfiles splits that message over two lines). The pass would have started
  again on every boot until it gave up. Found by the odd tree. Fixed in tools/relabel.py.
- **A changed alias in file_contexts.subs relabelled the directory it stands for.**
  Fedora added `/var/named/chroot/var = /var`; `/var` counted as too broad, and every
  machine would have been told to `touch /.autorelabel` at that policy update. Found by
  policy-diff on the previous update. Only the files below the alias change labels now.
- **chrony's NetworkManager dispatcher script was denied `dac_override`**, once in five
  desktop runs. The audit event (`ausearch -a`): `connect()` from the script's own shell,
  i.e. glibc's NSS client reaching nsncd. nsncd binds its socket and only then makes it
  0777; in between it is 0755 and owned by `nscd`, and a root client in a domain
  without `dac_override` (Fedora's `NetworkManager_dispatcher_chronyc_t`) is refused;
  glibc then reads `/etc/passwd` itself, so nothing broke but the log. NixOS restarts
  nsncd on every network change, just when the dispatcher scripts run (seen in the
  journal: three restarts for three `nmcli networking off/on`). Fix: `UMask=0000` for
  nscd.service (nsncd creates no other file). Upstream fix [not filed; no upstream PRs
  yet]: nsncd could set its umask before `bind`.

Also seen: a failed test's denial now shows its whole audit event (SYSCALL, PATH,
PROCTITLE), which is how the last one was found.

## 32. Keeping confined logins out of Nix (2026-12-13)

**The gap** (design §6): the Nix daemon and its builds are unconfined (`nix_daemon_t`), so
a login mapped to a confined SELinux user (`user_u`, `staff_u`) who may use the daemon can
have anything run outside their confinement. Closing it with policy would mean confining
the daemon and its builders, the one substantial piece of policy NixOS would have to write
and maintain itself (roadmap C5). The configuration route (roadmap D5): keep those users
away from the daemon.

**What Nix offers** [verified, nixpkgs `nixos/modules/config/nix.nix`, Nix's daemon]:
`allowed-users` and `trusted-users` are allow lists only (names, `@group`, `*`); there is
no "everyone but". Other NixOS modules add to them (nix-serve:
`extra-allowed-users = [ "nix-serve" ]`).

**The option** `security.selinux.nixForConfinedLogins` (default `true`, i.e. as before).
With `false` the module sets `nix.settings.allowed-users` to every user declared in
`users.users` except the confined logins: a declared user is one if pam_selinux would map
them to anything but `unconfined_u` (own entry in `logins`, else a `%group` of theirs, a
confined one winning, else `__default__`), counting only normal users and explicit
mappings (system users run as their unit says; root always keeps Nix). Users declared
nowhere (imperatively created, `DynamicUser=`) are refused too: they cannot be told
apart. The build fails if any setting lets a confined login in after all: `*`, the name
or a group of theirs in `allowed-users`, `trusted-users` or their `extra-` variants
(trusted users are always allowed in). Check `assertions` covers the computed list and
three such leaks; the message for one:
`security.selinux.nixForConfinedLogins = false, but nix.settings lets the confined login
bob use the Nix daemon after all: ...`.

**Tested** [verified, VM test `enforcing-system-trust`, which now runs with it]: bob
(`user_u`) and carol (`staff_u`) cannot `nix-store --add`; the daemon logs `user 'bob' is
not allowed to connect to the Nix daemon` (Nix refuses; no SELinux denial involved);
alice (unconfined) still adds and builds (the "what a user builds" subtest), bob still runs
what alice built. Passed on the first run with it (`.lab` log `d5-system-trust-2`); the
daemon's journal: `error: while processing connection: user 'bob' is not allowed to
connect to the Nix daemon`, the same for carol.

Not the default: it takes Nix away from those users, which is a lot of friction while the
module is new; whoever maps users to confined SELinux users can decide that with one line.

## 33. NixOS' `/etc` overlay and nixos-init, enforcing (2026-12-13)

Roadmap B2. With `system.etc.overlay.enable`, `/etc` is an overlay: below, an erofs
image of its entries (composefs: metadata only, the data of larger files stays in the
store); with a mutable `/etc`, an upper directory `/.rw-etc/upper` on the root file
system. nixos-init (`system.nixos-init.enable`) replaces NixOS' activation at boot and
requires the overlay. Neither worked with the module: NixOS builds the image without
labels.

**What the overlay means for labels** [verified: policy, kernel documentation and
source (prior art notes 5(d)), a scratch image]:

- erofs and overlayfs are `fs_use_xattr`: an entry of the image without
  `security.selinux` is `file_t`, and the image is read-only.
- Labelling through the overlay copies the file up (the upper copy gets the lower file's
  label first). `setfiles -F /etc`, as the module ran it on every boot and switch, would
  put a copy of every entry of `/etc` into the upper directory, a symlink into the store
  whole. A file in the upper directory hides the one below for good, also what later
  generations bring. So the labels have to be in the image.
- overlayfs checks each access to a layer also against the credentials of whoever
  mounted it: the kernel in the initrd, the switch at a switch.
- `composefs-info dump` prints an image's payloads (the data's paths) mangled, so NixOS'
  image cannot be taken apart and put together again with labels.

**Done.**

- The module builds the image itself (`system.build.etcMetadataImage`, which both the
  bootspec and a switch use): NixOS' steps (`build-composefs-dump.py`, `mkcomposefs`)
  with one between them, `tools/label-etc-image.py`, which gives each entry of the dump
  the label its `/etc` path has for its file type (libselinux, the generation's own
  `file_contexts`). The same derivation builds the image without labels and compares it
  byte for byte with NixOS' own, found through
  `options.system.build.definitionsWithLocations`: a nixpkgs that builds the image
  differently stops the build, and one that moves it fails an assertion. 26.11 and
  unstable have the same steps, and the same nixos-init (module and package).
- The upper directory is labelled as `/etc` (alias), and never through the overlay: the
  initrd labels `/.rw-etc` directly on every boot (with the work directory, which each
  mount of the overlay makes anew), and `tools/relabel.py` now leaves every other file
  system below a walk out of it unless it is walked itself, `/etc` as `/boot`. Before,
  a `--since` root below such a mount was walked through it.
- A switch mounts the new image; the `setfiles -F /etc` after it finds every entry of the
  image labelled and copies nothing up.
- Users. userborn runs `unconfined_service_t` and writes `passwd`, `group` and `shadow` as
  `etc_t` (`var_lib_t` in `/var/lib/nixos`), with or without the overlay: without it the
  next boot's relabel of `/etc` corrected that, until then a switch that added a user
  left `/etc/shadow` as `etc_t`. A `restorecon` of its files right after it
  (`ExecStartPost`) fixes it. Where it keeps them outside `/etc` (an immutable `/etc`:
  `/var/lib/nixos`), and systemd-sysusers' `/var/lib/nixos/etc`, are aliases.
- The image below `/run` is `<<none>>` in `file_contexts.local`, so that `restorecon -R
  /run` leaves it alone, and it is left out of `relabel-extra.d`.
- nixos-init has no `initrd-find-nixos-closure` (so no `/nixos-closure`) and no
  `initrd-nixos-activation`: it activates in `initrd-switch-root.service`, in the process
  that switches root, and NixOS' activation scripts do not run at boot (they still do at
  a switch). The initrd units find the system as nixos-init does (the last `init=`,
  resolved in `/sysroot`) and run before that unit; `/bin` and `/usr`, where nixos-init
  makes `/bin/sh` and `/usr/bin/env` anew on every boot, are listed in `relabel-extra.d`
  for systemd. nixos-init also remounts the store with `boot.nixStoreMountOpts`, `nosuid`
  included, after which nothing can clear the flag: its bootspec extension gets the list
  without `nosuid` [verified: `Remounting /nix/store with x-initrd.mount,ro,nodev`].

**Tests.** Three new VM tests: `etc-overlay` (mutable, userborn; the whole enforcing test
on it, then a switch to a second generation and back, and a reboot),
`etc-overlay-immutable` (userborn, systemd-networkd and -resolved, sshd with its host key
in `/var/lib/ssh`; a switch to a generation with a new `/etc` entry, a boolean and a
user, back, and a reboot), and `nixos-init` (the immutable one, booted by nixos-init).
Each time: `/etc` shows the generation's image, its entries labelled, and is the only
overlay of an image; `restorecon -R -n -v` finds nothing in `/etc`, `/var/lib/nixos`,
`/.rw-etc`; userborn's files have their types; nothing of the image in the upper
directory (no link into the store, no metadata copy); daemons in their domains; no
denials. All three pass, and `enforcing` still does [verified: `.lab` logs
`etc-overlay-mutable-4`, `etc-overlay-immutable-4`, `etc-overlay-nixos-init-3`,
`etc-overlay-enforcing-2`; builder without KVM]. On the mutable overlay that includes
three full relabels (the first boot, after a boot without SELinux, `/.autorelabel`):
each walks `/` without `/etc` and labels the upper directory where it lies.

What the test runs found [verified]:

- systemd tried to relabel the read-only image right after loading the policy (199 lines
  `Unable to fix SELinux security context of /run/nixos-etc-metadata/...: Read-only file
  system` on an immutable boot): the initrd's list for `relabel-extra.d` skipped
  `/run/nixos-etc-metadata` but not the same mount seen through `/sysroot/run`, the bind
  mount of `/run`. Fixed; the tests assert the journal has no such line.
- At a switch erofs mounts the image file itself, without a loop device; userborn does
  not delete a user a switch removes, it locks the account. (Both were wrong assumptions
  of the test.)
- The lab's `/persist-root`, a bind mount of `/` that shares mounts with `/`, showed an
  overlay of `/etc` as well, after the test's switches another one than `/etc`
  [verified: selinux-why found the probe file on both, and named neither]. NixOS' switch
  mounts the new overlay below the one at `/etc` and unmounts that one, nowhere else
  [inferred from its script]: two overlays on one upper directory, which overlayfs
  leaves undefined. The mutable test makes `/persist-root` private; the tests assert that
  `/etc` is the only overlay of an image.
- On an immutable `/etc` sshd's key generation cannot write to `/etc/ssh` at all (NixOS,
  not SELinux). Keys kept elsewhere need `/etc/ssh`'s labels: `ssh_keygen_t` may not
  create files in `var_lib_t`, nor `sshd_t` read them. A `pathAliases` entry does it
  (README).

Not fixed, seen on the way: every boot, with or without the overlay, systemd logs `Unable
to fix SELinux security context of /run/credentials/systemd-journald.service:
Read-only file system`: the same list names the read-only credential mounts below
`/run`. Harmless. And the policy build looks a candidate alias derived from
`environment.etc` up as a directory (`matchpathcon -m dir`): for a file (a source outside
the store for `/etc/passwd`) it sees `/etc`'s `etc_t`, not `passwd_file_t`, and drops the
alias as having nothing to gain. The module states the aliases it needs for userborn and
sysusers itself. On an immutable `/etc`, every boot systemd-tmpfiles fails to create
`/etc/credstore` and `/etc/credstore.encrypted`, and NixOS' activation `/etc/nixos`
(NixOS, not SELinux).

## 34. Image-based systems: the store labelled while the image is built (2026-12-13)

The question: SELinux enforcing on an image-based NixOS, whose store is a read-only file
system image built ahead of time (nixpkgs' `image.repart`, erofs). The labeller of
design 3.3 cannot write there, so the image writer has to. Design: 3.13.

**Sources read** [verified; nixpkgs c555305, systemd 262.2, erofs-utils 1.9.4,
libselinux 3.11, squashfs-tools 4.7.5, squashfs-tools-ng 1.3.2]:

- `image.repart` runs `systemd-repart` offline. A read-only file system is filled through
  a copy in a temporary directory and made by the `mkfs.erofs` it finds on `PATH`, with
  `SYSTEMD_REPART_MKFS_OPTIONS_EROFS` (`image.repart.mkfsOptions`) appended. nixpkgs
  builds erofs-utils without libselinux (`selinuxSupport ? false`), and without it
  `--file-contexts` is an error: an image cannot come out unlabelled by mistake.
- `mkfs.erofs --file-contexts` looks every file up as `/<mount point>/<path in the
  image>` and ignores the source files' own `security.selinux`. A file whose lookup
  finds nothing or `<<none>>` gets no label at all. `--mount-point` works without
  Android support.
- libselinux normalises the path (double and trailing slashes), applies `.subs_dist` and
  `.subs`, and takes an exact path among the specifications of the deepest directory node
  before any regular expression (`lookup_check_node`). It reads `file_contexts.bin`
  instead of the text when the `.bin` is not older (in the store both date from 1970), so
  a changed copy must not carry the `.bin` files.
- mksquashfs has no file contexts. Labels can only come from a pseudo file (an `x` entry
  per file), and `-xattrs-add` for a default cannot be combined with those for the same
  name ("Duplicate xattr name"). gensquashfs (squashfs-tools-ng) takes a label file
  (`--selinux`) when built with libselinux; nixpkgs builds it without, and neither
  systemd-repart nor nixpkgs' `make-squashfs` uses it. Not done.
- NixOS tests evaluate their nodes with read-only `pkgs`, so an overlay of erofs-utils was
  not an option; `image.repart.package` is.

**Built**: `tools/image-file-contexts.py` writes the policy's `file_contexts` with the
store's `<<none>>` line replaced by the store default and every path of the manifest as
an exact path (empty files left to the default, `$toplevel/init` labelled as systemd's
program, blanks in names as `\x20`), with a logic test (`tests/image-file-contexts.py`,
`just test-applier`). The module points `image.repart.package` at systemd-repart with an
erofs-utils with SELinux first on its `PATH`, and sets the mkfs options; the verity store
(`/usr`, its `nix/store` bind mounted to `/nix/store`) gets the alias `/usr/nix = /nix`.
With `store.readOnlyImage` (derived from the store's file system) nothing labels the
store at boot, on a switch or after the optimiser.

**The images, checked before booting them** [verified, build host]: the store partition
of each test image, mounted from the raw image, has 48,313 entries, and every one carries
what the labeller would give it on a running system: 8,132 the manifest's label (sshd
`sshd_exec_t`, the system's init `init_exec_t`, 7,294 kernel modules
`modules_object_t`, ...), the rest `bin_t`, the store's own directory `bin_t` (one tier).
The verity partition's root is `usr_t`, its `nix` `bin_t`.

**VM tests** [verified, no KVM; nixpkgs unstable and 26.11]: `image-store` (an ESP with
systemd-boot and the UKI, the store an erofs partition of its own, an empty ext4 root)
boots enforcing; the first boot labels the root once ("relabelling / -e /dev -e
/nix/store -e /proc -e /run -e /sys", 1 s), the second boot nothing. `image-store-verity`
(nixpkgs' verityStore: the store in a dm-verity `/usr`, a tmpfs root, the UKI started by
the firmware) the same, with the tmpfs root labelled on every boot (1 s). In both:
daemons in their domains, logins (alice `unconfined_t`, bob `user_t`), the store
scanned in the VM (48,313 entries on unstable, 48,329 on 26.11, 0 wrong), nothing
outside the store without the label the file contexts give it, `selinux-audit` without
a mismatch, the timers' units run, no denials and no failed units on either boot, and
nothing tried to write a label into the store.

**Found by the verity test**: on its tmpfs root the initrd told the user on every boot
to persist `/var/lib/selinux`. Where no file system keeps labels across a reboot there
is nowhere to persist it; the message now needs one in `fileSystems`.

**Ubuntu 24.04 breaks `image.repart` builds**: systemd-repart runs under
`unshare --map-root-user` inside the build sandbox, and Ubuntu keeps user namespaces from
programs without an AppArmor profile (`unshare: write failed /proc/self/uid_map:
Operation not permitted`). The lab host needed `kernel.apparmor_restrict_unprivileged_userns=0`,
and so does the VM test job on GitHub's runners (the lint job sets it already, for
`test-applier`).

Not covered (design §8): squashfs, store images built without the file contexts,
specialisations inside an image, a store in a subvolume or in several erofs partitions
mounted differently, a read-only root holding `/etc` (B2).

## 35. rabbitmq confined, tomcat left unconfined on purpose (2026-12-13)

The owner's rule for both: no policy of our own, and no mapping that would need upkeep
when nixpkgs, NixOS or Fedora change.

**rabbitmq** [verified, VM tests `enforcing` (unstable, 26.11), `etc-overlay`,
`enforcing-system-trust`]. nixpkgs installs it with upstream's `make install` and
`RMQ_ERLAPP_DIR=$out`: the package is the Erlang application directory, which Fedora
installs at `/usr/lib/rabbitmq/lib/rabbitmq_server-<version>`, and Fedora's file
contexts give `…/rabbitmq_server-.*/sbin/rabbitmq-server` `rabbitmq_exec_t`, for any
version. NixOS' unit starts `<package>/sbin/rabbitmq-server`. One equivalence states
that (`modules/selinux.nix`, next to slapd's). Should nixpkgs ever move the program,
the service falls back to unconfined, the build-time check reports it again
(UPSTREAM-POLICY) and the VM tests fail. nixpkgs moves `sbin/` into `bin/` and leaves
a link; an equivalence followed a link only in its last component, so the labeller now
resolves the whole path (`Equivalences`, `tools/compute-labels.py`). At build time the
real file, `bin/rabbitmq-server`, gets `rabbitmq_exec_t`, and the check predicts
`rabbitmq_t`.

The rest needs nothing: the state (`/var/lib/rabbitmq`) and the logs
(`/var/log/rabbitmq`) are where Fedora has them; AMQP (5672) and the management plugin
(15672) are `amqp_port_t`, Erlang distribution (25672) `rabbitmq_port_t`, epmd (4369)
`epmd_port_t`, all in `rabbitmq_t`'s rules. epmd is a unit of its own (NixOS'
`services.epmd`), `unconfined_service_t`, as on Fedora (`/usr/bin/epmd`, `bin_t`).

The system of `enforcing` (and of the tests built on it) runs rabbitmq with the
management plugin: the daemon in `rabbitmq_t`; a durable queue declared over HTTP, a
message published over AMQP (amqpcat) and read back over HTTP; `rabbitmqctl status` as
the rabbitmq user. One denial at each start: `beam.smp` asks for `execmem`, an anonymous
read-write-execute page (`mmap(NULL, 4096, PROT_READ|PROT_WRITE|PROT_EXEC)`: Erlang's
JIT, asmjit, finding out whether it may have one), is refused, and maps its code twice
through shared memory instead (`rabbitmq_tmpfs_t`, which Fedora's policy provides for).
Fedora logs the same; the test lists it as known, by program and permission. Two runs
were lost to the test itself: rabbitmq 4 refuses transient non-exclusive queues
(`transient_nonexcl_queues`, HTTP 400), which its first version declared.

**tomcat** left unconfined on purpose. Fedora runs `/usr/libexec/tomcat/server`
(`tomcat_exec_t`) in the foreground and keeps its files in `/var/lib/tomcat`,
`/var/cache/tomcat` and `/var/log/tomcat`. NixOS' unit forks `startup.sh`
(`Type=forking`) and assembles one tree, `/var/tomcat` (`baseDir`, which a user can
move), at every start: its `preStart` links configuration, libraries and web
applications from the store into it, and the logs are inside it. Confining it would
take an equivalence between two programs that do different things and aliases for a
layout NixOS' tomcat module owns: upkeep whenever that module changes. The build-time
check keeps reporting it (UPSTREAM-POLICY).

**The service matrix**, rebuilt for this [verified]: 216 services (template units by
the instances the system names), 3 warnings: tomcat (UPSTREAM-POLICY), haproxy and
`lvm-devices-import` (UNRESOLVED, as before); rabbitmq is no longer reported. The
rebuild first failed: `checks.domains = "warn"`, which the matrix uses, had not
evaluated since the root flake (2026-12-08). In that mode the activation script named
the domain report's store path, the report is computed from the labels, and the labels
from everything the activation script refers to: infinite recursion (Determinate Nix's
parallel evaluator hung on it instead, for over an hour). The script now reads the
report through the link the system has to it (`$systemConfig/selinux/domains`), and the
check `domain-check` builds a system in that mode; the matrix is not in CI.

## 36. Home Manager's activation: the units of login users are not init scripts (2026-12-13)

**What was seen** [verified by the owner, NixOS 26.11, enforcing, Home Manager as a
NixOS module]: `home-manager-<user>.service` failed after about 25 s in its
`dconfSettings` step ("Timeout was reached" while activating `ca.desrt.dconf`). The
session bus it started with `dbus-run-session` ran as `system_dbusd_t`: `read` on
`~/.nix-profile` denied, the inotify on `~/.local/share/dbus-1/services` refused without
an AVC (dontaudit). §30 in enforcing mode on the owner's machine, which does not set
`startAsUserService`.

**Options weighed.**
- `home-manager.startAsUserService = true` in the user's configuration (§30's answer):
  works, but every user of Home Manager would have to know it.
- Exempting Home Manager's units by name: per-application configuration.
- A session-bus domain for buses started from `initrc_t`, or a transition rule: policy
  of our own.
- Running the units of login users in the user's own login domain (`SELinuxContext=`
  with the context their login gets: `unconfined_t` for an unconfined user, `user_t`
  for a confined one). The policy allows it (`init_t` may enter `unconfined_t`,
  `user_t` and `staff_t`; `bin_t` is an entrypoint of each), and it is the most faithful:
  the activation would run as when the user runs it. But it needs a context per login
  (SELinux user, role, range), a drop-in outside `systemd.services` (a module cannot add
  settings to the units it selects by reading `systemd.services`: infinite recursion),
  the build-time check taught `SELinuxContext=`, and it would confine the units of
  confined users that work today. Not done.
- Treating the scripts of units that run as a login user as programs, not as init
  scripts: done.

**The change** (`modules/selinux.nix`: `loginUserUnits`; `tools/compute-labels.py`:
`--program-unit`). A unit whose `User=` is an account with `isNormalUser` has its start
script labelled as a program (`bin_t`): NixOS' `script =` wrappers and hand-built
`ExecStart=` scripts alike, such as Home Manager's `hm-setup-env`. It runs in
`unconfined_service_t`, as on Fedora any unit whose program has no policy. That domain
has four process transitions in Fedora's policy (abrt's helper, chronyc, the container
runtime, passwd) and none for `dbus-daemon`, so the session bus stays in it; it has the
same 136 named type transitions for what it creates in a home as `initrc_t`, so what the
activation creates is labelled as before. The units of system users (nginx, postgres,
...) are unchanged: their scripts are init scripts, their daemons enter their domains.
The cost: a daemon that a login user's unit starts through a script stays unconfined
(the build-time check names it, UNCONFINED, when the script starts it by absolute path).

**Tested** [verified, desktop VM test (GNOME, unstable), with §30's stand-in]: the
stand-in runs as `unconfined_service_t`; `dconf load` and jaq work; the only denial is
jaq's `map` on its pipe (as in `initrc_t`: a pipe cannot be mapped, jaq reads it
instead), listed as known. The same steps in alice's user manager
(`startAsUserService`): `unconfined_t`, no denial, as before.

## 37. The units of login users run as the login (2026-12-13)

The owner asked for "proper domains" for what ran in `initrc_t`, `system_dbusd_t` or
`unconfined_service_t` (Home Manager's activation, NixOS' unit scripts, session buses),
without policy of our own and without anything that names an application. What Fedora's
policy has for it, without new rules: the context a login gets when systemd starts it.
`user@.service` runs `systemd --user` with `PAMName=systemd-user`, and `pam_selinux` in
that PAM service sets the context from `contexts/users/<SELinux user>`, the line for
`system_r:init_t:s0`: `unconfined_r:unconfined_t`, `staff_r:staff_t`, `user_r:user_t`.
`init_t` may enter every `login_userdomain`, and `system_r` every user role. [verified,
sesearch and the policy's context files]

**The change** (`modules/selinux.nix`: `loginContextUnits`; `tools/predict-domains.py`:
`--login-unit`). Of the units that run as a login user (§36), those whose every command
(`ExecStart=`, `ExecStartPre=`, ... `ExecStopPost=`) is a script written for them, a
NixOS `script =` wrapper or a store file of its own (`writeScript`, Home Manager's
hm-setup-env), get a drop-in `PAMName=selinux-login-unit`. That PAM service has
`pam_selinux` (close, open) for the session and nothing else of one: no `pam_env` (the
unit's environment stays its own), no `pam_loginuid`, no logind session; `account` is
`pam_permit` (the unit ran as that user before as well), `auth` and `password` are
`pam_deny`, so nothing can authenticate through it (systemd ignores a failed
`pam_setcred`, checked in its source). The drop-ins come from a package in
`systemd.packages`: the units are chosen by reading `systemd.services`, which therefore
cannot be where they are set (infinite recursion).

A unit of a login user that runs a program does not get it: a login's domain may enter
`bin_t`, `shell_exec_t`, `usr_t` and a few more, not a daemon's program, so forcing the
context would make a confined program fail to start (`nginx -v` as carol: `httpd_exec_t`
is no entrypoint of `staff_t`). It keeps the domain the policy gives the program,
`unconfined_service_t` if none, as on Fedora. Units that set `PAMName=` or
`SELinuxContext=` themselves are left alone, and so are commands run with other
credentials (`+`, `!`).

The build-time check knows these units: it checks the transition from `init_t` into the
login's domain and the entrypoint (`Policy.enter`) instead of a type transition, reports
the unit in that domain, and expects no daemon domain of what it runs (it runs as the
user would).

This reverses what §36 left undone, for the reason it gave: the context per login need
not be computed by the module, `pam_selinux` takes it from the policy as for any login.
What §36 counted as a cost, that the units of confined users would be confined, is the
point: they run as their user does.

**Tested** [verified, VM tests on unstable]: `enforcing`: a unit of carol (`staff_u`)
whose `script =` prints its context runs as `staff_u:staff_r:staff_t:s0`, one of bob
(`user_u`) as `user_u:user_r:user_t:s0`, and carol's unit that runs `nginx -v` keeps
`httpd_t` and gets no `PAMName=`; the build-time report agrees for all three.
`desktop` (GNOME, alice unconfined): §30's stand-in for Home Manager's unit runs as
`unconfined_t`, `dconf load` and jaq work, no denial: jaq's `map` on its pipe, §36's
known denial, is allowed to a user's domain (`allow userdomain userdomain:fifo_file
map`), and the entry is gone from the known list. The bus the stand-in starts itself, as
Home Manager's dconf step does when no session runs (`dbus-run-session`), runs as
`unconfined_dbusd_t` (§30, §36: `system_dbusd_t`). `desktop-plasma` (Plasma, alice
unconfined): the same; both pass without a denial, also after a reboot. `domain-check`
and `minimal-system` build.

## 38. A confined administrator: staff_u on GNOME, and nixos-rebuild from sysadm_t (2026-12-13)

The owner asked for their own login to be confined, as Fedora documents it: `staff_u`,
the session in `staff_t`, `sudo` into an administrator role. The module had the parts
(`security.selinux.logins`, and for `staff_u` the sudo rule `Defaults:<user>
role=sysadm_r, type=sysadm_t`), and the server test logged carol in over ssh as
`staff_t` and took her to `sysadm_t`. Not tested: a desktop session, and administering
NixOS from `sysadm_t`.

**A desktop session as staff_u** (VM test `desktop-staff`: GNOME as in `desktop`, alice
mapped to `staff_u`). The first run never got a session: alice's user manager refused
`gnome-session-init-worker` (`staff_t`) the `start` of `gnome-session@.target`, and
then GDM's greeter (`xdm_t`) the same for its own session, both on `bin_t`. GNOME
installs its user units in `share/systemd/user` (gnome-session's `lib/systemd/user` is
a symlink to it; systemd also searches `$XDG_DATA_DIRS/systemd/user`), and the labeller
took that for `/usr/share/systemd/user`, which no file context names. Fedora installs
user units in `/usr/lib/systemd/user`: `systemd_unit_file_t`, GNOME's and Plasma's
`xdm_unit_file_t`. `staff_t` may start `systemd_unit_file_type`, `xdm_t` its own
`xdm_unit_file_t`, `unconfined_t` anything, which is why the unconfined desktop never
showed it. The fix is generic (`tools/compute-labels.py`: `fhs_path`): a package's
`share/systemd/user` is looked up as `/usr/lib/systemd/user`, as its `lib/systemd/user`
already was.

With the labels right, alice's session comes up as `staff_u:staff_r:staff_t:s0`,
applications start in it, printing and Bluetooth work, and `sudo` takes her to
`staff_u:sysadm_r:sysadm_t` (`sudo -r unconfined_r -t unconfined_t`: `unconfined_t`)
[verified, `desktop-staff`, unstable]. The desktop tests log alice in over ssh now, not
with `su`: `su` keeps the test shell's context (`unconfined_t`), and a confined user's
session bus and user manager reset such a client's connection.

Home Manager's activation (§37's stand-in) runs as `staff_t`, in alice's user manager
and as a system unit, but the bus the system unit starts for `dconf load`
(`staff_dbusd_t`) cannot start dconf's service: `dconf load` times out (25 s). That bus
starts what it activates in the login's domain (`type_transition staff_dbusd_t
bin_t:process staff_t`), and the policy does not allow that transition `noatsecure`
(nor `user_dbusd_t`, `sysadm_dbusd_t` and `xguest_dbusd_t` theirs), so the kernel makes
the exec secure (AT_SECURE), and in a secure exec GLib ignores
`DBUS_SESSION_BUS_ADDRESS` (gio/gdbusaddress.c, 2.90.1): the service never reaches the
bus that started it. `unconfined_dbusd_t` is an `unconfined_domain_type`, which may enter
any domain `noatsecure`; that is why the unconfined desktops never showed it [verified,
sesearch, GLib's source]. Fedora does not run into it: its session bus is dbus-broker,
which has the user's service manager start the services, from the login's domain,
without a transition. NixOS' default is dbus-broker too (`services.dbus.implementation`),
and the steps in alice's user manager, on her session's bus, load their settings.
dbus-run-session starts a dbus-daemon, which starts services itself. Running the unit
otherwise would not help: as an init script it loads nothing either (§30:
`system_dbusd_t` cannot enter homes), and it would run what the login can write
(`hm-setup-env` is a login shell: `~/.profile`) in an unconfined domain. Within the unit,
only policy fixes it.

With `noatsecure` allowed, `dconf load` works, and the test found a second refusal: both
of alice's buses, the one the unit starts and her session's own (`dbus-broker-launch`,
reading its configuration again), were refused `read` on `~/.nix-profile`. NixOS puts
`~/.nix-profile/share` in `XDG_DATA_DIRS`, where a bus looks for services, and the link
is `user_home_t`. A session bus may follow the links of the XDG directories
(`gnome_home_type`: `~/.local`, `~/.config`) and may manage `user_home_t` directories,
but may not read this link, so the services of a nix-env profile stay unknown to a
confined login's buses. No label by name would hold: Nix replaces the link through a
temporary name [verified, `desktop-staff` with the checks reporting instead of failing,
sesearch].

Each gap can be avoided by configuration: `home-manager.startAsUserService = true` runs
the activation in the login's user manager, on the session's bus (the stand-in's first
run), and `nix.settings.use-xdg-base-directories = true` moves the link to
`~/.local/state/nix/profile`, which is `gconf_home_t`, a `gnome_home_type`. The owner
chose two rules instead, which spare every confined login both settings
(`modules/selinux.nix`: a login's session buses; design 3.7): `allow <role>_dbusd_t
<role>_t:process noatsecure` for user, staff, sysadm and xguest, and `allow
session_bus_type user_home_t:lnk_file read_lnk_file_perms`. Neither names a package. The
first gives nothing away (the bus is the login's own: the login starts it and hands it its
environment); the second adds following links to what a session bus may already do with
`user_home_t` directories.

One more refusal is Fedora's own, and stays: the programs of the session (GTK
applications, GNOME Shell, libcamera's camera manager) open `/dev/udmabuf`, and Fedora's
policy does not let `staff_t` use `dma_device_t` (it hides only `getattr`). They work
without it; the test knows the denial (`KNOWN`).

With both rules the test passes [verified, `desktop-staff`, unstable]: Home Manager's
steps load their settings as `staff_t`, in alice's user manager and as a system unit
with a bus of its own, without a denial; after a reboot, with both buses reading their
configuration again, nothing is denied beyond the known `udmabuf`.

**Administering NixOS from sysadm_t.** `sudo nixos-rebuild switch` as root does three
things: it builds (as root Nix opens the store itself if it may write `/nix/var/nix`,
`var_lib_t` here, which `sysadm_t` may), sets the system profile with `nix-env`, and
starts the switch as a transient unit through `systemd-run`. The server test now has
carol do the same three (`admin-rebuild`: a derivation of its own, new each time; the
system profile; `switch-to-configuration test` started as nixos-rebuild starts it).

All three work [verified, `enforcing`, unstable]: `sudo admin-rebuild` runs as
`staff_u:sysadm_r:sysadm_t:s0`, opens the store itself (`store: local`), builds, sets the
profile and switches, with no denial beyond the known list. (`admin-rebuild` prints the
context from `/proc/self/attr/current`: nixpkgs' plain coreutils are built without
SELinux, and their `id -Z` refuses to run.)

`staff_u` may also take `unconfined_r` (`seinfo -u staff_u`: `staff_r sysadm_r
system_r unconfined_r`), so what only works unconfined is `sudo -r unconfined_r -t
unconfined_t <command>` (tested in `desktop-staff`).

## 39. Enforcing mode cheap to keep: no full relabel between generations (2026-12-13)

The owner asked that enforcing mode be cheap to keep: labels that survive generations, so
that no one faces the 18-minute relabel again, and a test that fails on any denial. Their
18 minutes were the first boot with SELinux, which labels every file once, whatever
anyone does; the walk of a laptop's home on LUKS dominates it (relabel.py: 825 s in one
run, 432 s split into 12 since 2026-12-11).

**What survives already** (design 3.4, 3.6): a switch, a boot of another generation
with SELinux, or a rollback labels the store paths new to it from that generation's
manifest and relabels only what a change of the file contexts touches (`--since`). A
full pass happens on the first boot with SELinux, on `/.autorelabel`, and after a boot
without SELinux (a generation from before it, or `selinux=0`), because nothing records
what such a boot wrote. A cheaper catch-up after such a boot (only what changed since,
by ctime) was considered and not built: it would have to walk every file to find what
changed, and the walk is the cost.

**What changed.** The VM test `enforcing` boots an older generation after a newer one
was active, and now also asserts that this boot does no full pass (`relabelling all
file systems` absent from `selinux-relabel`'s journal). The README states the rule
where it describes going back.

**A test that fails on any denial** existed: every VM test that boots with SELinux
compares the audit log with a reviewed list of known denials (`tests/lab.py`: `KNOWN`,
each entry with its reason) and fails on anything else; Home Manager's activation may
cause none at all. CI runs six of them, on both nixpkgs, for every pull request and for
the weekly policy update; the others, `desktop-staff` (§38) among them, wait for a
change of the workflow.

## 40. Closing gaps to other distributions (2026-12-14)

The owner asked for a comparison with how other distributions integrate SELinux, and for
the gaps that are simple and self-contained to be closed. A research agent compared the
module with Fedora/RHEL (policycoreutils, semanage, fixfiles, setroubleshoot, the RHEL
system role), openSUSE (Tumbleweed, the Micro family), bootc/ostree, Android, Debian
(selinux-basics), Gentoo, SENix and Guix; what follows was checked against the code, the
built policy and the VM before it was relied on.

**Done** (each one what a Fedora tool records, declared; no policy of the module's own):

- *Port labels* (`security.selinux.ports`, `semanage port -a/-m`): written to
  `ports.local`, which libsemanage puts ahead of the policy's own port labels (it
  prepends them to the list the kernel searches front to back), so an entry for a port
  the policy labels already takes its place. Flake check `policy-options` reads the
  order from the policy (seinfo sorts its output and cannot show it): 8080 is the
  entry's `http_port_t`, not the policy's `http_cache_port_t`.
- *Permissive domains* (`security.selinux.permissiveDomains`, `semanage permissive
  -a`): a module `permissive_<type>` holding `(typepermissive <type>)`, as semanage
  installs it. Listing a domain Fedora makes permissive already links (`virtqemud_t`).
- *`autorelabel` on the kernel command line*, as Fedora's
  selinux-autorelabel-generator takes it: a full pass for that boot.
- *`pam_selinux` for run0*, as systemd's own PAM file for it has it (nixpkgs defines
  the service when polkit is on). For other PAM services that start sessions (cockpit,
  xrdp, lemurs in nixpkgs) the build warns while a login is confined, and
  `security.selinux.pamServices` adds `pam_selinux` to the ones named. Fedora's
  cockpit and login stacks have it; GDM's here take it from `login`. The desktop
  tests start a command as run0 does (`PAMName=systemd-run0`) and find it in
  `unconfined_u:unconfined_r:unconfined_t`, root's login context. Not run0 itself:
  `run0 --pipe` hands its stdio to PID 1, and from the test's shell (`initrc_t`)
  that fails ("Connection reset by peer": `init_t` may not write to `initrc_t`'s
  pipes or `initrc_tmp_t` files, three AVCs), whatever the PAM service holds.
- *`selinux-audit` names programs left in `kernel_t`*, which Debian's
  check-selinux-installation looks for: started before the policy was loaded, never
  left the kernel's domain. The enforcing test has none.
- *`/etc/sestatus.conf`*, so that `sestatus -v` shows the contexts of a few files as
  on Fedora (`/bin/sh`: the link's `bin_t`, and the store file's `shell_exec_t`);
  without it, it says `Unable to open /etc/sestatus.conf`. No `[process]` section:
  sestatus finds a process by the exact path of its program, here a store path, and
  prints names longer than 32 columns straight into their context.
- *A neverallow check* (flake check `neverallow`): the policy linked again with
  `expand-check = 1`. Fedora's policy as built breaks 13 of base's neverallow rules,
  all through allow rules of container-selinux's module; the module's own policy
  breaks none. With an `allow httpd_t memory_device_t:chr_file read;` in `extraRules`
  the check fails and names the module's line.
- *README*: what each Fedora command that changes the policy is here, and that
  libvirt's guests are not separated by sVirt (nixpkgs builds libvirt without
  libselinux: no `secdriver_selinux`).

**Not done**, and why: design section 10. Two that were meant to be: audit2allow and
audit2why, because nixpkgs' `selinux-python` does not build on unstable (libselinux's
Python bindings fail with Python 3.14: `PyString_FromString` in the SWIG wrapper); and
a full relabel that keeps customizable types as Fedora's does: the owner kept the forced
one, since it repairs every label (design section 10).

## 41. Defaults no weaker than Fedora (2026-12-14)

The owner asked which differences from Fedora leave a machine worse protected, and for
generic fixes. Three looked like it: two defaults, now the stricter ones (the owner's
decision), and cron, which turned out to be closed already:

- *`store.trust = "system"`.* With `"everything"` a confined daemon could execute what any
  user added to the store (§ design 6: PostgreSQL's `COPY ... FROM PROGRAM`); on Fedora
  it runs only what root installed. A machine on the old default relabels its store once,
  at the first boot after the upgrade.
- *`nixForConfinedLogins = false`.* The daemon's builds are unconfined, so a confined
  login with Nix could have anything run. A confined administrator upgrades through
  `sudo` (`sysadm_t`, root builds without the daemon): `sudo nixos-rebuild switch`, or
  `sudo nh os switch -R` (nh 4.5 refuses root without `--bypass-root-check`).
- *Cron.* vixie cron cannot set a job's context, so a confined login's crontab would run
  as `system_cronjob_t`, unconfined. An option that refused them a crontab
  (`/var/cron/cron.allow` naming everyone else) was written, and its VM test showed that
  its `true` let nobody in either: the policy already refuses them. `/var/cron` has no
  entry in Fedora's file contexts and is `var_t`; a confined login's `crontab` runs as
  `crontab_t`, which may not read it, so it cannot read `cron.deny` and lets only root in
  ("You (bob) are not allowed to use this program"). The option went again; the
  enforcing test asserts the refusal, so a label that would let `crontab_t` in fails it.
  The build's warning for every machine with cron is gone with it.

The VM test `enforcing` now runs the defaults; `enforcing-system-trust` became
`enforcing-trust-everything`, the old settings.

Not worse than Fedora, so left: unit scripts run in `initrc_t`, as unconfined as
Fedora's `unconfined_service_t`; tomcat, which only a rule naming it would confine.

## 42. Containers and guests (2026-12-14)

The owner asked for the gaps that a module can close; containers and virtual machines
were the largest.

- *podman* needed nothing: nixpkgs links it with libselinux, and containers.conf labels
  by default.
- *docker* needs `selinux-enabled` in daemon.json; the NixOS module does not set it, the
  module now does (`lib.mkDefault`). moby needs no `selinux` build tag (go-selinux has
  not needed one since 1.9).
- *libvirt*: nixpkgs builds it with `mesonAutoFeatures = "disabled"` and only the
  AppArmor driver. The module builds it with libselinux, `-Dselinux=enabled` and
  `-Dsecdriver_selinux=enabled` (`virtualisation.libvirtd.package`, `lib.mkDefault`);
  the build took a minute and a half on the 16-core builder, its own tests included.
  NixOS' libvirtd unit has PID 1 create `/var/log/libvirt/qemu` (`LogsDirectory=`):
  `init_t` may not add to `virt_log_t`, so `libvirtd-config.service` failed at boot
  (`add_name`). Fedora ships the directory in its package; the module has tmpfiles
  create it, which labels it, instead of a policy rule.

The VM test `containers` (enforcing, offline, image from `dockerTools`): podman and
docker run a container in `container_t:s0:cN,cM`; a `:Z` volume and what the container
writes there become `container_file_t` with the same categories; a host file handed in
without `:Z` (`var_t`) is refused by the policy (`read` denied, root inside). A libvirt
guest without a disk, TCG, runs as `svirt_tcg_t:s0:c92,c619`, its image label
`svirt_image_t` with the same categories (`virsh dumpxml`). One denial remains, Fedora's
own: machined may search the `/proc` directory of an `svirt_t` guest but not of an
`svirt_tcg_t` one (sesearch); with KVM guests are `svirt_t`. The test accepts it.

virsh is run from root's login (`unconfined_t`), as an administrator runs it: from the
test's shell (`initrc_t`) it enters `virsh_t`, which may neither read the shell's
`/tmp` nor message polkit, which says nothing about a real machine.

## 43. Xfce (2026-12-14)

- *Xfce on X11 with LightDM* (VM test `desktop-xfce`, the GNOME and Plasma tests'
  checks): the session (`xfce4-panel`) and the apps (xfce4-terminal, Thunar, Mousepad,
  started by alice's user manager on her X display) run in her login's context
  (`unconfined_u:unconfined_r:unconfined_t`); LightDM in `xdm_t`, NetworkManager,
  polkit, udisks, upower and accounts-daemon in Fedora's domains; printing, Bluetooth,
  home-manager's activation, the timers' jobs and a reboot without a denial. LightDM's
  PAM services (`lightdm`, `lightdm-autologin`) take their session rules from `login`
  (`session include login`), so `pam_selinux` sets the context as for a console login.
  Nothing in the module had to change.

## 44. Unit scripts are not init scripts to other domains (2026-12-14)

A comparison with Fedora found that the unit scripts (`script =`, `preStart`, ...),
labelled as init scripts (`initrc_exec_t`) since §13, were a way out of confined
domains. Queried on the linked policy (`sesearch`, `seinfo`):

- 25 domains outside `unconfined_domain_type` may transition to `initrc_t`. All but
  `run_init_t` have an automatic transition into it (`type_transition`, with `execute`
  on the file and `initrc_t` allowed to enter through it) on some init script type:
  `NetworkManager_t`, `system_dbusd_t`, `logrotate_t`, `apmd_t`, `glusterd_t`,
  `ricci_modcluster_t`, `ricci_modservice_t` and the administrator's `sysadm_t` on
  `initrc_exec_t` and on all 184 `<service>_initrc_exec_t` types; the others on a few
  service types each (`dhcpc_t` on `chronyd_`, `nscd_`, `ntpd_` and
  `ypbind_initrc_exec_t`, `pppd_t` on `pppd_initrc_exec_t`, `virt_qemu_ga_t` on
  `crond_initrc_exec_t`, ...). Among them only `sysadm_t`, `dbadm_t`, `logadm_t`,
  `run_init_t` and PID 1 have `setexec`. (`crond_t`, `virtd_t`, `kmod_t`, `rpm_t` and
  others are in `unconfined_domain_type`, and may do all of this anyway.)
- `initrc_t` is unconfined. A unit script is bash: it sources `BASH_ENV` and finds its
  programs on the caller's `PATH` (NixOS puts the unit's in `Environment=`).
- On Fedora, `initrc_exec_t` is on `/etc/rc.d/init.d/*` (nearly empty now),
  `/usr/bin/startx`, `/usr/bin/open_init_pty` (policycoreutils-newrole) and a few
  third-party paths. Here every NixOS service added one: 29 in the test system's
  manifest, world-readable in the store.

The enforcing VM test now plays a compromised daemon: a copy of bash labelled
`NetworkManager_exec_t`, run with `runcon` as `NetworkManager_t`, executes a unit's
script with `BASH_ENV`, then `PATH`, pointing at the attacker's files, whose code exits
42 if it runs in `initrc_t`. On the code before this change it did (`BASH_ENV`: exit 42,
test failed at that subtest; `.lab/logs/uscr-before.log`).

Options:

- *Scripts `bin_t` and `SELinuxContext=system_u:system_r:initrc_t:s0` on their units*:
  no policy change (`bin_t` is an entrypoint of `initrc_t`), but systemd applies one
  context to every command of a unit. A unit with a `preStart` script and a daemon's
  program in `ExecStart=` (most of them) cannot enter the daemon, and leaving those
  scripts `bin_t` puts them in `unconfined_service_t`, where `ssh-keygen` would no
  longer reach `ssh_keygen_t` and the keys would get the wrong type.
- *A launcher that checks `/proc/self/attr/prev` against PID 1's context before running
  the script*: needs every `Exec*=` line rewritten, which NixOS does not let a module do
  without redefining them.
- *A constraint: only PID 1 and unconfined domains may enter `initrc_t`*: a new policy
  rule that takes away transitions Fedora grants.
- *Make the scripts ignore the caller's environment* (reset `PATH`, `unset BASH_ENV` at
  the top, `#!bash -p`): bash reads `BASH_ENV` and imports exported functions
  (`BASH_FUNC_*`) before the script's first line, and with `-p` the script still
  inherits the caller's working directory, file descriptors and limits. And it would
  mean changing how nixpkgs writes the scripts. The label removes the transition
  itself, so nothing of the caller's reaches `initrc_t`.
- *Label the scripts as the shell (`/usr/bin/bash`, `shell_exec_t`)*: the policy has
  `type_transition init_t shell_exec_t:process initrc_t` (a Fedora unit's
  `ExecStart=/bin/sh ...` runs there), so PID 1 still runs them in `initrc_t` and the
  daemons they start still enter their domains. Every other transition keyed on
  `shell_exec_t` (login programs into the login's domain, `httpd_t` into its script
  domain, ...) is one that domain has by running bash itself; `NetworkManager_t` has
  none, and runs the script in its own domain.

The module now does the last (`unitScriptFhs`), for NixOS' scripts and for the
hand-written single-script `ExecStart=` programs that `tools/compute-labels.py` finds.
No policy rule was added. With it the test's attacker code runs, as it would from any
bash, in `NetworkManager_t` (exit 43, with `BASH_ENV` and with `PATH`); the probe unit
still runs in `initrc_t` from PID 1. That left 4 `initrc_exec_t` entries in the test
system's manifest instead of 29: `open_init_pty`, which policycoreutils installs and
Fedora labels the same, and three SysV scripts of rdma-core
(`etc/init.d/{ibacm,iwpmd,srpd}`), which the generic rule `<pkg>/etc/x` → `/etc/x`
made init scripts. Fedora does not ship those (its `rdma-core.spec` deletes
`%{_initrddir}`), and NixOS never runs a package's SysV scripts (its systemd has no
SysV generator). So `tools/compute-labels.py` now looks up a package's `etc/init.d`
and `etc/rc.d` under `/usr/share/etc` (`usr_t`, so the default type), a general layout
rule, not a policy rule. Not under `/usr/etc`: Fedora's `file_contexts.subs_dist`
aliases that to `/etc`, so they stayed `initrc_exec_t` on a first try. `open_init_pty` stays as on Fedora: it runs any command it is
given in `initrc_t`, from the domains above.

The whole enforcing test passes with the unit scripts' label (`.lab/logs/uscr-after.log`,
2,673 s without KVM): daemons in their domains, as the build predicted, and no denials
beyond the known ones. With the SysV rule as well, the test system's manifest has one
`initrc_exec_t` entry (`open_init_pty`), the test checks rdma-core's three scripts carry
no init script label, and the enforcing test (`uscr-fix2-enforcing`, 2,464 s),
`enforcing-trust-everything` (`uscr-fix2-trust-everything`, 2,134 s), `etc-overlay`
(`uscr-fix2-etc-overlay`, 2,578 s) and `domain-check` (`uscr-fix2-domain-check`) pass, with
the same single kind of denial as before (nginx `name_connect`).

## 45. Fedora's per-package policy modules (2026-12-14)

A comparison with Fedora (`.lab/critique-2026-12-14.json`) found MariaDB in `initrc_t`
and fail2ban, grafana and usbguard in `unconfined_service_t`, where a Fedora machine with
the same package confines them, and the build-time check silent about it: it compares
with the linked policy, which had no `mysqld_t`. Fedora has moved the policy of a number
of services out of `selinux-policy` into packages of their own, which the service's
package pulls in (`Requires: (mysql-selinux if selinux-policy-targeted)`); `selinux-policy`
keeps only their interfaces, "left over for backwards compatibility" (`mysql.if`, ...,
21 such `.if` files without a `.te` in v45.27). Section 1 of the design called fail2ban
unconfined "exactly as on Fedora"; that was true of `selinux-policy` alone, not of a
Fedora machine with fail2ban installed.

*Which.* packages.fedoraproject.org lists about 80 subpackages named `*-selinux`; their
spec files (src.fedoraproject.org, rawhide, 2026-12-14) say where each policy comes from
and whether the package pulls it in. Built in now (`policy.packageModules`, one flake
input each, unmodified), those that confine something NixOS has a service for and that
Fedora installs with it:

| module(s) | source, pinned | licence | Fedora installs it with | NixOS |
|---|---|---|---|---|
| mysql | github devexp-db/mysql-selinux, tag 1.0.18 (Fedora's) | GPL-3.0-only | mariadb, mysql (`Requires … if selinux-policy-targeted`) | `services.mysql` |
| fail2ban | Fedora's fail2ban package (dist-git, rawhide) | GPL-2.0-or-later (the package's) | fail2ban-server (`Requires … if`) | `services.fail2ban` |
| usbguard | github USBGuard/usbguard-selinux, branch master (26f532d: Fedora's v0.0.5 and the two commits its spec applies as patches) | GPL-2.0-or-later | usbguard (`Requires … if`) | `services.usbguard` |
| flatpak | github flatpak/flatpak, tag 1.19.4 (Fedora rawhide's), `selinux/` | LGPL-2.1-or-later | flatpak (`Requires … if`) | `services.flatpak` |
| cockpit | github cockpit-project/cockpit, tag 374 (Fedora's), `selinux/` | LGPL-2.1-or-later | cockpit-ws (`Requires … if`) | `services.cockpit` |
| frr | Fedora's frr package (dist-git, rawhide) | GPL-2.0-or-later (the package's) | frr (`Requires … if`) | `services.frr` |
| grafana | Fedora's grafana package (dist-git, rawhide) | AGPL-3.0-only (the package's) | grafana (`Requires`) | `services.grafana` |

usbguard: Fedora's spec takes the tag v0.0.5 and applies `selinux-bin-sbin.patch`
(`/usr/bin/usbguard-daemon` and `/usr/bin/usbguard-dbus` as `usbguard_exec_t`) and
`selinux-homed.patch`; both are upstream commits after v0.0.5, the branch's head. The
first version of this section pinned v0.0.5 and concluded that usbguard runs unconfined
on Fedora too; that was wrong, found by review.

Left out, and why:

- *passt* (passt, pasta, passt-repair, pesto; passt.top/passt, `contrib/selinux/`,
  GPL-2.0-or-later; Fedora's passt-selinux, which podman pulls in through
  containers-common-extra): built and linked at first, then taken out. Rootful podman
  does not use pasta (`pasta networking is only supported for rootless mode`); rootless
  podman from alice's login (VM test `containers`, a first version of the subtest) set
  up the container's network, but no process ran in `pasta_t`. nixpkgs installs
  `bin/pasta` as a symlink to `bin/passt` (passt's Makefile does), so what runs is
  labelled `passt_exec_t` (`/usr/bin/passt`); `pasta.te` has its transitions for
  `pasta_exec_t` only. Fedora's spec copies the binary instead ("we need actual copies
  for SELinux file contexts to work as intended"). So on NixOS the modules would not
  confine podman's pasta, only a `passt` started directly (from `unconfined_t`), which
  nothing tested does. An override of nixpkgs' passt that copies the binary would make
  it work; that is per-package work, left to the owner.
- *tpm2-abrmd* (`tabrmd`; github tpm2-software/tpm2-abrmd, `selinux/`, BSD-2-Clause):
  built and linked at first, then taken out. nixpkgs wraps the daemon (`wrapProgram`,
  for `LD_LIBRARY_PATH`): `bin/tpm2-abrmd` is a bash script that execs
  `bin/.tpm2-abrmd-wrapped`. The script gets `tabrmd_exec_t` (`/usr/bin/tpm2-abrmd`),
  the program `bin_t`, so `tpm2-abrmd.service` would enter `tabrmd_t` in the script and
  then have to run bash, which `tabrmd_t` may not: the build-time check says `DENIED
  tpm2-abrmd.service: tabrmd_t may not execute its interpreter (shell_exec_t)` and,
  with its default `checks.domains = "error"`, fails the build of any system with
  `security.tpm2.abrmd.enable`. Without the module it runs unconfined, as before. The
  store labelling keeps a launcher's type when its target is generic
  (`tools/compute-labels.py`);
  giving a `.X-wrapped` program the type of its script instead would be a general
  labelling rule, left to the owner.

- *swtpm* (libvirt's TPM): its file contexts are a template (`swtpm.fc.in`, `@prefix@`)
  that its autotools build fills in; using it means a substitution step of our own.
- *xrdp*: `xrdp.te` is a few allow rules for `unconfined_service_t` (transition to
  `unconfined_t`, `oddjob_mkhomedir_exec_t` as entrypoint); it confines nothing, xrdp
  runs unconfined on Fedora too, and Fedora only recommends it. The comparison's claim
  that Fedora confines xrdp is wrong.
- *greetd*: only file contexts (`xdm_exec_t` and friends); the module's `.te` is a line
  Fedora's spec writes. *ly*: a `.te` and `.fc` in dist-git, for a display manager the
  tests do not cover. Both candidates for later.
- *linuxptp*, *pcp*, *nbdkit*, *keylime*, *fapolicyd*, *snapd*, *tigervnc* (vncserver),
  *bluechi*, *trafficserver*, *xrootd*, *nfs-ganesha*, *vsomeip3*, *mlmmj*, *dnsconfd*
  and others: software NixOS has no service for.
- *waydroid*: NixOS has a service, and it needs Fedora's `waydroid-selinux`: the policy
  has no rule for the class `binder`, for any domain. A known gap (README).
- *ceph*: a NixOS service exists, but the policy is in Ceph's source tree, a download
  of hundreds of megabytes for one module.
- *bitcoin-core*, *radicale*, *nagios*, *nrpe*, *pure-ftpd*, *crossfire*: niche, or only
  suggested by the package (radicale), or EPEL-only (nrpe).
- *memcached*, *smartmontools*, *zabbix*, *openwsman*, *drbd*: their package modules have
  the name of a module `selinux-policy` still has, and replace it at priority 200 when
  installed. `selinux-policy`'s own already confines these services; taking the
  packages' versions instead is a separate decision.
- *Fedora infrastructure and RPM tooling*: copr, dist-git, cobbler, kiwi, osbuild,
  freeipa, rhc, resalloc, dnfdaemon, rpm-plugin-selinux, ec2-instance-connect, adcli,
  cepces, localkdc and the like.

*Building them.* First as `container` is built, dropped into the tree: frr's `.if`
carries guarded copies (`ifndef`) of two `sysnetwork` interfaces for older policies,
the tree reads `.if` files sorted by name, frr's copy came first, and `sysnetwork`'s
own was then a duplicate definition, which the build treats as fatal. Fedora builds
them with the development Makefile against the installed headers, where the module's
`.if` is read after all headers; the policy derivation does the same now, after taking
the left-over `.if` of each module out of the headers (the module's own replaces it, as
installing the package does on Fedora). That Makefile fixes its tool paths
(`CHECKMODULE :=`): given on its command line, with `-M` as for `mcs`. They are a
derivation of their own on a copy of the installed headers, so that leaving one out
does not compile the policy's ~400 modules again (it did in the first version, where
they were built inside the policy's module derivation). All 7 modules compile without
a warning and link; `seinfo` has `mysqld_t`, `fail2ban_t`, `usbguard_t`,
`flatpak_helper_t`, `cockpit_ws_t`, `frr_t`, `grafana_t`. The
neverallow check still counts 13 rules broken, all container-selinux's: these modules
break none.

*File contexts.* The generic store mapping finds the programs of all but one, as the
service matrix (below) and the VM tests show: fail2ban (`bin/fail2ban-server`), grafana
(`bin/grafana`), cockpit (`libexec/cockpit-tls`, `cockpit-ws`), flatpak
(`libexec/flatpak-system-helper`), usbguard (`bin/usbguard-daemon`), frr
(`libexec/frr/frrinit.sh`, which starts the daemons from there). The one that does not,
and one service whose files are elsewhere:

- MariaDB: nixpkgs has `bin/mysqld` (a link to `bin/mariadbd`); mysql-selinux labels
  `/usr/libexec/mysqld`, `/usr/libexec/mariadbd` and `/usr/sbin/mariadbd`. One
  equivalence in the module's list of package layouts, next to openldap's and
  rabbitmq's: `bin/mysqld` is `/usr/libexec/mysqld` (also for MySQL).
- usbguard: NixOS keeps its rules and IPC access files in `/var/lib/usbguard`
  (`services.usbguard.ruleFile`, `StateDirectory=`), Fedora in `/etc/usbguard`
  (`usbguard_rules_t`, `usbguard_conf_t`). In `var_lib_t` the daemon could not read
  its rules (`FileRuleSet loading: /var/lib/usbguard/rules.conf: Permission denied`,
  VM test) and did not start. Aliasing the whole directory (`pathAliases`) broke
  systemd's `StateDirectory=` set-up in `usbguard_conf_t` (`Failed to set up special
  execution directory in /var/lib: Permission denied`); two `fileAliases` for what is
  in it, `rules.conf` and `IPCAccessControl.d`, work. Like MariaDB's, they name a
  service in the module.

*Measured.* The service matrix (prototype/nixos/service-matrix.nix), with cockpit,
flatpak, frr (ospfd) and tpm2-abrmd added: 224 units, the prototype's nixpkgs. The
prototype flake takes the module sources from the module's flake (an input
`path:..`), so `nix build ./prototype#service-matrix-domains` has them; without them:
`nix build --impure --expr` on the same configuration with
`policy.packageModules = lib.mkForce { }` (`extendModules`). Eight units change,
nothing else: `mysql.service` `initrc_t` → `mysqld_t`; `fail2ban`, `grafana`,
`usbguard`, `frr`, `flatpak-system-helper`, `cockpit` and `cockpit-wsinstance-http`
from `unconfined_service_t` to `fail2ban_t`, `grafana_t`, `usbguard_t`, `frr_t`,
`flatpak_helper_t` and `cockpit_ws_t` (twice). `cockpit-issue.service` goes from
`unconfined_service_t` to `initrc_t` (the module labels its script `shell_exec_t`, as
Fedora's does: unconfined either way). Unconfined (`unconfined_service_t` or
`initrc_t`) 55 → 47; no warnings and no errors are added. The check lists those 47 in
`$toplevel/selinux/domains/unconfined`, as information: units Fedora also runs
unconfined (nm-online, fstrim, thermald, cockpit's socket helpers, the module's own
scripts), services Fedora has no policy for (mosquitto, rspamd, kea, node_exporter,
netdata), tomcat, xrdp, tpm2-abrmd (above).

Grafana: Fedora's package also runs `semanage port -a -t grafana_port_t -p tcp 3000`
after installing. Not mirrored, and not needed: tcp/3000 is `ntop_port_t`, which
`grafana_t` may bind as well (the VM test's grafana listens there).

*Run.* VM test `enforcing`, with MariaDB added (`services.mysql`, `pkgs.mariadb`):
`mysql.service` runs in `mysqld_t`, as the build-time check predicted, `/var/lib/mysql`
is `mysqld_db_t`, and a table is written and read back over the socket. One denial,
twice per boot: `mysqld_t` may not create an `io_uring` (`anon_inode`, `io_uring_t`).
nixpkgs builds MariaDB with liburing, Fedora with libaio only (no liburing in its
spec), so Fedora's MariaDB never asks; nixpkgs' logs `io_uring_queue_init() failed
with errno -13` and falls back to libaio, what Fedora's uses all along (wrong: it has
no libaio and runs without native AIO, §51). The test
accepts that denial, as it accepts rabbitmq's `execmem`; a rule granting io_uring
would be policy of the module's own, and nothing is lost without it.

VM test `package-modules` (new, one boot, enforcing): fail2ban (`fail2ban_t`) bans an
address through the firewall (`fail2ban-client set sshd banip`, the rule in the
ruleset) and lifts the ban; grafana (`grafana_t`) answers `/api/health` with its
database up; cockpit's TLS front and web service run in `cockpit_ws_t` and serve the
login page; frr's watchfrr, zebra and ospfd run in `frr_t` and `vtysh` (from root's
login) talks to them; usbguard (`usbguard_t`) answers `usbguard list-devices`;
flatpak's system helper, started over D-Bus, runs in `flatpak_helper_t`. No denials,
no failed units, and `selinux-audit` finds every service where the build predicted it.
It took five runs: two for usbguard (above), two for a test bug (the quoting of a
`vtysh` command). frr logs `failed to open database '/var/lib/frr/watchfrr.db'`
at start: NixOS does not create `/var/lib/frr`; no denial is logged and the daemons
come up. flatpak is installed as `services.flatpak` installs it, without the desktop
portal that module insists on (a GTK closure, for a system helper started over D-Bus).

An earlier run of `enforcing` on this branch failed once on a denial nothing else
showed: carol's service manager (`staff_t`, at its start) refused `setattr` on
`/run/user/1002/systemd/inaccessible/chr` (`user_tmp_t`). None of the modules added
here has rules for `staff_t` or for `user_tmp_t` character devices, and adding modules
removes no rule; two later runs of the test on this branch passed. Unexplained, and
not shown to happen on the base branch; to be watched.

## 46. A live switch that fails says so; runtime booleans survive it (2026-12-14)

A comparison with Fedora found three things about the live switch (design 3.6) and one
about the store's labels.

- *Failures.* The activation snippet's comment said that a failed snippet fails the
  switch, but only a policy that did not load did: `setsebool`, `setfiles` on `/etc`,
  `relabel --since`, the store labeller and the write of the mode each ended in `||
  echo`, which NixOS' activation (an `ERR` trap that marks the snippet failed) does not
  count. Now each failure is reported, the steps after it still run (the mode is still
  set, the rest still labelled), and the snippet fails at the end:
  `switch-to-configuration` exits non-zero. With `switch` the boot entry has been written
  before activation (switch-to-configuration-ng installs the boot loader first), so it
  stays; the comment had said otherwise (nh runs `test` first and adds the boot entry
  only after it succeeded, so there it does not). `relabel --since` exited 0 also when setfiles
  itself failed (it then records nothing, so the next run tries again); it now exits 1,
  which the boot ignores as before (`|| true`) and a switch reports. Lenient as before:
  files that alone refuse a label (`relabel-failures`), changes too broad for a switch
  (`relabel-pending`), home directories that do not exist. VM test `enforcing`: with the
  permissive generation's labeller replaced by `false`, the switch fails, says
  `labelling the new closure failed`, and the mode is permissive all the same.
- *Booleans.* Every switch ran `setsebool` with the whole list, so a `setsebool` without
  `-P` lasted until the next switch, not until the next boot as on Fedora. Now a switch
  sets only the booleans whose value in the new generation's linked policy differs from
  the one in `/run/current-system` (still the generation switched from: activation moves
  the link last); that covers a changed declaration and a changed default of a new
  policy. VM test `enforcing`: `httpd_can_network_relay` set at run time stays on across
  a switch to the same generation, to `gen2` (which sets `httpd_can_network_connect`, and
  that one changes) and back (which turns that one off again). A review found the hole in
  this: activation moves `/run/current-system` also when the snippet fails, so after a
  switch whose policy did not load (or whose `setsebool` failed) the next switch to the
  same generation compared with booleans never applied, set nothing and exited 0. Such a
  switch now leaves `/run/selinux-booleans-unapplied`, and the next one sets all
  booleans and removes it. VM test `enforcing`: `load_policy` replaced by `false` for a
  switch to `gen2` (fails, `httpd_can_network_connect` stays off), then `gen2` again
  (on), then back (off, marker gone). `selinux-why` now says "until the next boot, or a
  switch that changes its value or default".
- *`restorecon` on the store.* The README listed `restorecon -n -v` without saying that
  `/nix/store` is `<<none>>` in the file contexts; it now says so, and names
  `selinux-relabel-store`.
- *Inner store labels at boot* (not changed). The labeller looks at each path's
  top-level label and at every manifest entry on every run; inside a path only with two
  tiers and `--deep`. Measured in the enforcing test (TCG, 754 trusted paths): a run
  without `--deep` 1.2 s, with it 11.2 s, both finding nothing. A `--deep` pass after
  every boot would cost that walk on every boot, would check nothing with one tier, and
  would catch only what a switch or the optimiser's own run does not: an offline edit, a
  `nix-store --optimise` by hand. It also does not reset an inner label of neither
  tier's type. Recorded as a known gap (design 8) instead.

## 47. audit2allow, audit2why, semanage and sepolicy (2026-12-14)

nixpkgs' `selinux-python` (audit2allow, audit2why, semanage, sepolicy, chcat) failed to
build on unstable and on 26.11 alike (both built on the builder). Not Python 3.14 itself:
libselinux's Python bindings, which it needs, call `PyString_FromString` in three
typemaps of `selinuxswig_python.i`. SWIG used to define that name for Python 3 (as
`PyUnicode_FromString`); SWIG 4.4 dropped it, and nixpkgs has 4.5.1. The wrapper then
fails with an implicit declaration and five `PyList_SetItem` errors that follow from it.
libsemanage's bindings and setools build as they are.

The module builds the bindings itself (`libselinux.override { enablePython = true; }`,
the three calls renamed to `PyUnicode_FromString`, a no-op once upstream does the same)
and gives `selinux-python` those instead of nixpkgs' (`overrideAttrs`, `pythonPath`).
What else had to change to use them here:

- *FHS paths*: `audit2allow -a`/`-b` run `/sbin/ausearch`; `audit2allow -M` runs
  `/usr/bin/checkmodule` and `/usr/bin/semodule_package`. Replaced by store paths.
- *audit2why and sepolgen* are links to audit2allow and sepolicy, which tell what to do
  by the name they run as. nixpkgs' Python wrapper sets that name to the target's, so
  `audit2why` behaved as `audit2allow` (printed rules, no explanation); found on the
  builder. Now two small scripts: `audit2allow -w`, `sepolicy generate`.
- *Descriptions of booleans*: sepolicy and semanage read them from
  `/usr/share/selinux/devel/policy.xml`; without it every boolean is described as
  "Allow httpd to can network connect db". Fedora's `make conf` already writes
  `doc/policy.xml` in the policy build; the modules derivation now installs it as Fedora
  does, a small package puts it in the system profile (`pathsToLink` `/share/selinux`),
  and the paths in sepolicy that name it point there (three files: the booleans, `manpage`,
  `interface`).
- *The module store*: libsemanage reads the store below `/var/lib/selinux/<type>`, which
  did not exist (the build's store is in the policy's output). And it opens its lock
  files read-write even to read (`semanage_get_lock`: "Could not open direct read lock
  ... Read-only file system" with `store-root` pointed at the store itself, the first
  attempt). Now tmpfiles makes `/var/lib/selinux/<type>` a directory and `active` in it a
  link to the running system's store (`/run/current-system/selinux/policy/...`): the lock
  files are written next to it, the store stays read-only (libsemanage's access check
  then says read, not write). The link cannot name the policy's store path directly: the
  policy build looks at every `/etc` entry (`subsCandidates`), and `tmpfiles.d` is one,
  so the module would depend on itself; Determinate Nix's evaluator did not report the
  cycle but hung (twice, 20 minutes each, before the cause was found).
- *The lock files*: created by semanage in that directory, they took its type
  (`semanage_store_t`), and the next boot's check found them labelled otherwise than the
  file contexts say (`semanage_read_lock_t`). tmpfiles creates both, as Fedora's package
  ships them, so they are labelled when created.
- *semanage's writes*: a guard ahead of nixpkgs' wrapper refuses `-a`, `-d`, `-m`, `-D`,
  `-e`, `--enable`, `--disable`, `--remove` (and `-r` after `module`, `--range` elsewhere),
  `import` and `dontaudit` and names the options to set
  (libsemanage would fail anyway, with a message about the store).

One trap found on the way: on the builder (a non-NixOS host, its store writable by root)
running audit2allow as root wrote `__pycache__` into the bindings' store path, which then
failed `nix-store --verify --check-contents` in the VM image built from it. Repaired by
rebuilding the two paths (`nix-store --realise --repair`); a NixOS store is read-only.

The enforcing test now runs them against the denial it provokes (bob appending to
`/etc/selinux-lab-probe`) and the httpd line `selinux-why` is given: `audit2allow -a`
prints `allow user_t etc_t:file append;`, `audit2allow -M` makes the module,
`audit2why` says "Missing type enforcement (TE) allow rule" for bob's and names
`httpd_can_network_connect_db` for nginx's; `semanage boolean -l` lists the boolean off
with the policy's description, `semanage port -l -C` the declared 2222, `semanage
permissive -l` the declared `tftpd_t`, `semanage fcontext -l` `/etc/shadow`; `sepolicy
booleans -b` describes it; `semanage boolean -m --on ...` and `semanage module --remove`
fail and name `security.selinux.booleans`; `semodule -l` lists `apache`, `chcat -L` the
translations of `setrans.conf`. `sepolicy manpage -d httpd_t` writes `httpd_selinux.8`
with the domain's booleans (60 s under TCG). `sepolgen --init` writes the `.te` and `.fc`
of a skeleton module (it wants `nm` from binutils for the library calls the program
makes, which is not installed, and goes on without). As the README runs them, a confined
administrator through sudo (carol: `sysadm_t`, and `semanage_t` from there) gets the
same from `semanage boolean -l`, `audit2allow -a`, `audit2why -a` and `semodule -l`, with
no denial logged meanwhile (the first try found nothing: ausearch reads its standard input
when that is a pipe, and the test gave sudo the password through one, as Fedora would
too; the test now gives audit2allow and audit2why `/dev/null`). The impermanence test
(where `/var/lib/selinux` is bind mounted from `/persist`) now checks on its second boot
that everything in `/var/lib/selinux`, the lock files and the `active` link included,
has the label the file contexts give it. audit2why's advice is Fedora's (`setsebool -P`);
here that is `security.selinux.booleans` (README).

The whole enforcing test passes on the flake's nixos-unstable and on nixos-26.11 (the
builder's `NIXPKGS=26.11`, as CI overrides it).

Not done:

- `audit2allow -R` (reference policy interfaces), and `sepolicy generate`'s use of the
  interfaces, need `sepolgen-ifgen`'s index (`/var/lib/sepolgen/interface_info`). The
  headers it is made from are installed in the policy's output
  (`usr/share/selinux/targeted/include`, from `make install-headers`). Building the index
  there and pointing `sepolgen/defaults.py` at it looks cheap: one `sepolgen-ifgen` run
  and one more substitution. Left for a decision.
- Building a module from what `sepolgen` writes: its script runs Fedora's
  `/usr/share/selinux/devel/Makefile`, not installed here.
- The man pages Fedora generates for every domain (`sepolicy manpage -a`) are not built;
  `sepolicy manpage -d <domain>` makes one when asked.

## 48. What dontaudit rules hide, checked by the tests; an exact denial list (2026-12-14)

A critical comparison with Fedora found two weaknesses in the tests' denial checks. The
enforcing test VM carried a specialisation with the policy linked without `dontaudit`
rules (`nodontaudit`), but nothing switched to it: §12(a) had looked once, by hand. And
the list of expected denials matched an entry if its name appeared anywhere in the AVC
line and, for most entries, whatever the permission: `("nix_daemon_t", "nix_daemon_t",
"python3")` accepted every denial of the Nix daemon's domain to itself by any `python3`.

**The list** (`KNOWN` in `tests/lab.py`) now parses each AVC record into its fields
(source and target type, class, permissions, `comm`, `name`, ...; quoted, or hex-encoded
as auditd writes unusual values) and matches an entry only if type, type and class are
equal, the denied permissions are among the entry's, and each field the entry names
(`name=` or `comm=`) is equal. Every entry now names its permissions. A run that kept
the old matching as a fallback and printed each line it alone accepted printed none, so
the names and permissions taken from the old entries were right (`execute` for the
user's program and the switch, `setfscreate` and `relabelto` for the forged build,
`send_msg` for bob's D-Bus message, `append` for the probe file, `read` for
`cron.deny`); that output is not in the logs kept (not checkable now). One entry leaves
its target open: ibus in a confined desktop session probes (signal 0) the process ID its
daemon had before a reboot, which by then belongs to whatever process got it (`sshd_t`
in the run that found it), so the entry fixes `staff_t`, `process`, `signull` and the
program (`.ibus-daemon-wr`), not the target. The container test's own entries use the
same form.

**Hidden denials.** A subtest of `enforcing` and `enforcing-trust-everything` (and of
`etc-overlay`, which runs the same checks) switches to `nodontaudit` (checked: `sesearch
--dontaudit` finds none), restarts the daemons the test checks (but auditd and the
system bus, which reloads), uses nginx, haproxy and RabbitMQ, logs alice, bob and carol
in over ssh, has carol `sudo`, adds to the store as alice (and bob, where confined
logins may use Nix), builds a derivation through the daemon as alice (and bob) and in
root's local store under carol's `sudo` (`sysadm_t`), runs a program a user added to the
store as each login and through PID 1, repeats the D-Bus and crontab refusals and the
console login, starts the timers' units, and switches back. What is allowed does not
change, only what is logged. Not repeated: boot, the switches between generations and
the administrator's rebuild (it would set the system profile to the specialisation);
they run only with `dontaudit` rules loaded. The runs logged these kinds of denial
(bob's Nix only where confined logins may use it). The first runs exercised less (no
builds, console login, D-Bus or crontab) and did not show the console's, crontab's and
importd's entries:

| denial | what it is |
|---|---|
| `process { rlimitinh siginh }`, many pairs of domains | checked at every change of domain; refused, the kernel resets limits and pending signals |
| `process { noatsecure }`: `sshd_t` to the login domains and `chkpwd_t`; `getty_t` to `local_login_t`, which to `unconfined_t` and `chkpwd_t`; `staff_t` to `chkpwd_t`, `staff_sudo_t` and `crontab_t`, `user_t` to `crontab_t`; `staff_sudo_t` to `staff_t` and `sysadm_t`; `dhcpc_t` to `dhcpc_hook_t` | refused, the new program runs with AT_SECURE (below) |
| `init_t`, `sshd_t`, `local_login_t` read `shadow_t` (`/etc/shadow`) | pam_unix tries the file, then its helper `unix_chkpwd` |
| `chkpwd_t` read write `tty_device_t` | `unix_chkpwd` started by login(1) inherits the console; the password comes through a pipe |
| `getty_t` `capability2 checkpoint_restore` | agetty asks, and does without |
| `syslogd_t`, `systemd_importd_t` write `cgroup_t` `memory.pressure` | memory pressure notifications |
| `capability net_admin` of `systemd_tmpfiles_t`, `systemd_user_runtimedir_t` | `SO_RCVBUFFORCE`, then `SO_RCVBUF` |
| `staff_t` getattr `systemd_machined_exec_t`, `systemd_importd_exec_t` | carol's user manager looks at the programs of systemd's user units |
| `user_t` search `unconfined_service_t` `/proc/<pid>` | bob's user manager and the unit `systemd-run` started |
| `user_t` read write `kvm_device_t` (`/dev/kvm`), `nix-store`, `nix-build` | Nix probes for the `kvm` feature; the daemon builds |
| `nscd_t` read/write `tty_device_t` | activation's `nscd --invalidate`, from a switch the test runs on its serial console |

**noatsecure on NixOS.** With AT_SECURE glibc's loader removes the variables it does not
trust from the new program's environment (`LD_*`, `TZDIR`, `LOCPATH`, `GCONV_PATH`,
...), and nixpkgs' glibc reads `LOCALE_ARCHIVE` with `secure_getenv`. On Fedora these
variables are not set and the paths are fixed, so the refusal changes nothing there; on
NixOS it could. What happens to a login shell sshd starts this way: glibc falls back to
`/run/current-system/sw/lib/locale/locale-archive`, which is the value NixOS gives
`LOCALE_ARCHIVE` anyway; and the shell reads `/etc/set-environment` (for a command over
ssh too: NixOS' bash sources its bashrc then), which sets `TZDIR` again for the programs
it starts. The subtest checks this as alice, bob and carol, in the shell that was
started with AT_SECURE: with `LC_ALL=en_US.UTF-8` it counts a two-byte UTF-8 character
as one, and `date` finds `Europe/Amsterdam`. In both enforcing runs all three printed
`chars=1 tzdir=/etc/zoneinfo` and `CET` for the shell's own `printf '%(%Z)T'` as for
`date`: the archive glibc falls back to is the same file, and `TZDIR` is set again
before anything uses it. login(1) on the console clears the environment of the shell it
starts anyway; what sudo runs gets an environment sudo has reset; sudo and crontab are
setuid, so AT_SECURE applies to them whatever the policy says; unix_chkpwd and dhcpcd's
hook script need none of these variables. What stays different from Fedora: a program
started with AT_SECURE that itself resolves a zone name in `TZ` before anything has set
`TZDIR` again does not find it, as glibc's built-in directory, `/usr/share/zoneinfo`,
does not exist on NixOS; none in these tests does, and a login shell sets `TZDIR` first.
So the entries name each pair, and a new pair fails the test until someone has looked at
it.

So there was nothing to fix in the module. Most of these are what Fedora's rules hide on
Fedora too; Nix's `/dev/kvm` probe and nscd on the test's console are particular to
NixOS or to the test, and probes all the same. The list is `HIDDEN` in `tests/lab.py`,
an entry per kind with its reason; the subtest fails on anything else.

The other checks read the whole audit log since the first boot, which now holds this
stretch: they skip it (`SKIP`, by byte offset), as the subtest has checked it. The
offsets hold only while auditd has not rotated the log (8 MB by default; the test writes
about 2 MB), so each read first checks that `audit.log.1` does not exist.

**aarch64.** `checks.aarch64-linux.enforcing` exists and evaluates, but nothing runs it:
GitHub's arm runners have no `/dev/kvm`, and a TCG run of an aarch64 VM on the x86
builder would emulate another architecture (much slower than the x86 runs without KVM,
which already take 40 minutes). What a booted test needs is an aarch64 machine with KVM:
a dedicated Ampere server, or a self-hosted runner on one. Rented arm64 cloud machines are
usually virtual machines themselves; whether they offer nested KVM was not checked. The test
script has no x86 assumption on that path (the libvirt guest, `arch='x86_64'`, is in the
container test, which is x86-only). The aarch64 kernel is built with `SECURITY_SELINUX`
(§29) and is not in the cache on most revisions: about an hour on the builder per
nixpkgs revision.

## 49. A new policy's types, labelled before that policy is loaded (2026-12-16)

A real machine with `store.trust = "system"` stopped in `nh os boot --update`: the update
added Fedora's per-package modules (§45), and the pre-switch labelling (§41: the new
closure is labelled by the running system's labeller before PID 1 runs anything of it)
died on `flatpak-system-helper` with `OSError: [Errno 22] Invalid argument` from
`setxattr`. No boot entry was written. Before that the labeller also warned about unit
files (`nix-daemon.service (nlink=2) is ...nix_store_t..., wanted
...systemd_unit_file_t...; hard link shared with a differently labelled path`).

**The cause.** The kernel refuses to set `security.selinux` to a context that the loaded
policy does not know (`EINVAL`), unless the caller has `CAP_MAC_ADMIN` and the policy
grants it `mac_admin` (then the context is stored unmapped). The pre-switch runs while
the old policy is still loaded. Fedora's flatpak module defines the helper's type
(`flatpak_helper_exec_t`); the running policy did not have it yet. The domains the
pre-switch runs in (`init_t`, `initrc_t`, `unconfined_service_t`) do not have
`mac_admin`, and the refused check is audited (no `dontaudit` for it): in enforcing mode
each such file also leaves an AVC denial. Activation does it in the right order
(`load_policy`, then label), and so does the initrd, which labels before any policy is
loaded and so accepts any context.

**The change** (`tools/apply-labels.py`). Before a special label is set, its context is
checked against the loaded policy the way libselinux checks one
(`/sys/fs/selinux/context`, `security:check_context`, which those three domains have),
so an unknown one is never written and leaves no denial. If the policy does not know it,
the path is deferred. Where the check cannot be made (no permission), a refusal with
`EINVAL` is taken as the answer while a policy is loaded: for this attribute, it means
exactly that. A deferred path:

- keeps the label it has. For a path new to the store, that is the label it was born
  with, with two tiers the untrusted one, so nothing executes it as installed software
  in the meantime;
- is not recorded as applied, and not entered as the optimiser's canonical copy. If
  an earlier generation gave it a special label it still has, that entry stays on
  record, so that a later generation that no longer wants it resets it (found by an
  independent review: without it, a `boot` to a generation that is never booted, then
  a switch to a third, left such a label behind);
- is counted in one line (`N path(s) deferred: the loaded policy does not know <types>`).

The run exits 0. Every other error is still fatal, and so is an `EINVAL` for a context
the loaded policy does know. Labels are compared with what is on disk on every run, so
the next run after the new policy is loaded applies them: activation with `switch`,
the initrd at the next boot with `boot`.

A context that the new policy does not know either cannot reach the labeller: the
manifest's build now fails if it names a type that its own policy does not define
(`seinfo -t`; by construction it never does).

**The warnings** were a separate thing and harmless. A file of a new store path is born
with the untrusted label, and with `auto-optimise-store` it is a hard link to its entry
in `.links` from the start (`nlink=2`). The warning is meant for a file that shares its
inode with a path that wants a *different special* label, so it now leaves out a file
whose current label is either tier's default. It is also printed only once the label is
actually set.

**Machines that already run an older labeller.** The pre-switch is a drop-in of the
running system, so the first rebuild after this change still runs the old labeller and
still stops. That labeller had already raised the whole new closure to trusted (its step
1) before it died in step 3, so running the new generation's `switch-to-configuration`
directly, once, works (README). So does the rebuild in permissive mode: the pre-switch
runs as root (`+`), and in permissive mode the `mac_admin` check passes, so the kernel
stores the unknown context unmapped (it reads as `unlabeled_t` until the policy that
knows it is loaded). A run of the enforcing test with the labeller from before showed
all three: the pre-switch failed with the machine's traceback; after `setenforce 0` it
exited 0 and the probe read `unlabeled_t`; and the direct `switch-to-configuration`
(checked in a second run) labelled it.

**Tests.**

- `tests/applier-tiers.sh` simulates a loaded policy that refuses a type, both with the
  kernel's check and with the check denied. It checks that the path is deferred, that
  the rest is labelled, that the deferred path is not recorded as applied, that a
  refusal of a known context is still an error, and that the path is labelled once the
  type is known. The labeller from before fails it with the traceback from the machine.
- In the enforcing test, `gen2` brings a type of its own (`extraRules`,
  `extraFileContexts`) and a program labelled with it (`fhsEquivalents`). Before the
  switch the test runs gen2's `dry-activate` through the same transient unit: that is
  the pre-switch without activation, which is what `boot` leaves until the next boot. It
  checks that the deferral line appears, that the program keeps its birth label and is
  not recorded, and that the rest of gen2 is labelled. After the real switch, the
  program has the new type.

**Found by the new test: a switch whose policy does not load.** The enforcing test also
switches to gen2 with `load_policy` made to fail. Activation then labels `/etc` anyway,
so that the links it has just written there do not keep the label they inherited
(`/etc/selinux/config`: `selinux_config_t`, which `systemd-fstab-generator` may not read
as a link). It did that with the new generation's file contexts, and once those name a
type the loaded policy does not know (gen2's own now), `setfiles` refuses them altogether
(`line 6299 has invalid context`). The link kept its label, and the generators of the
daemon-reload after it were denied. That branch now uses the file contexts of the system
switched from, which go with the policy that is still loaded.

## 50. Time zones for programs started with AT_SECURE (2026-12-16)

§48 left one difference from Fedora: a program that a domain transition starts with
AT_SECURE (the policy refuses `noatsecure` for most pairs) and that resolves a zone name
in `TZ` itself, before anything has set `TZDIR` again, does not find it. The owner
approved a small layout fix.

**Where glibc looks.** glibc's loader removes `TZDIR` from the environment of a program
started with AT_SECURE. `tzfile.c` then looks a relative name up in its built-in
directory, `zonedir`; nixpkgs' glibc (2.44-57 here) is built with
`makeFlags = [ ... "zonedir=/usr/share/zoneinfo" ... ]` (`common.nix`), and
`/usr/share/zoneinfo` is the only zoneinfo string in its `libc.so.6` (next to
`/etc/localtime`). NixOS does not have that directory; it sets `TZDIR=/etc/zoneinfo`
instead. A name glibc does not find as a file it parses as a POSIX `TZ` string:
`Europe/Amsterdam` becomes UTC with the abbreviation `Europe`. On the build host (NixOS,
without SELinux) `env -u TZDIR TZ=Europe/Amsterdam date +%Z` prints `Europe`.

**The fix**: a tmpfiles line, `L /usr/share/zoneinfo - - - - /etc/zoneinfo`, when SELinux
is enabled. tmpfiles creates `/usr/share` (mkdirat_parents_label: `usr_t`) and the link
with the label the file contexts give it, `locale_t` (Fedora: `/usr/share/zoneinfo(/.*)?
system_u:object_r:locale_t:s0`, the same entry Fedora's tzdata files get). `L` rather
than `L+`: whatever already exists there is left alone. With a tmpfs root (impermanence)
tmpfiles makes it again on every boot, after the policy is loaded; the `/etc` overlay
does not touch `/usr`. Not on the verity store (`image.repart.verityStore`), whose `/usr`
is the read-only image: tmpfiles would fail there, and nixpkgs leaves out `/usr/bin/env`
there for the same reason; such an image keeps the difference (`notes/02-design.md`
§8). The link names `/etc/zoneinfo`, not a store path, so it follows
`environment.etc.zoneinfo` and never changes. No policy rule: a program reads the path
and label Fedora has, the same way (through `/usr/share`, `usr_t`). The link then leads
to `/etc/zoneinfo` (`etc_t`, a link) and the store's tzdata, which a program that reads
time zones on NixOS reads already.

**The check.** The AT_SECURE subtest (§48) now reads the auxiliary vector of the login
shell (`/proc/$$/auxv`, entry 23, AT_SECURE) and requires `1`, and in a subshell
without `TZDIR` sets `TZ=Europe/Amsterdam` and prints the shell's own `%(%Z)T` for time 0,
which must be `CET`. The subshell is a fork of the AT_SECURE shell, so glibc's secure
mode still applies there.

Results (logs in `.lab/logs`):

- without the link (`zone-prefix-enforcing`, the module of `origin/importable-flake`
  and the new check): alice's login shell printed
  `at_secure=1 chars=1 tzdir=/etc/zoneinfo`, `builtin_tz=Europe`, `shell_tz=CET
  child_tz=CET`, and the test stopped there, exit 1, at the new assertion: the
  AT_SECURE shell without `TZDIR` took the zone for UTC named `Europe`;
- with it, `enforcing` (`zone-enforcing`): exit 0; alice, bob and carol each printed
  `at_secure=1 chars=1 tzdir=/etc/zoneinfo`, `builtin_tz=CET`, `shell_tz=CET
  child_tz=CET`. The label audit over `/usr` (restorecon -R -n), the unlabelled-file
  scan, the relabel checks and the second boot passed unchanged;
- `etc-overlay` (`zone-etc-overlay`): exit 0, the same lines.
- `impermanence` (`zone-impermanence`, tmpfs root: tmpfiles makes the link on every
  boot): exit 0. That test has no AT_SECURE check and audits labels only under
  `/var/lib/selinux`; its scan for unlabelled files found none.

## 51. MariaDB and io_uring, checked against Fedora's sources (2026-12-16)

§45 accepted one denial for MariaDB, `mysqld_t` creating an io_uring (`anon_inode`,
`io_uring_t`), and said nixpkgs' MariaDB then falls back to libaio, as Fedora's uses.
The first half holds; the second does not.

*Fedora.* The unversioned `mariadb` package is retired in rawhide ("retired in favor of
versioned package 'mariadb10.11'"); `mariadb12.3` is the default stream
(`mariadb_default 1` in its spec), with `mariadb10.11` and `mariadb11.8` beside it. None
of the three specs (src.fedoraproject.org, rpms/mariadb{10.11,11.8,12.3}, rawhide)
has liburing among its BuildRequires or a `WITH_URING` option; all have
`BuildRequires: libaio-devel`. The built `mariadb-server` 12.3.4-4.fc46 (rawhide,
mdapi) requires `libaio.so.1` and nothing of liburing, and requires
`(mysql-selinux >= 1.0.10 if selinux-policy-targeted)`. So Fedora's MariaDB never asks
for an io_uring and uses native AIO through libaio.

*Policy.* mysql-selinux (devexp-db/mysql-selinux) has nothing newer than the pin: tag
1.0.18, which flake.lock pins, is commit 1014b7f, and that is master's tip (`git
ls-remote`). `git log --all -G io_uring` and `git grep` over every branch (master,
pull_from_selinux-policy, refactoring) find io_uring nowhere; no issue or pull request
there mentions it. selinux-policy (fedora-selinux/selinux-policy, main at 5cf7161 of
2026-12-15) grants io_uring per domain with `kernel_io_uring_use`; `git grep` there
lists `named_t`, `ndc_t`, `mpd_t`, `smbd_t`, `sssd_t`, `setroubleshootd_t`,
`insights_core_t`, `virtd_t`, `virt_domain`, `virtqemud_t`, `virtstoraged_t`,
`staff_t`, `sysadm_t` and `unconfined_domain_type` (pull requests #2337, #2600, #2095,
#2024 and #2112 added some of them). Every domain gets the
type transition to `io_uring_t` (`kernel_io_uring_domtrans(domain)` in `domain.te`), no
more. No boolean or tunable mentions io_uring. Red Hat's bugzilla has no report of a
MariaDB or `mysqld_t` io_uring denial. A newer mysql-selinux or a Fedora boolean that
would allow it does not exist.

*nixpkgs.* `pkgs/servers/sql/mariadb/default.nix` adds `liburing` for 10.6 and later on
Linux and `libaio` only for older versions, so nixpkgs' MariaDB (11.4.13 here) has
io_uring and not libaio. MariaDB's `tpool/aio_linux.cc`: when io_uring cannot be set up,
it prints "create_uring failed: falling back to libaio" and tries libaio only
`#ifdef HAVE_LIBAIO`; without it no AIO implementation is returned. The journal of the
VM test shows the consequence after the message:

    [Warning] mysqld: io_uring_queue_init() failed with errno -13
    create_uring failed: falling back to libaio
    [Warning] InnoDB: native AIO failed: falling back to innodb_use_native_aio=OFF

So nixpkgs' MariaDB under Fedora's policy works, but InnoDB does its I/O through its
own threads, where Fedora's uses libaio. `innodb_linux_aio=aio` (MariaDB 11.4 has the
variable) does not help: with no libaio in the build it gives no AIO either.

*Options, and the choice.* A rule allowing `mysqld_t` io_uring would be policy of the
module's own for one domain, which the owner's rules exclude. A Fedora boolean or a newer
upstream module that grants it: none (above). A configuration default that avoids the
denial (`innodb_use_native_aio=0`) would only hide the denial: the I/O path stays
the same, still not Fedora's, and a hardcoded MariaDB setting in the module. Building
MariaDB with libaio instead of liburing would match Fedora, but it is an override of one
package and a rebuild of MariaDB for every user. So nothing changes in the module; what
changes is the description: the test's comment, README, and a gap in
notes/02-design.md §8. The enforcing test now also asserts the outcome
(`innodb_use_native_aio` is `OFF`): a policy or package change that gives MariaDB native
AIO again fails that assertion and makes someone revisit the accepted denial.
An administrator who wants io_uring for MariaDB can add this to `policy.extraRules`:

    gen_require(`
    	type mysqld_t;
    ')
    kernel_io_uring_use(mysqld_t)

The `gen_require` is needed: without it checkmodule stops with "unknown type mysqld_t"
and the system does not build. Both forms were checked by building the policy only (the
second builds), not in a VM.

*Run.* VM test `enforcing` passes (log `mdbu-enforcing`): the denial, three times over
the test's boots (`comm=mariadbd` once, `comm=mysqld` twice), each start of MariaDB
logging `errno -13` and `innodb_use_native_aio=OFF` (11 starts), and the new assertion
holds. VM test `package-modules` passes (log `mdbu-pkgmods`); MariaDB is not in it, it
was run as the brief asked, to show nothing else moved. Not run against nixos-26.11.

## 52. audit2allow -R: the index of the policy's interfaces (2026-12-16)

`audit2allow -R` writes the rules it finds as calls of the policy's interfaces
(`files_rw_etc_files(user_t)` instead of `allow user_t etc_t:file { ... };`). It reads
them from `sepolgen-ifgen`'s index of every interface in the policy's headers, with the
types each attribute in them stands for, read off a binary policy; Fedora writes it to
`/var/lib/sepolgen/interface_info` when selinux-policy-devel is installed (§47: left
for a decision).

The policy package now builds it (`passthru.interfaceInfo`): `sepolgen-ifgen` over the
headers the modules were built against (`make install-headers`, in the modules'
output; they have container-selinux's `container.if` and the NixOS add-on module's), with
the attributes of the linked policy. A per-package module's `.if` (§45) takes the place
of selinux-policy's copy of it, in `include/distributed`, where its Fedora package
installs it, as for building the module: the index has `grafana_*`, `frr_*` and
`usbguard_*` interfaces, which selinux-policy does not, and cockpit's 13 instead of
selinux-policy's 16. A header it cannot parse it leaves out and goes on; the build
prints which (none for Fedora's headers, its own and the packages') and fails only if
the index is empty. 15771 interfaces, 3.2 MB; the build takes about 6 s here
(`nix build --rebuild`, 8 cores), and is done again when the linked policy changes.
The index is reproducible (`--rebuild` found no difference).

Where audit2allow finds it: sepolgen's `defaults.py` names one data directory for the
index and for `perm_map` (which nixpkgs installs in selinux-python's output, so
`audit2allow -R` lacked it too). Two substitutions in `selinuxPython`: the directory is
the package's own (`perm_map`), the index is `/run/current-system/selinux/interface_info`,
a link the system's top level gets next to `selinux/policy`. Not in the system profile,
where `policy.xml` is: the first attempt did that, and evaluation found infinite
recursion; the policy looks at every `/etc` entry (`subsCandidates`), dbus' among them,
whose configuration names the system profile, which would then name the policy. The
index's store path is not in the label manifest, so it keeps `nix_store_t`, which every
domain may read.

sepolicy reads the same index (`sepolicy interface -l`, and `sepolicy generate`'s
`corenet_*` lookups), but first calls `gen_interfaces()`, which compares the index's
mtime with that of `/usr/share/selinux/default/include`; that does not exist here, so it
asked a non-root user to run `/usr/bin/sepolgen-ifgen` and, as root, ran that missing
path. A third substitution makes `gen_interfaces()` return at once: the index is built
with the policy.

Checked by hand first, outside a VM: the index made from the built policy, and a denial
of `user_t` appending to an `etc_t` file and one of `httpd_t` connecting to a
`postgresql_port_t` port, gave `files_rw_etc_files(user_t)` and
`corenet_tcp_connect_postgresql_port(httpd_t)` with a `require` block. That output as
`policy.extraRules` builds (the add-on module is compiled with the policy's macros) and
the linked policy has `allow user_t etc_t:file { append write };` and the rest.

The enforcing test now runs `audit2allow -R -a` as root and as carol through sudo
(`sysadm_t`), expects a `files_*etc_files(user_t)` call for bob's denial, with no other
denial logged meanwhile, and looks for container-selinux's and grafana's interfaces in
the index.

Still not available: `audit2allow -R -M` builds its module with Fedora's
`/usr/share/selinux/devel/Makefile` (and `make`), as `sepolgen`'s build script does;
README says to put what `-R` prints in `policy.extraRules`.

The enforcing test also runs `sepolicy interface -l` as root and expects
`files_rw_etc_files` in its list (6 s under TCG).

`policy.flavor = "refpolicy"` gets the index as well (every system links it): built
from refpolicy's headers outside a VM, it has 9461 interfaces (1.8 MB) and
`sepolgen-ifgen` parsed every header. No VM test covers that flavor.

The enforcing test passes on nixos-26.11 and on the flake's nixos-unstable. Root's
`audit2allow -R -a` takes about 10 s under TCG and prints, among the calls for the
other denials the test provokes, `files_rw_etc_files(user_t)` for bob's and
`kernel_io_uring_use(mysqld_t)` (selinux-policy's kernel interface, for
mysql-selinux's domain). A first run on unstable, on a branch point before 1198e24,
failed on the intermittent `staff_t` `setattr` denial on the `user_tmp_t` node `chr`
that 1198e24 expects; the branch is now on top of it.

## 53. Builds in a confined domain of their own, `nix_build_t` (2026-12-17)

The Nix daemon (`nix_daemon_t`) is unconfined, and until now so was everything it
executed: a sandbox escape in a build, or a build without the sandbox, ran with no MAC
limit. Fedora's `rpm_t` is unconfined too, but runs signed packages; the daemon runs any
allowed user's derivations. Roadmap C5. The owner allows a small self-written module
here, if it stays general and small.

**Where SELinux can attach.** Nix has no SELinux support: its sources (2.35.6) mention
SELinux only for the `security.selinux` xattr it ignores, no `setexeccon`. What the
daemon executes (`grep execv` over libstore): the builder (forked worker, then the
sandbox child: namespaces, chroot, `setuid` to the build user, `no_new_privs`, seccomp,
`execve`); the build hook `nix __build-remote` (`hook-instance.cc`), started for every
build whatever `builders` says, which opens the local store (database, big lock) before
it declines and copies the outputs of remote builds into the store; `pre-build-hook`,
`post-build-hook`, `diff-hook`; `ssh` for `ssh://` stores; `lsof` only off Linux. The
`external-builders` feature replaces the sandbox altogether. Builtin builders
(`builtin:fetchurl` and friends) run in the forked child without an exec.

A type transition on the builder's exec catches the hooks too: they are the same kind of
file (a script in the store, `bin_t`), and the build hook must not be confined (it needs
the database). They differ in one thing the kernel checks: Nix sets `no_new_privs` in
every builder (`enterChroot`, also without the sandbox) unless `allow-new-privileges` is
set, and in none of the hooks. Under NNP an exec may change domain only where
`nnp_transition` allows. So: every file the daemon executes leads into `nix_build_t`,
except the daemon's own program, which leads into `nix_hook_t` (unconfined); the daemon
may `nnp_transition` into `nix_build_t` only (a constraint, since the module's
`nnpTransitions = "services"` grants it to every service). A builder that is `nix`
(whose environment the user writes: `LD_PRELOAD`, `NIX_CONFIG` with `plugin-files`)
cannot reach the unconfined domain. Hooks given as store paths are labelled as the
daemon's program (an equivalence to `/usr/bin/nix-daemon`). No change to Nix; a patch
calling `setexeccon` before the builder's exec would have been the alternative, with a
rebuilt Nix for everyone and a patch to carry per Nix, Lix and Determinate Nix.

**Measured, in a lab VM (enforcing test system).** The kernel, when it refuses
`nnp_transition`, does not fail the exec: it falls back to the old domain and checks
`execute_no_trans`. Both denials are in the log:

```
avc: denied { nnp_transition } comm="nix-daemon" scontext=nix_daemon_t tcontext=nix_hook_t tclass=process2
avc: denied { execute_no_trans } comm="nix-daemon" path=".../nix-2.35.6/bin/nix" scontext=nix_daemon_t tcontext=nix_daemon_exec_t tclass=file
```

The second comes from the constraint that `nix_daemon_t` executes nothing without a
transition; without it the builder's `nix` would have run in the daemon's domain. The
constraint also closes builders of any type the transition rule does not list.

**The domain.** An allow list, Fedora's interfaces where they exist: read and run the
store (`corecmd_exec_all_executables`, `domain_read_all_entry_files`,
`systemd_read_unit_files`, `files_read_kernel_modules`, `nix_store_t`: the store's
labels, 3.2 of the design); create in what is born in the store (the output, the
sandbox's chroot `/nix/store/<drv>.chroot`) and in the build directory
(`/nix/var/nix/builds`, given a new store path's type by a file context); the sandbox's
devices, `/proc`, `/sys`, sysctls, cgroups (read), tmpfs (`/dev/shm`, with `map`:
Python's semaphores), ptys; connect to any port, bind unreserved ones, DNS, passwd;
anything to its own processes, sockets, IPC and user namespace. 58 lines in `nixos.te`,
11 constraints in `nixos_builds.cil` (7 `relabelto`, `setfscreate`, `transition`, `nnp_transition`, `execute_no_trans`; the last two new, `transition` changed), one file context. Two of Fedora's types are named:
`abrt_helper_exec_t` and `container_runtime_exec_t` already have a transition from
`nix_daemon_t` (from `unconfined_domain`), and a second `type_transition` for the same
pair does not link (tried: `Conflicting type rules ... existing=abrt_helper_t`).

Builds tried in the lab, as alice through the daemon (sandbox), and as root through the
daemon with `--option sandbox false`, enforcing and then under the `nodontaudit` policy:
the builder's context (`nix_build_t`), the post-build hook's (`nix_hook_t`); a
fixed-output build that reaches the VM's web server and an ordinary one that does not
(its own network namespace); bash with coreutils (files, links, a FIFO, `/dev/shm`,
`/dev/urandom`, `/proc`, `/sys`, `id`, `df`, background jobs); Python with a pty, a
socket pair, TCP, UDP and Unix sockets, `multiprocessing` (fork, a queue, a lock),
`PROT_EXEC` anonymous memory, `memfd`, a child process. Denials found and granted:
`map` on `tmpfs_t` (semaphores), cgroup reads (`nproc`, without the sandbox). Denials
left: without the sandbox, `/tmp` (`tmp_t`) and `getattr` on host devices (`ls -la
/dev`). Under `nodontaudit` nothing new for `nix_build_t`. The forged-label build is
refused as before, now as `nix_build_t` (`setfscreate`, `relabelfrom` on the output's
type: the domain has no relabel permission at all; the constraints stay).

**Test.** A subtest of `enforcing` and `enforcing-trust-everything`: the builder runs in
`nix_build_t`; the post-build hook (set in the test system, a store path) is labelled
`nix_daemon_exec_t` and runs in `nix_hook_t`; the fixed-output build reaches the VM's
web server, the other does not; a builder that is `nix` fails; files in alice's home
and in `/root`, made readable by mode (and read by `nixbld1` outside a build), are
`ENOENT` in a sandboxed build and `EACCES` without the sandbox, with the two denials
expected.

**Not done, and limits** (design §6): the daemon stays unconfined, builtin builders run
in it; the network is the sandbox's business; with one tier `nix_build_t` writes
`bin_t`, the type of installed software; `ssh://` substituters, `sandbox-paths` outside
the store, `recursive-nix` and hooks outside the store do not work with the default;
real nixpkgs builds (compilers, test suites, `uid-range`) were not tried: none can run in
the VM test. `nixBuildDomain = false` turns it off; `permissiveDomains =
[ "nix_build_t" ]` logs instead.

**Lix.** Lix 2.95.4 (nixos-26.11 has it, and Nix 2.35.6 as above) does it differently:
its daemon executes `libexec/launch-builder`, which makes the sandbox's mounts itself and
sets `no_new_privs` only then, and `libexec/run-build-hook`, which executes the build
hook. Both would enter `nix_build_t`, without `no_new_privs`, and need what a build may
not. Read in the sources, not run. `nixBuildDomain` therefore defaults to on only when
`nix.package` is named `nix`.

**Runs** (this machine, TCG): `enforcing` (log `nixc-enforcing-3`) and
`enforcing-trust-everything` (`nixc-trust-2`) pass, the new subtest and the
`nodontaudit` one included; `first-switch` (`nixc-first-switch`) and `impermanence`
(`nixc-impermanence`) pass. An earlier `enforcing` run did not boot within the driver's
300 s (machine under load; `nixc-enforcing`), and `nixc-trust` failed on a quoting
mistake in the new subtest, since fixed.

## 54. `nix_build_t` after review: only the daemon in `nix_daemon_t`, what builds need (2026-12-17)

An adversarial review of §53 found these, all fixed:

**`nix` run by other services became a build.** `init_daemon_domain(nix_daemon_t,
nix_daemon_exec_t)` gives `type_transition initrc_domain nix_daemon_exec_t:process
nix_daemon_t`, and `nix_daemon_exec_t` is `nix` itself (the multi-call program). A unit's
script (`initrc_t`) or a program PID 1 starts that runs `nix` as root
(`nixos-upgrade.service` through `nixos-rebuild`, `nix-gc`'s script) ran it in
`nix_daemon_t`, and with `nixBuildDomain` everything that client executed either entered
`nix_build_t` or was refused by the `execute_no_trans` constraint: `git` for `fetchGit`
and `git+https` flake inputs, programs of `nix run`/`nix shell`, `builtins.exec`. Now the
policy declares what `init_daemon_domain()` does without its transition (`daemon` and
`direct_init_entry` attributes, `domain_type`, `domain_entry_file`), the daemon's unit
sets `SELinuxContext=system_u:system_r:nix_daemon_t:s0`, and PID 1 executing `nix` enters
`unconfined_service_t` (`type_transition init_t nix_daemon_exec_t:process
unconfined_service_t`, `domain_entry_file(unconfined_service_t, nix_daemon_exec_t)`), as
it does for any `bin_t` program. Without `direct_init_entry` the domain check reported
`init_t may not execute nix_daemon_exec_t` for `nix-daemon` and `nix-optimise`. Test:
`builtins.exec` of a program printing its parent's domain and its own, from a unit's
script: `initrc_t initrc_t`; from `systemd-run`: `unconfined_service_t
unconfined_service_t`.

**`build-dir`.** The file context named `/nix/var/nix/builds` only; a `build-dir` set
elsewhere got the type of its parent and every build failed. The file context now
follows `nix.settings.build-dir`, and tmpfiles creates (`d`) and relabels (`z`) one that
is not the default (`policy-options` and `assertions` check both).

**Hooks outside the store** (`post-build-hook = /etc/nix/upload.sh`, the manual's
example) run in `nix_build_t` or not at all; the module now warns about each one in
`nix.settings` (`assertions` checks the warning and its absence for a store path and
with `nixBuildDomain = false`).

**What real builds need.** Measured with `nix_build_t` permissive (`permissiveDomains`)
in the `enforcing` test, a builder probing, with the sandbox and without: a program run
from the build directory, `io_uring_setup`, `userfaultfd` (user mode), a key in the
session keyring, and in a user, mount, network and PID namespace of its own a `tmpfs`,
a bind mount, port 80, `/proc`. Denied: `anon_inode create` for `io_uring_t` and
`userfaultfd_t`; `key write` on the session keyring, which is `init_t`'s (systemd makes
it for the daemon's unit and Nix keeps it), and on its own; `filesystem mount` on
`tmpfs_t`; `dir mounton` on the build directory's type; `name_bind` on `http_port_t`.
Granted with Fedora's interfaces: `kernel_io_uring_use(_inherited)`,
`kernel_userfaultfd_use(_inherited)`, `fs_mount_tmpfs`, `fs_unmount_tmpfs`,
`fs_mounton_tmpfs`, `kernel_mount_proc`, `kernel_unmount_proc`,
`corenet_{tcp,udp}_bind_all_ports` (instead of the unreserved ones: a port below 1024
needs a capability the build has only in a network namespace of its own), and
`self:key`, `<new path type>:dir mounton`. The key shared with the daemon stays refused;
the probe joins a session keyring of its own first (`keyctl JOIN_SESSION_KEYRING`), as
a test suite that uses keys should. With these rules the second permissive run logged
nothing for `nix_build_t` but the forged-label build's denials. A C program built with
`make` and `gcc` (the compiler from the system closure, `/etc/selinux-lab-cc`) in the
build directory, both ways, needed nothing new. Not tried: real nixpkgs packages, NixOS
VM tests as builds, binfmt-emulated builds, `uid-range`, remote builds, `sandbox-paths`,
nixos-26.11.

**Documentation.** Trusted users can set `allow-new-privileges` and hooks per client, so
their builds are not confined (they are root-equivalent); with one tier a root hook in
`nix_build_t` can rewrite the store (design §6). The constraint count in §53 was wrong:
`nixos_builds.cil` has 11 statements with `nixBuildDomain`. Policy now: 13 lines for the
daemon, 67 for the builds (`gen_require` not counted).

**Runs**: measurement `nixc2-measure` (scratch copy with `nix_build_t` permissive; the
log holds the last of three runs); `enforcing` (`nixc2-enforcing`),
`enforcing-trust-everything` (`nixc2-trust`), `first-switch` (`nixc2-first-switch`),
`impermanence` (`nixc2-impermanence`) pass, on the commit with these changes. The
non-VM checks (`assertions`, `policy-options`, `domain-check`, `neverallow`,
`minimal-system`, `domain-templates`, `collisions`, `perlless`) pass.

## 55. aarch64 in CI, under TCG (2026-12-16)

§48 left `checks.aarch64-linux.enforcing` evaluated but never run: GitHub's arm runners
(`ubuntu-24.04-arm`) have no `/dev/kvm`. What a run without KVM needs, checked in
nixpkgs (the flake's lock and nixos-26.11):

- **QEMU** falls back by itself. `nixos/lib/qemu-common.nix` starts aarch64 guests with
  `-machine virt,gic-version=max,accel=kvm:tcg -cpu max`: no KVM, then TCG. On aarch64
  hosts that is software emulation of the same architecture, not of another one (which
  is what §48 had ruled out). `-cpu max` emulated pointer authentication with QARMA5 in
  older QEMU, which is slow under TCG. Both nixpkgs have QEMU 11.1.2 for aarch64; in its
  source, `target/arm/cpu64.c` uses the faster implementation-defined algorithm when no
  `pauth-*` property is given, unless `backcompat-pauth-default-use-qarma5` is set, and
  `hw/core/machine.c` sets that only for machine types up to 9.2 (`hw_compat_9_2`).
  `-machine virt` is 11.1, so nothing is set for that.
- **Nix** only needs `kvm` in `system-features`: the test derivation requires
  `kvm nixos-test` and checks nothing else. The runner gets the same Nix settings as the
  x86_64 ones. This machine runs the x86_64 tests that way, without KVM.
- **The driver** waits for the root shell 10 x 30 s after it starts QEMU
  (`Machine.connect`). Under TCG the initrd alone can take longer: on the first boot it
  labels the whole store (here, x86_64 under TCG: 136 to 157 s in earlier logs, so 300 s
  is not far off on a slower runner). `boot()` in `tests/lab.py` now waits first for the
  console line `Switching root.` (or `emergency mode`), up to `BOOT_TIMEOUT` (3600 s), and
  only then for the shell. Every boot of every test prints that line (checked in the
  logs of enforcing, etc-overlay with eleven boots, impermanence, nixos-init, image-store
  and the desktops; only enforcing was run with the change). An initrd that reaches
  emergency mode still fails after the 300 s; one that hangs before either line (a stuck
  labeller, a kernel panic) now fails after `BOOT_TIMEOUT` instead.
- **The global timeout** of the lab tests is 5 h on aarch64 and stays 2 h on x86_64
  (`tests/lib.nix`): the enforcing test takes 50 to 70 min on this machine (x86_64, TCG,
  8 cores shared with another test VM); a 4-vCPU arm runner may take two to three times
  that, not measured. The CI job allows 6 h, GitHub's limit.

The CI job `vm-tests-aarch64` (separate `ci:` commit) runs the enforcing test only,
against unstable and 26.11, after `build-aarch64`, which pushes the kernel, systemd and
SELinux userland to Cachix when `CACHIX_NAME` is set (the test VM uses the same
derivations). Without that cache the job builds them itself first, on 4 vCPUs (the
kernel alone about an hour), and that time comes out of the same 6 h. The VM keeps its
2 cores and 1.5 GB.

It is not a merge gate: `ci-result` (on main) does not list it, so a failure shows on a
pull request but does not block it, until the job has been seen passing. To make it one,
add `vm-tests-aarch64` to `ci-result`'s `needs`. The weekly policy-update pull request
waits for all of `ci.yml`, so it now opens up to 6 h later; a failing aarch64 run makes
it say "CI did not pass on this commit" (it still opens).

Verified here: the aarch64 check evaluates; the changed `boot()` on x86_64 under TCG
(log `arm-enforcing-1`, exit 0, 4190 s of test script): all ten boots waited for the
line (184.8 s on the first boot, which labels the store; 24.6 to 37.8 s on the nine
later ones), and the shell then came up in 16.6 to 58.8 s, well within 300 s. Only CI
shows how long the aarch64 run takes and whether it passes.

## 56. The store labeller and the pre-switch, after an adversarial review (2026-12-17)

An adversarial testing round (six lenses, each reproducing what it found) reported
defects in `tools/apply-labels.py` and in `selinux-pre-switch`, the module's drop-in for
nixos-rebuild's transient unit (§41, §49). No policy rule was added or changed.

**The pre-switch reset the running system's labels** (high; found by four lenses,
reproduced in the VM). nixos-rebuild(-ng) runs `switch`, `boot`, `test` and
`dry-activate` through the same unit (`--unit=nixos-rebuild-switch-to-configuration`),
so the pre-switch runs for all four, and a switch can also fail before its activation.
The labeller's step 2 reset every label on record that the new manifest did not have,
and the record was then the new manifest alone. After `boot` the old system goes on
running until the reboot: an update that gives a daemon a new store path left the
running daemon `bin_t`, and a restart ran it as `unconfined_service_t` (seen with nginx
and sshd; a confined login over that sshd could not start its shell). The stock enforcing
test showed it too, without asserting on it: gen2's `dry-activate` logged
`stale_reset=5` (log `nixc2-enforcing`).

Now the pre-switch passes `--add-only`: step 2 is skipped, and the record keeps the
entries of earlier runs besides what this run applied (the new manifest wins for a path
both have; so does the record of canonical links). The runs that know which system runs
reset what is stale, as before: the activation after `switch` or `test`, and the initrd
at the next boot, both without the flag. The optimiser's `selinux-relabel-store` after a
`boot` resets what only the system to be booted wants; its boot labels it again.
§49's deferral is unchanged: a deferred path's earlier label stays on record. Left: a
path that both systems contain and label differently gets the new label from the
pre-switch (not seen; an update gives a program a new store path).

**A recorded label whose type the loaded policy no longer knows** (medium, unit). After
a switch back to a policy without a type, the kernel reports a file of that type as
`unlabeled_t` to whoever lacks `mac_admin`, so `getcon()` returned None, step 2 compared
None with the recorded context and left the file alone, and the record dropped it: the
file kept the unmapped context until a `--force`. Step 2 now also resets a file on record
that reads as unlabeled. That is safe because step 1 has run first: a store path with no
label at all has been labelled by then (its top-level entry carries none either), so a
file on record that still reads as unlabeled has a type the policy does not know. With
the pre-switch adding only, this case now also arises with two tiers (the pre-switch of
the older system no longer resets the file while the newer policy is still loaded), so
the two fixes belong together.

**Lowering kept optimised user files trusted** (medium, unit). On the first boot with
two tiers after one, files outside the booted closure are lowered to `nix_store_t`, but
every file with more than one link was skipped, meant for a file the optimiser made one
inode with a system file. With `auto-optimise-store` every file has a second link, its
entry in `/nix/store/.links`, so user files kept `bin_t` for good. Now, only when
lowering, the labeller first collects the inodes of the trusted paths' files that have
more than one link, and skips only those. A review of that fix found the same gap one
level up: an untrusted store path that is a single file (`nix-store --add`) got its own
label without that check, so a system file the optimiser had made one inode with it was
lowered along with it, and the boot (no `--deep`) never raised it again. The trusted
paths' own top-level entries now count among those inodes as well, and such an untrusted
single-file path keeps its label.

**The pre-switch ran under the unit's start timeout** (medium; mechanism confirmed on
systemd, not seen in a VM). An `ExecStartPre=` counts against `TimeoutStartSec=`
(systemd's default 90 s; nixos-rebuild and nh set none; NixOS' test VMs use 300 s, this
project's lab VM 15 min). A
pre-switch that hashes a large update for the canonical links, on a slow disk, or that
waits for another labeller's lock was killed, and the switch never ran. Measured by the
reviewers: about 2 s per GB of new store content on an SSD with a warm cache (18 GB in
35 s), 10 s for a 2.7 GB closure. The drop-in now sets `TimeoutStartSec=infinity`; the
switch itself (`ExecStart=`, `Type=exec`) was never under that timeout.

**Systems without the module** (medium; code-confirmed). A target without
`selinux/labels/manifest.tsv` (the module turned off, a generation from before it) made
the pre-switch exit 0, and with two tiers PID 1 then refused its
`bin/switch-to-configuration`, a file of that never-activated system: turning the module
off with `nixos-rebuild boot` failed. The pre-switch now raises that system's closure
(`nix-store -qR`) with an empty manifest, the same trust decision as for a system with
the module (who may start the unit may activate any system), and only for a path that
ends in `/bin/switch-to-configuration` in the store.

The first VM run of these changes (log `fixlab-enforcing`) failed: the `nosel`
specialisation's dry-activate changed three of the running system's labels. `--add-only`
skipped step 2, but step 1 still set a trusted path's top-level entry to the default, and
"repaired" a single-file path whose type is neither tier's, whenever the new manifest
lacked it. A system without the module (empty manifest) shares such paths with the
running one (`post-build-hook`, `selinux-store-suid`, `selinux-inactive`, which have types
of their own). With `--add-only`, step 1 now also leaves alone every path on record that
still carries the recorded label.

**A path collected meanwhile** (low). A path that the garbage collector removed between
the labeller's read and its write ended the run with `FileNotFoundError`; now it is
skipped. The other low findings are listed in the design notes' section 8 and not fixed:
file names with a newline in the manifest format, a `.tmp-selinux-link-<pid>` left by a
labeller killed inside the canonical-link step, the walk by path name (with `--force`, a
build swapping a directory of its output for a symlink), and one unreadable store entry
stopping the whole run.

**Upgrading.** The pre-switch is the running system's: the first rebuild onto this
version still runs the old one, with its resets.

**Tests.** `tests/applier-tiers.sh` (`just test-applier`) gained a test for each change
to the labeller; each fails with that change reverted (the pre-switch test without the
skip of step 2 and without the kept record, separately; the single-file lowering and the
kept recorded labels in step 1 each against the commit before). In the VM test
`enforcing` (two tiers): before gen2's `dry-activate`, a transient unit of the
pre-switch's name shows `TimeoutStartUSec=infinity`; a specialisation `nosel` (SELinux
off) is dry-activated through the same unit, its `switch-to-configuration` born
`nix_store_t` and `bin_t` afterwards, and the running system's labels that differ from
its manifest are the same before and after; gen2's dry-activate logs `stale_reset=0` and
leaves the same; after the switch back from gen2, gen2's program of the type only gen2's
policy has is `bin_t` again (in `enforcing-trust-everything` too, one tier).

Results: `enforcing` passes (log `fixlab-enforcing-2`), `enforcing-trust-everything`
passes (log `fixlab-trust-everything`; the switch back relabelled the `unlabeled_t`
program without a denial). On the code before these changes, with the new assertions
turned into printed checks (log `fixlab-oldcode-enforcing`, stopped after them), every
one failed: the start timeout was `15min` (the lab VM's default), the `nosel`
dry-activate failed with `Unable to locate executable ... Permission denied` (status
203), its `switch-to-configuration` stayed `nix_store_t`, gen2's dry-activate logged
`stale_reset=5` and left four of the running system's labels reset (unit files of
`mandb`, `nix-daemon`, `dbus-broker`, ...), and the program of the unknown type stayed
`unlabeled_t` after the switch back.

## 57. The live-switch snippet after an adversarial review: run-time mode, nixos-enter (2026-12-17)

Two findings of the adversarial round on the activation snippet's live branch
(`activationScripts.selinux` in `modules/selinux.nix`), both reproduced in a VM.

**A switch forced the mode back.** [verified] Every live switch whose policy loaded wrote
the generation's mode to `/sys/fs/selinux/enforce`. After `setenforce 0`, or a boot with
`enforcing=0` (the recovery README describes), `switch-to-configuration test` to the same
enforcing generation put the machine back into Enforcing (tester's log
`adv-boot-switch-in-recovery-forces-enforcing`, on 27f345e; the mode code is the same on
this base: `MODE-AFTER-SWITCH: {'setenforce 0, then a switch': 'Enforcing',
'enforcing=0 boot': 'Permissive', 'enforcing=0 boot, then a switch': 'Enforcing'}`). So a
`nixos-rebuild switch` made to try a fix ended the recovery. Fix, the same way as the
booleans: each generation records its declared mode (`$out/selinux/mode`), and a switch
sets the mode only when the new generation declares another one than
`/run/current-system/selinux/mode`, when that file is missing (a generation from before),
or when `/run/selinux-booleans-unapplied` says the previous switch did not apply its
settings (a failed mode write now leaves that file too). Otherwise the running mode stays
and the switch prints that it does, with the declared mode. Switching to the permissive
specialisation and back still changes the mode (existing subtest). Subtest "a switch to a
generation of the same mode keeps a run-time permissive mode" in the enforcing test.
With the fix (log `fixact-enforcing-4`, exit 0, 4091 s of test script): all three cases
stay Permissive and the switch prints "the mode set at run time stays; the
configuration says enforcing (setenforce 1, or the next boot)". The subtest's permissive
stretch is added to `SKIP`: permissive, mysqld goes past the io_uring it may not create
and is denied `read write` and `map` on it too (`permissive=1`), which a later check of
the whole audit log took for new denials (log `fixact-enforcing-3`). An earlier run
(`fixact-enforcing`) failed once in the selinux-why subtest, before this subtest: bob's
probe denial was not among the boot's denials. The two later runs passed it; not
investigated further.

**nixos-enter loaded the target's policy into the host.** [verified] `nixos-enter` (and
`nixos-install`, which uses it) bind-mounts the host's `/sys` and `/proc` and runs the
target's activation in a chroot. The snippet only tested `/sys/fs/selinux/enforce`, so it
took the live branch: it loaded the target's policy into the host's kernel, set all the
target's booleans and its mode, and ran setfiles and relabel on what it saw. New VM test
`nixos-enter` (check `nixos-enter`): the host runs permissive with
`httpd_can_network_connect` set at run time and enters an enforcing specialisation of
itself at `/mnt`. On the old code (log `fixact-old-nixos-enter`, exit 1): enforce 0 -> 1,
the boolean on -> off, policy loads 1 -> 2. Fix: the live branch is skipped, with a
message, when `IN_NIXOS_ENTER` is set or `/` is not `/proc/1/root` (device and inode
compared; the comparison is skipped where that link cannot be read). The target is
labelled when it boots (the initrd labels the store and `/etc`; a new installation's
first boot relabels all file systems). With the fix (log `fixact-nixos-enter-2`, exit 0):
the host's state is unchanged and the message is printed.

No policy rule was added. The `nixos-enter` check runs in CI through a separate `ci:`
commit.

**After the review of these fixes.** [verified] Three changes. (1) The chroot test
decides first: the snippet reads `/proc/1/root` and compares it with `/`; only where that
link cannot be read does `IN_NIXOS_ENTER` decide. Before, the variable alone skipped the
live branch, so one left over in a shell of the running system made a switch report
success without loading the policy, and the `/proc/1/root` comparison was never what the
test exercised. (2) A failed switch no longer ends a mode set at run time when it would
not have changed the mode: the mode has its own marker, `/run/selinux-mode-unapplied`,
left only when the switch had to change the mode and could not (policy not loaded, or
the write failed); `/run/selinux-booleans-unapplied` is about booleans only again.
(3) README and 3.6 state when a switch still sets the mode (first switch from a
generation without `selinux/mode`, a switch to such a generation, the switch after one
that had to change the mode and could not); section 8 lists a chroot without `/proc` as
a gap. The `nixos-enter` test now also runs the activation inside without
`IN_NIXOS_ENTER`, then on the host: activation with a leftover `IN_NIXOS_ENTER=1`, a
failed switch (load_policy bind-mounted to `false`) of the same mode after `setenforce 1`
followed by a good one, and a failed switch to the enforcing target followed by a good
one; it collects all failed checks before failing. On the branch's previous code (log
`fixact-r2-old-nixos-enter`, exit 1): the leftover variable skipped the switch, the mode
set at run time went back to 0 after the failed switch, and no mode marker existed. With
the change: `fixact-r2-nixos-enter` exit 0 (227 s of test script); `fixact-r2-enforcing`
exit 0 (3990 s; all three mode cases stay Permissive).

## 58. Who may use the Nix daemon: `nix.extraOptions` (2026-12-17)

An adversarial review found that `nixForConfinedLogins = false` could be undone without
the build noticing. The module's assertion read `allowed-users`, `trusted-users` and
their `extra-` variants from `nix.settings` only. NixOS writes nix.conf with the settings
first and `nix.extraOptions` after them (`pkgs.formats.nixConf`), and Nix lets a later
`allowed-users` or `trusted-users` line replace an earlier one. So `nix.extraOptions =
"allowed-users = *"`, or `"trusted-users = root @wheel"` with a confined login in
`wheel`, let confined logins into the daemon, and the build passed. The reviewer showed
it by evaluation at 27f345e, and with Nix's own parser (`nix config show` on the
generated file). The policy does not close it: `user_t`, `staff_t` and `sysadm_t` may
connect to the daemon's socket whatever the option says.

*Fix.* The assertion now also reads `nix.extraOptions`, parsed the way Nix parses a
config file (`src/libutil/configuration.cc` in the pinned Nix, `parseConfigFiles`):
split at newlines, cut each line at `#`, split it on blanks, and take a line whose first
word is the key and whose second is `=`. Nix refuses a line in any other form
(`allowed-users=*` is a syntax error), so nothing else needs to be recognised. A value
in `nix.settings` given as one string (`extra-trusted-users = "root bob"`, which the
free-form settings type accepts) is now split into names as Nix splits it; before, it
was compared as a whole and missed. The lists are joined rather than evaluated in order,
so a line that a later one replaces still fails the build: for these four keys the
check may be stricter than Nix. A newline inside another setting's value (which
nix.conf's renderer does not escape) can still smuggle in a line; the check guards
against mistakes, not against the administrator. No policy rule added.

*Not checked*, now named in the option's description and in notes/02-design.md §8: a
file an `include` or `!include` line names (it may not exist at build time, and often
holds secrets), `NIX_CONFIG` in the daemon's environment, and the other files the
daemon reads (`loadConfFile` in `src/libstore/globals.cc`: root's
`~/.config/nix/nix.conf` and `/etc/xdg/nix/nix.conf`). Refusing `include` lines would
break the usual way of giving Nix access tokens.

*Left as documented gaps* (§8), from the same review: a system user (not `isNormalUser`)
whose logins `%group` or `__default__` confine keeps the daemon, because the daemon sees
a uid and the same account may be a service that needs Nix; naming it in
`security.selinux.logins` has it refused. Shell scripts that keep an entrypoint type
(a launcher of a generic `.X-wrapped` program, or a script of its own) take `BASH_ENV`
and `PATH` from a caller that enters their domain; that no such script reaches a domain
stronger than its caller's was not shown either way. `staff_t` enters
`container_runtime_t`, which is unconfined, by running `podman`, `runc` or `crun`
(`sesearch` on the built policy: `type_transition staff_t
container_runtime_exec_t:process container_runtime_t`; `seinfo`: `unconfined_domain_type`,
`can_setenforce`, `can_load_policy`); this is Fedora's policy as Fedora ships it, and the
README now says so.

*Test.* The flake check `assertions` gains four cases that must fail evaluation
(`extra-trusted-users` as one string; `allowed-users = *`, `trusted-users = root @wheel`
and an `extra-allowed-users` line with tabs and a comment in `nix.extraOptions`) and one
that must not (a commented-out `allowed-users = *` and a `trusted-users` line without a
confined login). On the old module each of the four evaluated without an assertion
(tried one at a time), so the check failed; with the fix the check evaluates.

## 59. The one-off relabel: btrfs subvolumes and file systems mounted after the initrd (2026-12-17)

An adversarial testing round found two kinds of trees that the one-off relabel
(`tools/relabel.py`) never labelled, while the pass was recorded as done
(`.relabelled`, no `relabel-failures`, no warning):

- **btrfs subvolumes that are not mount points.** setfiles emulates FTS_XDEV
  (libselinux 3.11, `selinux_restorecon.c`: it skips a directory whose `st_dev` differs
  from the walk's root; setfiles always sets `SELINUX_RESTORECON_XDEV`). On btrfs every
  subvolume has a device number of its own (`stat`: `/srv` 35, `/srv/sub` 38), while
  mountinfo shows one for the file system (0:33) and only the subvolumes that are
  mounted. The plan comes from mountinfo, so a nested subvolume (an installer's `/home`,
  snapper's `/.snapshots`, machined's `/var/lib/machines`, docker's btrfs driver) was
  not walked by anything. The tester saw it in a VM: three files in nested subvolumes
  `unlabeled_t`, the plain directory beside them `var_t`.
- **File systems mounted only after the initrd.** The pass runs in the initrd and walks
  what is mounted there: `/`, and what NixOS needs for boot. A `/home` partition that is
  not `neededForBoot`, or ZFS datasets that `zfs-mount.service` mounts, were only an
  empty mount point there. Fedora does not have this problem: its
  `selinux-autorelabel.service` runs `fixfiles onboot` in stage 2 (after
  `local-fs.target`, before `sysinit.target`), and `fixfiles restore` without arguments
  walks every mounted file system that has `seclabel`.

**bcachefs** was checked in its source (`fs/bcachefs/fs.c`, Linux 6.12 and 6.16):
`bch2_getattr` sets `stat->dev = inode->v.i_sb->s_dev` for every subvolume (it reports
the subvolume with `STATX_SUBVOL` instead), so setfiles walks into them. Not run.

**The fix**, general and without policy rules:

- `relabel.py` lists the subvolumes of each btrfs file system mounted
  (`BTRFS_IOC_TREE_SEARCH` over the tree of tree roots for `ROOT_REF` and `ROOT_ITEM`
  items, `BTRFS_IOC_INO_LOOKUP` for the directory each is in: what `btrfs subvolume
  list` does, with `fcntl.ioctl`; needs `CAP_SYS_ADMIN`, which the initrd and the units
  have). A subvolume that is not mounted itself becomes a mount of its own, at the path
  where it is seen (through the mount that shows the deepest directory above it; not
  one that another mount hides), and so a walk of its own: the walk around it stops at
  it by itself (setfiles' XDEV; it is no exclude and is not detached), `--since` roots
  in it are walked in it, and one below a bind mount made later is made for its run
  like the bind mount. Left out, each with a line in the log: a read-only one, which
  cannot take labels (instead of a `relabel-failures` entry per file), and a snapshot
  (a non-zero `parent_uuid` in its `ROOT_ITEM`), which keeps the labels of what it was
  taken of, as on Fedora; `--since` roots in them are not walked.
- The initrd's full pass records what it walked in `/var/lib/selinux/relabelled-mounts`:
  for every labelled mount, made later ones included, statvfs' `f_fsid` (from the
  file system's UUID on ext4, btrfs per subvolume, ZFS; from the device number on XFS
  and f2fs) and the path. `selinux-relabel-mounts.service` (stage 2, after
  `local-fs.target`, before `sysinit.target`, `TimeoutStartSec=infinity`, as Fedora's
  unit sits; `RemainAfterExit`, as a live switch starts `sysinit.target` again) runs
  `relabel.py --late`: every labelled mount but `/` that is not in the
  record is walked as a full pass walks it (with its subvolumes), and added; if the walk
  fails it is not tried again, and `relabel-gave-up` makes root's logins warn. A full
  pass resets the record, so `/.autorelabel` or a boot without SELinux reaches these
  file systems again; a file system mounted for the first time is walked once. On a
  system from before this change the initrd's `--since` creates the record from what it
  has mounted, so the next boot walks a late `/home` once (with `-F`, as a full pass).
  The unit refers to `/run/current-system/selinux/relabel`: naming the script's store
  path made the policy depend on itself (the policy reads `systemd.services` to find
  units run by login users).
- The initrd's `--since` also leaves the roots it found in `relabel-late-roots`, with
  what it had mounted; `--late` walks them in the mounts the initrd did not have (a
  change of the file contexts below a late `/srv/www`, after `nixos-rebuild boot`).

**Review.** A review of the first version found four defects, fixed in the same branch:
the unit ran again at every live switch (a oneshot without `RemainAfterExit` wanted by
`sysinit.target`, which `switch-to-configuration` starts again; `selinux-record-boot`
shows it in the journal of earlier runs) and walked with `-F` whatever had been mounted
by hand since boot; writable snapshots were relabelled by the path where they are seen
(a snapshot of `/` would lose its labels); subvolume walks were also `-e` excludes of
the walk around them, so thousands of subvolumes a user makes in their home made the
argument list too long, and the `OSError` crashed `relabel.py` (now no such excludes,
and an `OSError` is a failed walk); a failed `--late` walk left only a journal line.

Left open (02-design §8): a file system mounted after the unit has run (`nofail`, which
`local-fs.target` does not wait for, by hand) is walked at the first boot that has it
mounted by then; one with `x-systemd.automount` never (only its autofs mount point is
there when the unit runs). Ordering the unit after such mounts would make every boot
wait for a missing `nofail` device's timeout. A file system made anew at the same
device and path where the fsid is the device number (XFS, f2fs) counts as walked.
docker's first btrfs layer of an image (a subvolume made empty) is labelled
`container_var_lib_t` by a full pass. Non-legacy ZFS is covered by reasoning
(`zfs-mount.service` is before `local-fs.target`), not by a test. A nested subvolume
that is also mounted only after the initrd is walked twice on the first boot (harmless).

**Tests.** Unit tests (`just test-applier`): `relabel-plan.py` plans subvolumes (nested,
hidden by another mount, mounted itself, read-only, in the store, below a later bind
mount) and `--since` roots in them; `relabel-run.py` runs `--late` with a fake setfiles:
nothing before a full pass, the late mount once, again after a full pass, once on an
installation from before the record, a changed spec below it without `-F`, and a failed
walk (once, `relabel-gave-up`, cleared by a full pass). Both fail on the old code only
on the interface (`plan()` has no `subvols`, `--late` is unknown). The review's
additions, on the first version: `relabel-plan.py` fails (subvolumes as excludes;
5000 subvolumes, snapshots, `--since` roots in them), and `relabel-run.py` fails twice
(a setfiles that cannot be started crashes it with a traceback; a failed `--late`
writes no `relabel-gave-up`). VM test `relabel-mounts` (`tests/lib.nix` `mkRelabelMounts`, `tests/lab.py`
`relabel_mounts_checks`): three disk images made at build time, before SELinux: `/srv`
btrfs, mounted in the initrd, with subvolumes `sub`, `sub/deeper`, `machines` and the
read-only `snap`; `/home` ext4 and `/data` btrfs (subvolume `vol`), mounted after the
initrd; alice logs in over ssh with the key in her `~/.ssh/authorized_keys`. It checks
the labels against `matchpathcon` and the key login after the first boot, that the next
boot walks nothing, that `/.autorelabel` relabels everything again (labels changed
with `chcon` before) but not a writable snapshot made before (its file keeps `tmp_t`,
the log says `a snapshot, left out`), that a live switch (`switch-to-configuration
test`) does not start the unit again (same `InvocationID`) and leaves a file `tmp_t` on
an ext4 loop-mounted at `/srv/hand` by hand, then the unlabelled scan and denials.

**Results** (this machine, TCG). `relabel-mounts` on the old code (the test on the base
`development-batch`, without the fix): the first subtest fails with `/srv/sub/file`,
`/srv/sub/deeper/file`, `/srv/machines/file`, `/data/vol`, `/data/vol/file`,
`/data/dir/file`, `/home/alice` and `/home/alice/.ssh/authorized_keys` `unlabeled_t`,
and alice's key login refused (ssh exit 255). With the fix it passes (322 s): the
initrd's pass logs `/srv/snap: a read-only subvolume, left out`, the second boot walks
nothing, `/.autorelabel` relabels all of it again.

After the review, with the test extended (logs in `.lab/logs`): the old code of the
first version (`ca45b22`'s `relabel.py` and module, the extended test with the switch
subtest reduced to a printout, `fix-relabel-r4-old`) shows the unit run again at the
switch (`InvocationID` changed) and the hand-mounted file relabelled to `var_t`, then
fails: the full pass walks `/srv/machines-snap` (no "a snapshot, left out"). The fix
passes `relabel-mounts` on nixos-unstable (368 s, `fix-relabel-r4-new`) and on
nixos-26.11 (349 s, `fix-relabel-r4-new-2611`), and `enforcing` (3933 s),
`first-switch`, `impermanence`, `etc-overlay` and `image-store` pass
(`fix-relabel-r4-*`, each snapshot the same as the commit in the files that matter);
`just test-applier` and `just lint` pass. NixOS tests leave `switch-to-configuration`
out of a system without specialisations: `mkRelabelMounts` sets
`system.switch.enable`.

## 60. chrony's dispatcher script below a persisted `/etc/NetworkManager` (2026-12-17)

The desktop (enforcing, impermanence) logged 15 denials
`chronyd_t NetworkManager_dispatcher_custom_t:unix_dgram_socket sendto` at boot.
chronyc, run by chrony's NetworkManager dispatcher script, got no answer and retried
until it gave up, and `NetworkManager-dispatcher.service` was busy for about a minute,
so the other dispatcher scripts waited.

**The type of the script, not a missing rule.** In Fedora's policy (sesearch on the
built policy) `NetworkManager_dispatcher_t` enters `NetworkManager_dispatcher_chronyc_t`
on `NetworkManager_dispatcher_chronyc_script_t`, and that domain enters `chronyc_t` on
`chronyc_exec_t`; chronyd may answer `chronyc_t`. On `NetworkManager_dispatcher_script_t`
the dispatcher enters `NetworkManager_dispatcher_custom_t` instead, which chronyd may not
answer. The module already gives NixOS' name of the script (`03userscriptNNNN`) Fedora's
type through `fileAliases` (§23). So the script on the desktop had the wrong type.

**Why.** The desktop's impermanence persists `/etc/NetworkManager/`. impermanence mounts
a persisted directory in the initrd only if it is in `utils.pathsNeededForBoot`, which
`/etc/NetworkManager` is not; otherwise it uses a mount unit after the initrd. So the
script that runs is the copy a switch wrote into the persisted directory: NixOS installs
dispatcher scripts with a mode, so activation copies them. After activation the switch
ran `setfiles` on `/etc`, and `setfiles` does not cross mount points. The new copy kept
the type a new file gets from its directory, `NetworkManager_dispatcher_script_t`.
The next boot's initrd does not see the persisted directory, and `relabel --since` labels
only bind mounts that are new, so the wrong type stayed.

**Fix, no rule and no name.** At a switch, the module now also names each writable file
system mounted below `/etc` that keeps labels (`/proc/mounts`; the types of
`tools/relabel.py`'s `LABELLED`, and tmpfs) as a `setfiles` walk of its own
(`etcMounts`). Fedora's contexts and the existing alias then decide the type. This works
for any file system mounted below `/etc`, not just NetworkManager's. Not done: the same at
boot, for a file system mounted below `/etc` in the initrd. impermanence does not do that,
and it was not tested (design §8).

**The general mapping asked about** (each `networking.networkmanager.dispatcherScripts`
source to `/usr/lib/NetworkManager/dispatcher.d/<name>`) would not help. Fedora's
contexts name exact files (`20-chrony-onoffline`, `20-chrony-dhcp`, `11-dhclient`,
`04-iscsi`, `30-winbind`, ...). nixpkgs names chrony's store path `10-chrony-onoffline`,
so no context matches it. NixOS installs every script as `03userscriptNNNN`, and it is
the copy in `/etc`, not the store path, that the dispatcher runs. So chrony keeps its
alias by name (§23).

**Test** (`impermanence`): `/etc/NetworkManager` is persisted with a mount unit, as
impermanence makes it, with a `dispatcher.d` that the first boot labels
`NetworkManager_dispatcher_script_t`, as on the desktop. NetworkManager and chrony are
on. After a switch, and again after the next boot, `nmcli networking off` and `on` must
run chronyc in `chronyc_t` (audit watch on its executable), with no denial and done
within 30 s, and the script must have Fedora's type. Logs: `nmd-old-impermanence-4` (old
module, same test: exit 1 with the reported denials, chronyd's `sendto` to
`NetworkManager_dispatcher_custom_t`, repeated as chronyc retried; chronyc done 31.1 s
after the network came back; the script `NetworkManager_dispatcher_script_t`);
`nmd-new-impermanence-4` (exit 0; chronyc done 0.7 s after the switch and 1.7 s after
the reboot, all 8 runs in `chronyc_t`). A machine that already has the wrong copy keeps
it until a `switch` or `test` with SELinux live: `boot` and a reboot do not touch the
persisted directory.

## 61. aarch64 in CI: the build probes used x86_64's system call numbers (2026-12-17)

The first runs of `vm-tests-aarch64` (§55) failed on both nixpkgs branches after about
18 min of test script, in "a build runs confined (nix_build_t)": the probes printed
`userfaultfd:ENOSYS key:ENOSYS`. The probe builder called `userfaultfd`, `keyctl` and
`add_key` by number, with x86_64's numbers (323, 250, 248). aarch64 uses the generic
table (282, 219, 217): 323 and 250 call nothing there. Not a policy matter; every check
before it passed under TCG. (The job's log had looked empty: the Cachix push of its post
step filled the 5000 lines the log reader returns; it now pulls only.)

Fixed in `tests/lab.py`: `SYSCALL_NUMBERS` per architecture, picked by `uname -m` in the
build. Calls from 424 up (`io_uring_setup` 425, `setxattrat` 463) are the same on every
architecture and stay as they are. A new non-VM check, `syscall-numbers`, compares the
table with the kernel headers of both architectures (`pkgsCross.gnu64` and
`pkgsCross.aarch64-multiplatform` `linuxHeaders`); with aarch64 given x86_64's numbers
it fails on all three. Looked for the same mistake elsewhere: the libvirt guest of the
containers test was written for x86_64 (`arch='x86_64' machine='pc'`); it now takes the
host's architecture (`virt` on aarch64; that test does not run on aarch64 in CI, so
this is untested there). The other hard-coded numbers hold on both: the btrfs ioctls
in `tools/relabel.py` (x86_64 and aarch64 share the generic `_IOC` encoding), the mount
flags, and the little-endian struct layouts there and in `tools/apply-labels.py`.

## 62. aarch64 in CI: the dontaudit check meets QEMU's flash device (2026-12-18)

With the probes fixed (§61) the aarch64 enforcing test ran on to "what dontaudit rules
hide" (43 min of test script on nixos-unstable, 100 min on 26.11) and failed there on
both: with the policy linked without dontaudit rules, the user managers of bob (user_t)
and carol (staff_t) were refused `getattr` on `/dev/mtd0` (fixed_disk_device_t), the
flash memory of QEMU's aarch64 `virt` machine, which x86_64's `pc` machine does not
have. Nothing else in that stretch was new. A user manager stats the device nodes it
learns of; a confined login has no business with a raw flash device, and Fedora hides
the refusal. Reviewed as harmless and added to `HIDDEN`, by exact path and comm, for
those two domains. No policy rule changed.

## 63. aarch64 in CI: `selinux=0` is not a boot parameter there (2026-12-18)

With §62 fixed both aarch64 enforcing runs got to the last subtests (2 h 7 min and 2 h
37 min under TCG) and failed in "a boot without SELinux is noticed even without the
module's marker": `selinuxenabled` succeeded after a boot with `selinux=0`. The kernel
said why: `Unknown kernel command line parameters "selinux=0", will be passed to user
space`. NixOS' aarch64 kernel is built without `CONFIG_SECURITY_SELINUX_BOOTPARAM`, so
`selinux=0` does nothing there; x86_64's honours it. What works on every kernel is an
`lsm=` list that leaves selinux out: the kernel takes the last `lsm=` it is given, and
the module's own `lsm=selinux,...` comes earlier on the command line. The test now boots
with `lsm=landlock,yama,bpf`. The README and the `selinux-inactive` message no longer
present `selinux=0` as the general way to turn SELinux off. Nothing else in the test
suite or the module used `selinux=0`. No module behaviour changed.

## 64. A persisted home came out `default_t`: bind sources as aliases (2026-12-18)

Reported from a desktop (staff_u, impermanence, Home Manager): the home directory
itself, `/home/<user>`, a bind mount of `/persistent/home/<user>`, was `default_t`, its
contents right; under enforcing nothing could be created directly in it (40 of 50
denials of the first session). The cause: the configuration fixes the owner of the
source with a tmpfiles rule, `z /persistent/home/<user> 0700 <user> users -`, and `z`
also restores the SELinux label of the path it names, looked up by that path, for
which the policy has nothing but `default_t`. The relabel had labelled the directory
right (through the bind, §59); tmpfiles undid it at every boot. A `restorecon -R
/persistent` would do the same to every persisted directory.

Test first: the impermanence test binds carol's home out of `/persist/home/carol` with
the same rule; the old module gave `/home/carol` `default_t` right after boot. Fix,
general: the module writes every bind mount's source into `file_contexts.subs` as an
alias of its mount point (fileSystems and systemd.mounts, where impermanence declares
them), so every labeller that looks up the source's path (libselinux applies the subs
in `selabel_lookup`) gets the label of the place it is seen. Left out: the store and
anything that holds it on either side (`/nix` bound from `/persistent/nix`, `/` bound a
second time, which would make every path an alias), a source bound to two places, and
whatever `pathAliases` already says. The test also restores the source with tmpfiles
and restorecon, and checks the label again after a boot.

## 65. The enforcing test in three parts, and on past a failed subtest (2026-12-18)

Under TCG (aarch64 in CI: no `/dev/kvm` on GitHub's arm runners) the enforcing test
takes 2 to 2.5 h, and stopped at its first failure: §61, §62 and §63 took a run each.
Two changes. `checks` is split into `checks_core` (domains, labels, logins, builds),
`checks_switches` (switches, the tools, the audit log checks, dontaudit) and
`checks_boots` (the reboots). `enforcing` runs all three in order as before;
`enforcing-core`, `enforcing-switches` and `enforcing-boots` run one each, from a boot
of its own (local TCG: about 21, 30 and 30 min of test script against 65 for the
whole). Run alone, the later parts leaned on the core part: root's ssh key accepted
for the users and alice's password as she changed it with passwd(1) (`core_setup`),
bob's refusals that selinux-why and audit2allow look for (`bob_refused`), PostgreSQL's
path and the user's tool (`postgres_bin`, `user_tool`, looked up where used); the core
part ends with the audit log check the whole test makes later, and a unit it makes
fail on purpose is collected (`--collect`), as a later switch did in the whole run.
Found by running each part alone, one per run, until each passed on its own.
And a failed subtest no longer ends the run: the next one runs and the test fails at
the end, naming each failed subtest; not when the VM no longer answers or after three
failures (then only timeouts would follow). Seen working: a run with a failure
injected at the start of the core part went on to the end and named it.

## 66. A confined login on a desktop: execmod, and user units with sandboxing (2026-12-18)

From the same staff_u desktop trial as §64 (`staff_t` permissive, so nothing failed
there; the denials say what enforcing would have refused).

Claude Code, a Bun single-file executable from the store, was refused `execmod` on its
file (`bin_t`): it makes a private, written-to mapping of its file executable. Fedora's
`selinuxuser_execmod` (on by default) allows that to `user_t` and `staff_t` only for
`user_home_type`, where a Fedora user installs such a program (`~/.local`). On NixOS
what a login installs is in the store, so the module extends the same boolean to the
store's types (`bin_t`, `lib_t`, `nix_store_t`, the store's default type), for the same
two domains; turning the boolean off takes both away. Test: bob (user_u) and carol
(staff_u) run a probe that does exactly that to a store program: refused with the
boolean off, allowed with it on.

A user unit with mount sandboxing (NixOS' `systembus-notify`: `PrivateTmp=`,
`ProtectSystem=strict`, `InaccessiblePaths=/home`, `ReadOnlyPaths=/run/user`) failed to
start for bob and carol under enforcing (alice, unconfined: fine). The login's service
manager runs in the login's domain and builds the unit's mount namespace in a user
namespace of its own, which Fedora allows a login (mount, `cap_userns`). A permissive
run of the same units listed everything else it was refused, three steps:
`mounton` `/run/systemd/mount-rootfs` (`init_var_run_t`), `relabelto` `tmp_t` for the
unit's private `/tmp` (labelled like `/tmp`; created `user_tmp_t`, which a login may
relabel from), and `rmdir` of it when the unit stops. Fedora refuses them as well, so a
confined desktop there would see the same failures. Allowed to `staff_t`; the mounts stay
in the login's own namespace. With the same rules `user_t` was still refused the
relabel: the label is `system_u:object_r:tmp_t:s0`, and the constraint on `relabelto`
lets a domain change a file's SELinux user only if it is in
`can_change_object_identity`, which `staff_t` is and `user_t` deliberately is not.
Decided (the maintainer's call, 2026-12-18): `user_u` stays as on Fedora, its own
sandboxed units do not start. Test: alice's and carol's units start, bob's fails with
exactly that refusal, nothing else is denied.

## 67. A confined desktop, the second round: nh, chrony after a boot, watches, bwrap (2026-12-21)

From the same staff_u desktop (GDM and niri, impermanence, `staff_t` permissive) on
5c30577, which fixed §64 and §66 there.

`nh os switch` (and `boot`) hung. nh elevates each step with sudo (sysadm_t) and, with
systemd 261 and later, starts the switch with `systemd-run --wait --verbose
--output=cat`; systemd-run shows the unit's output through a journalctl of its own
(`--follow --synchronize-on-exit`, journalctl_t), which asks journald over its Varlink
socket to flush. Fedora's journalctl_t is no log client (no `unix_dgram_socket` of its
own, no `write` on journald's sockets, `syslogd_var_run_t`): it failed, and systemd-run
waited for it forever, so the switch never started. Fedora would do the same with that
systemd. Fixed with `logging_send_syslog_msg(journalctl_t)`, and `sendto` to the
datagram socket of the domain it was entered from (user_t, staff_t, sysadm_t), where it
tells systemd-run it is ready (the test found that one once the first was allowed). Test: carol runs the
switch through sudo exactly as nh starts it (tests/lib.nix: `admin-rebuild nh`).

chrony's NetworkManager dispatcher script still ran in
`NetworkManager_dispatcher_custom_t` (chronyd's answers refused, the dispatcher busy for a
minute after each boot), though §60's test passed. The fix there labels what a switch
writes below a mount in `/etc`; this desktop took new generations only through `nh os
boot` and a reboot (because of the hang above), and a boot never labelled the persisted
`/etc/NetworkManager` (the initrd does not see it, activation writes below the mount
point before the mount). So the script kept the label an older version had given it.
selinux-relabel-mounts, which runs on every boot once the file systems are mounted, now
labels the writable mounts below `/etc` too, as a switch does. Test: the impermanence
test gives the persisted script the old label, boots, and the script runs as
`NetworkManager_dispatcher_chronyc_t` again.

Programs of the login (kitty, Claude Code, WebKit) were refused inotify watches on
`/nix/store` (`nix_store_t`) and on store files (`bin_t`: the time zone, a settings file
behind `/etc`). Fedora gives `login_userdomain` `watch` on `usr_t`, `etc_t`, `locale_t`:
the same, for the store's types (`nix_store_t` and the store's default type). Test: bob
and carol watch `/nix/store`, a program, `/etc/os-release` and `/etc/zoneinfo` (their
store paths).

bubblewrap's `--disable-userns` (flatnix) writes `/proc/sys/user/max_user_namespaces` in
the sandbox's own user namespace; Fedora labels `/proc/sys/user` `sysctl_t`, the type of
what is left of `/proc/sys` (`abi/`, `debug/`, `sunrpc/`, ...), which a login may not
write, so the sandbox fails under enforcing. Allowing all of `sysctl_t` would have left
those to the kernel's checks alone. Decided (the maintainer, 2026-12-21): only
`/proc/sys/user`, as a type of its own (`nixos_sysctl_user_t`, a CIL module because of
the `genfscon`), in `sysctl_type`, readable and searchable by every domain as
`sysctl_t` is, writable by `login_userdomain`. Its files are per-namespace limits the
kernel lets a process set only in a namespace it owns. Test: the labels of
`/proc/sys/user` and `/proc/sys/debug`, no `sysctl_t` write for user_t or staff_t, and
bob and carol start a `bwrap --disable-userns`, in which another user namespace is
refused (ENOSPC: bwrap sets the limit in a namespace between the caller's and the
sandbox's, so the sandbox itself still reads the default).

Left as it is: GDM's `gnome-session-init-worker` (`xdm_t`) asks systemd for the status
of `/etc/systemd/user/graphical-session.target` (`systemd_unit_file_t`). Fedora gives
`/usr/lib/systemd/user` the same type and `xdm_t` no `status` on it either, so it is
Fedora's own; nothing visible came of it.

## 68. Four reviews, and what a switch may no longer do (2026-12-22)

Reviews of the code, each from one point of view (maintenance, boot, security, a new
user; then switches, and daily use). What they found and what was done:

**A switch could stop PID 1.** `init_t` may not execute `nix_store_t` (two tiers).
`nixos-rebuild` labels the new system first (`selinux-pre-switch`); a tool that runs
`switch-to-configuration` itself (colmena, deploy-rs) does not, and relies on the
activation. Two activations did not label: that of a system without SELinux, and one
whose policy does not load. If such a system brings another systemd,
`switch-to-configuration` re-executes PID 1 into a file it may not execute. Found by
reading and with `sesearch`. Now the first makes the kernel permissive, the second labels
the closure all the same. The `enforcing-switches` test does both, without the pre-switch.

**A switch could enforce on missing labels**: from permissive to enforcing although a
labelling step had just failed, or the first boot's relabel was not done. It now stays
permissive, says so and fails. The next boot enforces, as the configuration says.

**`nixos-enter` left files without labels**: an `authorized_keys` written from a rescue
system has none, and `sshd_t` may not read `unlabeled_t`. The activation `nixos-enter`
runs now has the next boot relabel everything.

**Bookkeeping came before the work.** On a full disk the relabel died when it wrote its
attempt counter, on every boot, without a warning. One unreadable file ended the store
labeller before it reached the entrypoints (init, sshd). A setfiles killed for memory
after printing a harmless message counted as a success. All three now go on, say what
failed, and try again later. Read-only mounts are no longer walked.

**Confined logins and the Nix daemon.** `nixForConfinedLogins = false` was a list in
nix.conf: every declared user but them. That refused users declared nowhere
(`DynamicUser=` services) even with nobody confined, and an `include`d file could undo
it. It is a matter of the policy now: `user_t` and `staff_t` have no `connectto` on
`nix_daemon_t` (`sesearch`), and the parser of nix.conf is gone.

**`/etc/shadow` during a switch.** `update-users-groups.pl` writes a new file and renames
it, so it had `/etc`'s type until the switch relabelled `/etc`, after loading the policy.
It is labelled in a step of its own now. A short window stays.

**Tools.** `selinux-why` said "no denials" when it could not read the log (ausearch exits
1 for both), and for a refused port suggested `nis_enabled`, which switches 793 rules. It
now names the port types the domain may use, and `pathAliases` for data in a directory
the policy does not know.

**Removed**: the Reference Policy, "faithful" labelling, the nosuid store, the options
`type`, `policy.flavor`, `store.labeling`, `store.allowSuidMount`, `store.defaultType`,
`store.extraFunctionalTypes`, `selinuxCoreutils`, `relabelBeforeStart`, and `prototype/`.
The policy built is the same, bit for bit, without them.

Known, left as it is: `dhcpc_hook_t`, the scripts dhcpcd runs, is permissive in Fedora's
policy, and under NoNewPrivileges only our general rule lets dhcpcd enter it. Without it
the scripts would run in `dhcpc_t`, which may lack what they need.

## 69. A tested patch for Nix's optimiser (2026-12-22)

`upstream-proposals/nix-optimiser-respect-security-labels.patch`, against Nix 2.35.6:
`optimisePath_` compares the attributes in `ignored-acls` before it links a file to its
entry in `.links`, and leaves the file alone if one differs. Its VM test
(`tests/nixos/optimise-store-xattrs.nix`) passes with the patch. Without it, the label
of a file is another file's after `nix-store --optimise`. The test is a VM test because
Nix's build sandbox refuses extended attributes. Nix 2.36.0 and Lix 2.95.4 have the same
code.

The attack itself, in an enforcing VM with two trust tiers and this module's workaround
(the special files entered into `.links` first) switched off: a user without privileges
adds copies of nginx to the store until one sorts before the original, then root runs
`nix-store --optimise` and restarts nginx.

| | stock Nix 2.35.6 | with the patch |
|---|---|---|
| nginx before | `httpd_exec_t`, 1 link | `httpd_exec_t`, 1 link |
| nginx after | `nix_store_t`, 25 links, the inode of the user's copy | unchanged |
| the user's copies | one inode with it | linked among themselves |
| after a restart | not running | `httpd_t` |
| freed | 339.6 MiB | 112.9 MiB |

So with two tiers the attacker gets a service that does not start. With one tier, where a
copy is born `bin_t`, it starts without its domain (`unconfined_service_t`,
`experiments/results/12-*`). The patch keeps
files with different labels apart, which costs part of what the optimiser saves; the two
images differ slightly, so the numbers are not an exact comparison.

## 70. Options that did not do what they said (2026-12-22)

A review of every option by evaluation, and one of what a year of use brings. Found and
fixed, each with a check now (flake checks `assertions`, `domain-check`,
`policy-options`):

- sudo's administrator role was written for the entries of `logins`, not for users:
  `"%wheel" = "staff_u"` with one member mapped to `unconfined_u` gave that member a role
  `unconfined_u` does not have, and sudo refuses such a context. `__default__` was read as
  a user's name.
- libselinux applies one line of `file_contexts.subs`, not a chain: an alias of a
  bind-mounted directory did not reach the source of the mount.
- semodule names a `.cil` module after its file, and a name may not start with a digit:
  3 in 10 store hashes do.
- sshd on another port than 22 could not bind it (`unreserved_port_t`). Its ports are in
  the configuration, so they are labelled. Not 80 and 443: every client of a web server
  elsewhere would then meet `ssh_port_t`.
- NixOS' auditd.conf sets no limits, and auditd's own default is no rotation. The "8 MB by
  default" said earlier in this log is Fedora's file, not NixOS'.

A copy of a system made without extended attributes brought `.relabelled` along and
booted without labels. The file now holds the label it has; in such a copy the two differ.

Not done: running every timer's script in `unconfined_service_t`, which would spare
backup scripts `rsync_t`. NixOS' own timers would lose the domains they have (`locate_t`).
