# Prior art: SELinux together with Nix, NixOS and Guix (raw survey)

Survey date: 2026-12-06/07. Web research and source reading only; nothing was built or booted.

## How to read this file

- **VERIFIED** = I fetched the primary source in this session and read it (GitHub page or API,
  Discourse raw post, mailing-list archive, or a file in a shallow clone under `prior-art/`).
- `prior-art/<name>` paths below are those local clones; they are not part of this
  repository. Each project's URL and the commit read are given where it is discussed.
- **UNVERIFIED** = seen only in a search snippet, a third party's summary, or it is my own
  inference. Runtime claims made by a project about itself (for example "boots enforcing")
  are marked "VERIFIED (text)" when I read the claim and the code, but I did **not** run
  anything, so the behaviour itself stays unverified.
- Quotes are verbatim. `[...]` marks an omission.

Shallow clones made for this survey (all under `prior-art/`, `git clone --depth 1`):

| Directory | Upstream | Commit (date) |
|---|---|---|
| `alisonjenkins-nix-selinux` | https://github.com/alisonjenkins/nix-selinux | 60c9a2b (2026-11-30) |
| `alisonjenkins-nix-selinux-archive` | https://github.com/alisonjenkins/nix-selinux-archive | 4f82029 (2026-11-23) |
| `Yunor743-security.nix` | https://github.com/Yunor743/security.nix | b8aaaa8 (2026-11-29) |
| `sjcobb2022-senix` | https://github.com/sjcobb2022/senix | e2b595b (2026-12-01) |
| `sporyon-dotnix-core` | https://github.com/sporyon/dotnix-core | 1bb2d1a (2026-06-03) |
| `Welrand-dotfiles` | https://github.com/Welrand/dotfiles | 5e09744 (2026-12-04) |
| `ExpidusOS-expidusos` | https://github.com/ExpidusOS/expidusos | d7f32c1 (2025-04-11) |
| `0xCCF4-system` | https://github.com/0xCCF4/system | f806dac (2026-12-06) |
| `nong10-selinux-nixos` | https://github.com/nong10/selinux-nixos | 90da974 (2024-08-28) |
| `sincorchetes-nixos-selinux-poc` | https://github.com/sincorchetes/nixos-selinux-poc (branch `develop`) | b4696d0 (2025-07-10) |
| `dnkmmr69420-nix-installer-scripts` | https://github.com/dnkmmr69420/nix-installer-scripts | ffff9f3 (2023-11-01) |
| `dnkmmr69420-nix-with-selinux` | https://github.com/dnkmmr69420/nix-with-selinux | 9b5b7db (2023-04-19) |
| `nix-community-nix-installers` | https://github.com/nix-community/nix-installers | 71fe803 (2026-12-03) |
| `DeterminateSystems-nix-installer` | https://github.com/DeterminateSystems/nix-installer | 9d30643 (2026-12-04, v3.24.5) |
| `NixOS-nix-installer` | https://github.com/NixOS/nix-installer | ef7650b (2026-12-02) |
| `NixOS-nix` | https://github.com/NixOS/nix | 7bfa23b (2026-12-06, 2.37.0 dev) |
| `DeterminateSystems-nix-src` | https://github.com/DeterminateSystems/nix-src | 2a09663 (2026-12-05, 2.35.6) |
| `lix-project-lix` | https://git.lix.systems/lix-project/lix | 5174469 (2026-12-03, 2.97.0-dev) |

Not cloned: `andyl-technologies/aos` (621 MB, over the size limit; individual files were
fetched instead), `guix` (single files fetched from Codeberg), nixpkgs (local store copy used).

## Most important findings (short)

1. There is **no merged `security.selinux` NixOS module**. nixpkgs PR #396177 (April 2025) is
   still open and stale. What *has* landed: userspace packages, `selinux-refpolicy`,
   `security.lsm`, opt-in build flags (systemd 2018, openssh Oct 2026, linux-pam Nov 2026),
   and, new since the local nixpkgs revision, an in-tree **enforcing-mode VM test**
   (`nixosTests.selinux`, merged 2026-11-30) that leaves the store unlabelled.
2. The Nix maintainers' position has been constant since 2013: Nix will not manage labels.
   The decisive statements are RFC 41 (closed 2019), Nix PR #2670 (closed 2022-12-12:
   "we should approach SELinux through the installer") and Nix issue #5327.
3. All installers for SELinux hosts (nix-community, Determinate, upstream `NixOS/nix-installer`,
   Lix) ship the **same eight path-regex file-context rules**, which originate in the rejected
   Nix PR #2670. They are applied once with `restorecon -FR /nix`. Store paths created later
   are not labelled; that is the source of a whole family of bug reports.
4. Two independent third-party NixOS projects, both from the last three months, have VM tests
   that run refpolicy in enforcing mode with a labelled store: Naxdy/SENix (FUSE, in-memory
   labels; its README still lists "A policy that allows booting a fully functional NixOS system
   with SELinux in `enforcing mode`" as an open goal) and alisonjenkins/nix-selinux (real xattrs
   set from outside Nix, exact-path rules for privileged types; claims an enforcing boot with
   zero denials). Neither has been exercised by me.
5. Upstream SELinux userspace **3.12 (released 2026-12-02)** added exactly the mechanism Russell
   Coker proposed for NixOS in 2019: a `*` whole-component wildcard in `file_contexts.subs`
   (so `/nix/store/* /` becomes expressible), plus read-only fallback configuration roots and
   `setfiles -j` (skip multiply-hard-linked files). nixpkgs is still on 3.11.

---

## 1. NixOS/nixpkgs issues and pull requests

### 1.1 Is there a long-running tracking issue?

**Not found in nixpkgs.** VERIFIED by GitHub search API queries
`repo:NixOS/nixpkgs selinux in:title` (38 hits), `repo:NixOS/nixpkgs selinux is:issue` sorted by
comments (132 hits), `repo:NixOS/nixpkgs selinux is:pr` (259 hits), `withSelinux` (4),
`selinuxSupport` (8). None of the issues is a tracking issue for SELinux support in NixOS.
The de-facto long-running threads live elsewhere:

- NixOS/nix issue #2374 "Nix multi-user installer fails on Fedora Rawhide due to SELinux
  denial", opened 2018-08-26 by outergod, **still open**, 67 comments, last comment 2026-11-17.
  https://github.com/NixOS/nix/issues/2374 (VERIFIED)
- NixOS/rfcs PR #41 (section 2).
- nixpkgs PR #396177 (below), 70 thumbs-up, used by the community as the place to ask for status.

### 1.2 Timeline (all rows VERIFIED via GitHub API or the PR page unless noted)

| Date | Item | Author | Status | What |
|---|---|---|---|---|
| 2011-03-27 | nixpkgs commit ac951a6469 | Evgeny Egorochkin | in tree | "coreutils: add SELinux support" (commit listed by the API for `pkgs/tools/misc/coreutils/default.nix`; `selinuxSupport ? false` is present in that file at tag 15.09) |
| 2013-02-24 | nixpkgs #336 | vcunat | merged 2013-03-08 | "SELinux fixes and updates to 2012-09-24" |
| 2018-03-14 | nixpkgs #36978 | xeji | merged 2018-03-27 | userspace 2.4 -> 2.7; commit eb828c6 "systemd: add withSelinux option" |
| 2018-09-04 | nixpkgs #46028 | outergod | merged 2018-09-10 | semodule-utils: init |
| 2018-09-13 | nixpkgs #46612 | outergod | closed unmerged 2019-02-10 | `nix-selinux-policy: init at 1.0` |
| 2019-03-06 | nixpkgs #56965 | outergod | closed unmerged 2019-08-31 | selinux 2.7 -> 2.8 |
| 2025-04-03 | nixpkgs #395855 | RossComputerGuy | merged 2025-04-18 | `nixos/security: init lsm option` (`security.lsm`) |
| 2025-04-05 | nixpkgs #396155 | RossComputerGuy | merged 2025-04-07 | `selinux-refpolicy: init 2.20250213` |
| 2025-04-05 | nixpkgs #396168 | RossComputerGuy | **open, draft, stale** | `config.selinuxSupport` global flag |
| 2025-04-05 | nixpkgs #396177 | RossComputerGuy | **open, merge conflict, stale** | `nixos/selinux: init` |
| 2025-04-07 | nixpkgs #396725 | numinit | merged 2025-04-07 | selinux: fix various issues (python bindings etc.) |
| 2025-05-16 | nixpkgs #407748 | RossComputerGuy | merged 2025-05-24 | `security.lsm` defaults landlock, yama, bpf |
| 2026-02-01 | nixpkgs #485821 | numinit | merged 2026-02-13 | `selinuxPackages: init`, userspace -> 3.10, refpolicy -> 2.20250923 |
| 2026-04-07 | nixpkgs issue #507501 | YongDo-Hyun | closed by author 2026-04-15 | "Upstream SELinux support plan for Nix installer and runtime" |
| 2026-10-04 | nixpkgs #570124 | Naxdy | merged 2026-10-04 | `openssh: allow building with SELinux support` (`withSelinux`) |
| 2026-10-30 | nixpkgs #580953 | jane400 | open | `fakeroot: hide selinux xattrs` |
| 2026-11-21 | nixpkgs #591351 | Naxdy | merged 2026-11-22 | `linux-pam: allow building with SELinux support` (`withSelinux`) |
| 2026-11-25 | nixpkgs #592815 | tomfitzhenry | merged 2026-11-30 | `nixosTests.selinux: init` |
| 2026-11-25 | nixpkgs #592827 | tomfitzhenry | merged 2026-11-30 | `secilc: init at 3.11` |
| 2026-11-25 | nixpkgs #592829 | tomfitzhenry | merged 2026-11-25 (staging-nixos) | kernel `SECURITY_NETWORK_XFRM` (labelled IPsec) |
| 2026-12-01 | nixpkgs #596147 | Naxdy | open, draft | `setroubleshoot: init at 3.3.37` |

URLs follow the pattern `https://github.com/NixOS/nixpkgs/pull/<n>`.

### 1.3 2018: systemd `withSelinux` (PR #36978)

VERIFIED, https://github.com/NixOS/nixpkgs/pull/36978. xeji, 2018-03-26, after bumping the
userspace: "you need boot.kernelParams = [ "security=selinux" "selinux=1" ]; to boot nixos with
selinux [...] I suspect the -SELINUX in systemd build config prevents it from working". Next day:
"The last commit adds a withSelinux option to systemd to build it with selinux support, false by
default so this should not trigger a rebuild. Now nixos boots with selinux enabled using this
config. For a fully functional selinux-enabled system we might also have to rebuild other
packages like coreutils and util-linux with selinux support according to the Arch wiki."
No policy was loaded; this is where the wiki snippet in section 3 comes from.

### 1.4 2018-2019: `nix-selinux-policy` (PR #46612)

VERIFIED, https://github.com/NixOS/nixpkgs/pull/46612. outergod (Alexander Kahl): "This basic
SELinux policy for files in /nix is required to support running Nix in multi-user mode on
SELinux-enabled systems." Reviewer feedback: jtojnar "Why not add it to Nix itself?"; edolstra
objected only to a per-package licence file. outergod closed it himself on 2019-02-10: "I
ultimately decided to move the policy into the related Nix PR itself." (That PR is nix#2670,
section 6.4.)

### 1.5 2025: the ExpidusOS push (RossComputerGuy = Tristan Ross)

Blog post that started it: https://tristanxr.com/post/selinux-on-nixos (2025-04-05, VERIFIED).

**PR #396168 `pkgs/top-level/config.nix: add selinux support`** (VERIFIED,
https://github.com/NixOS/nixpkgs/pull/396168; open, draft since 2025-04-06, stale label
2025-10-04, flokli's "changes requested" still stands). Concrete objections:

- arianvp, 2025-04-05: "What does this actually do practically speaking? I'm pretty sure nix
  daemon discards all selinux stuff when adding paths to nix store?"
- winterqt, 2025-04-06: "As @arianvp mentioned, SELinux support in Nix is broken, and unlikely
  to be fixed any time soon, if ever (NixOS/rfcs#41, NixOS/nix#2670). Given this, I'm not sure I
  see the value in this config option, even on non-NixOS."
- flokli, 2025-04-06 (requested changes): "I'd prefer if this would sit in a downstream branch
  until at least we have something working. All these global options in there are enabling
  support for something that's tested somehow, and this is not." Follow-up: "There's neither a
  NixOS test, not documentation on how to test it manually. It's even unclear if this simply
  bricks existing NixOS machines if they enable the option and switch to a new configuration."
- winterqt, 2025-04-06: "there's still no evidence that a Nix store operation (e.g. --repair)
  won't land users with a broken system if they have a policy enabled (assuming the option we go
  with is to add SELinux xattrs post-store add, which I'm not a fan of to begin with)."
- arianvp, 2025-04-06, on the idea of labelling only `/run/current-system` symlinks: "That
  doesn't give you any security though. Things can just reach to the nix store directly to
  bypass things (many things just point to nix store directly after all to load things)". He
  recommended AppArmor instead.
- Ma27, 2025-04-07: "it's a bit much to ask from maintainers to provide QA (each additional
  option has a cost) for stuff, they can't reasonably test. From that perspective, I'd also
  prefer delaying this until we know that SELinux on NixOS is a reasonable thing to do and
  support for it exists."
- winterqt also noticed that `celeste64` had a `withSELinux` flag that did nothing, i.e. flags
  get cargo-culted.

**PR #396177 `nixos/selinux: init`** (VERIFIED, https://github.com/NixOS/nixpkgs/pull/396177 and
its diff; open; merge-conflict label 2026-01-05; stale label 2026-09-25). What the module does
(read from the diff and from the verbatim copy in `prior-art/0xCCF4-system/nixos/selinux.nix`):
`security.lsm = [ "selinux" ]`, `systemd.package` with `withSelinux`, `/etc/selinux/config`,
`/etc/selinux/semanage.conf` pointing at store paths for `hll`, `load_policy`, `setfiles`,
`sefcontext_compile`, and an **activation script running
`semodule -s refpolicy -i <refpolicy>/*.pp`** (cached by comparing the command string in
`/var/lib/selinux/activate-check`). Default mode `permissive`. **No file labelling of any kind.**
Its test only checks `selinuxenabled`, `getenforce` and `policyvers`. Review points:

- twoolie: wanted a list of policies. RossComputerGuy: "it explicitly can only store 1 value.
  This is a limitation of libselinux. Any policy will be installed as
  `/etc/selinux/${SELINUXTYPE}/policy/policy.${policyVersion}`."
- 4z3 (author of dotnix-core): "the main problem from my perspective would be that modules have
  to be installed in order [...] Also, a proper, generic solution should be capable to uninstall
  modules."
- numinit: "if there's a SELinux policy module loaded in the old policy but not in the new one,
  it will still be loaded after reactivation." and "I also wonder if we could compile the policy
  [...] into a derivation instead of at activation". RossComputerGuy agreed ("'baking' it as a
  derivation is the preferred way imo") and reported on 2025-04-10 that `semodule -p out` in a
  derivation prints "`Error obtaining file context handle: Permission denied` but `errno` will be
  0".
- M0ustach3, 2025-06-22: `security=selinux` is deprecated since kernel 5.1, use `lsm=`; and the
  kernel patch is unnecessary because the defconfig already enables SELinux. RossComputerGuy the
  same day: "I haven't had time to continue this."
- Later comments are only "Any updates?" (2025-09-23, 2026-03-29).

From the blog post (VERIFIED), problems hit while writing that module: activation "did the usual
stall on boot when `semanage` would install the policy. After about 40 seconds"; `semodule`
"was looking for `hll` in a FHS path"; userspace emitted `policy.34` while "The kernel I was
using has an SELinux version of 33".

**PR #485821** (VERIFIED). RossComputerGuy, 2026-02-08: the update "includes
SELinuxProject/selinux@04a592b. This is necessary so we could build the policy inside of a
derivation since we get this error: `libsemanage.semanage_pipe_data: Child process
/usr/libexec/selinux/hll/pp failed with code: 1.` [...] This likely means we can continue
#396177 after this PR merges." That upstream commit (VERIFIED,
https://github.com/SELinuxProject/selinux/commit/04a592b, Tristan Ross, 2025-04-25, "semodule:
add config argument") adds `-g,--config=PATH` "use an alternate path for the semanage config";
it is the upstreamed form of ExpidusOS' `policycoreutils-semanage-config.patch`. Nothing
happened on #396177 afterwards.

**Side effect of #407748** (VERIFIED, https://github.com/NixOS/nixpkgs/issues/414135 and tnias'
comment on #407748): before it, the stock kernel booted with
"capability,landlock,yama,selinux,bpf" (SELinux initialised, no policy); after it NixOS passes
`lsm=landlock,yama,bpf`, and podman/distrobox broke with "crun: mkdir `/sys/fs/selinux`:
Permission denied". Related open bug: issue #510901, the `security=`/`security.lsm` assertion
"always fires" (https://github.com/NixOS/nixpkgs/issues/510901, VERIFIED).

### 1.6 2026: small pieces landing

- **#592815 `nixosTests.selinux`** (VERIFIED, diff read:
  https://github.com/NixOS/nixpkgs/pull/592815). Description: "Add an end-to-end NixOS VM test
  exercising SELinux in enforcing mode with a minimal SELinux policy suitable just for these
  tests. More PRs will come soon, particularly introducing support for the sexp-style CIL
  intermediate representation that will make it easy to build SELinux policy in a NixOS
  module-esque manner". Mechanism: an 83-line monolithic `policy.conf` compiled with
  `checkpolicy -c 33 -U allow`; the policy and an **empty `file_contexts`** are placed in both
  `boot.initrd.systemd.contents` and `environment.etc`; `security.lsm = [ "selinux" ]`,
  `boot.kernelParams = [ "enforcing=1" ]`; systemd and openssh with `withSelinux`. Everything,
  including the whole store, is `unlabeled_t`; the policy assigns `system_u:system_r:init_t` to
  the `kernel` and `init` initial SIDs, so PID 1 is `init_t` without any labelled binary (my
  reading of the policy; the test asserts the result); confinement comes from `SELinuxContext=`
  on units and sshd's login transition. The policy needs
  `policycap nnp_nosuid_transition;` and
  `class process2 { nnp_transition nosuid_transition }`. It asserts `getenforce == Enforcing`,
  `getpidcon 1 == system_u:system_r:init_t`, and that a root service in `confined_svc_t` cannot
  read a file labelled `secret_t`.
  Note: the local nixpkgs copy used by this project
  (`/nix/store/8pzpdfjsqyh9scmnn2irimk7iyfig9sr-source`) predates this; `nixos/tests` there has
  no `selinux` entry (VERIFIED by listing the directory).
- **#570124 / #591351** (VERIFIED). Naxdy on naming: "right now there isn't really a convention
  for the option name: Some packages use `selinuxSupport`, some use `withSelinux`, and flatpak
  uses `withSELinuxModule`." On linux-pam: a patch is needed "because without it, it'd try to
  create `/var` (or `/run`) at build time", and "Default for `withSelinux` is false [...] until
  we have a mass rebuild option of some kind."
- **#580953 fakeroot** (VERIFIED). Building a NixOS sd-image *on a SELinux host* fails with
  "set_inode_xattr: No data available while reading attribute "security.selinux" of
  "./rootImage""; the patch makes fakeroot treat `security.selinux` like `user.*`.
- **Issue #507501** (VERIFIED, https://github.com/NixOS/nixpkgs/issues/507501). A plan to "verify
  installer behavior on Fedora/RHEL-family systems with SELinux enforcing [...] runtime
  investigation for restorecon or libselinux integration". The author closed it a week later with
  the single comment "I would never do that." No work resulted.

### 1.7 Why the attempts stalled (summary, each point sourced above or in sections 2 and 6)

1. Nix core refuses to carry or set labels (RFC 41, nix#2670, nix#5327).
2. Reviewers will not merge global, untested switches (#396168).
3. The 2025 module loaded a policy but never answered "what labels the store", so reviewers
   could not see a security benefit (arianvp, waffle8946 in section 3).
4. Maintainer time: the author stopped in June 2025.

---

## 2. NixOS RFCs

**RFC 0041 "SELinux Support"** is the only one. VERIFIED: PR page
https://github.com/NixOS/rfcs/pull/41, all 43 comments via the API, and the RFC text
https://github.com/outergod/rfcs/blob/master/rfcs/0041-selinux-support.md.

- Author Alexander Kahl (@e-user / outergod), opened 2019-03-10 on Mic92's suggestion in
  nix#2670. Shepherds: Eelco Dolstra (leader), Shea Levy, Austin Seipp, Joachim F.
- Proposal: "Nix will be able to write SELinux file contexts on enabled systems and NixOS will be
  provided with a base policy". "Before writing any new file to the Nix store or creating a new
  profile, Nix checks for the designated file context and directs the SELinux kernel interface to
  write that label through SELinux library calls". It relied on Russell Coker's libselinux patch
  (section 8.3) so "the existing set of base policies for SELinux [can] be re-applied to the Nix
  store", and noted "One crucial base policy change for Nix is the adoption of `/bin` for all
  binaries which are commonly installed under `/sbin`".
- Stated drawback: "Obtaining SELinux labels and writing them to files slows down Nix
  considerably in the current iteration of the PR."
- Objection, Ekleog 2019-03-13: "binaries will be trusted based on their path relative to the
  root of their derivation: `/nix/store/1234567890abcdef-httpd/bin/httpd` would take into account
  only `/bin/httpd`. This is insecure, as any user with access to the nix daemon could request
  such a file to be built with whatever content."
- Objection, edolstra 2019-03-13: "it's my understanding that SELinux is a poor fit for the
  immutable model of the Nix store. If I understand NixOS/nix#2670 correctly, it applies file
  contexts to store paths after they have been built, which breaks immutability. Alternatively,
  file contexts could be set by derivations at build time, but then file contexts should be
  recorded in NAR files."
- outergod's reply to the threat-model point: "Currently, binaries installed by Nix on an
  SELinux-enabled system are automatically labelled unconfined_t in lack of a policy covering
  anything in /nix" (sic; the bug reports in section 5.4 show `default_t`), so "Any level of
  integration will currently only take away privileges from Nix-owned binaries".
- Closure, outergod 2019-10-18: "After a very productive call, @edolstra and I decided to close
  the RFC with the option of re-opening at a later time. Instead, we'll be focusing on a minimum
  viable solution to run Nix store binaries from systemd on SELinux-enabled systems, which most
  likely only requires changes to Nix' installer and is not intrusive towards the rest of the
  overall Nix and NixOS architecture." A request for the reasoning (19 thumbs-up) was never
  answered.

**No other RFC mentions SELinux or mandatory access control.** VERIFIED by GitHub search
(`repo:NixOS/rfcs selinux` -> only #41; `"mandatory access control"` -> 0; `apparmor` -> only #41;
`xattr` -> 0) and by `rg -i 'selinux|mandatory access control|apparmor|LSM|xattr'` over the 45
merged RFC files in a shallow clone of NixOS/rfcs (commit 32c871c): no matches.

---

## 3. NixOS Discourse threads and wiki pages

### 3.1 Wiki

- https://wiki.nixos.org/wiki/SELinux_workgroup (VERIFIED, raw wikitext and history). Created
  2019-02-25 by Etbe (Russell Coker): "This group is about adding SE Linux support to NixOS both
  booting and when run on a system like Debian or Fedora". Now flagged
  "{{delete|reason=Working group may no longer be active. [...]}}" (edit of 2025-06-08). Content:
  the 2018 config sample (`security=selinux`, kernel `extraConfig`, `policycoreutils`,
  `systemd.override { withSelinux = true; }`) and links to the libselinux patch and nix#2670.
  On wiki.nixos.org `Workgroup:SELinux` is a redirect to this page. The old
  `nixos.wiki/wiki/Workgroup:SELinux` was not fetched (search snippet only: UNVERIFIED).
- https://wiki.nixos.org/wiki/Security (VERIFIED): "It is possible to use [SELinux] in NixOS,
  but proper integration does not exist. This does not appear to have gotten much attention since
  2019. However, there has been revived work in 2025 but there's no telling when things will land
  in NixOS."

### 3.2 "SELinux on NixOS" (thread 62729, 34 posts, 2025-04-06 to 2026-11-26)

https://discourse.nixos.org/t/selinux-on-nixos/62729 (VERIFIED, full JSON).

- rnhmjoj #3: "Isn't SELinux fundamentally useless on NixOS due to Nix not allowing to change
  files metadata in /nix/store?"
- numinit #5: "changing MAC labels on store paths is different from changing labels on where
  those store paths are linked to during activation".
- arianvp #8: "Almost nothing uses /run/current-system. [...] Everywhere in nixos we prefer to
  refer to store paths directly instead."
- waffle8946 #10: "MAC on NixOS must address the store, if we want implementing MAC to be a good
  use of time."
- arianvp #13 on systemd's SELinux access manager: "This feature is not going to work in NixOS at
  all because: 1. The calling process is a binary executed from the nix store and thus is
  unlabeled 2. The unit file is in the nix store and thus is unlabeled".
- RossComputerGuy #16 (2025-04-07): "@numinit and I may have come up with a solution using a
  store overlay. The lower bit is the store itself while the upper is the SELinux stuff. The
  SELinux layer is a tmpfs and everything is set up in NixOS stage 2." numinit #17: "we'll have
  to benchmark whether overlayfs metacopy's performance with SELinux is anything resembling
  reasonable". I found no published code for this tmpfs-upper overlay.
- ElvishJerricco #19: describes an experimental fs-verity design, "a derivation building a
  metadata-only erofs image containing the expected fs-verity root hash for all files in the
  system closure. The overlayfs just overlays this metadata-only file system on top of the store
  [...] nix-daemon will unmount the overlayfs in its private mount namespace to give itself
  access to the underlying FS, and activation would swap out the overlayfs the same way
  `system.etc.overlay` does", and suggests the same overlay could carry SELinux labels.
- RazeLighter777 #22 (2026-01-14): tried "an overlayfs with `metacopy=on` and tagging each of the
  files on the overlay with `trusted.overlay.metacopy`"; open question whether changing the lower
  layer while mounted is undefined behaviour. No answer in the thread.
- achille #24 (2026-11-12): proposes deriving bindings by joining refpolicy file contexts against
  Debian file indexes and Repology to map `/bin/foo` to nixpkgs packages. No published artefact
  found. #34 (2026-11-26) is his survey table of ten repositories, reproduced in section 4.

### 3.3 "SENix: Towards SELinux on NixOS" (thread 81418, 2026-11-25, 8 posts)

https://discourse.nixos.org/t/senix-towards-selinux-on-nixos/81418 (VERIFIED). SENix itself is
analysed elsewhere; only design history that is not in its README is recorded here. Naxdy:

- "For the filesystem, I started out with an overlayfs, but knew ahead of time that it wasn't
  going to be the final solution, mainly because even with `metacopy=on`, you can still write
  actual data into the writable upper. I considered using erofs for the metadata side of things
  [...] I later also learned that hardlinks are a huge problem, because xattrs are associated
  with inodes, and hardlinks share inodes, meaning it would necessitate that two possibly
  unrelated files share the same SELinux label."
- "initially, during the initrd phase, I'd load the policy once in permissive mode to be able to
  do the initial relabeling, and then load it again in enforcing mode [...] It took me forever to
  find out that systemd itself actually loads the policy after the switchroot".
- "post switchroot relabeling was very cumbersome to implement, until I found out that systemd
  has a built-in mechanism for this as well (by ways of `relabel-extra.d`)". Cross-check
  (VERIFIED in `prior-art/systemd/src/shared/mount-setup.c:415`): "initrd simply has to drop in
  *.relabel files into /run/systemd/relabel-extra.d/".
- "it's recommended to not run with `auto-optimise-store`".
- SaltedFishes #10 (2026-12-06): "the real solution to the problem seems to be to let nix-daemon
  introduce libselinux as an optional dependency…".

### 3.4 Other threads

- AppArmor roadmap, https://discourse.nixos.org/t/apparmor-on-nixos-roadmap/57217 (VERIFIED,
  post 13, arianvp 2025-01-18): "It would be cool to have some baseline rule that a nix store
  path can only execute things and also only load shared libs in its closure. [...] My first
  thought was storing closure info in xattrs so that SELinux can access closure info or
  something." An idea only.
- "Proposal to deprecate the hardened profile",
  https://discourse.nixos.org/t/proposal-to-deprecate-the-hardened-profile/63081 (VERIFIED):
  "the hardened patchset is really designed to be used with a strong system-wide MAC
  implementation [...] and that's just not something we have at all."
- "TOMOYO MAC on NixOS", https://discourse.nixos.org/t/tomoyo-mac-on-nixos/73691 (VERIFIED):
  argues for a path-based LSM because "the selinux labelling issue doesn't pose a problem".
- "Nix package manager now available in Fedora",
  https://discourse.nixos.org/t/nix-package-manager-now-available-in-fedora/73932 (VERIFIED), see
  section 5.5.
- "There is a way to install nix without completely disabling selinux" (2023),
  https://discourse.nixos.org/t/there-is-a-way-to-install-nix-without-completely-disabling-selinux/26166
  (VERIFIED), see section 5.6.
- 2022-12-09 Nix team meeting minutes,
  https://discourse.nixos.org/t/2022-12-09-nix-team-meeting-minutes-15/23951 (VERIFIED):
  "agreement: we should approach SELinux through the installer / decision: close the pull
  request, but not the underlying issue".

---

## 4. Other projects attempting SELinux on NixOS

Queries: GitHub repository search `selinux nixos` (7 hits), `selinux nix in:name,description,topics`
(12), `senix` (53, two relevant), `selinux language:Nix` (7), `nixos selinux in:readme` (433,
first 50 scanned, nothing new), `nix store selinux labels` (0). GitLab API `selinux nixos`,
`nixos-selinux`, `selinux nix`, `senix`: **no relevant project**. Codeberg repository search:
**could not be run** (API answered "Search and filtering is seeing a high influx of requests"
twice). sourcehut: **could not be run** (HTTP 418). The best single index is achille's survey in
Discourse thread 62729 post 34.

achille's table, quoted (UNVERIFIED as a classification; my own reading follows):

```
REPOSITORY                  P B X F O I R G C  APPROACH
Naxdy/SENix                 + + . + . . . . +  Virtual inodes / FUSE
alisonjenkins/nix-selinux   + + + . . . + + +  Native incremental labeling
Yunor743/security.nix       + + + . . . + + +  Desktop / impermanence
sjcobb2022/senix            . + . . + + . . .  Immutable EROFS metadata
sporyon/dotnix-core         + . . . . . . . +  Process-domain confinement
Welrand/dotfiles            + . + . . . . . .  FHS policy translation
ExpidusOS/expidusos         . . . . . + . . .  SquashFS policy store
0xCCF4/system               . . . . . . . . .  Activation-time installation
nong10/selinux-nixos        . . . . . . . . .  Policy packaging experiments
andyl-technologies/aos      + . . . . . . . +  OS-level policy integration
(P declarative policy, B package-to-policy bindings, X native store xattrs, F FUSE,
 O overlay, I image generation, R incremental relabel, G generation switching, C confinement)
```

### 4.1 Comparison (VERIFIED by reading source unless marked; "enforcing" = what the project itself tests or claims)

| Project, last push | Store labelling | Policy build | Enforcing? |
|---|---|---|---|
| Naxdy/SENix, 2026-12-01 | FUSE over the store, labels in memory (not analysed here) | refpolicy transcribed to Nix modules, built as a derivation | default permissive; `tests/selinux-enforce/test.nix` sets `mode = "enforcing"` for a small system; full enforcing NixOS boot is listed as an open goal in the README |
| alisonjenkins/nix-selinux, 2026-11-30 | real `security.selinux` xattrs set by a setup tool in the initrd and at switch; generic types by regex, privileged types only by exact hashed path | monolithic refpolicy + `nixos.te/.fc` in a derivation; no runtime module store | default permissive; VM tests assert `Enforcing` with zero denials (claimed; not run by me) |
| Yunor743/security.nix, 2026-11-29 | vendored copy of the above (commit 4eb2952) plus `file_contexts.subs` for impermanence | same | docs claim a real Hyprland desktop boots enforcing |
| sjcobb2022/senix, 2026-12-01 | metadata-only EROFS image per store path with labels, overlaid on the real store (moved to `/.nix-store`) via overlayfs `metacopy=on,redirect_dir=on` | nixpkgs refpolicy `.pp` installed with `semodule` at activation; monolithic build only for `file_contexts` | default permissive; test only runs `getenforce` |
| sporyon/dotnix-core, 2026-06-03 | **none**; store stays `unlabeled_t`, refpolicy patched to allow that | refpolicy + CIL modules through `semodule --path --store-path --noreload` in a derivation | boots permissive, test runs `setenforce 1` and checks denials |
| Welrand/dotfiles, 2026-12-04 | manual: remount store rw in a private namespace and `restorecon -RFv /` | refpolicy with `.fc` files rewritten by string substitution, monolithic | permissive |
| ExpidusOS/expidusos, 2025-04-11 | none | activation `semodule -i`; experiment baking the module store into a squashfs | permissive |
| nixpkgs PR #396177, 2025-06 | none | activation `semodule -i` | permissive |
| 0xCCF4/system, 2026-12-06 | none (verbatim copy of the PR module; `security.selinux.enable` commented out in the host) | same | n/a |
| nong10/selinux-nixos, 2024-08-28 | none | none (only writes `/etc/selinux/config`, default `SELINUX=disabled`, and `semanage.conf`) | no |
| sincorchetes/nixos-selinux-poc, 2025-07-10 | none | manual refpolicy build in a devenv | `enforcing=0` |
| andyl-technologies/aos, 2026-12-05 | none ("unlabeled AOS root"); not NixOS and not nixpkgs | refpolicy + generated per-package modules | VM test sets `mode = "enforcing"`; user docs say not production |
| nixpkgs `nixosTests.selinux`, 2026-11-30 | none (empty `file_contexts`, everything `unlabeled_t`) | 83-line `policy.conf`, `checkpolicy` | yes, in the test |
| tomfitzhenry/nixos-selinux (https://github.com/tomfitzhenry/nixos-selinux), last push 2026-11-16 | empty repository (`git clone` reported "You appear to have cloned an empty repository") | | |

URLs for the rows above are in the clone table at the top of this file, plus
https://github.com/Naxdy/SENix and https://github.com/andyl-technologies/aos. "Last push" is the
`pushed_at` field of the GitHub API on 2026-12-06.

### 4.2 alisonjenkins/nix-selinux (most complete "label the real store" design)

Source: `prior-art/alisonjenkins-nix-selinux`, mainly `docs/design.md`,
`nixos/modules/security/selinux/{refpolicy/default.nix,refpolicy/nixos.fc,refpolicy/nixos.te,setup/setup.sh,userland.nix}`.
README status line: "prototype, proven in VM tests only. [...] It has not been tried on a real
machine." Key points (all VERIFIED as text/code):

- "**No change to Nix.** Labels are extended attributes that the NixOS module sets on the store
  from outside Nix. Nix neither sets nor strips them (`security.selinux` is in its default
  `ignored-acls`), and they are not part of a store path's content hash."
- Answer to the RFC 41 forgery objection: "**Types that carry privilege are given only to exact
  store paths.** A rule names the full path including its hash. Whoever builds another package
  cannot choose its hash, so cannot obtain such a type by imitating a layout."
- Generic rules (`nixos.fc`, excerpt):

  ```
  /nix/store(/.*)?	gen_context(system_u:object_r:nix_store_t,s0)
  /nix/store/[^/]+/s?bin(/.*)?	gen_context(system_u:object_r:bin_t,s0)
  /nix/store/[^/]+/libexec(/.*)?	gen_context(system_u:object_r:bin_t,s0)
  /nix/store/[^/]+/lib(32|64)?(/.*)?	gen_context(system_u:object_r:lib_t,s0)
  /nix/store/[^/]+/share(/.*)?	gen_context(system_u:object_r:usr_t,s0)
  /nix/store/[^/]+/etc(/.*)?	gen_context(system_u:object_r:etc_t,s0)
  /nix/store/[^/]+-etc(-[^/]+)?(/.*)?	gen_context(system_u:object_r:etc_t,s0)
  /nix/store/[^/]+-unit-[^/]+(/.*)?	gen_context(system_u:object_r:systemd_unit_t,s0)
  /run/wrappers(/.*)?	gen_context(system_u:object_r:bin_t,s0)
  ```
- **Automatic reuse of refpolicy file contexts** (`refpolicy/default.nix`, `postInstall`): for
  every executable under `bin sbin libexec lib/systemd lib/udev` of the packages in
  `security.selinux.fhsLabelledPackages`, run
  `selabel_lookup -b file -f $out/contexts/files/file_contexts -k "/usr/<relative path>" -t file`
  and, if the answer differs from the generic store type, append an exact-path rule. Design doc:
  "This reuses the reference policy's own file contexts with no table to maintain. systemd and
  D-Bus are in the list by default; 128 programs get their types this way."
- NixOS-specific allow rules (`nixos.te`): every domain may read `nix_store_t`;
  "`allow domain domain:process2 nosuid_transition;`" because "NixOS mounts the store nosuid";
  every domain may read `var_run_t` and `selinux_config_t` symlinks because
  `/run/current-system` and `/etc/*` are symlinks; `initrc_t` is made unconfined ("confinement
  is opt-in").
- Boot: a systemd-initrd unit, after the new root is mounted and before
  `initrd-nixos-activation.service`, chroots and runs `$toplevel/selinux-setup`, which writes the
  policy to `/sys/fs/selinux/load` and labels the store while it is still writable. Requires
  `boot.initrd.systemd.enable`; "`system.nixos-init.enable` is not supported".
- Incremental labelling: each top-level store path gets a marker xattr `trusted.nixos-selinux`
  with the rule revision; unmarked paths are labelled with `setfiles` then marked.
- Hard links (their own analysis): "`nix-store --optimise` replaces identical files [...] with
  hard links to one inode. One inode has one label. [...] Nix may keep the copy's inode, and the
  trusted program then carries the copy's generic label." Mitigations: re-apply exact rules last
  on every run; a systemd path unit watching every exact-rule file; `SELinuxContext=` on confined
  units so a lost label means "fails to start instead of running unconfined". Stated open
  point: "whether an unprivileged user can trigger optimisation through the Nix daemon".
- Their numbers (claimed): desktop closure 1,102 store paths, 121,766 files, first-boot labelling
  6.1 s, unchanged boot 0.5 s, KVM on a 32-core machine.
- Known limits they list: "A change to a generic rule that can apply to the store relabels the
  whole store"; "Paths built at run time carry the generic store type until the next labelling
  run"; 72 intra-path hard-link pairs with conflicting generic types in a desktop closure.
- Userland overrides worth copying (`userland.nix`): coreutils needs
  `pkgs.coreutils.override { selinuxSupport = true; inherit (pkgs) libselinux libsepol; }`
  because "`pkgs.coreutils` comes from a bootstrap stage, so its default libselinux would be
  evaluated in that stage's package set, which cannot build it"; dbus-broker gets
  `-D=selinux=true -D=audit=true` plus `libselinux audit libcap_ng`.
- Their `specs/001-selinux-on-nixos/research.md` itself warns: "Researchers could not use the
  GitHub API [...] Comment content is paraphrased". Treat it as secondary.

### 4.3 Yunor743/security.nix

`prior-art/Yunor743-security.nix/docs/selinux.md` (VERIFIED text): "The module comes from
nix-selinux by Alison Jenkins (MIT, commit `4eb2952`)". Additions: `pathSubstitutions` writing
`file_contexts.subs` (for example `"/nix/persist/etc" = "/etc"`), `pam_selinux` wiring for display
managers, user-context services for Home Manager. Claim: host "`owned` (Hyprland desktop, SDDM,
Home Manager, impermanence on btrfs, rustinel, Docker): boots **enforcing**, no failed unit [...]
In permissive the would-be denials went from 276 to that." UNVERIFIED behaviour.

### 4.4 sjcobb2022/senix (EROFS metadata overlay)

`prior-art/sjcobb2022-senix` (VERIFIED code). README: "Made without the use of AI."

- Per-store-path **`file_contexts.subs`** generated by `pkgs/util/pkg-2-subs.nix`: each top-level
  entry of a store path is aliased to its FHS counterpart (`bin -> /bin`, `lib -> /lib`,
  `share -> /usr/share`, `libexec -> /usr/libexec`, anything else `-> /<name>`), so unmodified
  refpolicy `file_contexts` label store content. This is a build-time, per-path version of the
  2019 wildcard idea.
- `mkfs.erofs --tar=i [...] --mount-point=/nix/store --file-contexts=<ctx>` produces a
  metadata-only image per path; images are merged. Needs a patched erofs-utils: "erofs-utils
  does not have the ability to ALSO append the `file_context` when in tar mode". Overlay xattrs
  (`trusted.overlay.metacopy`) are injected through tar `SCHILY` headers because "the nix build
  environment does not have `CAP_SYS_ADMIN`".
- NixOS side (`modules/overlayfs.nix`): real store bind-mounted at `/.nix-store`, image at
  `/.selinux-metadata`, overlay at `/nix/store` with `metacopy=on`, `redirect_dir=on`, and
  `nix.settings.store = "auto?real=/.nix-store"`.
- Limits stated in the README: "Not reactive to change, updating the nix store, such as using
  nix build, would not apply any new labels." Uses import-from-derivation over the closure
  ("yuck gross IFD").

### 4.5 sporyon/dotnix-core (leave the store unlabelled)

`prior-art/sporyon-dotnix-core` (VERIFIED code).

- `pkgs/selinux/refpolicy/can_exec_unlabeled.patch` changes refpolicy's
  `neverallow * unlabeled_t:file entrypoint;` to
  `neverallow ~can_exec_unlabeled unlabeled_t:file entrypoint;`.
- `pkgs/selinux/systemd/selinux-label.patch` hard-codes PID 1's context:
  "/* The Nix store does not support extended attributes, so use a static label instead. */
  `const char *static_label = "system_u:system_r:init_t";`".
- Policy store built offline (`pkgs/selinux/make-policy.nix`):
  `semodule --store <name> --noreload --path "$PWD/" --store-path lib/selinux --install`, with a
  `semanage.conf` whose `compiler-directory`, `[load_policy]`, `[sefcontext_compile]` and
  `[setfiles]` point into the store; rsynced to `/var/lib/selinux` at activation.
- The CIL module needs `(allow init_t sysadm_systemd_t (process2 (nosuid_transition)))` and many
  `unlabeled_t` and `default_t` grants. Only one service (a Polkadot validator) is confined, by
  labelling its mutable state.

### 4.6 Welrand/dotfiles (rewrite the `.fc` files)

`prior-art/Welrand-dotfiles/nixos/modules/selinux/policy/package.nix` (VERIFIED):

```
substituteInPlace policy/modules/**/*.fc \
  --replace-quiet "/usr/bin/" "/nix/store/[^/]+/(bin|sbin)/" \
  --replace-quiet "/usr/sbin/" "/nix/store/[^/]+/(sbin|bin)/" \
  --replace-quiet "/usr/lib/" "/nix/store/[^/]+/(lib|libexec)/" \
  --replace-quiet "/usr/libexec/" "/nix/store/[^/]+/(libexec|lib)/" \
  --replace-quiet "/usr/" "/nix/store/[^/]+/" \
  --replace-quiet "/etc" "/(etc|etc/static)"
```

Labelling is manual; the module comment gives the command:
`sudo unshare --mount --propagation private bash -c "mount -o remount,rw /nix/store && restorecon -RFv /"`.
Wrapped binaries need extra rules by hand (`/usr/bin/\.Hyprland-wrapped`). This is exactly the
forgeable pattern scheme RFC 41 objected to.

### 4.7 ExpidusOS/expidusos

`prior-art/ExpidusOS-expidusos` (VERIFIED). Last commit 2025-04-11 "feat: working towards baking
selinux install". Adds `system.build.selinux-policy`: runs
`semodule --config config -p files -s <type> -i *.pp || true` in a derivation and `mksquashfs`
the result. It carries three patches: `libsemanage-restorecon.patch` (a `restorecon = true|false`
option in `semanage.conf`), `libsemanage-config-func.patch`, and
`policycoreutils-semanage-config.patch` (`semodule --config`, since upstreamed, see 1.5). No
store labelling.

### 4.8 andyl-technologies/aos

Fetched files only (VERIFIED text): https://github.com/andyl-technologies/aos, README: "an
immutable Linux distribution [...] built from source in this repository without nixpkgs
dependencies". `docs/users/aos/security-hardening.md`: "SELinux is not enabled by any preset.
The module and package-policy machinery exist, but the immutable root is not constructed with
the complete production labeling required for an enforcing baseline." Its VM test
(`lib/testing/selinux-base.nix`) runs refpolicy enforcing on an unlabelled root. systemd
apparently stays in `kernel_t` (the base module `refpolicy-aos-base.te` says "Permit systemd on
an unlabeled AOS root" and grants `allow kernel_t self:user_namespace create;`). Package
services are confined by `dyntransition` plus `process2 { nnp_transition nosuid_transition }`.

### 4.9 Found but out of scope / not analysed

- https://github.com/closure-labs/finite (Fedora Bluefin base with Nix on top; not NixOS). Not read.
- https://github.com/thrix/nix-toolbox (Nix inside a Fedora toolbox to sidestep host SELinux). Not read.

---

## 5. Nix (the package manager) on SELinux hosts

### 5.1 The policy every installer ships, and where it came from

Lineage, all VERIFIED:

1. outergod's Nix PR #2670 (2019), files `misc/selinux/nix.fc` and `nix.te`
   (https://github.com/NixOS/nix/pull/2670.diff).
2. nix-community/nix-installers, commit 9d375c45fe "Add SELinux policies for installation on
   Fedora" (adisbladis, 2022-04-19). `selinux/Makefile`: "# Policies taken from
   https://github.com/NixOS/nix/pull/2670".
3. DeterminateSystems/nix-installer PR #465 "Add SELinux support" (Hoverbear, merged 2023-05-17).
   `src/action/linux/selinux/README.md`: "We use the same method and definitions as
   https://github.com/nix-community/nix-installers/tree/master/selinux."
4. Lix installer (https://git.lix.systems/lix-project/lix-installer; `nix.fc`, `nix.te` and
   `provision_selinux.rs` fetched: same rules, same `semodule` + `restorecon -FR /nix`) and
   upstream **NixOS/nix-installer** (`diff` against the Determinate files: identical).
5. Proposed for Fedora's own policy: fedora-selinux/selinux-policy PR #3454 (juhp, 2026-10-07,
   open), https://github.com/fedora-selinux/selinux-policy/pull/3454.

`nix.fc`, verbatim
(https://github.com/DeterminateSystems/nix-installer/blob/main/src/action/linux/selinux/nix.fc):

```
/nix/store/[^/]+/s?bin(/.*)?	system_u:object_r:bin_t:s0
/nix/store/[^/]+/lib/systemd/system(/.*)?	system_u:object_r:systemd_unit_file_t:s0
/nix/store/[^/]+/lib(/.*)?	system_u:object_r:lib_t:s0
/nix/store/[^/]+/man(/.*)?	system_u:object_r:man_t:s0
/nix/store/[^/]+/etc(/.*)?	system_u:object_r:etc_t:s0
/nix/store/[^/]+/share(/.*)?	system_u:object_r:usr_t:s0
/nix/var/nix/daemon-socket(/.*)?	system_u:object_r:var_run_t:s0
/nix/var/nix/profiles(/per-user/[^/]+)?/[^/]+	system_u:object_r:usr_t:s0
```

`nix.te`, verbatim (Determinate, NixOS and Lix installers):

```
module nix 1.0;

require {
  type bin_t;
  type lib_t;
  type man_t;
  type usr_t;
  type etc_t;
  type var_run_t;
  type systemd_unit_file_t;
  type default_t;
  type init_t;
  class lnk_file read;
}

allow init_t default_t:lnk_file read;
```

The single allow rule was added by PR #1031 (kbknapp, merged 2024-07-05) after
"avc: denied { read } for pid=1 comm="systemd" name="lib" [...] tcontext=system_u:object_r:default_t:s0
tclass=lnk_file" when `/nix` was a ZFS dataset
(https://github.com/DeterminateSystems/nix-installer/issues/1030). nix-community's `nix.te` and
the Fedora PR do not have it.

Determinate Nix adds five lines (`determinate-nix.fc`): `/usr/local/bin/determinate-nixd` and
`/nix/var/determinate/post-build-hook.sh` as `bin_t`, the socket and `intake.pipe` as
`var_run_t`, `netrc` as `etc_t`.

Observations about these rules (VERIFIED by reading them): there is **no rule for `/nix`,
`/nix/store`, a store path's top-level directory, single-file store paths, or
`/nix/store/.links`**, so those get the host default (`default_t` on Fedora); there is **no
domain for nix-daemon** (it runs as whatever the host policy gives a unit started from a `bin_t`
file) and no rules about builds.

### 5.2 How the installers apply it

`src/action/linux/provision_selinux.rs` (VERIFIED, same logic in NixOS/nix-installer): write the
embedded `nix.pp` to `/usr/share/selinux/packages/nix.pp` (ostree planner:
`/etc/nix-installer/selinux/packages/nix.pp`), then

```rust
Command::new("semodule").arg("--install").arg(&self.policy_path)
[...]
execute_command(Command::new("restorecon").args(["-FR", "/nix"]))
```

Detection (`src/planner/linux.rs`): `/sys/fs/selinux` exists and `sestatus` is on `PATH`; if
`semodule` or `restorecon` is missing the plan fails with "Unable to install on an SELinux system
without common SELinux tooling". The source comment is explicit about the one-shot nature:
"// Note: `restorecon` requires us to not just skip this, even if everything is in place."
**Nothing relabels store paths added later.** nix-community's rpm/deb packages do the same in
`hooks/after-install.sh` and additionally install the units under `/usr/lib/systemd/system`
instead of linking into `/nix`.

### 5.3 The upstream shell installer

VERIFIED in `prior-art/NixOS-nix/packaging/scripted-installer/install-multi-user.sh`:

```sh
check_selinux() {
    if command -v getenforce > /dev/null 2>&1; then
        if [ "$(getenforce)" = "Enforcing" ]; then
            failure <<EOF
Nix does not work with selinux enabled yet!
see https://github.com/NixOS/nix/issues/2374
EOF
```

History: abort when SELinux is present, PR #6639 (Artturin, merged 2022-06-13); only when
enforcing, PR #6881 (merged 2022-08-08). Manual (`doc/manual/source/installation/shell-installer.md`):
multi-user is for "Linux with systemd and without SELinux", single-user for "Linux with
SELinux". The installer tests run `sudo setenforce 0` on Fedora and Rocky images
(`tests/installer/default.nix`). The manual's front page now recommends
"the official Nix Installer" = NixOS/nix-installer ("NG installer for Nix, forked from
DetSys/nix-installer"), whose README says "It supports SELinux and OSTree-based distributions
without asking users to make compromises".

### 5.4 Known issues (all VERIFIED unless marked)

| Symptom | Source | Cause as reported |
|---|---|---|
| "Failed to link unit: Access denied", AVC `{ read } [...] scontext=system_u:system_r:init_t:s0 tcontext=unconfined_u:object_r:default_t:s0 tclass=lnk_file` | https://github.com/NixOS/nix/issues/2374 (2018) | systemd may not follow `default_t` symlinks under `/nix/var/nix/profiles` |
| After `nix upgrade-nix`: "Unit nix-daemon.service could not be found"; fixed by `restorecon -Rv /nix/` | https://github.com/DeterminateSystems/nix-installer/issues/829 (open) and https://git.lix.systems/lix-project/lix/issues/486 (open) | the new Nix store path is unlabelled |
| "installing new packages with `sudo nix profile install nixpkgs#<anything>` leaves the newly installed package in `/nix/store` with the wrong `default_t` label" | https://github.com/DeterminateSystems/nix-installer/issues/1383 (open) | same |
| A freshly built `$out/lib/systemd/system/example.target` is `default_t`; `restorecon` would make it `systemd_unit_file_t` | https://git.lix.systems/lix-project/lix/issues/546 (open, labels bug + RFD) | same; jade: "nix (both lix and cppnix) doesn't do anything to the selinux metadata as far as I'm aware; nix is completely selinux unaware." |
| "`restorecon` will set the label of all hard-linked files in `/nix/store/.links` to `default_t`. This usually breaks `nix-daemon` immediately" ; workaround `restorecon -e /nix/store/.links -R /nix` | https://github.com/DeterminateSystems/nix-installer/issues/1490 (open) | store optimisation: one inode, two paths, two different rule matches |
| AVC `{ read } for pid=1 comm="systemd" name="068hxx[...]" [...] tcontext=system_u:object_r:default_t:s0 tclass=file`; `restorecon -v /nix/store/.links/068hxx[...]` relabels "from system_u:object_r:systemd_unit_file_t:s0 to system_u:object_r:default_t:s0" | https://bugzilla.redhat.com/show_bug.cgi?id=2416675 (Fedora `nix` package, ASSIGNED) | same, with Home Manager's unit |
| Unit at `<store path>/resources/non-nixos-gpu.service` never matches the unit rule; fix was to move it under `lib/systemd/system/` | https://github.com/nix-community/home-manager/issues/8438 (closed 2026-02) | path-pattern labelling depends on the internal layout of each store path |
| system-manager: `/etc/.system-manager-static` indirection and `[...]-unit-foo.service/foo.service` store paths are `default_t`; "Enabling permissive mode lets it work" | https://github.com/numtide/system-manager/issues/115 (open) | same two causes: symlinks outside the rules, non-FHS store layouts |
| `nix-daemon.socket` activation fails: `{ create } [...] scontext=system_u:system_r:init_t:s0 tcontext=system_u:object_r:default_t:s0 tclass=sock_file` | https://bugzilla.redhat.com/show_bug.cgi?id=2525943 (Fedora `nix`, NEW) | Fedora ships no rule for `/nix/var/nix/daemon-socket` |
| Web server from the store needed an extra module via `audit2allow` | comment by a-h in https://github.com/NixOS/nix/issues/7906 | generic `bin_t` labels are not enough for confined host domains |
| Installer step `provision_selinux` fails | https://github.com/DeterminateSystems/nix-installer/issues/1511, #1279; PR #1733 (open) | first reported as an unconditional `semodule --remove nix`; the reporter of #1511 then traced his case to a broken module store (empty directories left under `/var/lib/selinux/targeted/active/modules/100` on MicroOS made `semodule -lfull` fail) |
| Silverblue/Kinoite: after reboots "Failed to resolve symlink /etc/systemd/system/nix-daemon.service pointing to /nix/var/nix/profiles/default/lib/systemd/system/nix-daemon.service: Permission denied" | https://github.com/DeterminateSystems/nix-installer/issues/747 (open) | labels lost or unit resolved before `/nix` is mounted |
| Fedora 42 composefs: `chattr -i /` no longer works, `/nix` cannot be created | https://github.com/DeterminateSystems/nix-installer/issues/1445 (open, 25 comments); PR #1797 "Remove OSTree Support Claim" (open) | read-only root; needs an image with an empty `/nix` or transient root |
| Universal Blue refuses to ship `/nix` or the policy: "Unless NixOS starts to actually support SELinux decently theres absolutely no way we can ship any `/nix` things on Universal Blue at all." | https://github.com/ublue-os/main/issues/765 (tulilirockz, 2025-04-16) | support burden |
| Guide-level workaround: copy `nix-daemon.{service,socket}` into `/etc/systemd/system` instead of linking, same eight rules through `semanage fcontext -a`, `restorecon -RF /nix` | `prior-art/dnkmmr69420-nix-installer-scripts`, https://gist.github.com/matthewpi/08c3d652e7879e4c4c30bead7021ff73 | |

Why new paths stay unlabelled (UNVERIFIED as a statement of mechanism; it is my reading,
consistent with jade's comment above and with every report): `file_contexts` regexes are only
consulted by `restorecon`/`setfiles` and by SELinux-aware programs that call
`selabel_lookup`/`setfscreatecon`. A file created by an unaware process gets its type from the
kernel (parent directory's type or a type-transition rule), and the store directory is
`default_t`.

How long a full relabel takes (VERIFIED quotes, not measurements of mine): "Relabeling the nix
store took several minutes for me on a pretty powerful laptop" (lix#486, 2025-11-19); Guix 2018:
"This will take a very long time (a couple of hours)" (section 7).

### 5.5 Fedora's own `nix` package

VERIFIED: https://src.fedoraproject.org/rpms/nix (`nix.spec` at rawhide, version 2.36.0, and
`README.md` fetched). The spec contains **no SELinux policy, no `restorecon`, no `semodule`**
(grep for `selinux|restorecon|semodule|semanage|fcontext|.pp|policy`: no hits). The daemon and its
units are installed under `/usr`; a user in nix#2374 (2026-11-17, Fedora 45) reports that Nix
works once `sudo systemctl enable --now nix-daemon` has been run. Announcement by the packager
(juhp, 2026-01-03), https://discourse.nixos.org/t/nix-package-manager-now-available-in-fedora/73932.
Asked how multi-user works with SELinux enabled, he answered on 2026-04-08: "Good question
thanks and I don't have a great answer yet - though I asked for help on fedora selinux on this."
Request to Fedora's policy: https://github.com/fedora-selinux/selinux-policy/issues/2963 (open),
then PR #3454 (section 5.1). The cloned `prior-art/fedora-selinux-policy` and `prior-art/refpolicy`
(cb849cc, 2026-12-04) contain no occurrence of `nixos` or `/nix/` (VERIFIED with `rg`), so nixpkgs'
`DISTRO=nixos` make flag for refpolicy currently selects nothing upstream.

### 5.6 Vendor statements

- https://determinate.systems/nix/selinux now redirects to a "Nix for Linux" page (VERIFIED
  text): "SELinux compatible. Works on SELinux-enabled systems without disabling enforcement or
  carving out special exceptions." Whether the closed-source `determinate-nixd` relabels new
  paths: UNVERIFIED; nothing in the open installer or in `nix-src` does.
- cole-h (Determinate), 2025-06-16 in nix#2374: "any recent-enough installer based on
  https://github.com/DeterminateSystems/nix-installer should inherit our support for SELinux".
- Hoverbear, 2024-02-12 in installer issue #829: "Unfortunately upstream doesn't support SELinux
  so we may need to be a big creative about how we resolve this..."

---

## 6. SELinux awareness inside Nix, Lix and Determinate Nix

### 6.1 `ignored-acls`

VERIFIED, `prior-art/NixOS-nix/src/libstore/include/nix/store/local-settings.hh:601-610`
(https://github.com/NixOS/nix/blob/master/src/libstore/include/nix/store/local-settings.hh):

```cpp
    Setting<StringSet> ignoredAcls{
        this,
        {"security.selinux", "system.nfs4_acl", "security.csm"},
        "ignored-acls",
        R"(
          A list of ACLs that should be ignored, normally Nix attempts to
          remove all ACLs from files and directories in the Nix store, but
          some ACLs like `security.selinux` or `system.nfs4_acl` can't be
          removed even by root. Therefore it's best to just ignore them.
        )"};
```

Use site, `src/libstore/posix-fs-canonicalise.cc` (`stripXAttrs`, called from
`canonicalisePathMetaData_`): list xattrs with `llistxattr`, then

```cpp
            if (ignoredAcls.count(eaName))
                continue;
            if (removeXAttr(pathOrFd, eaName.c_str(), finalSymlink) == -1)
                throw SysError([&]() {
                    return HintFmt(
                        "removing extended attribute '%s' from %s",
```

History (VERIFIED): the stripping broke installs on CentOS in 2017 ("error: removing extended
attribute 'security.selinux' from '/nix/store/[...]-env-manifest.nix': Permission denied",
https://github.com/NixOS/nix/issues/1406). edolstra: "I don't know anything about SELinux. [...]
I guess we can ignore it during canonicalization..." Fix: commit 88b291ffc4
"canonicalisePathMetaData(): Ignore security.selinux attribute" (2017-06-14). Made configurable
by PR #4765 "Add ignored_acls setting" (MagicRB, opened 2021-05-03, merged 2021-12-10);
`security.csm` added by PR #6619 (2022).

Consequence: Nix **neither sets nor removes** `security.selinux`. A label placed on a store file
from outside survives canonicalisation. It is not in the NAR, not in the hash, not transferred
by substitution or `nix copy`.

### 6.2 The build sandbox hides xattrs

VERIFIED, `src/libstore/linux/build/linux-derivation-builder.cc:158-170`:

```cpp
    /* Prevent builders from using EAs or ACLs. Not all filesystems
       support these, and they're not allowed in the Nix store because
       they're not representable in the NAR serialisation. */
    if (seccomp_rule_add(ctx, SCMP_ACT_ERRNO(ENOTSUP), SCMP_SYS(listxattr), 0) != 0
        [...]
        || seccomp_rule_add(ctx, SCMP_ACT_ERRNO(ENOTSUP), SCMP_SYS(setxattr), 0) != 0
```

Release note 2.35 (PR #15743, merged 2026-04-27): "This prevents host xattrs (e.g.
`security.selinux`) from leaking into builds and fixes tools such as `mkfs.ubifs` that probe
xattr support via `listxattr`." So a derivation cannot label its own output, and tools inside a
build (`mkfs.erofs --file-contexts`, `setfiles -r`) can only write labels into image *files*,
never onto the build's own filesystem.

### 6.3 Hooks

VERIFIED, `src/libstore/include/nix/store/worker-settings.hh` (`post-build-hook`): "When using the
nix-daemon, the daemon executes the hook as `root`. [...] The hook does not execute on
substituted paths." There is no hook that fires when a path is registered by substitution.

### 6.4 The one libselinux integration that was written: Nix PR #2670

VERIFIED (page and diff), https://github.com/NixOS/nix/pull/2670, outergod, opened 2019-02-08,
closed unmerged 2022-12-12. The code (`src/libutil/selinux.{hh,cc}`): `selabel_open(SELABEL_CTX_FILE, NULL, 0)`
once; `withContext()` wraps file, directory and symlink creation in
`selabel_lookup_raw()` + `setfscreatecon_raw()` (in `RestoreSink::createDirectory`,
`createRegularFile`, `writeFile`, `createSymlink`, `replaceSymlink`); and
`SELinux().restoreContext(path, st.st_mode)` is called from `canonicalisePathMetaData_`
(`selabel_lookup_raw` + `lsetfilecon_raw`/`setfilecon_raw`). All behind `#if HAVE_SELINUX`.

The design debate in that PR between outergod and Russell Coker (etbe), 2019-02:

- etbe: "I don't think that policy for /nix/store/* is generally a good idea. I've written a
  little patch for libselinux that adds wildcards to file_contexts.subs. Then you can run a
  command like `semanage fcontext -a -e / "/nix/store/*"` to make /nix/store/directory/ be
  equivalent to / when making labelling decisions."
- outergod's counter: path rules such as Fedora's `/usr/sbin/httpd(\.worker)?` do "not match
  Nix' `/bin/httpd`", and he wanted per-derivation policies with hashed type names.
- etbe on why not: "Everything will be more complex if you can't follow upstream policy
  development."; "Changing modules takes quite a bit of CPU time and disk access and isn't
  something you want to do often."; "the size of the kernel map of policy (in unpagable kernel
  memory) is O(N^2) of the number of types"; for NixOS "The simple solution [...] is to use sed
  to replace sbin with bin and put in a subst rule to make sbin and bin equal."; and "Getting SE
  Linux working reasonably well in a new distribution requires lots of changes to a variety of
  packages and years of debate with people who maintain those packages."
- fishilico (SELinux userspace maintainer) offered help upstreaming.
- outergod, 2019-04-06: "a new solution [...] without breaking immutability: We simply query and
  apply file contexts during build times, and also write them to NAR archives and restore them
  from there". 2019-04-07: this needs libselinux to allow overriding "`SELINUXDIR` and
  `SELINUXCONFIG` during runtime, e.g. via environment variables" to break a circular
  dependency. Neither was implemented.
- Closure note by fricklerhandwerk, 2022-12-12: "@edolstra: we discussed this in the past and the
  conclusion was that supporting SELinux is not realistic [...] fundamental problem: it attaches
  labels to files in the Nix store, which is mutable. It's like having setuid binaries in the
  store. @thufschmitt: we should rather approach support for SELinux through the installer".

### 6.5 Related Nix issues

- https://github.com/NixOS/nix/issues/185 "NAR support for extended attributes" (2013, closed
  2017). edolstra: "it's a bug that Nix allows extended attributes to be set at all." vcunat:
  NAR has no metadata "on purpose"; goal is "*NAR <-> nix store* to be a bijection". VERIFIED.
- https://github.com/NixOS/nix/issues/5327 "Add metadata support for derivations" (2021, closed
  as stale 2026-08-13). edolstra, 2021-10-04: "I don't think this will ever be implemented,
  because modifying files in the Nix store after they have been built to add setuid flags etc.
  violates immutability [...] Regarding SELinux, I think AppArmor is more compatible with Nix
  because it doesn't require attaching metadata to files." VERIFIED.
- https://github.com/NixOS/nix/issues/7850 "SELinux support" (installer request, closed as stale
  2026-08-14). VERIFIED.
- **No open PR in NixOS/nix proposes libselinux integration.** VERIFIED by search API
  `repo:NixOS/nix selinux` (45 hits, listed) and `repo:NixOS/nix xattr OR libselinux OR restorecon`
  (31 hits); the only code PR is #2670.

### 6.6 Lix and Determinate Nix

- Lix (VERIFIED, `prior-art/lix-project-lix`): same setting (`lix/libstore/settings/ignored-acls.md`,
  default "*Linux:* `security.csm, security.selinux, system.nfs4_acl`"), same stripping loop in
  `lix/libstore/local-store.cc`, no libselinux use (`rg -i selinux` finds only docs, the setting
  and tests). Open design discussion in lix#546; jade lists the unanswered questions: "should it
  do the same thing for substitution? do we expect nix to store the selinux context in packages?
  [...] do we consider it safe to restore context of arbitrary store paths that might be
  generated by malicious users?", suggests "you might be able to achieve what you want using the
  existing post-build-hook [...] (though that would only work on builds, not substitutes [...])"
  and says of the installer approach "i also don't think it's really an acceptable end state of
  support; it leaves nix upgrade-nix busted".
- Determinate Nix (VERIFIED, `prior-art/DeterminateSystems-nix-src`): identical `ignored-acls`
  default and installer check; `rg -i 'selinux|restorecon|setfilecon'` finds nothing else. The
  only search hit in its tracker is unrelated (#801, stale POSIX ACLs).

---

## 7. GNU Guix

Sources (VERIFIED): `etc/guix-daemon.cil.in` fetched from
https://codeberg.org/guix/guix/raw/branch/master/etc/guix-daemon.cil.in (514 lines);
manual section https://guix.gnu.org/manual/devel/en/html_node/SELinux-Support.html (2.2.3);
original patch mail https://lists.nongnu.org/archive/html/guix-devel/2018-01/msg00406.html
(Ricardo Wurmus, 2018-01-25).

Scope: the policy is for the **daemon on foreign distros** only. Manual: "Since Guix System does
not provide an SELinux base policy, the daemon policy cannot be used on Guix System."

Labelling of the store, verbatim from the CIL file:

```
  (filecon "/gnu"
           dir (unconfined_u object_r guix_store_content_t (low low)))
  (filecon "@storedir@(/.+)?"
           any (unconfined_u object_r guix_store_content_t (low low)))
  (filecon "@storedir@/[^/]+/.+"
           any (unconfined_u object_r guix_store_content_t (low low)))
  (filecon "@prefix@/bin/guix-daemon"
           file (system_u object_r guix_daemon_exec_t (low low)))
  (filecon "@guix_localstatedir@/guix/profiles/per-user/[^/]+/current-guix/bin/guix-daemon"
           file (system_u object_r guix_daemon_exec_t (low low)))
  (filecon "@storedir@/.+-(guix-.+|profile)/bin/guix-daemon"
           file (system_u object_r guix_daemon_exec_t (low low)))
  (filecon "@storedir@/[a-z0-9]+-guix-daemon"
           file (system_u object_r guix_daemon_exec_t (low low)))
```

So: **one type for the whole store** (`guix_store_content_t`), one entrypoint type
(`guix_daemon_exec_t`) matched by regex, a confined daemon domain `guix_daemon_t`
(`typetransition init_t guix_daemon_exec_t process guix_daemon_t`), plus `guix_profiles_t`,
`guix_daemon_conf_t`, `guix_daemon_socket_t`. The daemon may `create [...] relabelfrom` store
files; `init_t` gets `(lnk_file (read))` on store and profile symlinks and
`(dir (mounton))` on the store. Because the daemon creates files inside directories that
already carry `guix_store_content_t`, new store items inherit the right (single) type; this is
what the per-subdirectory Nix rules cannot do. (The inheritance statement is my inference from
the single-type design: UNVERIFIED.)

Install procedure (manual): `semodule -i [...]/share/selinux/guix-daemon.cil`, then
"`mount -o remount,rw /gnu/store` / `restorecon -R /gnu /var/guix`".

Documented limitations, verbatim from the manual:

> `guix_daemon_socket_t` isn't actually used. [...]
>
> `guix gc` cannot access arbitrary links to profiles. By design, the file label of the
> destination of a symlink is independent of the file label of the link itself. Although all
> profiles under `$localstatedir` are labelled, the links to these profiles inherit the label of
> the directory they are in. For links in the user's home directory this will be `user_home_t`.
> But for links from the root user's home directory, or `/tmp`, or the HTTP server's working
> directory, etc, this won't work. `guix gc` would be prevented from reading and following these
> links.
>
> The daemon's feature to listen for TCP connections might no longer work. [...]
>
> Currently all files with a name matching the regular expression
> `/gnu/store/.+-(guix-.+|profile)/bin/guix-daemon` are assigned the label `guix_daemon_exec_t`;
> this means that *any* file with that name in any profile would be permitted to run in the
> `guix_daemon_t` domain. This is not ideal. An attacker could build a package that provides this
> executable and convince a user to install and run it, which lifts it into the `guix_daemon_t`
> domain. At that point SELinux could not prevent it from accessing files that are allowed for
> processes in that domain.
>
> You will need to relabel the store directory after all upgrades to `guix-daemon`, such as after
> running `guix pull`. Assuming the store is in `/gnu`, you can do this with `restorecon -vR /gnu`,
> or by other means provided by your operating system.
>
> We could generate a much more restrictive policy at installation time, so that only the *exact*
> file name of the currently installed `guix-daemon` executable would be labelled with
> `guix_daemon_exec_t`, instead of using a broad regular expression. The downside is that root
> would have to install or upgrade the policy at installation time whenever the Guix package that
> provides the effectively running `guix-daemon` executable is upgraded.

The 2018 mail adds: relabelling "will take a very long time (a couple of hours)", and "At this
point you could probably switch to enforcing mode, but I haven't tested this myself".

Recent maintenance (VERIFIED via Codeberg API and the current file): issue #3576 "SELinux policy
(Fedora, etc.) needs to be adjusted to run `guix-daemon` unprivileged" (closed 2026-02-24); the
file now contains `(cap_userns (setgid sys_admin net_admin sys_chroot))` and
`(user_namespace (create))`. Open: #8604 "SELinux: Add watch permissions for systemd.path
monitoring of Guix directories" and #9798 (a package test failing because of SELinux policy).
UNVERIFIED (search snippets only): https://issues.guix.gnu.org/29787, the help-guix 2023-10
thread and Stack Exchange questions showing users hitting "remounting /gnu/store writable:
Permission denied" until the policy is reinstalled and the store relabelled.

Guix has no "SELinux on Guix System" effort that I could find (the manual states the opposite).

---

## 8. Blog posts, talks, mailing lists

### 8.1 Blog posts

- Tristan Ross, "SELinux on NixOS", 2025-04-05, https://tristanxr.com/post/selinux-on-nixos
  (VERIFIED). Hacker News thread https://news.ycombinator.com/item?id=43599238 (16 points, 2
  comments, nothing technical; VERIFIED via the Algolia API).
- No other blog post specifically about SELinux on NixOS found. Queries: "NixOS SELinux support
  tracking issue nixpkgs", "nixos selinux module github security.selinux", ""nix store" selinux
  labels overlayfs erofs metadata NixOS blog 2026", "NixOS SELinux enforcing "file_contexts"
  "/nix/store" blog post module codeberg OR sourcehut OR gitlab". Design write-ups exist only
  inside repositories (alisonjenkins `docs/design.md`, SENix README, sjcobb2022 README).

### 8.2 Conference talks and podcasts

- **NixCon 2024, 2025, 2026: no talk mentions SELinux.** VERIFIED by grepping the pretalx schedule
  exports (`https://talks.nixcon.org/nixcon-<year>/schedule/export/schedule.json`): zero
  occurrences of "selinux". Closest: "Implementing the NixOS STIG" (Alexander Foremny, NixCon
  2026, 2026-09-27, https://talks.nixcon.org/nixcon-2026/talk/9N7QKH/), about audit, SSH and
  kernel-hardening controls.
- **FOSDEM 2024, 2025, 2026: no talk combines SELinux with Nix, NixOS or Guix.** VERIFIED by
  grepping `https://fosdem.org/<year>/schedule/xml`.
- Podcast: Full Time Nix, "NixCon 2026 Day Ⅱ" (published 2026-11-11,
  https://fulltimenix.com/episodes/nixcon-2026-day-2) lists "Naxdy (Dominique Hummel)" as a
  guest; the "Bump 2026-12-01" episode notes say "SENix: Towards SELinux on NixOS (chat about
  this with the author around minute 13 of NixCon 2026 Day Ⅱ)". Show notes VERIFIED; the audio
  content is UNVERIFIED. The notes print "at Determinate Systems" next to the name; whether that
  is an affiliation is unclear.

### 8.3 Mailing lists

- nix-dev, 2013-05-13, https://releases.nixos.org/nix-dev/2013-May/011091.html (VERIFIED).
  Eelco Dolstra: "The path-based approach of AppArmor seems a good fit for NixOS (while by
  contrast I don't see how we could ever support SELinux cleanly, given the properties of the Nix
  store)." phreedom: "Since SELinux only lets you assign a single label to a file, we would need
  to write a code to detect possible overlaps [...] Supporting a nix store would be somewhat
  possible if you are ok with somewhat coarse enforcement like read-only access to the whole
  store."
- selinux@vger.kernel.org, "wildcards in file_contexts.subs for NixOS", Russell Coker,
  2019-02-22 (VERIFIED; thread mbox from
  https://lore.kernel.org/selinux/7853167.K65cXu0y11@neuromancer/, three messages). Proposal:
  "`semanage fcontext -a -e / "/nix/store/*"`" and
  "`setfiles -r /chroot/nix /etc/selinux/default/contexts/files/file_contexts /chroot/nix/store -v`",
  with a patch to `selabel_sub()`. Nicolas Iooss: "I agree it would be nice to be able to use
  SELinux on NixOS [...] The patch you submitted adds the support of source file contexts ending
  with "/*", but it does not allow things like "match /chroot/nix/*/bin and replace it with
  /usr/bin"" (substitutions are not applied recursively). Coker agreed the "double level" was
  missing. No follow-up patch in the thread. A wider search of the list for later NixOS threads
  could not be done (lore search returned HTTP 403).
- guix-devel 2018-01, see section 7.

---

## 9. Addendum: upstream SELinux changes that bear directly on the store problem

Not Nix-specific, but they close gaps that earlier Nix attempts ran into. VERIFIED from
https://github.com/SELinuxProject/selinux (release notes of tag `v3.12` via the API, commit
patches, and files at the tag). **3.12 was released 2026-12-02; nixpkgs has 3.11.**

- Wildcards in substitutions, commit 3340da21a789 (Stephen Smalley, 2026-09-03), "libselinux:
  allow a '*' wildcard in file_contexts.subs_dist/.subs". Motivation was systemd-sysext/confext
  (issue #491), not Nix. Commit message: "Each '*' matches exactly one non-empty component of the
  input. When the pattern ends in '*' the substitution only applies when the input has a further
  '/' after the matched component so any entry such as: `/var/lib/extensions/* /` remaps the
  contents of each named directory but leaves the directory itself and any sibling regular files
  unchanged. Multiple '*' components are supported". Present at `v3.12`
  (`selabel_sub_match_wild` in `libselinux/src/label_file.c`), absent at `3.11` (checked both).
  By construction `/nix/store/* /` is the 2019 Coker proposal. Chaining (VERIFIED in
  `selabel_sub_key()` at `v3.12`): the key is first run through the local `file_contexts.subs`;
  if an entry matched, the *result* is run once through `file_contexts.subs_dist`; otherwise
  only `subs_dist` is tried. There is no repeated application within one file, and entries are
  searched in reverse file order ("LIFO order for backward compatibility"). So a wildcard entry
  placed in the local `.subs` file composes with the policy's own `/bin /usr/bin`, `/lib /usr/lib`
  entries in `subs_dist`; placed in `subs_dist` itself it would not. This answers the "double
  level" problem Iooss raised in 2019 (section 8.3) for the local-then-dist case only. Not
  tested by me on a real file tree.
- Fallback configuration roots (release notes): "the config file, binary policies, contexts/*,
  seusers, file_contexts and other runtime files are now looked up under /etc/selinux first and
  then under /usr/lib/selinux (the fallback list is overridable at build time), supporting
  hermetic-/usr and factory-reset systems where /etc is empty at boot." Source:
  `#define SELINUXFALLBACKDIRS "/usr/lib/selinux/"` in `libselinux/src/selinux_internal.h`.
  This is the compile-time form of what outergod asked for in 2019 (a way to point libselinux
  away from `/etc/selinux`).
- "Added support for read-only policy module store roots in libsemanage via a new semanage.conf
  ro-store-root option [...] semanage.conf itself is now searched under both /etc and /usr/lib."
- "setfiles now uses all available CPU cores by default, honors the RESTORECON_THREADS
  environment variable, enables SELINUX_RESTORECON_REALPATH by default so that files are labeled
  based on their canonical pathname (#540), and provides a new -j option to skip files with
  multiple hard links." `setfiles.8`: "`-j` skip files with multiple hard links to avoid
  unintentional mislabeling".

---

## Technical lessons

### Problems people actually hit

| # | Problem | Evidence |
|---|---|---|
| P1 | Nix never labels what it creates; labels applied once go stale with every new store path | DetSys #829, #1383; lix#486, lix#546; Guix manual ("relabel the store directory after all upgrades") |
| P2 | Nix upstream will not store labels in NARs or set them in the daemon | RFC 41; nix#185, #2670 closure, #5327 |
| P3 | Builds cannot see or set xattrs (seccomp returns ENOTSUP), so labelling cannot be a build step on the output | Nix 2.35 release note, `linux-derivation-builder.cc` |
| P4 | `post-build-hook` does not run for substituted paths | Nix source; jade in lix#546 |
| P5 | Hard links from store optimisation: one inode, several paths, one label. `restorecon -R /nix` resets linked files to the `.links` default; a privileged file can end up with a generic label | DetSys #1490; RH bug 2416675; alisonjenkins `docs/design.md`; Naxdy in thread 81418 |
| P6 | Hard links inside one store path can match two generic rules (72 pairs in a desktop closure) | alisonjenkins `docs/design.md` |
| P7 | Regex rules over `/nix/store/[^/]+/...` are forgeable: any user who can build a path gets the label | Ekleog in RFC 41; Guix manual limitation; avoided by alisonjenkins' exact-path rules |
| P8 | Regex rules only work for FHS-shaped store paths. Single-file paths, `resources/`, `-unit-foo.service/` directories match nothing | home-manager#8438; system-manager#115; rules in section 5.1 |
| P9 | refpolicy/Fedora paths differ from Nix layouts (`/usr/sbin/httpd` vs `bin/httpd`, wrapped binaries `.foo-wrapped`) | outergod vs etbe in nix#2670; Welrand `package.nix` |
| P10 | Symlinks carry their own label. `/etc/*`, `/run/current-system`, profiles and gcroots are symlinks into the store; systemd (`init_t`) is denied `lnk_file read` on `default_t` | nix#2374; DetSys #1030 (fix: `allow init_t default_t:lnk_file read;`); system-manager#115; Guix "guix gc cannot access arbitrary links" |
| P11 | The store is mounted `nosuid`, so every domain transition needs `process2 nosuid_transition` (and policycap `nnp_nosuid_transition`) | nixpkgs `nixos/tests/selinux/policy.conf`; alisonjenkins `nixos.te`; dotnix-core CIL; AOS test |
| P12 | PID 1's domain comes from the label of the systemd binary, which is in the store | dotnix-core patches systemd to a static label; nixosTests.selinux sets the kernel initial SID to `init_t`; alisonjenkins labels the exact path `init_exec_t` |
| P13 | systemd's unit access checks use the label of the unit file, also in the store | arianvp, thread 62729 #13 |
| P14 | Loading policy via `semodule` at activation is slow (about 40 s), needs FHS paths for `hll/pp`, leaves modules of old generations loaded, and module order matters | Tristan Ross' blog; review of #396177 (numinit, 4z3); #485821 |
| P15 | Policy version mismatch: userspace emits the newest (`policy.34`) while the kernel accepts 33 | Tristan Ross' blog; nixosTests.selinux pins 33 |
| P16 | Files created by activation before a policy is loaded are unlabelled; the policy must be loaded in the initrd before activation | alisonjenkins design; Naxdy in thread 81418 |
| P17 | A full relabel is expensive ("several minutes" to "a couple of hours" reported) | lix#486; Guix 2018 mail; alisonjenkins claims 6.1 s for a first pass over 122k files (KVM, 32 cores) and 0.5 s when nothing changed |
| P18 | Overlay approaches: with `metacopy=on` data can still be written to a writable upper; changing the lower store under a mounted overlay is questionable; labels are frozen until the image is rebuilt | Naxdy in thread 81418; RazeLighter777 in thread 62729 #22; sjcobb2022 README |
| P19 | ostree hosts: `/nix` cannot be created on a composefs root; units linked into `/nix` are unresolvable before the bind mount | DetSys #1445, #747, PR #1797 |
| P20 | Reviewers reject untested global switches and unmaintainable flags | flokli, Ma27, winterqt on #396168 |
| P21 | SELinux tools in a NixOS image build on a SELinux host: `fakeroot` exposes `security.selinux` and `mkfs.ext4` fails | nixpkgs #580953 |
| P22 | The NixOS `lsm=` default removed SELinux from the active LSM list and broke container runtimes that probe `/sys/fs/selinux` | nixpkgs #414135 |
| P23 | Naming of package flags is inconsistent (`withSelinux`, `selinuxSupport`, `withSELinuxModule`); coreutils cannot simply be overridden because it comes from a bootstrap stage | Naxdy in #570124; alisonjenkins `userland.nix` |

### Techniques that worked (as reported by their authors; none re-run by me)

| # | Technique | Where |
|---|---|---|
| T1 | Label the real store from outside Nix; rely on `security.selinux` being in `ignored-acls` so Nix leaves labels alone | alisonjenkins `docs/design.md`, `setup/setup.sh`; Nix source (section 6.1) |
| T2 | Generic types by regex, privileged types **only by exact hashed store path** generated from the system configuration; resolve symlinks at policy build time | alisonjenkins `docs/design.md` |
| T3 | Derive those exact rules automatically: `selabel_lookup -b file -f file_contexts -k /usr/<rel>` for each executable of selected packages, emit a rule when the refpolicy answer is more specific | alisonjenkins `refpolicy/default.nix` |
| T4 | Alias store paths to FHS roots with `file_contexts.subs` so unmodified refpolicy contexts apply; per path at build time today (sjcobb2022 `pkg-2-subs.nix`), a single `/nix/store/* /` line in the local `file_contexts.subs` once libselinux 3.12 is packaged (section 9 for the chaining rule; `share`, `libexec` and `include` map to `/usr/...` and would need their own entries, as sjcobb2022's mapping table shows; my inference, untested) | sjcobb2022; SELinux commit 3340da21a789; Coker 2019 |
| T5 | Rewrite refpolicy `.fc` files by string substitution before building | Welrand `package.nix` (simple, forgeable, misses wrappers) |
| T6 | Build the policy entirely in a derivation: monolithic refpolicy (`MONOLITHIC=y`, `SETFILES=...`) or `semodule --path --store-path --noreload`, with a `semanage.conf` pointing `compiler-directory`, `[load_policy]`, `[setfiles]`, `[sefcontext_compile]` at store paths. dotnix-core places that file at `<path>/etc/selinux/semanage.conf`; since userspace 3.9 (present at tags 3.9 and 3.10, absent at 3.8.1; nixpkgs went from 3.8.1 to 3.10) `semodule -g/--config=PATH` (upstream commit 04a592b, by Tristan Ross) can name it directly | alisonjenkins; dotnix-core `make-policy.nix`; #485821 comment; SELinux commit 04a592b |
| T7 | No runtime module store: policy, booleans and `seusers` baked per generation, so switch and rollback swap the policy | alisonjenkins design |
| T8 | Load the policy in the systemd initrd before activation; let systemd reload after switch-root; use `/run/systemd/relabel-extra.d/*.relabel` for post-switch-root relabelling | alisonjenkins `boot.nix`; Naxdy in thread 81418; systemd `mount-setup.c` |
| T9 | Incremental labelling with a per-store-path marker xattr (`trusted.nixos-selinux` = rule revision) | alisonjenkins `setup.sh` |
| T10 | Against optimisation-induced label loss: re-apply exact rules last, watch exact-rule files with a systemd path unit, hook `nix-optimise.service` `ExecStopPost`, and pin confined units with `SELinuxContext=` so a lost label fails closed | alisonjenkins design and `tests/selinux/store-maintenance.nix` |
| T11 | `restorecon -e /nix/store/.links -R /nix` on foreign hosts; `setfiles -j` in 3.12 | DetSys #1490; SELinux 3.12 notes |
| T12 | Leave the store unlabelled and confine by process domain only (`SELinuxContext=`, sshd/PAM login contexts, labels on mutable state). Smallest possible enforcing system; no file-type distinctions in the store | nixpkgs `nixosTests.selinux`; dotnix-core; AOS |
| T13 | One coarse type for the whole store plus a confined daemon domain, so new paths inherit the type | Guix `guix-daemon.cil.in` |
| T14 | Labels in a metadata-only EROFS image overlaid on the store (`mkfs.erofs --tar=i --file-contexts`, overlayfs `metacopy`), `nix.settings.store = "auto?real=..."` | sjcobb2022; idea from ElvishJerricco, thread 62729 #19 |
| T15 | Virtual labels in a FUSE layer with per-path synthetic inodes (the only design that sidesteps P5 completely) | SENix (thread 81418) |
| T16 | NixOS-wide allow rules that the working policies ended up with: all domains read the store type; all domains follow `/run/current-system`, `/etc` and profile symlinks; `nosuid_transition`; unconfined `initrc_t` as the default service domain | alisonjenkins `nixos.te`; Welrand `nix.te` (store read and execute for all domains only) |
| T17 | On foreign hosts: ship units under `/usr/lib/systemd/system` (or copy into `/etc`) instead of symlinking into `/nix` | nix-community/nix-installers; dnkmmr69420 scripts; Fedora package |
| T18 | Userland overrides: `coreutils.override { selinuxSupport = true; inherit (pkgs) libselinux libsepol; }`; dbus-broker with `-D=selinux=true -D=audit=true`; systemd/openssh/linux-pam `withSelinux` | alisonjenkins `userland.nix`; nixpkgs PRs #570124, #591351 |
| T19 | Kernel: nothing to rebuild; use `security.lsm` (`lsm=`), not the deprecated `security=selinux` | M0ustach3 on #396177; nixosTests.selinux |

### Things I looked for and did not find

- A nixpkgs tracking issue for SELinux support (queries in 1.1).
- Any RFC other than 41 (queries in 2).
- Any open Nix, Lix or Determinate Nix PR adding libselinux calls (6.5, 6.6).
- Published code for the "tmpfs upper layer" store overlay from thread 62729, or for
  ElvishJerricco's fs-verity overlay branch (only described in posts).
- NixCon or FOSDEM talks on the subject (8.2).
- SELinux-on-NixOS projects on GitLab (none); Codeberg and sourcehut could not be searched.
- Any Guix effort to run SELinux on Guix System.
- Any refpolicy or Fedora policy content for Nix (only the open Fedora PR #3454).

### Could not verify

- Every "boots enforcing" claim of third-party projects (code and tests read, nothing run).
- The podcast conversation with the SENix author (audio).
- Whether `determinate-nixd` relabels paths (closed source).
- The practical behaviour of a `/nix/store/* /` substitution with libselinux 3.12 (source read
  only; 3.12 is not in nixpkgs yet).
- Guix user reports found only as search snippets (section 7).
- Why nixpkgs issue #507501 was withdrawn.
