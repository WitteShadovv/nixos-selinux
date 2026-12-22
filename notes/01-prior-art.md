# Prior art: who has tried SELinux on NixOS, and how

Curated summary. The raw material is in `prior-art-nix-raw.md` and
`prior-art-other-distros-raw.md` (written by research subagents, with their own
VERIFIED/UNVERIFIED marks). In this file:

- **[checked]** = I read the primary source myself (code, docs, or built/ran it);
- **[reported]** = taken from a subagent's report or the project's own claims, not re-checked;
- nothing here was *run* by me except my own prototype. "Boots enforcing" for another
  project always means "its authors say so / its tests assert it".

State as of 2026-12-06. This area moved a lot in autumn 2026; SENix is one of at least
five active attempts.

## The approaches, by where the labels live

| | Project | Where labels live | Policy | Confinement you get | Status |
|---|---|---|---|---|---|
| A | **Naxdy/SENix** [checked] | In RAM, in a bespoke FUSE filesystem (`metafs`) mounted over `/nix/store`; synthetic per-path inodes | refpolicy transcribed into Nix module options by a tool; NixOS changes hand-written per module (~1.9k lines) | whatever has been ported | default permissive, with an enforcing test for a small system (`tests/selinux-enforce`); whole store relabelled every boot; needs a kernel patch until 7.4; not yet benchmarked |
| B | **alisonjenkins/nix-selinux** [checked: design doc, policy] | Real xattrs on the store, set from outside Nix; marker xattr per store path | monolithic refpolicy + 504-line `nixos.te`; exact rules appended to `file_contexts` | generic types by regex; privileged types by exact path; FHS lookup for a package list (systemd, dbus); everything else in an **unconfined `initrc_t`**, confinement opt-in | "prototype, proven in VM tests only"; claims enforcing with zero denials |
| B' | Yunor743/security.nix [reported] | vendored copy of B | same | same + desktop bits | claims a real Hyprland desktop enforcing |
| C | **sjcobb2022/senix** [reported] | Metadata-only EROFS image per store path, overlaid on the real store (overlayfs `metacopy`) | nixpkgs refpolicy `.pp` via `semodule` at activation | per-path `file_contexts.subs` mapping to FHS | permissive; "not reactive to change"; needs patched erofs-utils and IFD |
| D | **nixpkgs `nixosTests.selinux`** (master, 2026-11-30) [checked] | Nowhere: empty `file_contexts`, store `unlabeled_t` | 83-line custom policy | only what a unit pins with `SELinuxContext=` | enforcing in the test; a mechanism smoke test |
| D' | sporyon/dotnix-core, andyl-technologies/aos [reported] | Nowhere; refpolicy patched to tolerate an unlabelled store; systemd patched to a static label | refpolicy + CIL | one or a few services | permissive / test-only |
| E | Welrand/dotfiles [reported] | Real xattrs, manual `restorecon` | refpolicy with `.fc` files rewritten by string substitution (`/usr/bin/` -> `/nix/store/[^/]+/(bin\|sbin)/`) | whatever matches | permissive; forgeable patterns; wrappers by hand |
| F | nixpkgs PR #396177, ExpidusOS [reported] | Nowhere | `semodule -i` at activation | none | stale |
| G | Nix installers on Fedora/RHEL (Determinate, nix-community, upstream) [reported] | Real xattrs, eight regex rules, `restorecon` once at install | tiny `nix.pp` on the host policy | none for Nix content; aim is only "Nix works on an SELinux host" | shipping; known: new paths stay `default_t`, optimiser links get reset |
| H | GNU Guix `guix-daemon.cil` [reported] | One type for the whole store + a confined daemon | CIL module on the host policy | daemon only | foreign distros only; manual documents the regex-forgery weakness |
| **P** | **this module** (repository root; written 2026-12-07 as `prototype/`) | Real xattrs; build-time manifest of exact paths for the system closure; everything else one default type inherited at creation | **Fedora's policy unmodified** (refpolicy also builds) + a small add-on module (counts in `02-design.md` §1) | **most of what Fedora confines, without per-package work** (FHS lookup for the *whole* closure + equivalences from the module system); known misses listed in `02-design.md` §8 | enforcing in VM tests, GNOME, podman and on real (cloud) machines; see `03-roadmap.md` |

## What each approach gets right, and what it costs

**A. FUSE overlay with in-memory labels (SENix).** The only design that makes the
hard-link problem disappear entirely, and it never writes to the store. The price: a
userspace filesystem in the path of every `open()` of every program (passthrough helps
I/O, not metadata), a full relabel on every boot, a kernel patch, no inotify on the store,
and a new piece of critical-path code to maintain. The policy is transcribed from
refpolicy by a tool; the NixOS adaptations are written by hand per module.

**B. Exact paths on the real store (nix-selinux).** This is the right mechanical
foundation, and this research arrived at the same core before reading it (log §4 predates
§7): xattrs from outside Nix, privileged
types only on exact hashed paths (which defeats the RFC 41 forgery objection), initrd
labelling, markers for incremental work. Where the two differ is the default: in
nix-selinux only programs of listed packages get upstream types, and `login`, `sshd` and
everything else run in an `initrc_t` that is made unconfined and exempt from
user/role-change constraints. (This prototype also runs NixOS' unit scripts in
`initrc_t`, but the daemons they start transition to their own domains.) Its policy file is 504 hand-written lines, many
of them "behaviour of systemd releases newer than the [reference] policy". Its exact rules
are compiled into the policy's `file_contexts`, so the policy is rebuilt for any package
change. Hard links are handled reactively (a path unit watching every special file).

**C. EROFS metadata overlay.** Elegant for image-based systems: labels are a property of
the image, not of inodes, so hard links stop mattering and nothing is relabelled at run
time. For a mutable store it fights Nix: paths built later are not in any image, and
changing the lower layer under a mounted overlay is unsupported.

**D. Unlabelled store.** Smallest possible enforcing system; proves the kernel and systemd
plumbing. It cannot reuse upstream policy at all, because upstream policy is written
almost entirely in terms of file types.

**E. Rewrite the `.fc` regexes.** Simple and automatic, but (i) forgeable: any store path
containing `bin/passwd` becomes `passwd_exec_t`; (ii) it flattens upstream's precedence
(literal specs become regexes, thousands of regexes land in one lookup node), see
`00-research-log.md` §3; (iii) covers only FHS-shaped paths.

**G/H. Foreign-distro installers and Guix.** Not attempts at a confined system; useful as
evidence of the failure modes (labels go stale with every new path; optimiser links).

## Lessons that shaped the proposal

| Lesson | Source | Consequence in the proposal |
|---|---|---|
| Nix will not carry labels in NARs, and builders cannot touch xattrs | Nix source [checked]; RFC 41, nix#2670 [reported] | label from outside Nix; ask nothing of Nix except (optionally) one optimiser fix |
| Pattern-assigned entrypoint labels can be forged by anyone who can build a store path | RFC 41 [reported]; Guix manual [reported] | privileged types only via a build-time manifest of exact paths in the admin's closure; verified by a test that a fake `…/bin/sshd` stays `bin_t` |
| Files created before policy load are unlabelled; the kernel accepts any label before the first load | Ignition, MicroOS [reported]; kernel behaviour observed here [checked] | label from the initrd with plain `setxattr`; no `mac_admin` needed |
| systemd relabels `/run` after loading policy but does not cross mounts; `relabel-extra.d` exists for the rest | systemd source [checked] | used for mounts activation makes under `/run` |
| The policy checksum / rule revision should gate relabelling | rpm-ostree [reported]; nix-selinux markers [checked] | not needed here: special labels are few enough to verify every time (8k `lgetxattr`, ~30 ms natively) and the top-level label doubles as the "done" marker |
| OSTree avoids the hard-link problem by hashing the label into the object ID; composefs by keeping labels in a metadata image | OSTree/composefs [reported] | proposal for Nix: do not hard-link files whose `security.selinux` differs; and for image-based NixOS: feed the manifest to the image writer |
| Fedora's policy is ported to other layouts mainly through path aliases | openSUSE MicroOS [reported] | the same idea, done per store path at build time instead of per prefix |
| refpolicy trails systemd; Fedora tracks it | my own measurement [checked]: 34 vs 6 denial rules under the same mechanism | Fedora's policy as the default upstream |
| SELinux userspace 3.12 adds `ro-store-root` and a config fallback directory | source at tag v3.12 [checked] | lets a declarative base policy coexist with `semanage`/`semodule -i` |
| Reviewers reject untested global switches | nixpkgs #396168 [reported] | everything behind one option, with a VM test asserting each claim |

## Upstream state worth knowing

- nixpkgs 26.11: full SELinux userspace 3.11, `security.lsm`, kernel with SELinux built in,
  flags on systemd/linux-pam/openssh/coreutils; **no module** [checked].
- nixpkgs master: `secilc` and a minimal `nixosTests.selinux` merged 2026-11-30 [checked];
  module PR #396177 open and stale; global `selinuxSupport` PR #396168 blocked on "show
  something working first" [reported].
- NixOS RFC 41 (2019) closed in favour of an installer-only fix; no other RFC [reported].
- Nix, Lix, Determinate Nix: identical behaviour on the three points that matter
  (`ignored-acls`, xattr syscalls denied in the sandbox, `post-build-hook` not run for
  substituted paths) [reported; first two also checked in Nix 2.35.6].
