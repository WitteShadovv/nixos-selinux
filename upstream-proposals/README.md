# Upstream proposals

Changes that would let this module drop a workaround once they land upstream.
Each is a draft: a patch plus the text for the pull request, issue or comment.
Nothing here is posted yet. The owner reviews and posts each one.

## Ready to post, smallest first

| # | Where | Draft | Removes here |
|---|---|---|---|
| 1 | nixpkgs | `nixpkgs/01-dbus-selinux.{patch,md}`: dbus `withSelinux` | the dbus `overrideAttrs` |
| 2 | nixpkgs | `nixpkgs/02-sudo-selinux.{patch,md}`: sudo `withSelinux` | the sudo `overrideAttrs` |
| 3 | Fedora selinux-policy | `fedora/02-lastlog-dir-read.{patch,md}`: lastlog dir read | the `login_pgm lastlog_t` rule |
| 4 | Fedora selinux-policy | `fedora/01-journalctl-log-client.{patch,md}`: journalctl as a log client | the `journalctl_t` rules |
| 5 | Fedora selinux-policy | `fedora/03-comment-issues-2680-3493.md`: a comment, no patch | nothing yet (the `staff_t` sandbox rules once Fedora fixes it) |
| 6 | nixpkgs | `nixpkgs/03-kernel-security-selinux.{patch,md}`: `SECURITY_SELINUX = yes` | the aarch64 `boot.kernelPatches` (no kernel build on aarch64) |

The kernel change is small but touches every kernel's config, so it goes last,
after the package flags have been reviewed.

## Not ready

- `nix-optimiser-respect-security-labels.md`: not compiled or tested, and its
  cost figures predate the two store tiers. Do not post as is.

## How the drafts are checked

- nixpkgs: the flake check `upstream-drafts` (`nixpkgs/check.nix`,
  `nixpkgs/eval.nix`) applies each patch on its own to the nixpkgs revision in
  flake.lock, then evaluates the changed packages with the flag on: the flag
  reaches the build (`-Dselinux=enabled`, `--with-selinux`, libselinux; the
  kernel options set and not optional, on x86_64 and aarch64), and with the
  flag off the derivation is the same as before (no rebuild). It does not
  build the packages: the module builds dbus and sudo with the same settings
  in CI, and boots an aarch64 kernel with `SECURITY_SELINUX` in its VM tests.
  CI's build list does not name it yet; run it with
  `nix build .#checks.x86_64-linux.upstream-drafts`. When flake.lock moves
  and a patch no longer applies, rebase the patch.
- Fedora: the patches apply to selinux-policy `rawhide`; the interfaces they
  use exist there. Not compiled with Fedora's build.

## Before posting a nixpkgs draft

1. Apply the patch to a branch from nixpkgs `master` (or `staging` for the
   kernel).
2. Build the package with the flag on, for example
   `nix-build -E 'with import ./. { }; dbus.override { withSelinux = true; }'`,
   and for the kernel `nix-build -A linux.configfile` on aarch64.
3. Tick the "Built on platform" and "Tested" boxes in the PR text only for
   what you ran.

The drafts use the nixpkgs PR template's "Things done" list and the
`withSelinux` name that `openssh` (#570124), `linux-pam` (#591351) and
`systemd` already use.
