# linux-pam with SELinux, as nixpkgs builds it.
#
# nixpkgs' selinux-lockdir.patch does not apply to linux-pam 1.7.4, so every
# system with this module failed to build (issue #163, NixOS/nixpkgs#607748).
# 1.7.4 has /run/sepermit as pam_sepermit's lock directory already. What is
# left of the patch is that the build must not create it. Only the file that
# fails is replaced, known by its hash: nixpkgs' own fix takes over by itself.
{ lib, linux-pam }:
let
  pam = linux-pam.override { withSelinux = true; };
  brokenPatch = "8de26cf862dd2749817701cfc67133d01459cf5fef44a07815fef4aed8f53cc7"; # pragma: allowlist secret
  # (an overlay may have set them to null)
  patches = if lib.isList (pam.patches or null) then pam.patches else [ ];
  fails = patch: builtins.isPath patch && builtins.hashFile "sha256" patch == brokenPatch;
in
if lib.versionAtLeast pam.version "1.7.4" && lib.any fails patches then
  pam.overrideAttrs (old: {
    patches = map (patch: if fails patch then ./no-lockdir-1.7.4.patch else patch) old.patches;
  })
else
  pam
