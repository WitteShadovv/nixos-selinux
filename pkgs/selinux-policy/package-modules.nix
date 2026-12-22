# Fedora's per-package policy modules (security.selinux.policy.packageModules):
# module name -> the directory with its .te (and .if, .fc). Data only: nothing
# treats one of them differently. The flake's inputs (../../flake.nix) say
# which, but the build fetches them, not the evaluation. As inputs, every
# machine's first evaluation would fetch them, with or without a cache: 12 MB,
# and three of them with a git that a new NixOS does not have.
{
  lib,
  fetchFromGitHub,
  fetchgit,
  ...
}:
let
  source =
    input:
    let
      inherit ((lib.importJSON ../../flake.lock).nodes.${input}) locked;
    in
    if locked.type == "github" then
      fetchFromGitHub {
        inherit (locked) owner repo rev;
        hash = locked.narHash;
      }
    else
      fetchgit {
        name = "source";
        inherit (locked) url rev;
        hash = locked.narHash;
      };
in
{
  mysql = source "mysql-selinux";
  usbguard = source "usbguard-selinux";
  flatpak = "${source "flatpak"}/selinux";
  cockpit = "${source "cockpit"}/selinux";
  fail2ban = source "fedora-fail2ban";
  frr = source "fedora-frr";
  grafana = source "fedora-grafana";
}
