# On a boot with SELinux off, the relabel after a service's setup script
# (relabelAfterSetup) does nothing and succeeds (setfiles would fail on
# a file system without xattrs).
# The build sandbox has no selinuxfs, so SELinux is off there.
{
  lib,
  pkgs,
  system,
  minimal,
}:
let
  inherit
    ((minimal system).extendModules {
      modules = [
        {
          systemd.services.probe = {
            script = "true";
            preStart = "mkdir -p /var/lib/probe/missing";
          };
        }
      ];
    })
    config
    ;
  unit = config.systemd.units."probe.service".unit;
in
pkgs.runCommand "selinux-relabel-paths-disabled" { } ''
  set -eu
  if ${lib.getBin pkgs.libselinux}/bin/selinuxenabled; then
    echo "SELinux is on in the build sandbox: nothing to check"
    touch $out
    exit 0
  fi
  setup=$(grep -o '/nix/store/[^ ]*-selinux-relabel-setup' ${unit}/probe.service | head -1)
  script=$(grep -o '/nix/store/[^ ]*-selinux-relabel-paths' "$setup" | head -1)
  out_=$($script /var/lib/probe/missing)
  echo "$out_"
  [ "$out_" = "selinux-relabel-paths: SELinux is disabled, not relabelling /var/lib/probe/missing" ]
  touch $out
''
