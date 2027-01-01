# May those services use the directories and files that they have on
# NixOS (tests/service-access.py)?
{ pkgs, serviceMatrix }:
let
  inherit (serviceMatrix) config;
in
pkgs.runCommand "selinux-service-access" { nativeBuildInputs = [ pkgs.python3 ]; } ''
  policy=${config.security.selinux.policy.package}/etc/selinux/targeted
  TOOLS=${../../tools} PYTHONPATH=${pkgs.setools}/${pkgs.python3.sitePackages} \
  python3 ${../service-access.py} \
    ${config.security.selinux.domainReport}/report.json \
    ${config.system.build.etc}/etc $(echo $policy/policy/policy.*) \
    $policy/contexts/files/file_contexts ${pkgs.libselinux.out}/lib/libselinux.so.1 \
    ${../service-access-known.txt} > found || { cat found >&2; exit 1; }
  touch $out
''
