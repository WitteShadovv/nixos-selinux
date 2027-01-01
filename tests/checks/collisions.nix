# A package that ships a program named passwd gets shadow's passwd_exec_t
# by its name; the labels' collisions.tsv must name it next to shadow.
# A file system's mount helper (mount_exec_t from any package, as on
# Fedora) is listed but expected.
{
  pkgs,
  system,
  minimal,
}:
let
  fake = pkgs.writeShellScriptBin "passwd" "echo not the real passwd";
  helper = pkgs.writeShellScriptBin "mount.fakefs" "echo a mount helper";
  labels =
    ((minimal system).extendModules {
      modules = [
        {
          environment.systemPackages = [
            fake
            helper
          ];
        }
      ];
    }).config.security.selinux.labels;
in
pkgs.runCommand "selinux-collisions" { } ''
  cat ${labels}/collisions.tsv
  grep -P '^passwd_exec_t\tpasswd\tCOLLISION\t${fake}/bin/passwd$' ${labels}/collisions.tsv
  grep -P '^passwd_exec_t\tshadow\tCOLLISION\t/nix/store/[^\t]*/bin/passwd$' ${labels}/collisions.tsv
  grep -P '^mount_exec_t\tmount.fakefs\tCOLLISION\t${helper}/bin/mount.fakefs$' ${labels}/collisions.tsv
  # the build and the switch name only collisions that are not
  # expected: here the second passwd and the real one, nothing else
  cat ${labels}/unexpected-collisions.tsv
  [ "$(cut -f1,2 ${labels}/unexpected-collisions.tsv | sort -u)" = "$(printf 'passwd_exec_t\tpasswd\npasswd_exec_t\tshadow')" ]
  touch $out
''
