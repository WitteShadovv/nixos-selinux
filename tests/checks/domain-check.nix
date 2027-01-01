# The build-time domain check fails the build when a service would
# run outside the domain upstream has for it. libvirt-guests is one
# the check reports and the module accepts (Fedora runs that script
# unconfined as well); without that exception the build must fail.
# With checks.domains = "warn" the same system builds, and its activation
# prints the report it links (once a loop: the report depends on the
# labels, which depend on what the activation script refers to).
# It lists what runs unconfined anyway (libvirt-guests) in domains/unconfined.
# It also stands on the types kept in the store: if Fedora
# renames an attribute, or a type the module relies on leaves it,
# every program would fold into bin_t and every daemon would run
# unconfined. tools/keep-types.sh must fail then, naming what is gone.
{
  lib,
  pkgs,
  system,
  minimal,
  bareCommands,
  generatedShell,
}:
let
  policy = (minimal system).config.security.selinux.policy.package;
  strict = (minimal system).extendModules {
    modules = [
      {
        virtualisation.libvirtd.enable = true;
        security.selinux.checks.ignoreUnits = lib.mkForce [ ];
      }
    ];
  };
  failed = pkgs.testers.testBuildFailure strict.config.security.selinux.domainReport;
  warned =
    (strict.extendModules {
      modules = [ { security.selinux.checks.domains = "warn"; } ];
    }).config.system.build.toplevel;
in
pkgs.runCommand "selinux-domain-check" { nativeBuildInputs = [ pkgs.setools ]; } ''
  # (CI builds this check: it stands for bare-commands and
  # generated-shell as well)
  test -e ${bareCommands}
  test -e ${generatedShell}
  p=$(echo ${policy}/etc/selinux/targeted/policy/policy.*)
  keep() { bash ${../../tools/keep-types.sh} "$p" kept --generic-attr base_ro_file_type "$@"; }
  anchors="--anchor init_exec_t --anchor sshd_exec_t --anchor shell_exec_t --anchor systemd_unit_file_t"
  # the attributes and anchors the module uses: fine
  keep --attr entry_type --attr systemd_unit_file_type $anchors
  grep -qx sshd_exec_t kept
  # an attribute the policy no longer has
  if keep --attr entry_type --attr systemd_unit_file_type --attr no_such_attribute $anchors 2> err; then
    echo "keep-types accepted an attribute the policy does not have" >&2
    exit 1
  fi
  cat err
  grep -q "no_such_attribute.*renamed" err
  # an anchor type the attributes no longer give (here: no entry_type)
  if keep --attr systemd_unit_file_type $anchors 2> err; then
    echo "keep-types accepted a result without init_exec_t" >&2
    exit 1
  fi
  cat err
  grep -q "init_exec_t.*renamed" err
  # --drop: Munin's unconfined plugins, and a type that is gone
  munin=unconfined_munin_plugin_exec_t
  keep --attr entry_type --attr systemd_unit_file_type $anchors
  grep -qx $munin kept
  keep --attr entry_type --attr systemd_unit_file_type $anchors --drop $munin
  if grep -x $munin kept; then exit 1; fi
  if keep --attr entry_type --attr systemd_unit_file_type --drop no_such_exec_t 2> err; then
    echo "keep-types accepted a type to drop that the policy does not have" >&2
    exit 1
  fi
  cat err
  grep -q "no_such_exec_t.*renamed" err
  grep -Eq '^(UNCONFINED|DENIED) libvirt-guests.service' ${failed}/testBuildFailure.log
  grep -q 'checks.ignoreUnits' ${failed}/testBuildFailure.log
  grep -Eq '^(UNCONFINED|DENIED) libvirt-guests.service' ${warned}/selinux/domains/problems
  # the switch prints them: the activation's warnings script, run
  # with no PATH (the activation script's own has no sed, once a
  # bare sed there failed every switch), against the system
  w=$(grep -o '/nix/store/[a-z0-9]*-selinux-activation-warnings' ${warned}/activate | head -n1)
  test -n "$w"
  env -i "$w" ${warned} 2> warnings
  cat warnings
  grep -q 'would not run as the upstream policy intends' warnings
  grep -Eq '^  (UNCONFINED|DENIED) libvirt-guests.service' warnings
  if grep -q 'command not found' warnings; then exit 1; fi
  # what runs unconfined anyway, as information
  grep -Pq '^libvirt-guests.service\tunconfined_service_t\t' ${warned}/selinux/domains/unconfined
  touch $out
''
