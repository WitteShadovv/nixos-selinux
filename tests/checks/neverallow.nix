# The policy's neverallow rules (checkNeverallow): on the minimal
# system; on one with every rule a NixOS option adds (the services'
# extraRules, nnpTransitions = "all", store.trust = "everything",
# nixForConfinedLogins = true); and (x86_64) on the GNOME desktop. A
# policy build, no VM. A rule that the second system lacks stops the
# evaluation. And the check itself: a rule in an extra module that lets
# logins write shadow_t fails it.
{
  lib,
  pkgs,
  system,
  minimal,
  nixpkgs,
  moduleFunction,
  tests,
  stateLabels,
}:
let
  # A script that links a system's policy again with neverallow
  # checking on (its build does not check them: expand-check = 0, as on
  # Fedora). It fails when the rules that break one are not exactly
  # Fedora's own, listed in tests/neverallow-upstream.txt: whatever
  # module adds the rule (nixos, nixos_builds, nixos_sysctl_user, an
  # extra module), and also when a policy update breaks a new one.
  checkNeverallow =
    config:
    let
      inherit (config.security.selinux) policy;
    in
    pkgs.writeShellScript "check-neverallow" ''
      set -eu
      export PATH=${
        lib.makeBinPath (
          with pkgs;
          [
            coreutils
            gnugrep
            gnused
            gawk
            diffutils
            policycoreutils
            fakeroot
            libselinux.bin
            libsepol.bin
          ]
        )
      }:$PATH
      cd "$(mktemp -d)"
      mkdir -p root/var/lib root/etc
      cp -r ${policy.package}/var/lib/selinux root/var/lib/
      cp -r ${policy.package}/etc/selinux root/etc/
      chmod -R u+w root
      sed 's/^expand-check = 0$/expand-check = 1/' ${policy.package.semanageConf} > semanage.conf
      grep -qx 'expand-check = 1' semanage.conf
      # -v: every rule broken, and where the allow rules that break it are
      fakeroot semodule -g $PWD/semanage.conf -p $PWD/root -n -s targeted -v -B > out.txt 2>&1 || true
      echo "neverallow rules broken: $(grep -c 'neverallow check failed' out.txt)"
      # one line per allow rule and neverallow rule it breaks:
      # "module: (allow ...) breaks (neverallow ...)", the neverallow
      # rule's generated attribute names (base_typeattr_N) as *
      awk '
        /^neverallow check failed/ { getline; na = $0; sub(/^ +/, "", na); gsub(/[a-z0-9_]+_typeattr_[0-9]+/, "*", na); next }
        /^ *allow at / { m = $0; sub(/.*\/modules\/[0-9]+\//, "", m); sub(/\/.*/, "", m); getline; r = $0; sub(/^ +/, "", r); print m ": " r " breaks " na }
      ' out.txt | sort -u > broken
      grep -v '^#' ${../neverallow-upstream.txt} | sed '/^$/d' | sort -u > expected
      if ! diff -u expected broken; then
        echo "The rules that break a neverallow rule (+) are not the ones" >&2
        echo "tests/neverallow-upstream.txt expects (-)." >&2
        echo "A rule of this module's or of policy.extraModules must not break one." >&2
        echo "After a policy update: review the change, then update the list." >&2
        exit 1
      fi
    '';
  allRules = (minimal system).extendModules {
    modules = [
      {
        security = {
          acme = {
            acceptTerms = true;
            defaults.email = "hostmaster@example.org";
            certs."example.org".webroot = "/var/lib/acme/acme-challenge";
          };
          auditd.enable = true;
          selinux = {
            policy.nnpTransitions = "all";
            store.trust = "everything";
            nixForConfinedLogins = true;
          };
        };
        hardware.sensor.hddtemp = {
          enable = true;
          drives = [ "/dev/sda" ];
        };
        networking = {
          networkmanager.enable = true;
          resolvconf.enable = true;
          wg-quick.interfaces.wg0.configFile = "/etc/wg0.conf";
        };
        power.ups.enable = true;
        services = {
          avahi.enable = true;
          colord.enable = true;
          caddy.enable = true;
          dnsmasq.enable = true;
          openldap.enable = true;
          openntpd.enable = true;
          postfix.enable = true;
          prosody.enable = true;
          samba.enable = true;
          zabbixAgent = {
            enable = true;
            server = "127.0.0.1";
          };
        };
      }
    ];
  };
  # The rules that the module leaves out of `sys`, each block on one
  # line: those in policy.extraRules and in its own policy module that
  # depend on an option. It reads the module without the module
  # system, which drops them.
  leftOut =
    sys:
    let
      raw = moduleFunction {
        inherit (sys) config options pkgs;
        inherit (sys._module.args) utils;
        modulesPath = "${nixpkgs}/nixos/modules";
        lib = lib // {
          optionalString = on: rules: if on then rules else off rules;
        };
      };
      off = rules: "\n(off) ${oneLine rules}\n";
      # what `v`, a value for the module system, says about option `path`
      at =
        path: on: v:
        if v._type or "" == "if" then
          at path (on && v.condition) v.content
        else if v._type or "" == "merge" then
          lib.concatMapStrings (at path on) v.contents
        else if path != [ ] then
          lib.optionalString (v ? ${lib.head path}) (at (lib.tail path) on v.${lib.head path})
        else if on then
          v
        else
          off v;
    in
    lib.filter (lib.hasPrefix "(off) ") (
      lib.splitString "\n" (
        at [ "security" "selinux" "policy" "extraRules" ] true raw.config
        + ruleText raw.options.security.selinux.policy.package.default
      )
    );
  oneLine = lib.replaceStrings [ "\n" ] [ " " ];
  ruleText = package: package.extraModules.nixos.te.text;
  # (some rules are for store.trust = "system" only, the default)
  unchecked = lib.filter (
    rules:
    !lib.hasInfix (lib.removePrefix "(off) " rules) (
      oneLine (ruleText (minimal system).config.security.selinux.policy.package)
    )
  ) (leftOut allRules);
  bad = pkgs.writeTextDir "site_local.cil" ''
    (allow login_userdomain shadow_t (file (read write)))
  '';
  withBad =
    ((minimal system).extendModules {
      modules = [ { security.selinux.policy.extraModules = [ "${bad}/site_local.cil" ]; } ];
    }).config;
in
assert lib.any (lib.hasInfix "hddtemp_t") (leftOut (minimal system));
assert lib.assertMsg (unchecked == [ ]) (
  "checks.neverallow: turn on in allRules what these rules depend on:\n" + lib.concatLines unchecked
);
pkgs.runCommand "selinux-neverallow" { nativeBuildInputs = [ pkgs.setools ]; } ''
  # (CI builds this check: it stands for state-labels as well)
  test -e ${stateLabels}
  ${checkNeverallow (minimal system).config}
  ${checkNeverallow allRules.config}
  # (`prosodyctl shell` of an administrator)
  sesearch ${allRules.config.security.selinux.policy.package}/etc/selinux/targeted/policy/policy.* \
    -A -s sysadm_t -t prosody_t -c unix_stream_socket -p connectto | grep .
  ${lib.optionalString (system == "x86_64-linux")
    "${checkNeverallow (tests.mkDesktop "enforcing").nodes.machine}"
  }
  if ${checkNeverallow withBad} > bad.txt 2>&1; then
    cat bad.txt
    echo "the neverallow check missed a rule of site_local that breaks one" >&2
    exit 1
  fi
  grep -F '+site_local: (allow login_userdomain shadow_t (file (read write)))' bad.txt
  touch $out
''
