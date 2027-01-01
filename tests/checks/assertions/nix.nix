# Nix' builds: their sandbox, hooks and directories, and system.autoUpgrade.
{
  lib,
  pkgs,
  system,
  minimal,
  trips,
}:
let
  noNewPrivs = trips "needs nix.settings.allow-new-privileges = false";
  seccomp = trips "needs nix.settings.filter-syscalls";
in
# Builds keep no_new_privs and the seccomp filter, set through
# nix.settings or nix.extraOptions (its lines come later and win).
assert !(noNewPrivs { }) && !(seccomp { });
assert noNewPrivs { nix.settings.allow-new-privileges = true; };
assert noNewPrivs { nix.extraOptions = "allow-new-privileges = true"; };
assert
  !(noNewPrivs {
    nix.settings.allow-new-privileges = true;
    nix.extraOptions = "allow-new-privileges = false # builds";
  });
assert
  !(noNewPrivs {
    nix.settings.allow-new-privileges = true;
    security.selinux.nixBuildDomain = false;
  });
assert seccomp { nix.settings.filter-syscalls = false; };
assert seccomp { nix.extraOptions = "max-jobs = 2\nfilter-syscalls = false\n"; };
assert !(seccomp { nix.extraOptions = "# filter-syscalls = false"; });
# nixBuildDomain: a hook given as a path outside the store is named
# (it would run confined, or not at all), one in the store is not;
# a build-dir of its own is created and labelled by tmpfiles.
assert
  let
    with' = extra: ((minimal system).extendModules { modules = [ extra ]; }).config;
    hookWarnings = extra: lib.filter (lib.hasInfix "nixBuildDomain") (with' extra).warnings;
    etcHook = "/etc/nix/hook.sh";
  in
  map (lib.hasInfix etcHook) (hookWarnings {
    nix.settings.post-build-hook = etcHook;
  }) == [ true ]
  && hookWarnings { nix.settings.post-build-hook = pkgs.writeShellScript "hook" "true"; } == [ ]
  &&
    hookWarnings {
      nix.settings.post-build-hook = etcHook;
      security.selinux.nixBuildDomain = false;
    } == [ ]
  &&
    lib.elem "z /var/tmp/nix-builds - - - -"
      (with' { nix.settings.build-dir = "/var/tmp/nix-builds"; }).systemd.tmpfiles.rules;
# The builds of system.autoUpgrade go through the Nix daemon (in the
# unit's own domain some programs may not write their output), unless
# the configuration says otherwise. Without autoUpgrade no unit appears.
assert
  let
    services = extra: ((minimal system).extendModules { modules = [ extra ]; }).config.systemd.services;
    remote = extra: (services extra).nixos-upgrade.environment.NIX_REMOTE;
    autoUpgrade.enable = true;
  in
  remote { system = { inherit autoUpgrade; }; } == "daemon"
  &&
    remote {
      system = { inherit autoUpgrade; };
      systemd.services.nixos-upgrade.environment.NIX_REMOTE = "local";
    } == "local"
  && !(services { }) ? nixos-upgrade
  # no daemon, so root's nix has to open the store itself
  && !(services {
    system = { inherit autoUpgrade; };
    nix.daemon.enable = false;
  }).nixos-upgrade.environment
    ? NIX_REMOTE;
# nixBuildDomain and sandbox paths: one outside the store is named
# (builds may not be able to use it), but not /run/binfmt and the
# store paths of boot.binfmt.emulatedSystems, the compiler cache of
# programs.ccache (labelled for builds), nor one the configuration
# labels itself.
assert
  let
    with' = extra: ((minimal system).extendModules { modules = [ extra ]; }).config;
    sandboxWarnings =
      extra: lib.filter (lib.hasInfix "a sandbox path in nix.settings") (with' extra).warnings;
    sccache = "/var/cache/sccache";
  in
  map (lib.hasInfix sccache) (sandboxWarnings {
    nix.settings.extra-sandbox-paths = [ "${sccache}?" ];
  }) == [ true ]
  &&
    sandboxWarnings {
      programs.ccache.enable = true;
      nix.settings.extra-sandbox-paths = [
        "/var/cache/ccache"
        "/bin/sh=${pkgs.bash}/bin/sh"
      ];
      boot.binfmt.emulatedSystems = [
        (if system == "x86_64-linux" then "aarch64-linux" else "x86_64-linux")
      ];
    } == [ ]
  &&
    sandboxWarnings {
      nix.settings.extra-sandbox-paths = [ sccache ];
      security.selinux.policy.extraFileContexts = "${sccache}(/.*)? gen_context(system_u:object_r:nix_store_t,s0)";
    } == [ ]
  &&
    sandboxWarnings {
      nix.settings.extra-sandbox-paths = [ sccache ];
      security.selinux.nixBuildDomain = false;
    } == [ ]
  &&
    lib.elem "z /var/cache/ccache - - - -"
      (with' {
        programs.ccache.enable = true;
        nix.settings.extra-sandbox-paths = [ "/var/cache/ccache" ];
      }).systemd.tmpfiles.rules
  # an entry for another path does not count, and "target=source"
  # splits at the first "=" (the source here is outside the store)
  &&
    map (lib.hasInfix sccache) (sandboxWarnings {
      nix.settings.extra-sandbox-paths = [
        "/x=${sccache}=${pkgs.bash}"
        sccache
      ];
      security.selinux.policy.extraFileContexts = "${sccache}-old(/.*)? gen_context(system_u:object_r:nix_store_t,s0)";
    }) == [
      true
      true
    ];
true
