# The VM tests, shared by the user flake (../flake.nix) and the research flake
# (../prototype/flake.nix). The machine boots from an ext4 image that holds the
# whole system closure, as an installed system would: labels cannot be set on the
# 9p-shared store of ordinary NixOS tests.
{
  pkgs,
  nixpkgs,
  module,
}:
rec {
  # An ext4 root file system holding the whole system closure, built without
  # a VM. This is the "ordinary install" layout: /nix/store on the root fs,
  # nothing labelled yet (labels are applied by the system itself on first
  # boot, which is the thing under test).
  mkRootImage =
    toplevel:
    pkgs.callPackage "${nixpkgs}/nixos/lib/make-ext4-fs.nix" {
      storePaths = [ toplevel ];
      volumeLabel = "nixos";
    };

  mkLab =
    name: extraConfig:
    pkgs.testers.runNixOSTest {
      name = "selinux-${name}";
      # no KVM here: generous, but a stuck run should not take an hour
      globalTimeout = 2700;
      nodes.machine =
        { lib, pkgs, ... }:
        {
          imports = [
            module
            ./test-system.nix
            ./lab-vm.nix
            extraConfig
          ];
        };
      testScript =
        { nodes, ... }:
        let
          image = mkRootImage nodes.machine.system.build.toplevel;
        in
        ''
          ROOT_IMAGE = "${image}"
          NEW_PATH_TYPE = "${
            if nodes.machine.security.selinux.store.trust == "system" then
              "nix_store_t"
            else
              nodes.machine.security.selinux.store.defaultType
          }"
          QEMU_IMG = "${pkgs.qemu_test}/bin/qemu-img"
          DISK_NAME = "${nodes.machine.virtualisation.diskImage}"
          ${builtins.readFile ./lab.py}
        '';
    };

  mkEnforcing =
    name: extraConfig:
    mkLab name (
      { pkgs, ... }:
      {
        imports = [ extraConfig ];
        security.selinux.mode = "enforcing";
        # A second generation in the same image, to test switch and rollback:
        # one more upstream-confined daemon, one more package, a policy change.
        specialisation.gen2.configuration = {
          services.postgresql.enable = true;
          environment.systemPackages = [ pkgs.hello ];
          security.selinux.booleans.httpd_can_network_connect = true;
        };
        # Same system, policy linked without dontaudit rules: shows what
        # enforcing mode denies silently.
        specialisation.nodontaudit.configuration = {
          security.selinux.policy.disableDontaudit = true;
        };
      }
    );
}
