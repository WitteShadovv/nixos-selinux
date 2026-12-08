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
        { ... }:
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
          DESKTOP = ${if nodes.machine.services.desktopManager.gnome.enable then "True" else "False"}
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

  # A desktop: GNOME on Wayland with GDM, Fedora Workstation's default, plus
  # the things a desktop session pulls in (PipeWire, udisks, polkit, colord,
  # geoclue, power-profiles, fwupd, accounts-daemon via GNOME's module).
  # Logs in alice automatically, as nixpkgs' own GNOME test does.
  mkDesktop =
    mode:
    mkLab "fedora-desktop-${mode}" (
      { lib, pkgs, ... }:
      {
        security.selinux.mode = mode;
        services = {
          displayManager.gdm.enable = true;
          displayManager.autoLogin = {
            enable = true;
            user = "alice";
          };
          desktopManager.gnome.enable = true;
          udisks2.enable = lib.mkForce true;
        };
        xdg = {
          # minimal.nix switches these off; a desktop needs them
          autostart.enable = lib.mkForce true;
          icons.enable = lib.mkForce true;
          mime.enable = lib.mkForce true;
          sounds.enable = lib.mkForce true;
        };
        # GNOME's module enables NetworkManager; the test system uses dhcpcd
        networking.useDHCP = lib.mkForce false;
        # GNOME Shell evaluates JavaScript over D-Bus only in unsafe mode;
        # the lab uses that to see whether the shell has finished starting.
        systemd.user.services."org.gnome.Shell@".serviceConfig.ExecStart = [
          ""
          "${pkgs.gnome-shell}/bin/gnome-shell --unsafe-mode"
        ];
        virtualisation.memorySize = lib.mkForce 2048;
      }
    );
}
