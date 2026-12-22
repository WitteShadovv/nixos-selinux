# The system used for experiments: small, but with the things that make SELinux
# interesting (sshd, a normal user, sudo, a couple of typical daemons).
{
  lib,
  modulesPath,
  pkgs,
  ...
}:
{
  imports = [
    "${modulesPath}/profiles/minimal.nix"
    "${modulesPath}/profiles/qemu-guest.nix"
  ];

  boot.loader.grub.enable = false;
  boot.loader.systemd-boot.enable = false;
  fileSystems."/" = lib.mkDefault {
    device = "/dev/disk/by-label/nixos";
    fsType = "ext4";
  };

  networking = {
    hostName = "selinux-test";
    useDHCP = lib.mkDefault true;
    # a VPN as commercial ones hand it out (tests/lab.py starts it)
    wg-quick.interfaces.wglab = {
      autostart = false;
      address = [ "198.51.100.2/32" ];
      dns = [ "192.0.2.53" ];
      privateKeyFile = "/root/wg-lab.key";
    };
  };
  # What the pre-switch sees of a system built without this module (tests/lab.py)
  environment.etc.selinux-lab-no-module.source = pkgs.writeShellScriptBin "switch-to-configuration" "exit 0";
  services = {

    openssh.enable = true;
    openssh.settings.PermitRootLogin = "yes";

    chrony.enable = true;
    nginx.enable = true;
    nginx.virtualHosts.localhost = {
      default = true;
      locations."/".return = "200 'hello from nginx\n'";
    };
    cron.enable = true;
  };
  users = {
    users = {

      root.initialPassword = "root";
      alice = {
        isNormalUser = true;
        initialPassword = "alice";
        extraGroups = [ "wheel" ];
      };

      # A confined user (SELinux user_u) to check that the store works for one.
      bob = {
        isNormalUser = true;
        uid = 1001;
        initialPassword = "bob";
      };

      # A confined administrator (SELinux staff_u): sudo changes the role.
      carol = {
        isNormalUser = true;
        uid = 1002;
        initialPassword = "carol";
        extraGroups = [ "wheel" ];
      };
    };
  };

  documentation.enable = false;
  system.stateVersion = "26.11";
}
