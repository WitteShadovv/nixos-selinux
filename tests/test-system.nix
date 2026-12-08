# The system used for experiments: small, but with the things that make SELinux
# interesting (sshd, a normal user, sudo, a couple of typical daemons).
{ lib, modulesPath, ... }:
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

  networking.hostName = "selinux-test";
  networking.useDHCP = lib.mkDefault true;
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
