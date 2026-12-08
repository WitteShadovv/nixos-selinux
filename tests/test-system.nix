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

  services.openssh.enable = true;
  services.openssh.settings.PermitRootLogin = "yes";

  users.users.root.initialPassword = "root";
  users.users.alice = {
    isNormalUser = true;
    initialPassword = "alice";
    extraGroups = [ "wheel" ];
  };

  # A confined user (SELinux user_u) to check that the store works for one.
  users.users.bob = {
    isNormalUser = true;
    uid = 1001;
    initialPassword = "bob";
  };

  services.chrony.enable = true;
  services.nginx.enable = true;
  services.nginx.virtualHosts.localhost = {
    default = true;
    locations."/".return = "200 'hello from nginx\n'";
  };
  services.cron.enable = true;

  documentation.enable = false;
  system.stateVersion = "26.11";
}
