# A small server: SSH, nginx, one ordinary user. Nothing SELinux-specific.
{
  lib,
  pkgs,
  modulesPath,
  ...
}:
{
  imports = [ "${modulesPath}/profiles/qemu-guest.nix" ];

  boot.loader = {
    systemd-boot.enable = true;
    efi.canTouchEfiVariables = false;
  };

  disko.devices.disk.main = {
    device = "/dev/sda";
    type = "disk";
    content = {
      type = "gpt";
      partitions = {
        esp = {
          size = "512M";
          type = "EF00";
          content = {
            type = "filesystem";
            format = "vfat";
            mountpoint = "/boot";
            mountOptions = [ "umask=0077" ];
          };
        };
        root = {
          size = "100%";
          content = {
            type = "filesystem";
            format = "ext4";
            mountpoint = "/";
          };
        };
      };
    };
  };

  networking.hostName = "selinux-arm";
  services = {
    openssh = {
      enable = true;
      settings.PasswordAuthentication = false;
    };
    nginx = {
      enable = true;
      # a page from the store, served by nginx in httpd_t
      virtualHosts.localhost.root = pkgs.writeTextDir "index.html" "served under SELinux\n";
    };
  };
  users.users = {
    root.openssh.authorizedKeys.keys = lib.optionals (builtins.pathExists ./root-key.pub) (
      lib.filter (k: k != "") (lib.splitString "\n" (builtins.readFile ./root-key.pub))
    );
    alice = {
      isNormalUser = true;
      uid = 1001;
    };
  };
  system.stateVersion = "26.11";
}
