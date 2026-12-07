# A real (cloud) machine: Hetzner Cloud x86, installed with nixos-anywhere.
# Used to test what a VM with a prepared image cannot: a real boot loader and
# disk, enabling SELinux on an installation that has been running without it,
# and file systems other than ext4.
#
# Public IP: no passwords anywhere, root by SSH key only.
{
  lib,
  modulesPath,
  rootFs ? "ext4",
  sshKeys,
  ...
}:
{
  imports = [ "${modulesPath}/profiles/qemu-guest.nix" ];

  boot.loader.grub = {
    enable = true;
    efiSupport = true;
    efiInstallAsRemovable = true;
    # disko adds the device of the BIOS boot partition
  };
  boot.initrd.availableKernelModules = [
    "virtio_pci"
    "virtio_scsi"
    "sd_mod"
    "sr_mod"
  ];

  disko.devices.disk.main = {
    device = "/dev/sda";
    type = "disk";
    content = {
      type = "gpt";
      partitions = {
        bios = {
          size = "1M";
          type = "EF02";
        };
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
          content =
            if rootFs == "btrfs" then
              {
                type = "btrfs";
                extraArgs = [ "-f" ];
                subvolumes = {
                  "/root".mountpoint = "/";
                  "/nix" = {
                    mountpoint = "/nix";
                    mountOptions = [ "noatime" ];
                  };
                };
              }
            else
              {
                type = "filesystem";
                format = rootFs;
                mountpoint = "/";
              };
        };
      };
    };
  };

  networking.hostName = "selinux-hetzner";
  networking.useDHCP = true;
  networking.firewall.allowedTCPPorts = [
    22
    80
  ];

  services.openssh = {
    enable = true;
    settings = {
      PasswordAuthentication = false;
      KbdInteractiveAuthentication = false;
      PermitRootLogin = "prohibit-password";
    };
  };
  users.users.root.openssh.authorizedKeys.keys = sshKeys;
  users.mutableUsers = false;
  # Users as in the test system, but without passwords: alice reaches the
  # machine via `su`, bob (the confined user) likewise.
  users.users.alice = {
    isNormalUser = true;
    extraGroups = [ "wheel" ];
    openssh.authorizedKeys.keys = sshKeys;
  };
  users.users.bob = {
    isNormalUser = true;
    uid = 1001;
    openssh.authorizedKeys.keys = sshKeys;
  };
  security.sudo.wheelNeedsPassword = false;

  services.chrony.enable = true;
  services.nginx.enable = true;
  services.nginx.virtualHosts.localhost = {
    default = true;
    locations."/".return = "200 'hello from nginx\n'";
  };
  services.cron.enable = true;
  security.auditd.enable = true;
  security.audit.enable = true;

  documentation.enable = false;
  system.stateVersion = "26.11";
}
