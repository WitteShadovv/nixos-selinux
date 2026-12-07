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

  # rootFs: "ext4", "xfs" (one file system), "btrfs" (subvolumes / and /nix),
  # "split" (ext4 / and a separate ext4 /nix partition), "zfs" (datasets / and
  # /nix, xattr=sa), "tmpfs" (root on tmpfs, only /nix on disk: impermanence).
  disko.devices =
    let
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
      };
      fs = format: mountpoint: {
        type = "filesystem";
        inherit format mountpoint;
      };
    in
    {
      disk.main = {
        device = "/dev/sda";
        type = "disk";
        content = {
          type = "gpt";
          partitions =
            partitions
            // {
              "ext4" = {
                root = {
                  size = "100%";
                  content = fs "ext4" "/";
                };
              };
              "xfs" = {
                root = {
                  size = "100%";
                  content = fs "xfs" "/";
                };
              };
              "btrfs" = {
                root = {
                  size = "100%";
                  content = {
                    type = "btrfs";
                    extraArgs = [ "-f" ];
                    subvolumes = {
                      "/root".mountpoint = "/";
                      "/nix" = {
                        mountpoint = "/nix";
                        mountOptions = [ "noatime" ];
                      };
                    };
                  };
                };
              };
              "split" = {
                root = {
                  size = "8G";
                  content = fs "ext4" "/";
                };
                nix = {
                  size = "100%";
                  content = fs "ext4" "/nix";
                };
              };
              "zfs" = {
                zfs = {
                  size = "100%";
                  content = {
                    type = "zfs";
                    pool = "rpool";
                  };
                };
              };
              "tmpfs" = {
                nix = {
                  size = "100%";
                  content = fs "ext4" "/nix";
                };
              };
            }
            .${rootFs};
        };
      };
    }
    // lib.optionalAttrs (rootFs == "zfs") {
      zpool.rpool = {
        type = "zpool";
        rootFsOptions = {
          # SELinux labels are xattrs; "sa" keeps them in the dnode
          xattr = "sa";
          acltype = "posixacl";
          compression = "lz4";
          mountpoint = "none";
        };
        datasets = {
          root = {
            type = "zfs_fs";
            mountpoint = "/";
            options.mountpoint = "legacy";
          };
          nix = {
            type = "zfs_fs";
            mountpoint = "/nix";
            options.mountpoint = "legacy";
          };
        };
      };
    }
    // lib.optionalAttrs (rootFs == "tmpfs") {
      nodev."/" = {
        fsType = "tmpfs";
        mountOptions = [
          "size=1G"
          "mode=755"
        ];
      };
    };

  networking.hostId = lib.mkIf (rootFs == "zfs") "8425e349";
  boot.supportedFilesystems = lib.optional (rootFs == "zfs") "zfs";

  # Impermanence: nothing below / survives a reboot. Keep what must (the
  # host keys, NixOS' uid map, the journal) under /nix/persist.
  services.openssh.hostKeys = lib.mkIf (rootFs == "tmpfs") [
    {
      path = "/nix/persist/ssh/ssh_host_ed25519_key";
      type = "ed25519";
    }
  ];
  fileSystems = lib.mkIf (rootFs == "tmpfs") {
    "/var/lib/nixos" = {
      device = "/nix/persist/var/lib/nixos";
      fsType = "none";
      options = [ "bind" ];
      depends = [ "/nix" ];
      neededForBoot = true;
    };
    "/var/log" = {
      device = "/nix/persist/var/log";
      fsType = "none";
      options = [ "bind" ];
      depends = [ "/nix" ];
    };
  };
  # Persisted state stands in for paths the policy knows: label it as those.
  # (Without this, ssh-keygen in ssh_keygen_t may not write to default_t
  # /nix/persist/ssh, and the one-off pass over /nix labels the bind-mounted
  # log and uid map default_t again.) An impermanence module would do this
  # for every path it persists.
  security.selinux.pathAliases = lib.mkIf (rootFs == "tmpfs") {
    "/nix/persist/ssh" = "/etc/ssh";
    "/nix/persist/var/log" = "/var/log";
    "/nix/persist/var/lib/nixos" = "/var/lib/nixos";
  };
  systemd.tmpfiles.rules = lib.optionals (rootFs == "tmpfs") [
    "d /nix/persist/ssh 0700 root root -"
  ];
  boot.initrd.systemd.tmpfiles.settings = lib.mkIf (rootFs == "tmpfs") {
    "10-persist" = {
      "/sysroot/nix/persist/var/lib/nixos".d.mode = "0755";
      "/sysroot/nix/persist/var/log".d.mode = "0755";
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
  assertions = [
    {
      assertion = sshKeys != [ ];
      message = "No SSH key for the server: put your public key in prototype/hetzner-key.pub (git-ignored) and use a path: flake reference (--flake path:$PWD#...) so that Nix sees the untracked file.";
    }
  ];
  users.users.root.openssh.authorizedKeys.keys = sshKeys;
  users.mutableUsers = false;
  # Users as in the test system, but without passwords: both log in with the SSH
  # key; alice may use sudo without a password, bob is the confined user.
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
