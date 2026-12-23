# A real (cloud) machine: x86 with BIOS boot and virtio disks, installed with nixos-anywhere.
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
  boot = {

    loader.grub = {
      enable = true;
      efiSupport = true;
      efiInstallAsRemovable = true;
      # disko adds the device of the BIOS boot partition
    };
    initrd.availableKernelModules = [
      "virtio_pci"
      "virtio_scsi"
      "sd_mod"
      "sr_mod"
    ];
    supportedFilesystems = lib.optional (rootFs == "zfs") "zfs";
    initrd.systemd.tmpfiles.settings = lib.mkIf (rootFs == "tmpfs") {
      "10-persist" = {
        "/sysroot/nix/persist/var/lib/nixos".d.mode = "0755";
        "/sysroot/nix/persist/var/log".d.mode = "0755";
      };
    };
  };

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
  networking = {

    hostId = lib.mkIf (rootFs == "zfs") "8425e349";

    hostName = "selinux-cloud";
    useDHCP = true;
    firewall.allowedTCPPorts = [
      22
      80
    ];
  };
  services = {

    # Impermanence: nothing below / survives a reboot. Keep what must (the
    # host keys, NixOS' uid map, the journal) under /nix/persist.
    openssh.hostKeys = lib.mkIf (rootFs == "tmpfs") [
      {
        path = "/nix/persist/ssh/ssh_host_ed25519_key";
        type = "ed25519";
      }
    ];

    openssh = {
      enable = true;
      settings = {
        PasswordAuthentication = false;
        KbdInteractiveAuthentication = false;
        PermitRootLogin = "prohibit-password";
      };
    };

    chrony.enable = true;
    nginx.enable = true;
    nginx.virtualHosts.localhost = {
      default = true;
      locations."/".return = "200 'hello from nginx\n'";
    };
    cron.enable = true;
  };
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
  systemd.tmpfiles.rules = lib.optionals (rootFs == "tmpfs") [
    "d /nix/persist/ssh 0700 root root -"
  ];
  assertions = [
    {
      assertion = sshKeys != [ ];
      message = "No SSH key for the server: put your public key in prototype/ssh-key.pub (git-ignored) and use a path: flake reference (--flake path:$PWD#...) so that Nix sees the untracked file.";
    }
  ];
  users = {
    users = {
      root.openssh.authorizedKeys.keys = sshKeys;
      # Users as in the test system, but without passwords: both log in with the SSH
      # key; alice may use sudo without a password, bob is the confined user.
      alice = {
        isNormalUser = true;
        extraGroups = [ "wheel" ];
        openssh.authorizedKeys.keys = sshKeys;
      };
      bob = {
        isNormalUser = true;
        uid = 1001;
        openssh.authorizedKeys.keys = sshKeys;
      };
    };
    mutableUsers = false;
  };
  security = {
    sudo.wheelNeedsPassword = false;
    auditd.enable = true;
    audit.enable = true;
  };

  documentation.enable = false;
  system.stateVersion = "26.11";
}
