# The system `nix run github:WitteShadovv/nixos-selinux#demo-vm` boots: an
# enforcing SELinux system in a throwaway VM, with a few confined services
# and a confined administrator. Nothing on the host changes but its Nix
# store (the system and a disk image of it): the VM's disk is a temporary
# copy-on-write file, deleted when the VM stops.
#
# Not a configuration for a real machine: the passwords are public, and the
# VM settings below only make sense in QEMU.
#
# What it takes, on x86_64 or aarch64 Linux with Nix:
# - flakes: without them in your nix.conf, run
#     nix --extra-experimental-features 'nix-command flakes' run github:WitteShadovv/nixos-selinux#demo-vm
# - KVM (/dev/kvm) for a boot of a minute or two; without it, many minutes.
# - The SELinux builds of systemd, PAM, OpenSSH, sudo and D-Bus come from the
#   project's binary cache only if your Nix trusts it (README, "Use the binary
#   cache"): as a user who is not in trusted-users, Nix ignores the cache the
#   flake offers and builds them (half an hour or more).
# - A disk image of the whole system is built on your machine, about the size
#   of the system again in the store (a few GB), and the VM writes up to a few
#   GB more to $TMPDIR while it runs.
{
  lib,
  pkgs,
  modulesPath,
  ...
}:
{
  imports = [
    "${modulesPath}/virtualisation/qemu-vm.nix"
    "${modulesPath}/profiles/qemu-guest.nix"
  ];

  security.selinux.enable = true;
  # mode = "enforcing" is the default.

  # Confined services: they run in Fedora's domains (sshd_t, httpd_t,
  # postgresql_t).
  services = {
    openssh.enable = true;
    nginx = {
      enable = true;
      virtualHosts.localhost = {
        default = true;
        locations."/".return = "200 'hello from nginx, running in httpd_t\\n'";
      };
    };
    postgresql.enable = true;
    # log in on the console without typing a password
    getty.autologinUser = "admin";
  };

  # A confined administrator: logs in as staff_t, `sudo` moves to sysadm_t.
  security.selinux.logins.admin = "staff_u";
  users = {
    users.admin = {
      isNormalUser = true;
      uid = 1000;
      extraGroups = [ "wheel" ];
      initialPassword = "demo";
    };
    users.root.initialPassword = "demo";

    motd = ''

      nixos-selinux demo: SELinux is enforcing, with Fedora's targeted policy.
      You are logged in as "admin", a confined administrator (staff_u).
      The password of admin and root is "demo".

      Try:
        sestatus                          # enforcing, policy "targeted"
        id -Z                             # you: staff_u:staff_r:staff_t
        sudo id -Z                        # through sudo: sysadm_r:sysadm_t
        ps -eZ | grep -E 'sshd|nginx|postgres'   # each daemon in its own domain
        curl localhost                    # nginx answers
        sudo selinux-why                  # this boot's denials, and what fixes each
        sudo selinux-why --service nginx  # what nginx may do, and how to widen it

      Stop the VM: sudo poweroff (or Ctrl-a x). Its disk is thrown away.
    '';
  };

  environment.systemPackages = [ pkgs.curl ];

  # The VM: its own disk with the store on it (labels cannot be set on the
  # host's store, which a VM normally mounts over 9p). `nix run .#demo-vm`
  # gives it a copy-on-write disk backed by an image of the whole system.
  virtualisation = {
    mountHostNixStore = false;
    useNixStoreImage = false;
    diskSize = 10240;
    memorySize = 2048;
    cores = 2;
    graphics = false;
    fileSystems."/".autoResize = true;
  };
  # the image's store registration (make-ext4-fs.nix leaves it in /)
  boot.postBootCommands = ''
    if [ -f /nix-path-registration ]; then
      ${pkgs.nix}/bin/nix-store --load-db < /nix-path-registration && rm /nix-path-registration
    fi
  '';

  networking.hostName = "selinux-demo";
  documentation.enable = false;
  system.stateVersion = lib.trivial.release;
}
