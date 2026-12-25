# The system `nix run github:WitteShadovv/nixos-selinux#demo-vm` boots: an
# enforcing SELinux system in a throwaway VM, with a few confined services
# and a confined administrator. The VM's disk is a temporary copy-on-write
# file, deleted when the VM stops (not after a kill -9 or a crash of the
# host). On the host only the Nix store gains the
# system and a disk image of it (`nix-collect-garbage` frees them: nix run
# leaves no GC root). Inside the VM only: no ports are forwarded to the host.
#
# Not a configuration for a real machine: the passwords are public, and the
# VM settings below only make sense in QEMU.
#
# What it takes, on x86_64 or aarch64 Linux with Nix (not macOS):
# - flakes: without them in your nix.conf, run
#     nix --extra-experimental-features 'nix-command flakes' run github:WitteShadovv/nixos-selinux#demo-vm
# - KVM (/dev/kvm): the first boot then takes two to three minutes (it
#   labels the store). Without KVM, many minutes.
# - 2 GB of RAM for the VM.
# - The SELinux builds of systemd, PAM, OpenSSH, coreutils, sudo and D-Bus
#   (on aarch64 also the kernel) come from the project's binary cache only
#   if your Nix trusts it. Unless your user is in
#   trusted-users (NixOS default: only root), Nix ignores the cache the flake
#   offers and compiles them first: half an hour or more. To use the cache,
#   build once as root, then run as yourself:
#     sudo nix build --no-link --accept-flake-config github:WitteShadovv/nixos-selinux#demo-vm
#     nix run github:WitteShadovv/nixos-selinux#demo-vm
# - The demo's policy and a disk image of the whole system are built on your
#   machine in any case: a few minutes, and about 4 GB in the store (the
#   system, about 1.5 GB, and the image). The VM writes its changes to
#   $TMPDIR (/tmp, which may be in RAM): a few hundred MB for a short try.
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
  # mode = "enforcing" is the default. A machine's first boot is permissive all
  # the same, and this VM's disk is new at each start: enforce from the start.
  boot.kernelParams = [ "enforcing=1" ];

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
        sudo selinux-why                  # this boot's denials, and what would allow each
        sudo selinux-why --service nginx  # what nginx may do, and how to widen it
        sudo break-in                     # nginx taken over: what SELinux refuses it
        sudo break-in --compare           # the same, then once with SELinux off

      Stop the VM: sudo poweroff, or Ctrl-a then x (inside screen: Ctrl-a a,
      then x). Its disk is thrown away.
    '';
  };

  environment.systemPackages = [
    pkgs.curl
    # nginx taken over, played by a copy of bash in nginx's domain: what it
    # may not read (break-in.sh, which the VM test enforcing runs too)
    (pkgs.writeShellScriptBin "break-in" (builtins.readFile ./break-in.sh))
  ];
  # lets `break-in --compare` set SELinux permissive for a moment: only here
  environment.etc."selinux-demo".text = "the nixos-selinux demo VM\n";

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
