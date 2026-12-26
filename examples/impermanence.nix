# SELinux on a machine that already has a tmpfs root ("impermanence"): / is
# wiped at every boot, and what must survive lives on a persistent volume at
# /persist.
#
# Do not add this to an ordinary install. Everything outside /persist is gone
# at the next boot, /home and /etc/nixos included. The fileSystems below
# stand for the ones your setup has already. Take only the SELinux parts
# (/var/lib/selinux persisted, the pathAliases line) into your own
# configuration, and keep persisting what you persist now. It uses plain
# NixOS options. With the impermanence module, see the note at the end.
#
# This file is evaluated in CI. The VM test `impermanence` boots a similar
# setup: a tmpfs root with /nix and /var/log bound in the initrd as here, and
# /var/lib/selinux as a mount unit (as the impermanence module makes it)
# rather than a fileSystems entry.
let
  bind = source: {
    device = source;
    fsType = "none";
    options = [ "bind" ];
    neededForBoot = true;
  };
in
{
  security.selinux = {
    enable = true;
    # Permissive first. See
    # https://github.com/WitteShadovv/nixos-selinux/blob/main/docs/install.md#5-enforce
    # for when to delete this line. Check the label of sshd's keys too (below).
    mode = "permissive";
  };

  fileSystems = {
    "/" = {
      device = "none";
      fsType = "tmpfs";
      options = [
        "mode=755"
        "size=2G"
      ];
    };
    "/persist" = {
      device = "/dev/disk/by-label/persist";
      fsType = "ext4";
      neededForBoot = true;
    };
    "/nix" = bind "/persist/nix";
    "/var/log" = bind "/persist/var/log";
    # Create the sources (/persist/nix, /persist/var/log,
    # /persist/var/lib/selinux) before the first boot: a bind mount whose
    # source is missing stops the boot.
    #
    # The module's record of what has been labelled. Persist it: without it,
    # every boot labels every file of the persistent volume again (seconds
    # to minutes, longer for a big one).
    "/var/lib/selinux" = bind "/persist/var/lib/selinux";
  };

  # Bind mounts need nothing more: a bind mount's source is labelled as its
  # mount point (/persist/var/log as /var/log).
  #
  # A path used where it is, without a bind mount, gets a generic label that
  # services may not read. sshd's host keys kept in /persist/etc/ssh are one:
  # without the alias below sshd does not start, and on a remote machine that
  # locks you out. pathAliases says "label this path as if it were that one".
  services.openssh = {
    enable = true;
    hostKeys = [
      {
        type = "ed25519";
        path = "/persist/etc/ssh/ssh_host_ed25519_key";
      }
    ];
  };
  security.selinux.pathAliases."/persist/etc/ssh" = "/etc/ssh";
  # Each left-hand path of pathAliases is created as a directory at boot.
  # Files that exist already keep their label until
  # `sudo restorecon -R /persist/etc/ssh`. Check with `ls -Z /persist/etc/ssh`
  # (sshd_key_t on the keys).

  # With the impermanence module instead of the bind mounts above:
  #   environment.persistence."/persist".directories = [
  #     "/var/log"
  #     "/var/lib/selinux"
  #   ];
  # Its bind mounts are labelled at the first boot like the ones above.
}
