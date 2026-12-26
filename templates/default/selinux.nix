# SELinux, permissive first. Your own configuration.nix and
# hardware-configuration.nix stay as they are. flake.nix adds this file.
{
  security.selinux = {
    enable = true;
    # First boots: log what would be denied, block nothing. Before you delete
    # this line (the default is "enforcing"), run `sudo selinux-why`:
    # - It shows no line that starts with "relabel:".
    # - Each denial for the services you use is marked "known and harmless" or
    #   "never refused". For others it prints what would allow them.
    # - On a remote machine, log in over SSH once before you run it. A denial
    #   or an SELinux error for sshd or your login can lock you out.
    # Then `sudo nixos-rebuild boot --flake .` and reboot. If something breaks,
    # the previous generation in the boot menu is permissive again. When
    # unsure, stay permissive and open an issue with
    # `sudo selinux-why --report`. More:
    # https://github.com/WitteShadovv/nixos-selinux/blob/main/docs/install.md#5-enforce
    mode = "permissive";
  };

  # The binary cache CI fills: systemd, PAM, OpenSSH, coreutils, sudo and
  # D-Bus rebuilt with SELinux (and the aarch64 kernel). It has only what CI
  # built for the nixpkgs revisions it tested. With another revision, or
  # without the cache, your machine builds them itself: systemd alone takes
  # 10-30 minutes, the aarch64 kernel about an hour.
  # Trusting this key means trusting it for every path it signs, not only
  # this project's (docs/install.md and SECURITY.md). Delete
  # this block to trust only cache.nixos.org.
  # It takes effect after the first rebuild. For that one, pass it on the
  # command line:
  #   sudo nixos-rebuild boot --flake . \
  #     --option extra-substituters https://nixos-selinux.cachix.org \
  #     --option extra-trusted-public-keys nixos-selinux.cachix.org-1:wWf/bzd9aI5cugC+gBQiiQVGjwT9FEQwBQdTUmIVLxA=
  nix.settings = {
    extra-substituters = [ "https://nixos-selinux.cachix.org" ];
    extra-trusted-public-keys = [
      "nixos-selinux.cachix.org-1:wWf/bzd9aI5cugC+gBQiiQVGjwT9FEQwBQdTUmIVLxA="
    ];
  };
}
