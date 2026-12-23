# SELinux, permissive first. Your own configuration.nix and
# hardware-configuration.nix stay as they are; flake.nix adds this file.
{
  security.selinux = {
    enable = true;
    # First boots: log what would be denied, block nothing. When
    # `sudo selinux-why` shows only denials marked "known and harmless",
    # delete this line (the default is "enforcing"),
    # `sudo nixos-rebuild boot --flake .` and reboot: if something breaks, the
    # previous generation in the boot menu is permissive again. For other
    # denials selinux-why prints what would allow each; when unsure, stay
    # permissive and open an issue with `sudo selinux-why --report`.
    mode = "permissive";
  };

  # The binary cache CI fills: systemd, PAM, OpenSSH, coreutils, sudo and
  # D-Bus rebuilt with SELinux (and the aarch64 kernel). It has only what CI
  # built for the nixpkgs revisions it tested; with another revision, or
  # without the cache, your machine builds them itself: systemd alone takes
  # 10-30 minutes, the aarch64 kernel about an hour.
  # Trusting this key means trusting it for every path it signs, not only
  # this project's (README, "Use the binary cache"; SECURITY.md). Delete
  # this block to trust only cache.nixos.org.
  # It takes effect after the first rebuild; for that one, pass it on the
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
