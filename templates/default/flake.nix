# Made by `nix flake init -t github:WitteShadovv/nixos-selinux`, next to your
# configuration.nix and hardware-configuration.nix (in /etc/nixos, or a copy
# of them). The steps it printed: set the nixpkgs line below, rename myhost
# to your hostname, `sudo nixos-rebuild boot --flake .` (the first time with
# the binary cache options, as selinux.nix shows), and reboot.
{
  description = "A NixOS system with SELinux (nixos-selinux)";

  inputs = {
    # The NixOS you run now: `sudo nix-channel --list` shows it. Another one
    # upgrades or downgrades the whole system. nixos-selinux is tested on
    # nixos-26.11 and nixos-unstable (github:NixOS/nixpkgs/nixos-unstable;
    # CI tests the revision in its flake.lock, so the binary cache rarely
    # matches an unstable system). CI does not cover other releases.
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";
    # A release. To update, change the version (CHANGELOG.md says what is new).
    nixos-selinux.url = "github:WitteShadovv/nixos-selinux/v0.1.0";
    # build the module against your nixpkgs, not a second copy
    nixos-selinux.inputs.nixpkgs.follows = "nixpkgs";
  };

  outputs =
    { nixpkgs, nixos-selinux, ... }:
    {
      # The architecture comes from nixpkgs.hostPlatform in your
      # hardware-configuration.nix (nixos-generate-config writes it since
      # 23.05). If the build says it is not set, add to configuration.nix:
      #   nixpkgs.hostPlatform = "x86_64-linux";  # or "aarch64-linux"
      nixosConfigurations.myhost = nixpkgs.lib.nixosSystem {
        modules = [
          ./configuration.nix
          nixos-selinux.nixosModules.default
          ./selinux.nix
        ];
      };
    };
}
