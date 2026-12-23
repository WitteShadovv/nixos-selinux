# Made by `nix flake init -t github:WitteShadovv/nixos-selinux`, next to your
# configuration.nix and hardware-configuration.nix (in /etc/nixos, or a copy
# of them). Set the nixpkgs line below, rename myhost to your hostname, then
#   sudo nixos-rebuild boot --flake .
# (the first time with the binary cache options: selinux.nix) and reboot.
{
  description = "A NixOS system with SELinux (nixos-selinux)";

  inputs = {
    # The NixOS you run now: `nixos-version` shows it (26.11... means
    # github:NixOS/nixpkgs/nixos-26.11). nixos-selinux is tested on
    # nixos-unstable and nixos-26.11; other releases are untested.
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    nixos-selinux.url = "github:WitteShadovv/nixos-selinux";
    # build the module against your nixpkgs, not a second copy
    nixos-selinux.inputs.nixpkgs.follows = "nixpkgs";
  };

  outputs =
    { nixpkgs, nixos-selinux, ... }:
    {
      # The architecture comes from nixpkgs.hostPlatform in your
      # hardware-configuration.nix (nixos-generate-config writes it).
      nixosConfigurations.myhost = nixpkgs.lib.nixosSystem {
        modules = [
          ./configuration.nix
          nixos-selinux.nixosModules.default
          ./selinux.nix
        ];
      };
    };
}
