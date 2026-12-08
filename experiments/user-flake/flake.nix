# What a user writes: nixos-selinux from GitHub with nixpkgs followed, one line
# to enable it. Installed with nixos-anywhere on a Hetzner Cloud arm machine
# (CAX, UEFI), to boot the importable flake on real aarch64 hardware.
#
#   nixos-anywhere --build-on remote --flake "path:$PWD#arm" --target-host root@<ip>
#
# Root's SSH key: root-key.pub next to this file (git-ignored), hence path:.
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    nixos-selinux = {
      url = "github:WitteShadovv/nixos-selinux/importable-flake";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    disko = {
      url = "github:nix-community/disko";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      nixpkgs,
      nixos-selinux,
      disko,
      ...
    }:
    let
      arm =
        extra:
        nixpkgs.lib.nixosSystem {
          modules = [
            disko.nixosModules.disko
            nixos-selinux.nixosModules.default
            ./machine.nix
            {
              nixpkgs.hostPlatform = "aarch64-linux";
              security.selinux.enable = true;
            }
            extra
          ];
        };
    in
    {
      nixosConfigurations.arm = arm { };
      # the next generation, for `nixos-rebuild switch`: one more confined daemon
      nixosConfigurations.arm-gen2 = arm { services.postgresql.enable = true; };
    };
}
