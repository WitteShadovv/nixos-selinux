# What a user writes: nixos-selinux from GitHub with nixpkgs followed, one line
# to enable it. Installed with nixos-anywhere on a Hetzner Cloud arm machine
# (CAX, UEFI), to boot the importable flake on real aarch64 hardware.
#
#   nixos-anywhere --phases kexec,disko --flake "path:$PWD#arm" --target-host root@<ip>
#   then on the machine: nixos-install --flake path:/root/user-flake#arm
#   (nixos-anywhere --build-on remote refuses the unsigned derivations)
#
# The next generations are deployed with the usual tools, building on the
# target; "selinux-arm" is an SSH alias for the machine:
#   deploy-rs: deploy "path:$PWD#arm"            (generation 2: PostgreSQL)
#   colmena:   colmena apply --on arm --impure   (generation 3: + a boolean, Flatpak)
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
    deploy-rs = {
      url = "github:serokell/deploy-rs";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    colmena = {
      url = "github:zhaofengli/colmena";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      nixpkgs,
      nixos-selinux,
      disko,
      deploy-rs,
      colmena,
      ...
    }:
    let
      modules = extra: [
        disko.nixosModules.disko
        nixos-selinux.nixosModules.default
        ./machine.nix
        { security.selinux.enable = true; }
        extra
      ];
      arm =
        extra:
        nixpkgs.lib.nixosSystem {
          modules = modules extra ++ [ { nixpkgs.hostPlatform = "aarch64-linux"; } ];
        };
      gen2 = {
        services.postgresql.enable = true;
      };
    in
    {
      nixosConfigurations = {
        arm = arm { };
        # the next generation, for `nixos-rebuild switch`: one more confined daemon
        arm-gen2 = arm gen2;
        # printing to a PDF queue (cups-pdf), as the desktop VM tests do
        arm-print = arm {
          imports = [ gen2 ];
          services.printing = {
            enable = true;
            cups-pdf.enable = true;
          };
        };
      };

      deploy.nodes.arm = {
        hostname = "selinux-arm";
        sshUser = "root";
        remoteBuild = true;
        profiles.system = {
          user = "root";
          path = deploy-rs.lib.aarch64-linux.activate.nixos (arm gen2);
        };
      };

      colmenaHive = colmena.lib.makeHive {
        meta.nixpkgs = import nixpkgs { system = "x86_64-linux"; };
        arm = {
          imports = modules (
            { pkgs, ... }:
            {
              imports = [ gen2 ];
              security.selinux.booleans.httpd_can_network_connect = true;
              # Flatpak on a machine without a desktop: needs a portal all the same
              services.flatpak.enable = true;
              xdg.portal = {
                enable = true;
                extraPortals = [ pkgs.xdg-desktop-portal-gtk ];
                config.common.default = "*";
              };
            }
          );
          nixpkgs.hostPlatform = "aarch64-linux";
          deployment = {
            targetHost = "selinux-arm";
            buildOnTarget = true;
          };
        };
      };
    };
}
