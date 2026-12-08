{
  description = "SELinux for NixOS: Fedora's targeted policy, unmodified, with labels computed at build time";

  inputs = {
    # Tested against nixos-unstable and nixos-26.11 (CI overrides this input).
    # In your flake: inputs.nixos-selinux.inputs.nixpkgs.follows = "nixpkgs";
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

    # Fedora's policy, built unmodified. Updating it is a bump of this input.
    fedora-selinux-policy = {
      url = "github:fedora-selinux/selinux-policy/2f55041dfeda22498d1696510de1ac60eb4fb9a1";
      flake = false;
    };
    # Fedora's policy uses interfaces from container-selinux (Source4 of its spec).
    container-selinux = {
      url = "github:containers/container-selinux/464dd1655eb2488b3408fc60e160a2148aeabb16";
      flake = false;
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      fedora-selinux-policy,
      container-selinux,
    }:
    let
      lib = nixpkgs.lib;
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = f: lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      module = import ./modules/selinux.nix {
        fedoraPolicySrc = fedora-selinux-policy;
        containerSelinuxSrc = container-selinux;
      };

      # A minimal system with SELinux, to build the policy and to check that the
      # module evaluates on its own.
      minimal =
        system:
        lib.nixosSystem {
          modules = [
            module
            {
              nixpkgs.hostPlatform = system;
              security.selinux.enable = true;
              boot.loader.grub.enable = false;
              fileSystems."/" = {
                device = "/dev/vda";
                fsType = "ext4";
              };
              system.stateVersion = lib.trivial.release;
            }
          ];
        };
    in
    {
      # imports = [ nixos-selinux.nixosModules.default ];
      # security.selinux.enable = true;
      nixosModules.default = module;
      nixosModules.selinux = module;

      packages = forAllSystems (pkgs: rec {
        policy = (minimal pkgs.stdenv.hostPlatform.system).config.security.selinux.policy.package;
        default = policy;
      });

      checks = forAllSystems (
        pkgs:
        let
          system = pkgs.stdenv.hostPlatform.system;
          tests = import ./tests/lib.nix { inherit pkgs nixpkgs module; };
        in
        {
          # evaluates and builds a whole system with SELinux (no VM)
          minimal-system = (minimal system).config.system.build.toplevel;
        }
        // lib.optionalAttrs (system == "x86_64-linux") {
          # Boot enforcing and check what the notes claim (tests/lab.py):
          # daemons in their domains, confined users, switch and rollback,
          # the store optimiser attack, no unexpected denials.
          enforcing = tests.mkEnforcing "enforcing" { };
          enforcing-system-trust = tests.mkEnforcing "enforcing-system-trust" {
            security.selinux.store.trust = "system";
          };
        }
      );

      formatter = forAllSystems (pkgs: pkgs.nixfmt);
    };
}
