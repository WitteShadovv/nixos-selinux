# flatnix (desktop apps in bubblewrap sandboxes like Flatpak's) in the GNOME
# session of a confined login, staff_u, with SELinux enforcing: flatnix.py says
# what it checks. The sandboxes run in the login's own domain, so what staff_t
# may not do, an app in one may not do either.
#
#   nix build -L ./tests/flatnix                 run the VM test
#   nix build ./tests/flatnix#default.driver     only build it
#   nix flake update nixos-selinux --flake ./tests/flatnix
#                 take over a changed ../../flake.lock (nixpkgs, the policy)
#
# A flake of its own: an input of the main one would be in every user's
# flake.lock. It is not among the checks every branch has to pass.
{
  description = "VM test: flatnix with a confined login";

  inputs = {
    nixos-selinux.url = "path:../..";
    nixpkgs.follows = "nixos-selinux/nixpkgs";
    flatnix = {
      # branch development, 2026-12-22
      url = "github:WitteShadovv/flatnix/4d0fff4dddfb3f60998dd645ba775ef31243c830";
      inputs = {
        nixpkgs.follows = "nixpkgs";
        # only for flatnix's own checks
        home-manager.follows = "";
      };
    };
  };

  outputs =
    {
      nixpkgs,
      nixos-selinux,
      flatnix,
      ...
    }:
    {
      packages = nixpkgs.lib.genAttrs [ "x86_64-linux" "aarch64-linux" ] (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          sshKeys = import "${nixpkgs}/nixos/tests/ssh-keys.nix" pkgs;
          tests = import "${nixos-selinux}/tests/lib.nix" {
            inherit pkgs nixpkgs;
            module = nixos-selinux.nixosModules.default;
          };

          # An app by its desktop entry, which runs its arguments: any program
          # below can so be started in its sandbox. Flathub does not know it,
          # and flatnix gives it the strict profile.
          app =
            name:
            pkgs.runCommand name { } ''
              mkdir -p $out/bin $out/share/applications
              cat > $out/bin/${name} <<'EOF'
              #!${pkgs.runtimeShell}
              export PATH=${
                pkgs.lib.makeBinPath [
                  pkgs.bash
                  pkgs.coreutils
                  pkgs.zenity
                ]
              }
              exec "$@"
              EOF
              chmod +x $out/bin/${name}
              cat > $out/share/applications/${name}.desktop <<'EOF'
              [Desktop Entry]
              Type=Application
              Name=${name}
              Exec=${name}
              EOF
            '';
        in
        {
          default =
            tests.mkLabScript
              ''
                ${tests.labHelpers}
                FLATPAK = "${pkgs.flatpak}/bin/flatpak"
                ${builtins.readFile ./flatnix.py}
              ''
              ""
              "flatnix"
              (
                { lib, ... }:
                {
                  imports = [
                    flatnix.nixosModules.default
                    (tests.gnomeDesktop "enforcing")
                  ];
                  security.selinux = {
                    logins.alice = "staff_u";
                    # (the commit's would build the disk image anew for each)
                    revision = lib.mkForce "test";
                  };
                  users.users.alice = {
                    # a mapped login's per-user file contexts need a static uid
                    uid = 1000;
                    openssh.authorizedKeys.keys = [ sshKeys.snakeOilEd25519PublicKey ];
                  };

                  security.flatnix = {
                    enable = true;
                    apps.lab-net = {
                      permissions = [ "--share=network" ];
                      network = "no-lan";
                    };
                    # the sandbox flatnix-shell starts
                    cli.lab.extraPackages = [ pkgs.coreutils ];
                  };
                  environment.systemPackages = [
                    (app "lab-window")
                    (app "lab-net")
                  ];
                  # (FLATPAK)
                  system.extraDependencies = [ pkgs.flatpak ];
                  # GNOME's own apps are not what is tested
                  services.gnome.core-apps.enable = false;

                  # QEMU's user network with public addresses (TEST-NET-3) in
                  # place of 10.0.2.0/24: 203.0.113.80 stands for the internet,
                  # which no-lan leaves open, and says "internet" on port 80
                  virtualisation.qemu.networkingOptions = lib.mkForce [
                    "-net nic,netdev=user.0,model=virtio"
                    "-netdev 'user,id=user.0,net=203.0.113.0/24,guestfwd=tcp:203.0.113.80:80-cmd:${pkgs.coreutils}/bin/echo internet'"
                  ];
                }
              );
        }
      );
    };
}
