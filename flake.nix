{
  description = "SELinux for NixOS: Fedora's targeted policy, unmodified, with labels computed at build time";

  # The binary cache CI fills (systemd, PAM, OpenSSH, coreutils, sudo and D-Bus
  # with SELinux, the aarch64 kernel). Used for builds of this flake itself;
  # machines that import the module set it in nix.settings (README).
  nixConfig = {
    extra-substituters = [ "https://nixos-selinux.cachix.org" ];
    extra-trusted-public-keys = [
      "nixos-selinux.cachix.org-1:wWf/bzd9aI5cugC+gBQiiQVGjwT9FEQwBQdTUmIVLxA="
    ];
  };

  inputs = {
    # Tested against nixos-unstable and nixos-26.11 (CI overrides this input).
    # In your flake: inputs.nixos-selinux.inputs.nixpkgs.follows = "nixpkgs";
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

    # Fedora's policy, built unmodified: a release tag, a version Fedora built
    # and shipped to rawhide. A weekly workflow (policy-update.yml) moves it to
    # the newest tag that is a week old, runs all of CI on that, and opens a
    # pull request with the result, which a person merges. The rawhide line,
    # not the branch of the newest released Fedora: NixOS ships newer userland
    # than that (f44 lacks, for example, the type kbd's memfd keymaps need), and
    # every such gap would be a rule to backport and maintain here.
    fedora-selinux-policy = {
      url = "github:fedora-selinux/selinux-policy/v45.34";
      flake = false;
    };
    # Fedora's policy uses interfaces from container-selinux (Source4 of its
    # spec); a release, not the development branch.
    container-selinux = {
      url = "github:containers/container-selinux/v2.251.0";
      flake = false;
    };

    # Policy modules Fedora ships with the package they confine, not in
    # selinux-policy, and installs with it (`Requires: (<name>-selinux if
    # selinux-policy-targeted)`): security.selinux.policy.packageModules.
    # Unmodified: a release tag of the project where it has one, else the
    # rawhide branch of Fedora's package (dist-git), where the policy lives.
    # Locked in flake.lock; the weekly policy update moves them.
    # The others and why they are left out:
    # https://github.com/WitteShadovv/nixos-selinux/blob/v0.1.0/notes/00-research-log.md §45.
    mysql-selinux = {
      url = "github:devexp-db/mysql-selinux/1.0.18";
      flake = false;
    };
    # The branch: Fedora builds v0.0.5 with the two commits made after it
    # (/usr/bin paths for the daemon, systemd-homed) as patches; until a newer
    # tag, the branch's head (locked in flake.lock) is what Fedora builds.
    usbguard-selinux = {
      url = "github:USBGuard/usbguard-selinux/master";
      flake = false;
    };
    flatpak = {
      url = "github:flatpak/flatpak/1.19.4";
      flake = false;
    };
    cockpit = {
      url = "github:cockpit-project/cockpit/375";
      flake = false;
    };
    fedora-fail2ban = {
      url = "git+https://src.fedoraproject.org/rpms/fail2ban?ref=rawhide&shallow=1";
      flake = false;
    };
    fedora-frr = {
      url = "git+https://src.fedoraproject.org/rpms/frr?ref=rawhide&shallow=1";
      flake = false;
    };
    fedora-grafana = {
      url = "git+https://src.fedoraproject.org/rpms/grafana?ref=rawhide&shallow=1";
      flake = false;
    };
  };

  outputs =
    {
      nixpkgs,
      fedora-selinux-policy,
      container-selinux,
      ... # self, the per-package policy modules
    }@inputs:
    let
      inherit (nixpkgs) lib;
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = f: lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      moduleFunction = import ./modules/selinux.nix {
        fedoraPolicySrc = fedora-selinux-policy;
        containerSelinuxSrc = container-selinux;
        packageModuleSrcs = import ./pkgs/selinux-policy/package-modules.nix inputs;
      };
      # with its file name, for the error messages and for bareCommands
      module = lib.setDefaultModuleLocation ./modules/selinux.nix moduleFunction;

      # The module of the previous release, with that release's own policy
      # inputs (its flake.lock): what checks.upgrade-rollback upgrades from
      # and rolls back to. Moved to main's new head after each release.
      prevModule =
        (builtins.getFlake "github:WitteShadovv/nixos-selinux/a09481243e3b6a272d2dd0940f6c08bff1db581f?narHash=sha256-C845KQ6yAY%2BEGQQwxSdQQhM%2BoENbFWHRPva1H7abAO0%3D")
        .nixosModules.default;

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

      # The throwaway VM of `nix run .#demo-vm` (examples/demo-vm.nix).
      demo =
        system:
        lib.nixosSystem {
          modules = [
            module
            ./examples/demo-vm.nix
            { nixpkgs.hostPlatform = system; }
          ];
        };

      # The demo's launcher: a copy-on-write disk over an ext4 image of the
      # whole system (as the VM tests boot), then QEMU.
      demoVm =
        pkgs:
        let
          inherit (demo pkgs.stdenv.hostPlatform.system) config;
          # the whole closure on an ext4 file system, unlabelled, as in the VM
          # tests: the first boot labels it
          rootImage = pkgs.callPackage "${nixpkgs}/nixos/lib/make-ext4-fs.nix" {
            storePaths = [ config.system.build.toplevel ];
            volumeLabel = "nixos";
          };
        in
        pkgs.writeShellApplication {
          name = "nixos-selinux-demo-vm";
          runtimeInputs = [
            pkgs.coreutils
            pkgs.qemu-utils
          ];
          text = ''
            dir=$(mktemp -d "''${TMPDIR:-/tmp}/nixos-selinux-demo.XXXXXX")
            trap 'rm -rf "$dir"' EXIT
            if [ ! -w /dev/kvm ]; then
              echo "/dev/kvm is missing or not writable (no virtualisation, or you are not in" >&2
              echo "the kvm group): the VM runs emulated, and its first boot takes many minutes." >&2
            fi
            # what the VM writes goes here, in $TMPDIR (/tmp by default)
            qemu-img create -q -f qcow2 -b ${rootImage} -F raw "$dir/disk.qcow2" 10G
            echo "Booting. The first boot labels every file once, before the login." >&2
            echo "Stop the VM: Ctrl-a then x (always works; Ctrl-c goes to the VM), or" >&2
            echo "sudo poweroff (password demo). If the terminal looks odd afterwards: reset" >&2
            cd "$dir"
            NIX_DISK_IMAGE="$dir/disk.qcow2" TMPDIR="$dir" USE_TMPDIR=1 \
              ${config.system.build.vm}/bin/run-${config.networking.hostName}-vm "$@"
          '';
        };
    in
    {
      # imports = [ nixos-selinux.nixosModules.default ];
      # security.selinux.enable = true;
      # security.selinux.mode = "permissive";  # first boots: log, block nothing
      # When to remove the mode line (the default is enforcing):
      # docs/install.md, section 5.
      nixosModules.default = module;
      nixosModules.selinux = module;

      # nix flake init -t github:WitteShadovv/nixos-selinux
      templates.default = {
        path = ./templates/default;
        description = "Add SELinux (permissive first) to an existing NixOS configuration";
        # nix flake init renders this as Markdown (lowdown): commands go in
        # fenced blocks, which it prints verbatim, so that they paste whole
        # (one line each: it puts a margin in front of every line of a block).
        welcomeText = ''
          Added flake.nix and selinux.nix. They belong next to your
          configuration.nix (and the hardware-configuration.nix it imports): in
          /etc/nixos, or a copy of both. Elsewhere: delete the two files and
          run this there.

          1. In flake.nix, set nixpkgs to the NixOS you run now (nixos-26.11,
             nixos-unstable). Another one upgrades or downgrades the whole
             system. This command shows it:

             ```
             sudo nix-channel --list
             ```

             Also rename myhost to your hostname: the command hostname prints
             it (nixos if you never set networking.hostName).
          2. If this directory is a git repository, add the two files (a flake
             sees only the files git knows):

             ```
             git add flake.nix selinux.nix
             ```

             Imports of channels in configuration.nix (such as nixpkgs or
             home-manager/nixos in angle brackets) do not work in a flake. This
             finds them:

             ```
             grep -n '<' configuration.nix
             ```
          3. Build for the next boot (boot, not switch: files are labelled at
             boot), with the binary cache for this one run (one line):

             ```
             sudo nixos-rebuild boot --flake . --option extra-substituters https://nixos-selinux.cachix.org --option extra-trusted-public-keys nixos-selinux.cachix.org-1:wWf/bzd9aI5cugC+gBQiiQVGjwT9FEQwBQdTUmIVLxA=
             ```

             The cache has only what CI built for the nixpkgs revisions it
             tested. For another revision your machine builds systemd and a
             few others itself (systemd alone: 10-30 minutes).
          4. Reboot. The first boot labels every file once (seconds to minutes,
             longer with a big /home or a hard disk): do not power off during
             it. SELinux runs permissive (selinux.nix): it logs and blocks
             nothing. If the machine does not come up, pick the previous
             generation in the boot menu.

          From now on the system follows this flake and not nix-channel. To update
          it, run this in this directory and rebuild:

          ```
          sudo nix --extra-experimental-features 'nix-command flakes' flake update
          ```

          nixos-selinux stays at the version in flake.nix. To update it, change
          the version there.
        '';
      };

      nixosConfigurations.demo = demo "x86_64-linux";

      # nix run github:WitteShadovv/nixos-selinux#demo-vm: an enforcing system
      # in a VM, on a copy-on-write disk in a temporary directory that is
      # deleted when the VM stops. Console only (Ctrl-a x stops QEMU).
      apps = forAllSystems (pkgs: {
        demo-vm = {
          type = "app";
          program = lib.getExe (demoVm pkgs);
          meta.description = "Boot an enforcing NixOS system with SELinux in a throwaway VM";
        };
      });

      packages = forAllSystems (pkgs: rec {
        policy = (minimal pkgs.stdenv.hostPlatform.system).config.security.selinux.policy.package;
        default = policy;
        # the launcher of `nix run .#demo-vm` (examples/demo-vm.nix)
        demo-vm = demoVm pkgs;
        # policy-diff OLD NEW: what a policy update changes on machines, as
        # markdown (the weekly policy-update pull request; tools/policy-diff.py)
        policy-diff = pkgs.writeShellApplication {
          name = "policy-diff";
          runtimeInputs = [ pkgs.python3 ];
          # policy-diff.py with the helpers it shares (tools/selinux_lib.py)
          text =
            let
              tools = pkgs.lib.fileset.toSource {
                root = ./tools;
                fileset = pkgs.lib.fileset.unions [
                  ./tools/policy-diff.py
                  ./tools/selinux_lib.py
                ];
              };
            in
            ''
              PYTHONPATH=${pkgs.setools}/${pkgs.python3.sitePackages} \
                exec python3 ${tools}/policy-diff.py "$@"
            '';
        };
      });

      # The list of all checks. Each file in tests/checks says on top what it
      # checks; the VM tests come from tests/lib.nix. In the let: what several
      # checks use.
      checks = forAllSystems (
        pkgs:
        let
          system = pkgs.stdenv.hostPlatform.system;
          tests = import ./tests/lib.nix {
            inherit
              pkgs
              nixpkgs
              module
              prevModule
              ;
          };
          # Many service modules in one system (tests/service-matrix.nix), for
          # the checks service-matrix and service-access.
          serviceMatrix = lib.nixosSystem {
            modules = [
              module
              ./tests/test-system.nix
              ./tests/service-matrix.nix
              {
                nixpkgs.hostPlatform = system;
                security.selinux.enable = true;
              }
            ];
          };
          bareCommands = import ./tests/checks/bare-commands.nix {
            inherit
              lib
              pkgs
              system
              minimal
              ;
          };
          generatedShell = import ./tests/checks/generated-shell.nix {
            inherit
              pkgs
              system
              minimal
              bareCommands
              ;
          };
          ownRule = import ./tests/checks/own-rule.nix { inherit lib; };
          optionVariants = import ./tests/checks/option-variants.nix { inherit pkgs ownRule; };
          stateLabels = import ./tests/checks/state-labels.nix {
            inherit
              lib
              pkgs
              system
              minimal
              tests
              ;
          };
        in
        {
          # evaluates and builds a whole system with SELinux (no VM)
          minimal-system = (minimal system).config.system.build.toplevel;
          bare-commands = bareCommands;
          generated-shell = generatedShell;
          # upstream-proposals/nixpkgs: each draft applies to the pinned nixpkgs
          # and evaluates (apply and evaluate only, no package build)
          upstream-drafts = import ./upstream-proposals/nixpkgs/check.nix { inherit pkgs nixpkgs; };
          syscall-numbers = import ./tests/checks/syscall-numbers.nix { inherit pkgs; };
          domain-check = import ./tests/checks/domain-check.nix {
            inherit
              lib
              pkgs
              system
              minimal
              bareCommands
              generatedShell
              ;
          };
          # The service matrix (roadmap C1, tests/service-matrix.nix): many
          # service modules at once, never booted. The domain check over all of
          # them fails the build when a service would run outside the domain
          # upstream has for it.
          service-matrix = serviceMatrix.config.security.selinux.domainReport;
          service-access = import ./tests/checks/service-access.nix { inherit pkgs serviceMatrix; };
          login-notice = import ./tests/checks/login-notice.nix { inherit pkgs system minimal; };
          relabel-paths-disabled = import ./tests/checks/relabel-paths-disabled.nix {
            inherit
              lib
              pkgs
              system
              minimal
              ;
          };
          collisions = import ./tests/checks/collisions.nix { inherit pkgs system minimal; };
          domain-templates = import ./tests/checks/domain-templates.nix { inherit pkgs system minimal; };
          policy-variants = import ./tests/checks/policy-variants.nix {
            inherit
              lib
              pkgs
              system
              minimal
              optionVariants
              ;
          };
          policy-options = import ./tests/checks/policy-options.nix {
            inherit
              lib
              pkgs
              system
              minimal
              ownRule
              ;
          };
          state-labels = stateLabels;
          neverallow = import ./tests/checks/neverallow.nix {
            inherit
              lib
              pkgs
              system
              minimal
              nixpkgs
              moduleFunction
              tests
              stateLabels
              ;
          };
          assertions = import ./tests/checks/assertions {
            inherit
              lib
              pkgs
              system
              minimal
              module
              demoVm
              optionVariants
              ;
            inherit (inputs.self.templates.default) welcomeText;
          };
          # nixpkgs' perlless profile, the usual base of an image-based system:
          # an /etc overlay, userborn, and a system build that fails if a
          # store path of the closure is named after perl. What SELinux adds
          # must not bring perl in.
          perlless =
            ((minimal system).extendModules {
              modules = [ "${nixpkgs}/nixos/modules/profiles/perlless.nix" ];
            }).config.system.build.toplevel;
          # Boot enforcing and check what the notes claim (tests/lab.py):
          # daemons in their domains, confined users, switch and rollback,
          # the store optimiser attack, no unexpected denials.
          enforcing = tests.mkEnforcing "enforcing" { };
          # The same in three parts, each from a boot of its own: where the VM is
          # emulated (aarch64 in CI) they run side by side, in about a third
          # of the time.
          enforcing-core = tests.mkEnforcingPart "core" "enforcing-core" { };
          enforcing-switches = tests.mkEnforcingPart "switches" "enforcing-switches" { };
          enforcing-boots = tests.mkEnforcingPart "boots" "enforcing-boots" { };
        }
        // lib.optionalAttrs (system == "x86_64-linux") {
          # The core part of it on the newest kernel. Units that start only
          # there, and what a newer kernel asks the policy: any failed unit or
          # unknown denial fails it.
          latest-kernel = tests.mkEnforcingPart "core" "latest-kernel" {
            boot.kernelPackages = pkgs.linuxPackages_latest;
          };
          # the looser settings: one tier of store trust, and Nix for logins
          # mapped to confined SELinux users
          enforcing-trust-everything = tests.mkEnforcing "enforcing-trust-everything" {
            security.selinux = {
              store.trust = "everything";
              nixForConfinedLogins = true;
            };
          };
          # GNOME on Wayland, GDM autologin: session, apps and desktop services
          # in their domains, no denials across a reboot.
          desktop = tests.mkDesktop "enforcing";
          desktop-staff = tests.mkDesktopStaff;
          # the same for KDE Plasma 6 with SDDM
          desktop-plasma = tests.mkPlasma "enforcing";
          # podman, docker and libvirt: containers and guests in container_t and
          # svirt_t, each with categories of its own
          containers = tests.mkContainers "containers";
          # Fedora's per-package policy modules, their services at work
          package-modules = tests.mkPackageModules "package-modules";
          # daemons whose directories have other names on NixOS than on Fedora
          services = tests.mkServices "services";
          # services that need a file, a socket or a port that Fedora has elsewhere
          service-paths = tests.mkServicePaths "service-paths";
          # and Xfce on X11 with LightDM
          desktop-xfce = tests.mkXfce "enforcing";
          # a tmpfs root with impermanence's layout: the one-off relabel
          impermanence = tests.mkImpermanence "impermanence";
          # file systems the initrd does not mount, and btrfs subvolumes
          # that are not mount points: the one-off relabel reaches them
          relabel-mounts = tests.mkRelabelMounts "relabel-mounts";
          # NixOS' /etc overlay with userborn: mutable (the enforcing test on
          # it), and immutable
          etc-overlay = tests.mkEtcOverlay "etc-overlay";
          etc-overlay-immutable = tests.mkEtcOverlayImmutable "etc-overlay-immutable";
          # nixos-init in place of activation at boot, on the immutable overlay
          nixos-init = tests.mkNixosInit "nixos-init";
          # a live switch from a system without SELinux to one with it
          first-switch = tests.firstSwitch;
          # the first boot when labelling fails or is cut off
          first-boot = tests.firstBoot;
          # nixos-enter into another installation leaves the host's SELinux
          # alone. CI's list of VM jobs is kept by hand: this job also runs
          # upgrade-rollback, until that has a job of its own.
          nixos-enter = pkgs.linkFarm "selinux-nixos-enter-and-upgrade" {
            nixos-enter = tests.nixosEnter;
            upgrade-rollback = tests.mkUpgrade "upgrade-rollback";
          };
          # an upgrade from the previous release (prevModule), a reboot, the
          # rollback to it and a reboot, and the upgrade again
          upgrade-rollback = tests.mkUpgrade "upgrade-rollback";
          # an image built by image.repart, the store an erofs partition
          # labelled while it is built; and the same as a dm-verity /usr
          image-store = tests.mkImage "image-store";
          image-store-verity = tests.mkImageVerity "image-store-verity";
        }
      );

      formatter = forAllSystems (pkgs: pkgs.nixfmt);

      # `nix develop`, or direnv with .envrc: the linters the pre-commit hooks
      # and CI run (`just lint`), and the hooks themselves.
      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [
            git
            just
            pre-commit
            nixfmt
            deadnix
            statix
            ruff
            python3
            attr # getfattr, for just test-applier
            # the module's setfiles, for tests/relabel-glob.py, setfiles-contract.py
            # and relabel-setup.sh
            (callPackage ./pkgs/setfiles { })
            shellcheck
            actionlint
            zizmor
          ];
          # tests/selinux-lib.py and tests/selinux-why.py look up file contexts with it
          LIBSELINUX = "${pkgs.libselinux.out}/lib/libselinux.so.1";
          # A fresh clone has no git hooks: install them on first entry.
          shellHook = ''
            if git rev-parse --git-dir >/dev/null 2>&1; then
              hooks_dir="$(git rev-parse --git-path hooks)"
              if [ ! -x "$hooks_dir/pre-commit" ] \
                || [ ! -x "$hooks_dir/pre-push" ] \
                || [ ! -x "$hooks_dir/commit-msg" ]; then
                pre-commit install --install-hooks \
                  --hook-type pre-commit \
                  --hook-type pre-push \
                  --hook-type commit-msg
              fi
              git config commit.template .gitmessage
            fi
          '';
        };
      });
    };
}
