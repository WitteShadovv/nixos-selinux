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
          # A script that links a system's policy again with neverallow
          # checking on (its build does not check them: expand-check = 0, as on
          # Fedora). It fails when the rules that break one are not exactly
          # Fedora's own, listed in tests/neverallow-upstream.txt: whatever
          # module adds the rule (nixos, nixos_builds, nixos_sysctl_user, an
          # extra module), and also when a policy update breaks a new one.
          checkNeverallow =
            config:
            let
              inherit (config.security.selinux) policy;
            in
            pkgs.writeShellScript "check-neverallow" ''
              set -eu
              export PATH=${
                lib.makeBinPath (
                  with pkgs;
                  [
                    coreutils
                    gnugrep
                    gnused
                    gawk
                    diffutils
                    policycoreutils
                    fakeroot
                    libselinux.bin
                    libsepol.bin
                  ]
                )
              }:$PATH
              cd "$(mktemp -d)"
              mkdir -p root/var/lib root/etc
              cp -r ${policy.package}/var/lib/selinux root/var/lib/
              cp -r ${policy.package}/etc/selinux root/etc/
              chmod -R u+w root
              sed 's/^expand-check = 0$/expand-check = 1/' ${policy.package.semanageConf} > semanage.conf
              grep -qx 'expand-check = 1' semanage.conf
              # -v: every rule broken, and where the allow rules that break it are
              fakeroot semodule -g $PWD/semanage.conf -p $PWD/root -n -s targeted -v -B > out.txt 2>&1 || true
              echo "neverallow rules broken: $(grep -c 'neverallow check failed' out.txt)"
              # one line per allow rule and neverallow rule it breaks:
              # "module: (allow ...) breaks (neverallow ...)", the neverallow
              # rule's generated attribute names (base_typeattr_N) as *
              awk '
                /^neverallow check failed/ { getline; na = $0; sub(/^ +/, "", na); gsub(/[a-z0-9_]+_typeattr_[0-9]+/, "*", na); next }
                /^ *allow at / { m = $0; sub(/.*\/modules\/[0-9]+\//, "", m); sub(/\/.*/, "", m); getline; r = $0; sub(/^ +/, "", r); print m ": " r " breaks " na }
              ' out.txt | sort -u > broken
              grep -v '^#' ${./tests/neverallow-upstream.txt} | sed '/^$/d' | sort -u > expected
              if ! diff -u expected broken; then
                echo "The rules that break a neverallow rule (+) are not the ones" >&2
                echo "tests/neverallow-upstream.txt expects (-)." >&2
                echo "A rule of this module's or of policy.extraModules must not break one." >&2
                echo "After a policy update: review the change, then update the list." >&2
                exit 1
              fi
            '';
          # The module's shell code where the PATH is short: its activation
          # snippets (NixOS's activation PATH has no sed: once a bare sed there
          # failed every switch), the scripts of its units in the initrd (/bin
          # there is the initrd's) and after it (the unit's PATH), and every
          # script these name by store path. Each command must be a builtin, a
          # function, a store path or on that PATH (tests/bare-commands.py).
          # Checked: the minimal system, and with checks.domains = "warn".
          bareCommands =
            let
              # what one definition sets, without mkIf, mkMerge, mkBefore, mkForce
              values =
                v:
                let
                  t = v._type or "";
                in
                if t == "if" then
                  lib.optionals v.condition (values v.content)
                else if t == "merge" then
                  lib.concatMap values v.contents
                else if t == "order" || t == "override" then
                  values v.content
                else
                  [ v ];
              strings = v: lib.concatMap (x: map toString (lib.toList x)) (values v);
              # this module's definitions of an option, from every file in modules/.
              # (None at all means that they moved and this check reads nothing.)
              ours =
                opt:
                let
                  defs = lib.filter (d: lib.hasPrefix "${toString ./modules}/" d.file) opt.definitionsWithLocations;
                in
                assert lib.assertMsg (
                  defs != [ ]
                ) "bare-commands: no file in modules/ sets ${lib.showOption opt.loc}";
                lib.concatMap (d: values d.value) defs;
              contexts =
                sys:
                let
                  inherit (sys) config options;
                  initrd = config.boot.initrd.systemd;
                  units =
                    where: opt: pathOf: dirs:
                    let
                      defs = ours opt;
                      names = lib.unique (lib.concatMap lib.attrNames defs);
                      unit =
                        name:
                        let
                          svc = lib.concatMap (d: lib.optionals (d ? ${name}) (values d.${name})) defs;
                          sc = lib.concatMap (s: values (s.serviceConfig or { })) svc;
                        in
                        {
                          where = "${where} ${name}";
                          path = pathOf name;
                          inherit dirs;
                          scripts = lib.concatMap (
                            s:
                            lib.concatMap (a: strings (s.${a} or [ ])) [
                              "script"
                              "preStart"
                              "postStart"
                              "reload"
                              "preStop"
                              "postStop"
                            ]
                          ) svc;
                          refs = lib.concatMap (
                            s: lib.concatMap strings (lib.attrValues (lib.filterAttrs (k: _: lib.hasPrefix "Exec" k) s))
                          ) sc;
                        };
                    in
                    map unit names;
                in
                map (name: {
                  where = "activation snippet ${name}";
                  activation = config.system.activationScripts.script;
                  scripts = [ config.system.activationScripts.${name}.text ];
                }) (lib.unique (lib.concatMap lib.attrNames (ours options.system.activationScripts)))
                ++
                  units "initrd unit" options.boot.initrd.systemd.services
                    (name: initrd.services.${name}.environment.PATH or "/bin:/sbin")
                    # nixpkgs after 2026-12-13 merges /usr in the initrd: /bin
                    # and /sbin are links to usr/bin, and only /usr/bin is in
                    # contents
                    {
                      "/bin" = (initrd.contents."/bin" or initrd.contents."/usr/bin").source;
                      "/sbin" = (initrd.contents."/sbin" or initrd.contents."/usr/bin").source;
                    }
                ++ units "unit" options.systemd.services (
                  name: config.systemd.services.${name}.environment.PATH
                ) { };
              # A larger system: the options and services whose snippets and
              # units only exist when enabled (two-tier store, the relabel after
              # a setup script, a staff_u login, services with rules of their
              # own), and one with an immutable /etc overlay and userborn.
              larger = (minimal system).extendModules {
                modules = [
                  {
                    security.selinux = {
                      mode = "enforcing";
                      logins.alice = "staff_u";
                    };
                    users.users.alice = {
                      isNormalUser = true;
                      uid = 1000;
                      extraGroups = [ "wheel" ];
                    };
                    services = {
                      nginx.enable = true;
                      postfix.enable = true;
                      printing.enable = true;
                      usbguard.enable = true;
                      nscd.enableNsncd = true;
                      haproxy = {
                        enable = true;
                        config = "";
                      };
                      colord.enable = true;
                      openssh.enable = true;
                      postgresql.enable = true;
                      resolved.enable = false;
                    };
                    networking.networkmanager.enable = true;
                    networking.resolvconf.enable = true;
                    security.auditd.enable = true;
                    virtualisation.docker.enable = true;
                    virtualisation.libvirtd.enable = true;
                  }
                ];
              };
              etcOverlay = (minimal system).extendModules {
                modules = [
                  {
                    system.etc.overlay = {
                      enable = true;
                      mutable = false;
                    };
                    services.userborn.enable = true;
                    boot.initrd.systemd.enable = true;
                  }
                ];
              };
              spec = pkgs.writeText "bare-commands.json" (
                builtins.toJSON (
                  contexts (minimal system)
                  ++ contexts (
                    (minimal system).extendModules {
                      modules = [ { security.selinux.checks.domains = "warn"; } ];
                    }
                  )
                  ++ contexts larger
                  ++ contexts etcOverlay
                )
              );
            in
            pkgs.runCommand "selinux-bare-commands"
              {
                nativeBuildInputs = [ pkgs.python3 ];
                passthru = { inherit spec; };
              }
              ''
                ${pkgs.bashInteractive}/bin/bash -c 'compgen -b; compgen -k' > builtins
                python3 -I ${./tests/bare-commands.py} ${spec} builtins ${pkgs.shfmt}/bin/shfmt
                touch $out
              '';
          # shellcheck on the module's shell code with Nix's values filled in,
          # as it runs (a bug such as `$mode''${bit}`, which is another variable
          # once Nix fills in the bit, shows only there): every script
          # bareCommands reads, and what it does not: the login hook
          # (environment.extraInit) and the wrappers a system has in
          # selinux/. Warnings and errors fail it.
          generatedShell =
            let
              c = (minimal system).config;
            in
            pkgs.runCommand "selinux-generated-shell"
              {
                nativeBuildInputs = [
                  pkgs.python3
                  pkgs.shellcheck
                ];
              }
              ''
                mkdir dump
                ${pkgs.bashInteractive}/bin/bash -c 'compgen -b; compgen -k' > builtins
                python3 -I ${./tests/bare-commands.py} ${bareCommands.spec} builtins ${pkgs.shfmt}/bin/shfmt dump > /dev/null
                cp ${pkgs.writeText "login-hook" c.environment.extraInit} dump/login-hook.sh
                echo "login-hook.sh: environment.extraInit" >> dump/index
                # and the shell scripts the hook runs (the login notice)
                for p in $(grep -o '/nix/store/[a-z0-9]\{32\}-[^ ;"]*' dump/login-hook.sh | sort -u); do
                  if head -n1 "$p" | grep -q '^#!.*/\(ba\)\?sh$'; then
                    n=login-$(basename "$p").sh
                    cp "$p" "dump/$n"
                    echo "$n: $p" >> dump/index
                  fi
                done
                cat dump/index
                # SC2194, SC2050: a `case` or test over words Nix filled in (file
                # system types, the mode bit); SC1007: `a= b=` on purpose, empty values
                lint() { shellcheck -s bash -S warning -e SC2194,SC2050,SC1007 "$@"; }
                # the check sees a variable that is never set: the bug above
                printf 'if [ "$_selinux_mode1" = 1 ]; then :; fi\n' > planted.sh
                if lint planted.sh > /dev/null; then
                  echo "shellcheck missed a variable that is never set" >&2
                  exit 1
                fi
                status=0
                while IFS=: read -r f where; do
                  # NixOS's activation script sets systemConfig for its snippets
                  case "$where" in
                    " activation snippet "*) sed -i '1i systemConfig=/run/current-system' "dump/$f" ;;
                  esac
                  lint "dump/$f" || status=1
                done < dump/index
                for f in ${c.system.build.toplevel}/selinux/{apply-labels,relabel}; do
                  echo "$f"
                  lint "$f" || status=1
                done
                if [ $status != 0 ]; then exit 1; fi
                # The labeller's wrapper: help is help and no run, and nothing
                # that is no system gets past it (tests/system-argument.sh)
                apply=${c.system.build.toplevel}/selinux/apply-labels
                for args in --help -h "${c.system.build.toplevel} --help"; do
                  $apply $args > help
                  grep -e --add-only help
                done
                for args in "" --deep /etc; do
                  if $apply $args 2> refused; then exit 1; fi
                  grep -F "is no NixOS system" refused
                done
                touch $out
              '';
          # The example in docs/recipes.md, "A rule of your own", as it stands there.
          ownRule =
            let
              after = mark: text: lib.concatStringsSep mark (lib.tail (lib.splitString mark text));
              section = after "\n## A rule of your own\n" (builtins.readFile ./docs/recipes.md);
              example = lib.head (lib.splitString "```" (after "```nix\n" section));
            in
            assert lib.hasInfix "policy.extraRules" example;
            import (builtins.toFile "own-rule.nix" "{ ${example} }");
          # The minimal system with each option away from its default, one at a
          # time.
          optionVariants = {
            own-rule = [ ownRule ];
            mode-permissive = [ { security.selinux.mode = "permissive"; } ];
            no-selinux-coreutils = [ { security.selinux.selinuxCoreutils = false; } ];
            nnp-init = [ { security.selinux.policy.nnpTransitions = "init"; } ];
            nnp-all = [ { security.selinux.policy.nnpTransitions = "all"; } ];
            disable-dontaudit = [ { security.selinux.policy.disableDontaudit = true; } ];
            no-nix-daemon-domain = [ { security.selinux.nixDaemonDomain = false; } ];
            no-nix-build-domain = [ { security.selinux.nixBuildDomain = false; } ];
            no-nix = [ { nix.enable = false; } ];
            lix = [ { nix.package = pkgs.lix; } ];
            no-relabel-after-setup = [ { security.selinux.relabelAfterSetup = false; } ];
            nix-for-confined-logins = [ { security.selinux.nixForConfinedLogins = true; } ];
            trust-everything = [ { security.selinux.store.trust = "everything"; } ];
            no-canonical-links = [ { security.selinux.store.canonicalLinks = false; } ];
            read-only-image = [ { security.selinux.store.readOnlyImage = true; } ];
            domains-warn = [ { security.selinux.checks.domains = "warn"; } ];
            domains-off = [ { security.selinux.checks.domains = "off"; } ];
          };
          # Evaluation only: a nixpkgs change that makes an assertion (the
          # fall-open checks above all) fire on a valid configuration fails here,
          # not on a user's machine. drvPath evaluates the whole system and builds
          # nothing. (Part of checks.assertions.) checks.policy-variants builds
          # their policies.
          optionMatrix =
            let
              drvPath =
                modules:
                builtins.unsafeDiscardStringContext
                  ((minimal system).extendModules { inherit modules; }).config.system.build.toplevel.drvPath;
            in
            lib.concatLines (lib.mapAttrsToList (name: modules: "${name} ${drvPath modules}") optionVariants);
          # Evaluation only, as optionMatrix: each file in examples/ on a
          # minimal system, the template's selinux.nix, the list of modules
          # its flake.nix gives nixosSystem (nix flake init -t), and the demo VM's
          # launcher (nix run .#demo-vm) with the VM in it. (Part of
          # checks.assertions.)
          examples =
            let
              base = lib.nixosSystem {
                modules = [
                  module
                  {
                    nixpkgs.hostPlatform = system;
                    boot.loader.grub.enable = false;
                    fileSystems."/" = lib.mkDefault {
                      device = "/dev/vda";
                      fsType = "ext4";
                    };
                    system.stateVersion = lib.trivial.release;
                  }
                ];
              };
              drvPath = c: builtins.unsafeDiscardStringContext c.config.system.build.toplevel.drvPath;
              # (a real machine starts permissive: a wrong label can lock its user out)
              example =
                file:
                let
                  c = base.extendModules { modules = [ file ]; };
                in
                assert lib.assertMsg (
                  c.config.security.selinux.mode == "permissive"
                ) "${toString file}: does not start with mode = \"permissive\"";
                drvPath c;
              template = import ./templates/default/flake.nix;
              # the template's flake, with a nixosSystem that returns its modules
              templateModules =
                (template.outputs {
                  nixpkgs.lib.nixosSystem = args: args.modules;
                  nixos-selinux.nixosModules.default = "module";
                }).nixosConfigurations.myhost;
              # nix flake init renders the welcome text as Markdown, which
              # joins a command continued with a backslash into the prose
              welcomeLines = lib.splitString "\n" inputs.self.templates.default.welcomeText;
            in
            assert
              templateModules == [
                ./templates/default/configuration.nix
                "module"
                ./templates/default/selinux.nix
              ];
            assert lib.assertMsg (lib.all (l: !lib.hasSuffix "\\" l) welcomeLines)
              "templates.default.welcomeText: a line ends in a backslash; put the command on one line in a fenced block";
            # flakes are off on a machine that starts with the template
            assert lib.assertMsg (lib.all (
              l: lib.hasInfix "nix flake" l -> lib.hasInfix "--extra-experimental-features" l
            ) welcomeLines) "templates.default.welcomeText: nix flake without --extra-experimental-features";
            assert lib.assertMsg (lib.hasInfix "nixos-selinux.url = \"${template.inputs.nixos-selinux.url}\"" (
              builtins.readFile ./README.md
            )) "templates/default/flake.nix: not the version of nixos-selinux that the README names";
            lib.concatLines (
              map (name: "${name} ${example ./examples/${name}.nix}") [
                "desktop-permissive"
                "server"
                "impermanence"
                "confined-admin"
              ]
              ++ [
                "template ${example ./templates/default/selinux.nix}"
                "demo-vm ${builtins.unsafeDiscardStringContext (demoVm pkgs).drvPath}"
              ]
            );
        in
        {
          # evaluates and builds a whole system with SELinux (no VM)
          minimal-system = (minimal system).config.system.build.toplevel;
          bare-commands = bareCommands;
          generated-shell = generatedShell;
          # upstream-proposals/nixpkgs: each draft applies to the pinned nixpkgs
          # and evaluates (apply and evaluate only, no package build)
          upstream-drafts = import ./upstream-proposals/nixpkgs/check.nix { inherit pkgs nixpkgs; };
          # The build probes' system call numbers (tests/lab.py), against the
          # kernel headers of both architectures the VM tests run on.
          syscall-numbers =
            pkgs.runCommand "selinux-syscall-numbers" { nativeBuildInputs = [ pkgs.python3 ]; }
              ''
                python3 -I ${./tests/syscall-numbers.py} ${./tests/lab.py} \
                  x86_64=${pkgs.pkgsCross.gnu64.linuxHeaders} \
                  aarch64=${pkgs.pkgsCross.aarch64-multiplatform.linuxHeaders}
                touch $out
              '';
          # The build-time domain check fails the build when a service would
          # run outside the domain upstream has for it. libvirt-guests is one
          # the check reports and the module accepts (Fedora runs that script
          # unconfined as well); without that exception the build must fail.
          # With checks.domains = "warn" the same system builds, and its activation
          # prints the report it links (once a loop: the report depends on the
          # labels, which depend on what the activation script refers to).
          # It lists what runs unconfined anyway (libvirt-guests) in domains/unconfined.
          # It also stands on the types kept in the store: if Fedora
          # renames an attribute, or a type the module relies on leaves it,
          # every program would fold into bin_t and every daemon would run
          # unconfined. tools/keep-types.sh must fail then, naming what is gone.
          domain-check =
            let
              policy = (minimal system).config.security.selinux.policy.package;
              strict = (minimal system).extendModules {
                modules = [
                  {
                    virtualisation.libvirtd.enable = true;
                    security.selinux.checks.ignoreUnits = lib.mkForce [ ];
                  }
                ];
              };
              failed = pkgs.testers.testBuildFailure strict.config.security.selinux.domainReport;
              warned =
                (strict.extendModules {
                  modules = [ { security.selinux.checks.domains = "warn"; } ];
                }).config.system.build.toplevel;
            in
            pkgs.runCommand "selinux-domain-check" { nativeBuildInputs = [ pkgs.setools ]; } ''
              # (CI builds this check: it stands for bare-commands and
              # generated-shell as well)
              test -e ${bareCommands}
              test -e ${generatedShell}
              p=$(echo ${policy}/etc/selinux/targeted/policy/policy.*)
              keep() { bash ${./tools/keep-types.sh} "$p" kept --generic-attr base_ro_file_type "$@"; }
              anchors="--anchor init_exec_t --anchor sshd_exec_t --anchor shell_exec_t --anchor systemd_unit_file_t"
              # the attributes and anchors the module uses: fine
              keep --attr entry_type --attr systemd_unit_file_type $anchors
              grep -qx sshd_exec_t kept
              # an attribute the policy no longer has
              if keep --attr entry_type --attr systemd_unit_file_type --attr no_such_attribute $anchors 2> err; then
                echo "keep-types accepted an attribute the policy does not have" >&2
                exit 1
              fi
              cat err
              grep -q "no_such_attribute.*renamed" err
              # an anchor type the attributes no longer give (here: no entry_type)
              if keep --attr systemd_unit_file_type $anchors 2> err; then
                echo "keep-types accepted a result without init_exec_t" >&2
                exit 1
              fi
              cat err
              grep -q "init_exec_t.*renamed" err
              # --drop: Munin's unconfined plugins, and a type that is gone
              munin=unconfined_munin_plugin_exec_t
              keep --attr entry_type --attr systemd_unit_file_type $anchors
              grep -qx $munin kept
              keep --attr entry_type --attr systemd_unit_file_type $anchors --drop $munin
              if grep -x $munin kept; then exit 1; fi
              if keep --attr entry_type --attr systemd_unit_file_type --drop no_such_exec_t 2> err; then
                echo "keep-types accepted a type to drop that the policy does not have" >&2
                exit 1
              fi
              cat err
              grep -q "no_such_exec_t.*renamed" err
              grep -Eq '^(UNCONFINED|DENIED) libvirt-guests.service' ${failed}/testBuildFailure.log
              grep -q 'checks.ignoreUnits' ${failed}/testBuildFailure.log
              grep -Eq '^(UNCONFINED|DENIED) libvirt-guests.service' ${warned}/selinux/domains/problems
              # the switch prints them: the activation's warnings script, run
              # with no PATH (the activation script's own has no sed, once a
              # bare sed there failed every switch), against the system
              w=$(grep -o '/nix/store/[a-z0-9]*-selinux-activation-warnings' ${warned}/activate | head -n1)
              test -n "$w"
              env -i "$w" ${warned} 2> warnings
              cat warnings
              grep -q 'would not run as the upstream policy intends' warnings
              grep -Eq '^  (UNCONFINED|DENIED) libvirt-guests.service' warnings
              if grep -q 'command not found' warnings; then exit 1; fi
              # what runs unconfined anyway, as information
              grep -Pq '^libvirt-guests.service\tunconfined_service_t\t' ${warned}/selinux/domains/unconfined
              touch $out
            '';
          # The service matrix (roadmap C1, tests/service-matrix.nix): many
          # service modules at once, never booted. The domain check over all of
          # them fails the build when a service would run outside the domain
          # upstream has for it.
          service-matrix = serviceMatrix.config.security.selinux.domainReport;
          # May those services use the directories and files that they have on
          # NixOS (tests/service-access.py)?
          service-access =
            let
              inherit (serviceMatrix) config;
            in
            pkgs.runCommand "selinux-service-access" { nativeBuildInputs = [ pkgs.python3 ]; } ''
              policy=${config.security.selinux.policy.package}/etc/selinux/targeted
              TOOLS=${./tools} PYTHONPATH=${pkgs.setools}/${pkgs.python3.sitePackages} \
              python3 ${./tests/service-access.py} \
                ${config.security.selinux.domainReport}/report.json \
                ${config.system.build.etc}/etc $(echo $policy/policy/policy.*) \
                $policy/contexts/files/file_contexts ${pkgs.libselinux.out}/lib/libselinux.so.1 \
                ${./tests/service-access-known.txt} > found || { cat found >&2; exit 1; }
              touch $out
            '';
          # The notices at login and in interactive shells: the hook parses in
          # every shell's generated files (bash, zsh, and fish through
          # babelfish, which once turned `read` and `{ }` into something
          # else), and on a fake tree each shell prints what it should, to
          # the terminal only, and once.
          login-notice =
            let
              with' =
                mode:
                ((minimal system).extendModules {
                  modules = [
                    {
                      security.selinux.mode = mode;
                      programs.zsh.enable = true;
                      programs.fish = {
                        enable = true;
                        useBabelfish = true;
                      };
                    }
                  ];
                }).config;
              enforcing = with' "enforcing";
              permissive = with' "permissive";
              files = config: {
                inherit (config.system.build) setEnvironment;
                bashrc = pkgs.writeText "bashrc" config.environment.etc.bashrc.text;
                zshrc = pkgs.writeText "zshrc" config.environment.etc.zshrc.text;
                fishEnv = config.environment.etc."fish/setEnvironment.fish".source;
                fishInteractive = config.environment.etc."fish/interactiveShellInit.fish".source;
              };
              e = files enforcing;
              p = files permissive;
            in
            pkgs.runCommand "selinux-login-notice"
              {
                nativeBuildInputs = with pkgs; [
                  zsh
                  fish
                  babelfish
                  util-linux
                ];
              }
              ''
                set -eu
                export HOME=$PWD
                # every generated file parses
                for f in ${e.setEnvironment} ${e.bashrc}; do bash -n $f; grep -q selinux-login-notice $f; done
                for f in ${e.setEnvironment} ${e.zshrc}; do zsh -n $f; grep -q selinux-login-notice $f; done
                for f in ${e.fishEnv} ${e.fishInteractive}; do fish -n $f; grep -q selinux-login-notice $f; done
                babelfish < ${e.setEnvironment} | fish -n

                # the hook of each system, with its script reading a fake tree
                # and a fake `id`
                T=$PWD/tree
                mkdir -p bin
                printf '#!/bin/sh\ncase "$1" in -un) echo "$FAKE_USER" ;; -Gn) echo "$FAKE_GROUPS" ;; esac\n' > bin/id
                chmod +x bin/id
                export PATH=$PWD/bin:$PATH
                hook() {
                  script=$(grep -o '/nix/store/[^ ;]*-selinux-login-notice' $1 | head -1)
                  sed -e "s|^sys=.*|sys=$T/sys|" -e "s|^state=.*|state=$T/state|" \
                    -e "s|^booted=.*|booted=$T/booted|" \
                    -e "s|^first=.*|first=$T/first|" \
                    -e "s|^unlabelled=.*|unlabelled=$T/unlabelled|" \
                    -e "s|^check=.*|check=$T/check|" $script > $2-notice
                  chmod +x $2-notice
                  grep -m1 -F "$script" $1 | sed "s|$script|$PWD/$2-notice|" > $2.sh
                  babelfish < $2.sh > $2.fish
                }
                hook ${e.setEnvironment} e
                hook ${p.setEnvironment} p
                # in: system, shell, user, groups; out: terminal text, stdout
                run() {
                  case $2 in
                    fish) cmd="fish --no-config $1.fish" ;;
                    *) cmd="$2 $1.sh" ;;
                  esac
                  FAKE_USER=$3 FAKE_GROUPS=$4 script -qec "$cmd > stdout" /dev/null > tty
                  [ ! -s stdout ] || { echo "$2: stdout: $(cat stdout)" >&2; exit 1; }
                }
                expect() { grep -qF "$1" tty || { echo "$shell: no '$1' in: $(cat tty)" >&2; exit 1; }; }
                expect_not() { ! grep -qF "$1" tty || { echo "$shell: '$1' in: $(cat tty)" >&2; exit 1; }; }
                tree() { rm -rf $T; mkdir -p $T/sys $T/state $T/booted/selinux; touch $T/booted/selinux/apply-labels; }
                for shell in bash zsh fish; do
                  # enforcing, relabel pending: the note to an administrator only
                  tree; echo 1 > $T/sys/enforce; touch $T/state/relabel-pending
                  run e $shell alice "users wheel"
                  expect "To apply them: sudo touch /var/lib/selinux/autorelabel"
                  expect_not "WARNING"
                  run e $shell bob users
                  expect_not "SELinux"
                  # selinux-self-check found something: to administrators
                  rm $T/state/relabel-pending; touch $T/check
                  run e $shell alice "users wheel"
                  expect "To see which: sudo selinux-audit"
                  run e $shell bob users
                  expect_not "SELinux"
                  rm $T/check
                  # the configured mode is not the one that runs
                  echo 0 > $T/sys/enforce
                  run e $shell bob users
                  expect "Note: SELinux runs permissive, the configuration says enforcing"
                  # the boot that labelled the files for the first time: to
                  # everyone, with a warning only where the labelling failed
                  # (the state directory is root's: to others it says nothing)
                  mkdir $T/first; touch $T/state/.relabelled
                  run e $shell bob users
                  expect "Reboot to turn enforcing on."
                  expect_not "WARNING"
                  expect_not "the configuration says"
                  rm $T/state/.relabelled
                  run e $shell bob users
                  expect "WARNING: labelling the files failed."
                  # the store alone
                  touch $T/state/.relabelled $T/unlabelled
                  run e $shell bob users
                  expect "WARNING: labelling the files failed."
                  rm $T/unlabelled
                  # given up: said once, and not that nothing tries it again
                  # where the next boot does (autorelabel)
                  touch $T/state/.relabelled $T/state/relabel-gave-up $T/state/autorelabel
                  run e $shell alice "users wheel"
                  expect "WARNING: labelling the files failed."
                  expect_not "is not tried again"
                  rm $T/state/autorelabel
                  run e $shell alice "users wheel"
                  expect "is not tried again"
                  rm $T/state/relabel-gave-up
                  # no longer once it enforces, nor where permissive is configured
                  echo 1 > $T/sys/enforce
                  run e $shell bob users
                  expect_not "SELinux"
                  echo 0 > $T/sys/enforce
                  run p $shell bob users
                  expect_not "SELinux"
                  rmdir $T/first
                  # permissive as configured: the reminder, to administrators
                  run p $shell root root
                  expect "Note: SELinux is permissive, as configured"
                  run p $shell bob users
                  expect_not "SELinux"
                  # not active: expected after the first switch, else a warning
                  rm $T/sys/enforce
                  run e $shell bob users
                  expect "WARNING: SELinux is configured but not active"
                  rm $T/booted/selinux/apply-labels
                  run e $shell bob users
                  expect "SELinux is configured and starts with the next boot"
                  expect_not "WARNING"
                  # once: not again where the hook already ran
                  __SELINUX_NOTICE_DONE=1 run e $shell bob users
                  expect_not "SELinux"
                  # not without a terminal
                  case $shell in fish) $shell --no-config e.fish 2> err ;; *) $shell e.sh 2> err ;; esac
                  [ ! -s err ] || { echo "$shell: printed without a terminal: $(cat err)" >&2; exit 1; }
                done
                # a shell that treats an unset variable as an error (set -u)
                for shell in "bash -u" "zsh -u"; do
                  tree; echo 1 > $T/sys/enforce; touch $T/state/relabel-pending
                  run e "$shell" alice "users wheel"
                  expect "To apply them: sudo touch /var/lib/selinux/autorelabel"
                done
                touch $out
              '';
          # On a boot with SELinux off, the relabel after a service's setup script
          # (relabelAfterSetup) does nothing and succeeds (setfiles would fail on
          # a file system without xattrs).
          # The build sandbox has no selinuxfs, so SELinux is off there.
          relabel-paths-disabled =
            let
              inherit
                ((minimal system).extendModules {
                  modules = [
                    {
                      systemd.services.probe = {
                        script = "true";
                        preStart = "mkdir -p /var/lib/probe/missing";
                      };
                    }
                  ];
                })
                config
                ;
              unit = config.systemd.units."probe.service".unit;
            in
            pkgs.runCommand "selinux-relabel-paths-disabled" { } ''
              set -eu
              if ${lib.getBin pkgs.libselinux}/bin/selinuxenabled; then
                echo "SELinux is on in the build sandbox: nothing to check"
                touch $out
                exit 0
              fi
              setup=$(grep -o '/nix/store/[^ ]*-selinux-relabel-setup' ${unit}/probe.service | head -1)
              script=$(grep -o '/nix/store/[^ ]*-selinux-relabel-paths' "$setup" | head -1)
              out_=$($script /var/lib/probe/missing)
              echo "$out_"
              [ "$out_" = "selinux-relabel-paths: SELinux is disabled, not relabelling /var/lib/probe/missing" ]
              touch $out
            '';
          # A package that ships a program named passwd gets shadow's passwd_exec_t
          # by its name; the labels' collisions.tsv must name it next to shadow.
          # A file system's mount helper (mount_exec_t from any package, as on
          # Fedora) is listed but expected.
          collisions =
            let
              fake = pkgs.writeShellScriptBin "passwd" "echo not the real passwd";
              helper = pkgs.writeShellScriptBin "mount.fakefs" "echo a mount helper";
              labels =
                ((minimal system).extendModules {
                  modules = [
                    {
                      environment.systemPackages = [
                        fake
                        helper
                      ];
                    }
                  ];
                }).config.security.selinux.labels;
            in
            pkgs.runCommand "selinux-collisions" { } ''
              cat ${labels}/collisions.tsv
              grep -P '^passwd_exec_t\tpasswd\tCOLLISION\t${fake}/bin/passwd$' ${labels}/collisions.tsv
              grep -P '^passwd_exec_t\tshadow\tCOLLISION\t/nix/store/[^\t]*/bin/passwd$' ${labels}/collisions.tsv
              grep -P '^mount_exec_t\tmount.fakefs\tCOLLISION\t${helper}/bin/mount.fakefs$' ${labels}/collisions.tsv
              # the build and the switch name only collisions that are not
              # expected: here the second passwd and the real one, nothing else
              cat ${labels}/unexpected-collisions.tsv
              [ "$(cut -f1,2 ${labels}/unexpected-collisions.tsv | sort -u)" = "$(printf 'passwd_exec_t\tpasswd\npasswd_exec_t\tshadow')" ]
              touch $out
            '';
          # Template units are checked through the instances the system names,
          # under the instance's name (what selinux-audit compares with): one
          # named in a Wants= line, one in a .wants/ directory with a drop-in of
          # its own, getty@tty1 (Wants=autovt@tty1, an alias of getty@). A
          # template no instance of which is named is not in the report.
          domain-templates =
            let
              withTemplates = (minimal system).extendModules {
                modules = [
                  (
                    { pkgs, ... }:
                    {
                      systemd = {
                        services = {
                          "probe@".serviceConfig.ExecStart = "${pkgs.nginx}/bin/nginx -c /etc/probe/%i.conf";
                          "probe@two" = {
                            overrideStrategy = "asDropin";
                            wantedBy = [ "multi-user.target" ];
                            serviceConfig.ExecStart = [
                              ""
                              "${pkgs.coreutils}/bin/sleep %I"
                            ];
                          };
                          "lonely@".serviceConfig.ExecStart = "${pkgs.nginx}/bin/nginx";
                        };
                        targets.multi-user.wants = [ "probe@one.service" ];
                      };
                    }
                  )
                ];
              };
              report = withTemplates.config.security.selinux.domainReport;
            in
            pkgs.runCommand "selinux-domain-templates" { nativeBuildInputs = [ pkgs.jq ]; } ''
              r=${report}/report.json
              cat ${report}/report.txt
              jq -e '."probe@one.service".domain == "httpd_t"' $r
              jq -e '."probe@two.service".program | test("coreutils")' $r
              jq -e '."getty@tty1.service".domain == "getty_t"' $r
              # no template, and no alias, under its own name
              jq -e 'keys | map(select(test("^(lonely|probe|getty|autovt)@\\.|^autovt@"))) == []' $r
              if grep -E 'lonely@|autovt@' ${report}/report.txt; then exit 1; fi
              touch $out
            '';
          # The policy of each option variant, built. That compiles its rules and
          # checks its file contexts, which an evaluation can't. In 0.2.0 the
          # policy did not build with Lix: a type was defined for confined builds
          # only, and a file context needed it always.
          policy-variants = pkgs.linkFarm "selinux-policy-variants" (
            lib.mapAttrs (
              _: modules:
              ((minimal system).extendModules { inherit modules; }).config.security.selinux.policy.package
            ) optionVariants
          );
          # Port labels and permissive domains go where semanage puts them
          # (ports.local, a permissive_<type> module), and the policy has them:
          # a port label of its own ahead of the policy's for the same port.
          # Fedora's per-package modules are linked, but one set to null.
          # A `%group` login mapping builds, and labels its members' homes.
          policy-options =
            let
              policy =
                ((minimal system).extendModules {
                  modules = [
                    {
                      # dave by `extraGroups`, erin by `members`, frank by his
                      # primary group; gina has no uid and hank no mapped group (no
                      # entries of their own)
                      users.users = {
                        dave = {
                          isNormalUser = true;
                          uid = 1003;
                          extraGroups = [ "wheel" ];
                        };
                        erin = {
                          isNormalUser = true;
                          uid = 1004;
                        };
                        frank = {
                          isNormalUser = true;
                          uid = 1005;
                          group = "admins";
                        };
                        gina = {
                          isNormalUser = true;
                          extraGroups = [ "admins" ];
                        };
                        # in no mapped group
                        hank = {
                          isNormalUser = true;
                          uid = 1006;
                        };
                      };
                      users.groups.admins = {
                        gid = 2000;
                        members = [ "erin" ];
                      };
                      security.selinux.logins = {
                        "%wheel" = "staff_u";
                        "%admins" = "user_u";
                      };
                    }
                    {
                      security.selinux.ports = [
                        {
                          port = 2222;
                          type = "ssh_port_t";
                        }
                        {
                          port = 8080;
                          type = "http_port_t";
                        }
                        {
                          port = "60000-60010";
                          protocol = "udp";
                          type = "ntp_port_t";
                        }
                      ];
                      # virtqemud_t: Fedora's policy makes it permissive already
                      security.selinux.permissiveDomains = [
                        "httpd_t"
                        "virtqemud_t"
                      ];
                    }
                    # units whose directories are in /var/lib/private and the like
                    {
                      systemd.services = {
                        a.serviceConfig = {
                          DynamicUser = "on";
                          StateDirectory = [ "z:y.d b/c/" ];
                          LogsDirectory = "icecast %i";
                        };
                        b.serviceConfig = {
                          DynamicUser = true;
                          StateDirectory = "z";
                          CacheDirectory = "m";
                        };
                        # (not one of them)
                        c.serviceConfig.StateDirectory = "c";
                      };
                    }
                    # a build-dir of its own (nixBuildDomain labels it)
                    { nix.settings.build-dir = "/var/tmp/nix-builds"; }
                    # Fedora's per-package modules, one left out
                    { security.selinux.policy.packageModules.cockpit = null; }
                    # an alias below a directory that is looked up as one in /etc
                    {
                      environment.etc.cups.source = "/var/lib/cups";
                      security.selinux.pathAliases."/var/lib/cups/www" = "/var/www";
                    }
                    # bind mounts: persisted directories, standard ones shown a
                    # second time, homes at places with labels of their own; and
                    # disks mounted twice
                    {
                      users.users.oscar.isNormalUser = true;
                      users.users.peggy = {
                        isNormalUser = true;
                        home = "/data/home/peggy";
                      };
                      fileSystems =
                        let
                          bind = options: device: {
                            inherit device options;
                            fsType = "none";
                          };
                          disk = fsType: options: {
                            device = "/dev/disk/by-label/${fsType}";
                            inherit fsType options;
                          };
                        in
                        lib.mapAttrs (_: bind [ "bind" ]) {
                          "/var/lib/later" = "/persist/var/lib/later";
                          "/var/lib/cups" = "/persist/var/lib/cups";
                          "/export/home" = "/home";
                          "/export/users" = "/data/home";
                          "/export/my pg" = "/var/lib/postgresql";
                          "/var/ftp" = "/home/oscar";
                        }
                        // {
                          "/var/log" = bind [ "rbind" ] "/home/log";
                          "/export/mysql" = disk "ext4" [ "defaults" ];
                          "/var/lib/mysql" = disk "ext4" [ "noatime" ];
                          "/export/samba" = disk "btrfs" [ "subvol=/samba" ];
                          "/var/lib/samba" = disk "btrfs" [ "noatime,subvol=samba" ];
                          "/export/other" = disk "btrfs" [ "subvol=other" ];
                          # (an image in the store: it once stopped the evaluation)
                          "/export/image" = {
                            device = "${pkgs.emptyDirectory}/disk.img";
                            fsType = "ext4";
                            options = [ "loop" ];
                          };
                        };
                      systemd.mounts = [
                        {
                          what = "/root";
                          where = "/srv/www";
                          mountConfig.Options = "nosuid,rbind";
                        }
                      ];
                    }
                    # a .cil module whose store path starts with a digit, which
                    # no module's name may
                    {
                      security.selinux.policy.extraModules = [
                        (lib.findFirst (f: builtins.match "[0-9].*" (baseNameOf f) != null)
                          (throw "no hash starts with a digit")
                          (
                            map (
                              n:
                              builtins.toFile "local_test.cil" ''
                                ; ${toString n}
                                (type local_test_t)
                                (roletype object_r local_test_t)
                              ''
                            ) (lib.range 1 99)
                          )
                        )
                      ];
                    }
                  ];
                }).config.security.selinux.policy.package;
              ownRulePolicy =
                ((minimal system).extendModules { modules = [ ownRule ]; }).config.security.selinux.policy.package;
              # A misspelled boolean, permissive domain, port type or SELinux
              # user fails the build right after the first link, one line per
              # name naming the option, with the closest name the policy has.
              # A login's SELinux user without _u fails evaluation.
              typos = (minimal system).extendModules {
                modules = [
                  {
                    users.users.alice = {
                      isNormalUser = true;
                      uid = 1000;
                    };
                    security.selinux = {
                      booleans.httpd_can_network_conect = true;
                      # a misspelled domain, a file's type, an older name
                      permissiveDomains = [
                        "httpd"
                        "var_lib_t"
                      ];
                      ports = [
                        {
                          port = 2222;
                          type = "ssh_port";
                        }
                        # a domain
                        {
                          port = 8123;
                          type = "httpd_t";
                        }
                        # an alias of container_port_t
                        {
                          port = 2375;
                          type = "docker_port_t";
                        }
                      ];
                      logins.alice = "staf_u";
                    };
                  }
                ];
              };
              failed = pkgs.testers.testBuildFailure typos.config.security.selinux.policy.package;
              refused =
                policy:
                pkgs.testers.testBuildFailure
                  ((minimal system).extendModules {
                    modules = [ { security.selinux = { inherit policy; }; } ];
                  }).config.security.selinux.policy.package;
              # A module of the user's named like one of Fedora's would take
              # its place (audit2allow -M postgresql: no postgresql_t) ...
              clash = file: refused { extraModules = [ (builtins.toFile file "") ]; };
              # ... a .pp too, whose name is inside, whatever the file is called
              clashInside = refused {
                extraModules = [
                  (pkgs.runCommand "mine.pp"
                    {
                      nativeBuildInputs = [
                        pkgs.checkpolicy
                        pkgs.semodule-utils
                      ];
                    }
                    ''
                      printf 'module gpg 1.0;\nrequire { type bin_t; }\ntype mine_t;\n' > gpg.te
                      checkmodule -M -m -o gpg.mod gpg.te
                      semodule_package -o $out -m gpg.mod
                    ''
                  )
                ];
              };
              # a module that does not link says why, with its line
              broken = refused {
                extraModules = [
                  "${pkgs.writeTextDir "broken.cil" "(allow nosuch_t bin_t (file (read)))\n"}/broken.cil"
                ];
              };
              staff = (minimal system).extendModules {
                modules = [ { security.selinux.logins.alice = "staff"; } ];
              };
              python = pkgs.python3.withPackages (ps: [ (ps.toPythonModule pkgs.setools) ]);
              portType = pkgs.writeText "port-type.py" ''
                import sys

                import setools

                proto, port = sys.argv[2], int(sys.argv[3])
                for pc in setools.SELinuxPolicy(sys.argv[1]).portcons():
                    if str(pc.protocol) == proto and pc.ports.low <= port <= pc.ports.high:
                        print(pc.context.type_)
                        break
              '';
            in
            assert !(builtins.tryEval (builtins.deepSeq staff.config.security.selinux.logins true)).success;
            pkgs.runCommand "selinux-policy-options" { nativeBuildInputs = [ pkgs.setools ]; } ''
              p=$(echo ${policy}/etc/selinux/targeted/policy/policy.*)
              seinfo "$p" --portcon 2222 | tee ports
              grep -q 'portcon tcp 2222 system_u:object_r:ssh_port_t:s0' ports
              seinfo "$p" --portcon 60005 | grep -q 'portcon udp 60000-60010 system_u:object_r:ntp_port_t:s0'
              # the port's type as the kernel sees it: the first entry in the
              # policy that matches (seinfo sorts them)
              kernel_type() { ${python}/bin/python3 -I ${portType} "$p" "$@"; }
              test "$(kernel_type tcp 8080)" = http_port_t
              test "$(kernel_type tcp 22)" = ssh_port_t
              test "$(kernel_type tcp 2222)" = ssh_port_t
              seinfo "$p" --permissive | tee permissive
              grep -qw httpd_t permissive
              # Fedora's own permissive domains are still there
              test "$(grep -c '_t$' permissive)" -gt 1
              # the per-package modules are in, but the one left out
              seinfo "$p" -t > types
              grep -qx '   mysqld_t' types
              grep -qx '   fail2ban_t' types
              if grep -qx '   cockpit_ws_t' types; then exit 1; fi
              # the build-dir set above, labelled as new store paths are (two tiers)
              # the group mappings, and their members' homes and /run/user
              fc=${policy}/etc/selinux/targeted/contexts/files
              seusers=${policy}/etc/selinux/targeted/seusers
              cat $seusers
              grep -qx '%wheel:staff_u:s0' $seusers
              grep -qx '%admins:user_u:s0' $seusers
              grep -E '^/home/dave\s+-d\s+staff_u:object_r:user_home_dir_t:s0$' $fc/file_contexts.homedirs
              grep -E '^/run/user/1003\s+-d\s+staff_u:object_r:user_tmp_t:s0$' $fc/file_contexts.homedirs
              grep -E '^/home/erin\s+-d\s+user_u:object_r:user_home_dir_t:s0$' $fc/file_contexts.homedirs
              grep -E '^/home/frank\s+-d\s+user_u:object_r:user_home_dir_t:s0$' $fc/file_contexts.homedirs
              grep -E '^/run/user/1004\s+-d\s+user_u:object_r:user_tmp_t:s0$' $fc/file_contexts.homedirs
              grep -E '^/run/user/1005\s+-d\s+user_u:object_r:user_tmp_t:s0$' $fc/file_contexts.homedirs
              if grep -qE 'gina|hank|/run/user/1006' $fc/file_contexts.homedirs; then exit 1; fi
              # everyone else's home keeps the generic entry
              grep -E '^/home/\[\^/\]\+/\.\+\s+unconfined_u:object_r:user_home_t:s0$' $fc/file_contexts.homedirs
              # run0 has PID 1 start a command directly in the domain of the login:
              # that domain needs the program as an entrypoint, PID 1 executes it
              for t in journalctl_exec_t nix_daemon_exec_t setfiles_exec_t ssh_exec_t dmidecode_exec_t; do
                sesearch "$p" -A -s init_t -t $t -c file -p execute | grep -q . || { echo "PID 1 may not execute $t for run0" >&2; exit 1; }
                for d in unconfined_t sysadm_t staff_t user_t; do
                  sesearch "$p" -A -s $d -t $t -c file -p entrypoint | grep -q . || { echo "run0 may not start $t in $d" >&2; exit 1; }
                done
              done
              # A build may change code in memory (execmod, wrapBuddy) in new
              # store paths (nix_store_t), not in the system's (two tiers).
              sesearch "$p" -A -s nix_build_t -t nix_store_t -c file -p execmod | tee execmod
              grep -q 'allow nix_build_t nix_store_t:file' execmod
              for t in bin_t lib_t usr_t; do
                test -z "$(sesearch "$p" -A -s nix_build_t -t $t -c file -p execmod)"
              done
              grep -E '^/var/tmp/nix-builds\(/\.\*\)\?\ssystem_u:object_r:nix_store_t:s0$' ${policy}/etc/selinux/targeted/contexts/files/file_contexts
              # What a unit's user owns, sockets in /var and links to
              # /run/private: systemd may change or make them (the module's rules).
              allowed() { sesearch "$p" -A -s init_t -t "$1" -c "$2" -p "$3" | grep -q . || { echo "init_t may not $3 $1:$2" >&2; exit 1; }; }
              for t in dnsmasq_lease_t mysqld_db_t named_cache_t prosody_var_lib_t; do allowed $t file setattr; done
              for t in container_var_lib_t var_lib_t; do allowed $t sock_file create; done
              allowed var_run_t lnk_file create
              for c in lnk_file sock_file fifo_file; do allowed prosody_var_lib_t $c setattr; done
              allowed auditd_log_t file setattr
              # a build's links, FIFOs and sockets in /dev/shm
              for c in lnk_file sock_file fifo_file; do
                sesearch "$p" -A -s nix_build_t -t tmpfs_t -c $c -p create | grep -q .
              done
              sesearch "$p" -A -s nix_build_t -t nix_store_t -c fifo_file -p watch | grep -q .
              # but not what only a security type is for
              for t in shadow_t semanage_store_t; do
                test -z "$(sesearch "$p" -A -s init_t -t $t -c file -p setattr)"
              done
              # What Fedora labels in the directories of DynamicUser= units has the
              # same label under the name it is looked up as here (privateDirs).
              sed -n 's/^\(\/var\/[a-z]*\/private\/[^[:space:]]*\)[[:space:]].*\(system_u:.*\)$/\1 \2/p' $fc/file_contexts > private
              cat private
              test -s private
              while read -r re ctx; do
                path=$(sed 's/(\/\.\*)?$/\/x/' <<< "$re")
                got=$(${lib.getBin pkgs.libselinux}/bin/matchpathcon -n -f $fc/file_contexts "$path")
                [ "$got" = "$ctx" ] || { echo "$path: $got, Fedora has $ctx" >&2; exit 1; }
              done < private
              # The links to these directories: in one order, whatever the units
              # are called, and with types that systemd may read.
              grep -P '^/var/.*\t-l\t' $fc/file_contexts.local > links
              diff links - <<'EOF'
              /var/lib/systemd/journal-upload	-l	system_u:object_r:init_var_lib_t:s0
              /var/cache/m	-l	system_u:object_r:var_t:s0
              /var/lib/b/c	-l	system_u:object_r:var_lib_t:s0
              /var/lib/y\.d	-l	system_u:object_r:var_lib_t:s0
              /var/lib/z	-l	system_u:object_r:var_lib_t:s0
              /var/log/icecast	-l	system_u:object_r:var_log_t:s0
              EOF
              for t in $(sed -n 's/.*object_r:\(.*\):s0$/\1/p' links | sort -u); do
                sesearch "$p" -A -s init_t -t $t -c lnk_file -p read | grep -q . || { echo "init_t may not read a link of $t" >&2; exit 1; }
              done
              ${lib.getBin pkgs.libselinux}/bin/matchpathcon -n -m lnk_file -f $fc/file_contexts \
                /var/lib/systemd/journal-upload | grep -F :init_var_lib_t:
              # What confined logins may do on a desktop: ask for an admin's
              # password (the greeter too, a guest may not), use games' devices ...
              # (sesearch prints that it does not know a type where the rules go)
              may() {
                rules=$(sesearch "$p" -A -s "$1" -t "$2" -c "$3" -p "$4") || { echo "$rules" >&2; exit 1; }
                test -n "$rules" || { echo "$1 may not $4 $2:$3" >&2; return 1; }
              }
              for d in user_t staff_t sysadm_t xdm_t; do
                may $d policykit_auth_t unix_stream_socket connectto
              done
              if may xguest_t policykit_auth_t unix_stream_socket connectto; then exit 1; fi
              for d in user_t staff_t; do
                # (sandboxes of flatnix and buildFHSEnv)
                may $d null_device_t chr_file mounton
                may $d nix_store_t dir mounton
                may $d config_home_t sock_file mounton
                for t in nixos_ntsync_device_t mouse_device_t dma_device_t; do
                  may $d $t chr_file ioctl
                done
                may $d userfaultfd_t anon_inode create
                # ... and what they may not
                for no in 'nixos_ntsync_device_t chr_file write' \
                  'sysctl_kernel_t file write' 'sysfs_t file write' \
                  'proc_kcore_t file read' "$d capability net_admin" \
                  'device_t dir relabelto' 'device_t file create' \
                  'var_run_t sock_file write' 'nix_store_t file mounton' \
                  'shadow_t file mounton' 'zero_device_t chr_file mounton' \
                  'unconfined_service_t unix_stream_socket connectto'; do
                  if may $d $no; then exit 1; fi
                done
              done
              # ... unless the user has a rule for it (docs/recipes.md)
              own=$(echo ${ownRulePolicy}/etc/selinux/targeted/policy/policy.*)
              for rule in 'var_run_t -c sock_file -p write' \
                'unconfined_service_t -c unix_stream_socket -p connectto'; do
                sesearch "$own" -A -s staff_t -t $rule | grep .
                test -z "$(sesearch "$own" -A -s user_t -t $rule)"
              done
              # run0 from a staff_u login, and no more of the system than that
              may staff_t init_t system start
              for no in halt reboot enable disable stop; do
                if may staff_t init_t system $no; then exit 1; fi
              done
              if may user_t init_t system start; then exit 1; fi
              # credentials in user units with a sandbox
              may staff_t init_var_run_t dir create
              if may staff_t init_var_run_t dir add_name; then exit 1; fi
              # systemd-coredumpd makes its socket and reads a crash's limits
              may systemd_coredump_t systemd_coredump_var_run_t dir add_name
              may systemd_coredump_t user_t process getrlimit
              # a sandbox inside a build's
              may nix_build_t proc_t dir mounton
              may nix_build_t tmpfs_t file mounton
              may nix_build_t devpts_t filesystem mount
              log=${failed}/testBuildFailure.log
              grep -F 'security.selinux.' $log
              grep -qF 'security.selinux.booleans.httpd_can_network_conect: the policy has no boolean httpd_can_network_conect (did you mean httpd_can_network_connect' $log
              grep -qF 'security.selinux.permissiveDomains: the policy has no domain httpd (did you mean httpd_t' $log
              grep -qF 'security.selinux.permissiveDomains: var_lib_t is not a domain' $log
              grep -qF 'security.selinux.ports (port 2222): the policy has no port type ssh_port (did you mean ssh_port_t' $log
              grep -qF 'security.selinux.ports (port 8123): httpd_t is not a port type' $log
              grep -qF 'security.selinux.ports (port 2375): docker_port_t is now called container_port_t' $log
              grep -qF 'security.selinux.logins.alice: the policy has no user staf_u (did you mean staff_u' $log
              grep -F 'there is a module postgresql already' ${clash "postgresql.pp"}/testBuildFailure.log
              # (from a package of its own)
              grep -F 'there is a module mysql already' ${clash "mysql.cil"}/testBuildFailure.log
              grep -F 'a module has the name of another one inside' ${clashInside}/testBuildFailure.log
              # a name no module may have
              grep -F "a module's name starts with a letter" ${clash "00-local.cil"}/testBuildFailure.log
              grep -F 'broken: (allow nosuch_t bin_t (file (read)))' ${broken}/testBuildFailure.log
              # the module with a digit first is in
              seinfo "$p" -t local_test_t | grep -q local_test_t
              # libselinux takes the last line that matches: what is below
              # another one comes after it
              grep -E '^/var/lib/cups(/www)? ' $fc/file_contexts.subs > subs
              diff subs - <<'EOF'
              /var/lib/cups /etc/cups
              /var/lib/cups/www /var/www
              EOF
              # the labels of a bind mount are those of a home, or of the path the
              # policy knows, or of an alias of that one
              grep -E '^/(data|export|home|persist|root|srv|var/(ftp|log|lib/(mysql|samba)))' \
                $fc/file_contexts.subs > subs
              diff subs - <<'EOF'
              /export/home /home
              /export/home/log /var/log
              /export/home/log/private /var/log
              /export/mysql /var/lib/mysql
              /export/samba /var/lib/samba
              /export/users /data/home
              /home/log /var/log
              /home/log/private /var/log
              /persist/var/lib/cups /etc/cups
              /persist/var/lib/cups/www /var/www
              /persist/var/lib/later /var/lib/later
              /srv/www /root
              /var/ftp /home/oscar
              /var/log/private /var/log
              EOF
              grep -xF '["/export/my pg"]' ${policy}/relabel-not-at
              ${lib.getBin pkgs.libselinux}/bin/matchpathcon -f $fc/file_contexts \
                {/home/oscar,/export/home/oscar,/var/ftp}/.ssh/id > keys
              [ "$(grep -c :ssh_home_t: keys)" = 3 ]
              # the accessibility bus is a plain program, so that a session bus
              # starts it in the login's domain
              ${lib.getBin pkgs.libselinux}/bin/matchpathcon -f $fc/file_contexts \
                /usr/libexec/{at-spi-bus-launcher,at-spi2-registryd} > a11y
              [ "$(grep -c :bin_t: a11y)" = 2 ]
              # the version that the oldest kernels in nixpkgs load (6.12 and
              # 6.6 know none newer)
              [ "''${p##*.}" = 33 ]
              touch $out
            '';
          # Labels the module gives state that Fedora's policy does not know:
          # Nix's database, NixOS' ACME directory, the secrets of sops-nix and
          # agenix (their own modules). Who may write or read them is checked
          # against the linked policy, and when the last two apply at all.
          state-labels =
            let
              sops = {
                imports = [ tests.sopsModule ];
                sops =
                  let
                    # not the real one: its Go program would be compiled
                    package = pkgs.writeShellScriptBin "sops-install-secrets" "exit 0";
                  in
                  {
                    inherit package;
                    validationPackage = package;
                    validateSopsFiles = false;
                    defaultSopsFile = "/nonexistent";
                  };
              };
              age.imports = [ tests.agenixModule ];
              sopsSecret = {
                imports = [ sops ];
                sops.secrets.tls-key = { };
              };
              ageSecret = {
                imports = [ age ];
                age.identityPaths = [ "/nonexistent" ];
                age.secrets.password.file = "/nonexistent";
              };
              selinux = modules: ((minimal system).extendModules { inherit modules; }).config.security.selinux;
              # the secret directories the module labels in a configuration
              labelled =
                modules:
                let
                  fc = (selinux modules).policy.package.extraModules.nixos.fc.text;
                in
                lib.filter
                  (
                    dir:
                    lib.hasInfix "\n${lib.escapeRegex dir}(/.*)?\tgen_context(system_u:object_r:nixos_secret_t,s0)\n" fc
                  )
                  [
                    "/run/secrets.d"
                    "/run/agenix.d"
                    "/run/other.d"
                  ];
              off.security.selinux.labelSecrets = false;
              acme.security.acme = {
                acceptTerms = true;
                defaults.email = "hostmaster@example.org";
                certs."example.org".webroot = "/var/lib/acme/acme-challenge";
              };
              all = (minimal system).extendModules {
                modules = [
                  sopsSecret
                  ageSecret
                  acme
                  # units install the secrets, not activation
                  { services.userborn.enable = true; }
                  # a label of the user's own for one secret
                  {
                    security.selinux.policy.extraFileContexts = ''
                      /run/secrets\.d/[0-9]+/web-key	gen_context(system_u:object_r:httpd_config_t,s0)
                      /var/lib/acme/own\.example(/.*)?	gen_context(system_u:object_r:httpd_config_t,s0)
                      /var/log/private/own	gen_context(system_u:object_r:httpd_config_t,s0)
                      /var/lib/redis-x/own(/.*)?	gen_context(system_u:object_r:httpd_config_t,s0)
                      /run/redis-xy(/.*)?	gen_context(system_u:object_r:httpd_config_t,s0)
                    '';
                    # (its directories are aliases of Redis')
                    services.redis.servers.x.enable = true;
                    security.selinux.fileAliases."/run/redis-x/own" = "/var/www";
                  }
                  { networking.wg-quick.interfaces.wg0.configFile = "/etc/wg0.conf"; }
                  # a dnsmasq that answers this machine's queries
                  {
                    networking.networkmanager.enable = true;
                    services.dnsmasq.enable = true;
                  }
                ];
              };
              files = c: "${c.policy.package}/etc/selinux/targeted/contexts/files/file_contexts";
              python = pkgs.python3.withPackages (ps: [ (ps.toPythonModule pkgs.setools) ]);
              access = pkgs.writeText "access.py" ''
                # the domains that have all of PERM... on TYPE:CLASS, one per
                # line, with the booleans it takes ("rsync_t rsync_full_access").
                # Left out: those that have every file type, the permissive ones.
                import sys

                import setools

                policy = setools.SELinuxPolicy(sys.argv[1])
                ftype, tclass, *perms = sys.argv[2:]
                names = {ftype, *map(str, policy.lookup_type(ftype).attributes())}
                # permission -> domain -> the conditions of its rules ("": always)
                when = {perm: {} for perm in perms}
                for r in policy.terules():
                    if (
                        r.ruletype != setools.TERuletype.allow
                        or str(r.tclass) != tclass
                        or str(r.target) not in names
                    ):
                        continue
                    try:
                        condition = str(r.conditional)
                    except setools.exception.RuleNotConditional:
                        condition = ""
                    for perm in r.perms & set(perms):
                        for source in r.source.expand():
                            when[perm].setdefault(source, set()).add(condition)
                found = set.intersection(*map(set, when.values()))
                found &= set(policy.lookup_typeattr("domain").expand())
                found -= set(policy.lookup_typeattr("files_unconfined_type").expand())
                for t in sorted(found, key=str):
                    if not t.ispermissive:
                        needs = [when[perm][t] for perm in perms if "" not in when[perm][t]]
                        # (one that is enough for all of them, if there is)
                        enough = set.intersection(*needs) if needs else set()
                        print(t, *sorted(enough or set().union(*needs)))
              '';
            in
            # Nix's database belongs to the daemon's user
            assert lib.elem "d /nix/var/nix/db 0755 nixd nixg -"
              ((minimal system).extendModules {
                modules = [
                  {
                    nix = {
                      daemonUser = "nixd";
                      daemonGroup = "nixg";
                    };
                  }
                ];
              }).config.systemd.tmpfiles.rules;
            assert labelled [ ] == [ ];
            # imported, with nothing declared, or only users' password hashes
            assert
              labelled [
                sops
                age
              ] == [ ];
            assert
              labelled [
                sops
                { sops.secrets.hash.neededForUsers = true; }
              ] == [ ];
            assert labelled [ sopsSecret ] == [ "/run/secrets.d" ];
            assert labelled [ ageSecret ] == [ "/run/agenix.d" ];
            # agenix' own option, and the switch that turns it off
            assert
              labelled [
                ageSecret
                { age.secretsMountPoint = "/run/other.d"; }
              ] == [ "/run/other.d" ];
            assert
              labelled [
                sopsSecret
                ageSecret
                off
              ] == [ ];
            # an alias or a label of the user's own for the directory wins
            assert lib.all
              (
                own:
                labelled [
                  sopsSecret
                  ageSecret
                  { security.selinux = own; }
                ] == [ "/run/secrets.d" ]
              )
              [
                { fileAliases."/run/agenix.d" = "/etc/ssh"; }
                { pathAliases."/run/agenix.d/" = "/etc/ssh"; }
                { policy.extraFileContexts = "/run/agenix.d(/.*)? gen_context(system_u:object_r:etc_t,s0)"; }
                { policy.extraFileContexts = "/run/agenix\\.d(/.*)?	gen_context(system_u:object_r:etc_t,s0)"; }
              ];
            # the alias of the old recipe gets a warning, others do not
            assert
              let
                warned =
                  aliases:
                  lib.any (lib.hasInfix "Remove this line")
                    ((minimal system).extendModules {
                      modules = [
                        ageSecret
                        { security.selinux = aliases; }
                      ];
                    }).config.warnings;
              in
              warned { fileAliases."/run/agenix.d" = "/etc/pki/tls/private"; }
              && warned { pathAliases."/run/agenix.d/" = "/etc/pki/tls/private/"; }
              && !warned {
                fileAliases."/run/agenix.d" = "/etc/ssh";
                pathAliases."/var/lib/secrets" = "/etc/pki/tls/private";
              };
            # a line for something in a directory of the module's aliases gets a
            # warning, one for the directory too does not
            assert
              let
                type = "gen_context(system_u:object_r:httpd_config_t,s0)";
                warned =
                  lines:
                  lib.filter (lib.hasInfix "a line for something in ")
                    ((minimal system).extendModules {
                      modules = [
                        {
                          services.redis.servers.x.enable = true;
                          security.selinux.policy.extraFileContexts = lines;
                        }
                      ];
                    }).config.warnings;
              in
              lib.all (lib.hasInfix " in /var/lib/redis-x. ") (warned "/var/lib/redis-x/own ${type}")
              && lib.length (warned "/var/lib/redis-x/own ${type}") == 1
              && warned "/var/lib/redis-x(/.*)? ${type}\n/var/lib/redis-x/own ${type}" == [ ]
              && warned "/var/lib/redis-xy/own ${type}" == [ ];
            # a list of the user's own replaces who may read them
            assert lib.hasInfix "allow { init_t postgresql_t } nixos_secret_t:file "
              (selinux [
                { security.selinux.secretReaders = [ "postgresql_t" ]; }
              ]).policy.package.extraModules.nixos.te.text;
            # dbus-daemon starts services itself, dbus-broker (the default) does not
            assert
              let
                closed =
                  modules:
                  lib.any (lib.hasSuffix "/nixos_system_bus.cil") (selinux modules).policy.package.extraLinkModules;
              in
              closed [ ] && !closed [ { services.dbus.implementation = "dbus"; } ];
            pkgs.runCommand "selinux-state-labels" { nativeBuildInputs = [ pkgs.libselinux.bin ]; } ''
              set -eu
              is() { # file contexts, path, type
                # (32768: a regular file. Without it Fedora's rule for symlinks
                # in /etc would match too.)
                t=$(selabel_lookup -b file -f "$1" -t 32768 -k "$2" | sed -n 's/^Default context: *//p' | cut -d: -f3)
                [ "$t" = "$3" ] || { echo "$2: $t, not $3" >&2; exit 1; }
              }
              fc=${files all.config.security.selinux}
              for f in db db/db.sqlite db/db.sqlite-wal; do is $fc /nix/var/nix/$f nix_db_t; done
              is $fc /nix/var/nix/dbx var_lib_t
              is $fc /nix/var/nix/gc.lock var_lib_t
              for f in "" /example.org/fullchain.pem /example.org/cert.pem \
                /acme-challenge/.well-known/acme-challenge/token; do
                is $fc /var/lib/acme$f cert_t
              done
              for f in key full; do
                is $fc /var/lib/acme/example.org/$f.pem nixos_acme_key_t
                # (a line of the user's own for one certificate)
                is $fc /var/lib/acme/own.example/$f.pem httpd_config_t
              done
              for f in .lego/accounts/x/y.key .lego/example.org/x/example.org.key .minica/key.pem; do
                is $fc /var/lib/acme/$f certmonger_var_lib_t
              done
              # (the last one also matches Fedora's rules for *cron* and *pid in /run)
              for f in /run/secrets.d /run/secrets.d/1/tls-key /run/agenix.d/1/password \
                /run/secrets.d/1/borg-cron.pid; do
                is $fc $f nixos_secret_t
              done
              is $fc /run/secrets.d/1/web-key httpd_config_t
              is $fc /run/secrets-for-users.d/1/hash var_run_t
              for f in wg0 wg0/wg0.conf my-cron/my-cron.conf; do
                is $fc /run/wg-quick-$f nixos_wireguard_conf_t
              done
              # openresolv writes a list of servers and a configuration file for dnsmasq
              is $fc /etc/dnsmasq-resolv.conf net_conf_t
              is $fc /etc/dnsmasq-conf.conf dnsmasq_etc_t
              # an alias of the module's hides no line of the user's
              is $fc /var/log/private/own httpd_config_t
              is $fc /var/lib/redis-x/own/file httpd_config_t
              is $fc /run/redis-xy/file httpd_config_t
              is $fc /run/redis-x/file redis_var_run_t
              is $fc /run/redis-x/own/file httpd_sys_content_t
              is $fc /var/lib/private/redis/file redis_var_lib_t
              # none of it without ACME and secrets
              fc=${files (minimal system).config.security.selinux}
              is $fc /var/lib/acme/example.org/key.pem var_lib_t
              is $fc /run/secrets.d/1/tls-key var_run_t

              # systemd relabels /run at boot; the rest is tmpfiles', also
              # right after the units that install the secrets
              for d in /run/secrets.d /run/agenix.d; do
                grep -qxF "Z $d - - - -" ${
                  lib.removeSuffix "/*" all.config.environment.etc."tmpfiles.d".source
                }/00-nixos.conf
              done
              for u in sops-install-secrets agenix-install-secrets; do
                test -e ${all.config.environment.etc."systemd/system".source}/$u.service
                grep -F -- '--create --prefix=/run/secrets.d --prefix=/run/agenix.d' \
                  ${all.config.environment.etc."systemd/system".source}/$u.service.d/selinux-secrets.conf
              done

              p=$(echo ${all.config.security.selinux.policy.package}/etc/selinux/targeted/policy/policy.*)
              who() { ${python}/bin/python3 -I ${access} "$p" "$@"; }
              # Nix's database is written by no confined domain but those that may
              # write every file except passwords: the kernel's own threads,
              # tmpfiles, and rsync with a boolean that is off by default
              for a in "dir add_name" "dir remove_name" "file open write" "file open append" "file unlink"; do
                who nix_db_t $a > writers
                printf '%s\n' kernel_t 'rsync_t rsync_full_access' systemd_tmpfiles_t | diff - writers
              done
              # systemd may mount it in a unit's sandbox (ReadWritePaths=)
              for c in dir file; do
                who nix_db_t $c mounton > mounters
                grep -qx init_t mounters
              done
              # and confined logins cannot read it
              who nix_db_t file open read > readers
              cat readers
              if grep -E '^(user|staff|guest|xguest)_t' readers; then exit 1; fi
              # A tunnel's configuration, with its private key: WireGuard's, and open
              # to no other domain than Nix's database is
              who nixos_wireguard_conf_t file open read > tunnel
              { cat readers; echo wireguard_t; } | sort | diff - tunnel
              for a in "file open write" "file open append" "file rename"; do
                who nixos_wireguard_conf_t $a > writers
                printf '%s\n' kernel_t 'rsync_t rsync_full_access' systemd_tmpfiles_t wireguard_t | diff - writers
              done
              # dnsmasq's configuration: written by those who run openresolv, besides
              # the domains that may write all of /etc and Fedora's rule for Cobbler
              for a in write append create rename unlink setattr; do
                who etc_t file $a > etc
                who dnsmasq_etc_t file $a | LC_ALL=C comm -23 - etc > $a-only
              done
              printf '%s\n' NetworkManager_t cobblerd_t wireguard_t | diff - write-only
              echo cobblerd_t | diff - append-only
              if grep -E '^(NetworkManager|wireguard)_t' {create,rename,unlink,setattr}-only; then exit 1; fi
              who dnsmasq_etc_t file open read > readers-dnsmasq
              for d in dnsmasq_t NetworkManager_t wireguard_t; do grep -qx $d readers-dnsmasq; done
              # unless they may use Nix: then they read it, and nobody writes more
              (
                p=$(echo ${
                  (selinux [ { security.selinux.nixForConfinedLogins = true; } ]).policy.package
                }/etc/selinux/targeted/policy/policy.*)
                who nix_db_t file getattr ioctl lock map open read > nix-readers
                for d in user_t staff_t; do grep -qx $d nix-readers; done
                if grep -E '^x?guest_t' nix-readers; then exit 1; fi
                who nix_db_t dir open read search > nix-readers
                for d in user_t staff_t; do grep -qx $d nix-readers; done
                for a in "dir add_name" "dir remove_name" "file open write" "file append" "file create" \
                  "file setattr" "file unlink"; do
                  who nix_db_t $a > nix-writers
                  if grep -E '^(user|staff|guest|xguest)_t' nix-writers; then exit 1; fi
                done
              )
              # the certificates, and what only the ACME client uses
              who cert_t file open read > cert
              who certmonger_var_lib_t file open read > account
              echo "cert_t: $(wc -l < cert) confined domains may read it, certmonger_var_lib_t: $(wc -l < account)"
              for d in httpd_t postfix_smtpd_t postgresql_t mysqld_t redis_t; do
                grep -qx $d cert
                if grep -q "^$d\b" account; then echo "$d may read the ACME account key" >&2; exit 1; fi
              done
              # and systemd creates the client's directories and hands them over
              for a in "cert_t dir add_name" "cert_t file setattr" "cert_t lnk_file setattr" \
                "nixos_acme_key_t file setattr" "nixos_acme_key_t file mounton" \
                "certmonger_var_lib_t dir add_name" "certmonger_var_lib_t file setattr"; do
                who $a > able
                grep -qx init_t able
              done
              # the secrets: daemons, their helpers and systemd read them, not
              # logins, guests, containers, desktop programs or builds
              who nixos_secret_t file open read > secret
              echo "nixos_secret_t: $(wc -l < secret) confined domains may read it"
              for d in init_t httpd_t httpd_sys_script_t postgresql_t mysqld_t redis_t sshd_t postfix_smtpd_t \
                dovecot_auth_t ipsec_mgmt_t vpnc_t system_mail_t postfix_map_t; do
                grep -qx $d secret || { echo "$d may not read secrets" >&2; exit 1; }
              done
              for d in user_t staff_t guest_t xguest_t svirt_t svirt_tcg_t container_t nix_build_t mozilla_t \
                chrome_sandbox_t thumb_t setkey_t; do
                if grep "^$d\b" secret; then echo "$d may read secrets" >&2; exit 1; fi
              done
              for a in "dir add_name" "file open write" "file open append" "file unlink"; do
                who nixos_secret_t $a > writers
                printf '%s\n' kernel_t 'rsync_t rsync_full_access' systemd_tmpfiles_t | diff - writers
              done
              # the keys of the certificates: the same readers and writers.
              # Containers only with the boolean for certificates
              who nixos_acme_key_t file open read > key
              grep -qx 'container_t container_read_certs' key
              grep -v ' container_read_certs$' key | diff secret -
              for a in "file open write" "file open append" "file unlink"; do
                who nixos_acme_key_t $a > writers
                printf '%s\n' kernel_t 'rsync_t rsync_full_access' systemd_tmpfiles_t | diff - writers
              done
              for c in dir file; do
                who nixos_secret_t $c mounton > mounters
                grep -qx init_t mounters
              done
              # the links in /etc, to unit files and /etc/static among them: no
              # confined domain replaces one or moves a directory of them away,
              # but systemd and those that may write nearly every file
              for a in "lnk_file create" "lnk_file rename" "lnk_file unlink" "lnk_file write" \
                "dir rename" "dir reparent"; do
                who etc_t $a > writers
                printf '%s\n' init_t kernel_t 'rsync_t rsync_full_access' systemd_tmpfiles_t | diff - writers
              done
              # unit files: two programs that nixpkgs does not have
              who systemd_unit_file_t file open write > writers
              grep -qx init_t writers
              for d in certmonger_t pegasus_openlmi_admin_t; do
                if grep "^$d\b" writers; then echo "$d may write unit files" >&2; exit 1; fi
              done
              # the system bus enters no other domain (dbus-broker)
              for t in unconfined_service_t initrc_t semanage_t NetworkManager_t; do
                who $t process transition > starts
                grep -q . starts
                if grep '^system_dbusd_t\b' starts; then echo "the system bus may enter $t" >&2; exit 1; fi
              done
              touch $out
            '';
          # The policy's neverallow rules (checkNeverallow): on the minimal
          # system; on one with every rule a NixOS option adds (the services'
          # extraRules, nnpTransitions = "all", store.trust = "everything",
          # nixForConfinedLogins = true); and (x86_64) on the GNOME desktop. A
          # policy build, no VM. A rule that the second system lacks stops the
          # evaluation. And the check itself: a rule in an extra module that lets
          # logins write shadow_t fails it.
          neverallow =
            let
              allRules = (minimal system).extendModules {
                modules = [
                  {
                    security = {
                      acme = {
                        acceptTerms = true;
                        defaults.email = "hostmaster@example.org";
                        certs."example.org".webroot = "/var/lib/acme/acme-challenge";
                      };
                      auditd.enable = true;
                      selinux = {
                        policy.nnpTransitions = "all";
                        store.trust = "everything";
                        nixForConfinedLogins = true;
                      };
                    };
                    hardware.sensor.hddtemp = {
                      enable = true;
                      drives = [ "/dev/sda" ];
                    };
                    networking = {
                      networkmanager.enable = true;
                      resolvconf.enable = true;
                      wg-quick.interfaces.wg0.configFile = "/etc/wg0.conf";
                    };
                    power.ups.enable = true;
                    services = {
                      avahi.enable = true;
                      colord.enable = true;
                      caddy.enable = true;
                      dnsmasq.enable = true;
                      openldap.enable = true;
                      openntpd.enable = true;
                      postfix.enable = true;
                      prosody.enable = true;
                      samba.enable = true;
                      zabbixAgent = {
                        enable = true;
                        server = "127.0.0.1";
                      };
                    };
                  }
                ];
              };
              # The rules that the module leaves out of `sys`, each block on one
              # line: those in policy.extraRules and in its own policy module that
              # depend on an option. It reads the module without the module
              # system, which drops them.
              leftOut =
                sys:
                let
                  raw = moduleFunction {
                    inherit (sys) config options pkgs;
                    inherit (sys._module.args) utils;
                    modulesPath = "${nixpkgs}/nixos/modules";
                    lib = lib // {
                      optionalString = on: rules: if on then rules else off rules;
                    };
                  };
                  off = rules: "\n(off) ${oneLine rules}\n";
                  # what `v`, a value for the module system, says about option `path`
                  at =
                    path: on: v:
                    if v._type or "" == "if" then
                      at path (on && v.condition) v.content
                    else if v._type or "" == "merge" then
                      lib.concatMapStrings (at path on) v.contents
                    else if path != [ ] then
                      lib.optionalString (v ? ${lib.head path}) (at (lib.tail path) on v.${lib.head path})
                    else if on then
                      v
                    else
                      off v;
                in
                lib.filter (lib.hasPrefix "(off) ") (
                  lib.splitString "\n" (
                    at [ "security" "selinux" "policy" "extraRules" ] true raw.config
                    + ruleText raw.options.security.selinux.policy.package.default
                  )
                );
              oneLine = lib.replaceStrings [ "\n" ] [ " " ];
              ruleText = package: package.extraModules.nixos.te.text;
              # (some rules are for store.trust = "system" only, the default)
              unchecked = lib.filter (
                rules:
                !lib.hasInfix (lib.removePrefix "(off) " rules) (
                  oneLine (ruleText (minimal system).config.security.selinux.policy.package)
                )
              ) (leftOut allRules);
              bad = pkgs.writeTextDir "site_local.cil" ''
                (allow login_userdomain shadow_t (file (read write)))
              '';
              withBad =
                ((minimal system).extendModules {
                  modules = [ { security.selinux.policy.extraModules = [ "${bad}/site_local.cil" ]; } ];
                }).config;
            in
            assert lib.any (lib.hasInfix "hddtemp_t") (leftOut (minimal system));
            assert lib.assertMsg (unchecked == [ ]) (
              "checks.neverallow: turn on in allRules what these rules depend on:\n" + lib.concatLines unchecked
            );
            pkgs.runCommand "selinux-neverallow" { nativeBuildInputs = [ pkgs.setools ]; } ''
              # (CI builds this check: it stands for state-labels as well)
              test -e ${inputs.self.checks.${system}.state-labels}
              ${checkNeverallow (minimal system).config}
              ${checkNeverallow allRules.config}
              # (`prosodyctl shell` of an administrator)
              sesearch ${allRules.config.security.selinux.policy.package}/etc/selinux/targeted/policy/policy.* \
                -A -s sysadm_t -t prosody_t -c unix_stream_socket -p connectto | grep .
              ${lib.optionalString (system == "x86_64-linux")
                "${checkNeverallow (tests.mkDesktop "enforcing").nodes.machine}"
              }
              if ${checkNeverallow withBad} > bad.txt 2>&1; then
                cat bad.txt
                echo "the neverallow check missed a rule of site_local that breaks one" >&2
                exit 1
              fi
              grep -F '+site_local: (allow login_userdomain shadow_t (file (read write)))' bad.txt
              touch $out
            '';
          # Assertions that must stop an evaluation: SELinux next to AppArmor
          # (only one of them would run), and an option that is gone.
          # And none fires on a valid configuration (optionMatrix).
          assertions =
            let
              fails =
                extra:
                !(builtins.tryEval
                  ((minimal system).extendModules { modules = [ extra ]; }).config.system.build.toplevel.drvPath
                ).success;
              # nixForConfinedLogins = false: bob by his own mapping, dave by
              # his group's; alice and root are not confined
              confined =
                extra:
                ((minimal system).extendModules {
                  modules = [
                    {
                      users.users = {
                        alice = {
                          isNormalUser = true;
                          uid = 1000;
                        };
                        bob = {
                          isNormalUser = true;
                          uid = 1001;
                          extraGroups = [ "wheel" ];
                        };
                        dave = {
                          isNormalUser = true;
                          uid = 1003;
                          extraGroups = [ "builders" ];
                        };
                      };
                      users.groups.builders = { };
                      security.selinux.logins = {
                        bob = "user_u";
                        "%builders" = "staff_u";
                      };
                      security.selinux.nixForConfinedLogins = false;
                    }
                    extra
                  ];
                }).config;
              allowed = (confined { }).nix.settings.allowed-users;
              # the assertion itself fails, not any other evaluation error
              lets =
                extra:
                lib.any (a: !a.assertion && lib.hasInfix "use the Nix daemon after all" a.message)
                  (confined extra).assertions;
              # the assertion whose message has `infix` fails
              trips =
                infix: extra:
                lib.any (a: !a.assertion && lib.hasInfix infix a.message)
                  ((minimal system).extendModules { modules = [ extra ]; }).config.assertions;
              noNewPrivs = trips "needs nix.settings.allow-new-privileges = false";
              seccomp = trips "needs nix.settings.filter-syscalls";
              sudoRs = trips "needs sudo, not sudo-rs";
              # a warning whose text has `infix`
              warns =
                infix: extra:
                lib.any (lib.hasInfix infix)
                  ((minimal system).extendModules { modules = [ extra ]; }).config.warnings;
              # Fall-open settings: they build, but the system runs with less
              # SELinux than it declares. Fatal ones stop the evaluation, the
              # others are named; the defaults trip neither.
              fallOpen = {
                pam = trips "security.pam.package is built without SELinux";
                systemd = trips "systemd.package is built without SELinux";
                dbus = trips "services.dbus.dbusPackage is built without SELinux";
                broker = trips "services.dbus.brokerPackage is built without SELinux";
                selinuxOff = trips "selinux=0 in boot.kernelParams";
                lsm = trips "an lsm= without selinux in boot.kernelParams";
                permissive = warns "enforcing=0 in boot.kernelParams";
                sudo = warns "security.sudo.package is built without SELinux";
                openssh = warns "services.openssh.package is built without SELinux";
              };
              sshd = {
                services.openssh.enable = true;
              };
            in
            assert lib.all (check: !(check { })) (lib.attrValues fallOpen);
            assert !(fallOpen.openssh sshd);
            assert fallOpen.pam { security.pam.package = pkgs.linux-pam; };
            assert fallOpen.systemd { systemd.package = pkgs.systemd; };
            assert fallOpen.broker { services.dbus.brokerPackage = pkgs.dbus-broker; };
            # only the bus that runs (broker by default)
            assert !(fallOpen.dbus { services.dbus.dbusPackage = pkgs.dbus; });
            assert fallOpen.dbus {
              services.dbus.implementation = "dbus";
              services.dbus.dbusPackage = pkgs.dbus;
            };
            assert !(fallOpen.dbus { services.dbus.implementation = "dbus"; });
            assert fallOpen.selinuxOff { boot.kernelParams = [ "selinux=0" ]; };
            assert fallOpen.lsm { boot.kernelParams = [ "lsm=landlock,yama" ]; };
            assert fallOpen.lsm { security.lsm = lib.mkForce [ "landlock" ]; };
            assert !(fallOpen.lsm { boot.kernelParams = [ "lsm=landlock,selinux" ]; });
            assert fallOpen.permissive { boot.kernelParams = [ "enforcing=0" ]; };
            assert
              !(fallOpen.permissive {
                boot.kernelParams = [ "enforcing=0" ];
                security.selinux.mode = "permissive";
              });
            assert fallOpen.sudo { security.sudo.package = pkgs.sudo; };
            # What the module adds to a unit of nixpkgs is not there without that
            # unit: alone it would be a unit without ExecStart=, which systemd
            # refuses.
            assert
              let
                unit =
                  name: extra:
                  ((minimal system).extendModules { modules = [ extra ]; })
                  .config.systemd.units."${name}.service".text or null;
                has = infix: text: text != null && lib.hasInfix infix text;
                optimise = unit "nix-optimise" { };
              in
              has "\nExecStart=" optimise
              && has "/bin/selinux-relabel-store /run/current-system" optimise
              && unit "nix-optimise" { nix.enable = false; } == null
              && has "SELinuxContext=system_u:system_r:nix_daemon_t:s0" (unit "nix-daemon" { })
              && unit "nix-daemon" { nix.enable = false; } == null
              && unit "nix-daemon" { nix.daemon.enable = false; } == null
              && has "suid-sgid-wrappers-pre-start" (unit "suid-sgid-wrappers" { })
              && unit "suid-sgid-wrappers" { security.enableWrappers = false; } == null;
            # root mapped to staff_u by name: a root service's sudo fails
            assert warns "sudo run by a service as root fails" { security.selinux.logins.root = "staff_u"; };
            # the same for a system user named; not without sudo
            assert warns "sudo run by a service as nobody fails" {
              security.selinux.logins.nobody = "staff_u";
            };
            assert
              !(warns "sudo run by a service as" {
                security.selinux.logins.root = "staff_u";
                security.sudo.enable = false;
              });
            assert
              !(warns "sudo run by a service as" {
                users.users.bob = {
                  isNormalUser = true;
                  uid = 1001;
                };
                security.selinux.logins = {
                  bob = "staff_u";
                  __default__ = "staff_u";
                };
              });
            # An administrator (wheel, or named by a sudo rule) whose login is
            # user_u, guest_u or xguest_u keeps no admin role through sudo:
            # once enforcing, `sudo nixos-rebuild` fails for them. Named; fatal
            # in enforcing mode when root has no way in (immutable users, no
            # password, no SSH key) and no other administrator keeps a role (one
            # who can log in and run any command, or nixos-rebuild, as root).
            assert
              let
                erin = extra: {
                  imports = [
                    {
                      users.users.erin = {
                        isNormalUser = true;
                        uid = 1004;
                        extraGroups = [ "wheel" ];
                      };
                      users.users.frank = {
                        isNormalUser = true;
                        uid = 1005;
                      };
                      security.selinux.logins.__default__ = "user_u";
                    }
                    extra
                  ];
                };
                lockout = name: warns "makes ${name} (an administrator) ";
                fatal = trips "and root has no way in";
                user = name: uid: groups: seuser: {
                  users.users.${name} = {
                    isNormalUser = true;
                    inherit uid;
                    extraGroups = groups;
                    hashedPassword = "$y$j9T$abc$def";
                  };
                  security.selinux.logins = lib.optionalAttrs (seuser != null) { ${name} = seuser; };
                };
                oneCommand = name: command: {
                  security.sudo.extraRules = [
                    {
                      users = [ name ];
                      commands = [ command ];
                    }
                  ];
                };
                restart = "/run/current-system/sw/bin/systemctl restart app.service";
                # alice, __default__ = user_u, and deploy, who may run one command
                deploy = aliceAs: {
                  imports = [
                    noWayBack
                    (user "alice" 1006 [ "wheel" ] aliceAs)
                    (user "deploy" 1007 [ ] null)
                    (oneCommand "deploy" restart)
                    { security.selinux.logins.__default__ = "user_u"; }
                  ];
                };
                noWayBack = {
                  users.mutableUsers = false;
                  security.selinux.mode = "enforcing";
                };
              in
              lockout "erin" (erin { })
              && !(lockout "frank" (erin { }))
              && !(lockout "erin" (erin {
                security.selinux.logins.erin = "staff_u";
              }))
              && !(lockout "erin" (erin {
                security.selinux.logins.erin = "unconfined_u";
              }))
              && !(lockout "erin" (erin {
                security.selinux.logins."%wheel" = "staff_u";
              }))
              && lockout "erin" (erin {
                security.selinux.logins."%wheel" = "guest_u";
              })
              && lockout "frank" (erin {
                security.sudo.extraRules = [
                  {
                    users = [ "frank" ];
                    commands = [ "ALL" ];
                  }
                ];
              })
              && !(lockout "erin" (erin {
                security.sudo.enable = false;
              }))
              && !(fatal (erin { }))
              && fatal (erin noWayBack)
              && !(fatal (erin {
                imports = [ noWayBack ];
                users.users.root.hashedPassword = "$y$j9T$abc$def";
              }))
              && fatal (erin {
                imports = [ noWayBack ];
                users.users.root.hashedPassword = "!";
              })
              && !(fatal (erin {
                imports = [ noWayBack ];
                users.users.root.openssh.authorizedKeys.keys = [ "ssh-ed25519 AAAA root" ];
              }))
              && !(fatal (erin {
                imports = [ noWayBack ];
                security.selinux.mode = lib.mkForce "permissive";
              }))
              && !(fatal (erin {
                imports = [ noWayBack ];
                security.selinux.logins.erin = "staff_u";
              }))
              # another administrator keeps a role: warnings only
              && !(fatal (deploy "staff_u"))
              && lockout "deploy" (deploy "staff_u")
              && !(lockout "alice" (deploy "staff_u"))
              && !(fatal (deploy "unconfined_u"))
              && !(fatal (erin {
                imports = [
                  noWayBack
                  (user "alice" 1006 [ "wheel" ] "staff_u")
                ];
              }))
              # none does: every one is user_u, or may run one command only
              && fatal (deploy null)
              && fatal (erin {
                imports = [
                  noWayBack
                  (user "alice" 1006 [ ] "staff_u")
                  (oneCommand "alice" restart)
                ];
              })
              # nor one who has no password or key
              && fatal (erin {
                imports = [
                  noWayBack
                  (user "alice" 1006 [ "wheel" ] "staff_u")
                ];
                users.users.alice.hashedPassword = lib.mkForce null;
              })
              # nixos-rebuild is enough to change the configuration back
              && !(fatal (erin {
                imports = [
                  noWayBack
                  (user "alice" 1006 [ ] "staff_u")
                  (oneCommand "alice" "/run/current-system/sw/bin/nixos-rebuild")
                ];
              }))
              # staff_u gets no role from doas
              && fatal (erin {
                imports = [
                  noWayBack
                  (user "alice" 1006 [ "wheel" ] "staff_u")
                ];
                security.sudo.enable = false;
                security.doas.enable = true;
              })
              # one command only, and nobody else: nothing is lost to anyone
              && !(fatal {
                imports = [
                  noWayBack
                  (user "deploy" 1007 [ ] "user_u")
                  (oneCommand "deploy" restart)
                ];
              });
            # The same for an administrator who has staff_u and only a doas rule:
            # doas changes no role. Nobody else is there. The advice names
            # staff_u only where sudo gives it the role.
            assert
              let
                alice = seuser: extra: {
                  imports = [
                    {
                      users.users.alice = {
                        isNormalUser = true;
                        uid = 1006;
                        extraGroups = [ "wheel" ];
                        hashedPassword = "$y$j9T$abc$def";
                      };
                      security.selinux.mode = lib.mkDefault "enforcing";
                      security.selinux.logins.alice = seuser;
                    }
                    extra
                  ];
                };
                doas = {
                  security.sudo.enable = false;
                  security.doas.enable = true;
                };
                immutable.users.mutableUsers = false;
                sudo-rs = {
                  security.sudo.enable = false;
                  security.sudo-rs.enable = true;
                };
                # sudo and doas are there, but alice is in the rules of doas only
                doasRule = {
                  users.users.alice.extraGroups = lib.mkForce [ ];
                  security.doas = {
                    enable = true;
                    extraRules = [ { users = [ "alice" ]; } ];
                  };
                };
                both = a: b: {
                  imports = [
                    a
                    b
                  ];
                };
                # another administrator is there, alice is none
                doasLimited = rule: {
                  users = {
                    mutableUsers = false;
                    users.alice.extraGroups = lib.mkForce [ ];
                    users.bob = {
                      isNormalUser = true;
                      extraGroups = [ "wheel" ];
                      hashedPassword = "$y$j9T$abc$def";
                    };
                  };
                  security.doas = {
                    enable = true;
                    extraRules = [ ({ users = [ "alice" ]; } // rule) ];
                  };
                };
                warned = warns "makes alice (an administrator) ";
                fatal = trips "and root has no way in";
                staffAdvice = warns "logins.alice = \"staff_u\";";
                otherAdvice = warns "logins.alice = \"unconfined_u\";";
              in
              # users.mutableUsers = true: root can get a password, so a warning
              warned (alice "staff_u" doas)
              && !(fatal (alice "staff_u" doas))
              && fatal (alice "staff_u" (both doas immutable))
              && !(warned (alice "staff_u" (both doas immutable)))
              && warned (alice "staff_u" doasRule)
              && fatal (alice "staff_u" (both doasRule immutable))
              # a group's mapping and __default__ count too
              && fatal (
                alice "staff_u" {
                  imports = [ (both doas immutable) ];
                  security.selinux.logins = lib.mkForce { "%wheel" = "staff_u"; };
                }
              )
              # root has a way in, or nothing is refused: a warning
              && lib.all (extra: warned (alice "staff_u" extra) && !(fatal (alice "staff_u" extra))) [
                (both (both doas immutable) { users.users.root.hashedPassword = "$y$j9T$abc$def"; })
                (both (both doas immutable) { security.selinux.mode = "permissive"; })
              ]
              # what gives alice a role: sudo beside doas, or no confinement
              && lib.all (config: !(warned config) && !(fatal config)) [
                (alice "staff_u" immutable)
                (alice "staff_u" (both immutable { security.doas.enable = true; }))
                (alice "unconfined_u" (both doas immutable))
                (alice "unconfined_u" (both doasRule immutable))
                # (stopped for sudo-rs itself, below)
                (alice "staff_u" (both sudo-rs immutable))
                # a doas rule for one command, or for another user than root,
                # makes no administrator
                (alice "staff_u" (doasLimited {
                  cmd = "reboot";
                }))
                (alice "staff_u" (doasLimited {
                  runAs = "postgres";
                }))
                # sudo's rule names the group by number, or is text that the
                # module does not read
                (alice "staff_u" (
                  both (both doasRule immutable) {
                    users.groups.admins = {
                      gid = 990;
                      members = [ "alice" ];
                    };
                    security.sudo.extraRules = [
                      {
                        groups = [ 990 ];
                        commands = [ "ALL" ];
                      }
                    ];
                  }
                ))
                (alice "staff_u" (
                  both (both doasRule immutable) {
                    security.sudo.extraConfig = "alice ALL=(ALL:ALL) ALL";
                  }
                ))
              ]
              # ... but not if that text gives no rule
              && fatal (
                alice "staff_u" (
                  both (both doasRule immutable) {
                    security.sudo.extraConfig = "# alice ALL=(ALL:ALL) ALL\nDefaults env_keep += \\\n  LAB";
                  }
                )
              )
              && staffAdvice (alice "user_u" { })
              && lib.all (config: otherAdvice config && !(staffAdvice config)) [
                (alice "staff_u" doas)
                (alice "staff_u" doasRule)
                (alice "user_u" doas)
                (alice "user_u" doasRule)
                (alice "user_u" sudo-rs)
              ]
              && trips "logins.alice = \"unconfined_u\";" (alice "user_u" (both doas immutable))
              && !(trips "logins.alice = \"staff_u\";" (alice "user_u" (both doas immutable)));
            # fatal while a login is a confined administrator (staff_u): their
            # sudo would stay staff_t and could not run nixos-rebuild
            assert
              let
                staff = {
                  users.users.bob = {
                    isNormalUser = true;
                    uid = 1001;
                  };
                  security.selinux.logins.bob = "staff_u";
                  security.sudo.package = pkgs.sudo;
                };
                sudoFatal = trips "security.sudo.package is built without SELinux";
              in
              sudoFatal staff
              && !(sudoFatal { security.sudo.package = pkgs.sudo; })
              && !(sudoFatal (removeAttrs staff [ "security" ] // { security.selinux.logins.bob = "staff_u"; }));
            # sudo takes staff_u logins to sysadm_r whatever maps them (their
            # name, a %group, __default__), and no login of another SELinux
            # user: sudo would refuse unconfined_u the role.
            assert
              let
                sudoers =
                  logins:
                  ((minimal system).extendModules {
                    modules = [
                      {
                        users.users = {
                          alice = {
                            isNormalUser = true;
                            uid = 1000;
                            extraGroups = [ "wheel" ];
                          };
                          carol = {
                            isNormalUser = true;
                            uid = 1002;
                            extraGroups = [ "wheel" ];
                          };
                        };
                        security.selinux.logins = logins;
                      }
                    ];
                  }).config.security.sudo.extraConfig;
                lines = logins: lib.filter (l: l != "") (lib.splitString "\n" (sudoers logins));
                role = "role=sysadm_r, type=sysadm_t";
                byDefault = lines {
                  __default__ = "staff_u";
                  carol = "unconfined_u";
                };
                byGroup = lines {
                  "%wheel" = "staff_u";
                  carol = "unconfined_u";
                };
              in
              lib.elem "Defaults:alice ${role}" byDefault
              && lib.any (
                l: lib.hasPrefix "Defaults:ALL," l && lib.hasInfix ",!carol" l && lib.hasInfix ",!root" l
              ) byDefault
              && !(lib.any (lib.hasInfix "__default__") byDefault)
              && !(lib.any (lib.hasPrefix "Defaults:carol ") byDefault)
              && lib.elem "Defaults:alice ${role}" byGroup
              && lib.any (l: l == "Defaults:%wheel,!carol ${role}") byGroup
              && !(lib.any (lib.hasPrefix "Defaults:carol ") byGroup)
              && !(lib.any (lib.hasPrefix "Defaults:ALL") byGroup)
              && !(lib.any (lib.hasInfix "sysadm_r") (lines {
                carol = "unconfined_u";
              }))
              # a member of two mapped groups gets the first by name (seusers'
              # order): %admins before %wheel, %users after %admins
              && lib.elem "Defaults:%wheel,!carol,!%admins ${role}" (lines {
                "%wheel" = "staff_u";
                "%admins" = "unconfined_u";
                carol = "unconfined_u";
              })
              && lib.elem "Defaults:%admins ${role}" (lines {
                "%admins" = "staff_u";
                "%users" = "user_u";
              })
              # system users get no line: a service's sudo would ask for
              # system_u:sysadm_r and fail
              && lib.any (
                l: lib.hasPrefix "Defaults:ALL," l && lib.hasInfix ",!nobody," l && lib.hasInfix ",!carol" l
              ) byDefault
              # a system user with a login shell that may use sudo (wheel, a
              # sudo rule) is a login: it gets the role; a service account with
              # a shell (postgres) does not, its services' sudo would fail
              && (
                let
                  shelled = lib.filter (l: l != "") (
                    lib.splitString "\n"
                      ((minimal system).extendModules {
                        modules = [
                          {
                            users.groups = {
                              deploy = { };
                              ci = { };
                              ops = { };
                            };
                            users.users = {
                              deploy = {
                                isSystemUser = true;
                                group = "deploy";
                                useDefaultShell = true;
                                extraGroups = [ "wheel" ];
                              };
                              ci = {
                                isSystemUser = true;
                                group = "ci";
                                useDefaultShell = true;
                              };
                              # in a group a sudo rule names
                              ops = {
                                isSystemUser = true;
                                group = "ops";
                                useDefaultShell = true;
                              };
                              alice = {
                                isNormalUser = true;
                                uid = 1000;
                              };
                            };
                            security.sudo.extraRules = [
                              {
                                users = [ "ci" ];
                                commands = [ "ALL" ];
                              }
                              {
                                groups = [ "ops" ];
                                commands = [ "ALL" ];
                              }
                            ];
                            services.postgresql.enable = true;
                            security.selinux.logins.__default__ = "staff_u";
                          }
                        ];
                      }).config.security.sudo.extraConfig
                  );
                in
                lib.elem "Defaults:deploy ${role}" shelled
                && lib.elem "Defaults:ci ${role}" shelled
                && lib.elem "Defaults:alice ${role}" shelled
                && !(lib.any (lib.hasPrefix "Defaults:postgres ") shelled)
                && lib.elem "Defaults:ops ${role}" shelled
                && lib.any (
                  l: lib.hasPrefix "Defaults:ALL," l && builtins.match ".*,!postgres[, ].*" l != null
                ) shelled
              )
              # names are escaped for sudoers, names like an alias too
              && lib.elem "Defaults:%domain\\ admins ${role}" (lines {
                "%domain admins" = "staff_u";
              })
              && lib.any (l: lib.hasPrefix "Defaults:ALL," l && lib.hasInfix ",!%a\\,b\\!c" l) (lines {
                __default__ = "staff_u";
                "%a,b!c" = "unconfined_u";
              })
              && lib.elem "Defaults:\\ADMIN ${role}" (
                lib.filter (l: l != "") (
                  lib.splitString "\n"
                    ((minimal system).extendModules {
                      modules = [
                        {
                          users.users.ADMIN = {
                            isNormalUser = true;
                            uid = 1003;
                          };
                          security.selinux.logins.ADMIN = "staff_u";
                        }
                      ];
                    }).config.security.sudo.extraConfig
                )
              );
            # A login in two mapped groups: with a uid the policy build refuses
            # it, so it needs a mapping of its own; without one the first group
            # wins, with a warning when they differ. A normal user's group is
            # users by default.
            assert
              let
                clash = trips "is in the mapped groups %users, %wheel";
                shadow = warns "alice is in the mapped groups %users, %wheel";
                alice = uid: logins: {
                  users.users.alice = {
                    isNormalUser = true;
                    inherit uid;
                    extraGroups = [ "wheel" ];
                  };
                  security.selinux.logins = logins;
                };
                both = {
                  "%users" = "user_u";
                  "%wheel" = "staff_u";
                };
                same = {
                  "%users" = "staff_u";
                  "%wheel" = "staff_u";
                };
              in
              clash (alice 1000 both)
              && clash (alice 1000 same)
              && !(clash (alice null both))
              && shadow (alice null both)
              && !(clash (alice null same))
              && !(shadow (alice null same))
              && !(clash (alice 1000 (both // { alice = "staff_u"; })))
              && !(clash (alice 1000 { "%wheel" = "staff_u"; }));
            # sudoers cannot hold these names
            assert trips "ALL is a reserved word of sudoers" { security.selinux.logins.ALL = "staff_u"; };
            assert trips "has a line break or a tab" {
              security.selinux.logins."%a\nDefaults:x y" = "staff_u";
            };
            assert trips "means something else to sudoers" {
              security.selinux.logins."%:domain admins" = "staff_u";
            };
            assert fallOpen.openssh (lib.recursiveUpdate sshd { services.openssh.package = pkgs.openssh; });
            assert !(fallOpen.openssh { services.openssh.package = pkgs.openssh; });
            assert fails { security.apparmor.enable = true; };
            # Options of 0.1.0 that are gone: a configuration that still sets one
            # stops with a message that names it and says what to do, also with
            # the value that was the default.
            assert
              let
                gone =
                  option: hint: value:
                  let
                    extra.security.selinux = lib.setAttrByPath (lib.splitString "." option) value;
                    says =
                      a:
                      !a.assertion
                      && lib.hasInfix "`security.selinux.${option}'" a.message
                      && lib.hasInfix hint a.message;
                  in
                  lib.assertMsg
                    (
                      lib.any says ((minimal system).extendModules { modules = [ extra ]; }).config.assertions
                      && fails extra
                    )
                    "security.selinux.${option} = ${lib.generators.toPretty { multiline = false; } value}: no message";
              in
              lib.all (gone "policy.flavor" "always Fedora's") [
                "fedora"
                "refpolicy"
              ]
              && lib.all (gone "type" "always \"targeted\"") [
                "targeted"
                "mls"
              ]
              && lib.all (gone "relabelBeforeStart" "bin/restorecon -R <path>") [
                { }
                { postfix = [ "/var/lib/postfix" ]; }
              ]
              && lib.all (gone "store.labeling" "as with \"uniform\"") [
                "uniform"
                "faithful"
              ]
              && gone "store.defaultType" "always bin_t" "bin_t"
              && gone "store.extraFunctionalTypes" "always keep their types" [ "modules_object_t" ]
              && lib.all (gone "store.allowSuidMount" "always mounted without nosuid") [
                true
                false
              ];
            # Builds keep no_new_privs and the seccomp filter, set through
            # nix.settings or nix.extraOptions (its lines come later and win).
            assert !(noNewPrivs { }) && !(seccomp { });
            assert noNewPrivs { nix.settings.allow-new-privileges = true; };
            assert noNewPrivs { nix.extraOptions = "allow-new-privileges = true"; };
            assert
              !(noNewPrivs {
                nix.settings.allow-new-privileges = true;
                nix.extraOptions = "allow-new-privileges = false # builds";
              });
            assert
              !(noNewPrivs {
                nix.settings.allow-new-privileges = true;
                security.selinux.nixBuildDomain = false;
              });
            assert seccomp { nix.settings.filter-syscalls = false; };
            assert seccomp { nix.extraOptions = "max-jobs = 2\nfilter-syscalls = false\n"; };
            assert !(seccomp { nix.extraOptions = "# filter-syscalls = false"; });
            # staff_u logins need sudo, which changes the role, whatever maps
            # them; other SELinux users need no role change
            assert
              let
                bob = seuser: {
                  users.users.bob = {
                    isNormalUser = true;
                    uid = 1001;
                    extraGroups = [ "wheel" ];
                  };
                  security.selinux.logins.bob = seuser;
                };
                rs =
                  extra:
                  lib.recursiveUpdate extra {
                    security.sudo.enable = false;
                    security.sudo-rs.enable = true;
                  };
              in
              !(sudoRs (bob "staff_u"))
              && sudoRs (rs (bob "staff_u"))
              && sudoRs (rs {
                security.selinux.logins.__default__ = "staff_u";
              })
              && sudoRs (
                rs (
                  removeAttrs (bob "staff_u") [ "security" ]
                  // {
                    security.selinux.logins."%wheel" = "staff_u";
                  }
                )
              )
              && !(sudoRs (rs (bob "unconfined_u")))
              && !(sudoRs (rs (bob "user_u")))
              && !(sudoRs (rs {
                security.selinux.logins."%wheel" = "user_u";
              }))
              && !(sudoRs (rs { }));
            assert lib.elem "alice" allowed && lib.elem "root" allowed;
            assert !(lib.elem "bob" allowed) && !(lib.elem "dave" allowed);
            assert !(lets { });
            # the owner's own list stays as it is, and with nobody confined the
            # setting is not touched
            assert
              let
                allowedBy =
                  extra: ((minimal system).extendModules { modules = [ extra ]; }).config.nix.settings.allowed-users;
                own = [
                  "root"
                  "alice"
                ];
              in
              (confined { nix.settings.allowed-users = own; }).nix.settings.allowed-users == own
              && (confined { nix.settings.allowed-users = lib.mkDefault own; }).nix.settings.allowed-users == own
              && allowedBy { } == [ "*" ]
              && allowedBy { nix.settings.allowed-users = [ "@wheel" ]; } == [ "@wheel" ]
              # (a login that is not declared can be mapped too)
              && !(lib.elem "*" (allowedBy {
                security.selinux.logins.__default__ = "user_u";
              }));
            # another setting letting a confined login in after all
            assert lets { nix.settings.allowed-users = [ "*" ]; };
            assert lets { nix.settings.trusted-users = [ "@wheel" ]; };
            assert lets { nix.settings.extra-allowed-users = [ "dave" ]; };
            # a string is a list of names to Nix
            assert lets { nix.settings.extra-trusted-users = "root bob"; };
            # nix.extraOptions comes after the settings in nix.conf, and the
            # last allowed-users or trusted-users line wins
            assert lets { nix.extraOptions = "allowed-users = *"; };
            assert lets { nix.extraOptions = "trusted-users = root @wheel"; };
            assert lets { nix.extraOptions = "max-jobs = 2\n\textra-allowed-users\t=  root dave  # builds\n"; };
            # a comment does not, nor a list without them
            assert
              !(lets {
                nix.extraOptions = "# allowed-users = *\ntrusted-users = root alice # not bob\n";
              });
            # A PAM service that starts sessions without pam_selinux is named
            # while anyone is confined; security.selinux.pamServices adds it.
            # run0 (with polkit) and cockpit have it as login and sshd do,
            # cockpit also when nobody is confined.
            assert
              let
                pamWarnings =
                  extra: lib.filter (lib.hasInfix "starts sessions without pam_selinux") (confined extra).warnings;
                cockpit = {
                  services.cockpit.enable = true;
                  security.polkit.enable = true;
                };
                other.security.pam.services.other.startSession = true;
                added = lib.recursiveUpdate other { security.selinux.pamServices = [ "other" ]; };
                pamOf = config: service: lib.hasInfix "pam_selinux.so" config.security.pam.services.${service}.text;
              in
              pamWarnings { } == [ ]
              && map (lib.hasInfix "PAM service other ") (pamWarnings other) == [ true ]
              && pamWarnings added == [ ]
              && pamWarnings cockpit == [ ]
              && pamOf (confined cockpit) "systemd-run0"
              && pamOf ((minimal system).extendModules { modules = [ cockpit ]; }).config "cockpit";
            # nixBuildDomain: a hook given as a path outside the store is named
            # (it would run confined, or not at all), one in the store is not;
            # a build-dir of its own is created and labelled by tmpfiles.
            assert
              let
                with' = extra: ((minimal system).extendModules { modules = [ extra ]; }).config;
                hookWarnings = extra: lib.filter (lib.hasInfix "nixBuildDomain") (with' extra).warnings;
                etcHook = "/etc/nix/hook.sh";
              in
              map (lib.hasInfix etcHook) (hookWarnings {
                nix.settings.post-build-hook = etcHook;
              }) == [ true ]
              && hookWarnings { nix.settings.post-build-hook = pkgs.writeShellScript "hook" "true"; } == [ ]
              &&
                hookWarnings {
                  nix.settings.post-build-hook = etcHook;
                  security.selinux.nixBuildDomain = false;
                } == [ ]
              &&
                lib.elem "z /var/tmp/nix-builds - - - -"
                  (with' { nix.settings.build-dir = "/var/tmp/nix-builds"; }).systemd.tmpfiles.rules;
            # The builds of system.autoUpgrade go through the Nix daemon (in the
            # unit's own domain some programs may not write their output), unless
            # the configuration says otherwise. Without autoUpgrade no unit appears.
            assert
              let
                services = extra: ((minimal system).extendModules { modules = [ extra ]; }).config.systemd.services;
                remote = extra: (services extra).nixos-upgrade.environment.NIX_REMOTE;
                autoUpgrade.enable = true;
              in
              remote { system = { inherit autoUpgrade; }; } == "daemon"
              &&
                remote {
                  system = { inherit autoUpgrade; };
                  systemd.services.nixos-upgrade.environment.NIX_REMOTE = "local";
                } == "local"
              && !(services { }) ? nixos-upgrade
              # no daemon, so root's nix has to open the store itself
              && !(services {
                system = { inherit autoUpgrade; };
                nix.daemon.enable = false;
              }).nixos-upgrade.environment
                ? NIX_REMOTE;
            # nixBuildDomain and sandbox paths: one outside the store is named
            # (builds may not be able to use it), but not /run/binfmt and the
            # store paths of boot.binfmt.emulatedSystems, the compiler cache of
            # programs.ccache (labelled for builds), nor one the configuration
            # labels itself.
            assert
              let
                with' = extra: ((minimal system).extendModules { modules = [ extra ]; }).config;
                sandboxWarnings =
                  extra: lib.filter (lib.hasInfix "a sandbox path in nix.settings") (with' extra).warnings;
                sccache = "/var/cache/sccache";
              in
              map (lib.hasInfix sccache) (sandboxWarnings {
                nix.settings.extra-sandbox-paths = [ "${sccache}?" ];
              }) == [ true ]
              &&
                sandboxWarnings {
                  programs.ccache.enable = true;
                  nix.settings.extra-sandbox-paths = [
                    "/var/cache/ccache"
                    "/bin/sh=${pkgs.bash}/bin/sh"
                  ];
                  boot.binfmt.emulatedSystems = [
                    (if system == "x86_64-linux" then "aarch64-linux" else "x86_64-linux")
                  ];
                } == [ ]
              &&
                sandboxWarnings {
                  nix.settings.extra-sandbox-paths = [ sccache ];
                  security.selinux.policy.extraFileContexts = "${sccache}(/.*)? gen_context(system_u:object_r:nix_store_t,s0)";
                } == [ ]
              &&
                sandboxWarnings {
                  nix.settings.extra-sandbox-paths = [ sccache ];
                  security.selinux.nixBuildDomain = false;
                } == [ ]
              &&
                lib.elem "z /var/cache/ccache - - - -"
                  (with' {
                    programs.ccache.enable = true;
                    nix.settings.extra-sandbox-paths = [ "/var/cache/ccache" ];
                  }).systemd.tmpfiles.rules
              # an entry for another path does not count, and "target=source"
              # splits at the first "=" (the source here is outside the store)
              &&
                map (lib.hasInfix sccache) (sandboxWarnings {
                  nix.settings.extra-sandbox-paths = [
                    "/x=${sccache}=${pkgs.bash}"
                    sccache
                  ];
                  security.selinux.policy.extraFileContexts = "${sccache}-old(/.*)? gen_context(system_u:object_r:nix_store_t,s0)";
                }) == [
                  true
                  true
                ];
            # Port entries libsemanage would refuse only when it links the
            # policy, without naming the option: beyond 65535, a range written
            # backwards, and entries that overlap within a protocol (with the
            # same type too). A leading zero is a decimal number.
            assert
              let
                ports = map (port: {
                  inherit port;
                  type = "ssh_port_t";
                });
                other = port: {
                  inherit port;
                  type = "http_port_t";
                };
                overlap = entries: trips "these entries overlap: " { security.selinux.ports = entries; };
              in
              fails { security.selinux.ports = ports [ "70000-70001" ]; }
              && fails { security.selinux.ports = ports [ "900-800" ]; }
              && fails { security.selinux.ports = ports [ "-80" ]; }
              && !(fails { security.selinux.ports = ports [ "0800-0900" ]; })
              && overlap (ports [ 2222 ] ++ [ (other 2222) ])
              && overlap (ports [ "2200-2299" ] ++ [ (other "2250-2350") ])
              && overlap (ports [ "2200-2299" ] ++ [ (other 2222) ])
              && overlap (ports [
                2222
                "2222-2222"
              ])
              # the message names them, and not the third
              && trips "overlap: tcp 2222 (ssh_port_t), tcp 2200-2299 (http_port_t)." {
                security.selinux.ports =
                  ports [
                    2222
                    2300
                  ]
                  ++ [ (other "2200-2299") ];
              }
              # what two modules both say, another protocol, a neighbour
              && !(overlap (
                ports [
                  2222
                  2222
                  "2223-2230"
                ]
                ++ [ (other 2222 // { protocol = "udp"; }) ]
              ));
            # pathAliases and fileAliases: file_contexts.subs holds absolute
            # paths without spaces, and libselinux matches a path that ends
            # in "/" nothing below it: the slash goes.
            assert
              let
                aliasesFail = name: fails { security.selinux.${name}."/srv/www" = "var/www"; };
                # (file_contexts.subs is written by the policy's build)
                subs =
                  aliases: line:
                  lib.hasInfix "${line}\n"
                    ((minimal system).extendModules { modules = [ { security.selinux.pathAliases = aliases; } ]; })
                    .config.security.selinux.policy.package.buildCommand;
              in
              aliasesFail "pathAliases"
              && aliasesFail "fileAliases"
              && fails { security.selinux.pathAliases."srv/www" = "/var/www"; }
              && fails { security.selinux.pathAliases."/srv/my www" = "/var/www"; }
              && fails { security.selinux.pathAliases."/srv/www" = "/var/my www"; }
              && fails { security.selinux.pathAliases."/" = "/var/www"; }
              && fails { security.selinux.pathAliases."//" = "/var/www"; }
              && subs { "/srv/www/" = "/var/www/"; } "/srv/www /var/www"
              && subs { "/persist/" = "/"; } "/persist /";
            # The module's alias for a service's directory (here a Redis server's)
            # gives way to one of the user's for the same path, in either option,
            # with and without a slash at the end.
            assert
              let
                state = name: "/var/lib/redis-${name}";
                subs =
                  ((minimal system).extendModules {
                    modules = [
                      {
                        services.redis.servers = lib.genAttrs [ "own" "p1" "p2" "f1" "f2" ] (_: {
                          enable = true;
                        });
                        security.selinux = {
                          pathAliases = {
                            ${state "p1"} = "/srv/db";
                            "${state "p2"}/" = "/srv/db";
                          };
                          fileAliases = {
                            ${state "f1"} = "/srv/db";
                            "${state "f2"}/" = "/srv/db";
                          };
                        };
                      }
                    ];
                  }).config.security.selinux.policy.package.buildCommand;
                has = name: to: lib.hasInfix "${state name} ${to}\n" subs;
              in
              has "own" "/var/lib/redis"
              && lib.all (name: has name "/srv/db" && !(has name "/var/lib/redis")) [
                "p1"
                "p2"
                "f1"
                "f2"
              ];
            # The late relabel labels a /home made anew before systemd-tmpfiles
            # gives /home itself its label (Q /home), which would make it look
            # labelled.
            assert lib.elem "systemd-tmpfiles-setup.service"
              (minimal system).config.systemd.services.selinux-relabel-mounts.before;
            # The initrd names what systemd must relabel (a tmpfs root, /run's
            # mounts) before it starts what can fail or run out of memory, and
            # a setfiles killed for its memory fails its own walk, not the unit.
            assert
              let
                inherit ((minimal system).config) boot systemd;
                unit = boot.initrd.systemd.services.selinux-relabel;
                parts = lib.splitString "relabel-extra.d/nixos.relabel" unit.script;
              in
              lib.length parts == 2
              && !(lib.hasInfix "/selinux/relabel" (lib.head parts))
              && !(lib.hasInfix "$state" (lib.head parts))
              && unit.serviceConfig.OOMPolicy == "continue"
              && systemd.services.selinux-relabel-mounts.serviceConfig.OOMPolicy == "continue";
            # A boot without SELinux only drops the record of the relabel: a
            # touch of /.autorelabel fails where / is read-only, before it.
            assert
              let
                unit = (minimal system).config.systemd.services.selinux-autorelabel-mark;
              in
              !(lib.hasInfix "/.autorelabel" unit.script)
              && unit.unitConfig.ConditionPathExists == "/var/lib/selinux/.relabelled";
            # The boot is on record before the journal on disk has it: one that
            # ends while it waits for another disk (after local-fs.target) would
            # look like one without SELinux.
            assert
              let
                unit = (minimal system).config.systemd.services.selinux-record-boot;
              in
              lib.elem "systemd-journal-flush.service" unit.before
              && !(lib.elem "local-fs.target" unit.after)
              && unit.unitConfig.RequiresMountsFor == "/var/lib/selinux"
              && lib.hasInfix "sync" unit.script;
            # an oci-containers volume of a host directory without :z or :Z
            # is named, also one the module has an alias for (Redis' socket);
            # one with :Z, below an alias of the user's, in /etc, in the store, a
            # named volume, or in a container run with label=disable is not
            assert
              let
                ociWarnings =
                  extra:
                  let
                    with' = (minimal system).extendModules {
                      modules = [
                        {
                          security.selinux.pathAliases."/srv/app" = "/srv/containers";
                          services.redis.servers.app.enable = true;
                          virtualisation.oci-containers.containers = {
                            app = {
                              image = "app";
                              volumes = [
                                "/var/lib/app:/data"
                                "/run/redis-app:/run/redis-app"
                                "/var/lib/ok:/ok:ro,Z"
                                "/srv/app/x:/x"
                                "/etc/localtime:/etc/localtime:ro"
                                "${pkgs.hello}:/hello:ro"
                                "named:/named"
                              ];
                            };
                          }
                          // extra;
                        }
                      ];
                    };
                  in
                  lib.filter (lib.hasInfix "oci-containers volumes") with'.config.warnings;
                one = ociWarnings { };
              in
              lib.length one == 1
              && lib.hasInfix "app: /var/lib/app:/data; app: /run/redis-app:/run/redis-app." (lib.head one)
              && !lib.any (lib.hasInfix "/var/lib/ok") one
              && !lib.any (lib.hasInfix "/srv/app/x") one
              && !lib.any (lib.hasInfix "localtime") one
              && !lib.any (lib.hasInfix "named:") one
              &&
                ociWarnings {
                  sock = {
                    image = "sock";
                    volumes = [ "/run/docker.sock:/run/docker.sock" ];
                    extraOptions = [ "--security-opt=label=disable" ];
                  };
                } == one;
            pkgs.runCommand "selinux-assertions" { inherit optionMatrix examples; } ''
              echo "$optionMatrix"
              echo "$examples"
              touch $out
            '';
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
