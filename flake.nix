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

    # Fedora's policy, built unmodified, and every policy source below: what
    # the newest released Fedora ships, in its stable updates (the build in
    # Koji's f<N>-updates, past Fedora's testing and gating; the comment above
    # each url names it). A weekly workflow (policy-update.yml, with
    # tools/fedora-stable.py) moves them to that release's newest stable
    # builds, and to the next release once Bodhi calls it current, runs all
    # of CI on that, and opens a pull request with the result, which a person
    # merges. The newest release, not an older one still supported: Fedora
    # updates it with the policy line it develops (f45 and rawhide had the
    # same 45.x builds), while an older release gets only backports and lacks
    # what NixOS' newer userland needs (f44 lacks, for example, the type kbd's
    # memfd keymaps need); every such gap would be a rule to maintain here.
    # A commit, not a tag: Fedora builds a commit (its spec's %global commit),
    # and not every one it ships is tagged.
    fedora-selinux-policy = {
      # selinux-policy-45.34-1.fc45, in f45-updates
      url = "github:fedora-selinux/selinux-policy/0bc1f569f730774761087e08377b1a6cc29f33a4";
      flake = false;
    };
    # Fedora's policy uses interfaces from container-selinux (Source4 of its
    # spec); a release, not the development branch.
    container-selinux = {
      # container-selinux-2.251.0-1.fc45, in f45-updates
      url = "github:containers/container-selinux/v2.251.0";
      flake = false;
    };

    # Policy modules Fedora ships with the package they confine, not in
    # selinux-policy, and installs with it (`Requires: (<name>-selinux if
    # selinux-policy-targeted)`): security.selinux.policy.packageModules.
    # Unmodified: the release tag of the project that Fedora's stable build
    # was made from, where the project has the policy, else the commit of
    # Fedora's package (dist-git) the build was made from, where the policy
    # lives (allRefs: dist-git serves only branch heads and tags by name; not
    # shallow: Nix leaves allRefs out of a shallow fetch).
    # Locked in flake.lock; the weekly policy update moves them.
    # notes/00-research-log.md lists the others and why they are left out.
    mysql-selinux = {
      # mysql-selinux-1.0.18-2.fc45, in f45-updates
      url = "github:devexp-db/mysql-selinux/1.0.18";
      flake = false;
    };
    # The branch: Fedora builds v0.0.5 with the two commits made after it
    # (/usr/bin paths for the daemon, systemd-homed) as patches; until a newer
    # tag, the branch's head (locked in flake.lock) is what Fedora builds (its
    # usbguard package, the same in rawhide, f45 and f44).
    usbguard-selinux = {
      url = "github:USBGuard/usbguard-selinux/master";
      flake = false;
    };
    flatpak = {
      # flatpak-1.19.0^really1.18.6-1.fc45, in f45-updates
      url = "github:flatpak/flatpak/1.18.6";
      flake = false;
    };
    cockpit = {
      # cockpit-375-1.fc45, in f45-updates
      url = "github:cockpit-project/cockpit/375";
      flake = false;
    };
    fedora-fail2ban = {
      # fail2ban-1.1.0-19.fc45, in f45-updates
      url = "git+https://src.fedoraproject.org/rpms/fail2ban?ref=f45&rev=36927bc2e4c50f101c2ee7288034903ecc40e451&allRefs=1&shallow=0";
      flake = false;
    };
    fedora-frr = {
      # frr-10.7.0-1.fc45, in f45-updates
      url = "git+https://src.fedoraproject.org/rpms/frr?ref=f45&rev=fdf21f893f94aafc4a6a3c1eb6f25bd66f27e662&allRefs=1&shallow=0";
      flake = false;
    };
    fedora-grafana = {
      # grafana-12.4.16-1.fc45, in f45-updates
      url = "git+https://src.fedoraproject.org/rpms/grafana?ref=f45&rev=cdcc158bbc7f9ad26d3e056760882a1d79a8ac73&allRefs=1&shallow=0";
      flake = false;
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      fedora-selinux-policy,
      container-selinux,
      ... # the per-package policy modules: pkgs/selinux-policy/package-modules.nix
    }:
    let
      inherit (nixpkgs) lib;
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = f: lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      module = import ./modules/selinux.nix {
        fedoraPolicySrc = fedora-selinux-policy;
        containerSelinuxSrc = container-selinux;
        packageModuleSrcs = import ./pkgs/selinux-policy/package-modules.nix;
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
      # security.selinux.mode = "permissive";  # first boots: log, block nothing
      # Once `sudo selinux-audit` lists nothing that concerns you, remove the
      # mode line (the default is enforcing). README: "Try it".
      nixosModules.default =
        { lib, ... }:
        let
          months =
            date: 12 * lib.toIntBase10 (lib.substring 0 4 date) + lib.toIntBase10 (lib.substring 4 2 date);
          # The day of the user's nixpkgs, from its version (".20261205.c555305"; a channel
          # has none). Not from the input `nixpkgs`: without `follows` that is another
          # one, and to look at it is to download it.
          theirs = builtins.match "[.]([0-9]{8})[.].*" lib.trivial.versionSuffix;
        in
        {
          key = "nixos-selinux";
          imports = [ module ];
          warnings =
            lib.optional
              (
                theirs != null
                # (0: a copy without git's data, from npins or a channel)
                && self.lastModified or 0 != 0
                && months (lib.head theirs) - months self.lastModifiedDate > 4
              )
              ''
                nixos-selinux is more than four months older than your nixpkgs: update that input. If
                there is nothing newer, nobody maintains the project, and fixes in Fedora's policy
                do not reach you.'';
        };
      nixosModules.selinux = self.nixosModules.default;

      packages = forAllSystems (pkgs: rec {
        policy = (minimal pkgs.stdenv.hostPlatform.system).config.security.selinux.policy.package;
        default = policy;
        # the build-time domain prediction over ~75 service modules at once,
        # never booted (tests/service-matrix.nix)
        service-matrix-domains =
          (nixpkgs.lib.nixosSystem {
            modules = [
              module
              ./tests/test-system.nix
              ./tests/service-matrix.nix
              {
                nixpkgs.hostPlatform = pkgs.stdenv.hostPlatform.system;
                security.selinux.enable = true;
              }
            ];
          }).config.security.selinux.domainReport;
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
          tests = import ./tests/lib.nix { inherit pkgs nixpkgs module; };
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
          # Evaluation only: the minimal system with each option away from its
          # default, one at a time. A nixpkgs change that makes an assertion
          # (the fall-open checks above all) fire on a valid configuration
          # fails here, not on a user's machine.
          # drvPath evaluates the whole system and builds nothing. (Part of
          # checks.assertions.)
          optionMatrix =
            let
              variants = {
                mode-permissive = [ { security.selinux.mode = "permissive"; } ];
                nnp-init = [ { security.selinux.policy.nnpTransitions = "init"; } ];
                nnp-all = [ { security.selinux.policy.nnpTransitions = "all"; } ];
                disable-dontaudit = [ { security.selinux.policy.disableDontaudit = true; } ];
                no-nix-daemon-domain = [ { security.selinux.nixDaemonDomain = false; } ];
                no-nix-build-domain = [ { security.selinux.nixBuildDomain = false; } ];
                no-relabel-after-setup = [ { security.selinux.relabelAfterSetup = false; } ];
                nix-for-confined-logins = [ { security.selinux.nixForConfinedLogins = true; } ];
                trust-everything = [ { security.selinux.store.trust = "everything"; } ];
                no-canonical-links = [ { security.selinux.store.canonicalLinks = false; } ];
                read-only-image = [ { security.selinux.store.readOnlyImage = true; } ];
                domains-warn = [ { security.selinux.checks.domains = "warn"; } ];
                domains-off = [ { security.selinux.checks.domains = "off"; } ];
              };
              drvPath =
                modules:
                builtins.unsafeDiscardStringContext
                  ((minimal system).extendModules { inherit modules; }).config.system.build.toplevel.drvPath;
            in
            lib.concatLines (lib.mapAttrsToList (name: modules: "${name} ${drvPath modules}") variants);
        in
        {
          # evaluates and builds a whole system with SELinux (no VM)
          minimal-system = (minimal system).config.system.build.toplevel;
          # The build probes' system call numbers (tests/lab.py), against the
          # kernel headers of both architectures the VM tests run on (log §61).
          syscall-numbers =
            pkgs.runCommand "selinux-syscall-numbers" { nativeBuildInputs = [ pkgs.python3 ]; }
              ''
                python3 -I ${./tests/syscall-numbers.py} ${./tests/lab.py} \
                  x86_64=${pkgs.pkgsCross.gnu64.linuxHeaders} \
                  aarch64=${pkgs.pkgsCross.aarch64-multiplatform.linuxHeaders}
                touch $out
              '';
          # The module's shell with Nix' values filled in, as it runs: only
          # there is `$mode''${bit}` seen to be another variable.
          generated-shell =
            let
              c = (minimal system).config;
              units =
                prefix: services:
                lib.concatMapAttrs (n: s: {
                  "${prefix}-${n}" = s.script;
                }) (lib.filterAttrs (n: s: lib.hasInfix "selinux" n && s.script != "") services);
              scripts = {
                activation = "systemConfig=/x\n" + c.system.activationScripts.selinux.text;
                changes = "systemConfig=$PWD/new\n" + c.system.activationScripts.selinux-changes.text;
                login = c.environment.interactiveShellInit;
              }
              // units "initrd" c.boot.initrd.systemd.services
              // units "unit" c.systemd.services;
            in
            pkgs.runCommand "selinux-generated-shell" { nativeBuildInputs = [ pkgs.shellcheck ]; } (
              # SC2043, SC2194: loops and cases over what is one value here;
              # SC1007: `VAR= command`
              lib.concatStrings (
                lib.mapAttrsToList (n: text: ''
                  echo ${n}
                  shellcheck -s bash -S warning -e SC2043,SC2194,SC1007 ${pkgs.writeText n (builtins.unsafeDiscardStringContext text)}
                '') scripts
              )
              # and the scripts that a switch and a boot run from the store
              + ''
                # not on the PATH of NixOS' activation: such a line fails the switch
                if sed 's/^ *#.*//' ${pkgs.writeText "activation" (builtins.unsafeDiscardStringContext scripts.activation)} | grep -nE '(^|[|;&(])[[:space:]]*(sed|g?awk|perl|python3|systemctl|setfiles|restorecon|setsebool|getsebool|load_policy|find|diff)[[:space:]]'; then
                  echo "the activation names a program without its path"
                  exit 1
                fi
                for f in ${lib.removePrefix "+" (lib.head c.systemd.services.nixos-rebuild-switch-to-configuration.serviceConfig.ExecStartPre)} \
                  ${c.system.build.toplevel}/selinux/{apply-labels,relabel}; do
                  echo "$f"
                  shellcheck -s bash -S warning -e SC2043,SC2194,SC1007 "$f"
                done
                # what a system changes for its services is said before the switch
                # (dry-activate) and at the one that brings it, once
                grep -q 'snippet selinux-changes:$' ${pkgs.writeText "dry" (builtins.unsafeDiscardStringContext c.system.dryActivationScript)}
                sed "s#/run/current-system/#$PWD/old/#g; s#/nix/store/[^ ]*/bin/##g" \
                  ${pkgs.writeText "changes" (builtins.unsafeDiscardStringContext scripts.changes)} > changes
                mkdir -p {old,new}/selinux/{domains,policy}
                touch {old,new}/selinux/{domains/{problems,report.txt,unconfined},policy/permissive}
                echo 2026-12-01 | tee {old,new}/selinux/{policy-version,changes}
                changes() { (. ./changes) 2>&1; }
                [ -z "$(changes)" ] || { echo "nothing changed, and it says something"; exit 1; }
                echo "STATE a.service: x" > new/selinux/domains/problems
                [ "$(changes | tail -n 1)" = "  STATE a.service: x" ] || { echo "a finding is not said"; exit 1; }
                [ -z "$(IN_NIXOS_SYSTEMD_STAGE1=true changes)" ] || { echo "a finding is said at every boot"; exit 1; }
                echo "STATE a.service: x" > old/selinux/domains/problems
                [ -z "$(changes)" ] || { echo "a finding is said again"; exit 1; }
                echo "OUTSIDE b.service: y" >> new/selinux/domains/problems
                [ "$(changes | grep -c service:)" = 1 ] || { echo "not only the new one is said"; exit 1; }
                cp {new,old}/selinux/domains/problems
                # on one line, what it confines anew: a service that was unconfined, and
                # one the old system did not have; the policy, and what it ends
                printf '%s\t%s\tt\t/p\n' gains unconfined_service_t loses httpd_t same sshd_t \
                  > old/selinux/domains/report.txt
                printf '%s\t%s\tt\t/p\n' gains redis_t loses initrc_t same sshd_t \
                  added httpd_t plain unconfined_service_t \
                  docker container_runtime_t > new/selinux/domains/report.txt
                # (a domain of its own, and everything allowed)
                grep 'container_runtime_t\|unconfined_service_t' new/selinux/domains/report.txt \
                  > new/selinux/domains/unconfined
                echo 2026-12-17 > new/selinux/policy-version
                printf '%s\n' dhcpc_hook_t sshd_session_t tuned_ppd_t > old/selinux/policy/permissive
                printf '%s\n' a_new_t dhcpc_hook_t > new/selinux/policy/permissive
                changes | tee said
                [ "$(grep -c . said)" = 4 ]
                grep -q '^warning: SELinux: loses was confined (httpd_t), and now runs unconfined: /p' said
                grep -q '^SELinux: confined from now on, .*: gains added\. If one fails: sudo selinux-why' said
                grep -q '^SELinux: .* policy of 2026-12-17 (until now: 2026-12-01)' said
                grep -q '^SELinux: no longer permissive: sshd_session_t tuned_ppd_t - ' said
                # an update with a new section in CHANGELOG.md, once and not on the
                # way back; from a version that kept neither day; not the first install
                cp -r new old2; rm -r old; mv old2 old
                echo 2026-12-22 > new/selinux/changes
                [ "$(changes)" = "SELinux: this update of nixos-selinux may need something from you: https://github.com/WitteShadovv/nixos-selinux/blob/main/CHANGELOG.md (2026-12-22)" ]
                echo 2027-01-31 > old/selinux/changes
                [ -z "$(changes)" ] || { echo "the way back asks for something"; exit 1; }
                rm old/selinux/{changes,policy-version}
                changes | tee said
                grep -q 'policy of 2026-12-17 (until now: an earlier one)' said
                grep -q 'CHANGELOG.md (2026-12-22)$' said
                rm -r old/selinux/*
                changes | tee said
                if grep -q 'policy of\|CHANGELOG' said; then echo "a first install is told of an update"; exit 1; fi
                grep -Eqx '20[0-9]{2}-[01][0-9]-[0-3][0-9]' ${c.system.build.toplevel}/selinux/changes
                # only this machine's journal: a container's can be in there too
                cp ${pkgs.writeText "relabel" (builtins.unsafeDiscardStringContext scripts.initrd-selinux-relabel)} relabel
                sed -n '/^journal=/,/journal+=/p' relabel | sed "s#/sysroot/#$PWD/root/#g" > f
                echo '[ "$journal" -ef "$PWD/root/var/log/journal/$1" ] || { echo "wrong journal: $journal"; exit 1; }' >> f
                mkdir -p root/var/log/journal/{aaaa,bbbb} root/etc
                bash -eu f ""
                echo aaaa > root/etc/machine-id
                bash -eu f aaaa
                echo cccc > root/etc/machine-id
                bash -eu f ""
                # a relabel that has given up fails selinux-relabel-mounts at every
                # boot; the mounts below /etc are labelled all the same
                sed "s#/run/current-system/selinux/relabel#false#; s#/proc/mounts#$PWD/mounts#; s#[^ ]*/bin/setfiles#echo walked#" \
                  ${pkgs.writeText "mounts" (builtins.unsafeDiscardStringContext scripts.unit-selinux-relabel-mounts)} > late
                echo '/dev/sda1 /etc/NetworkManager ext4 rw,relatime 0 0' > mounts
                if bash -e late > said; then
                  echo "a relabel that failed passes for one that did not"
                  exit 1
                fi
                grep -q '^walked .* /etc/NetworkManager$' said || { echo "the mounts below /etc are not labelled"; exit 1; }
                touch $out
              ''
            );
          # The build-time domain check fails the build when a service would
          # run outside the domain upstream has for it. libvirt-guests is one
          # the check reports and the module accepts (Fedora runs that script
          # unconfined as well); without that exception the build must fail.
          # With checks.domains = "warn" the same system builds, and its activation
          # prints the report it links (once a loop: the report depends on the
          # labels, which depend on what the activation script refers to).
          # It lists what runs unconfined anyway (libvirt-guests) in domains/unconfined.
          # It also stands on the types kept under uniform labelling: if Fedora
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
                    # the policy knows /var/lib/redis, not /var/lib/redis-lab
                    services.redis.servers = {
                      "".enable = true;
                      lab.enable = true;
                    };
                    security.selinux.checks.ignoreUnits = lib.mkForce [ ];
                    systemd.services = {
                      # a script that runs a confined tool and is no daemon of its domain
                      keygen-first = {
                        wantedBy = [ "multi-user.target" ];
                        serviceConfig.StateDirectory = "keygen-first";
                        script = "${pkgs.openssh}/bin/ssh-keygen -A; exec ${pkgs.coreutils}/bin/sleep inf";
                      };
                      # a context that the program may not be started in
                      wrong-context = {
                        wantedBy = [ "multi-user.target" ];
                        serviceConfig = {
                          ExecStart = "${pkgs.coreutils}/bin/sleep inf";
                          SELinuxContext = "system_u:system_r:httpd_t:s0";
                        };
                      };
                      # a program that PID 1 may not start itself
                      tunnel = {
                        wantedBy = [ "multi-user.target" ];
                        serviceConfig.ExecStart = "${pkgs.openssh}/bin/ssh -N host";
                      };
                      # a daemon the policy knows, where it does not look for it
                      odd-nginx = {
                        wantedBy = [ "multi-user.target" ];
                        serviceConfig.ExecStart = "${
                          pkgs.runCommand "odd-nginx" { } "install -D ${pkgs.nginx}/bin/nginx $out/share/odd/nginx"
                        }/share/odd/nginx";
                      };
                    };
                  }
                ];
              };
              failed = pkgs.testers.testBuildFailure strict.config.security.selinux.domainReport;
              warned =
                (strict.extendModules {
                  modules = [
                    {
                      security.selinux = {
                        checks.domains = "warn";
                        permissiveDomains = [ "tftpd_t" ];
                        # a service confined by a policy of its own (README)
                        policy.packageModules.myapp = ./examples/myapp;
                      };
                      systemd.services =
                        lib.mapAttrs
                          (_: serviceConfig: {
                            wantedBy = [ "multi-user.target" ];
                            inherit serviceConfig;
                          })
                          {
                            myapp = {
                              ExecStart = "${
                                pkgs.runCommand "myapp" { } "install -D ${pkgs.hello}/bin/hello $out/bin/myapp"
                              }/bin/myapp";
                              StateDirectory = "myapp";
                              NoNewPrivileges = true;
                            };
                            # a program that systemd may not start where it is
                            outside.ExecStart = "/srv/app/server";
                            # the directory is /var/lib/private/redis
                            dynamic = {
                              ExecStart = "${pkgs.redis}/bin/redis-server";
                              DynamicUser = true;
                              StateDirectory = "redis";
                            };
                            # a package wrapped by its user (wrapProgram --prefix)
                            wrapped.ExecStart = "${
                              pkgs.symlinkJoin {
                                name = "redis-wrapped";
                                paths = [ pkgs.redis ];
                                nativeBuildInputs = [ pkgs.makeWrapper ];
                                postBuild = "wrapProgram $out/bin/redis-server --prefix PATH : ${pkgs.hello}/bin --set A b";
                              }
                            }/bin/redis-server";
                            # a script given as systemd quotes it
                            quoted.ExecStart = ''"${pkgs.writeShellScript "quoted" "exec ${pkgs.redis}/bin/redis-server"}" "arg"'';
                            # a daemon behind a link of its name
                            linked.ExecStart = "${
                              pkgs.runCommand "linked" { } ''
                                install -D ${pkgs.nginx}/bin/nginx $out/lib/server-8
                                mkdir $out/bin
                                ln -s ../lib/server-8 $out/bin/nginx
                              ''
                            }/bin/nginx";
                          };
                    }
                  ];
                }).config.system.build.toplevel;
              oneTier =
                (strict.extendModules {
                  modules = [
                    {
                      security.selinux = {
                        checks.domains = lib.mkForce "off";
                        store.trust = "everything";
                        # (that a policy with this links)
                        logins.__default__ = "user_u";
                      };
                    }
                  ];
                }).config.system.build.toplevel;
              # a domain where a port type belongs, a file's type where a domain does
              typo =
                pkgs.testers.testBuildFailure
                  ((minimal system).extendModules {
                    modules = [
                      {
                        security.selinux.ports = [
                          {
                            port = 8123;
                            type = "httpd_t";
                          }
                        ];
                        security.selinux.permissiveDomains = [ "var_lib_t" ];
                      }
                    ];
                  }).config.security.selinux.policy.package;
            in
            pkgs.runCommand "selinux-domain-check" { nativeBuildInputs = [ pkgs.setools ]; } ''
              p=$(echo ${policy}/etc/selinux/targeted/policy/policy.*)
              # the version that the oldest kernel in nixpkgs loads
              [ "''${p##*.}" = 33 ]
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
              grep -q 'ports (port 8123): httpd_t is not a port type' ${typo}/testBuildFailure.log
              grep -q 'permissiveDomains: var_lib_t is not a domain' ${typo}/testBuildFailure.log
              grep -Eq '^(UNCONFINED|DENIED) libvirt-guests.service' ${failed}/testBuildFailure.log
              grep -q 'checks.ignoreUnits = \[ .*"odd-nginx.service" "tunnel.service"' ${failed}/testBuildFailure.log
              [ "$(grep -c '^MISPLACED odd-nginx' ${failed}/testBuildFailure.log)" = 1 ]
              grep -q '^DENIED wrong-context.service: bin_t is not an entrypoint of httpd_t' ${failed}/testBuildFailure.log
              grep -q '^DENIED tunnel.service: init_t may not execute ssh_exec_t; .*script = "exec .*/bin/ssh ..."' ${failed}/testBuildFailure.log
              grep -q '^MISPLACED odd-nginx.service: .*security.selinux.fhsEquivalents = .*/share/odd/nginx"' ${failed}/testBuildFailure.log
              grep -Eq '^(UNCONFINED|DENIED) libvirt-guests.service' ${warned}/selinux/domains/problems
              grep -q 'selinux/domains/problems' ${warned}/activate
              # what selinux-audit names: only what the configuration says
              grep -qx tftpd_t ${warned}/selinux/permissive-domains
              grep -q '^STATE redis-lab.service: redis_t may not write to /var/lib/redis-lab (var_lib_t); .*pathAliases."/var/lib/redis-lab" = "/var/lib/redis"' ${warned}/selinux/domains/problems
              if grep '^STATE ' ${warned}/selinux/domains/problems | grep -vE '^STATE (redis-lab|dynamic).service'; then
                echo "a service that may use its directories is reported"
                exit 1
              fi
              grep -q '^STATE dynamic.service: .*pathAliases."/var/lib/private/redis" = "/var/lib/redis"' ${warned}/selinux/domains/problems
              grep -q '^OUTSIDE outside.service: .*script = "exec /srv/app/server"' ${warned}/selinux/domains/problems
              grep -Pq '^myapp.service\tmyapp_t\t' ${warned}/selinux/domains/report.txt
              grep -Pq '^wrapped.service\tredis_t\t' ${warned}/selinux/domains/report.txt
              grep -Pq '^quoted.service\tredis_t\t' ${warned}/selinux/domains/report.txt
              grep -q '^MISPLACED linked.service: .*httpd_t.*/lib/server-8"; fhs = "/usr/sbin/nginx"' ${warned}/selinux/domains/problems
              # what runs unconfined anyway, as information
              grep -Pq '^libvirt-guests.service\tunconfined_service_t\t' ${warned}/selinux/domains/unconfined
              # with one tier too, a switch to a system without the module must not
              # stay enforcing
              grep -q selinux-pre-switch ${oneTier}/etc/systemd/system/nixos-rebuild-switch-to-configuration.service.d/overrides.conf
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
                    -e "s|^booted=.*|booted=$T/booted|" $script > $2-notice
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
                tree() { rm -rf $T; mkdir -p $T/sys $T/state $T/booted/selinux; touch $T/state/.relabelled $T/booted/selinux/apply-labels; }
                for shell in bash zsh fish; do
                  # enforcing, relabel pending: the note to an administrator only
                  tree; echo 1 > $T/sys/enforce; touch $T/state/relabel-pending
                  run e $shell alice "users wheel"
                  expect "To apply them: sudo touch /var/lib/selinux/autorelabel"
                  expect_not "WARNING"
                  run e $shell bob users
                  expect_not "SELinux"
                  # the labels are not there
                  rm $T/state/.relabelled
                  run e $shell root root
                  expect "not all files are labelled yet"
                  touch $T/state/.relabelled
                  # the configured mode is not the one that runs
                  echo 0 > $T/sys/enforce; rm $T/state/relabel-pending
                  run e $shell bob users
                  expect "Note: SELinux runs permissive, the configuration says enforcing"
                  # permissive as configured: the reminder, to administrators
                  run p $shell root root
                  expect "Note: SELinux is permissive: it refuses nothing"
                  run p $shell bob users
                  expect_not "SELinux"
                  # a guest_u login may not read the mode: that is not "not active"
                  chmod 000 $T/sys/enforce
                  run e $shell carol users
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
                touch $out
              '';
          # A package that ships a program named passwd gets shadow's passwd_exec_t
          # by its name; the labels' collisions.tsv must name it next to shadow.
          collisions =
            let
              fake = pkgs.writeShellScriptBin "passwd" "echo not the real passwd";
              # a directory with a line break in its name, which would be a
              # manifest line of its own, for a file outside the store
              evil = pkgs.runCommand "line-break" { } ''
                d=$out/lib/systemd/system/$'x\nsystem_u:object_r:shadow_t:s0\t/etc'
                mkdir -p "$d"
                echo x > "$d/group"
              '';
              labels =
                ((minimal system).extendModules {
                  modules = [
                    {
                      environment.systemPackages = [
                        fake
                        evil
                      ];
                    }
                  ];
                }).config.security.selinux.labels;
            in
            pkgs.runCommand "selinux-collisions" { } ''
              cat ${labels}/collisions.tsv
              grep -qxF ${evil} ${labels}/trusted-paths
              if grep -vP '^[^\t]+\t/nix/store/' ${labels}/manifest.tsv; then
                echo "the manifest labels something outside the store"
                exit 1
              fi
              grep -P '^passwd_exec_t\tpasswd\tCOLLISION\t${fake}/bin/passwd$' ${labels}/collisions.tsv
              grep -P '^passwd_exec_t\tshadow\tCOLLISION\t/nix/store/[^\t]*/bin/passwd$' ${labels}/collisions.tsv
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
          # Port labels and permissive domains go where semanage puts them
          # (ports.local, a permissive_<type> module), and the policy has them:
          # a port label of its own ahead of the policy's for the same port.
          # Fedora's per-package modules are linked, but one set to null.
          policy-options =
            let
              policy =
                ((minimal system).extendModules {
                  modules = [
                    {
                      security.selinux = {
                        ports = [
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
                        # a .cil module whose store path starts with a digit, which
                        # no module's name may
                        policy.extraModules = [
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
                          # the README's line that keeps staff_u from running containers
                          (builtins.toFile "no-containers.cil" "(deny staff_t container_runtime_t (process (transition)))")
                        ];
                        # virtqemud_t: Fedora's policy makes it permissive already
                        permissiveDomains = [
                          "httpd_t"
                          "virtqemud_t"
                        ];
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
                    # m4 has macros of these names
                    {
                      security.selinux.policy.extraFileContexts = ''
                        /srv/index(/.*)?	gen_context(system_u:object_r:httpd_sys_content_t,s0)
                          /srv/dnl/format(/.*)?	--	system_u:object_r:httpd_sys_content_t:s0
                      '';
                    }
                  ];
                }).config.security.selinux.policy.package;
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
                      permissiveDomains = [ "httpd" ];
                      ports = [
                        {
                          port = 2222;
                          type = "ssh_port";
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
              # A module of the user's with the name of one of Fedora's ...
              clash = file: refused { extraModules = [ (builtins.toFile file "") ]; };
              # ... which a .pp has inside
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
              # a label for a path that has one in Fedora's policy
              conflict = refused {
                extraFileContexts = "/var/lib/pgsql(/.*)? gen_context(system_u:object_r:httpd_sys_content_t,s0)";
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
              # Fedora's own permissive domains are still there (besides the two above)
              test "$(grep -c '_t$' permissive)" -gt 2
              # the per-package modules are in, but the one left out
              seinfo "$p" -t > types
              grep -qx '   mysqld_t' types
              grep -qx '   fail2ban_t' types
              if grep -qx '   cockpit_ws_t' types; then exit 1; fi
              # (no-containers.cil: taken from staff_t alone)
              [ -z "$(sesearch -A -s staff_t -t container_runtime_t -c process -p transition "$p")" ]
              sesearch -A -s sysadm_t -t container_runtime_t -c process -p transition "$p" | grep -q .
              # the build-dir set above, labelled as new store paths are (two tiers)
              grep -E '^/var/tmp/nix-builds\(/\.\*\)\?\ssystem_u:object_r:nix_store_t:s0$' ${policy}/etc/selinux/targeted/contexts/files/file_contexts
              grep -P '^/srv/index\(/\.\*\)\?\tsystem_u:object_r:httpd_sys_content_t:s0$' ${policy}/etc/selinux/targeted/contexts/files/file_contexts
              grep -P '^/srv/dnl/format\(/\.\*\)\?\t--\tsystem_u:object_r:httpd_sys_content_t:s0$' ${policy}/etc/selinux/targeted/contexts/files/file_contexts
              # (libselinux takes the last line that matches)
              grep -E '^/var/lib/cups(/www)? ' ${policy}/etc/selinux/targeted/contexts/files/file_contexts.subs > subs
              diff subs - <<'EOF'
              /var/lib/cups /etc/cups
              /var/lib/cups/www /var/www
              EOF
              log=${failed}/testBuildFailure.log
              grep -F 'security.selinux.' $log
              grep -qF 'security.selinux.booleans.httpd_can_network_conect: the policy has no boolean httpd_can_network_conect (did you mean httpd_can_network_connect' $log
              grep -qF 'security.selinux.permissiveDomains: the policy has no domain httpd (did you mean httpd_t' $log
              grep -qF 'security.selinux.ports (port 2222): the policy has no port type ssh_port (did you mean ssh_port_t' $log
              grep -qF 'security.selinux.ports (port 2375): docker_port_t is now called container_port_t' $log
              grep -qF 'security.selinux.logins.alice: the policy has no user staf_u (did you mean staff_u' $log
              grep -F 'there is a module postgresql already' ${clash "postgresql.pp"}/testBuildFailure.log
              # (from a package of its own)
              grep -F 'there is a module mysql already' ${clash "mysql.cil"}/testBuildFailure.log
              grep -F 'a module has the name of another one inside' ${clashInside}/testBuildFailure.log
              grep -F 'postgresql: (filecon "/var/lib/pgsql(/.*)?"' ${conflict}/testBuildFailure.log
              touch $out
            '';
          # The policy's neverallow rules (checkNeverallow): on the minimal
          # system, and (x86_64) on the GNOME desktop, whose NixOS options add
          # rules (NetworkManager, avahi, colord, auditd); a policy build, no VM.
          # And the check itself: a rule in an extra module that lets logins
          # write shadow_t fails it, and no other does, in a system with the
          # options of this module's own that add rules.
          neverallow =
            let
              bad = pkgs.writeTextDir "site_local.cil" ''
                (allow login_userdomain shadow_t (file (read write)))
              '';
              withBad =
                ((minimal system).extendModules {
                  modules = [
                    {
                      security.selinux = {
                        store.trust = "everything";
                        nixForConfinedLogins = true;
                        policy = {
                          nnpTransitions = "all";
                          extraModules = [ "${bad}/site_local.cil" ];
                        };
                      };
                    }
                  ];
                }).config;
            in
            pkgs.runCommand "selinux-neverallow" { } ''
              ${checkNeverallow (minimal system).config}
              ${lib.optionalString (system == "x86_64-linux")
                "${checkNeverallow (tests.mkDesktop "enforcing").nodes.machine}"
              }
              if ${checkNeverallow withBad} > bad.txt 2>&1; then
                cat bad.txt
                echo "the neverallow check missed a rule of site_local that breaks one" >&2
                exit 1
              fi
              grep -F '+site_local: (allow login_userdomain shadow_t (file (read write)))' bad.txt
              if grep '^[+-][^+-]' bad.txt | grep -v '^+site_local: '; then
                echo "an option of this module adds a rule that breaks a neverallow rule" >&2
                exit 1
              fi
              touch $out
            '';
          # Assertions that must stop an evaluation: SELinux next to AppArmor
          # (only one of them would run), and a policy type that is not built.
          # And none fires on a valid configuration (optionMatrix).
          assertions =
            # nixos-rebuild switches in a transient unit of this name, and the
            # module adds the relabelling to it by that name. The VM tests start
            # the unit with a copy of the command, so a new name in nixpkgs would
            # pass them and break every switch.
            assert lib.hasInfix "--unit=nixos-rebuild-switch-to-configuration" (
              builtins.readFile "${nixpkgs}/pkgs/by-name/ni/nixos-rebuild-ng/src/nixos_rebuild/nix.py"
            );
            let
              # the minimal system, and the same with one more module
              base = (minimal system).config;
              with' =
                extra:
                if extra == { } then base else ((minimal system).extendModules { modules = [ extra ]; }).config;
              # it stops for any reason: for what an option's type refuses
              # (an assertion: trips, which names it)
              fails = extra: !(builtins.tryEval (with' extra).system.build.toplevel.drvPath).success;
              # bob and dave are confined; alice and root are not
              confined =
                extra:
                with' {
                  imports = [ extra ];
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
                    };
                  };
                  security.selinux.logins = {
                    bob = "user_u";
                    dave = "staff_u";
                  };
                };
              # the assertion whose message has `infix` fails
              trips =
                infix: extra: lib.any (a: !a.assertion && lib.hasInfix infix a.message) (with' extra).assertions;
              noNewPrivs = trips "needs nix.settings.allow-new-privileges = false";
              seccomp = trips "needs nix.settings.filter-syscalls";
              buildDir = trips "build-dir must be a directory of its own";
              sudoRs = trips "needs sudo, not sudo-rs";
              # a warning whose text has `infix`
              warns = infix: extra: lib.any (lib.hasInfix infix) (with' extra).warnings;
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
                initrd = trips "needs an initrd (boot.initrd.enable)";
                permissive = warns "enforcing=0 in boot.kernelParams";
                openssh = warns "services.openssh.package is built without SELinux";
                audit = warns "audit=0 in boot.kernelParams";
                store = warns "does not keep SELinux labels";
                determinate = warns "starts determinate-nixd";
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
            # (nothing is known of a wrapped package)
            assert
              !(fallOpen.broker {
                services.dbus.brokerPackage = pkgs.symlinkJoin {
                  name = "wrapped";
                  paths = [ pkgs.dbus-broker ];
                };
              });
            # (an audit=1 after it does not undo it)
            assert fallOpen.audit { boot.kernelParams = lib.mkBefore [ "audit=0" ]; };
            assert !(fallOpen.audit { security.audit.enable = false; });
            assert fallOpen.store {
              fileSystems."/nix/store" = {
                device = "store";
                fsType = "9p";
              };
            };
            # (and is quiet once told)
            assert
              let
                determinate = {
                  systemd.services.nix-daemon.serviceConfig.ExecStart = [
                    ""
                    "@${pkgs.hello}/bin/determinate-nixd determinate-nixd"
                  ];
                };
              in
              fallOpen.determinate determinate
              && !(warns "security.selinux" (determinate // { security.selinux.nixDaemonDomain = false; }));
            # host keys where sshd may not read them, unless their place has a label
            assert
              let
                keys = {
                  services.openssh.enable = true;
                  services.openssh.hostKeys = [
                    {
                      path = "/persist/etc/ssh/ssh_host_ed25519_key";
                      type = "ed25519";
                    }
                  ];
                };
                alias = ''security.selinux.pathAliases."/persist/etc/ssh" = "/etc/ssh";'';
              in
              warns alias keys
              && !(warns alias (
                lib.recursiveUpdate keys {
                  security.selinux.pathAliases."/persist/etc/ssh" = "/etc/ssh";
                }
              ))
              && !(warns "may not read its host key" sshd)
              # (not a directory that holds more than keys)
              && !(warns "pathAliases.\"/persist\" " (
                lib.recursiveUpdate sshd {
                  services.openssh.hostKeys = [
                    {
                      path = "/persist/ssh_host_ed25519_key";
                      type = "ed25519";
                    }
                  ];
                }
              ));
            # nor files of /etc and /var that are links to another volume: by
            # environment.etc, by tmpfiles, as preservation's `how = "symlink"`
            # makes them, in the initrd too
            assert
              let
                key = "/etc/ssh/ssh_host_ed25519_key";
                link = {
                  L.argument = "/persistent${key}";
                };
                alias = ''security.selinux.pathAliases."/persistent/etc" = "/etc";'';
                told = c: warns alias c && !(warns alias (c // aliased));
                aliased.security.selinux.pathAliases."/persistent/etc" = "/etc";
              in
              told { environment.etc."ssh/ssh_host_ed25519_key".source = "/persistent${key}"; }
              && told { systemd.tmpfiles.settings.preservation.${key} = link; }
              && told { boot.initrd.systemd.tmpfiles.settings.preservation."/sysroot${key}" = link; }
              && warns ''pathAliases."/persist/var" = "/var";'' {
                systemd.tmpfiles.rules = [ "L+ /var/lib/x - - - - /persist/var/lib/x" ];
              }
              && !(warns "links in" {
                environment.etc.x.source = "/run/current-system/sw/etc/x";
                systemd.tmpfiles.rules = [ "L+ /var/lib/x - - - - /srv/x" ];
              });
            # an administrator whose SELinux user has no sudo, by __default__ too;
            # not one who is no administrator (dave: staff_u)
            assert
              let
                named =
                  logins:
                  lib.filter (lib.hasInfix "may not become root")
                    (confined { security.selinux.logins = lib.mkForce logins; }).warnings;
              in
              map (lib.hasInfix "logins.bob = \"staff_u\";") (named {
                __default__ = "user_u";
              }) == [ true ]
              &&
                named {
                  __default__ = "user_u";
                  bob = "staff_u";
                } == [ ];
            # homes on a network file system need a boolean
            assert
              let
                home = {
                  services.openssh.enable = true;
                  users.users.alice.isNormalUser = true;
                  fileSystems."/home" = {
                    device = "server:/home";
                    fsType = "nfs";
                  };
                };
                homes = warns "security.selinux.booleans.use_nfs_home_dirs = true";
              in
              homes home
              && !(homes (lib.recursiveUpdate home { security.selinux.booleans.use_nfs_home_dirs = true; }))
              # (nobody reads them who may not)
              && !(homes (lib.recursiveUpdate home { services.openssh.enable = false; }));
            # and homes outside /home an alias
            assert
              let
                home = {
                  services.openssh.enable = true;
                  users.users.alice = {
                    isNormalUser = true;
                    home = "/data/alice";
                  };
                };
                alias = "security.selinux.pathAliases.\"/data/alice\" = \"/home/alice\";";
                quiet = extra: !(warns "is not below /home" (lib.recursiveUpdate home extra));
              in
              warns alias home
              && quiet { services.openssh.enable = false; }
              && quiet { users.users.alice.home = "/home/alice"; }
              && quiet { users.users.alice.openssh.authorizedKeys.keys = [ "ssh-ed25519 x" ]; }
              && quiet { security.selinux.pathAliases."/data" = "/home"; }
              && quiet { users.users.alice.enable = false; }
              # (an alias would change nothing there)
              && quiet {
                fileSystems."/data" = {
                  device = "server:/home";
                  fsType = "nfs";
                };
              };
            # a display manager without a domain is named while anyone is confined
            assert
              let
                ly = {
                  services.displayManager.ly.enable = true;
                };
                named = config: lib.any (lib.hasInfix "no domain for ly") config.warnings;
              in
              named (confined ly) && !(named (confined { })) && !(named (with' ly));
            # only the bus that runs (broker by default)
            assert !(fallOpen.dbus { services.dbus.dbusPackage = pkgs.dbus; });
            assert fallOpen.dbus {
              services.dbus.implementation = "dbus";
              services.dbus.dbusPackage = pkgs.dbus;
            };
            assert !(fallOpen.dbus { services.dbus.implementation = "dbus"; });
            assert fallOpen.selinuxOff { boot.kernelParams = [ "selinux=0" ]; };
            assert fallOpen.initrd { boot.isContainer = true; };
            # the last lsm= is the one that counts
            assert fallOpen.lsm { boot.kernelParams = lib.mkAfter [ "lsm=landlock,yama" ]; };
            assert !(fallOpen.lsm { boot.kernelParams = lib.mkBefore [ "lsm=landlock,yama" ]; });
            assert fallOpen.lsm { security.lsm = lib.mkForce [ "landlock" ]; };
            assert !(fallOpen.lsm { boot.kernelParams = lib.mkAfter [ "lsm=landlock,selinux" ]; });
            assert fallOpen.permissive { boot.kernelParams = [ "enforcing=0" ]; };
            assert
              !(fallOpen.permissive {
                boot.kernelParams = [ "enforcing=0" ];
                security.selinux.mode = "permissive";
              });
            assert warns "enforcing=1 in boot.kernelParams" {
              boot.kernelParams = [ "enforcing=1" ];
              security.selinux.mode = "permissive";
            };
            # (harmless while no login is staff_u, for whom it is an error)
            assert !(warns "sudo" { security.sudo.package = pkgs.sudo.override { withInsults = true; }; });
            assert fallOpen.openssh (lib.recursiveUpdate sshd { services.openssh.package = pkgs.openssh; });
            assert !(fallOpen.openssh { services.openssh.package = pkgs.openssh; });
            assert trips "security.apparmor cannot both be enabled" { security.apparmor.enable = true; };
            # Settings that leave something open or do not work say so, and
            # nothing else warns.
            assert !(warns "security.selinux" { });
            # An old revision of this project; by ./default.nix (from npins or a
            # channel) no revision has a date.
            assert
              let
                old =
                  flake: versionSuffix:
                  (flake.nixosModules.default {
                    lib = lib.extend (
                      _: prev: {
                        trivial = prev.trivial // {
                          inherit versionSuffix;
                        };
                      }
                    );
                  }).warnings != [ ];
              in
              old self ".29991231.abcdef0"
              && !(old self ".20261201.abcdef0")
              && !(old self "pre-git")
              && !(old (import ./.) ".29991231.abcdef0");
            assert warns "nixDaemonDomain is off" { security.selinux.nixDaemonDomain = false; };
            assert warns "names nix_build_t" { security.selinux.permissiveDomains = [ "nix_build_t" ]; };
            assert warns "canonicalLinks is off" { security.selinux.store.canonicalLinks = false; };
            assert warns "mounted only after the initrd" {
              fileSystems."/var/lib/selinux" = {
                device = "/dev/vdb";
                fsType = "ext4";
              };
            };
            # a root on a tmpfs, unless the record is kept
            assert
              let
                wiped = {
                  fileSystems."/" = lib.mkForce {
                    device = "none";
                    fsType = "tmpfs";
                  };
                  fileSystems."/persist" = {
                    device = "/dev/vda";
                    fsType = "ext4";
                    neededForBoot = true;
                  };
                };
                bound = {
                  what = "/persist/var/lib/selinux";
                  where = "/var/lib/selinux";
                  options = "bind";
                };
                lost = warns "/var/lib/selinux is on a tmpfs";
              in
              lost wiped
              && !(lost (wiped // { systemd.mounts = [ bound ]; }))
              && !(lost (
                lib.recursiveUpdate wiped {
                  fileSystems.${bound.where} = {
                    device = bound.what;
                    fsType = "none";
                    options = [ "bind" ];
                  };
                }
              ));
            assert warns "is a squashfs image" {
              fileSystems."/nix/store" = {
                device = "/dev/vdb";
                fsType = "squashfs";
              };
            };
            assert warns "services.locate.output is outside" {
              services.locate.enable = true;
              services.locate.output = "/var/cache/locatedb";
            };
            # Lix runs a nix-daemon@ per connection: in the daemon's domain too
            assert
              let
                contextOf =
                  extra: unit: (with' extra).systemd.services.${unit}.serviceConfig.SELinuxContext or null;
                lix = {
                  nix.package = pkgs.lix;
                };
              in
              contextOf lix "nix-daemon@" != null
              && contextOf lix "nix-daemon@" == contextOf { } "nix-daemon"
              && !(base.systemd.services ? "nix-daemon@");
            # Builds keep no_new_privs and the seccomp filter, set through
            # nix.settings or nix.extraOptions (its lines come later and win).
            assert !(noNewPrivs { }) && !(seccomp { });
            assert noNewPrivs { nix.settings.allow-new-privileges = true; };
            assert noNewPrivs { nix.extraOptions = "allow-new-privileges = true"; };
            assert buildDir { nix.settings.build-dir = "/var/tmp/"; };
            assert buildDir { nix.extraOptions = "build-dir = /tmp"; };
            assert !(buildDir { nix.settings.build-dir = "/scratch/nix/"; });
            assert trips "needs a Nix daemon that runs as root" { nix.daemonUser = "nix-daemon"; };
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
            # confined logins need sudo, which changes the role
            assert
              let
                bob = {
                  users.users.bob = {
                    isNormalUser = true;
                    uid = 1001;
                  };
                  security.selinux.logins.bob = "staff_u";
                };
              in
              !(sudoRs bob)
              && sudoRs (lib.recursiveUpdate bob { security.sudo-rs.enable = true; })
              && !(sudoRs { security.sudo-rs.enable = true; });
            # nobody's access to Nix is narrowed in nix.conf (that would refuse
            # users declared nowhere too, as DynamicUser= services)
            assert (confined { }).nix.settings.allowed-users == [ "*" ];
            # A PAM service that starts sessions without pam_selinux is named
            # while anyone is confined; security.selinux.pamServices adds it.
            # run0 (with polkit) has it as login and sshd do.
            assert
              let
                pamWarnings =
                  extra: lib.filter (lib.hasInfix "starts sessions without pam_selinux") (confined extra).warnings;
                cockpit = {
                  services.cockpit.enable = true;
                  security.polkit.enable = true;
                };
                added = lib.recursiveUpdate cockpit { security.selinux.pamServices = [ "cockpit" ]; };
              in
              pamWarnings { } == [ ]
              && map (lib.hasInfix "PAM service cockpit ") (pamWarnings cockpit) == [ true ]
              && pamWarnings added == [ ]
              && lib.hasInfix "pam_selinux.so" (confined cockpit).security.pam.services.systemd-run0.text;
            # nixBuildDomain: a hook given as a path outside the store is named
            # (it would run confined, or not at all), one in the store is not;
            # a build-dir of its own is created and labelled by tmpfiles.
            assert
              let
                hookWarnings = extra: lib.filter (lib.hasInfix "nixBuildDomain") (with' extra).warnings;
                etcHook = "/etc/nix/hook.sh";
              in
              map (lib.hasInfix etcHook) (hookWarnings {
                nix.settings.post-build-hook = etcHook;
              }) == [ true ]
              &&
                lib.length (hookWarnings {
                  nix.extraOptions = "post-build-hook = ${etcHook}";
                }) == 1
              &&
                lib.any (e: lib.hasSuffix "-hook" e.path)
                  (with' {
                    nix.extraOptions = "post-build-hook = ${pkgs.writeShellScript "hook" "true"}";
                  }).security.selinux.fhsEquivalents
              && hookWarnings { nix.settings.post-build-hook = pkgs.writeShellScript "hook" "true"; } == [ ]
              &&
                hookWarnings {
                  nix.settings.post-build-hook = etcHook;
                  security.selinux.nixBuildDomain = false;
                } == [ ]
              # paths builds are shown and may not use, a cache the daemon runs ssh for
              &&
                lib.length (hookWarnings {
                  nix.settings.extra-sandbox-paths = [
                    "/var/cache/ccache"
                    "/dev/net"
                    "/dev/kvm"
                    "/etc/ssl/certs"
                    "/run/binfmt"
                    "/bin/sh=${pkgs.bash}/bin/sh"
                  ];
                  nix.settings.substituters = [ "ssh-ng://nix@cache" ];
                  security.selinux.pathAliases."/var/cache/ccache" = "/nix/var/nix/builds";
                }) == 2
              &&
                lib.length (hookWarnings {
                  programs.nix-required-mounts = {
                    enable = true;
                    presets.zluda.enable = true;
                  };
                }) == 1
              &&
                lib.elem "z /var/tmp/nix-builds - - - -"
                  (with' { nix.settings.build-dir = "/var/tmp/nix-builds"; }).systemd.tmpfiles.rules;
            # /etc/shadow, written anew by every activation, has its label
            # before the slow steps (the policy, the store) begin.
            assert
              let
                script = base.system.activationScripts.script;
                before = a: b: !(lib.hasInfix a (lib.last (lib.splitString b script)));
              in
              lib.length (lib.splitString "/bin/restorecon -F /etc/shadow" script) == 2
              && before "/bin/restorecon -F /etc/shadow" "/bin/load_policy; then"
              && before "update-users-groups.pl" "/bin/restorecon -F /etc/shadow";
            # sshd's own ports are labelled, or it could not bind them: all but
            # those of the web, which the user hears of. An entry of the
            # user's for the port stays the only one.
            assert
              let
                sshOn =
                  extra:
                  with' {
                    imports = [
                      sshd
                      extra
                    ];
                  };
                overlayWarnings =
                  extra: lib.filter (lib.hasInfix "the Nix store is an overlay") (sshOn extra).warnings;
                sshWarnings = extra: lib.filter (lib.hasInfix "sshd") (sshOn extra).warnings;
                labelled =
                  extra: map (p: "${toString p.port} ${p.type}") (sshOn extra).security.selinux.policy.package.ports;
                ports = {
                  services.openssh.ports = [
                    22
                    2222
                  ];
                  services.openssh.listenAddresses = [
                    {
                      addr = "127.0.0.1";
                      port = 222;
                    }
                  ];
                };
              in
              overlayWarnings { } == [ ]
              &&
                lib.length (overlayWarnings {
                  fileSystems."/nix/store" = lib.mkForce {
                    fsType = "overlay";
                    device = "overlay";
                  };
                }) == 1
              && labelled { } == [ ]
              &&
                labelled ports == [
                  "2222 ssh_port_t"
                  "222 ssh_port_t"
                ]
              &&
                labelled {
                  services.openssh.ports = [ 2222 ];
                  security.selinux.ports = [
                    {
                      port = 2222;
                      type = "vnc_port_t";
                    }
                  ];
                } == [ "2222 vnc_port_t" ]
              && labelled { services.openssh.ports = [ 443 ]; } == [ ]
              # inside a range that is declared: libsemanage refuses both
              &&
                labelled {
                  services.openssh.ports = [ 2222 ];
                  security.selinux.ports = [
                    {
                      port = "2200-2299";
                      type = "ssh_port_t";
                    }
                  ];
                } == [ "2200-2299 ssh_port_t" ]
              &&
                lib.length (sshWarnings {
                  services.openssh.ports = [ 443 ];
                }) == 1
              && sshWarnings ports == [ ];
            # What sudo gives a confined administrator goes by the user's own
            # mapping (own entry, group, default), as pam_selinux does: a role
            # for %wheel would lock out a member who is mapped to unconfined_u.
            assert
              let
                sudoFor =
                  logins:
                  lib.concatMap (l: lib.optional (lib.hasInfix "role=sysadm_r" l) (lib.head (lib.splitString " " l)))
                    (
                      lib.splitString "\n"
                        (confined { security.selinux.logins = lib.mkForce logins; }).security.sudo.extraConfig
                    );
              in
              sudoFor {
                bob = "staff_u";
                alice = "unconfined_u";
              } == [ "Defaults:bob" ]
              &&
                sudoFor {
                  __default__ = "staff_u";
                  dave = "user_u";
                } == [
                  "Defaults:alice"
                  "Defaults:bob"
                ];
            # a group (the policy build cannot link one), a name declared nowhere
            assert trips "groups cannot be mapped" { security.selinux.logins."%wheel" = "staff_u"; };
            assert trips "users.users has no nobody-here" { security.selinux.logins.nobody-here = "staff_u"; };
            # a port range as the option's type allows it
            assert
              !(fails {
                services.openssh.enable = true;
                services.openssh.ports = [ 2222 ];
                security.selinux.ports = [
                  {
                    port = "0800-0900";
                    type = "http_port_t";
                  }
                ];
              });
            assert
              let
                staff = extra: {
                  security = {
                    selinux.logins.alice = "staff_u";
                    sudo = extra;
                  };
                  users.users.alice = {
                    isNormalUser = true;
                    uid = 1000;
                  };
                };
              in
              trips "security.sudo.package is built without SELinux" (staff {
                package = pkgs.sudo;
              })
              && !(fails (staff { }));
            # A persisted directory and an alias of it are one inode: both ways
            # to it lead to the alias's target.
            assert
              let
                subs =
                  lib.splitString "\n"
                    (with' {
                      fileSystems = {
                        "/var/lib/ssh" = {
                          device = "/persist/var/lib/ssh";
                          fsType = "none";
                          options = [ "bind" ];
                        };
                        "/srv" = {
                          device = "/persist/srv";
                          fsType = "none";
                          options = [ "bind" ];
                        };
                      };
                      security.selinux.pathAliases = {
                        "/var/lib/ssh" = "/etc/ssh";
                        "/srv/www" = "/var/www";
                      };
                    }).security.selinux.policy.package.extraSubs;
              in
              lib.all (l: lib.elem l subs) [
                "/persist/var/lib/ssh /etc/ssh"
                "/persist/srv /srv"
                "/persist/srv/www /var/www"
                "/srv/www /var/www"
              ];
            # A bind mount that only shows a directory again (NFS' /export, a
            # chroot) takes the labels of the first place, /home not /export/home's.
            assert
              let
                bind = device: {
                  inherit device;
                  fsType = "none";
                  options = [ "bind" ];
                };
                subs = lib.filter (l: l != "") (
                  lib.splitString "\n"
                    (with' {
                      fileSystems = {
                        "/export/home" = bind "/home";
                        "/srv/sftp/www" = bind "/var/www/site";
                        "/export/pg" = bind "/tank/pg";
                        # (these are where the files are used)
                        "/var/lib/docker" = bind "/home/docker";
                        "/srv/git" = bind "/home/.persist/srv/git";
                      };
                      security.selinux.pathAliases."/tank/pg" = "/var/lib/postgresql";
                    }).security.selinux.policy.package.extraSubs
                );
              in
              lib.all (l: lib.elem l subs) [
                "/export/home /home"
                "/srv/sftp/www /var/www/site"
                "/export/pg /var/lib/postgresql"
                "/home/docker /var/lib/docker"
                "/home/.persist/srv/git /srv/git"
              ]
              && !(lib.any (lib.hasPrefix "/home ") subs)
              && !(lib.any (lib.hasPrefix "/var/www/site ") subs);
            # Who owns an aliased directory is said by a rule of the user's: of two
            # for one path tmpfiles takes the first it reads (rules: 00-nixos.conf).
            assert
              let
                t =
                  (with' {
                    security.selinux.pathAliases."/var/backup/wal" = "/var/lib/postgresql";
                    systemd.tmpfiles.rules = [ "d /var/backup/wal 0700 postgres postgres -" ];
                  }).systemd.tmpfiles;
              in
              lib.length (lib.filter (lib.hasInfix "/var/backup/wal") t.rules) == 1
              && t.settings.zz-selinux-path-aliases ? "/var/backup/wal";
            # another system's root, labelled as this one's
            assert
              let
                c = with' { security.selinux.pathAliases."/srv/root/" = "/"; };
              in
              lib.elem "/srv/root /" (lib.splitString "\n" c.security.selinux.policy.package.extraSubs);
            assert trips "the paths must be absolute" {
              security.selinux.pathAliases."/srv/my data" = "/var/www";
            };
            assert trips "the paths must be absolute" { security.selinux.pathAliases."/" = "/var/www"; };
            # Fedora's policy looks up /var/run as /run: these would never match
            # (an alias of a directory that is no link does).
            assert !(trips "under another name" { security.selinux.pathAliases."/var/home/al" = "/home/al"; });
            assert trips "/var/run/mine (write /run/mine)" {
              security.selinux.pathAliases."/var/run/mine" = "/run/httpd";
            };
            assert trips "/var/run/mine(/.*)? (write /run/mine(/.*)?)" {
              security.selinux.policy.extraFileContexts = "/var/run/mine(/.*)? gen_context(system_u:object_r:httpd_var_run_t,s0)";
            };
            assert trips "file contexts are ASCII only" {
              security.selinux.policy.extraFileContexts = "/srv/müll gen_context(system_u:object_r:httpd_sys_content_t,s0)";
            };
            assert fails { security.selinux.pathAliases."/srv/www" = "var/www"; };
            assert fails { security.selinux.checks.ignoreUnits = [ "firewall" ]; };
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
            assert trips "nixForConfinedLogins needs nixDaemonDomain" {
              security.selinux = {
                nixDaemonDomain = false;
                nixForConfinedLogins = true;
              };
            };
            # The audit log does not grow without end.
            assert base.security.auditd.settings.max_log_file_action == "ROTATE";
            # The initrd names what systemd must relabel (a tmpfs root, /run's
            # mounts) before it starts what can fail, or run out of memory.
            assert
              let
                unit = base.boot.initrd.systemd.services.selinux-relabel;
                parts = lib.splitString "relabel-extra.d/nixos.relabel" unit.script;
              in
              lib.length parts == 2
              && !(lib.hasInfix "/selinux/relabel" (lib.head parts))
              && !(lib.hasInfix "$state" (lib.head parts))
              && unit.serviceConfig.OOMPolicy == "continue";
            # Plymouth's splash screen would hide what the one-off relabel says.
            assert
              let
                script = extra: (with' extra).boot.initrd.systemd.services.selinux-relabel.script;
              in
              !(lib.hasInfix "plymouth" (script { }))
              && lib.hasInfix ''--plymouth "$closure/sw/bin/plymouth"'' (script {
                boot.plymouth.enable = true;
              });
            pkgs.runCommand "selinux-assertions" { inherit optionMatrix; } ''
              echo "$optionMatrix"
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
          # the looser settings: one tier of store trust, and Nix for logins
          # mapped to confined SELinux users
          # (not the switches: only the pre-switch depends on it, whose unit
          # domain-check looks for; nor the boots: `enforcing` boots one tier and
          # back, and the relabel does not know the tiers)
          enforcing-trust-everything = tests.mkEnforcingPart "core" "enforcing-trust-everything" {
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
          # nixos-enter into another installation leaves the host's SELinux alone
          nixos-enter = tests.nixosEnter;
          # a nixpkgs package built from source in nix_build_t, and a soft reboot
          build-and-soft-reboot = import ./tests/build-and-soft-reboot.nix {
            inherit pkgs module tests;
          };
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
