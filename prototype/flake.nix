{
  description = "Research prototype: SELinux on NixOS by reusing upstream policy unmodified";

  inputs = {
    # Same revision as the machine this research was done on (NixOS 26.11), so that
    # everything substitutes from cache.nixos.org.
    nixpkgs.url = "github:NixOS/nixpkgs/dd3cfcafd3168dacca0c76edcb40f60247041ade";

    # Upstream policies, unmodified.
    fedora-selinux-policy = {
      url = "github:fedora-selinux/selinux-policy/2f55041dfeda22498d1696510de1ac60eb4fb9a1";
      flake = false;
    };
    # Partitioning for the real-machine experiments (nixos/hetzner.nix).
    disko = {
      url = "github:nix-community/disko";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    # Fedora's policy uses interfaces from container-selinux (Source4 of its spec).
    container-selinux = {
      url = "github:containers/container-selinux/464dd1655eb2488b3408fc60e160a2148aeabb16";
      flake = false;
    };
    # The module's flake, for the pins of Fedora's per-package policy modules
    # (policy.packageModules), as the module is used.
    nixos-selinux.url = "path:..";
  };

  outputs =
    {
      self,
      nixpkgs,
      fedora-selinux-policy,
      container-selinux,
      disko,
      nixos-selinux,
    }:
    let
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};
      inherit (nixpkgs) lib;

      selinuxModule = import ../modules/selinux.nix {
        fedoraPolicySrc = fedora-selinux-policy;
        containerSelinuxSrc = container-selinux;
        packageModuleSrcs = import ../pkgs/selinux-policy/package-modules.nix nixos-selinux.inputs;
        refpolicySrc = pkgs.selinux-refpolicy.src;
      };

      inherit
        (import ../tests/lib.nix {
          inherit pkgs nixpkgs;
          module = selinuxModule;
        })
        mkLab
        mkEnforcing
        mkDesktop
        ;

      # A broader, server-like system.
      mkBroad =
        mode:
        mkLab "fedora-broad-${mode}" (
          { lib, ... }:
          {
            security = {
              selinux = {
                inherit mode;
                # Where NixOS keeps these services' state, in upstream's terms. In
                # nixpkgs each line would live in the respective service module.
                pathAliases = {
                  "/var/lib/postfix/queue" = "/var/spool/postfix";
                  "/var/lib/postfix/data" = "/var/lib/postfix";
                  "/var/lib/postfix/conf" = "/etc/postfix";
                  "/var/lib/cups" = "/etc/cups";
                };
                relabelBeforeStart = {
                  postfix = [
                    "/var/lib/postfix"
                    "/var/spool/mail"
                    "/var/mail"
                  ];
                  cups = [
                    "/var/lib/cups"
                    "/var/spool/cups"
                  ];
                };
                # postfix as NixOS lays it out (the NetworkManager/openresolv and avahi
                # fixes live in the module now)
                policy.extraRules = ''
                  gen_require(`
                  	type initrc_t, postfix_data_t, postfix_etc_t, postfix_master_t, sendmail_t;
                  	type postfix_private_t, postfix_public_t, var_run_t;
                  	attribute postfix_domain, user_mail_domain;
                  ')
                  # NixOS' postfix setup script deletes and re-creates its
                  # configuration directory below the state directory on every
                  # start, so pre-creating it labelled does not help. A named type
                  # transition makes the script's own mkdir produce the right type.
                  filetrans_pattern(initrc_t, postfix_data_t, postfix_etc_t, dir, "conf")
                  # NixOS keeps the queue and the configuration below the data
                  # directory, so every postfix daemon and everything that sends
                  # mail passes through it. (Upstream hides this particular denial
                  # with a dontaudit rule: sendmail just says "Permission denied".)
                  allow { postfix_domain user_mail_domain sendmail_t } postfix_data_t:dir search;
                  # NixOS runs `postfix set-permissions` on every start; elsewhere
                  # the package manager does that once, unconfined.
                  allow postfix_master_t self:capability { fowner fsetid };
                  allow postfix_master_t { postfix_etc_t postfix_private_t postfix_public_t var_run_t }:dir setattr;
                '';
              };
            };
            networking = {
              networkmanager.enable = true;
              useDHCP = lib.mkForce false;
              firewall.enable = true;
            };
            services = {
              avahi.enable = true;
              unbound.enable = true;
              postfix.enable = true;
              printing.enable = true;
              fail2ban.enable = true;
              postgresql.enable = true;
              redis.servers."".enable = true;
              memcached.enable = true;
              rsyslogd.enable = true;
              atd.enable = true;
              smartd.enable = true;
              smartd.notifications.mail.enable = false;
            };
            virtualisation.memorySize = lib.mkForce 1800;
            systemd.tmpfiles.rules = [
              # exists on other distributions as part of the base file system
              "d /var/spool/mail 1777 root root -"
            ];
          }
        );

      mkHetzner =
        rootFs: withSelinux:
        lib.nixosSystem {
          inherit system;
          specialArgs = {
            inherit rootFs;
            # Your SSH public key(s), one per line, in prototype/hetzner-key.pub
            # (git-ignored). A git flake reference does not see untracked files;
            # use a path one: --flake "path:$PWD#hetzner-selinux".
            sshKeys = lib.optionals (builtins.pathExists ./hetzner-key.pub) (
              lib.filter (k: k != "") (lib.splitString "\n" (builtins.readFile ./hetzner-key.pub))
            );
          };
          modules = [
            disko.nixosModules.disko
            selinuxModule
            ./nixos/hetzner.nix
            {
              security = {
                selinux = {
                  enable = withSelinux;
                  mode = "enforcing";
                  logins.bob = "user_u";
                  # Persisted state stands in for paths the policy knows: label it as
                  # those. (Without this, ssh-keygen in ssh_keygen_t may not write to
                  # default_t /nix/persist/ssh, and the one-off pass over /nix labels
                  # the bind-mounted log and uid map default_t again.) An impermanence
                  # module would do this for every path it persists.
                  pathAliases = lib.mkIf (rootFs == "tmpfs") {
                    "/nix/persist/ssh" = "/etc/ssh";
                    "/nix/persist/var/log" = "/var/log";
                    "/nix/persist/var/lib/nixos" = "/var/lib/nixos";
                  };
                };
              };
            }
          ];
        };
    in
    {
      nixosModules.selinux = selinuxModule;
      nixosConfigurations = {

        # Real machines (Hetzner Cloud, installed with nixos-anywhere). "plain" is
        # the same system without SELinux: install it, then switch to "selinux"
        # to test enabling SELinux on a running installation.
        hetzner-plain = mkHetzner "ext4" false;
        hetzner-selinux = mkHetzner "ext4" true;
        hetzner-btrfs-selinux = mkHetzner "btrfs" true;
        hetzner-btrfs-plain = mkHetzner "btrfs" false;
        hetzner-xfs-selinux = mkHetzner "xfs" true;
        hetzner-split-selinux = mkHetzner "split" true;
        hetzner-zfs-selinux = mkHetzner "zfs" true;
        hetzner-tmpfs-selinux = mkHetzner "tmpfs" true;

        # Many service modules at once, never booted: the build-time domain
        # prediction over all of them (`nix build .#service-matrix-domains`).
        service-matrix = lib.nixosSystem {
          inherit system;
          modules = [
            selinuxModule
            ../tests/test-system.nix
            ./nixos/service-matrix.nix
            { security.selinux.enable = true; }
          ];
        };

        # A plain NixOS system without SELinux. Used as realistic input for the
        # label-computation experiments (what would the closure be labelled as?).
        baseline = lib.nixosSystem {
          inherit system;
          modules = [ ../tests/test-system.nix ];
        };
      };

      labs = {
        # Fedora targeted policy, permissive: observe what would be denied.
        fedora-permissive = mkLab "fedora-permissive" { security.selinux.mode = "permissive"; };
        fedora-enforcing = mkEnforcing "fedora-enforcing" { };
        # The same, with only activated system closures counting as installed
        # software (security.selinux.store.trust).
        fedora-enforcing-system-trust = mkEnforcing "fedora-enforcing-system-trust" {
          security.selinux.store.trust = "system";
        };
        # A broader, server-like set of services, to check that the findings are
        # not an artefact of a dozen daemons.
        fedora-broad-permissive = mkBroad "permissive";
        fedora-broad-enforcing = mkBroad "enforcing";
        # Containers: podman with Fedora's container-selinux, a local image.
        fedora-podman-enforcing = mkLab "fedora-podman-enforcing" (
          { pkgs, ... }:
          {
            security.selinux.mode = "enforcing";
            virtualisation.podman.enable = true;
            virtualisation.memorySize = pkgs.lib.mkForce 2048;
            environment.etc."lab/busybox-image.tar".source = pkgs.dockerTools.buildImage {
              name = "lab-busybox";
              tag = "latest";
              copyToRoot = [ pkgs.busybox ];
              config.Cmd = [ "/bin/sh" ];
            };
          }
        );
        # GNOME, the largest untested area.
        fedora-desktop-permissive = mkDesktop "permissive";
        fedora-desktop-enforcing = mkDesktop "enforcing";
        # The Reference Policy under exactly the same mechanism, for comparison.
        refpolicy-permissive = mkLab "refpolicy-permissive" {
          security = {
            selinux = {
              mode = "permissive";
              policy.flavor = "refpolicy";
              # refpolicy maps everyone to the confined user_u by default
              logins = {
                __default__ = "unconfined_u";
                root = "unconfined_u";
              };
            };
          };
        };
        fedora-faithful-permissive = mkLab "fedora-faithful-permissive" {
          security.selinux.mode = "permissive";
          security.selinux.store.labeling = "faithful";
        };
      };

      # `nix build .#checks.x86_64-linux.selinux-fedora-enforcing` boots the system
      # and asserts the claims made in the notes (tests/lab.py, `checks()`).
      checks.${system} = {
        selinux-fedora-enforcing = self.labs.fedora-enforcing;
        selinux-fedora-enforcing-system-trust = self.labs.fedora-enforcing-system-trust;
      };

      packages.${system} = {
        baseline-toplevel = self.nixosConfigurations.baseline.config.system.build.toplevel;
        baseline-closure = pkgs.closureInfo {
          rootPaths = [ self.nixosConfigurations.baseline.config.system.build.toplevel ];
        };

        policy-fedora = self.labs.fedora-permissive.nodes.machine.security.selinux.policy.package;
        labels-fedora = self.labs.fedora-permissive.nodes.machine.security.selinux.labels;
        lab-fedora-permissive = self.labs.fedora-permissive.driver;
        lab-fedora-enforcing = self.labs.fedora-enforcing.driver;
        lab-fedora-enforcing-system-trust = self.labs.fedora-enforcing-system-trust.driver;
        lab-fedora-faithful-permissive = self.labs.fedora-faithful-permissive.driver;
        lab-refpolicy-permissive = self.labs.refpolicy-permissive.driver;
        lab-fedora-broad-permissive = self.labs.fedora-broad-permissive.driver;
        lab-fedora-broad-enforcing = self.labs.fedora-broad-enforcing.driver;
        lab-fedora-podman-enforcing = self.labs.fedora-podman-enforcing.driver;
        lab-fedora-desktop-permissive = self.labs.fedora-desktop-permissive.driver;
        lab-fedora-desktop-enforcing = self.labs.fedora-desktop-enforcing.driver;
        policy-refpolicy = self.labs.refpolicy-permissive.nodes.machine.security.selinux.policy.package;
        service-matrix-domains =
          self.nixosConfigurations.service-matrix.config.security.selinux.domainReport;
      };
    };
}
