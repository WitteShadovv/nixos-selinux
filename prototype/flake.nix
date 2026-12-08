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
  };

  outputs =
    {
      self,
      nixpkgs,
      fedora-selinux-policy,
      container-selinux,
      disko,
    }:
    let
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};
      lib = nixpkgs.lib;

      selinuxModule = import ./nixos/selinux.nix {
        fedoraPolicySrc = fedora-selinux-policy;
        containerSelinuxSrc = container-selinux;
        refpolicySrc = pkgs.selinux-refpolicy.src;
      };

      # An ext4 root file system holding the whole system closure, built without
      # a VM. This is the "ordinary install" layout: /nix/store on the root fs,
      # nothing labelled yet (labels are applied by the system itself on first
      # boot, which is the thing under test).
      mkRootImage =
        toplevel:
        pkgs.callPackage "${nixpkgs}/nixos/lib/make-ext4-fs.nix" {
          storePaths = [ toplevel ];
          volumeLabel = "nixos";
        };

      mkLab =
        name: extraConfig:
        pkgs.testers.runNixOSTest {
          name = "selinux-${name}";
          # no KVM here: generous, but a stuck run should not take an hour
          globalTimeout = 2700;
          nodes.machine =
            { lib, pkgs, ... }:
            {
              imports = [
                selinuxModule
                ./nixos/test-system.nix
                ./nixos/lab-vm.nix
                extraConfig
              ];
            };
          testScript =
            { nodes, ... }:
            let
              image = mkRootImage nodes.machine.system.build.toplevel;
            in
            ''
              ROOT_IMAGE = "${image}"
              NEW_PATH_TYPE = "${
                if nodes.machine.security.selinux.store.trust == "system" then
                  "nix_store_t"
                else
                  nodes.machine.security.selinux.store.defaultType
              }"
              QEMU_IMG = "${pkgs.qemu_test}/bin/qemu-img"
              DISK_NAME = "${nodes.machine.virtualisation.diskImage}"
              ${builtins.readFile ./tests/lab.py}
            '';
        };

      mkEnforcing =
        name: extraConfig:
        mkLab name (
          { pkgs, ... }:
          {
            imports = [ extraConfig ];
            security.selinux.mode = "enforcing";
            # A second generation in the same image, to test switch and rollback:
            # one more upstream-confined daemon, one more package, a policy change.
            specialisation.gen2.configuration = {
              services.postgresql.enable = true;
              environment.systemPackages = [ pkgs.hello ];
              security.selinux.booleans.httpd_can_network_connect = true;
            };
            # Same system, policy linked without dontaudit rules: shows what
            # enforcing mode denies silently.
            specialisation.nodontaudit.configuration = {
              security.selinux.policy.disableDontaudit = true;
            };
          }
        );

      # A broader, server-like system.
      mkBroad =
        mode:
        mkLab "fedora-broad-${mode}" (
          { lib, ... }:
          {
            security.selinux.mode = mode;
            networking.networkmanager.enable = true;
            networking.useDHCP = lib.mkForce false;
            networking.firewall.enable = true;
            services.avahi.enable = true;
            services.unbound.enable = true;
            services.postfix.enable = true;
            services.printing.enable = true;
            services.fail2ban.enable = true;
            services.postgresql.enable = true;
            services.redis.servers."".enable = true;
            services.memcached.enable = true;
            services.rsyslogd.enable = true;
            services.atd.enable = true;
            services.smartd.enable = true;
            services.smartd.notifications.mail.enable = false;
            virtualisation.memorySize = lib.mkForce 1800;
            # Where NixOS keeps these services' state, in upstream's terms. In
            # nixpkgs each line would live in the respective service module.
            security.selinux.pathAliases = {
              "/var/lib/postfix/queue" = "/var/spool/postfix";
              "/var/lib/postfix/data" = "/var/lib/postfix";
              "/var/lib/postfix/conf" = "/etc/postfix";
              "/var/lib/cups" = "/etc/cups";
            };
            security.selinux.relabelBeforeStart = {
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
            systemd.tmpfiles.rules = [
              # exists on other distributions as part of the base file system
              "d /var/spool/mail 1777 root root -"
            ];
            # postfix as NixOS lays it out (the NetworkManager/openresolv and avahi
            # fixes live in the module now)
            security.selinux.policy.extraRules = ''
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
          }
        );

      # A desktop: GNOME on Wayland with GDM, Fedora Workstation's default, plus
      # the things a desktop session pulls in (PipeWire, udisks, polkit, colord,
      # geoclue, power-profiles, fwupd, accounts-daemon via GNOME's module).
      # Logs in alice automatically, as nixpkgs' own GNOME test does.
      mkDesktop =
        mode:
        mkLab "fedora-desktop-${mode}" (
          { lib, pkgs, ... }:
          {
            security.selinux.mode = mode;
            services.displayManager.gdm.enable = true;
            services.displayManager.autoLogin = {
              enable = true;
              user = "alice";
            };
            services.desktopManager.gnome.enable = true;
            # minimal.nix switches these off; a desktop needs them
            xdg.autostart.enable = lib.mkForce true;
            xdg.icons.enable = lib.mkForce true;
            xdg.mime.enable = lib.mkForce true;
            xdg.sounds.enable = lib.mkForce true;
            services.udisks2.enable = lib.mkForce true;
            # GNOME's module enables NetworkManager; the test system uses dhcpcd
            networking.useDHCP = lib.mkForce false;
            # GNOME Shell evaluates JavaScript over D-Bus only in unsafe mode;
            # the lab uses that to see whether the shell has finished starting.
            systemd.user.services."org.gnome.Shell@".serviceConfig.ExecStart = [
              ""
              "${pkgs.gnome-shell}/bin/gnome-shell --unsafe-mode"
            ];
            virtualisation.memorySize = lib.mkForce 2048;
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
              security.selinux.enable = withSelinux;
              security.selinux.mode = "enforcing";
              security.selinux.logins.bob = "user_u";
              # Persisted state stands in for paths the policy knows: label it as
              # those. (Without this, ssh-keygen in ssh_keygen_t may not write to
              # default_t /nix/persist/ssh, and the one-off pass over /nix labels
              # the bind-mounted log and uid map default_t again.) An impermanence
              # module would do this for every path it persists.
              security.selinux.pathAliases = lib.mkIf (rootFs == "tmpfs") {
                "/nix/persist/ssh" = "/etc/ssh";
                "/nix/persist/var/log" = "/var/log";
                "/nix/persist/var/lib/nixos" = "/var/lib/nixos";
              };
            }
          ];
        };
    in
    {
      nixosModules.selinux = selinuxModule;

      # Real machines (Hetzner Cloud, installed with nixos-anywhere). "plain" is
      # the same system without SELinux: install it, then switch to "selinux"
      # to test enabling SELinux on a running installation.
      nixosConfigurations.hetzner-plain = mkHetzner "ext4" false;
      nixosConfigurations.hetzner-selinux = mkHetzner "ext4" true;
      nixosConfigurations.hetzner-btrfs-selinux = mkHetzner "btrfs" true;
      nixosConfigurations.hetzner-btrfs-plain = mkHetzner "btrfs" false;
      nixosConfigurations.hetzner-xfs-selinux = mkHetzner "xfs" true;
      nixosConfigurations.hetzner-split-selinux = mkHetzner "split" true;
      nixosConfigurations.hetzner-zfs-selinux = mkHetzner "zfs" true;
      nixosConfigurations.hetzner-tmpfs-selinux = mkHetzner "tmpfs" true;

      # Many service modules at once, never booted: the build-time domain
      # prediction over all of them (`nix build .#service-matrix-domains`).
      nixosConfigurations.service-matrix = lib.nixosSystem {
        inherit system;
        modules = [
          selinuxModule
          ./nixos/test-system.nix
          ./nixos/service-matrix.nix
          { security.selinux.enable = true; }
        ];
      };

      # A plain NixOS system without SELinux. Used as realistic input for the
      # label-computation experiments (what would the closure be labelled as?).
      nixosConfigurations.baseline = lib.nixosSystem {
        inherit system;
        modules = [ ./nixos/test-system.nix ];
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
          security.selinux.mode = "permissive";
          security.selinux.policy.flavor = "refpolicy";
          # refpolicy maps everyone to the confined user_u by default
          security.selinux.logins = {
            __default__ = "unconfined_u";
            root = "unconfined_u";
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
        service-matrix-domains = self.nixosConfigurations.service-matrix.config.security.selinux.domainReport;
      };
    };
}
