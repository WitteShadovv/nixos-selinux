# The VM tests (../flake.nix). The machine boots from an ext4 image that holds
# the whole system closure, as an installed system would: labels cannot be set
# on the 9p-shared store of ordinary NixOS tests.
{
  pkgs,
  nixpkgs,
  module,
  # the module of the previous release (mkUpgrade)
  prevModule ? null,
}:
rec {
  # An ext4 root file system holding the whole system closure, built without
  # a VM. This is the "ordinary install" layout: /nix/store on the root fs,
  # nothing labelled yet (labels are applied by the system itself on first
  # boot, which is the thing under test).
  # (one system, or a list: mkUpgrade has two)
  # A program that writes the image to its argument, for the test script to run:
  # as a build of its own each image would stay in the store, 1.3 GB and more,
  # and go to the binary cache.
  mkRootImage =
    toplevel:
    let
      image = rootImage toplevel;
      # The interactive driver may run on a machine with SELinux, whose labels
      # must not get into the image.
      command =
        builtins.replaceStrings [ "mkfs.ext4 -L" ] [ "mkfs.ext4 -E no_copy_xattrs -L" ]
          image.buildCommand;
    in
    assert command != image.buildCommand;
    pkgs.writeShellScript "make-root-image" ''
      set -euo pipefail
      export PATH=${pkgs.lib.makeBinPath (image.nativeBuildInputs ++ pkgs.stdenv.initialPath)}
      out=$(realpath "$1")
      dir=$(mktemp -d); trap 'chmod -R u+w "$dir" && rm -rf "$dir"' EXIT; cd "$dir"
      ${command}
    '';
  rootImage =
    toplevel:
    pkgs.callPackage "${nixpkgs}/nixos/lib/make-ext4-fs.nix" {
      storePaths = pkgs.lib.toList toplevel;
      volumeLabel = "nixos";
      # the source of a bind mount (persistentLayout); with mkImpermanence the
      # image is the persistent volume, and these the sources of its bind
      # mounts (a file of a service's, unlabelled like all of the image)
      populateImageCommands = ''
        mkdir -p ./files/persist/var/lib/bound ./files/var/log ./files/var/lib/selinux ./files/etc/NetworkManager/dispatcher.d \
          ./files/var/lib/later ./files/run/later
        echo data > ./files/var/lib/later/data
        echo data > ./files/run/later/data
      '';
    };

  # What a machine with impermanence looks like to the one-off relabel: the
  # file system that holds the store is mounted a second time, whole
  # (/persistent, there), and directories are bind mounted out of it. All of
  # it mounted in the initrd, where the relabel runs.
  persistentLayout = {
    virtualisation.fileSystems = {
      "/persist-root" = {
        device = "/";
        fsType = "none";
        options = [ "bind" ];
        neededForBoot = true;
      };
      "/var/lib/bound" = {
        device = "/persist/var/lib/bound";
        fsType = "none";
        options = [ "bind" ];
        neededForBoot = true;
      };
    };
  };

  # The secrets modules the tests use. Pinned here and not inputs of the flake,
  # which every user of the module would have to lock.
  sopsModule =
    fetchTarball {
      url = "https://github.com/Mic92/sops-nix/archive/031cadb3ecf121a36c6808fd920bc7475e4215e7.tar.gz";
      sha256 = "sha256-aE8NIdGrZ/b9c6htSyYU7kl9tEXyLayCduCYMewX1Yw="; # pragma: allowlist secret
    }
    + "/modules/sops";
  agenixModule =
    fetchTarball {
      url = "https://github.com/ryantm/agenix/archive/60b6a60f2503f93d131b74c2f7f8600dc6ffbb28.tar.gz";
      sha256 = "sha256-yPlK2RCDORlzdflKxIudPZ1fspEGTvHxrdUl54R1mOk="; # pragma: allowlist secret
    }
    + "/modules/age.nix";

  # agenix with a secret of its default owner and mode (root, 0400) and its key
  # in the store: a test machine's.
  agenixProbe =
    { pkgs, ... }:
    let
      secret = pkgs.runCommand "agenix-probe" { nativeBuildInputs = [ pkgs.age ]; } ''
        mkdir $out
        age-keygen -o $out/key
        echo agenix-probe | age -r "$(age-keygen -y $out/key)" -o $out/probe.age
      '';
    in
    {
      imports = [ agenixModule ];
      age = {
        identityPaths = [ "${secret}/key" ];
        secrets.probe.file = "${secret}/probe.age";
      };
    };

  mkLab = mkLabPart "";

  # PART: one part of the enforcing test (tests/lab.py: checks), "" for all.
  mkLabPart =
    part: name: extraConfig:
    pkgs.testers.runNixOSTest {
      name = "selinux-${name}";
      # Without KVM a desktop takes a long time to settle, and the enforcing
      # test takes 50 to 70 min on x86_64 (TCG, 8 cores). aarch64 runs it
      # under TCG in CI, on a smaller runner, so it gets 5 h; x86_64 keeps
      # 2 h. With KVM everything is done in minutes.
      globalTimeout = if pkgs.stdenv.hostPlatform.isAarch64 then 18000 else 7200;
      nodes.machine =
        { ... }:
        {
          imports = [
            module
            ./test-system.nix
            ./lab-vm.nix
            extraConfig
          ];
        };
      testScript =
        { nodes, ... }:
        let
          inherit (nodes.machine.security.selinux) store;
          # an image-based system boots the image it builds (mkImage)
          image =
            if store.readOnlyImage then
              pkgs.writeShellScript "link-image" ''
                ln -sf ${nodes.machine.system.build.image}/${nodes.machine.image.filePath} "$1"
              ''
            else
              mkRootImage nodes.machine.system.build.toplevel;
        in
        labScript part nodes image "";
    };

  # The test script of mkLabPart: the settings of nodes.machine lab.py reads,
  # then EXTRA (more of them, Python), then lab.py.
  labScript =
    part: nodes: image: extra:
    let
      inherit (nodes.machine.security.selinux) store;
    in
    ''
      MAKE_ROOT_IMAGE = "${image}"
      # the two systems of mkUpgrade (EXTRA)
      OLD_SYSTEM = ""
      NEW_SYSTEM = ""
      PART = "${part}"
      NEW_PATH_TYPE = "${if store.trust == "system" then "nix_store_t" else "bin_t"}"
      # security.selinux.nixForConfinedLogins
      CONFINED_NIX = ${if nodes.machine.security.selinux.nixForConfinedLogins then "True" else "False"}
      # the SELinux user alice logs in as (security.selinux.logins)
      ALICE_SEUSER = "${
        let
          inherit (nodes.machine.security.selinux) logins;
        in
        logins.alice or (logins.__default__ or "unconfined_u")
      }"
      QEMU_IMG = "${pkgs.qemu_test}/bin/qemu-img"
      # the demo VM's break-in command (a compromised nginx)
      BREAK_IN = "${../examples/break-in.sh}"
      DISK_NAME = "${nodes.machine.virtualisation.diskImage}"
      # images for the VM's empty disks, in order (mkRelabelMounts)
      EXTRA_DISKS = [${
        pkgs.lib.optionalString (nodes.machine.fileSystems ? "/data") (
          pkgs.lib.concatMapStringsSep ", " (i: ''"${relabelMountsImages}/${i}.img"'') [
            "srv"
            "data"
            "home"
          ]
        )
      }]
      ALICE_KEY = "${(import "${nixpkgs}/nixos/tests/ssh-keys.nix" pkgs).snakeOilEd25519PrivateKey}"
      DESKTOP = "${
        if nodes.machine.services.desktopManager.gnome.enable then
          "gnome"
        else if nodes.machine.services.desktopManager.plasma6.enable then
          "plasma"
        else if nodes.machine.virtualisation.podman.enable then
          "containers"
        else if nodes.machine.services.fail2ban.enable then
          "package-modules"
        else if nodes.machine.services.openldap.enable then
          "services"
        else if nodes.machine.services.tang.enable then
          "service-paths"
        else if nodes.machine.services.xserver.desktopManager.xfce.enable then
          "xfce"
        else if store.readOnlyImage then
          "image"
        else if nodes.machine.fileSystems."/".fsType == "tmpfs" then
          "impermanence"
        else if nodes.machine.fileSystems ? "/data" then
          "relabel-mounts"
        else if nodes.machine.system.nixos-init.enable then
          "nixos-init"
        else if nodes.machine.system.etc.overlay.enable then
          (if nodes.machine.system.etc.overlay.mutable then "etc-overlay" else "etc-overlay-immutable")
        else
          ""
      }"
      ${extra}
      ${builtins.readFile ./lab.py}
    '';

  # nixos-enter (and nixos-install, which goes through it) from a host that runs
  # SELinux, into another installation at /mnt: it runs the target's activation
  # in a chroot that has the host's /sys (and so its selinuxfs). That must not
  # touch the host: not load the target's policy into the host's kernel, not
  # reset the host's booleans, not change the host's mode. Here the host runs
  # permissive with a boolean set at run time; the target (an enforcing
  # specialisation of it, so that its closure is on the disk) is entered.
  # Then, on the host itself: an IN_NIXOS_ENTER left in the environment does
  # not skip a switch, and a mode set at run time survives a failed switch
  # (load_policy fails) that would not have changed the mode, while one that
  # had to change it leaves that to the next switch.
  # After it, on a second node, the demo VM (examples/demo-vm.nix,
  # tests/demo-vm.py): what its motd promises, run as its admin; and, in its
  # specialisation default-staff, __default__ = "staff_u" with sudo run by
  # services (here because the CI matrix of VM tests is fixed; the two VMs run
  # one after the other).
  nixosEnter = pkgs.testers.runNixOSTest {
    name = "selinux-nixos-enter";
    globalTimeout = 7200;
    nodes.demo = {
      imports = [
        module
        ../examples/demo-vm.nix
      ];
      specialisation.default-staff.configuration = {
        security.selinux.logins.__default__ = "staff_u";
        # a system user allowed sudo without a password, as a deploy
        # service might be
        users.users.svc = {
          isSystemUser = true;
          group = "svc";
        };
        users.groups.svc = { };
        security.sudo.extraRules = [
          {
            users = [ "svc" ];
            commands = [
              {
                command = "ALL";
                options = [ "NOPASSWD" ];
              }
            ];
          }
        ];
      };
    };
    nodes.machine =
      { lib, pkgs, ... }:
      {
        imports = [
          module
          ./test-system.nix
          ./lab-vm.nix
        ];
        security.selinux.mode = "permissive";
        specialisation.target.configuration.security.selinux.mode = lib.mkForce "enforcing";
        environment.systemPackages = [ pkgs.nixos-enter ];
      };
    testScript =
      { nodes, ... }:
      ''
        import os, re, subprocess
        os.makedirs(machine.state_dir, exist_ok=True)
        disk = os.path.join(machine.state_dir, os.path.basename("${nodes.machine.virtualisation.diskImage}"))
        image = os.path.join(machine.state_dir, "root.img")
        subprocess.run(["${mkRootImage nodes.machine.system.build.toplevel}", image], check=True)
        subprocess.run(["${pkgs.qemu_test}/bin/qemu-img", "create", "-f", "qcow2", "-b",
                        image, "-F", "raw", disk, "10G"], check=True)
        machine.start()
        machine.wait_for_unit("multi-user.target", timeout=3600)

        # every check is run, and all that fail are reported at the end
        problems = []

        def check(ok, msg):
            if not ok:
                print("PROBLEM", msg)
                problems.append(msg)

        # while permissive as configured: a reminder to administrators (alice
        # is in wheel, bob is not), on a terminal only
        for user, shown in (("alice", True), ("bob", False)):
            out = machine.succeed(f"script -qec 'su - {user} -c true' /dev/null")
            check(("sudo selinux-why" in out) == shown, f"permissive reminder for {user}: {out}")
        out = machine.succeed("su - alice -c true 2>&1")
        check("selinux-why" not in out, f"permissive reminder without a terminal: {out}")

        def state():
            return {
                "enforce": machine.succeed("cat /sys/fs/selinux/enforce").strip(),
                "bool": machine.succeed("getsebool httpd_can_network_connect").strip(),
                "loads": machine.succeed("ausearch -m MAC_POLICY_LOAD 2>/dev/null | grep -c MAC_POLICY_LOAD || true").strip(),
            }

        skipped = "SELinux: not the running system"
        machine.succeed("setsebool httpd_can_network_connect 1")
        before = state()
        print("BEFORE", before)
        # another installation at /mnt: its own /etc, the store shared
        machine.succeed(
            "mkdir -p /mnt/etc /mnt/nix /mnt/root && touch /mnt/etc/NIXOS"
            " && mount --bind /nix /mnt/nix"
        )
        target = machine.succeed("readlink -f /run/current-system/specialisation/target").strip()
        # nixos-enter runs the activation with IN_NIXOS_ENTER=1; the command
        # runs it again without it, as `switch-to-configuration` typed in a
        # shell inside does: there only / against /proc/1/root tells
        status, out = machine.execute(
            f"nixos-enter --root /mnt --system {target}"
            f" -c '{target}/sw/bin/env -u IN_NIXOS_ENTER {target}/activate' 2>&1",
            timeout=3000,
        )
        print("NIXOS-ENTER", status, out)
        # the mode first: with the old code it is the target's (enforcing),
        # and the commands after it need permissive
        enforce = machine.succeed("cat /sys/fs/selinux/enforce").strip()
        machine.execute("setenforce 0")
        after = state()
        after["enforce"] = enforce
        print("AFTER", after)
        check(after["enforce"] == before["enforce"], f"nixos-enter changed the host's mode: {before} -> {after}")
        check(after["bool"] == before["bool"], f"nixos-enter reset the host's boolean: {before} -> {after}")
        check(after["loads"] == before["loads"], f"nixos-enter loaded a policy into the host: {before} -> {after}")
        check(out.count(skipped) == 2, out)

        def activate(system, env=""):
            loads = state()["loads"]
            status, out = machine.execute(f"{env} {system}/activate 2>&1", timeout=3000)
            print("ACTIVATE", env, system, status, out)
            return out, state()["loads"] != loads

        def without_policy_load(system):
            # the activation's load_policy fails, as in the enforcing test
            m = re.search(r"(/nix/store/[^ ;]*/bin/load_policy)", machine.succeed(f"cat {system}/activate"))
            assert m, "no load_policy in the activation script"
            machine.succeed(f"mount --bind /run/current-system/sw/bin/false {m.group(1)}")
            try:
                out, loaded = activate(system)
            finally:
                machine.succeed(f"umount {m.group(1)}")
            assert not loaded and "the new policy did not load" in out, out

        host = machine.succeed("readlink -f /run/current-system").strip()

        # On the running system an IN_NIXOS_ENTER left over in the
        # environment does not make the switch skip.
        out, loaded = activate(host, "IN_NIXOS_ENTER=1")
        check(skipped not in out and loaded, out)

        # A mode set at run time (here enforcing, against the declared
        # permissive) survives a failed switch to a generation of the same
        # mode, and the switch after it, which sets all booleans.
        machine.succeed("setenforce 1")
        without_policy_load(host)
        machine.succeed("test -e /run/selinux-booleans-unapplied && test ! -e /run/selinux-mode-unapplied")
        out, loaded = activate(host)
        enforce = machine.succeed("cat /sys/fs/selinux/enforce").strip()
        machine.succeed("setenforce 0")
        check(loaded and enforce == "1", f"the mode set at run time did not stay: {enforce}\n{out}")
        check("the mode set at run time stays" in out, out)
        machine.succeed("test ! -e /run/selinux-booleans-unapplied")

        # A failed switch that had to change the mode (to the enforcing
        # target) leaves that to the switch after it.
        without_policy_load(target)
        machine.succeed("test -e /run/selinux-mode-unapplied")
        assert machine.succeed("cat /sys/fs/selinux/enforce").strip() == "0"
        out, loaded = activate(target)
        enforce = machine.succeed("cat /sys/fs/selinux/enforce").strip()
        machine.succeed("setenforce 0")
        check(loaded and enforce == "1", f"the mode was not set: {enforce}\n{out}")
        machine.succeed("test ! -e /run/selinux-mode-unapplied")
        activate(host)
        assert not problems, problems
        machine.shutdown()

        MAKE_DEMO_IMAGE = "${mkRootImage nodes.demo.system.build.toplevel}"
        DEMO_DISK = "${nodes.demo.virtualisation.diskImage}"
        DEMO_MOTD = ${builtins.toJSON nodes.demo.users.motd}
        QEMU = "${pkgs.qemu_test}/bin/qemu-img"
        ${builtins.readFile ./demo-vm.py}
      '';
  };

  # The first install: a system booted without SELinux switches to one with
  # it (switch-to-configuration test, which nh runs first; nixos-rebuild-ng
  # runs switch directly). SELinux comes with the next boot; until then the
  # module's checks must not fail the switch (nh then refuses to add the boot
  # entry).
  firstSwitch = pkgs.testers.runNixOSTest {
    name = "selinux-first-switch";
    nodes.machine = {
      imports = [ module ];
      specialisation.selinux.configuration.security.selinux = {
        enable = true;
        mode = "permissive";
      };
    };
    testScript = ''
      machine.wait_for_unit("multi-user.target")
      machine.succeed("test ! -e /sys/fs/selinux/enforce")
      # The module's systemd is another build (with SELinux), so the switch
      # restarts every unit, the test's root shell (backdoor.service) among
      # them: the switch runs on its own, and the driver reconnects.
      machine.succeed(
          "systemd-run --unit=first-switch --collect sh -c "
          "'/run/current-system/specialisation/selinux/bin/switch-to-configuration test;"
          " echo $? > /run/first-switch-status'"
      )
      machine.connected = False
      machine.connect()
      machine.wait_until_succeeds("test -s /run/first-switch-status", timeout=1800)
      failed = machine.succeed("systemctl list-units --failed --no-legend")
      status = machine.succeed("cat /run/first-switch-status").strip()
      assert status == "0", f"switch exited {status}; failed units: {failed}"
      assert failed.strip() == "", failed
      out = machine.succeed("journalctl -b -o cat -u selinux-inactive -u selinux-store-suid")
      assert "SELinux is active from the next boot on" in out, out
      # a login says so as expected, not as a warning
      out = machine.succeed("script -qec 'su - root -c true' /dev/null")
      assert "SELinux is configured and starts with the next boot: reboot to activate it" in out, out
      assert "WARNING" not in out, out
    '';
  };

  # The first boot when labelling fails or is cut off (tests/first-boot.py).
  # What makes it fail is a program of the system that fails or hangs, on the
  # one boot that names it on the kernel command line (cover).
  firstBoot = pkgs.testers.runNixOSTest {
    name = "selinux-first-boot";
    globalTimeout = 7200;
    nodes.machine =
      { lib, pkgs, ... }:
      let
        keys = import "${nixpkgs}/nixos/tests/ssh-keys.nix" pkgs;
        # At the start of the script that runs it: PROGRAM (as the initrd sees
        # it) is covered with one that does something else, until that script
        # ends. The system itself needs the real one (restorecon is setfiles).
        # Not in a unit before it: the store is mounted anew in between.
        cover =
          when: program: does:
          lib.mkBefore ''
            export PATH=/bin
            read -r cmdline < /proc/cmdline
            if [[ " $cmdline " == *" test.break=${when} "* ]]; then
              closure=$(readlink /nixos-closure)
              covered=${program}
              printf '#!${pkgs.runtimeShell}\n%s\n' ${lib.escapeShellArg does} > /run/test-break
              chmod 755 /run/test-break
              mount --bind /run/test-break "$covered"
              trap 'umount "$covered"; rm /run/test-break' EXIT
            fi
          '';
        setfiles = "/sysroot${pkgs.policycoreutils}/bin/setfiles";
        full = "echo 'Could not set context for /: No space left on device' >&2; exit 255";
      in
      {
        imports = [
          module
          ./test-system.nix
          ./lab-vm.nix
        ];
        security.selinux.mode = "enforcing";
        users.users.alice.openssh.authorizedKeys.keys = [ keys.snakeOilEd25519PublicKey ];
        environment.etc."test-key" = {
          source = keys.snakeOilEd25519PrivateKey;
          mode = "0600";
        };
        boot.initrd.systemd.services = {
          selinux-label.script =
            cover "label" ''"/sysroot$(readlink "/sysroot$closure/selinux/apply-labels")"''
              full;
          selinux-relabel.script = lib.mkMerge [
            (cover "relabel" setfiles full)
            # (sync: a power cut soon after activation leaves NixOS' own user
            # files damaged, with SELinux or without)
            (cover "hang" setfiles "${pkgs.coreutils}/bin/sync; exec ${pkgs.coreutils}/bin/sleep infinity")
          ];
        };
      };
    testScript =
      { nodes, ... }:
      ''
        MAKE_ROOT_IMAGE = "${mkRootImage nodes.machine.system.build.toplevel}"
        QEMU_IMG = "${pkgs.qemu_test}/bin/qemu-img"
        DISK_NAME = "${nodes.machine.virtualisation.diskImage}"
        ${builtins.readFile ./first-boot.py}
      '';
  };

  # An upgrade from the previous release and the rollback to it
  # (tests/lab.py: upgrade_checks). The same small enforcing system twice:
  # machine with the module of the previous release (prevModule), new with
  # this one. Both are on the disk; machine boots first. Rebooting into new
  # passes its kernel, initrd and init to QEMU, as a boot loader entry would;
  # new itself never starts.
  mkUpgrade =
    name:
    let
      system =
        selinux:
        { lib, ... }:
        {
          imports = [
            selinux
            ./test-system.nix
            ./lab-vm.nix
          ];
          # one machine runs: no test network, whose addresses differ by node
          virtualisation.vlans = lib.mkForce [ ];
          # the test switches between the two (off by default in NixOS tests)
          system.switch.enable = true;
          # never started: the module labels the link it would have (upgrade_checks)
          systemd.services.lab-dynamic = {
            script = "true";
            serviceConfig = {
              DynamicUser = true;
              StateDirectory = "tang";
            };
          };
        };
      # The previous release meets the nixpkgs of today here. What changed there
      # since the release can break it. A real machine was built with an older
      # nixpkgs, so the fixes go in here until prevModule has them.
      sinceRelease = { };
    in
    pkgs.testers.runNixOSTest {
      name = "selinux-${name}";
      globalTimeout = 7200;
      nodes.machine.imports = [
        (system prevModule)
        sinceRelease
      ];
      nodes.new.imports = [
        (system module)
        {
          # a file context that only this system has, whatever else changed
          # since the previous release: a switch has to apply it, and the
          # rollback the old one (upgrade_checks)
          security.selinux.policy.extraFileContexts = ''
            /srv/upgrade(/.*)? gen_context(system_u:object_r:public_content_t,s0)
          '';
        }
      ];
      testScript =
        { nodes, ... }:
        let
          old = nodes.machine.system.build.toplevel;
          new = nodes.new.system.build.toplevel;
        in
        labScript "" nodes
          (mkRootImage [
            old
            new
          ])
          ''
            DESKTOP = "upgrade"
            OLD_SYSTEM = "${old}"
            NEW_SYSTEM = "${new}"
          '';
    };

  # A tmpfs root with impermanence's layout, as on a real machine: the image
  # is the persistent volume, at /persist; the store and /var/log are bind
  # mounted out of it in the initrd, /var/lib/selinux (the module's record of
  # the one-off relabel), a service's directory, one below /run and one below
  # /etc only after it, as mount units the way impermanence declares persisted
  # directories (not in fileSystems). tests/lab.py: impermanence_checks.
  mkImpermanence =
    name:
    mkLab name (
      { lib, ... }:
      let
        bind =
          device: extra:
          {
            inherit device;
            fsType = "none";
            options = [ "bind" ];
          }
          // extra;
      in
      {
        security.selinux.mode = "enforcing";
        virtualisation.fileSystems = {
          "/" = lib.mkForce {
            device = "none";
            fsType = "tmpfs";
            options = [
              "mode=755"
              "size=1G"
            ];
          };
          "/persist" = {
            device = "/dev/disk/by-label/nixos";
            fsType = "ext4";
            neededForBoot = true;
            autoResize = true;
          };
          "/nix" = bind "/persist/nix" { neededForBoot = true; };
          "/var/log" = bind "/persist/var/log" { neededForBoot = true; };
          # a home persisted as on the desktop where it came out default_t:
          # bound out of the persistent volume, the owner of the source set
          # by tmpfiles (below)
          "/home/carol" = bind "/persist/home/carol" { };
        };
        # Its source exists before the mounts (as impermanence's activation
        # script makes them). `z` also restores the label of the path it names.
        system.activationScripts.persistHome = "mkdir -p /persist/home/carol";
        systemd.tmpfiles.rules = [ "z /persist/home/carol 0700 carol users -" ];
        # chrony's NetworkManager dispatcher script (test-system.nix enables
        # chrony), copied by a switch into the persisted /etc/NetworkManager
        networking.networkmanager.enable = true;
        networking.useDHCP = lib.mkForce false;
        system.switch.enable = true;
        # what impermanence generates (a trailing slash included)
        systemd.mounts =
          map
            (where: {
              what = "/persist${where}/";
              inherit where;
              type = "none";
              options = "bind,x-gvfs-hide";
              unitConfig.DefaultDependencies = false;
              before = [ "local-fs.target" ];
              wantedBy = [ "local-fs.target" ];
            })
            [
              "/var/lib/selinux"
              "/var/lib/later"
              "/run/later"
              # as on the desktop where chrony's dispatcher script was found
              # with the wrong type
              "/etc/NetworkManager"
            ];
      }
    );

  # File systems made before SELinux was turned on, which the one-off relabel
  # has to reach: /srv (btrfs, mounted in the initrd) with nested subvolumes
  # that are not mount points, one of them read-only; /home (ext4) and /data
  # (btrfs, a nested subvolume in it) mounted only after the initrd, as a
  # /home partition usually is. alice logs in with the key in her home. media is
  # no home: a service's directory on that disk.
  # tests/lab.py: relabel_mounts_checks.
  relabelMountsImages =
    pkgs.runCommand "relabel-mounts-images"
      {
        nativeBuildInputs = [
          pkgs.btrfs-progs
          pkgs.e2fsprogs
        ];
      }
      ''
        mkdir -p $out srv/plain srv/sub/deeper srv/machines srv/snap data/dir data/vol home/alice/.ssh home/media
        for f in srv/plain srv/sub srv/sub/deeper srv/machines srv/snap data/dir data/vol home/media; do
          echo data > $f/file
        done
        truncate -s 256M $out/srv.img $out/data.img
        mkfs.btrfs -q -L srv --rootdir srv --subvol sub --subvol sub/deeper --subvol machines \
          --subvol ro:snap $out/srv.img
        mkfs.btrfs -q -L data --rootdir data --subvol vol $out/data.img
        echo '${(import "${nixpkgs}/nixos/tests/ssh-keys.nix" pkgs).snakeOilEd25519PublicKey}' \
          > home/alice/.ssh/authorized_keys
        truncate -s 64M $out/home.img
        mkfs.ext4 -q -L home -d home $out/home.img
        # owned as sshd wants it (StrictModes)
        debugfs -w -f - $out/home.img <<EOF
        sif / uid 0
        sif / gid 0
        sif / mode 040755
        sif media uid 0
        sif media gid 0
        sif media/file uid 0
        sif media/file gid 0
        sif alice uid 1000
        sif alice gid 100
        sif alice/.ssh uid 1000
        sif alice/.ssh gid 100
        sif alice/.ssh/authorized_keys uid 1000
        sif alice/.ssh/authorized_keys gid 100
        sif alice mode 040700
        sif alice/.ssh mode 040700
        sif alice/.ssh/authorized_keys mode 0100600
        EOF
      '';
  mkRelabelMounts =
    name:
    mkLab name (
      { lib, pkgs, ... }:
      {
        security.selinux.mode = "enforcing";
        users.users.alice.uid = 1000;
        # (by label: the order of the disks does not matter)
        virtualisation.emptyDiskImages = [
          256
          256
          64
        ];
        virtualisation.fileSystems = {
          "/srv" = {
            device = "/dev/disk/by-label/srv";
            fsType = "btrfs";
            neededForBoot = true;
          };
          "/data" = {
            device = "/dev/disk/by-label/data";
            fsType = "btrfs";
          };
          "/home" = {
            device = "/dev/disk/by-label/home";
            fsType = "ext4";
          };
        }
        # directories shown a second time (an export): their files keep their
        # labels, also where the mount point has a blank, and a home where the
        # policy knows the place for something else. And a service's directory
        # on the disk with the homes: labelled as the service's
        //
          lib.mapAttrs
            (_: device: {
              inherit device;
              fsType = "none";
              options = [ "bind" ];
            })
            {
              "/export/home" = "/home";
              "/export/my alice" = "/home/alice";
              "/var/ftp" = "/root";
              "/var/lib/media" = "/home/media";
            };
        systemd.mounts = [
          {
            what = "/var/log";
            where = "/export/log";
            type = "none";
            mountConfig.Options = "rbind";
            wantedBy = [ "local-fs.target" ];
          }
        ];
        environment.systemPackages = [ pkgs.btrfs-progs ];
        # a live switch (NixOS tests leave switch-to-configuration out)
        system.switch.enable = true;
      }
    );

  # An image-based system, built by nixpkgs' image.repart as in its
  # appliance-repart-image test: an ESP with systemd-boot and the UKI, the
  # store an erofs partition of its own, labelled while the image is built,
  # and an empty ext4 root that the first boot fills. Nothing writes to the
  # store. tests/lab.py: image_checks.
  mkImage =
    name:
    mkLab name (
      { config, lib, ... }:
      let
        efiArch = config.nixpkgs.hostPlatform.efiArch;
      in
      {
        imports = [ "${nixpkgs}/nixos/modules/image/repart.nix" ];
        security.selinux.mode = "enforcing";
        # Two files with different labels and one inode, as the store optimiser
        # makes them of identical files (store_scan). Built here: from a binary
        # cache they would be two inodes.
        environment.systemPackages = [
          (pkgs.runCommandLocal "one-inode" { } ''
            mkdir -p $out/lib/systemd/system $out/share
            echo "# one inode" > $out/share/one-inode
            ln $out/share/one-inode $out/lib/systemd/system/one-inode.service
          '')
        ];
        virtualisation = {
          directBoot.enable = false;
          useEFIBoot = true;
          # the VM's own root and store, not the test framework's
          fileSystems = lib.mkVMOverride { };
        };
        boot.loader.grub.enable = false;
        fileSystems = {
          "/" = {
            device = "/dev/disk/by-partlabel/root";
            fsType = "ext4";
          };
          "/nix/store" = {
            device = "/dev/disk/by-partlabel/nix-store";
            fsType = "erofs";
          };
        };
        image.repart = {
          enable = true;
          name = "selinux-image";
          partitions = {
            "10-esp" = {
              contents = {
                "/EFI/BOOT/BOOT${lib.toUpper efiArch}.EFI".source =
                  "${config.systemd.package}/lib/systemd/boot/efi/systemd-boot${efiArch}.efi";
                "/EFI/Linux/${config.system.boot.loader.ukiFile}".source =
                  "${config.system.build.uki}/${config.system.boot.loader.ukiFile}";
              };
              repartConfig = {
                Type = "esp";
                Format = "vfat";
                SizeMinBytes = "96M";
              };
            };
            "20-store" = {
              storePaths = [ config.system.build.toplevel ];
              nixStorePrefix = "/";
              repartConfig = {
                Type = "linux-generic";
                Format = "erofs";
                Label = "nix-store";
                Minimize = "best";
              };
            };
            "30-root".repartConfig = {
              Type = "root";
              Format = "ext4";
              Label = "root";
              SizeMinBytes = "1G";
            };
          };
        };
      }
    );

  # The same with the store as nixpkgs' verityStore makes it (its
  # appliance-repart-image-verity-store test): an erofs /usr partition under
  # dm-verity, its nix/store bind mounted to /nix/store, a tmpfs root, and the
  # UKI booted directly, with the verity root hash on its command line.
  mkImageVerity =
    name:
    mkLab name (
      { config, lib, ... }:
      {
        imports = [ "${nixpkgs}/nixos/modules/image/repart.nix" ];
        security.selinux.mode = "enforcing";
        virtualisation = {
          directBoot.enable = false;
          useEFIBoot = true;
          fileSystems = lib.mkVMOverride { };
        };
        boot.loader.grub.enable = false;
        fileSystems."/" = {
          fsType = "tmpfs";
          options = [ "mode=0755" ];
        };
        image.repart = {
          enable = true;
          name = "selinux-verity-image";
          verityStore = {
            enable = true;
            ukiPath = "/EFI/BOOT/BOOT${lib.toUpper config.nixpkgs.hostPlatform.efiArch}.EFI";
          };
          partitions.${config.image.repart.verityStore.partitionIds.esp}.repartConfig = {
            Type = "esp";
            Format = "vfat";
            SizeMinBytes = "96M";
          };
        };
        # /usr is read-only: no /usr/bin/env (as nixpkgs' test)
        system.activationScripts.usrbinenv = lib.mkForce "";
      }
    );

  mkEnforcing = mkEnforcingPart "";

  # One part of the enforcing test: "core", "switches" or "boots".
  mkEnforcingPart =
    part: name: extraConfig:
    mkLabPart part name (
      {
        config,
        lib,
        pkgs,
        ...
      }:
      let
        hmUnit =
          version:
          "${
            pkgs.writeTextFile {
              name = "selinux-lab-hm.service";
              destination = "/selinux-lab-hm.service";
              text = ''
                [Service]
                Environment=VERSION=${version}
                ExecStart=${pkgs.coreutils}/bin/sleep infinity
              '';
            }
          }/selinux-lab-hm.service";
      in
      {
        imports = [
          extraConfig
          persistentLayout
        ];
        security.selinux = {
          mode = "enforcing";
          # What `semanage port -a -t ssh_port_t -p tcp 2222` and `semanage
          # permissive -a tftpd_t` record on Fedora: sshd_t may bind 2222
          # (services.openssh.ports) only with that label; tftpd_t is a domain
          # nothing here runs in.
          ports = [
            {
              port = 2222;
              type = "ssh_port_t";
            }
          ];
          permissiveDomains = [ "tftpd_t" ];
        };
        # Two NixOS services that a shutdown runs Fedora's domains on files of
        # NixOS' own (modules/selinux.nix: nixos.fc): nftables' stop runs nft
        # (iptables_t) on what its unit wrote in /run/nftables, and plymouthd
        # (plymouthd_t), started for the shutdown, follows the links NixOS
        # makes in /run/plymouth. The boots part checks the denials of its
        # shutdowns.
        networking.nftables.enable = true;
        boot = {
          plymouth.enable = true;
          # builds for another system through qemu-user (binfmt_misc): the
          # confined-build subtest builds for it
          binfmt.emulatedSystems = [
            (if pkgs.stdenv.hostPlatform.isx86_64 then "aarch64-linux" else "x86_64-linux")
          ];
          # a kernel module that gen2 does not have, as after a switch to
          # another kernel
          extraModulePackages = [ config.boot.kernelPackages.v4l2loopback ];
        };
        nix.settings = {
          # A hook the Nix daemon runs itself after each build: like the build
          # hook it is not a build (nixBuildDomain), it records its domain.
          post-build-hook = pkgs.writeShellScript "post-build-hook" ''
            tr -d '\0' < /proc/self/attr/current > /run/post-build-hook.context
          '';
          # A compiler cache builds share, given to them as a sandbox path
          # (as NixOS' wiki has it for programs.ccache): the confined-build
          # subtest builds with it.
          extra-sandbox-paths = [ config.programs.ccache.cacheDir ];
        };
        programs.ccache.enable = true;
        # NixOS' man page cache, built by a service at boot (rsync and mandb in
        # one script); the man pages only, not the NixOS manual
        documentation = {
          enable = lib.mkForce true;
          man.enable = lib.mkForce true;
          man.cache.generateAtRuntime = true;
          nixos.enable = false;
          info.enable = false;
          doc.enable = false;
        };
        # what a desktop's admin prompts ask, with its helper behind a socket
        # (tests/lab.py: the subtest on polkit)
        security.polkit.enable = true;
        services = {
          # the accessibility bus, started by a login's session bus
          gnome.at-spi2-core.enable = true;
          # sshd on a second port too, labelled ssh_port_t (above)
          openssh.ports = [
            22
            2222
          ];
          # timers a real machine has (lab.py: exercise_timers runs what they start)
          logrotate.enable = true;
          locate.enable = true;
          # haproxy in front of nginx. NixOS starts it through a symlink in /run
          # (/run/haproxy/haproxy, which its hot reload executes again), which
          # the build-time check cannot follow (UNRESOLVED); the domain comes
          # from the symlink's target, the store's bin/haproxy. Port 81 is an
          # http_port_t, which Fedora's haproxy_t may bind.
          haproxy = {
            enable = true;
            config = ''
              defaults
                mode http
                timeout connect 5s
                timeout client 30s
                timeout server 30s
              frontend web
                bind 127.0.0.1:81
                default_backend nginx
              backend nginx
                server local 127.0.0.1:80
            '';
          };
          # rabbitmq, in rabbitmq_t through one equivalence (modules/selinux.nix),
          # with the management plugin: AMQP and HTTP on amqp_port_t, Erlang
          # distribution (rabbitmqctl) on rabbitmq_port_t. tests/lab.py: checks.
          rabbitmq = {
            enable = true;
            managementPlugin.enable = true;
          };
          # MariaDB in mysqld_t: its policy is not in selinux-policy but in
          # mysql-selinux (policy.packageModules), its program found by one
          # equivalence (modules/selinux.nix). tests/lab.py: checks.
          mysql = {
            enable = true;
            package = pkgs.mariadb;
          };
          # A service the system bus starts whose D-Bus file names no unit. It
          # says in which context it ran, and takes no name on the bus.
          dbus.packages = [
            (pkgs.writeTextDir "share/dbus-1/system-services/org.example.SelinuxLab.service" ''
              [D-BUS Service]
              Name=org.example.SelinuxLab
              User=root
              Exec=${pkgs.writeShellScript "selinux-lab-bus-service" ''
                ${pkgs.coreutils}/bin/tr -d '\0' < /proc/self/attr/current > /run/bus-service
              ''}
            '')
          ];
        };
        environment = {
          etc = {
            # A hook of systemd-sleep, which says when it ran and in which context
            "systemd/system-sleep/selinux-lab".source = pkgs.writeShellScript "selinux-lab-sleep-hook" ''
              echo "$1 $(${pkgs.coreutils}/bin/tr -d '\0' < /proc/self/attr/current)" >> /run/sleep-hook
            '';
            # What builds are run with in the confined-build subtest: a C
            # compiler, make and coreutils.
            "selinux-lab-cc".text = ''
              cc=${pkgs.stdenv.cc}
              make=${pkgs.gnumake}
              coreutils=${pkgs.coreutils}
            '';
            # a sandbox that a build starts in its own (the same subtest)
            "selinux-lab-bwrap".text = "${pkgs.bubblewrap}\n";
            # the dbus-daemon that dbus-run-session starts
            "selinux-lab-dbus".text = "${pkgs.dbus}\n";
            # and a busybox of the emulated system (boot.binfmt, below), for a
            # build of that system
            "selinux-lab-emulated".text =
              let
                system = lib.head config.boot.binfmt.emulatedSystems;
              in
              ''
                system=${system}
                busybox=${(import nixpkgs { inherit system; }).busybox}
              '';
            # The path of a user unit as Home Manager builds one: a store path
            # holding only the unit, which the system refers to. A login links it
            # into ~/.config/systemd/user (tests/lab.py). gen2 has another one.
            "selinux-lab-hm-unit".text = hmUnit "1";
            # nix run by a service as root, evaluating builtins.exec of a program
            # that prints nix's domain and its own (the same subtest).
            "selinux-lab-nix-client.nix".text =
              let
                context = pkgs.writeShellScript "selinux-lab-context" ''
                  printf '"%s %s"' \
                    "$(${pkgs.coreutils}/bin/tr -d '\0' < /proc/$PPID/attr/current | ${pkgs.coreutils}/bin/cut -d: -f3)" \
                    "$(${pkgs.coreutils}/bin/tr -d '\0' < /proc/self/attr/current | ${pkgs.coreutils}/bin/cut -d: -f3)"
                '';
              in
              ''builtins.exec [ "${context}" ]'';
          };
          systemPackages = [
            # an AMQP client for the round trip through rabbitmq
            pkgs.amqpcat
            # a login's sandbox that locks user namespaces (--disable-userns:
            # flatpak, flatnix)
            pkgs.bubblewrap
            # What `sudo nixos-rebuild switch` does as root (nixos-rebuild-ng):
            # build (here a derivation of its own, new each time), set the
            # system profile, and run the switch in a unit of its own. Run by
            # carol through sudo, as sysadm_t.
            (pkgs.writeShellApplication {
              name = "admin-rebuild";
              runtimeInputs = [
                config.nix.package
                config.systemd.package
                pkgs.coreutils
              ];
              text =
                let
                  build = pkgs.writeText "admin-build.nix" ''
                    { nonce }:
                    derivation {
                      name = "admin-build";
                      system = "${pkgs.stdenv.hostPlatform.system}";
                      builder = "''${builtins.storePath "${pkgs.bash}"}/bin/bash";
                      inherit nonce;
                      args = [ "-c" "echo $nonce > $out" ];
                    }
                  '';
                in
                ''
                  echo "context: $(tr -d '\0' < /proc/self/attr/current)"
                  if [ -w /nix/var/nix ]; then echo "store: local"; else echo "store: daemon"; fi
                  nix-build --no-out-link --argstr nonce "$(date +%s%N)" ${build}
                  system=$(readlink -f /run/current-system)
                  nix-env -p /nix/var/nix/profiles/system --set "$system"
                  # as nixos-rebuild starts it (tests/lab.py: REBUILD); with `nh`,
                  # as nh does with systemd 261 and later: systemd-run then shows
                  # the unit's output through a journalctl of its own (--follow
                  # --synchronize-on-exit), which it waits for
                  output=()
                  if [ "''${1:-}" = nh ]; then output=(--verbose --output=cat); fi
                  systemd-run -E LOCALE_ARCHIVE -E NIXOS_INSTALL_BOOTLOADER -E NIXOS_NO_CHECK \
                    --collect --no-ask-password --quiet --service-type=exec \
                    --unit=nixos-rebuild-switch-to-configuration --wait "''${output[@]}" \
                    "$system/bin/switch-to-configuration" test
                  echo "admin rebuild: ok"
                '';
            })
          ];
        };
        # Units that run as a login user (modules/selinux.nix: loginContextUnits):
        # one that runs only its script runs as that login would (carol staff_t,
        # bob user_t); one that runs a program keeps the program's domain (nginx's
        # httpd_t), as on Fedora, which a login's domain could not even enter.
        systemd.services =
          let
            oneshot = user: {
              wantedBy = [ "multi-user.target" ];
              serviceConfig = {
                User = user;
                Type = "oneshot";
                RemainAfterExit = true;
              };
            };
            context = "echo \"context: $(tr -d '\\0' < /proc/self/attr/current)\"";
          in
          {
            login-script-carol = oneshot "carol" // {
              script = context;
            };
            login-script-bob = oneshot "bob" // {
              script = context;
            };
            login-program-carol = lib.recursiveUpdate (oneshot "carol") {
              serviceConfig.ExecStart = "${pkgs.nginx}/bin/nginx -v";
            };
            # A system unit's script, which a confined domain runs with an
            # environment of its choosing (tests/lab.py: the subtest on unit
            # scripts). It runs a program by name, from the unit's PATH.
            unit-script-probe = {
              wantedBy = [ "multi-user.target" ];
              serviceConfig = {
                Type = "oneshot";
                RemainAfterExit = true;
              };
              script = "${context}; date";
            };
            # A file that a unit's script leaves in /run (tests/lab.py: the
            # subtest on inotify).
            selinux-lab-run-file = {
              serviceConfig.Type = "oneshot";
              script = "echo ran > /run/selinux-lab-run-file";
            };
            # nix run by a unit's script (tests/lab.py: the confined-build
            # subtest)
            selinux-lab-nix-client = {
              serviceConfig.Type = "oneshot";
              path = [ config.nix.package ];
              script = ''
                nix-instantiate --eval --option allow-unsafe-native-code-during-evaluation true \
                  /etc/selinux-lab-nix-client.nix > /run/selinux-lab-nix-client
              '';
            };
            # The unit of system.autoUpgrade with a build of its own in place of
            # nixos-rebuild. The build runs a program that has a domain of its own
            # as a service: hwdb.bin is built like this (tests/lab.py: the
            # confined-build subtest).
            nixos-upgrade.script = lib.mkForce ''
              ${config.nix.package}/bin/nix-build --no-out-link \
                --argstr nonce "$(date +%s%N)" ${pkgs.writeText "root-build.nix" ''
                  { nonce }:
                  derivation {
                    name = "root-build";
                    system = "${pkgs.stdenv.hostPlatform.system}";
                    builder = "''${builtins.storePath "${pkgs.bash}"}/bin/bash";
                    PATH = "''${builtins.storePath "${pkgs.coreutils}"}/bin:''${builtins.storePath "${config.systemd.package}"}/bin";
                    inherit nonce;
                    # Nix kills the builder once nothing has its output open. cp
                    # closes its own just before it ends, so bash must not hand
                    # over to it as the last command: hence the exit.
                    args = [
                      "-c"
                      '''
                        mkdir -p etc/udev/hwdb.d
                        printf 'lab:*\n LAB=1\n' > etc/udev/hwdb.d/1.hwdb
                        systemd-hwdb --root=$PWD update && cp etc/udev/hwdb.bin $out
                        exit
                      '''
                    ];
                  }
                ''}
            '';
          };
        system.autoUpgrade = {
          enable = true;
          # only when the test starts it
          dates = "2100-01-01";
          persistent = false;
        };
        nix.optimise.automatic = true;
        specialisation = lib.mkMerge [
          # With two tiers: the same system with one, to boot and back (a change
          # of the store's trust relabels the store at the next boot).
          (lib.mkIf (config.security.selinux.store.trust == "system") {
            onetier.configuration.security.selinux.store.trust = lib.mkForce "everything";
            # the same system without SELinux: how the module is turned off,
            # and what a generation from before it looks like (tests/lab.py:
            # the pre-switch)
            nosel.configuration.security.selinux.enable = lib.mkForce false;
          })
          {
            # A second generation in the same image, to test switch and rollback:
            # one more upstream-confined daemon, one more package, a policy change.
            gen2.configuration =
              let
                # a program labelled with a type that only gen2's policy has, as
                # a policy update brings them (a new per-package module):
                # labelled before the switch, while the running policy does not
                # know the type (tests/lab.py)
                probe = pkgs.writeShellScriptBin "selinux-lab-new-type" "echo new type";
              in
              {
                services.postgresql.enable = true;
                environment.systemPackages = [ pkgs.hello ];
                # the unit changed, and a module of the kernel that runs is gone
                # (tests/lab.py: what the system switched from still uses)
                environment.etc."selinux-lab-hm-unit".text = lib.mkForce (hmUnit "2");
                boot.extraModulePackages = lib.mkForce [ ];
                security.selinux = {
                  booleans.httpd_can_network_connect = true;
                  policy.extraRules = ''
                    type selinux_lab_new_t;
                    type selinux_lab_new_exec_t;
                    init_daemon_domain(selinux_lab_new_t, selinux_lab_new_exec_t)
                  '';
                  policy.extraFileContexts = ''
                    /usr/libexec/selinux-lab-new-type	--	gen_context(system_u:object_r:selinux_lab_new_exec_t,s0)
                  '';
                  fhsEquivalents = [
                    {
                      path = "${probe}/bin/selinux-lab-new-type";
                      fhs = "/usr/libexec/selinux-lab-new-type";
                    }
                  ];
                };
              };
            # Same system, policy linked without dontaudit rules: shows what
            # enforcing mode denies silently.
            nodontaudit.configuration = {
              security.selinux.policy.disableDontaudit = true;
            };
            # Same system without /usr/bin (tests/lab.py)
            nousrbin.configuration.environment.usrbinenv = null;
            # Same system, permissive: switching to it and back sets the mode.
            permissive.configuration = {
              security.selinux.mode = lib.mkForce "permissive";
            };
          }
        ];
      }
    );

  # NixOS' /etc overlay (system.etc.overlay), with userborn (an immutable /etc
  # needs it or systemd-sysusers, which creates no normal users). The image
  # holds an entry of each kind whose label depends on it: a link of a type
  # of its own (/etc/localtime: locale_t), a regular file inlined into the
  # image (/etc/hostname: hostname_etc_t; NixOS links it), and one whose data
  # is in the data layer (larger than what is inlined). tests/lab.py:
  # etc_overlay_state.
  etcOverlayCommon =
    { lib, ... }:
    {
      # with userborn, a unit installs agenix' secrets, not activation
      imports = [ agenixProbe ];
      system.etc.overlay.enable = true;
      services.userborn.enable = true;
      time.timeZone = "UTC";
      environment.etc = {
        hostname.mode = "0644";
        "selinux-lab-big" = {
          text = lib.strings.replicate 5000 "a";
          mode = "0644";
        };
      };
    };

  # A mutable overlay: the whole enforcing test on it (tests/lab.py:
  # etc_overlay_checks). /persist-root (persistentLayout), a bind mount of /,
  # does not share mounts with / here: it would get an /etc overlay of its
  # own, and keep it after a switch, which replaces the overlay at /etc only;
  # two overlays on one upper directory, which overlayfs leaves undefined.
  mkEtcOverlay =
    name:
    mkEnforcing name (
      { lib, ... }:
      {
        imports = [ etcOverlayCommon ];
        virtualisation.fileSystems."/persist-root".options = lib.mkForce [
          "bind"
          "private"
        ];
      }
    );

  # An immutable one, the way NixOS' own tests of it set the rest up: no
  # mutable users, systemd-resolved (resolvconf writes /etc/resolv.conf).
  # sshd's host keys cannot be generated in /etc/ssh; elsewhere, they need
  # its labels (the notes). A second generation to switch to: a new entry,
  # a policy change and a new user. tests/lab.py: etc_overlay_immutable_checks.
  mkEtcOverlayImmutable = name: mkLab name etcOverlayImmutable;
  etcOverlayImmutable =
    { ... }:
    {
      imports = [ etcOverlayCommon ];
      security.selinux.mode = "enforcing";
      system.etc.overlay.mutable = false;
      users.mutableUsers = false;
      # the test logs in through its own shell
      users.allowNoPasswordLogin = true;
      networking.useNetworkd = true;
      services.resolved.enable = true;
      services.openssh.hostKeys = [
        {
          type = "ed25519";
          path = "/var/lib/ssh/ssh_host_ed25519_key";
        }
      ];
      security.selinux.pathAliases."/var/lib/ssh" = "/etc/ssh";
      specialisation.gen2.configuration = {
        environment.etc."selinux-lab-gen2".text = "gen2\n";
        security.selinux.booleans.httpd_can_network_connect = true;
        users.users.dave = {
          isNormalUser = true;
          uid = 1003;
        };
      };
    };

  # nixos-init (system.nixos-init) in place of NixOS' activation at boot, on
  # the immutable overlay (it needs the overlay, and userborn or sysusers).
  # It refuses boot.postBootCommands, with which lab-vm.nix registers the
  # image's store paths: a unit does that here. tests/lab.py: nixos_init_checks.
  mkNixosInit =
    name:
    mkLab name (
      { lib, pkgs, ... }:
      {
        imports = [ etcOverlayImmutable ];
        system.nixos-init.enable = true;
        boot.postBootCommands = lib.mkForce "";
        systemd.services.nix-path-registration = {
          description = "Register the store paths of the test's image";
          wantedBy = [ "multi-user.target" ];
          before = [ "nix-daemon.service" ];
          unitConfig.ConditionPathExists = "/nix-path-registration";
          serviceConfig.Type = "oneshot";
          script = "${pkgs.nix}/bin/nix-store --load-db < /nix-path-registration && rm /nix-path-registration";
        };
      }
    );

  # What every desktop test adds to the test system: what a desktop session
  # pulls in, printing (a PDF queue: Fedora's policy has a domain for the
  # cups-pdf backend) and Bluetooth (bluetoothd; the controller is emulated by
  # bluez' btvirt through the kernel's /dev/vhci).
  desktopCommon =
    { lib, pkgs, ... }:
    let
      # bluez' controller emulator (emulator/btvirt), which nixpkgs does not
      # build: a virtual controller that answers like a real one, through the
      # kernel's /dev/vhci. Only the test uses it; bluetoothd is the system's.
      btvirt =
        (pkgs.bluez.overrideAttrs (old: {
          pname = "bluez-btvirt";
          configureFlags = (old.configureFlags or [ ]) ++ [ "--enable-testing" ];
          doCheck = false;
          postInstall = (old.postInstall or "") + ''
            install -Dm755 emulator/btvirt $test/bin/btvirt
          '';
        })).test;
    in
    {
      environment.systemPackages = [ btvirt ];
      services = {
        displayManager.autoLogin = {
          enable = true;
          user = "alice";
        };
        udisks2.enable = lib.mkForce true;
        printing = {
          enable = true;
          cups-pdf.enable = true;
        };
      };
      # timers a real machine has (lab.py: exercise_timers runs what they
      # start); not the store optimiser, which would hash all of a desktop's
      # store without KVM (the enforcing test runs it)
      services.logrotate.enable = true;
      services.locate.enable = true;
      hardware.bluetooth.enable = true;
      boot.kernelModules = [ "hci_vhci" ];
      # What home-manager's NixOS module runs for each user at boot
      # (home-manager-<user>.service): a system unit as the user, whose
      # ExecStart is a login-shell script (hm-setup-env); the activation loads
      # dconf settings through a session bus of its own (dbus-run-session)
      # when no session runs yet, and merges settings files with jaq, which
      # reads process substitutions. Started only by the test; the same steps
      # also run in alice's user manager, as home-manager.startAsUserService
      # does it.
      environment.etc."home-activation-steps".text = ''
        echo "domain: $(tr -d '\0' < /proc/self/attr/current)"
        echo "XDG_DATA_DIRS=$XDG_DATA_DIRS"
        if [[ -v DBUS_SESSION_BUS_ADDRESS ]]; then
          bus=""
        else
          bus="${pkgs.dbus}/bin/dbus-run-session --dbus-daemon=${pkgs.dbus}/bin/dbus-daemon"
          # the domain such a bus runs in
          $bus ${pkgs.runtimeShell} -c 'echo "bus: $(tr -d "\0" < /proc/$(${pkgs.procps}/bin/pgrep -n -x dbus-daemon)/attr/current)"'
        fi
        $bus ${pkgs.dconf}/bin/dconf load / < ${pkgs.writeText "dconf.ini" ''
          [org/gnome/desktop/interface]
          clock-show-seconds=true
        ''} && echo "dconf load: ok" || echo "dconf load: exit $?"
        ${lib.getExe pkgs.jaq} -n -c '$a' --slurpfile a <(printf '{"a": 1}') \
          && echo "jaq: ok" || echo "jaq: exit $?"
      '';
      systemd.services.home-activation-alice.serviceConfig = {
        Type = "oneshot";
        User = "alice";
        # Now and then gvfsd-fuse, started on the bus of this unit, did not end
        # at SIGTERM, and the unit failed after 90 s. The steps do not need it.
        Environment = "GVFS_DISABLE_FUSE=1";
        ExecStart = pkgs.writeScript "hm-setup-env" ''
          #! ${pkgs.runtimeShell} -el
          source /etc/home-activation-steps
        '';
      };
      xdg = {
        # minimal.nix switches these off; a desktop needs them
        autostart.enable = lib.mkForce true;
        icons.enable = lib.mkForce true;
        mime.enable = lib.mkForce true;
        sounds.enable = lib.mkForce true;
      };
      # the desktop modules enable NetworkManager; the test system uses dhcpcd
      networking.useDHCP = lib.mkForce false;
      virtualisation.memorySize = lib.mkForce 3072;
    };

  # A desktop: GNOME on Wayland with GDM, Fedora Workstation's default, plus
  # the things a desktop session pulls in (PipeWire, udisks, polkit, colord,
  # geoclue, power-profiles, fwupd, accounts-daemon via GNOME's module).
  # Logs in alice automatically, as nixpkgs' own GNOME test does.
  gnomeDesktop =
    mode:
    { pkgs, ... }:
    {
      imports = [ desktopCommon ];
      security.selinux.mode = mode;
      services = {
        displayManager.gdm.enable = true;
        desktopManager.gnome.enable = true;
      };
      # GNOME Shell evaluates JavaScript over D-Bus only in unsafe mode;
      # the lab uses that to see whether the shell has finished starting.
      systemd.user.services."org.gnome.Shell@".serviceConfig.ExecStart = [
        ""
        "${pkgs.gnome-shell}/bin/gnome-shell --unsafe-mode"
      ];
    };
  mkDesktop = mode: mkLab "fedora-desktop-${mode}" (gnomeDesktop mode);
  # The same desktop with alice a confined administrator, as Fedora documents
  # confined users: staff_u, her session in staff_t, sudo to sysadm_t.
  mkDesktopStaff = mkLab "fedora-desktop-staff" {
    imports = [ (gnomeDesktop "enforcing") ];
    security.selinux = {
      logins = {
        alice = "staff_u";
        # a user without a way to root (tests/lab.py: run0_checks)
        bob = "user_u";
      };
      # her ~/.nix-profile and Home Manager's activation (tests/lab.py) need the
      # Nix daemon, which refuses confined logins by default
      nixForConfinedLogins = true;
    };
    # a mapped login's per-user file contexts need a static uid
    users.users.alice.uid = 1000;
    environment.systemPackages = [ pkgs.bubblewrap ];
  };

  # KDE Plasma 6 on Wayland with SDDM (Fedora KDE's default), autologin of alice.
  mkPlasma =
    mode:
    mkLab "fedora-plasma-${mode}" {
      imports = [ desktopCommon ];
      security.selinux.mode = mode;
      services = {
        displayManager = {
          sddm = {
            enable = true;
            wayland.enable = true;
          };
          defaultSession = "plasma";
        };
        desktopManager.plasma6.enable = true;
      };
      # part of Fedora KDE; NixOS' GNOME module enables it, the Plasma one does not
      networking.networkmanager.enable = true;
    };

  # Containers and guests, each kept apart by its own categories as on
  # Fedora: podman and docker running a tiny image, libvirt a guest without a
  # disk (TCG). Offline: the image is loaded from the store. tests/lab.py:
  # container_checks.
  mkContainers =
    name:
    mkLab name (
      { lib, pkgs, ... }:
      {
        imports = [ agenixProbe ];
        # What of sops-nix the module looks at; tests/lab.py does what it does
        # on a switch. checks.state-labels evaluates its own module.
        options.sops.secrets = lib.mkOption {
          type = lib.types.attrsOf lib.types.anything;
          default = { };
        };
        config = {
          sops.secrets.tls-key = { };
          security.selinux.mode = "enforcing";
          virtualisation = {
            podman.enable = true;
            docker.enable = true;
            libvirtd = {
              enable = true;
              # the host's architecture only, as a guest without KVM needs
              qemu.package = pkgs.qemu_test;
            };
            memorySize = lib.mkForce 2560;
            # docs/recipes.md, "Container volumes": a directory of its own,
            # labelled for every container, needs no :z
            oci-containers.containers.shared = {
              image = "probe:latest";
              imageFile = probeImage;
              volumes = [ "/srv/shared-vol:/v" ];
              cmd = [
                "sh"
                "-c"
                "echo ok > /v/oci && exec sleep 100000"
              ];
              extraOptions = [ "--network=none" ];
            };
          };
          environment.etc."containers-probe.tar".source = probeImage;
          security.selinux = {
            pathAliases."/srv/shared-vol" = "/srv/containers";
            # docs/recipes.md: a label of its own for a container's secret
            # ("Container volumes"), and a secrets directory on disk ("Secrets")
            policy.extraFileContexts = ''
              /run/secrets\.d/[0-9]+/app-password gen_context(system_u:object_r:container_file_t,s0)
              /var/lib/secrets(/.*)? gen_context(system_u:object_r:nixos_secret_t,s0)
            '';
          };
          systemd.tmpfiles.rules = [ "d /var/lib/secrets 0755 root root -" ];
        };
      }
    );

  probeImage = pkgs.dockerTools.buildImage {
    name = "probe";
    tag = "latest";
    copyToRoot = [ pkgs.busybox ];
    config.Cmd = [ "/bin/sh" ];
  };

  # nixpkgs' certificates for a test ACME server named acme.test
  acmeServer = "${nixpkgs}/nixos/tests/common/acme/server";

  # The services Fedora confines with a policy module of the package's own
  # (policy.packageModules; MariaDB is in mkEnforcing),
  # each doing what it is there for. tests/lab.py: package_module_checks.
  mkPackageModules =
    name:
    mkLab name (
      { lib, pkgs, ... }:
      {
        security = {
          selinux.mode = "enforcing";
          # NixOS' ACME module against a CA in the same machine, which checks
          # http://<name>/.well-known through nginx, as Let's Encrypt does. Two
          # certificates of one account for different groups.
          acme = {
            acceptTerms = true;
            defaults = {
              server = "https://acme.test:14000/dir";
              email = "hostmaster@example.test";
              # each start of the renewal unit renews (validMinDays set here does
              # not reach the certificates)
              extraLegoRenewFlags = [
                "--renew-force"
                "--ari-disable"
              ];
              # and one that fails tries again at once, not after 15 minutes
              renewIntervalFailed = "5s";
            };
            # (nginx declares web.test, below)
            certs."mail.test" = {
              group = "redis";
              webroot = "/var/lib/acme/acme-challenge";
            };
          };
          pki.certificateFiles = [ "${acmeServer}/ca.cert.pem" ];
        };
        networking.hosts."127.0.0.1" = [
          "acme.test"
          "web.test"
          "mail.test"
        ];
        systemd = {
          services = {
            pebble = {
              wantedBy = [ "multi-user.target" ];
              before = [ "acme-setup.service" ];
              environment = {
                PEBBLE_VA_NOSLEEP = "1";
                PEBBLE_WFE_NONCEREJECT = "0";
              };
              postStart = "until : < /dev/tcp/127.0.0.1/14000; do sleep 0.2; done 2> /dev/null";
              serviceConfig = {
                DynamicUser = true;
                ExecStart = "${pkgs.pebble}/bin/pebble -config ${
                  pkgs.writeText "pebble.json" (
                    builtins.toJSON {
                      pebble = {
                        listenAddress = "127.0.0.1:14000";
                        managementListenAddress = "127.0.0.1:15000";
                        certificate = "${acmeServer}/acme.test.cert.pem";
                        privateKey = "${acmeServer}/acme.test.key.pem";
                        httpPort = 80;
                        tlsPort = 443;
                      };
                    }
                  )
                }";
              };
            };
            # The CA listens (postStart) and nginx answers before the first
            # order. The nginx module sees to that for its own web.test only.
            "acme-order-renew-mail.test".after = [ "nginx.service" ];
            # redis starts with the placeholder certificate, as nginx does
            redis = {
              after = [ "acme-mail.test.service" ];
              wants = [ "acme-mail.test.service" ];
            };
          };
          # flatpak's system helper (below)
          packages = [ pkgs.flatpak ];
        };
        # two confined daemons that serve the certificates
        services = {
          nginx.virtualHosts."web.test" = {
            serverAliases = [ "mail.test" ];
            enableACME = true;
            addSSL = true;
            locations."/".return = "200 ok";
          };
          redis.servers."" = {
            enable = true;
            port = 0;
            settings = {
              tls-port = 6379;
              tls-cert-file = "/var/lib/acme/mail.test/fullchain.pem";
              tls-key-file = "/var/lib/acme/mail.test/key.pem";
              tls-ca-cert-file = "/etc/ssl/certs/ca-certificates.crt";
              tls-auth-clients = "no";
            };
          };
          # the sshd jail, banning through the firewall (nixos-fw)
          fail2ban.enable = true;
          grafana = {
            enable = true;
            settings = {
              server.http_addr = "127.0.0.1";
              # the module insists on one; a test machine's
              security.secret_key = "selinux-test-only";
            };
          };
          cockpit.enable = true;
          frr.ospfd.enable = true;
          usbguard.enable = true;
        };
        # What services.flatpak installs, without the desktop portal it
        # insists on (a GTK closure, for a system helper started over D-Bus)
        environment.systemPackages = [
          pkgs.flatpak
          pkgs.openssl
        ];
        services.dbus.packages = [ pkgs.flatpak ];
        virtualisation.memorySize = lib.mkForce 2048;
      }
    );

  # Daemons whose directories have another name on NixOS than on Fedora, or are
  # made by another program there, each at work from the first, enforcing boot
  # on. tests/lab.py: service_checks.
  mkServices =
    name:
    mkLab name (
      {
        config,
        lib,
        pkgs,
        ...
      }:
      {
        security.selinux = {
          mode = "enforcing";
          ports = [
            {
              port = 6380;
              type = "redis_port_t";
            }
          ];
        };
        environment = {
          etc = {
            "openldap/root_password".text = "selinux-test-only";
            "ups-password".text = "selinux-test-only";
            "nut/dummy.dev".text = "ups.status: OL\nbattery.charge: 100\n";
          };
          systemPackages = [ pkgs.openldap ];
        };
        users.users.dora = {
          isNormalUser = true;
          initialPassword = "dora";
        };
        services = {
          postfix.enable = true;
          dovecot2 = {
            enable = true;
            enablePAM = true;
            settings = {
              dovecot_config_version = config.services.dovecot2.package.version;
              dovecot_storage_version = config.services.dovecot2.package.version;
              # (where NixOS' Postfix delivers to, and how)
              mail_driver = "maildir";
              mail_path = "/var/spool/mail/%{user}";
              protocols = [ "imap" ];
            };
          };
          # a server with a name, on a port of its own
          redis.servers.queue = {
            enable = true;
            port = 6380;
          };
          openldap = {
            enable = true;
            urlList = [ "ldap://" ];
            settings.children = {
              "cn=schema".includes = [ "${pkgs.openldap}/etc/schema/core.ldif" ];
              "olcDatabase={1}mdb".attrs = {
                objectClass = [
                  "olcDatabaseConfig"
                  "olcMdbConfig"
                ];
                olcDatabase = "{1}mdb";
                olcDbDirectory = "/var/lib/openldap/ldap";
                olcSuffix = "dc=example";
                olcRootDN = "cn=root,dc=example";
                olcRootPW.path = "/etc/openldap/root_password";
              };
            };
          };
          samba = {
            enable = true;
            nmbd.enable = true;
            winbindd.enable = true;
            # a printer that is a file: the helper reads the job, prints it and
            # deletes it (a line `printing` would come after `print command` in
            # smb.conf and reset it)
            settings.lab = {
              path = "/var/spool/samba";
              printable = "yes";
              "guest ok" = "yes";
              "print command" = "cat %s > /var/lib/samba/printed/job; rm %s";
            };
          };
          squid.enable = true;
          tor = {
            enable = true;
            client.enable = true;
          };
          nfs.server = {
            enable = true;
            exports = "/srv/export localhost(rw,fsid=0,no_subtree_check)";
          };
          vsftpd = {
            enable = true;
            localUsers = true;
          };
        };
        # As the NFS server stops, nfsdcld may log one line thousands of times (its
        # pipe is gone). The console could not keep up, and the machine died.
        systemd.services.nfsdcld.serviceConfig = {
          LogRateLimitIntervalSec = 10;
          LogRateLimitBurst = 50;
        };
        # a UPS that is a file
        power.ups = {
          enable = true;
          mode = "netserver";
          ups.dummy = {
            driver = "dummy-ups";
            port = "dummy.dev";
          };
          users.admin = {
            passwordFile = "/etc/ups-password";
            upsmon = "primary";
          };
          upsmon.monitor.dummy = {
            system = "dummy@localhost";
            user = "admin";
          };
        };
        systemd = {
          tmpfiles.rules = [
            "d /srv/export 0755 root root -"
            "d /var/spool/samba 1777 root root -"
            "d /var/lib/samba/printed 1777 root root -"
          ];
          # a unit with a root directory of its own, as Tor's
          services.boxed = {
            wantedBy = [ "multi-user.target" ];
            confinement.enable = true;
            serviceConfig.ExecStart = "${pkgs.coreutils}/bin/sleep infinity";
          };
        };
        virtualisation.memorySize = lib.mkForce 2560;
      }
    );

  # Services that need a file, a socket or a port where NixOS has it and Fedora
  # has not, or whose directory systemd hands to another user, each at work from
  # the first, enforcing boot on. tests/lab.py: service_path_checks.
  mkServicePaths =
    name:
    mkLab name (
      { lib, pkgs, ... }:
      let
        # an authority for Caddy's own ACME server
        ca = pkgs.runCommand "lab-ca" { nativeBuildInputs = [ pkgs.openssl ]; } ''
          mkdir $out
          openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 36500 \
            -subj "/CN=lab" -addext basicConstraints=critical,CA:TRUE,pathlen:1 \
            -keyout $out/ca.key -out $out/ca.crt
        '';
        # a configuration file for WireGuard, with a key and these lines
        tunnel =
          lines:
          pkgs.runCommand "tunnel.conf" { nativeBuildInputs = [ pkgs.wireguard-tools ]; } ''
            printf '%s\n' "[Interface]" "PrivateKey = $(wg genkey)" ${lib.escapeShellArgs lines} > $out
          '';
        site = pkgs.writeTextDir "t.php" ''
          <?php ini_set('display_errors', '1'); echo 'matches: ', preg_match('/^(a+)+b$/', 'aaab');
        '';
      in
      {
        security.selinux = {
          mode = "enforcing";
          pathAliases."/srv/data" = "/var/lib/samba";
        };
        security = {
          pki.certificateFiles = [ "${ca}/ca.crt" ];
          krb5 = {
            enable = true;
            settings = {
              libdefaults.default_realm = "LAB.TEST";
              realms."LAB.TEST" = {
                kdc = "kdc.test";
                admin_server = "kdc.test";
              };
            };
          };
        };
        # what services.graphical-desktop writes for a desktop, and a password
        environment.etc = {
          "X11/xorg.conf.d/00-keyboard.conf".text = ''
            Section "InputClass"
              Identifier "Keyboard catchall"
              MatchIsKeyboard "on"
              Option "XkbLayout" "es"
            EndSection
          '';
          "ddclient-password".text = "lab";
        };
        networking = {
          hosts."127.0.0.1" = [
            "ca.test"
            "web.test"
            "php.test"
            "munin.test"
            "ddns.test"
            "kdc.test"
          ];
          # (or resolv.conf names dnsmasq only)
          resolvconf.useLocalResolver = false;
          wg-quick.interfaces = {
            wg0.configFile = "${tunnel [
              "Address = 192.0.2.9/32"
              "SaveConfig = true"
            ]}";
            wg1 = {
              configFile = "${tunnel [
                "Address = 192.0.2.10/32"
                "DNS = 192.0.2.53, tunnel.test"
              ]}";
              autostart = false;
            };
            wg2 = {
              address = [ "192.0.2.11/32" ];
              dns = [ "192.0.2.54" ];
              privateKeyFile = "${pkgs.runCommand "key" { } "${pkgs.wireguard-tools}/bin/wg genkey > $out"}";
              autostart = false;
            };
          };
        };
        environment.systemPackages = [
          pkgs.dnsutils
          pkgs.netcat
          pkgs.socat
          pkgs.zabbix.agent
          pkgs.subversion
        ];
        services = {
          nginx.enable = lib.mkForce false;
          caddy = {
            enable = true;
            globalConfig = ''
              skip_install_trust
              pki {
                ca local {
                  root {
                    cert ${ca}/ca.crt
                    key ${ca}/ca.key
                  }
                }
              }
            '';
            virtualHosts = {
              "ca.test".extraConfig = ''
                tls internal
                acme_server
              '';
              "web.test".extraConfig = ''
                tls {
                  ca https://ca.test/acme/local/directory
                }
                respond hello
              '';
              "http://php.test".extraConfig = ''
                root * ${site}
                php_fastcgi unix//run/phpfpm/web.sock
              '';
              "http://munin.test".extraConfig = ''
                root * /var/www/munin
                file_server
              '';
              # a provider of dynamic DNS, for ddclient
              "http://ddns.test".extraConfig = ''
                respond /ip "192.0.2.5"
                respond /nic/update "good 192.0.2.5"
              '';
            };
          };
          phpfpm.pools.web = {
            user = "caddy";
            settings = {
              pm = "static";
              "pm.max_children" = 1;
              "listen.owner" = "caddy";
            };
          };
          # (openresolv looks for its pid file)
          avahi.enable = true;
          # (openresolv writes the servers for it to a file of its own)
          dnsmasq = {
            enable = true;
            settings.address = "/lab.test/192.0.2.7";
          };
          icecast = {
            enable = true;
            hostname = "localhost";
            admin.password = "selinux-test-only";
          };
          kea.dhcp4 = {
            enable = true;
            settings.interfaces-config.interfaces = [ ];
          };
          librespeed = {
            enable = true;
            # no network here
            downloadIPDB = false;
          };
          memcached.enable = true;
          munin-node = {
            enable = true;
            # (the test looks at some of the others)
            disabledPlugins = [
              "disk*"
              "if_*"
              "port_*"
              "threads"
            ];
          };
          squid.enable = true;
          opendkim = {
            enable = true;
            selector = "s";
            domains = "csl:x.test";
          };
          prosody = {
            enable = true;
            xmppComplianceSuite = false;
            virtualHosts.x = {
              enabled = true;
              domain = "x.test";
            };
          };
          tang = {
            enable = true;
            ipAddressAllow = [ "127.0.0.1" ];
          };
          zabbixAgent = {
            enable = true;
            server = "127.0.0.1";
          };
          kerberos_server = {
            enable = true;
            settings.realms."LAB.TEST".acl = [
              {
                principal = "*/admin";
                access = "all";
              }
            ];
          };
          postgrey.enable = true;
          svnserve.enable = true;
          chrony.enable = lib.mkForce false;
          openntpd = {
            enable = true;
            servers = [ ];
          };
          ddclient = {
            enable = true;
            usev4 = "webv4, webv4=http://ddns.test/ip";
            usev6 = "";
            server = "ddns.test";
            ssl = false;
            username = "lab";
            passwordFile = "/etc/ddclient-password";
            domains = [ "home.test" ];
          };
          munin-cron = {
            enable = true;
            hosts = ''
              [lab]
              address localhost
              use_node_name yes
            '';
            extraGlobalConfig = "graph_strategy cgi";
          };
          nagios = {
            enable = true;
            extraConfig.interval_length = "1";
            objectDefs =
              map (x: "${pkgs.nagios}/etc/objects/${x}.cfg") [
                "templates"
                "timeperiods"
                "commands"
                "contacts"
              ]
              ++ [
                (pkgs.writeText "lab.cfg" ''
                  define host {
                    use generic-host
                    host_name lab
                    address 127.0.0.1
                    contact_groups admins
                    max_check_attempts 1
                  }
                  define service {
                    use generic-service
                    host_name lab
                    service_description ping
                    check_command check_ping!500.0,20%!900.0,60%
                    contact_groups admins
                    max_check_attempts 1
                    check_interval 5
                    retry_interval 5
                  }
                '')
              ];
          };
          babeld = {
            enable = true;
            interfaces.dummy0 = { };
          };
          openiscsi = {
            enable = true;
            name = "iqn.2026-12.test:initiator";
            enableAutoLoginOut = true;
            discoverPortal = "127.0.0.1";
          };
        };
        hardware.sensor.hddtemp = {
          enable = true;
          drives = [ "/dev/sda" ];
        };
        boot.kernelModules = [
          "dummy"
          "iscsi_target_mod"
          "target_core_file"
        ];
        systemd = {
          # (without a database neither of its two starts)
          targets.kerberos-server.wantedBy = lib.mkForce [ ];
          tmpfiles.settings."10-lab"."/srv/data".d = {
            user = "alice";
            group = "users";
            mode = "0750";
          };
          services = {
            memcached.preStart = "test ! -e /run/slow || sleep 30";
            # (it looks for what it can watch when it starts)
            munin-node = {
              after = [ "squid.service" ];
              preStart = lib.mkBefore ''
                for _ in $(seq 60); do ${pkgs.netcat}/bin/nc -z localhost 3128 && break; sleep 1; done
              '';
            };
            # (started by the test)
            ddclient.wantedBy = lib.mkForce [ ];
            iscsi.wantedBy = lib.mkForce [ ];
            hddtemp.wantedBy = lib.mkForce [ ];
            "lab-incus@".serviceConfig = {
              ExecStart = "${pkgs.coreutils}/bin/echo hello";
              StandardOutput = "socket";
            };
          };
          # a socket where Incus has its own, which systemd makes
          sockets.lab-incus = {
            wantedBy = [ "sockets.target" ];
            socketConfig = {
              ListenStream = "/var/lib/incus/lab.socket";
              Accept = true;
              SocketGroup = "wheel";
              SocketMode = "0660";
            };
          };
        };
        virtualisation = {
          vswitch.enable = true;
          memorySize = lib.mkForce 2560;
          # a SATA disk, for hddtemp
          qemu.options = [
            "-drive if=none,id=sata,driver=null-co,size=64M"
            "-device ich9-ahci,id=ahci"
            "-device ide-hd,drive=sata,bus=ahci.0"
          ];
        };
      }
    );

  # Xfce on X11 with LightDM (Fedora's Xfce spin), autologin of alice: a
  # desktop whose display manager and session differ from GNOME's and Plasma's.
  mkXfce =
    mode:
    mkLab "fedora-xfce-${mode}" {
      imports = [ desktopCommon ];
      security.selinux.mode = mode;
      services = {
        xserver = {
          enable = true;
          displayManager.lightdm.enable = true;
          desktopManager.xfce.enable = true;
        };
        displayManager.defaultSession = "xfce";
      };
      # part of the Xfce spin, as of Fedora KDE (above)
      networking.networkmanager.enable = true;
    };
}
