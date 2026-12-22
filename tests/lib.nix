# The VM tests (../flake.nix). The machine boots from an ext4 image that holds the
# whole system closure, as an installed system would: labels cannot be set on the
# 9p-shared store of ordinary NixOS tests.
{
  pkgs,
  nixpkgs,
  module,
}:
rec {
  # An ext4 root file system holding the whole system closure, built without
  # a VM. This is the "ordinary install" layout: /nix/store on the root fs,
  # nothing labelled yet (labels are applied by the system itself on first
  # boot, which is the thing under test).
  mkRootImage =
    toplevel:
    pkgs.callPackage "${nixpkgs}/nixos/lib/make-ext4-fs.nix" {
      storePaths = [ toplevel ];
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

  # The same on btrfs, as many install NixOS: / and /nix are subvolumes of one
  # file system, neither below the other (mkRelabelMounts).
  mkBtrfsRootImage =
    toplevel:
    pkgs.runCommand "btrfs-root.img"
      {
        nativeBuildInputs = [ pkgs.btrfs-progs ];
        closure = pkgs.closureInfo { rootPaths = [ toplevel ]; };
      }
      ''
        mkdir -p top/root/nix top/nix/store
        xargs -I % cp -a --reflink=auto % -t top/nix/store/ < $closure/store-paths
        cp $closure/registration top/root/nix-path-registration
        touch $out
        # As large as its files: the machine makes it as large as its disk, and
        # root the owner (lab-owner: mkfs.btrfs does not see fakeroot's).
        mkfs.btrfs -q -L nixos --rootdir top --subvol root --subvol nix --shrink $out
      '';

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

  mkLab = mkLabPart "";

  # PART: the parts of the enforcing test to run (tests/lab.py: checks), such
  # as "core" or "core boots"; "" for all.
  mkLabPart = mkLabScript (builtins.readFile ./lab.py);

  # tests/lab.py up to where it boots the machine and runs its suites: the
  # helpers, for a test that brings checks of its own (tests/flatnix)
  labHelpers =
    let
      parts = pkgs.lib.splitString "\nprepare_disk()\nboot()\n" (builtins.readFile ./lab.py);
    in
    assert pkgs.lib.assertMsg (
      pkgs.lib.length parts == 2
    ) "tests/lab.py no longer boots where its helpers end";
    pkgs.lib.head parts;

  # The machine of mkLab with another test script than lab.py
  mkLabScript =
    script: part: name: extraConfig:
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
              "${nodes.machine.system.build.image}/${nodes.machine.image.filePath}"
            else if nodes.machine.fileSystems."/".fsType == "btrfs" then
              mkBtrfsRootImage nodes.machine.system.build.toplevel
            else
              mkRootImage nodes.machine.system.build.toplevel;
        in
        ''
          ROOT_IMAGE = "${image}"
          PART = "${part}"
          NEW_PATH_TYPE = "${if store.trust == "system" then "nix_store_t" else "bin_t"}"
          STORE_TYPE = "bin_t"
          KNOWN_DENIALS = "${../tools/known-denials.txt}"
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
          ${script}
        '';
    };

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
  nixosEnter = pkgs.testers.runNixOSTest {
    name = "selinux-nixos-enter";
    globalTimeout = 7200;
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
        subprocess.run(["${pkgs.qemu_test}/bin/qemu-img", "create", "-f", "qcow2", "-b",
                        "${mkRootImage nodes.machine.system.build.toplevel}", "-F", "raw", disk, "10G"], check=True)
        machine.start()
        machine.wait_for_unit("multi-user.target", timeout=3600)

        # every check is run, and all that fail are reported at the end
        problems = []

        def check(ok, msg):
            if not ok:
                print("PROBLEM", msg)
                problems.append(msg)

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
            # as if it had been relabelled, long ago
            " && mkdir -p /mnt/var/lib/selinux && touch /mnt/var/lib/selinux/.relabelled"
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
        # files a repair from outside writes may have no label
        check("relabelled when this one boots" in out, out)
        status, _ = machine.execute("test ! -e /mnt/var/lib/selinux/.relabelled")
        check(status == 0, "the entered system will not relabel at its next boot")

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
        check("relabelled when this one boots" not in out, out)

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
      out = machine.succeed("journalctl -b -o cat -u first-switch")
      assert "SELinux: installed, but not active before you reboot" in out, out
      # a new terminal says so as expected, not as a warning
      out = machine.succeed("script -qec 'bash -ic true' /dev/null")
      assert "SELinux is configured and starts with the next boot: reboot to activate it" in out, out
      assert "WARNING" not in out, out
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
        # /etc as an overlay whose upper directory is on the tmpfs root
        specialisation.overlay.configuration = {
          system.etc.overlay.enable = true;
          services.userborn.enable = true;
          # the order in which D-Bus did not start: the file below the mount on
          # /etc/machine-id comes to light after the labelling
          systemd.services.systemd-machine-id-commit.serviceConfig.ExecStartPre =
            "${pkgs.coreutils}/bin/sleep 15";
        };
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
  # has to reach: / and /nix, subvolumes of one btrfs; /srv (btrfs, mounted in the initrd) with nested subvolumes
  # that are not mount points, one of them read-only; /home (ext4) and /data
  # (btrfs, a nested subvolume in it) mounted only after the initrd, as a
  # /home partition usually is. alice logs in with the key in her home.
  # On an older kernel than NixOS' default, which loads no policy newer than
  # version 33. tests/lab.py: relabel_mounts_checks.
  relabelMountsImages =
    pkgs.runCommand "relabel-mounts-images"
      {
        nativeBuildInputs = [
          pkgs.btrfs-progs
          pkgs.e2fsprogs
        ];
      }
      ''
        mkdir -p $out srv/plain srv/sub/deeper srv/machines srv/snap data/dir data/vol home/alice/.ssh
        for f in srv/plain srv/sub srv/sub/deeper srv/machines srv/snap data/dir data/vol; do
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
        # (on aarch64 the module builds the kernel itself)
        boot.kernelPackages = lib.mkIf pkgs.stdenv.hostPlatform.isx86_64 pkgs.linuxPackages_6_12;
        # What a root and a /home wiped before every boot look like (impermanence
        # on btrfs or ZFS): their directory has no label. Possible only before the
        # policy is loaded.
        boot.initrd.systemd = {
          extraBin.setfattr = "${pkgs.attr}/bin/setfattr";
          # once: whoever built the image owns what is in it (mkBtrfsRootImage),
          # / too, below which systemd-tmpfiles then makes nothing
          services.lab-owner = {
            unitConfig.DefaultDependencies = false;
            requires = [ "dev-disk-by\\x2dlabel-nixos.device" ];
            after = [ "dev-disk-by\\x2dlabel-nixos.device" ];
            before = [ "sysroot.mount" ];
            requiredBy = [ "sysroot.mount" ];
            serviceConfig.Type = "oneshot";
            script = ''
              mkdir -p /run/lab-top
              mount -t btrfs -o subvol=/ /dev/disk/by-label/nixos /run/lab-top
              if [ "$(stat -c %u /run/lab-top/root)" != 0 ]; then
                chown -hR 0:0 /run/lab-top/nix /run/lab-top/root
              fi
              umount /run/lab-top
            '';
          };
          services.lab-wipe = {
            unitConfig = {
              DefaultDependencies = false;
              ConditionPathExists = "/sysroot/root/lab-wipe";
            };
            after = [ "initrd-fs.target" ];
            before = [ "initrd-nixos-activation.service" ];
            requiredBy = [ "initrd-nixos-activation.service" ];
            serviceConfig.Type = "oneshot";
            script = ''
              rm /sysroot/root/lab-wipe
              mkdir -p /run/lab-home
              mount /dev/disk/by-label/home /run/lab-home
              setfattr -x security.selinux /sysroot
              setfattr -x security.selinux /run/lab-home
              umount /run/lab-home
            '';
          };
        };
        users.users.alice.uid = 1000;
        # (by label: the order of the disks does not matter)
        virtualisation.emptyDiskImages = [
          256
          256
          64
        ];
        virtualisation.fileSystems = {
          "/" = lib.mkForce {
            device = "/dev/disk/by-label/nixos";
            fsType = "btrfs";
            options = [ "subvol=root" ];
            autoResize = true;
          };
          "/nix" = {
            device = "/dev/disk/by-label/nixos";
            fsType = "btrfs";
            options = [ "subvol=nix" ];
            neededForBoot = true;
          };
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
        };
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
      {
        imports = [
          extraConfig
          persistentLayout
        ];
        security.selinux = {
          mode = "enforcing";
          # What `semanage permissive -a tftpd_t` records on Fedora; a domain
          # nothing here runs in. (Port 2222 of services.openssh.ports, which
          # sshd_t may bind only with its label, gets that by itself.)
          permissiveDomains = [ "tftpd_t" ];
          # an application behind nginx (/app below)
          ports = [
            {
              port = 8096;
              type = "http_port_t";
            }
          ];
        };
        # A hook the Nix daemon runs itself after each build: like the build
        # hook it is not a build (nixBuildDomain), it records its domain.
        nix.settings.post-build-hook = pkgs.writeShellScript "post-build-hook" ''
          tr -d '\0' < /proc/self/attr/current > /run/post-build-hook.context
        '';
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
        services = {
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
                # (a regular expression: no JIT, no execmem)
                acl old path_reg ^/old/[0-9]+
                http-request deny if old
                default_backend nginx
              backend nginx
                server local 127.0.0.1:80
            '';
          };
          # PHP behind nginx: its regular expressions without PCRE's JIT too
          # (httpd_t has no execmem), whatever else phpOptions has
          phpfpm = {
            phpOptions."date.timezone" = "UTC";
            pools.lab = {
              user = "nginx";
              settings = {
                "listen.owner" = "nginx";
                pm = "static";
                "pm.max_children" = 1;
              };
            };
          };
          nginx.virtualHosts.localhost.locations = {
            "= /php".extraConfig = ''
              include ${config.services.nginx.package}/conf/fastcgi_params;
              fastcgi_param SCRIPT_FILENAME ${pkgs.writeText "lab.php" ''
                <?php echo preg_replace('/x+/', 'hello from php', 'xxx');
              ''};
              fastcgi_pass unix:${config.services.phpfpm.pools.lab.socket};
            '';
            # to a port with the web's label, and to one without
            "= /app".proxyPass = "http://127.0.0.1:8096/";
            "= /other".proxyPass = "http://127.0.0.1:8097/";
          };
          nginx.virtualHosts.app = {
            listen = [
              {
                addr = "127.0.0.1";
                port = 8096;
              }
            ];
            locations."/".return = "200 'hello from the application'";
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
        };
        environment = {
          # What builds are run with in the confined-build subtest: a C
          # compiler, make and coreutils.
          etc."selinux-lab-cc".text = ''
            cc=${pkgs.stdenv.cc}
            make=${pkgs.gnumake}
            coreutils=${pkgs.coreutils}
          '';
          # nix run by a service as root, evaluating builtins.exec of a program
          # that prints nix's domain and its own (the same subtest).
          etc."selinux-lab-nix-client.nix".text =
            let
              context = pkgs.writeShellScript "selinux-lab-context" ''
                printf '"%s %s"' \
                  "$(${pkgs.coreutils}/bin/tr -d '\0' < /proc/$PPID/attr/current | ${pkgs.coreutils}/bin/cut -d: -f3)" \
                  "$(${pkgs.coreutils}/bin/tr -d '\0' < /proc/self/attr/current | ${pkgs.coreutils}/bin/cut -d: -f3)"
              '';
            in
            ''builtins.exec [ "${context}" ]'';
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
            # Never started: in chronyd_t here, without a domain of its own in
            # gen2, as when a package update moves a program (tests/lab.py: the
            # switch says so).
            loses-domain.serviceConfig = {
              Type = "oneshot";
              ExecStart = lib.mkDefault "${pkgs.chrony}/bin/chronyd --version";
            };
            gains-domain.serviceConfig = {
              Type = "oneshot";
              ExecStart = lib.mkDefault "${pkgs.hello}/bin/hello";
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
                # no /usr/bin
                environment.usrbinenv = null;
                systemd.services.loses-domain.serviceConfig.ExecStart = "${pkgs.hello}/bin/hello";
                systemd.services.gains-domain.serviceConfig.ExecStart = "${pkgs.chrony}/bin/chronyd --version";
                environment.systemPackages = [ pkgs.hello ];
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

  # A mutable overlay: the core of the enforcing test on it, then a switch and
  # a reboot (tests/lab.py: etc_overlay_checks). /persist-root (persistentLayout), a bind mount of /,
  # does not share mounts with / here: it would get an /etc overlay of its
  # own, and keep it after a switch, which replaces the overlay at /etc only;
  # two overlays on one upper directory, which overlayfs leaves undefined.
  mkEtcOverlay =
    name:
    mkEnforcingPart "core" name (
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
    { lib, pkgs, ... }:
    {
      imports = [ desktopCommon ];
      security.selinux.mode = mode;
      # Wi-Fi under NetworkManager is this unit; qemu-vm.nix turns it off
      networking.wireless.enable = lib.mkOverride 0 true;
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
    security.selinux.logins.alice = "staff_u";
    # her ~/.nix-profile and Home Manager's activation (tests/lab.py) need the
    # Nix daemon, which refuses confined logins by default
    security.selinux.nixForConfinedLogins = true;
    # a mapped login's per-user file contexts need a static uid
    users.users.alice.uid = 1000;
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
        security.selinux.mode = "enforcing";
        virtualisation = {
          podman.enable = true;
          docker.enable = true;
          libvirtd = {
            enable = true;
            # the host's architecture only, as a guest without KVM needs
            qemu.package = pkgs.qemu_test;
            qemu.swtpm.enable = true;
          };
          memorySize = lib.mkForce 2560;
        };
        # a NixOS container with services that Fedora confines on a host
        containers.web = {
          # (the test starts it; a minute is not enough without KVM)
          autoStart = false;
          timeoutStartSec = "20min";
          config = {
            services.postgresql.enable = true;
            services.openssh = {
              enable = true;
              ports = [ 2022 ];
            };
            system.stateVersion = lib.trivial.release;
          };
        };
        environment.etc."containers-probe.tar".source = pkgs.dockerTools.buildImage {
          name = "probe";
          tag = "latest";
          copyToRoot = [ pkgs.busybox ];
          config.Cmd = [ "/bin/sh" ];
        };
      }
    );

  # The services Fedora confines with a policy module of the package's own
  # (policy.packageModules; MariaDB is in mkEnforcing),
  # each doing what it is there for. tests/lab.py: package_module_checks.
  mkPackageModules =
    name:
    mkLab name (
      { lib, pkgs, ... }:
      {
        security.selinux.mode = "enforcing";
        services = {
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
        environment.systemPackages = [ pkgs.flatpak ];
        services.dbus.packages = [ pkgs.flatpak ];
        systemd.packages = [ pkgs.flatpak ];
        virtualisation.memorySize = lib.mkForce 2048;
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
