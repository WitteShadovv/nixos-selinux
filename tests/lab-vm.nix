# VM settings for the experiments. The important part: the VM gets its *own*
# ext4 root with /nix/store on it (prepared by flake.nix), instead of the usual
# 9p mount of the host store, because labels have to be written to the store.
{ lib, pkgs, ... }:
{
  security = {
    selinux.enable = true;
    selinux.logins = {
      bob = "user_u";
      carol = "staff_u";
    };

    # Complete denial logs: audit=1 makes the kernel hold early records until
    # auditd is up instead of pushing them through rate-limited printk.
    audit.enable = true;
    # Room for the bursts of a boot or a relabel: no record lost (the tests
    # check `auditctl -s`). The option sets both the kernel parameter and the
    # limit the audit rules set later; a kernel parameter alone was overridden
    # by the rules' default of 1024, and records were lost.
    audit.backlogLimit = 65536;
    auditd.enable = true;
    # No rotation: the tests read one file, and a live switch to a system
    # without SELinux alone logs several MB.
    auditd.settings.max_log_file = 200;
  };

  virtualisation = {
    mountHostNixStore = false;
    useNixStoreImage = false;
    diskSize = 10240;
    memorySize = 1536;
    cores = 2;
    fileSystems."/".autoResize = true;
    # Read-only view of the host store, to hand new builds (policies, tools) to a
    # running VM without rebuilding its disk image.
    sharedDirectories.hoststore = {
      source = "/nix/store";
      target = "/host-store";
    };
  };

  # make-ext4-fs.nix leaves the closure's registration here.
  boot.postBootCommands = ''
    if [ -f /nix-path-registration ]; then
      ${pkgs.nix}/bin/nix-store --load-db < /nix-path-registration && rm /nix-path-registration
    fi
  '';

  environment.systemPackages = [
    pkgs.audit
    pkgs.attr
    pkgs.file
  ];

  # No KVM on the research machine; everything is slow.
  systemd.settings.Manager.DefaultTimeoutStartSec = lib.mkForce "15min";
}
