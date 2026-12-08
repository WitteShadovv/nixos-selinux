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
    auditd.enable = true;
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
  boot.kernelParams = [ "audit_backlog_limit=65536" ];

  environment.systemPackages = [
    pkgs.audit
    pkgs.attr
    pkgs.file
  ];

  # No KVM on the research machine; everything is slow.
  systemd.settings.Manager.DefaultTimeoutStartSec = lib.mkForce "15min";
}
