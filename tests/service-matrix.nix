# Many nixpkgs service modules at once, with defaults wherever possible. Never
# booted: built only to run the build-time domain prediction
# (security.selinux.checks, tools/predict-domains.py) over all of them (check
# service-matrix). With checks.domains = "error", the default, the build fails
# when a service would silently run outside the domain upstream has for it.
{ lib, pkgs, ... }:
{
  services = {
    openssh.enable = true;
    nginx.enable = true;
    httpd = {
      enable = true;
      adminAddr = "root@localhost";
    };
    postgresql.enable = true;
    mysql = {
      enable = true;
      package = pkgs.mariadb;
    };
    redis.servers."".enable = true;
    memcached.enable = true;
    unbound.enable = true;
    bind.enable = true;
    dnsmasq.enable = true;
    kea.dhcp4.enable = true;
    chrony.enable = true;
    postfix.enable = true;
    dovecot2.enable = true;
    rspamd.enable = true;
    clamav.daemon.enable = true;
    clamav.updater.enable = true;
    squid.enable = true;
    haproxy = {
      enable = true;
      config = "defaults\n  mode http\n";
    };
    samba.enable = true;
    nfs.server.enable = true;
    rpcbind.enable = true;
    vsftpd.enable = true;
    openldap.enable = true;
    printing.enable = true;
    avahi.enable = true;
    fwupd.enable = true;
    smartd.enable = true;
    smartd.notifications.mail.enable = false;
    fail2ban.enable = true;
    prometheus.exporters.node.enable = true;
    grafana.enable = true;
    rsyslogd.enable = true;
    cron.enable = true;
    atftpd.enable = true;
    mosquitto.enable = true;
    rabbitmq.enable = true;
    tomcat.enable = true;
    keepalived.enable = true;
    tor.enable = true;
    privoxy.enable = true;
    usbguard.enable = true;
    lldpd.enable = true;
    irqbalance.enable = true;
    thermald.enable = pkgs.stdenv.hostPlatform.isx86; # x86 only
    upower.enable = true;
    power-profiles-daemon.enable = true;
    geoclue2.enable = true;
    colord.enable = true;
    accounts-daemon.enable = true;
    udisks2.enable = lib.mkForce true;
    pcscd.enable = true;
    saned.enable = true;
    gpm.enable = true;
    acpid.enable = true;
    sssd.enable = true;
    lvm.enable = true;
    netdata.enable = true;
    xrdp.enable = true;
    # confined by Fedora's per-package modules (policy.packageModules)
    cockpit.enable = true;
    flatpak.enable = true;
    frr.ospfd.enable = true;
  };
  services.atd.enable = true;
  services.logrotate.enable = true;
  hardware.bluetooth.enable = true;
  hardware.sane.enable = true;
  networking.networkmanager.enable = true;
  networking.useDHCP = lib.mkForce false;
  virtualisation = {
    libvirtd.enable = true;
    podman.enable = true;
    docker.enable = true;
  };
  security.tpm2 = {
    enable = true;
    abrmd.enable = true;
  };
  power.ups = {
    enable = true;
    mode = "standalone";
  };
}
