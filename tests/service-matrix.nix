# Many nixpkgs service modules at once, with defaults wherever possible. Never
# booted: built only to run the build-time domain prediction
# (security.selinux.checks, tools/predict-domains.py) over all of them (check
# service-matrix). With checks.domains = "error", the default, the build fails
# when a service would silently run outside the domain upstream has for it. The
# check service-access asks the policy about their directories. Not here: what
# needs several hundred MB for itself (collectd, CouchDB, Incus, Kubernetes).
{ lib, pkgs, ... }:
let
  # a file where a module wants one for a secret
  secret = "/var/lib/secrets/secret";
in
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
    power-profiles-daemon.enable = lib.mkForce true; # (tuned turns it off)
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
    atd.enable = true;
    logrotate.enable = true;
    # audio, video, hardware
    icecast = {
      enable = true;
      hostname = "localhost";
      admin.password = "x";
    };
    mpd.enable = true;
    brltty.enable = true;
    lirc = {
      enable = true;
      options = "";
      configs = [ "" ];
    };
    hardware.bolt.enable = true;
    switcherooControl.enable = true;
    fprintd.enable = true;
    tuned.enable = true;
    tlp.enable = true;
    usbmuxd.enable = true;
    spice-vdagentd.enable = true;
    qemuGuest.enable = true;
    kmscon.enable = true;
    blueman.enable = true;
    haveged.enable = true;
    tcsd.enable = true;
    rshim.enable = true;
    mptcpd.enable = true;
    # storage
    stratis.enable = pkgs.stdenv.hostPlatform.isx86; # x86 only
    snapper.configs.home.SUBVOLUME = "/home";
    openiscsi = {
      enable = true;
      name = "iqn.2026-12.test:matrix";
    };
    drbd.enable = true;
    glusterfs.enable = true;
    cachefilesd.enable = true;
    davfs2.enable = true;
    rsyncd.enable = true;
    autofs = {
      enable = true;
      autoMaster = "";
    };
    locate.enable = true;
    # backup
    bacula-fd = {
      enable = true;
      name = "x-fd";
      director.x-dir.password = "x";
    };
    bacula-sd = {
      enable = true;
      name = "x-sd";
      device.x = {
        archiveDevice = "/var/lib/bacula-storage";
        mediaType = "File";
      };
      director.x-dir.password = "x";
    };
    bacula-dir = {
      enable = true;
      name = "x-dir";
      password = "x";
    };
    # clusters
    corosync = {
      enable = true;
      clusterName = "x";
      nodelist = [
        {
          nodeid = 1;
          name = "a";
          ring_addrs = [ "192.0.2.1" ];
        }
      ];
    };
    pacemaker.enable = true;
    # mail
    exim.enable = true;
    opendkim = {
      enable = true;
      selector = "s";
      domains = "csl:x.test";
    };
    opensmtpd = {
      enable = true;
      serverConfiguration = "listen on lo";
      setSendmail = false;
    };
    postgrey.enable = true;
    spamassassin.enable = true;
    cyrus-imap.enable = true;
    mailman = {
      enable = true;
      siteOwner = "postmaster@x.test";
      webHosts = [ "x.test" ];
      serve.enable = true;
    };
    # logs and monitoring
    syslog-ng.enable = true;
    ulogd.enable = true;
    apcupsd.enable = true;
    incron = {
      enable = true;
      systab = "/var/lib/x IN_CLOSE_WRITE ${pkgs.coreutils}/bin/true";
    };
    munin-node.enable = true;
    munin-cron = {
      enable = true;
      hosts = ''
        [x]
        address localhost
      '';
    };
    nagios = {
      enable = true;
      objectDefs = [ ];
      validateConfig = false; # (it wants a host)
      plugins = [ pkgs.monitoring-plugins ];
    };
    snmpd = {
      enable = true;
      configText = "rocommunity x";
    };
    vnstat.enable = true;
    sysstat.enable = true;
    smokeping = {
      enable = true;
      hostName = "x.test";
    };
    zabbixAgent = {
      enable = true;
      server = "127.0.0.1";
    };
    zabbixServer.enable = true;
    zabbixProxy = {
      enable = true;
      server = "127.0.0.1";
    };
    watchdogd.enable = true;
    # name servers, routing, VPN
    nsd = {
      enable = true;
      zones."x.test.".data = ''
        @ 60 SOA x.test. x.test. 1 2 3 4 5
        @ 60 NS x.test.
        @ 60 A 192.0.2.1
      '';
    };
    powerdns.enable = true;
    babeld = {
      enable = true;
      interfaces.eth0 = { };
    };
    radvd = {
      enable = true;
      config = "interface eth0 { };";
    };
    ntp.enable = true;
    openntpd.enable = true;
    hostapd = {
      enable = true;
      radios.wlan0.networks.wlan0 = {
        ssid = "x";
        authentication.mode = "none";
      };
    };
    freeradius.enable = true;
    iodine.server = {
      enable = true;
      ip = "192.0.2.1/24";
      domain = "t.x.test";
    };
    iodine.clients.x = {
      server = "t.x.test";
      relay = "192.0.2.1";
      passwordFile = secret;
    };
    libreswan.enable = true;
    strongswan.enable = true;
    strongswan-swanctl.enable = true;
    openvpn.servers.x.config = "dev tun";
    pppd = {
      enable = true;
      peers.x.config = "";
    };
    pptpd.enable = true;
    xl2tpd.enable = true;
    shorewall = {
      enable = true;
      configs = { };
    };
    # other network services
    caddy.enable = true;
    lighttpd.enable = true;
    phpfpm.pools.x = {
      user = "nobody";
      settings = {
        pm = "static";
        "pm.max_children" = 1;
      };
    };
    vinyl-cache = {
      enable = true;
      config = "vcl 4.1; backend default none;";
    };
    sslh.enable = true;
    stunnel = {
      enable = true;
      clients.x = {
        accept = "127.0.0.1:1234";
        connect = "x.test:443";
      };
    };
    tang = {
      enable = true;
      ipAddressAllow = [ "127.0.0.1" ];
    };
    asterisk.enable = true;
    bitlbee.enable = true;
    prosody = {
      enable = true;
      xmppComplianceSuite = false;
    };
    ddclient.enable = true;
    dictd = {
      enable = true;
      DBs = [ ]; # (the default ones are large)
    };
    gdomap.enable = true;
    gitDaemon = {
      enable = true;
      basePath = "/srv/git";
    };
    svnserve.enable = true;
    kismet.enable = true;
    minidlna.enable = true;
    tftpd.enable = true;
    xinetd = {
      enable = true;
      services = [
        {
          name = "echo";
          server = "${pkgs.coreutils}/bin/cat";
        }
      ];
    };
    conman.enable = true;
    gpsd.enable = true;
    # logins and time
    fcron.enable = true;
    sshguard.enable = pkgs.stdenv.hostPlatform.isx86; # its own test fails on ARM
    saslauthd.enable = true;
    kerberos_server = {
      enable = true;
      settings.realms."X.TEST" = { };
    };
    realmd.enable = true;
    cloud-init.enable = true;
    greetd = {
      enable = true;
      settings.default_session.command = "${pkgs.greetd}/bin/agreety --cmd bash";
    };
    redis.servers.x = {
      enable = true;
      port = 6380;
    };
    resolved.enable = true;
    homed.enable = true;
    userdbd.enable = true;
    journald = {
      upload = {
        enable = true;
        settings.Upload.URL = "http://x.test";
      };
      remote = {
        enable = true;
        listen = "http";
      };
      gateway.enable = true;
    };
    firewalld.enable = true;
    # (a desktop has it for its users, with 700 MB of voices)
    speechd.enable = false;
  };
  virtualisation = {
    libvirtd.enable = true;
    podman.enable = true;
    docker.enable = true;
    containerd.enable = true;
    cri-o.enable = true;
    lxc.enable = true;
    vswitch.enable = true;
    vmware.guest.enable = true;
    hypervGuest.enable = true;
  };
  security = {
    rtkit.enable = true;
    tpm2 = {
      enable = true;
      abrmd.enable = true;
    };
  };
  power.ups = {
    enable = true;
    mode = "standalone";
  };
  networking = {
    networkmanager.enable = true;
    useDHCP = lib.mkForce false;
    modemmanager.enable = true;
    wireless = {
      enable = lib.mkForce true;
      allowAuxiliaryImperativeNetworks = true;
    };
    dhcpcd.enable = true;
    useNetworkd = lib.mkForce false;
    wg-quick.interfaces.wg0 = {
      address = [ "192.0.2.2/24" ];
      privateKeyFile = secret;
    };
    openconnect.interfaces.x = {
      protocol = "anyconnect";
      gateway = "x.test";
      passwordFile = secret;
    };
  };
  programs = {
    oddjobd.enable = true;
    mtr.enable = true;
    traceroute.enable = true;
    tcpdump.enable = true;
  };
  hardware = {
    bluetooth.enable = true;
    sane.enable = true;
    mcelog.enable = pkgs.stdenv.hostPlatform.isx86; # x86 only
    rasdaemon.enable = true;
    alsa.enablePersistence = true;
    # (Mesa is large and no service here needs it)
    graphics.enable = lib.mkForce false;
    sensor = {
      hddtemp = {
        enable = true;
        drives = [ "/dev/sda" ];
      };
      iio.enable = true;
    };
  };
  # what two of them set differently
  users.users.ntp = {
    home = lib.mkForce "/var/lib/ntp";
    description = lib.mkForce "NTP";
  };
  boot = {
    swraid.enable = true;
    kernel.sysctl."net.ipv4.conf.all.rp_filter" = lib.mkForce 0;
  };
  systemd = {
    network.enable = true;
    oomd.enable = true;
    services.systemd-timedated.environment.SYSTEMD_TIMEDATED_NTP_SERVICES = lib.mkForce "";
  };
}
