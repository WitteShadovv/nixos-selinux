# A server: nginx as a reverse proxy in front of an application, and
# PostgreSQL. Both run confined (httpd_t, postgresql_t), as on Fedora.
#
# Use: copy it next to your flake.nix (`git add` it in a git repository) and
# add `./server.nix` to `modules`, next to
# `nixos-selinux.nixosModules.default`. With the template's selinux.nix,
# `enable` and `mode` are set there too: when you enforce, delete `mode` in
# both. The application itself is yours. Here it listens on 127.0.0.1:3000.
#
# On a remote machine, boot permissive once before you enforce (see
# desktop-permissive.nix) and log in over ssh once. `sudo selinux-why` must then
# show no line that starts with "relabel:", and no denial or SELinux error for
# sshd or your login. A broken sshd locks you out: have a console (KVM, the provider's web console) or a rescue system
# for the first reboots, as the boot menu is out of reach over ssh.
{
  services = {
    openssh.enable = true;
    nginx = {
      enable = true;
      # your domain in place of example.org
      virtualHosts."example.org".locations."/".proxyPass = "http://127.0.0.1:3000";
    };
    postgresql.enable = true;
  };
  networking.firewall.allowedTCPPorts = [ 80 ];

  security.selinux = {
    enable = true;
    # Until you have checked it as above: log, block nothing. Then delete it.
    mode = "permissive";

    # nginx (httpd_t) may not connect to other programs' ports by default.
    # Port 3000 is labelled ntop_port_t in Fedora's policy, so without this,
    # once enforcing, the proxy answers 502 and the audit log shows
    #   denied { name_connect } ... scontext=...:httpd_t ... tclass=tcp_socket
    #
    # What it costs: nginx may then connect to any TCP port, PostgreSQL's
    # 5432 and every other local service included. If nginx is taken over,
    # the attacker can reach all of them.
    booleans.httpd_can_network_connect = true;

    # Narrower, if you can choose: give the application's port the type of a
    # web port, and allow only connections to web ports. Replace the line
    # above with:
    #   ports = [ { port = 3000; type = "http_port_t"; } ];
    #   booleans.httpd_can_network_relay = true;
    # httpd_can_network_relay lets nginx connect to web and proxy ports
    # (http_port_t, http_cache_port_t, squid, memcache, ftp, gopher) and to
    # the ephemeral range 32768-60999, but not to PostgreSQL (that takes
    # httpd_can_network_connect_db) or most other services.
    # `seinfo --portcon 3000` shows the label a port has.

    # Data in another place gets a generic label PostgreSQL may not use. If
    # you move it, tell the module which known path it stands for:
    #   services.postgresql.dataDir = "/data/pg";   (outside this block)
    #   pathAliases."/data/pg" = "/var/lib/postgresql";
    # Files that exist already keep their old label until
    # `sudo restorecon -R /data/pg`. The VM tests cover the default paths.
  };

  # Check after a boot:
  #   ps -eZ | grep -E 'nginx|postgres'     # httpd_t, postgresql_t
  #   sudo selinux-why --service nginx      # what httpd_t may do, and how to widen it
}
