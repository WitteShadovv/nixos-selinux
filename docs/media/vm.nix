# The VM that docs/media/capture.sh records the README's pictures in: the VM
# tests' system (tests/test-system.nix: sshd, nginx, chrony, cron, test users
# alice, bob and carol, host name selinux-test), enforcing, booted as a lab
# (tests/lab.py), with two additions: a small web server on port 8080, and an
# nginx location that forwards /app/ to it, as a reverse proxy does. Fedora's
# policy refuses nginx that connection until a boolean allows it. 8080 has a
# port type of web caches (http_cache_port_t), so the narrow boolean for
# proxies (httpd_can_network_relay) is enough.
# A specialisation, proxy, adds that boolean (scene 4 of docs/media/README.md).
# Built by capture.sh; not part of CI.
{ flake }:
let
  pkgs = flake.inputs.nixpkgs.legacyPackages.x86_64-linux;
  tests = import ../../tests/lib.nix {
    inherit pkgs;
    inherit (flake.inputs) nixpkgs;
    module = flake.nixosModules.default;
  };
in
(tests.mkLab "media" (
  { pkgs, ... }:
  {
    services.nginx.virtualHosts.localhost.locations."/app/".proxyPass = "http://127.0.0.1:8080/";
    # the application behind the proxy: busybox's web server, unconfined
    # (Fedora has no domain for it)
    systemd.services.app = {
      wantedBy = [ "multi-user.target" ];
      script = ''
        mkdir -p /run/app && echo 'hello from the app' > /run/app/index.html
        exec ${pkgs.busybox}/bin/busybox httpd -f -p 127.0.0.1:8080 -h /run/app
      '';
    };
    # The fix of scene 4, built ahead: the same system plus the one line that
    # selinux-why prints. capture.sh switches to it, as `nixos-rebuild switch`
    # would to a configuration with that line (the VM has no configuration to
    # rebuild from). render.py shows the line from here.
    specialisation.proxy.configuration = {
      security.selinux.booleans.httpd_can_network_relay = true;
    };
  }
)).driver
