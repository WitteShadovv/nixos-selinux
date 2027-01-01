# Volumes of virtualisation.oci-containers.
{
  lib,
  pkgs,
  system,
  minimal,
}:
# an oci-containers volume of a host directory without :z or :Z
# is named, also one the module has an alias for (Redis' socket);
# one with :Z, below an alias of the user's, in /etc, in the store, a
# named volume, or in a container run with label=disable is not
assert
  let
    ociWarnings =
      extra:
      let
        with' = (minimal system).extendModules {
          modules = [
            {
              security.selinux.pathAliases."/srv/app" = "/srv/containers";
              services.redis.servers.app.enable = true;
              virtualisation.oci-containers.containers = {
                app = {
                  image = "app";
                  volumes = [
                    "/var/lib/app:/data"
                    "/run/redis-app:/run/redis-app"
                    "/var/lib/ok:/ok:ro,Z"
                    "/srv/app/x:/x"
                    "/etc/localtime:/etc/localtime:ro"
                    "${pkgs.hello}:/hello:ro"
                    "named:/named"
                  ];
                };
              }
              // extra;
            }
          ];
        };
      in
      lib.filter (lib.hasInfix "oci-containers volumes") with'.config.warnings;
    one = ociWarnings { };
  in
  lib.length one == 1
  && lib.hasInfix "app: /var/lib/app:/data; app: /run/redis-app:/run/redis-app." (lib.head one)
  && !lib.any (lib.hasInfix "/var/lib/ok") one
  && !lib.any (lib.hasInfix "/srv/app/x") one
  && !lib.any (lib.hasInfix "localtime") one
  && !lib.any (lib.hasInfix "named:") one
  &&
    ociWarnings {
      sock = {
        image = "sock";
        volumes = [ "/run/docker.sock:/run/docker.sock" ];
        extraOptions = [ "--security-opt=label=disable" ];
      };
    } == one;
true
