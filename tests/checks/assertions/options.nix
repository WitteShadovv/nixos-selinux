# Options of this module: values it refuses, those that are gone, ports and aliases.
{
  lib,
  system,
  minimal,
  fails,
  trips,
}:
assert fails { security.apparmor.enable = true; };
# Options of 0.1.0 that are gone: a configuration that still sets one
# stops with a message that names it and says what to do, also with
# the value that was the default.
assert
  let
    gone =
      option: hint: value:
      let
        extra.security.selinux = lib.setAttrByPath (lib.splitString "." option) value;
        says =
          a:
          !a.assertion
          && lib.hasInfix "`security.selinux.${option}'" a.message
          && lib.hasInfix hint a.message;
      in
      lib.assertMsg
        (
          lib.any says ((minimal system).extendModules { modules = [ extra ]; }).config.assertions
          && fails extra
        )
        "security.selinux.${option} = ${lib.generators.toPretty { multiline = false; } value}: no message";
  in
  lib.all (gone "policy.flavor" "always Fedora's") [
    "fedora"
    "refpolicy"
  ]
  && lib.all (gone "type" "always \"targeted\"") [
    "targeted"
    "mls"
  ]
  && lib.all (gone "relabelBeforeStart" "bin/restorecon -R <path>") [
    { }
    { postfix = [ "/var/lib/postfix" ]; }
  ]
  && lib.all (gone "store.labeling" "as with \"uniform\"") [
    "uniform"
    "faithful"
  ]
  && gone "store.defaultType" "always bin_t" "bin_t"
  && gone "store.extraFunctionalTypes" "always keep their types" [ "modules_object_t" ]
  && lib.all (gone "store.allowSuidMount" "always mounted without nosuid") [
    true
    false
  ];
# Port entries libsemanage would refuse only when it links the
# policy, without naming the option: beyond 65535, a range written
# backwards, and entries that overlap within a protocol (with the
# same type too). A leading zero is a decimal number.
assert
  let
    ports = map (port: {
      inherit port;
      type = "ssh_port_t";
    });
    other = port: {
      inherit port;
      type = "http_port_t";
    };
    overlap = entries: trips "these entries overlap: " { security.selinux.ports = entries; };
  in
  fails { security.selinux.ports = ports [ "70000-70001" ]; }
  && fails { security.selinux.ports = ports [ "900-800" ]; }
  && fails { security.selinux.ports = ports [ "-80" ]; }
  && !(fails { security.selinux.ports = ports [ "0800-0900" ]; })
  && overlap (ports [ 2222 ] ++ [ (other 2222) ])
  && overlap (ports [ "2200-2299" ] ++ [ (other "2250-2350") ])
  && overlap (ports [ "2200-2299" ] ++ [ (other 2222) ])
  && overlap (ports [
    2222
    "2222-2222"
  ])
  # the message names them, and not the third
  && trips "overlap: tcp 2222 (ssh_port_t), tcp 2200-2299 (http_port_t)." {
    security.selinux.ports =
      ports [
        2222
        2300
      ]
      ++ [ (other "2200-2299") ];
  }
  # what two modules both say, another protocol, a neighbour
  && !(overlap (
    ports [
      2222
      2222
      "2223-2230"
    ]
    ++ [ (other 2222 // { protocol = "udp"; }) ]
  ));
# pathAliases and fileAliases: file_contexts.subs holds absolute
# paths without spaces, and libselinux matches a path that ends
# in "/" nothing below it: the slash goes.
assert
  let
    aliasesFail = name: fails { security.selinux.${name}."/srv/www" = "var/www"; };
    # (file_contexts.subs is written by the policy's build)
    subs =
      aliases: line:
      lib.hasInfix "${line}\n"
        ((minimal system).extendModules { modules = [ { security.selinux.pathAliases = aliases; } ]; })
        .config.security.selinux.policy.package.buildCommand;
  in
  aliasesFail "pathAliases"
  && aliasesFail "fileAliases"
  && fails { security.selinux.pathAliases."srv/www" = "/var/www"; }
  && fails { security.selinux.pathAliases."/srv/my www" = "/var/www"; }
  && fails { security.selinux.pathAliases."/srv/www" = "/var/my www"; }
  && fails { security.selinux.pathAliases."/" = "/var/www"; }
  && fails { security.selinux.pathAliases."//" = "/var/www"; }
  && subs { "/srv/www/" = "/var/www/"; } "/srv/www /var/www"
  && subs { "/persist/" = "/"; } "/persist /";
# The module's alias for a service's directory (here a Redis server's)
# gives way to one of the user's for the same path, in either option,
# with and without a slash at the end.
assert
  let
    state = name: "/var/lib/redis-${name}";
    subs =
      ((minimal system).extendModules {
        modules = [
          {
            services.redis.servers = lib.genAttrs [ "own" "p1" "p2" "f1" "f2" ] (_: {
              enable = true;
            });
            security.selinux = {
              pathAliases = {
                ${state "p1"} = "/srv/db";
                "${state "p2"}/" = "/srv/db";
              };
              fileAliases = {
                ${state "f1"} = "/srv/db";
                "${state "f2"}/" = "/srv/db";
              };
            };
          }
        ];
      }).config.security.selinux.policy.package.buildCommand;
    has = name: to: lib.hasInfix "${state name} ${to}\n" subs;
  in
  has "own" "/var/lib/redis"
  && lib.all (name: has name "/srv/db" && !(has name "/var/lib/redis")) [
    "p1"
    "p2"
    "f1"
    "f2"
  ];
true
