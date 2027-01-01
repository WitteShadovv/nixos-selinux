# Assertions that must stop an evaluation: SELinux next to AppArmor
# (only one of them would run), and an option that is gone.
# And none fires on a valid configuration (optionMatrix).
{
  lib,
  pkgs,
  system,
  minimal,
  module,
  demoVm,
  optionVariants,
  welcomeText,
}:
let
  optionMatrix = import ./option-matrix.nix {
    inherit
      lib
      system
      minimal
      optionVariants
      ;
  };
  examples = import ./examples.nix {
    inherit
      lib
      pkgs
      system
      module
      demoVm
      welcomeText
      ;
  };
  fails =
    extra:
    !(builtins.tryEval
      ((minimal system).extendModules { modules = [ extra ]; }).config.system.build.toplevel.drvPath
    ).success;
  # nixForConfinedLogins = false: bob by his own mapping, dave by
  # his group's; alice and root are not confined
  confined =
    extra:
    ((minimal system).extendModules {
      modules = [
        {
          users.users = {
            alice = {
              isNormalUser = true;
              uid = 1000;
            };
            bob = {
              isNormalUser = true;
              uid = 1001;
              extraGroups = [ "wheel" ];
            };
            dave = {
              isNormalUser = true;
              uid = 1003;
              extraGroups = [ "builders" ];
            };
          };
          users.groups.builders = { };
          security.selinux.logins = {
            bob = "user_u";
            "%builders" = "staff_u";
          };
          security.selinux.nixForConfinedLogins = false;
        }
        extra
      ];
    }).config;
  allowed = (confined { }).nix.settings.allowed-users;
  # the assertion itself fails, not any other evaluation error
  lets =
    extra:
    lib.any (a: !a.assertion && lib.hasInfix "use the Nix daemon after all" a.message)
      (confined extra).assertions;
  # the assertion whose message has `infix` fails
  trips =
    infix: extra:
    lib.any (a: !a.assertion && lib.hasInfix infix a.message)
      ((minimal system).extendModules { modules = [ extra ]; }).config.assertions;
  noNewPrivs = trips "needs nix.settings.allow-new-privileges = false";
  seccomp = trips "needs nix.settings.filter-syscalls";
  sudoRs = trips "needs sudo, not sudo-rs";
  # a warning whose text has `infix`
  warns =
    infix: extra:
    lib.any (lib.hasInfix infix)
      ((minimal system).extendModules { modules = [ extra ]; }).config.warnings;
  # Fall-open settings: they build, but the system runs with less
  # SELinux than it declares. Fatal ones stop the evaluation, the
  # others are named; the defaults trip neither.
  fallOpen = {
    pam = trips "security.pam.package is built without SELinux";
    systemd = trips "systemd.package is built without SELinux";
    dbus = trips "services.dbus.dbusPackage is built without SELinux";
    broker = trips "services.dbus.brokerPackage is built without SELinux";
    selinuxOff = trips "selinux=0 in boot.kernelParams";
    lsm = trips "an lsm= without selinux in boot.kernelParams";
    permissive = warns "enforcing=0 in boot.kernelParams";
    sudo = warns "security.sudo.package is built without SELinux";
    openssh = warns "services.openssh.package is built without SELinux";
  };
  sshd = {
    services.openssh.enable = true;
  };
in
assert lib.all (check: !(check { })) (lib.attrValues fallOpen);
assert !(fallOpen.openssh sshd);
assert fallOpen.pam { security.pam.package = pkgs.linux-pam; };
assert fallOpen.systemd { systemd.package = pkgs.systemd; };
assert fallOpen.broker { services.dbus.brokerPackage = pkgs.dbus-broker; };
# only the bus that runs (broker by default)
assert !(fallOpen.dbus { services.dbus.dbusPackage = pkgs.dbus; });
assert fallOpen.dbus {
  services.dbus.implementation = "dbus";
  services.dbus.dbusPackage = pkgs.dbus;
};
assert !(fallOpen.dbus { services.dbus.implementation = "dbus"; });
assert fallOpen.selinuxOff { boot.kernelParams = [ "selinux=0" ]; };
assert fallOpen.lsm { boot.kernelParams = [ "lsm=landlock,yama" ]; };
assert fallOpen.lsm { security.lsm = lib.mkForce [ "landlock" ]; };
assert !(fallOpen.lsm { boot.kernelParams = [ "lsm=landlock,selinux" ]; });
assert fallOpen.permissive { boot.kernelParams = [ "enforcing=0" ]; };
assert
  !(fallOpen.permissive {
    boot.kernelParams = [ "enforcing=0" ];
    security.selinux.mode = "permissive";
  });
assert fallOpen.sudo { security.sudo.package = pkgs.sudo; };
# What the module adds to a unit of nixpkgs is not there without that
# unit: alone it would be a unit without ExecStart=, which systemd
# refuses.
assert
  let
    unit =
      name: extra:
      ((minimal system).extendModules { modules = [ extra ]; })
      .config.systemd.units."${name}.service".text or null;
    has = infix: text: text != null && lib.hasInfix infix text;
    optimise = unit "nix-optimise" { };
  in
  has "\nExecStart=" optimise
  && has "/bin/selinux-relabel-store /run/current-system" optimise
  && unit "nix-optimise" { nix.enable = false; } == null
  && has "SELinuxContext=system_u:system_r:nix_daemon_t:s0" (unit "nix-daemon" { })
  && unit "nix-daemon" { nix.enable = false; } == null
  && unit "nix-daemon" { nix.daemon.enable = false; } == null
  && has "suid-sgid-wrappers-pre-start" (unit "suid-sgid-wrappers" { })
  && unit "suid-sgid-wrappers" { security.enableWrappers = false; } == null;
# root mapped to staff_u by name: a root service's sudo fails
assert warns "sudo run by a service as root fails" { security.selinux.logins.root = "staff_u"; };
# the same for a system user named; not without sudo
assert warns "sudo run by a service as nobody fails" {
  security.selinux.logins.nobody = "staff_u";
};
assert
  !(warns "sudo run by a service as" {
    security.selinux.logins.root = "staff_u";
    security.sudo.enable = false;
  });
assert
  !(warns "sudo run by a service as" {
    users.users.bob = {
      isNormalUser = true;
      uid = 1001;
    };
    security.selinux.logins = {
      bob = "staff_u";
      __default__ = "staff_u";
    };
  });
# An administrator (wheel, or named by a sudo rule) whose login is
# user_u, guest_u or xguest_u keeps no admin role through sudo:
# once enforcing, `sudo nixos-rebuild` fails for them. Named; fatal
# in enforcing mode when root has no way in (immutable users, no
# password, no SSH key) and no other administrator keeps a role (one
# who can log in and run any command, or nixos-rebuild, as root).
assert
  let
    erin = extra: {
      imports = [
        {
          users.users.erin = {
            isNormalUser = true;
            uid = 1004;
            extraGroups = [ "wheel" ];
          };
          users.users.frank = {
            isNormalUser = true;
            uid = 1005;
          };
          security.selinux.logins.__default__ = "user_u";
        }
        extra
      ];
    };
    lockout = name: warns "makes ${name} (an administrator) ";
    fatal = trips "and root has no way in";
    user = name: uid: groups: seuser: {
      users.users.${name} = {
        isNormalUser = true;
        inherit uid;
        extraGroups = groups;
        hashedPassword = "$y$j9T$abc$def";
      };
      security.selinux.logins = lib.optionalAttrs (seuser != null) { ${name} = seuser; };
    };
    oneCommand = name: command: {
      security.sudo.extraRules = [
        {
          users = [ name ];
          commands = [ command ];
        }
      ];
    };
    restart = "/run/current-system/sw/bin/systemctl restart app.service";
    # alice, __default__ = user_u, and deploy, who may run one command
    deploy = aliceAs: {
      imports = [
        noWayBack
        (user "alice" 1006 [ "wheel" ] aliceAs)
        (user "deploy" 1007 [ ] null)
        (oneCommand "deploy" restart)
        { security.selinux.logins.__default__ = "user_u"; }
      ];
    };
    noWayBack = {
      users.mutableUsers = false;
      security.selinux.mode = "enforcing";
    };
  in
  lockout "erin" (erin { })
  && !(lockout "frank" (erin { }))
  && !(lockout "erin" (erin {
    security.selinux.logins.erin = "staff_u";
  }))
  && !(lockout "erin" (erin {
    security.selinux.logins.erin = "unconfined_u";
  }))
  && !(lockout "erin" (erin {
    security.selinux.logins."%wheel" = "staff_u";
  }))
  && lockout "erin" (erin {
    security.selinux.logins."%wheel" = "guest_u";
  })
  && lockout "frank" (erin {
    security.sudo.extraRules = [
      {
        users = [ "frank" ];
        commands = [ "ALL" ];
      }
    ];
  })
  && !(lockout "erin" (erin {
    security.sudo.enable = false;
  }))
  && !(fatal (erin { }))
  && fatal (erin noWayBack)
  && !(fatal (erin {
    imports = [ noWayBack ];
    users.users.root.hashedPassword = "$y$j9T$abc$def";
  }))
  && fatal (erin {
    imports = [ noWayBack ];
    users.users.root.hashedPassword = "!";
  })
  && !(fatal (erin {
    imports = [ noWayBack ];
    users.users.root.openssh.authorizedKeys.keys = [ "ssh-ed25519 AAAA root" ];
  }))
  && !(fatal (erin {
    imports = [ noWayBack ];
    security.selinux.mode = lib.mkForce "permissive";
  }))
  && !(fatal (erin {
    imports = [ noWayBack ];
    security.selinux.logins.erin = "staff_u";
  }))
  # another administrator keeps a role: warnings only
  && !(fatal (deploy "staff_u"))
  && lockout "deploy" (deploy "staff_u")
  && !(lockout "alice" (deploy "staff_u"))
  && !(fatal (deploy "unconfined_u"))
  && !(fatal (erin {
    imports = [
      noWayBack
      (user "alice" 1006 [ "wheel" ] "staff_u")
    ];
  }))
  # none does: every one is user_u, or may run one command only
  && fatal (deploy null)
  && fatal (erin {
    imports = [
      noWayBack
      (user "alice" 1006 [ ] "staff_u")
      (oneCommand "alice" restart)
    ];
  })
  # nor one who has no password or key
  && fatal (erin {
    imports = [
      noWayBack
      (user "alice" 1006 [ "wheel" ] "staff_u")
    ];
    users.users.alice.hashedPassword = lib.mkForce null;
  })
  # nixos-rebuild is enough to change the configuration back
  && !(fatal (erin {
    imports = [
      noWayBack
      (user "alice" 1006 [ ] "staff_u")
      (oneCommand "alice" "/run/current-system/sw/bin/nixos-rebuild")
    ];
  }))
  # staff_u gets no role from doas
  && fatal (erin {
    imports = [
      noWayBack
      (user "alice" 1006 [ "wheel" ] "staff_u")
    ];
    security.sudo.enable = false;
    security.doas.enable = true;
  })
  # one command only, and nobody else: nothing is lost to anyone
  && !(fatal {
    imports = [
      noWayBack
      (user "deploy" 1007 [ ] "user_u")
      (oneCommand "deploy" restart)
    ];
  });
# The same for an administrator who has staff_u and only a doas rule:
# doas changes no role. Nobody else is there. The advice names
# staff_u only where sudo gives it the role.
assert
  let
    alice = seuser: extra: {
      imports = [
        {
          users.users.alice = {
            isNormalUser = true;
            uid = 1006;
            extraGroups = [ "wheel" ];
            hashedPassword = "$y$j9T$abc$def";
          };
          security.selinux.mode = lib.mkDefault "enforcing";
          security.selinux.logins.alice = seuser;
        }
        extra
      ];
    };
    doas = {
      security.sudo.enable = false;
      security.doas.enable = true;
    };
    immutable.users.mutableUsers = false;
    sudo-rs = {
      security.sudo.enable = false;
      security.sudo-rs.enable = true;
    };
    # sudo and doas are there, but alice is in the rules of doas only
    doasRule = {
      users.users.alice.extraGroups = lib.mkForce [ ];
      security.doas = {
        enable = true;
        extraRules = [ { users = [ "alice" ]; } ];
      };
    };
    both = a: b: {
      imports = [
        a
        b
      ];
    };
    # another administrator is there, alice is none
    doasLimited = rule: {
      users = {
        mutableUsers = false;
        users.alice.extraGroups = lib.mkForce [ ];
        users.bob = {
          isNormalUser = true;
          extraGroups = [ "wheel" ];
          hashedPassword = "$y$j9T$abc$def";
        };
      };
      security.doas = {
        enable = true;
        extraRules = [ ({ users = [ "alice" ]; } // rule) ];
      };
    };
    warned = warns "makes alice (an administrator) ";
    fatal = trips "and root has no way in";
    staffAdvice = warns "logins.alice = \"staff_u\";";
    otherAdvice = warns "logins.alice = \"unconfined_u\";";
  in
  # users.mutableUsers = true: root can get a password, so a warning
  warned (alice "staff_u" doas)
  && !(fatal (alice "staff_u" doas))
  && fatal (alice "staff_u" (both doas immutable))
  && !(warned (alice "staff_u" (both doas immutable)))
  && warned (alice "staff_u" doasRule)
  && fatal (alice "staff_u" (both doasRule immutable))
  # a group's mapping and __default__ count too
  && fatal (
    alice "staff_u" {
      imports = [ (both doas immutable) ];
      security.selinux.logins = lib.mkForce { "%wheel" = "staff_u"; };
    }
  )
  # root has a way in, or nothing is refused: a warning
  && lib.all (extra: warned (alice "staff_u" extra) && !(fatal (alice "staff_u" extra))) [
    (both (both doas immutable) { users.users.root.hashedPassword = "$y$j9T$abc$def"; })
    (both (both doas immutable) { security.selinux.mode = "permissive"; })
  ]
  # what gives alice a role: sudo beside doas, or no confinement
  && lib.all (config: !(warned config) && !(fatal config)) [
    (alice "staff_u" immutable)
    (alice "staff_u" (both immutable { security.doas.enable = true; }))
    (alice "unconfined_u" (both doas immutable))
    (alice "unconfined_u" (both doasRule immutable))
    # (stopped for sudo-rs itself, below)
    (alice "staff_u" (both sudo-rs immutable))
    # a doas rule for one command, or for another user than root,
    # makes no administrator
    (alice "staff_u" (doasLimited {
      cmd = "reboot";
    }))
    (alice "staff_u" (doasLimited {
      runAs = "postgres";
    }))
    # sudo's rule names the group by number, or is text that the
    # module does not read
    (alice "staff_u" (
      both (both doasRule immutable) {
        users.groups.admins = {
          gid = 990;
          members = [ "alice" ];
        };
        security.sudo.extraRules = [
          {
            groups = [ 990 ];
            commands = [ "ALL" ];
          }
        ];
      }
    ))
    (alice "staff_u" (
      both (both doasRule immutable) {
        security.sudo.extraConfig = "alice ALL=(ALL:ALL) ALL";
      }
    ))
  ]
  # ... but not if that text gives no rule
  && fatal (
    alice "staff_u" (
      both (both doasRule immutable) {
        security.sudo.extraConfig = "# alice ALL=(ALL:ALL) ALL\nDefaults env_keep += \\\n  LAB";
      }
    )
  )
  && staffAdvice (alice "user_u" { })
  && lib.all (config: otherAdvice config && !(staffAdvice config)) [
    (alice "staff_u" doas)
    (alice "staff_u" doasRule)
    (alice "user_u" doas)
    (alice "user_u" doasRule)
    (alice "user_u" sudo-rs)
  ]
  && trips "logins.alice = \"unconfined_u\";" (alice "user_u" (both doas immutable))
  && !(trips "logins.alice = \"staff_u\";" (alice "user_u" (both doas immutable)));
# fatal while a login is a confined administrator (staff_u): their
# sudo would stay staff_t and could not run nixos-rebuild
assert
  let
    staff = {
      users.users.bob = {
        isNormalUser = true;
        uid = 1001;
      };
      security.selinux.logins.bob = "staff_u";
      security.sudo.package = pkgs.sudo;
    };
    sudoFatal = trips "security.sudo.package is built without SELinux";
  in
  sudoFatal staff
  && !(sudoFatal { security.sudo.package = pkgs.sudo; })
  && !(sudoFatal (removeAttrs staff [ "security" ] // { security.selinux.logins.bob = "staff_u"; }));
# sudo takes staff_u logins to sysadm_r whatever maps them (their
# name, a %group, __default__), and no login of another SELinux
# user: sudo would refuse unconfined_u the role.
assert
  let
    sudoers =
      logins:
      ((minimal system).extendModules {
        modules = [
          {
            users.users = {
              alice = {
                isNormalUser = true;
                uid = 1000;
                extraGroups = [ "wheel" ];
              };
              carol = {
                isNormalUser = true;
                uid = 1002;
                extraGroups = [ "wheel" ];
              };
            };
            security.selinux.logins = logins;
          }
        ];
      }).config.security.sudo.extraConfig;
    lines = logins: lib.filter (l: l != "") (lib.splitString "\n" (sudoers logins));
    role = "role=sysadm_r, type=sysadm_t";
    byDefault = lines {
      __default__ = "staff_u";
      carol = "unconfined_u";
    };
    byGroup = lines {
      "%wheel" = "staff_u";
      carol = "unconfined_u";
    };
  in
  lib.elem "Defaults:alice ${role}" byDefault
  && lib.any (
    l: lib.hasPrefix "Defaults:ALL," l && lib.hasInfix ",!carol" l && lib.hasInfix ",!root" l
  ) byDefault
  && !(lib.any (lib.hasInfix "__default__") byDefault)
  && !(lib.any (lib.hasPrefix "Defaults:carol ") byDefault)
  && lib.elem "Defaults:alice ${role}" byGroup
  && lib.any (l: l == "Defaults:%wheel,!carol ${role}") byGroup
  && !(lib.any (lib.hasPrefix "Defaults:carol ") byGroup)
  && !(lib.any (lib.hasPrefix "Defaults:ALL") byGroup)
  && !(lib.any (lib.hasInfix "sysadm_r") (lines {
    carol = "unconfined_u";
  }))
  # a member of two mapped groups gets the first by name (seusers'
  # order): %admins before %wheel, %users after %admins
  && lib.elem "Defaults:%wheel,!carol,!%admins ${role}" (lines {
    "%wheel" = "staff_u";
    "%admins" = "unconfined_u";
    carol = "unconfined_u";
  })
  && lib.elem "Defaults:%admins ${role}" (lines {
    "%admins" = "staff_u";
    "%users" = "user_u";
  })
  # system users get no line: a service's sudo would ask for
  # system_u:sysadm_r and fail
  && lib.any (
    l: lib.hasPrefix "Defaults:ALL," l && lib.hasInfix ",!nobody," l && lib.hasInfix ",!carol" l
  ) byDefault
  # a system user with a login shell that may use sudo (wheel, a
  # sudo rule) is a login: it gets the role; a service account with
  # a shell (postgres) does not, its services' sudo would fail
  && (
    let
      shelled = lib.filter (l: l != "") (
        lib.splitString "\n"
          ((minimal system).extendModules {
            modules = [
              {
                users.groups = {
                  deploy = { };
                  ci = { };
                  ops = { };
                };
                users.users = {
                  deploy = {
                    isSystemUser = true;
                    group = "deploy";
                    useDefaultShell = true;
                    extraGroups = [ "wheel" ];
                  };
                  ci = {
                    isSystemUser = true;
                    group = "ci";
                    useDefaultShell = true;
                  };
                  # in a group a sudo rule names
                  ops = {
                    isSystemUser = true;
                    group = "ops";
                    useDefaultShell = true;
                  };
                  alice = {
                    isNormalUser = true;
                    uid = 1000;
                  };
                };
                security.sudo.extraRules = [
                  {
                    users = [ "ci" ];
                    commands = [ "ALL" ];
                  }
                  {
                    groups = [ "ops" ];
                    commands = [ "ALL" ];
                  }
                ];
                services.postgresql.enable = true;
                security.selinux.logins.__default__ = "staff_u";
              }
            ];
          }).config.security.sudo.extraConfig
      );
    in
    lib.elem "Defaults:deploy ${role}" shelled
    && lib.elem "Defaults:ci ${role}" shelled
    && lib.elem "Defaults:alice ${role}" shelled
    && !(lib.any (lib.hasPrefix "Defaults:postgres ") shelled)
    && lib.elem "Defaults:ops ${role}" shelled
    && lib.any (
      l: lib.hasPrefix "Defaults:ALL," l && builtins.match ".*,!postgres[, ].*" l != null
    ) shelled
  )
  # names are escaped for sudoers, names like an alias too
  && lib.elem "Defaults:%domain\\ admins ${role}" (lines {
    "%domain admins" = "staff_u";
  })
  && lib.any (l: lib.hasPrefix "Defaults:ALL," l && lib.hasInfix ",!%a\\,b\\!c" l) (lines {
    __default__ = "staff_u";
    "%a,b!c" = "unconfined_u";
  })
  && lib.elem "Defaults:\\ADMIN ${role}" (
    lib.filter (l: l != "") (
      lib.splitString "\n"
        ((minimal system).extendModules {
          modules = [
            {
              users.users.ADMIN = {
                isNormalUser = true;
                uid = 1003;
              };
              security.selinux.logins.ADMIN = "staff_u";
            }
          ];
        }).config.security.sudo.extraConfig
    )
  );
# A login in two mapped groups: with a uid the policy build refuses
# it, so it needs a mapping of its own; without one the first group
# wins, with a warning when they differ. A normal user's group is
# users by default.
assert
  let
    clash = trips "is in the mapped groups %users, %wheel";
    shadow = warns "alice is in the mapped groups %users, %wheel";
    alice = uid: logins: {
      users.users.alice = {
        isNormalUser = true;
        inherit uid;
        extraGroups = [ "wheel" ];
      };
      security.selinux.logins = logins;
    };
    both = {
      "%users" = "user_u";
      "%wheel" = "staff_u";
    };
    same = {
      "%users" = "staff_u";
      "%wheel" = "staff_u";
    };
  in
  clash (alice 1000 both)
  && clash (alice 1000 same)
  && !(clash (alice null both))
  && shadow (alice null both)
  && !(clash (alice null same))
  && !(shadow (alice null same))
  && !(clash (alice 1000 (both // { alice = "staff_u"; })))
  && !(clash (alice 1000 { "%wheel" = "staff_u"; }));
# sudoers cannot hold these names
assert trips "ALL is a reserved word of sudoers" { security.selinux.logins.ALL = "staff_u"; };
assert trips "has a line break or a tab" {
  security.selinux.logins."%a\nDefaults:x y" = "staff_u";
};
assert trips "means something else to sudoers" {
  security.selinux.logins."%:domain admins" = "staff_u";
};
assert fallOpen.openssh (lib.recursiveUpdate sshd { services.openssh.package = pkgs.openssh; });
assert !(fallOpen.openssh { services.openssh.package = pkgs.openssh; });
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
# Builds keep no_new_privs and the seccomp filter, set through
# nix.settings or nix.extraOptions (its lines come later and win).
assert !(noNewPrivs { }) && !(seccomp { });
assert noNewPrivs { nix.settings.allow-new-privileges = true; };
assert noNewPrivs { nix.extraOptions = "allow-new-privileges = true"; };
assert
  !(noNewPrivs {
    nix.settings.allow-new-privileges = true;
    nix.extraOptions = "allow-new-privileges = false # builds";
  });
assert
  !(noNewPrivs {
    nix.settings.allow-new-privileges = true;
    security.selinux.nixBuildDomain = false;
  });
assert seccomp { nix.settings.filter-syscalls = false; };
assert seccomp { nix.extraOptions = "max-jobs = 2\nfilter-syscalls = false\n"; };
assert !(seccomp { nix.extraOptions = "# filter-syscalls = false"; });
# staff_u logins need sudo, which changes the role, whatever maps
# them; other SELinux users need no role change
assert
  let
    bob = seuser: {
      users.users.bob = {
        isNormalUser = true;
        uid = 1001;
        extraGroups = [ "wheel" ];
      };
      security.selinux.logins.bob = seuser;
    };
    rs =
      extra:
      lib.recursiveUpdate extra {
        security.sudo.enable = false;
        security.sudo-rs.enable = true;
      };
  in
  !(sudoRs (bob "staff_u"))
  && sudoRs (rs (bob "staff_u"))
  && sudoRs (rs {
    security.selinux.logins.__default__ = "staff_u";
  })
  && sudoRs (
    rs (
      removeAttrs (bob "staff_u") [ "security" ]
      // {
        security.selinux.logins."%wheel" = "staff_u";
      }
    )
  )
  && !(sudoRs (rs (bob "unconfined_u")))
  && !(sudoRs (rs (bob "user_u")))
  && !(sudoRs (rs {
    security.selinux.logins."%wheel" = "user_u";
  }))
  && !(sudoRs (rs { }));
assert lib.elem "alice" allowed && lib.elem "root" allowed;
assert !(lib.elem "bob" allowed) && !(lib.elem "dave" allowed);
assert !(lets { });
# the owner's own list stays as it is, and with nobody confined the
# setting is not touched
assert
  let
    allowedBy =
      extra: ((minimal system).extendModules { modules = [ extra ]; }).config.nix.settings.allowed-users;
    own = [
      "root"
      "alice"
    ];
  in
  (confined { nix.settings.allowed-users = own; }).nix.settings.allowed-users == own
  && (confined { nix.settings.allowed-users = lib.mkDefault own; }).nix.settings.allowed-users == own
  && allowedBy { } == [ "*" ]
  && allowedBy { nix.settings.allowed-users = [ "@wheel" ]; } == [ "@wheel" ]
  # (a login that is not declared can be mapped too)
  && !(lib.elem "*" (allowedBy {
    security.selinux.logins.__default__ = "user_u";
  }));
# another setting letting a confined login in after all
assert lets { nix.settings.allowed-users = [ "*" ]; };
assert lets { nix.settings.trusted-users = [ "@wheel" ]; };
assert lets { nix.settings.extra-allowed-users = [ "dave" ]; };
# a string is a list of names to Nix
assert lets { nix.settings.extra-trusted-users = "root bob"; };
# nix.extraOptions comes after the settings in nix.conf, and the
# last allowed-users or trusted-users line wins
assert lets { nix.extraOptions = "allowed-users = *"; };
assert lets { nix.extraOptions = "trusted-users = root @wheel"; };
assert lets { nix.extraOptions = "max-jobs = 2\n\textra-allowed-users\t=  root dave  # builds\n"; };
# a comment does not, nor a list without them
assert
  !(lets {
    nix.extraOptions = "# allowed-users = *\ntrusted-users = root alice # not bob\n";
  });
# A PAM service that starts sessions without pam_selinux is named
# while anyone is confined; security.selinux.pamServices adds it.
# run0 (with polkit) and cockpit have it as login and sshd do,
# cockpit also when nobody is confined.
assert
  let
    pamWarnings =
      extra: lib.filter (lib.hasInfix "starts sessions without pam_selinux") (confined extra).warnings;
    cockpit = {
      services.cockpit.enable = true;
      security.polkit.enable = true;
    };
    other.security.pam.services.other.startSession = true;
    added = lib.recursiveUpdate other { security.selinux.pamServices = [ "other" ]; };
    pamOf = config: service: lib.hasInfix "pam_selinux.so" config.security.pam.services.${service}.text;
  in
  pamWarnings { } == [ ]
  && map (lib.hasInfix "PAM service other ") (pamWarnings other) == [ true ]
  && pamWarnings added == [ ]
  && pamWarnings cockpit == [ ]
  && pamOf (confined cockpit) "systemd-run0"
  && pamOf ((minimal system).extendModules { modules = [ cockpit ]; }).config "cockpit";
# nixBuildDomain: a hook given as a path outside the store is named
# (it would run confined, or not at all), one in the store is not;
# a build-dir of its own is created and labelled by tmpfiles.
assert
  let
    with' = extra: ((minimal system).extendModules { modules = [ extra ]; }).config;
    hookWarnings = extra: lib.filter (lib.hasInfix "nixBuildDomain") (with' extra).warnings;
    etcHook = "/etc/nix/hook.sh";
  in
  map (lib.hasInfix etcHook) (hookWarnings {
    nix.settings.post-build-hook = etcHook;
  }) == [ true ]
  && hookWarnings { nix.settings.post-build-hook = pkgs.writeShellScript "hook" "true"; } == [ ]
  &&
    hookWarnings {
      nix.settings.post-build-hook = etcHook;
      security.selinux.nixBuildDomain = false;
    } == [ ]
  &&
    lib.elem "z /var/tmp/nix-builds - - - -"
      (with' { nix.settings.build-dir = "/var/tmp/nix-builds"; }).systemd.tmpfiles.rules;
# The builds of system.autoUpgrade go through the Nix daemon (in the
# unit's own domain some programs may not write their output), unless
# the configuration says otherwise. Without autoUpgrade no unit appears.
assert
  let
    services = extra: ((minimal system).extendModules { modules = [ extra ]; }).config.systemd.services;
    remote = extra: (services extra).nixos-upgrade.environment.NIX_REMOTE;
    autoUpgrade.enable = true;
  in
  remote { system = { inherit autoUpgrade; }; } == "daemon"
  &&
    remote {
      system = { inherit autoUpgrade; };
      systemd.services.nixos-upgrade.environment.NIX_REMOTE = "local";
    } == "local"
  && !(services { }) ? nixos-upgrade
  # no daemon, so root's nix has to open the store itself
  && !(services {
    system = { inherit autoUpgrade; };
    nix.daemon.enable = false;
  }).nixos-upgrade.environment
    ? NIX_REMOTE;
# nixBuildDomain and sandbox paths: one outside the store is named
# (builds may not be able to use it), but not /run/binfmt and the
# store paths of boot.binfmt.emulatedSystems, the compiler cache of
# programs.ccache (labelled for builds), nor one the configuration
# labels itself.
assert
  let
    with' = extra: ((minimal system).extendModules { modules = [ extra ]; }).config;
    sandboxWarnings =
      extra: lib.filter (lib.hasInfix "a sandbox path in nix.settings") (with' extra).warnings;
    sccache = "/var/cache/sccache";
  in
  map (lib.hasInfix sccache) (sandboxWarnings {
    nix.settings.extra-sandbox-paths = [ "${sccache}?" ];
  }) == [ true ]
  &&
    sandboxWarnings {
      programs.ccache.enable = true;
      nix.settings.extra-sandbox-paths = [
        "/var/cache/ccache"
        "/bin/sh=${pkgs.bash}/bin/sh"
      ];
      boot.binfmt.emulatedSystems = [
        (if system == "x86_64-linux" then "aarch64-linux" else "x86_64-linux")
      ];
    } == [ ]
  &&
    sandboxWarnings {
      nix.settings.extra-sandbox-paths = [ sccache ];
      security.selinux.policy.extraFileContexts = "${sccache}(/.*)? gen_context(system_u:object_r:nix_store_t,s0)";
    } == [ ]
  &&
    sandboxWarnings {
      nix.settings.extra-sandbox-paths = [ sccache ];
      security.selinux.nixBuildDomain = false;
    } == [ ]
  &&
    lib.elem "z /var/cache/ccache - - - -"
      (with' {
        programs.ccache.enable = true;
        nix.settings.extra-sandbox-paths = [ "/var/cache/ccache" ];
      }).systemd.tmpfiles.rules
  # an entry for another path does not count, and "target=source"
  # splits at the first "=" (the source here is outside the store)
  &&
    map (lib.hasInfix sccache) (sandboxWarnings {
      nix.settings.extra-sandbox-paths = [
        "/x=${sccache}=${pkgs.bash}"
        sccache
      ];
      security.selinux.policy.extraFileContexts = "${sccache}-old(/.*)? gen_context(system_u:object_r:nix_store_t,s0)";
    }) == [
      true
      true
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
# The late relabel labels a /home made anew before systemd-tmpfiles
# gives /home itself its label (Q /home), which would make it look
# labelled.
assert lib.elem "systemd-tmpfiles-setup.service"
  (minimal system).config.systemd.services.selinux-relabel-mounts.before;
# The initrd names what systemd must relabel (a tmpfs root, /run's
# mounts) before it starts what can fail or run out of memory, and
# a setfiles killed for its memory fails its own walk, not the unit.
assert
  let
    inherit ((minimal system).config) boot systemd;
    unit = boot.initrd.systemd.services.selinux-relabel;
    parts = lib.splitString "relabel-extra.d/nixos.relabel" unit.script;
  in
  lib.length parts == 2
  && !(lib.hasInfix "/selinux/relabel" (lib.head parts))
  && !(lib.hasInfix "$state" (lib.head parts))
  && unit.serviceConfig.OOMPolicy == "continue"
  && systemd.services.selinux-relabel-mounts.serviceConfig.OOMPolicy == "continue";
# A boot without SELinux only drops the record of the relabel: a
# touch of /.autorelabel fails where / is read-only, before it.
assert
  let
    unit = (minimal system).config.systemd.services.selinux-autorelabel-mark;
  in
  !(lib.hasInfix "/.autorelabel" unit.script)
  && unit.unitConfig.ConditionPathExists == "/var/lib/selinux/.relabelled";
# The boot is on record before the journal on disk has it: one that
# ends while it waits for another disk (after local-fs.target) would
# look like one without SELinux.
assert
  let
    unit = (minimal system).config.systemd.services.selinux-record-boot;
  in
  lib.elem "systemd-journal-flush.service" unit.before
  && !(lib.elem "local-fs.target" unit.after)
  && unit.unitConfig.RequiresMountsFor == "/var/lib/selinux"
  && lib.hasInfix "sync" unit.script;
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
pkgs.runCommand "selinux-assertions" { inherit optionMatrix examples; } ''
  echo "$optionMatrix"
  echo "$examples"
  touch $out
''
