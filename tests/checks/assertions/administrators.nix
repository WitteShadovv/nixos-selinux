# sudo, doas and the roles of administrators: nobody is locked out unnoticed.
{
  lib,
  pkgs,
  system,
  minimal,
  trips,
  warns,
}:
let
  sudoRs = trips "needs sudo, not sudo-rs";
in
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
true
