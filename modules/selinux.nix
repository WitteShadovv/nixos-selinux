# `security.selinux` for NixOS.
#
# Principles (see ../notes/02-design.md for the reasoning behind them):
#
#  * Fedora's selinux-policy is built unmodified. NixOS adds one small module of
#    its own.
#  * A store path is treated as a little /usr: labels are computed at build time
#    by asking libselinux what the FHS-equivalent path would be labelled, plus
#    the equivalences the module system knows (unit files, /etc sources).
#  * Only exact paths of the administrator's own system closure ever get a type
#    that carries privilege, so a label cannot be forged by building a store
#    path with a similar layout.
#  * The policy derivation does not depend on the system closure.
#  * Labels are plain on-disk xattrs, applied from the initrd (before the policy
#    is loaded) and again on switch. No FUSE, no kernel patch.
{
  fedoraPolicySrc,
  containerSelinuxSrc,
  # Fedora's per-package policy modules: { <module> = <directory>; }
  # (policy.packageModules)
  packageModuleSrcs ? { },
}:
{
  config,
  options,
  lib,
  pkgs,
  utils,
  modulesPath,
  ...
}:
let
  inherit (lib) mkOption mkEnableOption types;
  cfg = config.security.selinux;

  # The type of store content that needs no label of its own: installed software.
  storeType = "bin_t";
  storeContext = "system_u:object_r:${storeType}:s0";

  # Two tiers: what Nix creates is born with a type of its own, and only the
  # closure of an activated system is raised to storeType.
  twoTier = cfg.store.trust == "system";
  newPathType = if twoTier then "nix_store_t" else storeType;
  newPathContext = "system_u:object_r:${newPathType}:s0";

  # A store image labelled when it was built: nothing labels the store here.
  labelStore = !cfg.store.readOnlyImage;
  # The boot that labels the files for the first time runs permissive. Not on
  # an image: it was labelled when it was built, and nobody reboots it once.
  permissiveFirstBoot = cfg.mode == "enforcing" && labelStore;

  # what /sys/fs/selinux/enforce reads in the declared mode
  modeBit = if cfg.mode == "enforcing" then "1" else "0";

  # Options that are gone (imports below), and what to do instead.
  removedOptions = {
    "policy.flavor" = "The policy is always Fedora's now. Delete this line.";
    relabelBeforeStart = "relabelAfterSetup, which is on by default, relabels the paths that the service's preStart script names. For other paths add \"+\${pkgs.policycoreutils}/bin/restorecon -R <path>\" to the service's serviceConfig.ExecStartPre with lib.mkAfter (docs/recipes.md, \"State that a setup command creates\").";
    "store.allowSuidMount" =
      "The store is always mounted without nosuid now. Delete this line. If it was false, build with `nixos-rebuild boot` and reboot. After a switch, logins and some services would fail until the reboot.";
    "store.defaultType" =
      "Store content without a label of its own is always bin_t now. Delete this line.";
    "store.extraFunctionalTypes" =
      "Delete this line, because entrypoints, unit files and kernel modules always keep their types. A type of your own is kept if a policy module declares it an entrypoint, for example with init_daemon_domain.";
    "store.labeling" = "The store is always labelled as with \"uniform\" now. Delete this line.";
    type = "The policy is always \"targeted\" now. Delete this line.";
  };

  # A domain of its own for the Nix daemon (see the policy text below).
  nixDomain = config.nix.enable && cfg.nixDaemonDomain;
  # Builds in a confined domain of their own (nix_build_t).
  nixBuildDomain = nixDomain && cfg.nixBuildDomain;
  # Where the daemon makes the builds' directories (Nix's build-dir setting).
  nixBuildDir = config.nix.settings.build-dir or "/nix/var/nix/builds";
  # Hooks the daemon runs itself, outside any build.
  nixHooks = lib.filter (hook: hook != "") (
    map (key: toString (config.nix.settings.${key} or "")) [
      "pre-build-hook"
      "post-build-hook"
      "diff-hook"
    ]
  );
  isStorePath = path: lib.hasPrefix "${builtins.storeDir}/" path;
  # What builds get from outside the store (Nix's sandbox-paths and
  # extra-sandbox-paths, a list or a string of space-separated entries): the
  # host path of each entry ("target=source", split at the first "=", as Nix
  # does, and "path?" for one that may be missing). Paths set elsewhere
  # (nix.extraOptions, NIX_CONFIG, --option) are not seen.
  nixSandboxPaths = lib.unique (
    map
      (
        entry:
        let
          parts = lib.splitString "=" entry;
        in
        lib.removeSuffix "?" (
          if lib.length parts > 1 then lib.concatStringsSep "=" (lib.tail parts) else entry
        )
      )
      (
        lib.concatMap
          (
            key:
            lib.concatMap (v: lib.filter (e: e != "") (lib.splitString " " (toString v))) (
              lib.toList (config.nix.settings.${key} or [ ])
            )
          )
          [
            "sandbox-paths"
            "extra-sandbox-paths"
          ]
      )
  );

  # The compiler cache builds share (programs.ccache), when it is given to
  # builds as a sandbox path: labelled as builds' directories are.
  ccacheDir = lib.removeSuffix "/" (toString config.programs.ccache.cacheDir);
  nixBuildCache =
    if nixBuildDomain && config.programs.ccache.enable && lib.elem ccacheDir nixSandboxPaths then
      ccacheDir
    else
      null;
  # Sandbox paths outside the store that builds in nix_build_t may not be
  # able to use: all but /run/binfmt (binfmt_misc's interpreters, symlinks
  # into the store that every domain may follow), the compiler cache, and
  # paths the configuration labels itself (a line of
  # policy.extraFileContexts for the path, or the path and what is below it).
  extraContextPaths = map (line: lib.head (builtins.match "[[:space:]]*([^[:space:]]*).*" line)) (
    lib.splitString "\n" cfg.policy.extraFileContexts
  );
  # What these lines have after `path`, as a path or as a pattern: nothing for
  # the path alone, "(/.*)?" for what is below it too.
  ownContexts =
    path:
    lib.concatMap
      (start: map (lib.removePrefix start) (lib.filter (lib.hasPrefix start) extraContextPaths))
      [
        path
        (lib.escapeRegex path)
      ];
  labelledHere = path: lib.any (rest: rest == "" || rest == "(/.*)?") (ownContexts path);
  # The lines that an alias for `path` would hide: those for it, or for something
  # in it. An alias gives a path another name before the lines are looked up.
  hiddenContexts =
    path: lib.filter (rest: builtins.match "(([/(]|[.][*+]).*)?" rest != null) (ownContexts path);
  moduleAliases = privateDirs // serviceAliases;
  # The directories that lose their alias, and with it the service's labels, to
  # lines for something in them only.
  partlyLabelled = lib.filter (
    path: hiddenContexts path != [ ] && lib.all (lib.hasPrefix "/") (hiddenContexts path)
  ) (lib.attrNames moduleAliases);
  nixUnlabelledSandboxPaths = lib.filter (
    path: !isStorePath path && path != "/run/binfmt" && path != nixBuildCache && !labelledHere path
  ) nixSandboxPaths;

  # NixOS' ACME module keeps its certificates here. Paths the configuration
  # labels or aliases itself are left to it.
  acmeDir = "/var/lib/acme";
  acmeLabels = config.security.acme.certs != { } && !labelledHere acmeDir && !(aliases ? ${acmeDir});

  # Where sops-nix and agenix keep the decrypted secrets, when the
  # configuration imports their modules and declares secrets (labelSecrets):
  # the mount points, below which each generation has a directory. sops-nix has
  # no option for its own. Its secrets for users (neededForUsers: password
  # hashes, in /run/secrets-for-users.d) are not for services: left out.
  secretDirs = lib.optionals cfg.labelSecrets (
    lib.optional (
      options ? sops.secrets
      && lib.any (s: !(s.neededForUsers or false)) (lib.attrValues config.sops.secrets)
    ) "/run/secrets.d"
    ++ lib.optional (
      options ? age.secretsMountPoint && lib.any (s: s.enable or true) (lib.attrValues config.age.secrets)
    ) config.age.secretsMountPoint
  );
  # Those the module labels: not one the configuration labels or aliases itself.
  labelledSecretDirs = lib.filter (dir: !labelledHere dir && !(aliases ? ${dir})) secretDirs;
  # Who may read them: systemd, for its units, whatever the list says.
  secretReaders = [ "init_t" ] ++ cfg.secretReaders;
  # The units that install them where activation does not (with
  # systemd-sysusers or userborn).
  secretUnits = [
    "sops-install-secrets"
    "agenix-install-secrets"
  ];

  # The mount of `mounts` deepest at or above `path`, or null; `at` names the
  # attribute with the mount point.
  deepestCovering =
    at: mounts: path:
    lib.foldl' (
      a: b: if a == null || lib.stringLength b.${at} > lib.stringLength a.${at} then b else a
    ) null (lib.filter (m: covers m.${at} path) mounts);
  # A path as file_contexts.subs needs it: libselinux matches one that ends
  # in "/" nothing below it.
  noSlash = p: if p == "/" then p else lib.removeSuffix "/" p;
  # The module's own aliases, most for directories that NixOS gives another name
  # than Fedora. Not in fileAliases: a line of the user's for the same path counts,
  # and the warning about container volumes looks at the user's lines only.
  serviceAliases =
    let
      inherit (config) services;
    in
    # NixOS keeps all of Postfix below /var/lib/postfix, which Fedora has for its
    # data only: the queue and the configuration (/etc/postfix, here a link to
    # conf) are there too.
    lib.optionalAttrs services.postfix.enable {
      "/var/lib/postfix/queue" = "/var/spool/postfix";
      # (as the files in it: Fedora gives the directory the type of all of
      # /run, whose mode the master would then be allowed to change)
      "/var/lib/postfix/queue/pid" = "/var/spool/postfix/pid/pid";
      "/var/lib/postfix/conf" = "/etc/postfix";
    }
    // lib.optionalAttrs services.dovecot2.enable { "/run/dovecot2" = "/run/dovecot"; }
    // lib.optionalAttrs services.openldap.enable { "/var/lib/openldap" = "/var/lib/ldap"; }
    # (tmpfiles looks up the name NixOS gives it, /var/lock/samba)
    // lib.optionalAttrs services.samba.enable {
      "/run/lock/samba" = "/var/lib/samba/lock";
      "/var/lock/samba" = "/var/lib/samba/lock";
    }
    # haproxy's socket and pid file, which Fedora has directly in /run.
    # haproxy_t gives them the right type itself, but a restorecon would not.
    // lib.optionalAttrs services.haproxy.enable { "/run/haproxy" = "/run"; }
    # usbguard's rules and IPC access files, which Fedora has in /etc/usbguard,
    # where usbguard-selinux (policy.packageModules) labels them for usbguard_t.
    # The files only: the directories are systemd's to set up (StateDirectory=),
    # which it may not do in usbguard_conf_t.
    // lib.optionalAttrs services.usbguard.enable {
      "/var/lib/usbguard/rules.conf" = "/etc/usbguard/rules.conf";
      "/var/lib/usbguard/rules.d" = "/etc/usbguard/rules.d";
      "/var/lib/usbguard/IPCAccessControl.d" = "/etc/usbguard/IPCAccessControl.d";
    }
    # OpenDKIM's keys, which Fedora has in /etc/mail.
    // lib.optionalAttrs services.opendkim.enable {
      "/var/lib/opendkim" = "/run/opendkim";
      "/var/lib/opendkim/keys" = "/etc/mail/dkim-milter/keys";
    }
    # The database of MIT's Kerberos server. Heimdal has its own elsewhere.
    //
      lib.optionalAttrs
        (
          services.kerberos_server.enable
          && config.security.krb5.package.passthru.implementation or "" == "krb5"
        )
        {
          "/var/lib/krb5kdc" = "/var/kerberos/krb5kdc";
        }
    // lib.optionalAttrs config.virtualisation.vswitch.enable {
      "/var/db/openvswitch" = "/etc/openvswitch";
    }
    // lib.optionalAttrs services.syslog-ng.enable { "/var/syslog-ng" = "/var/lib/syslog-ng"; }
    // lib.optionalAttrs services.postgrey.enable { "/var/postgrey" = "/var/spool/postfix/postgrey"; }
    # (under this name: /var/lib/ddclient is a link, see dynamicUserLinks)
    // lib.optionalAttrs services.ddclient.enable {
      "/var/lib/private/ddclient" = "/var/cache/ddclient";
    }
    // lib.optionalAttrs services.openntpd.enable { "/var/db/ntpd.drift" = "/var/lib/ntp/drift"; }
    # The pages that Munin writes for a web server.
    // lib.optionalAttrs services.munin-cron.enable { "/var/www/munin" = "/var/www/html/munin"; }
    # Fedora has no directory for babeld's state, only for its pid file.
    // lib.optionalAttrs services.babeld.enable { "/var/lib/private/babeld" = "/run/quagga"; }
    # Its default directory. Another one may have more in it than repositories.
    // lib.optionalAttrs (services.svnserve.enable && services.svnserve.svnBaseDir == "/repos") {
      "/repos" = "/var/svn";
    }
    // lib.optionalAttrs services.nagios.enable { "/var/lib/nagios" = "/var/spool/nagios"; }
    # What iscsiadm finds and is told, which Fedora has in /var/lib/iscsi. Not
    # all of /etc/iscsi: root's scripts write the configuration there.
    // lib.optionalAttrs services.openiscsi.enable (
      lib.genAttrs' iscsiRecords (d: lib.nameValuePair "/etc/iscsi/${d}" "/var/lib/iscsi/${d}")
    )
    // dnsmasqFiles
    # A Redis server with a name has directories of its own, redis-<name>.
    // lib.concatMapAttrs (
      name: server:
      lib.optionalAttrs (server.enable && name != "") {
        "/var/lib/redis-${name}" = "/var/lib/redis";
        "/run/redis-${name}" = "/run/redis";
      }
    ) services.redis.servers
    # The accessibility bus is a session service like any other. Fedora's
    # session bus, dbus-broker, has the login's service manager start it, in the
    # login's domain. A dbus-daemon starts it itself, and for the programs' own
    # type it would enter gnome_atspi_t: a domain that no login's role has and
    # that has no rules for a session. As plain programs they run in the
    # login's domain there too.
    // {
      "/usr/libexec/at-spi-bus-launcher" = "/usr/libexec/session-service";
      "/usr/libexec/at-spi2-registryd" = "/usr/libexec/session-service";
    };
  # What openresolv writes for a dnsmasq that answers this machine's queries: a
  # part of its configuration (servers for single domains) and a list of servers
  # like resolv.conf.
  dnsmasqFiles =
    lib.optionalAttrs (config.services.dnsmasq.enable && config.services.dnsmasq.resolveLocalQueries)
      {
        "/etc/dnsmasq-conf.conf" = "/etc/dnsmasq.conf";
        "/etc/dnsmasq-resolv.conf" = "/etc/resolv.conf";
      };
  # The directories of open-iscsi's database
  iscsiRecords = [
    "nodes"
    "send_targets"
    "static"
    "isns"
    "ifaces"
    "fw"
  ];
  # With DynamicUser= systemd keeps a unit's directory in /var/lib/private and
  # makes /var/lib/<name> a link to it. Fedora's policy knows the second name
  # only.
  privateDirs = lib.genAttrs' [ "lib" "log" "cache" ] (
    d: lib.nameValuePair "/var/${d}/private" "/var/${d}"
  );
  # The directories a unit has systemd make, by its settings in `bases`
  # ({ StateDirectory = "/var/lib"; ... }). An entry is a name or name:link, and
  # the link is one of them with `links` only.
  unitDirs =
    {
      links ? false,
      bases,
    }:
    serviceConfig:
    lib.concatLists (
      lib.mapAttrsToList (
        setting: base:
        map (d: "${base}/${d}") (
          lib.filter (d: d != "") (
            lib.concatMap (entry: lib.take (if links then 2 else 1) (lib.splitString ":" entry)) (
              lib.concatMap (lib.splitString " ") (lib.toList (serviceConfig.${setting} or [ ]))
            )
          )
        )
      ) bases
    );
  # The links that systemd makes for DynamicUser= units (privateDirs). Each by
  # its name: a pattern for all of /var/lib would ask for a relabel of all of
  # it. Sorted: so would another order of the lines.
  dynamicUserLinks = lib.sort lib.lessThan (
    lib.unique (
      lib.concatMap (
        { serviceConfig, ... }:
        lib.optionals
          (lib.elem (serviceConfig.DynamicUser or false) [
            true
            1
            "1"
            "on"
            "true"
            "yes"
          ])
          (
            map noSlash (
              lib.filter (path: !lib.hasInfix "%" path) (
                unitDirs {
                  links = true;
                  bases = {
                    StateDirectory = "/var/lib";
                    CacheDirectory = "/var/cache";
                    LogsDirectory = "/var/log";
                  };
                } serviceConfig
              )
            )
          )
      ) (lib.attrValues config.systemd.services)
    )
  );
  # All aliases, so written. For the same path the last of them counts.
  aliases = lib.mergeAttrsList (
    map (lib.mapAttrs' (from: to: lib.nameValuePair (noSlash from) (noSlash to))) [
      (lib.filterAttrs (path: _: hiddenContexts path == [ ]) moduleAliases)
      cfg.pathAliases
      cfg.fileAliases
    ]
  );
  # what file_contexts.subs can hold (pathAliases, fileAliases)
  absolutePath = types.strMatching "/[^[:space:]]*" // {
    description = "absolute path without spaces";
  };
  # PHP compiles regular expressions in memory that it can write and execute,
  # which the web servers' domain may not have. PHP then goes on without the
  # compiler, but with a warning, in the page or in the log.
  noPhpJit = cfg.enable && !(cfg.booleans.httpd_execmem or false);
  # the ends of a port entry (a range "2200-2299", or one port)
  portEnds = declared: map lib.toIntBase10 (lib.splitString "-" (toString declared));
  portsOverlap =
    a: b:
    a.protocol == b.protocol
    && lib.head (portEnds a.port) <= lib.last (portEnds b.port)
    && lib.head (portEnds b.port) <= lib.last (portEnds a.port);
  # Ports that services open by default on NixOS and that Fedora's policy does
  # not have for them. An entry of the configuration's for the same port counts.
  servicePorts =
    let
      inherit (config.services) caddy tang;
      tcp = port: type: {
        inherit port type;
        protocol = "tcp";
      };
    in
    lib.filter (p: !lib.any (portsOverlap p) cfg.ports) (
      # its admin API, which `systemctl reload caddy` uses too
      lib.optional caddy.enable (tcp 2019 "nixos_caddy_admin_port_t")
      ++ lib.optional (
        tang.enable && lib.any (s: s == "7654" || lib.hasSuffix ":7654" s) tang.listenStream
      ) (tcp 7654 "tangd_port_t")
    );
  covers =
    mountPoint: path: path == mountPoint || lib.hasPrefix (lib.removeSuffix "/" mountPoint + "/") path;

  # A mount's options, one by one, written as a list or as mount(8) takes them,
  # and whether they make it a bind mount.
  mountOptions = options: lib.splitString "," (lib.concatStringsSep "," (lib.toList options));
  isBind = options: lib.any (o: o == "bind" || o == "rbind") (mountOptions options);

  # File systems that keep labels across a reboot, of the kinds the one-off
  # relabel walks (tests/labelled-fs.py compares this list with the one in
  # tools/relabel.py and the one in tests/lab.py).
  labelledFsTypes = [
    "ext2"
    "ext3"
    "ext4"
    "xfs"
    "btrfs"
    "f2fs"
    "bcachefs"
    "zfs"
    "jfs"
  ];

  # Shell text that runs `command` (shell text in single quotes, whose
  # arguments follow it as "$0" "$@") with the store writable, in a private
  # mount namespace, as the Nix daemon does.
  withWritableStore =
    command:
    "${pkgs.util-linux}/bin/unshare --mount ${pkgs.runtimeShell} -c '${pkgs.util-linux}/bin/mount -o remount,rw /nix/store && exec ${command}'";

  # A switch from a boot without SELinux (the first install): SELinux comes
  # with the next boot. Not a failure, or the switch fails.
  firstInstallGuard = ''
    if [ ! -e /run/booted-system/selinux/apply-labels ]; then
      echo "<4>SELinux is active from the next boot on (the running system was booted without it)"
      exit 0
    fi
  '';

  # Who gets the administrators' notices at login: root, wheel, and the users
  # and groups the rules of sudo, sudo-rs and doas name. A rule that names a
  # user or group by number, or one in sudo's extraConfig text, is not seen.
  adminRules =
    lib.optionals config.security.sudo.enable config.security.sudo.extraRules
    ++ lib.optionals (config.security.sudo-rs.enable or false) config.security.sudo-rs.extraRules
    ++ lib.optionals config.security.doas.enable config.security.doas.extraRules;
  adminNames =
    attr: lib.unique (lib.filter lib.isString (lib.concatMap (rule: rule.${attr} or [ ]) adminRules));
  # A shell `case` pattern that matches " NAME " for each of `names`
  namePattern =
    names: lib.concatMapStringsSep " | " (n: "*${lib.escapeShellArg " ${n} "}*") (lib.unique names);

  # The notices at the start of an interactive shell (environment.
  # interactiveShellInit), to stderr; the cheap tests first. The relabel
  # notices and the permissive reminder go to root and to administrators
  # (adminRules), who use sudo and seldom open a root shell. The trigger they
  # name is the one a tmpfs root keeps (/.autorelabel is lost at shutdown).
  # checks.login-notice (flake.nix) runs it on a fake tree (the paths below).
  noticeHook = ''
    if [ -t 2 ] && [ -z "''${__SELINUX_NOTICE_DONE:-}" ]; then export __SELINUX_NOTICE_DONE=1; ${loginNotice}; fi
  '';
  loginNotice = pkgs.writeScript "selinux-login-notice" ''
    #!${pkgs.runtimeShell}
    sys=/sys/fs/selinux
    state=/var/lib/selinux
    booted=/run/booted-system
    check=/run/selinux-self-check
    # (made in the initrd)
    first=${firstBootCover}
    unlabelled=${labelFailed}
    enforce=
    [ -r $sys/enforce ] && read -r enforce < $sys/enforce
    if [ -e $state/relabel-pending ] || [ -e $state/relabel-gave-up ] \
      || [ -e $state/relabel-failures ] || [ -e $check ] \
      || { [ ${modeBit} = 0 ] && [ "$enforce" = 0 ]; }; then
      admin=
      case " $(id -un 2>/dev/null) " in
        ${namePattern ([ "root" ] ++ adminNames "users")}) admin=1 ;;
      esac
      case " $(id -Gn 2>/dev/null) " in
        ${namePattern ([ "wheel" ] ++ adminNames "groups")}) admin=1 ;;
      esac
      if [ -n "$admin" ]; then
        if [ -e $state/relabel-pending ]; then
          echo "Note: SELinux file contexts changed for paths too broad to relabel on a switch (/var/lib/selinux/relabel-pending). To apply them: sudo touch /var/lib/selinux/autorelabel and reboot. A full relabel resets labels set by hand (chcon). Container volumes (:z, :Z) keep theirs." >&2
        fi
        # (asked for already: the next boot does it)
        if [ -e $state/relabel-gave-up ] && [ ! -e $state/autorelabel ]; then
          echo "WARNING: the SELinux relabel of all file systems failed and is not tried again (/var/lib/selinux/relabel-gave-up). Files may lack labels. To try again: sudo touch /var/lib/selinux/autorelabel and reboot." >&2
        fi
        if [ -e $state/relabel-failures ]; then
          echo "Note: the SELinux relabel could not label some files (listed in /var/lib/selinux/relabel-failures). They show up as denials. Once they are fixed, a full relabel clears the list: sudo touch /var/lib/selinux/autorelabel and reboot." >&2
        fi
        if [ -e $check ]; then
          echo "Note: some services do not run in the SELinux domain the build expected. To see which: sudo selinux-audit" >&2
        fi
        # permissive as configured
        if [ ${modeBit} = 0 ] && [ "$enforce" = 0 ]; then
          echo "Note: SELinux is permissive, as configured: it logs what it would deny and enforces nothing. To see what it would deny: sudo selinux-why" >&2
        fi
      fi
    fi
    if [ -z "$enforce" ]; then
      # as selinux-inactive: after the first switch to SELinux, expected
      if [ ! -e $booted/selinux/apply-labels ]; then
        echo "Note: SELinux is configured and starts with the next boot: reboot to activate it." >&2
      else
        echo "WARNING: SELinux is configured but not active. See: systemctl status selinux-inactive" >&2
      fi
    elif [ "$enforce" = 0 ] && [ ${modeBit} = 1 ] && [ -e $first ]; then
      echo "Note: SELinux is not enforcing yet. This boot labelled the files for the first time and only logs what it would deny. Reboot to turn enforcing on. Before that, run sudo selinux-why and try a login over SSH." >&2
      if [ -e $unlabelled ] || { [ -x $state ] && { [ ! -e $state/.relabelled ] || [ -e $state/relabel-gave-up ]; }; }; then
        echo "WARNING: labelling the files failed. The next boot enforces all the same, which can keep you from logging in. Before you reboot: sudo journalctl -b -u selinux-label -u selinux-relabel -u selinux-relabel-mounts" >&2
      fi
    elif [ "$enforce" != ${modeBit} ]; then
      if [ "$enforce" = 1 ]; then now=enforcing; else now=permissive; fi
      echo "Note: SELinux runs $now, the configuration says ${cfg.mode}" >&2
    fi
    exit 0
  '';

  # A tool of tools/, with the helpers it shares (tools/selinux_lib.py) next to
  # it, and nothing else of tools/: an edit to one tool rebuilds only what runs it.
  tool =
    name:
    "${
      lib.fileset.toSource {
        root = ../tools;
        fileset = lib.fileset.unions [
          (../tools + "/${name}")
          ../tools/selinux_lib.py
        ];
      }
    }/${name}";

  # login mappings that name a user (not `__default__`, not a `%group`)
  userLogins = lib.filterAttrs (name: _: name != "__default__" && !lib.hasPrefix "%" name) cfg.logins;
  # The groups named by `%group` mappings, and their declared members that get
  # file contexts of their own (home, /run/user/<uid>): normal users with a uid,
  # not named by a mapping of their own. A system user's home keeps the policy's
  # label.
  loginGroupNames = map (lib.removePrefix "%") (
    lib.filter (lib.hasPrefix "%") (lib.attrNames cfg.logins)
  );
  membersOf =
    g:
    lib.attrNames (
      lib.filterAttrs (
        n: u:
        n != "root" && (u.enable or true) && u.isNormalUser && u.uid != null && lib.elem g (groupsOf n u)
      ) config.users.users
    );
  groupLoginMembers = lib.filter (n: !(userLogins ? ${n})) (
    lib.unique (lib.concatMap membersOf loginGroupNames)
  );
  # Logins mapped to staff_u, the confined administrators: sudo takes them
  # to sysadm_r (sudoRoleConfig below).
  staffLogins = lib.filterAttrs (_: seuser: seuser == "staff_u") cfg.logins;

  # The groups a declared user is in, as Nix's `@group` entries and seusers'
  # `%group` mappings see them.
  groupsOf =
    name: user:
    [ user.group ]
    ++ user.extraGroups
    ++ lib.attrNames (lib.filterAttrs (_: g: lib.elem name g.members) config.users.groups);
  # The SELinux user pam_selinux gives a declared user: their own mapping, else
  # that of the first mapped group of theirs, else __default__. libselinux
  # takes the first `%group` line of seusers that matches, and seusers keeps
  # the order of seusers.local, which is that of the attribute names (byte
  # order: `%admins` before `%wheel`).
  seuserOf =
    name: user:
    let
      g = lib.findFirst (g: lib.elem g (groupsOf name user)) null loginGroupNames;
    in
    cfg.logins.${name}
      or (if g == null then cfg.logins.__default__ or "unconfined_u" else cfg.logins."%${g}");
  # Whether that is a confined one. Only logins: system users run as what their
  # unit says, and root keeps Nix whatever it is mapped to (nixos-rebuild needs it).
  confinedLogin =
    name: user:
    name != "root"
    && (cfg.logins ? ${name} || user.isNormalUser)
    && seuserOf name user != "unconfined_u";
  confinedLogins = lib.attrNames (lib.filterAttrs confinedLogin config.users.users);
  # Logins (normal users, not named by a mapping of their own) in more than one
  # mapped `%group`, with those groups. libsemanage refuses the policy for a
  # member with a uid (genhomedircon: "Add an explicit mapping"): an
  # assertion. Without a uid, the first group wins (seuserOf): a warning when
  # the groups map to different SELinux users.
  loginGroupClashes = lib.filterAttrs (_: gs: lib.length gs > 1) (
    lib.mapAttrs (n: u: lib.filter (g: lib.elem g (groupsOf n u)) loginGroupNames) (
      lib.filterAttrs (
        n: u: n != "root" && (u.enable or true) && u.isNormalUser && !(userLogins ? ${n})
      ) config.users.users
    )
  );
  loginGroupConflicts = lib.filterAttrs (n: _: config.users.users.${n}.uid != null) loginGroupClashes;
  loginGroupShadows = lib.filterAttrs (
    n: gs:
    config.users.users.${n}.uid == null && lib.length (lib.unique (map (g: cfg.logins."%${g}") gs)) > 1
  ) loginGroupClashes;
  describeClashes =
    c:
    lib.concatStringsSep "; " (
      lib.mapAttrsToList (
        n: gs: "${n} is in the mapped groups ${lib.concatMapStringsSep ", " (g: "%${g}") gs}"
      ) c
    );
  # A logins key as a sudoers name: special characters backslash-escaped, a
  # group's `%` kept. Line breaks, tabs and `ALL` are refused (assertions).
  sudoersName =
    n:
    let
      esc = lib.escape [
        "\\"
        " "
        ","
        ":"
        "="
        "!"
        "#"
        "%"
        "("
        ")"
        "\""
      ];
      # a name like an alias (ADMIN, ALL) would be read as one; `\A` is a name
      plain = n: if builtins.match "[A-Z][A-Z0-9_]*" n != null then "\\" + n else esc n;
    in
    if lib.hasPrefix "%" n then "%" + esc (lib.removePrefix "%" n) else plain n;
  # sudoers lines that take staff_u's sudo to sysadm_r. A sudoers rule names
  # users or groups, not SELinux users, so each staff_u login is named. A
  # declared user gets a line of its own when it resolves to staff_u (by its
  # name, a `%group` or __default__). For users that are not declared (LDAP,
  # created imperatively), a `%group` or __default__ mapped to staff_u becomes a
  # line for that group or for ALL, with every declared user and every mapping
  # that resolves to another SELinux user taken out: sudo would refuse an
  # unconfined_u or user_u login the role, and so fail completely. Declared
  # system users get no line unless they have a login shell and may use sudo
  # (wheel, a sudo rule): a daemon's sudo runs from system_u, which may not
  # have sysadm_r. A named line still fails for sudo
  # run by a service as that user (root mapped to staff_u, a service with
  # User= a staff_u login). Root stays unconfined_u unless named (Fedora's
  # seusers maps it).
  # Whether a declared user has a shell to log in with (not nologin, false).
  loginShell =
    u:
    let
      p = if u.useDefaultShell then "sh" else u.shell.shellPath or (toString u.shell);
    in
    p != "" && !(lib.hasSuffix "nologin" p || lib.hasSuffix "/false" p);
  sudoSeuserOf =
    name: user: if name == "root" then cfg.logins.root or "unconfined_u" else seuserOf name user;
  sudoRoleConfig =
    let
      role = "role=sysadm_r, type=sysadm_t";
      isStaff = s: s == "staff_u";
      declared = config.users.users;
      # (a system user with a login shell counts when it may use sudo: a
      # deploy account in wheel or named by a sudo rule; not a service
      # account that merely has a shell, such as postgres)
      sudoNames = adminNames "users";
      sudoGroups = [ "wheel" ] ++ adminNames "groups";
      mayUseSudo = n: u: lib.elem n sudoNames || lib.any (g: lib.elem g sudoGroups) (groupsOf n u);
      declaredStaff = lib.attrNames (
        lib.filterAttrs (
          n: u:
          (cfg.logins ? ${n} || u.isNormalUser || (loginShell u && mayUseSudo n u))
          && isStaff (sudoSeuserOf n u)
        ) declared
      );
      # everyone else, system users too: a daemon's sudo would ask for
      # system_u:sysadm_r, which the policy refuses, and so fail completely
      declaredOther = lib.filter (n: !(lib.elem n declaredStaff)) (lib.attrNames declared);
      groupMaps = lib.filterAttrs (n: _: lib.hasPrefix "%" n) cfg.logins;
      staffGroups = lib.attrNames (lib.filterAttrs (_: isStaff) groupMaps);
      otherGroups = lib.attrNames (lib.filterAttrs (_: s: !isStaff s) groupMaps);
      # (a member of `%g` who is also in a group of another SELinux user that
      # comes first in seusers gets that user, see seuserOf)
      # sudoers user lists: the last item that matches decides, so the
      # exceptions (`!name`) come last.
      except = names: lib.concatMapStrings (n: ",!${sudoersName n}") names;
      line = list: "Defaults:${list} ${role}\n";
      # the declared users in group `%g` (its own mapping does the rest)
      members = g: lib.filter (n: lib.elem (lib.removePrefix "%" g) (groupsOf n declared.${n}));
    in
    lib.concatMapStrings (n: line (sudoersName n)) declaredStaff
    + lib.concatMapStrings (
      g: line "${sudoersName g}${except (members g declaredOther ++ lib.filter (h: h < g) otherGroups)}"
    ) staffGroups
    + lib.optionalString (isStaff (cfg.logins.__default__ or "unconfined_u")) (
      line "ALL${except (declaredOther ++ otherGroups)}"
    );
  # Administrators (wheel, or named by a rule of sudo, sudo-rs or doas) whose
  # login is an SELinux user without an administrator role: sudo leaves them
  # user_t (guest_t, xguest_t), so once enforcing `sudo nixos-rebuild` fails
  # for them. Named in a warning; an assertion in enforcing mode when they
  # include everyone who may run any command or nixos-rebuild as root
  # (fullAdmins) and root has no way in either (users.mutableUsers = false, no
  # password, no SSH key). staff_u is one of them where sudo does not give it
  # the role (sudoGivesRole): doas changes none. (With sudo-rs a staff_u login
  # stops the evaluation anyway.)
  noAdminRole = [
    "user_u"
    "guest_u"
    "xguest_u"
  ];
  lockedOutAdmins = lib.optionals (adminRules != [ ] || config.security.sudo.enable) (
    lib.attrNames (
      lib.filterAttrs (
        n: u:
        n != "root"
        && (u.enable or true)
        && (cfg.logins ? ${n} || u.isNormalUser || loginShell u)
        && (
          lib.elem n (adminNames "users")
          || lib.any (g: lib.elem g ([ "wheel" ] ++ adminNames "groups")) (groupsOf n u)
          || mayAll adminRules n u
        )
        && (
          lib.elem (seuserOf n u) noAdminRole
          || (
            seuserOf n u == "staff_u"
            && !(config.security.sudo-rs.enable or false)
            && config.security.doas.enable
            && mayAll config.security.doas.extraRules n u
            && !(sudoGivesRole n u)
          )
        )
      ) config.users.users
    )
  );
  # Whether sudo lets a user do what makes them an administrator, so that as
  # staff_u they keep it: all of it if a doas rule allows any command.
  sudoGivesRole =
    n: u:
    let
      inherit (config.security) sudo doas;
      named = r: lib.elem n r.users || inGroups r.groups n u;
    in
    sudo.enable
    && (
      sudoUnread
      || mayAll sudo.extraRules n u
      || (
        !(doas.enable && mayAll doas.extraRules n u)
        && (lib.elem "wheel" (groupsOf n u) || lib.any named sudo.extraRules)
      )
    );
  # A rule written as text (security.sudo.extraConfig) is not read here. With
  # one, a staff_u login passes for one that sudo gives its role: no build
  # stops, and no advice takes a confinement away, because of a guess.
  sudoUnread = lib.any (
    line:
    let
      l = lib.trim line;
    in
    l != ""
    && !(lib.hasPrefix "Defaults" l)
    # a comment, but not "#1000 ALL=..." (a user by number) or #include
    && (!(lib.hasPrefix "#" l) || builtins.match "#(include|[0-9]).*" l != null)
  ) (lib.splitString "\n" (lib.replaceStrings [ "\\\n" ] [ " " ] config.security.sudo.extraConfig));
  # Whether a user is in one of a rule's groups, given by name or by number
  inGroups =
    groups: n: u:
    lib.any (
      g:
      lib.elem g groups
      || (config.users.groups.${g}.gid or null) != null && lib.elem config.users.groups.${g}.gid groups
    ) (groupsOf n u);
  # Who may run any command, or nixos-rebuild, as root by a rule (wheel has one
  # by default), not only other commands or as another user.
  mayAll =
    rules: n: u:
    let
      all =
        c:
        c == "ALL"
        || (!lib.hasPrefix "!" c && baseNameOf (lib.head (lib.splitString " " c)) == "nixos-rebuild");
    in
    lib.any (
      r:
      (
        lib.any (x: x == n || x == "ALL" || (u.uid != null && x == u.uid)) r.users || inGroups r.groups n u
      )
      && (
        if r ? commands then
          lib.any (c: all (c.command or c)) r.commands
          && lib.elem (lib.head (lib.splitString ":" r.runAs)) [
            "ALL"
            "root"
          ]
        else
          (r.cmd == null || all r.cmd)
          && lib.elem r.runAs [
            null
            "root"
          ]
      )
    ) rules;
  fullAdmins = lib.filterAttrs (
    n: u:
    n != "root"
    && (u.enable or true)
    && (cfg.logins ? ${n} || u.isNormalUser || loginShell u)
    && mayAll adminRules n u
  ) config.users.users;
  # Those who keep an administrator role and can log in. (staff_u gets the
  # role from sudo only: doas changes none.)
  keptAdmins = lib.filterAttrs (
    n: u:
    !(lib.elem (seuserOf n u) noAdminRole)
    && loginShell u
    && hasLogin u
    && (
      seuserOf n u != "staff_u"
      || (config.security.sudo.enable && mayAll config.security.sudo.extraRules n u)
    )
  ) fullAdmins;
  lockout =
    cfg.mode == "enforcing"
    && !rootWayIn
    && keptAdmins == { }
    && lib.any (n: fullAdmins ? ${n}) lockedOutAdmins;
  # A password or an SSH key (or one could be set by passwd)
  hasLogin =
    u:
    let
      # a hash that starts with ! or * locks the account
      hash = h: h != null && h != "" && !(lib.hasPrefix "!" h || lib.hasPrefix "*" h);
    in
    config.users.mutableUsers
    || u.password != null
    || u.initialPassword != null
    || (u.hashedPasswordFile or null) != null
    || hash u.hashedPassword
    || hash u.initialHashedPassword
    || u.openssh.authorizedKeys.keys != [ ]
    || u.openssh.authorizedKeys.keyFiles != [ ];
  rootWayIn =
    let
      root = config.users.users.root;
    in
    !(lib.elem (sudoSeuserOf "root" root) noAdminRole) && hasLogin root;
  lockoutMessage =
    n:
    let
      u = config.users.users.${n};
      seuser = seuserOf n u;
      makes = "security.selinux.logins makes ${n} (an administrator) ${seuser}, which";
    in
    if sudoGivesRole n u then
      "${makes} sudo gives no administrator role: in enforcing mode ${n} loses `sudo nixos-rebuild`. Map ${n} to staff_u (a confined administrator) or unconfined_u: security.selinux.logins.${n} = \"staff_u\";"
    else
      "${makes} ${
        if seuser == "staff_u" then
          "gets its administrator role from sudo only"
        else
          "has no administrator role"
      }: in enforcing mode ${n} can't administer the system. Map ${n} to unconfined_u: security.selinux.logins.${n} = \"unconfined_u\"; As staff_u (a confined administrator) ${n} needs security.sudo.enable = true and a sudo rule for any command. doas and sudo-rs change no role.";

  # Whether a nix.conf user list (allowed-users, trusted-users) lets a user in.
  admits =
    entries: name: user:
    lib.any (
      e:
      e == "*"
      || e == name
      || (lib.hasPrefix "@" e && lib.elem (lib.removePrefix "@" e) (groupsOf name user))
    ) entries;
  # The words of a nix.conf setting as the daemon reads them: nix.settings,
  # then the lines of nix.extraOptions, which come after them (for a list the
  # last allowed-users or trusted-users line wins, extra- lines add; for a
  # boolean the last word wins). Nix splits a line on blanks after cutting it
  # at `#`, and a value into words the same way. Not seen here: files an
  # `include` line names, and nix.conf set by other means.
  nixConfWords =
    key:
    let
      words = s: lib.filter (w: lib.isString w && w != "") (builtins.split "[ \t\r]+" s);
      fromLine =
        line:
        let
          w = words (lib.head (lib.splitString "#" line));
        in
        lib.optionals (lib.length w >= 2 && lib.head w == key && lib.elemAt w 1 == "=") (lib.drop 2 w);
    in
    lib.concatMap (v: words (if lib.isBool v then lib.boolToString v else toString v)) (
      lib.toList (config.nix.settings.${key} or [ ])
    )
    ++ lib.concatMap fromLine (lib.splitString "\n" config.nix.extraOptions);
  # A boolean nix.conf setting; Nix reads true, yes and 1 as true.
  nixConfBool =
    key: default:
    let
      w = nixConfWords key;
    in
    if w == [ ] then
      default
    else
      lib.elem (lib.last w) [
        "true"
        "yes"
        "1"
      ];

  nixosFc = pkgs.writeText "nixos.fc" ''
    # NixOS specific file contexts: upstream's types, and those of the policy
    # text below (the store's, Nix's own).

    /nix			-d	gen_context(system_u:object_r:${storeType},s0)
    /nix/store		-d	gen_context(system_u:object_r:${newPathType},s0)
    # The contents of the store are labelled by the NixOS labeller from a manifest
    # computed at build time, so restorecon and systemd must leave them alone.
    /nix/store/.+			<<none>>

    # Nix state. Profiles and GC roots are symlinks into the store that every
    # program follows, so they get the store type; the daemon socket is created by
    # systemd like any socket under /run.
    /nix/var(/.*)?			gen_context(system_u:object_r:var_lib_t,s0)
    /nix/var/nix/profiles(/.*)?	gen_context(system_u:object_r:${storeType},s0)
    /nix/var/nix/gcroots(/.*)?	gen_context(system_u:object_r:${storeType},s0)
    # The store labeller's records (tools/apply-labels.py). Root acts on what
    # they name, so they get Fedora's type for /var/lib/selinux, which only
    # root's admin and policy tools write. Many daemons may write var_lib_t.
    /nix/var/nix/selinux(/.*)?	gen_context(system_u:object_r:semanage_store_t,s0)
    # Nix's database says which store paths are valid and what refers to them
    # (see nix_db_t in the policy text).
    /nix/var/nix/db(/.*)?		gen_context(system_u:object_r:nix_db_t,s0)
    /nix/var/nix/daemon-socket(/.*)?	gen_context(system_u:object_r:${
      if nixDomain then "nix_var_run_t" else "var_run_t"
    },s0)
    ${lib.optionalString nixDomain ''
      # nix-daemon is the multi-call program nix. The module states that
      # equivalence (fhsEquivalents); this is the name it is looked up under.
      /usr/bin/nix-daemon	--	gen_context(system_u:object_r:nix_daemon_exec_t,s0)
    ''}
    /nix/var/log(/.*)?		gen_context(system_u:object_r:var_log_t,s0)
    ${lib.optionalString acmeLabels ''
      # NixOS' ACME module: the type Fedora gives /etc/letsencrypt/live and
      # /var/lib/letsencrypt. What only the client uses gets the type of
      # certmonger's state, which few domains may read: the account keys and
      # the client's own copies of the certificates' keys (.lego), and the key
      # of the authority for the first, self-signed certificates (.minica).
      # The certificates' own keys have a type of their own (nixos_acme_key_t
      # in the policy text).
      ${acmeDir}(/.*)?	gen_context(system_u:object_r:cert_t,s0)
      ${acmeDir}/[^/]+/(key|full)\.pem	--	gen_context(system_u:object_r:nixos_acme_key_t,s0)
      ${acmeDir}/\.lego(/.*)?	gen_context(system_u:object_r:certmonger_var_lib_t,s0)
      ${acmeDir}/\.minica(/.*)?	gen_context(system_u:object_r:certmonger_var_lib_t,s0)
    ''}
    ${lib.optionalString (labelledSecretDirs != [ ]) ''
      # The secrets of sops-nix and agenix (labelSecrets). File contexts and not
      # an alias, so that a line of the user's own for a file in it holds.
      ${lib.concatMapStringsSep "\n" (
        dir: "${lib.escapeRegex dir}(/.*)?	gen_context(system_u:object_r:nixos_secret_t,s0)"
      ) labelledSecretDirs}
    ''}
    ${lib.optionalString nixBuildDomain ''
      # Builds' directories (build-dir): what the build makes, like the
      # sandbox's chroot in the store, is born with a new store path's type.
      ${lib.escapeRegex nixBuildDir}(/.*)?	gen_context(system_u:object_r:${newPathType},s0)
    ''}
    ${lib.optionalString (nixBuildCache != null) ''
      # The compiler cache builds share (programs.ccache): what they write
      # there is as what they write in their build directories.
      ${lib.escapeRegex nixBuildCache}(/.*)?	gen_context(system_u:object_r:${newPathType},s0)
    ''}

    # Wine's NT synchronisation (nixos_ntsync_device_t in the policy text)
    /dev/ntsync	-c	gen_context(system_u:object_r:nixos_ntsync_device_t,s0)

    # Symlinks into the store that everything resolves.
    /run/current-system	-l	gen_context(system_u:object_r:${storeType},s0)
    /run/booted-system	-l	gen_context(system_u:object_r:${storeType},s0)

    # Fedora has this for /var/lib/private/systemd/journal-upload only, which is
    # looked up under this name here (privateDirs)
    /var/lib/systemd/journal-upload(/.*)?	gen_context(system_u:object_r:systemd_journal_upload_var_lib_t,s0)

    # openresolv state (NixOS default resolver configuration tool)
    /run/resolvconf(/.*)?		gen_context(system_u:object_r:net_conf_t,s0)
    # State of NixOS scripted networking. Without an entry (and the tmpfiles
    # line that goes with it) the directory gets dnsmasq_var_run_t: upstream has
    # a named type transition for a directory called network created in /run.
    /run/nixos/network(/.*)?	gen_context(system_u:object_r:net_conf_t,s0)

    # nftables' state (networking.nftables: RuntimeDirectory=nftables). The
    # unit's scripts write the deletions file there and nft (iptables_t) reads
    # it when the unit stops. Without an entry the directory is var_run_t and
    # the file initrc_var_run_t, which iptables_t may not read.
    /run/nftables(/.*)?		gen_context(system_u:object_r:iptables_var_run_t,s0)
    # boot.plymouth links these to /etc (tmpfiles L+); plymouthd_t may read
    # links of /etc but not of its own run directory.
    /run/plymouth/(themes|plugins|plymouthd\.defaults)	-l	gen_context(system_u:object_r:etc_t,s0)
    ${lib.optionalString config.services.samba.enable ''
      # nixpkgs' Samba has its pid files in /run/samba, Fedora's in /run
      /run/samba/samba-(dcerpcd|bgqd)\.pid	--	gen_context(system_u:object_r:samba_dcerpcd_var_run_t,s0)
    ''}
    ${lib.optionalString config.power.ups.enable ''
      # NixOS has NUT's sockets and pid files in /var/lib/nut. Only the
      # configuration with the passwords is in /run/nut, where a script of the
      # units writes it: NUT's daemons may read it, as in /etc/ups, but neither
      # change it nor put another directory in its place.
      /var/lib/nut(/.*)?	gen_context(system_u:object_r:nut_var_run_t,s0)
      /run/nut	-d	gen_context(system_u:object_r:nut_conf_t,s0)
      /run/nut/.*	gen_context(system_u:object_r:nut_conf_t,s0)
    ''}

    ${lib.optionalString config.services.ddclient.enable ''
      # Its configuration with the password, which a script writes before each run
      /run/ddclient(/.*)?	gen_context(system_u:object_r:ddclient_var_run_t,s0)
    ''}
    ${lib.optionalString config.hardware.sensor.hddtemp.enable ''
      # The list of drives that hddtemp's start script writes for it
      /var/lib/hddtemp(/.*)?	gen_context(system_u:object_r:hddtemp_etc_t,s0)
    ''}
    ${lib.optionalString (config.networking.wg-quick.interfaces != { }) ''
      # The tunnel's configuration (configFile), which the unit's script copies
      # there for wg-quick. The private key is in it.
      /run/wg-quick-[^/]+(/.*)?	gen_context(system_u:object_r:nixos_wireguard_conf_t,s0)
    ''}
    ${lib.optionalString config.services.nagios.enable ''
      # Fedora's own line for it comes before the one for all plugins and does not
      # count. In nagios_t it may not run ping.
      /usr/lib/nagios/plugins/check_ping	--	gen_context(system_u:object_r:nagios_services_plugin_exec_t,s0)
    ''}
    ${lib.optionalString config.services.openntpd.enable ''
      # OpenNTPD's control socket
      /run/ntpd\.sock	-s	gen_context(system_u:object_r:ntpd_var_run_t,s0)
    ''}

    # setuid wrappers: transparent launchers. The real program in the store carries
    # the entrypoint type, so the domain transition happens there.
    /run/wrappers(/.*)?		gen_context(system_u:object_r:bin_t,s0)
    # systemd-sleep's hooks (nixos_sleep_hook_exec_t in the policy text)
    /etc/systemd/system-sleep/.+	--	gen_context(system_u:object_r:nixos_sleep_hook_exec_t,s0)

    ${cfg.policy.extraFileContexts}
  '';

  nixosTe = pkgs.writeText "nixos.te" (
    ''
      policy_module(nixos, 0.2.0)

      gen_require(`
      	attribute domain;
      	type init_t, initrc_t;
      	type ${storeType};
      	class process2 nnp_transition;
      ')

      ########################################
      # Consequences of the NixOS layout. Each rule is general: none of them
      # names a package or a service.

      # NixOS service modules set NoNewPrivileges= far more often than the unit
      # files the upstream policy was written against. The service manager
      # entering the service's own domain is not a privilege gain.
      ${
        {
          all = "allow domain domain:process2 nnp_transition;";
          # Login users' processes keep NNP's meaning: what a sandboxed
          # application (bubblewrap, a browser's sandbox) starts stays in its
          # domain.
          services = ''
            gen_require(`
            	attribute userdomain;
            ')
            allow { domain -userdomain } domain:process2 nnp_transition;
          '';
          init = "allow { init_t initrc_t } domain:process2 nnp_transition;";
        }
        .${cfg.policy.nnpTransitions}
      }

      # Shared libraries carry the store type too, and upstream lets every
      # domain map libraries (libs_use_shared_libs(domain)).
      allow domain ${storeType}:file { execute map };
      # Watching immutable directories is harmless (dbus-broker watches its
      # configuration directories, which are store paths here).
      allow domain ${storeType}:dir watch;

      ########################################
      # Two tiers of store content. ${storeType} is installed software: the
      # closure of every system generation that was activated on this machine.
      # nix_store_t is the rest of the store, which any user of the Nix daemon
      # can fill with whatever they like; with two tiers a new store path is
      # born with it. Declared with one tier too, so that store content a
      # two-tier generation labelled never carries a type the policy does not
      # know (the labeller raises it to ${storeType} there).
      type nix_store_t;
      files_type(nix_store_t)

      # The store is world-readable by design, so reading is for everyone.
      allow domain nix_store_t:dir list_dir_perms;
      allow domain nix_store_t:file { read_file_perms map };
      allow domain nix_store_t:lnk_file read_lnk_file_perms;

      ########################################
      # Nix's database (/nix/var/nix/db). In var_lib_t about 190 confined
      # domains could create entries in it, and nfsd_t and rpcd_t write its
      # files. Root's unconfined domains (the daemon, its hooks, services,
      # unconfined_t, sysadm_t) have every file type and need no rule. A
      # confined login has no access, unless it may use the Nix daemon
      # (nixForConfinedLogins): then it may read, below.
      # Not Fedora's rpm_var_lib_t: logins, containers and snmpd_t may read
      # that, and Red Hat's tools write it. A security file, as
      # semanage_store_t is, so that rules and booleans for every ordinary
      # file (chronyc_t, samba_export_all_rw) leave it out. What may write
      # every file but passwords still can: tmpfiles, rsync_full_access.
      type nix_db_t;
      files_security_file(nix_db_t)
      # As with ordinary files, systemd may mount it in a unit's sandbox
      # (ReadWritePaths=, BindPaths=, as nixpkgs' harmonia has it): a security
      # file is left out of the rule for those.
      allow init_t nix_db_t:{ dir file } mounton;
      ${lib.optionalString cfg.nixForConfinedLogins ''
        # Programs that compare systems read it themselves (nh, dix), which the
        # daemon would tell them too, only slower. For SQLite's write-ahead log
        # a reader maps and locks the log's index (db.sqlite-shm), read-only as
        # the file modes have it for everyone but root.
        gen_require(`
        	attribute user_usertype, staff_usertype;
        ')
        allow { user_usertype staff_usertype } nix_db_t:dir list_dir_perms;
        allow { user_usertype staff_usertype } nix_db_t:file { read_file_perms map };
      ''}

      ########################################
      # The secrets of sops-nix and agenix (labelSecrets), read by the domains
      # in secretReaders. Not Fedora's cert_t, which about 610 confined domains
      # may read, confined logins and virtual machines among them. A security
      # file, so that rules and booleans for every ordinary file leave it out.
      type nixos_secret_t;
      files_security_file(nixos_secret_t)
      # systemd reads them for a unit (EnvironmentFile=, LoadCredential=) and
      # mounts them in its sandbox (BindReadOnlyPaths=).
      allow init_t nixos_secret_t:{ dir file } mounton;
      # Passing through the directory is for everyone, as its mode allows: a
      # secret in it with a label of its own is open to who may read that.
      allow domain nixos_secret_t:dir search_dir_perms;
      gen_require(`
      	${
         lib.concatMapStringsSep "\n\t" (
           name: "${if lib.hasSuffix "_t" name then "type" else "attribute"} ${name};"
         ) secretReaders
       }
      ')
      allow { ${toString secretReaders} } nixos_secret_t:dir list_dir_perms;
      allow { ${toString secretReaders} } nixos_secret_t:file { read_file_perms map };
      allow { ${toString secretReaders} } nixos_secret_t:lnk_file read_lnk_file_perms;

      ########################################
      # The keys of security.acme's certificates (key.pem, and full.pem with the
      # certificate in it). In cert_t, as the certificates are, confined logins,
      # virtual machines and builds could read them too, as far as the file modes
      # allow. The same domains read them as the secrets above. Not the same
      # type: a label or a boolean for one of the two is not for the other.
      type nixos_acme_key_t;
      files_security_file(nixos_acme_key_t)
      allow init_t nixos_acme_key_t:file mounton;
      allow { ${toString secretReaders} } nixos_acme_key_t:file { read_file_perms map };
    ''
    + lib.optionalString twoTier ''

      # Running it is for domains that are not confined with respect to files
      # (they may execute any file type already), and for login users, under
      # the booleans that say whether they may run content of their own home
      # directories.
      #
      # Deliberately not for the service manager: as on other distributions
      # with a program in somebody's home directory, `systemd-run <path>` does
      # not work on it directly, only through a launcher that is installed
      # software (`systemd-run env <path>`). In return a system program whose
      # label got lost fails to start instead of starting unconfined.
      gen_require(`
      	attribute user_usertype, staff_usertype, sysadm_usertype, guest_usertype, xguest_usertype;
      	bool user_exec_content, staff_exec_content, sysadm_exec_content, guest_exec_content, xguest_exec_content;
      ')
      ${lib.concatMapStrings
        (role: ''
          tunable_policy(`${role}_exec_content',`
          	can_exec(${role}_usertype, nix_store_t)
          ')
        '')
        [
          "user"
          "staff"
          "sysadm"
          "guest"
          "xguest"
        ]
      }
    ''
    + ''

      # NixOS ships a tmpfiles rule that marks /var/empty immutable.
      gen_require(`
      	type systemd_tmpfiles_t;
      ')
      allow systemd_tmpfiles_t self:capability linux_immutable;

      # PrivateTmp= is set on far more NixOS units than on upstream's, and
      # NixOS builds some daemons to keep their scratch directories in /tmp
      # because of it (nginx: /tmp/nginx_*; Fedora: /var/lib/nginx/tmp). When
      # such a unit stops, systemd removes its private /tmp with everything the
      # service left there. Upstream allows that type by type, and mostly for
      # files only.
      gen_require(`
      	attribute tmpfile;
      ')
      delete_dirs_pattern(init_t, tmpfile, tmpfile)
      delete_files_pattern(init_t, tmpfile, tmpfile)
      delete_lnk_files_pattern(init_t, tmpfile, tmpfile)
      delete_fifo_files_pattern(init_t, tmpfile, tmpfile)
      delete_sock_files_pattern(init_t, tmpfile, tmpfile)

      # NixOS' units have systemd make their directories (StateDirectory=,
      # CacheDirectory=, LogsDirectory=). When one belongs to another user than
      # the unit's, after a restored backup or because a script of the unit
      # changed it (dnsmasq), systemd gives it and everything in it to the
      # unit's user. Fedora lets it do that with directories of nearly every
      # type (init_create_dirs), but not with what is in them.
      gen_require(`
      	attribute non_security_file_type;
      	bool init_create_dirs;
      ')
      tunable_policy(`init_create_dirs',`
      	allow init_t non_security_file_type:{ file lnk_file sock_file fifo_file } setattr;
      ')
      # The sockets of .socket units, which Fedora has below /run only: Incus'
      # are in /var/lib/incus, that of Nix' roots daemon in /nix/var/nix. (In
      # directories where it may make files at all, which are not all.)
      allow init_t non_security_file_type:sock_file { create setattr unlink write };
      # The links for DynamicUser= units: /var/log/<name> leads to
      # /var/log/private/<name>, and /run/<name> to /run/private/<name> with
      # RuntimeDirectoryPreserve=. (Every domain may read those in /var/lib,
      # /var/cache and /run.)
      gen_require(`
      	attribute daemon;
      	type var_log_t, var_run_t;
      ')
      allow daemon var_log_t:lnk_file read_lnk_file_perms;
      allow init_t var_run_t:lnk_file create;

      ########################################
      # Programs that change their own code pages (text relocations; a runtime
      # that patches a private copy of its file, as Bun's single-file
      # executables do: Claude Code). On Fedora a login installs those in its
      # home directory, where selinuxuser_execmod (on by default) lets user_t
      # and staff_t do this (user_home_type); on NixOS what a login installs is
      # in the store. The same boolean, for the store's types.
      # (Libraries have the store's types too.)
      gen_require(`
      	type user_t, staff_t, bin_t;
      	bool selinuxuser_execmod;
      ')
      tunable_policy(`selinuxuser_execmod',`
      	allow { user_t staff_t } { ${storeType} nix_store_t }:file execmod;
      ')

      ########################################
      # A confined login's own units with mount sandboxing (PrivateTmp=,
      # ProtectSystem=, InaccessiblePaths=: NixOS' systembus-notify, and many
      # user units of desktop packages). Its service manager runs in the
      # login's domain and builds the unit's mount namespace inside a user
      # namespace of its own, which Fedora allows (login_userdomain: mount,
      # cap_userns); it is refused three steps, and the unit fails to start:
      # the root it builds on, /run/systemd/mount-rootfs (init_var_run_t);
      # giving the unit's private /tmp the label of /tmp (tmp_t; created
      # user_tmp_t, which a login may relabel from); removing that directory
      # again when the unit stops. The mounts stay in the login's own mount
      # namespace. staff_t only: the label systemd gives that directory is
      # system_u's, and a change of a file's SELinux user is for domains in
      # can_change_object_identity, which user_t deliberately is not (on
      # Fedora, as here, user_u's own sandboxed units do not start).
      gen_require(`
      	type init_var_run_t, tmp_t;
      ')
      allow staff_t init_var_run_t:dir mounton;
      allow staff_t tmp_t:dir { relabelto rmdir };
      # Credentials in such a unit (ImportCredential=, SetCredential=): systemd
      # hides those of other units under a tmpfs of the sandbox and makes a
      # directory in it, onto which it binds the unit's own. The path is below
      # /run/systemd/mount-rootfs then, so the directory gets that type. The
      # login can't add files to a directory of this type.
      allow staff_t init_var_run_t:dir create;
      # Not PrivateDevices= and ProtectKernelTunables= (docs/recipes.md): the
      # first needs a tmpfs with the label of /dev, the second a mount on
      # /proc/kcore, for which Fedora's policy has a neverallow rule.

      ########################################
      # Programs that run0 starts. PID 1 starts them directly in the login's
      # domain, without a shell in between. Fedora allows that for bin_t, shells
      # and a few others, so that `run0 journalctl` is refused there too
      # (https://bugzilla.redhat.com/show_bug.cgi?id=2424625). Who may enter one
      # of these domains can already do so with a shell and start any of them.
      # PID 1 also has to execute the file, which Fedora allows for some types
      # only. It gets no execute_no_trans, so no unit runs them in init_t. The
      # three types are no programs, but Fedora has them in exec_type.
      gen_require(`
      	attribute login_userdomain, exec_type;
      	type init_t, nfs_t, cifs_t, httpd_sys_content_t;
      ')
      allow login_userdomain { exec_type -nfs_t -cifs_t -httpd_sys_content_t }:file entrypoint;
      allow init_t { exec_type -nfs_t -cifs_t -httpd_sys_content_t }:file { getattr open read execute map };
      # run0 and systemd-run from a staff_u login ask PID 1 for a unit without a
      # file, for which it checks "start" on the system itself, before polkit
      # asks for an administrator's password. That administrator may do the same
      # after sudo. user_t may not: Fedora gives user_u no way to root.
      gen_require(`
      	type staff_t;
      ')
      allow staff_t init_t:system start;

      ########################################
      # Mounts on a login's own configuration, cache and state directories
      # (~/.config, ~/.cache, ~/.local: config_home_t, cache_home_t,
      # gconf_home_t). Fedora lets a login mount on its home (user_home_t,
      # a mountpoint) and on ~/.local/share (data_home_t), not on these: a
      # bubblewrap sandbox binding ~/.config/dconf, and a user unit's
      # CacheDirectory=, StateDirectory= or LogsDirectory= under
      # ProtectHome=read-only (systemd makes them writable by a bind mount)
      # are refused and do not start. The mounts are in the login's own
      # mount namespace, on directories it may write anyway.
      gen_require(`
      	type config_home_t, cache_home_t, gconf_home_t;
      	attribute login_userdomain;
      ')
      allow login_userdomain { config_home_t cache_home_t gconf_home_t }:dir mounton;
      # The same for everything in the home that user_t and staff_t may write
      # (user_home_type), files and sockets too: a sandbox such as flatnix puts a
      # file of its own over ~/.config/user-dirs.dirs, hides ~/.local/share/flatpak
      # or ~/.gnupg and shares an agent's socket.
      gen_require(`
      	attribute user_home_type;
      	type user_t, staff_t;
      ')
      allow { user_t staff_t } user_home_type:{ dir file sock_file } mounton;
      # flatnix puts /dev/null where a file or a socket goes (X11's, PipeWire's)
      # and mounts it on top, so that it can tell its own mounts from others. A
      # mount takes a mount namespace of the login's own, and there Fedora lets it
      # cover all of /dev.
      gen_require(`
      	type null_device_t;
      ')
      allow { user_t staff_t } null_device_t:chr_file mounton;
      # Programs with a file system of their own as on other distributions
      # (nixpkgs' buildFHSEnv, flatnix) cover glibc's etc in the store. Fedora
      # lets a login mount on /usr, so on installed paths here. This is for the
      # store paths that a login has from elsewhere, such as its own profile, and
      # includes the directory /nix/store itself.
      allow { user_t staff_t } nix_store_t:dir mounton;

      ########################################
      # A confined login's transient and generated user units
      # (systemd-run --user, a desktop's app-*.scope; /run/user/<uid>/systemd,
      # user_tmp_t). Its user manager checks the login's start, stop and
      # status against the unit file's label; Fedora gives logins these on
      # unit files (systemd_unit_file_type) but not on user_tmp_t, so
      # `systemctl --user status` of such a unit is refused. The files are
      # the login's own: its user manager writes them in its runtime
      # directory. Not enable or disable, which these units have no use for.
      gen_require(`
      	type user_tmp_t;
      ')
      allow { user_t staff_t } user_tmp_t:service { start stop status reload };

      ########################################
      # Watching what does not change. Fedora lets a login watch /usr and
      # /etc (login_userdomain: usr_t, etc_t, locale_t), which an editor or a
      # desktop program does with its configuration and the time zone; on
      # NixOS those files are in the store (/etc's are links into it).
      gen_require(`
      	attribute login_userdomain;
      ')
      allow login_userdomain { nix_store_t ${storeType} }:{ dir file lnk_file } watch;
      # Also what services leave in /run, which Fedora lets a login read
      # (pidfile): a user's .path unit with PathChanged= on such a file.
      gen_require(`
      	attribute pidfile;
      ')
      allow login_userdomain pidfile:{ dir file } watch;

      ########################################
      # Admin prompts. polkit's helper checks the password for the agent that
      # shows the prompt. It used to be setuid and entered policykit_auth_t
      # from the login. Now systemd starts it for a connection to
      # /run/polkit/agent-helper.socket, also in policykit_auth_t (the socket
      # has that type too), and the agent has to reach that socket. For the
      # domains that Fedora lets start the helper: user_t and staff_t
      # (policykit_run_auth), sysadm_t and the greeter's.
      optional_policy(`
      	gen_require(`
      		type user_t, staff_t, sysadm_t, xdm_t;
      		type policykit_auth_t, policykit_var_run_t;
      	')
      	stream_connect_pattern({ user_t staff_t sysadm_t xdm_t }, policykit_var_run_t, policykit_var_run_t, policykit_auth_t)
      ')

      ########################################
      # What games and video of a confined login use.
      gen_require(`
      	type user_t, staff_t;
      ')
      # Wine's NT synchronisation. The device hands out objects that only its
      # opener has, through ioctls. Wine opens it for reading. Fedora has no
      # type for it (device_t).
      type nixos_ntsync_device_t;
      dev_node(nixos_ntsync_device_t)
      allow { user_t staff_t } nixos_ntsync_device_t:chr_file read_chr_file_perms;
      # Joysticks, which have the type of mice. The event devices of both, and
      # of keyboards, Fedora allows. Who may open one the file's mode says.
      dev_rw_mouse({ user_t staff_t })
      # Buffers shared with the GPU and the camera (/dev/udmabuf,
      # /dev/dma_heap).
      dev_rw_dma_dev({ user_t staff_t })
      # userfaultfd: without privileges the kernel gives one for faults in
      # user mode only (vm.unprivileged_userfaultfd = 0).
      kernel_userfaultfd_use({ user_t staff_t })

      ########################################
      # systemd-coredumpd (systemd 261, with Linux 6.19 and later): the kernel
      # hands a crash to its socket instead of starting systemd-coredump. The
      # socket is in the directory Fedora's policy has for it, for its
      # sock_file only. It also reads the size limit for core files of the
      # process that crashed.
      gen_require(`
      	type systemd_coredump_t, systemd_coredump_var_run_t;
      	attribute domain;
      ')
      manage_sock_files_pattern(systemd_coredump_t, systemd_coredump_var_run_t, systemd_coredump_var_run_t)
      allow systemd_coredump_t domain:process getrlimit;

      ########################################
      # journalctl may log, as a log client: systemd-run --wait --output=cat
      # (systemd 261 and later; nh runs switch-to-configuration that way)
      # starts journalctl --follow --synchronize-on-exit, which asks journald
      # over its Varlink socket to flush. Refused (Fedora: journalctl_t is no
      # syslog_client_type), it fails, and systemd-run waits for it forever:
      # an administrator's `nh os switch` never starts the switch. It then
      # tells systemd-run that it is ready (sd_notify, to a socket of the
      # login that ran systemd-run: the domains journalctl_t is entered from).
      gen_require(`
      	type journalctl_t, user_t, staff_t, sysadm_t;
      ')
      logging_send_syslog_msg(journalctl_t)
      allow journalctl_t { user_t staff_t sysadm_t }:unix_dgram_socket sendto;
    ''
    + ''

      ########################################
      # A login's session buses (<role>_dbusd_t). Fedora's session bus is
      # dbus-broker, which has the login's service manager start what it
      # activates, without a transition; NixOS' default is dbus-broker too.
      #
      # A dbus-daemon starts services itself, in the login's domain: the one
      # dbus-run-session starts (Home Manager starts one when the login has
      # none, as at boot). Without noatsecure that entry is a secure exec
      # (AT_SECURE), in which GLib ignores DBUS_SESSION_BUS_ADDRESS: the service
      # cannot reach the bus that started it. The bus is the login's own (the
      # login starts it and hands it its environment), so a secure exec
      # protects the login from nothing. Unconfined logins have this already
      # (unconfined_domain_type).
      # Per role: a session bus enters only its own role's login domain
      # (Fedora's userdom_noatsecure_login_userdomain would name every one).
      ${lib.concatMapStrings
        (role: ''
          optional_policy(`
          	gen_require(`
          		type ${role}_t, ${role}_dbusd_t;
          	')
          	allow ${role}_dbusd_t ${role}_t:process noatsecure;
          ')
        '')
        [
          "user"
          "staff"
          "sysadm"
          "xguest"
        ]
      }
      # NixOS puts ~/.nix-profile/share in XDG_DATA_DIRS, where a session bus
      # looks for services. The link is user_home_t: a session bus may follow
      # the links of the XDG directories (gnome_home_type: ~/.local, ~/.config)
      # and may manage user_home_t directories, but may not read this link.
      # Nix replaces the link through a temporary name, so no label by name
      # would hold.
      optional_policy(`
      	gen_require(`
      		attribute session_bus_type;
      	')
      	userdom_read_user_home_content_symlinks(session_bus_type)
      ')
    ''
    + lib.optionalString nixDomain ''

      ########################################
      # The Nix daemon. Unconfined, like every service the upstream policy
      # does not know, but in a domain of its own, so that there is a name for
      # "may talk to the Nix daemon": confined login users get that, without
      # getting access to every other unconfined service's sockets.
      type nix_daemon_t;
      type nix_daemon_exec_t;
      # What init_daemon_domain() declares, but not its transition: the
      # daemon's program is everybody's `nix` too, and only the daemon's own
      # unit enters nix_daemon_t (SELinuxContext=). Another service runs nix
      # as any other program: in unconfined_service_t when PID 1 starts it
      # (as Fedora does for bin_t), else in the domain that runs it.
      gen_require(`
      	attribute daemon, direct_init_entry;
      	type init_t, unconfined_service_t;
      ')
      typeattribute nix_daemon_t daemon;
      typeattribute nix_daemon_exec_t direct_init_entry;
      domain_type(nix_daemon_t)
      domain_entry_file(nix_daemon_t, nix_daemon_exec_t)
      unconfined_domain(nix_daemon_t)
      domain_entry_file(unconfined_service_t, nix_daemon_exec_t)
      type_transition init_t nix_daemon_exec_t:process unconfined_service_t;

      type nix_var_run_t;
      files_pid_file(nix_var_run_t)
      # A login's sandbox may hide the socket's directory with a mount in its
      # own mount namespace, as on every directory of a generic type.
      allow { user_t staff_t } nix_var_run_t:dir mounton;

      gen_require(`
      	attribute userdomain, user_usertype, staff_usertype, sysadm_usertype;
      ')
      # the daemon's program is also everybody's `nix`
      can_exec(userdomain, nix_daemon_exec_t)
      # Not the guest users: the daemon fetches from the network on behalf of
      # its clients, which those users may not do themselves. The confined
      # logins (user_t, staff_t) only with nixForConfinedLogins; without it
      # they may still open the socket (Nix then names the socket in its
      # error, instead of falling back to a local store it cannot write),
      # but not connect. sysadm_t is root through sudo, which keeps Nix.
      stream_connect_pattern(sysadm_usertype, nix_var_run_t, nix_var_run_t, nix_daemon_t)
      ${
        if cfg.nixForConfinedLogins then
          "stream_connect_pattern({ user_usertype staff_usertype }, nix_var_run_t, nix_var_run_t, nix_daemon_t)"
        else
          "write_sock_files_pattern({ user_usertype staff_usertype }, nix_var_run_t, nix_var_run_t)"
      }
    ''
    + lib.optionalString nixBuildDomain ''

      ########################################
      # Builds. Whatever the daemon executes leaves its domain: a builder for
      # nix_build_t, confined below, the daemon's own program for nix_hook_t,
      # unconfined like the daemon. Nix starts every builder with
      # no_new_privs (allow-new-privileges = false), and under no_new_privs an
      # exec may only enter a domain nnp_transition allows: nix_build_t
      # (nixos_builds.cil). So a builder that executes nix (to load a library
      # of its choosing into it) fails, while the build hook (nix
      # __build-remote, remote builds), which Nix starts without
      # no_new_privs, runs unconfined. nixos_builds.cil also refuses the daemon
      # any exec without a transition.
      type nix_build_t;
      type nix_hook_t;
      domain_type(nix_build_t)
      domain_type(nix_hook_t)
      role system_r types { nix_build_t nix_hook_t };

      gen_require(`
      	attribute entry_type, systemd_unit_file_type;
      	type abrt_helper_exec_t, container_runtime_exec_t;
      ')
      domain_entry_file(nix_hook_t, nix_daemon_exec_t)
      unconfined_domain(nix_hook_t)
      type_transition nix_daemon_t nix_daemon_exec_t:process nix_hook_t;
      allow nix_daemon_t nix_hook_t:process transition;

      # A builder is a program in the store, labelled as whatever it is. The
      # two types left out have a transition from nix_daemon_t already
      # (unconfined_domain); nixos_builds.cil refuses it.
      allow nix_build_t { entry_type nix_store_t }:file entrypoint;
      type_transition nix_daemon_t { entry_type nix_store_t -nix_daemon_exec_t -abrt_helper_exec_t -container_runtime_exec_t }:process nix_build_t;
      allow nix_daemon_t nix_build_t:process transition;
      allow nix_daemon_t nix_build_t:process2 nnp_transition;
      allow nix_build_t nix_daemon_t:fd use;
      allow nix_build_t nix_daemon_t:fifo_file rw_fifo_file_perms;
      allow nix_build_t nix_daemon_t:process sigchld;

      # Its own processes: anything but choosing labels or another domain.
      # Every permission is named, so that one a later kernel or policy adds
      # to these classes is not granted without review.
      allow nix_build_t self:process { execheap execmem execstack fork getattr getcap getpgid getrlimit getsched getsession noatsecure ptrace rlimitinh setcap setpgid setrlimit setsched share sigchld siginh sigkill signal signull sigstop };
      allow nix_build_t self:fifo_file { append audit_access create execmod execute getattr ioctl link lock map mounton open quotaon read relabelfrom relabelto rename setattr swapon unlink watch watch_mount watch_mountns watch_reads watch_sb watch_with_perm write };
      allow nix_build_t self:{ sem shm msgq } { associate create destroy getattr read setattr unix_read unix_write write };
      allow nix_build_t self:shm lock;
      allow nix_build_t self:msgq enqueue;
      allow nix_build_t self:msg { receive send };
      allow nix_build_t self:{ unix_stream_socket unix_dgram_socket tcp_socket udp_socket icmp_socket netlink_route_socket } { accept append bind connect create getattr getopt ioctl listen lock map name_bind read recv_msg recvfrom relabelfrom relabelto send_msg sendto setattr setopt shutdown write };
      allow nix_build_t self:{ unix_stream_socket tcp_socket } { acceptfrom connectto newconn };
      allow nix_build_t self:tcp_socket name_connect;
      allow nix_build_t self:{ tcp_socket udp_socket icmp_socket } node_bind;
      allow nix_build_t self:netlink_route_socket { nlmsg nlmsg_read nlmsg_write };
      # Capabilities in its own user namespaces only (the sandbox); none in
      # the host's.
      allow nix_build_t self:cap_userns { audit_control audit_write chown dac_override dac_read_search fowner fsetid ipc_lock ipc_owner kill lease linux_immutable mknod net_admin net_bind_service net_broadcast net_raw setfcap setgid setpcap setuid sys_admin sys_boot sys_chroot sys_module sys_nice sys_pacct sys_ptrace sys_rawio sys_resource sys_time sys_tty_config };
      allow nix_build_t self:cap2_userns { audit_read block_suspend bpf checkpoint_restore mac_admin mac_override perfmon syslog wake_alarm };
      allow nix_build_t self:user_namespace create;
      allow nix_build_t self:key { create link read search setattr view write };

      # Read and run the store (its labels: 3.2 of the design); write in what
      # is born in the store (its output, the sandbox's chroot) and in its
      # build directory (build-dir, /nix/var/nix/builds by default, labelled
      # the same).
      corecmd_exec_all_executables(nix_build_t)
      domain_read_all_entry_files(nix_build_t)
      systemd_read_unit_files(nix_build_t)
      files_read_kernel_modules(nix_build_t)
      can_exec(nix_build_t, nix_store_t)
      list_dirs_pattern(nix_build_t, ${storeType}, ${storeType})
      read_lnk_files_pattern(nix_build_t, ${storeType}, ${storeType})
      files_search_var_lib(nix_build_t)
      manage_dirs_pattern(nix_build_t, ${newPathType}, ${newPathType})
      manage_files_pattern(nix_build_t, ${newPathType}, ${newPathType})
      manage_lnk_files_pattern(nix_build_t, ${newPathType}, ${newPathType})
      manage_fifo_files_pattern(nix_build_t, ${newPathType}, ${newPathType})
      manage_sock_files_pattern(nix_build_t, ${newPathType}, ${newPathType})
      allow nix_build_t ${newPathType}:file { execute execute_no_trans map };
      # Code of a new store path (its own output, say) changed in memory and
      # made executable again, as wrapBuddy's loader does when a check phase
      # runs the program. The mapping is private: the file stays as it is.
      # With store.trust = "everything" that type is the whole store's.
      allow nix_build_t ${newPathType}:file execmod;

      # What the sandbox provides: /dev (null, zero, full, random, urandom,
      # tty, kvm for the "kvm" system feature, a tmpfs on /dev/shm, a devpts
      # of its own), /proc, /sys; the network (fixed-output derivations; the
      # others get a network namespace of their own) and name lookups.
      dev_rw_null(nix_build_t)
      dev_rw_zero(nix_build_t)
      dev_read_rand(nix_build_t)
      dev_read_urand(nix_build_t)
      dev_rw_kvm(nix_build_t)
      dev_read_sysfs(nix_build_t)
      term_use_controlling_term(nix_build_t)
      term_use_generic_ptys(nix_build_t)
      term_use_ptmx(nix_build_t)
      fs_manage_tmpfs_dirs(nix_build_t)
      fs_manage_tmpfs_files(nix_build_t)
      fs_map_tmpfs_files(nix_build_t)
      # (links, sockets and FIFOs too: the tests of coreutils make them there,
      # and the module builds coreutils)
      gen_require(`
      	type tmpfs_t;
      ')
      fs_manage_tmpfs_symlinks(nix_build_t)
      fs_manage_tmpfs_sockets(nix_build_t)
      manage_fifo_files_pattern(nix_build_t, tmpfs_t, tmpfs_t)
      allow nix_build_t ${newPathType}:fifo_file watch;
      fs_read_cgroup_files(nix_build_t)
      fs_getattr_all_fs(nix_build_t)
      kernel_read_system_state(nix_build_t)
      kernel_read_all_sysctls(nix_build_t)
      corenet_tcp_connect_all_ports(nix_build_t)
      corenet_tcp_bind_generic_node(nix_build_t)
      corenet_udp_bind_generic_node(nix_build_t)
      # Any port, as an unconfined user may (the build is one's request): not
      # through corenet_*_bind_all_ports, which also grant the host's
      # net_bind_service. For a confined login that may use Nix
      # (nixForConfinedLogins) this is more than Fedora's user booleans give
      # it (selinuxuser_tcp_server): a fixed-output build runs in the host's
      # network namespace, so it can listen on a service's port while that
      # service is down, and connect to any local port.
      gen_require(`
      	attribute port_type;
      ')
      allow nix_build_t port_type:{ tcp_socket udp_socket } name_bind;
      sysnet_dns_name_resolve(nix_build_t)
      auth_read_passwd(nix_build_t)

      # What test suites use: io_uring, userfaultfd, and namespaces of their
      # own as bubblewrap makes them (a tmpfs, /proc, bind mounts on the
      # build's own directories). Binding a port below 1024 needs a network
      # namespace of the build's own: in the host's (fixed-output builds,
      # builds without the sandbox) the build has no capability for it, not
      # even as root (cap_userns only, above).
      kernel_io_uring_use(nix_build_t)
      kernel_io_uring_use_inherited(nix_build_t)
      kernel_userfaultfd_use(nix_build_t)
      kernel_userfaultfd_use_inherited(nix_build_t)
      fs_mount_tmpfs(nix_build_t)
      fs_unmount_tmpfs(nix_build_t)
      fs_mounton_tmpfs(nix_build_t)
      kernel_mount_proc(nix_build_t)
      kernel_unmount_proc(nix_build_t)
      kernel_mounton_proc(nix_build_t)
      allow nix_build_t ${newPathType}:dir mounton;
      # Such a sandbox binds device nodes over files on its tmpfs and a
      # directory read-only (a remount of the bind mount), has a devpts of its
      # own, unmounts the old root, opens its own namespaces (/proc/self/ns)
      # and reads their network's state. The kernel lets a build change only
      # mounts of a mount namespace of its own.
      allow nix_build_t tmpfs_t:file mounton;
      term_mount_pty_fs(nix_build_t)
      fs_remount_xattr_fs(nix_build_t)
      fs_unmount_xattr_fs(nix_build_t)
      fs_read_nsfs_files(nix_build_t)
      kernel_read_network_state(nix_build_t)
      # Opening /proc/self/fd/<n> with O_CREAT asks to add a file to that
      # directory. The kernel opens the one that is there all the same.
      dontaudit nix_build_t self:dir { add_name write };
    ''
    + ''

      # pam_lastlog2 keeps an SQLite database. nixpkgs' SQLite syncs the
      # directory after creating or deleting its journal, for which it opens
      # the directory for reading; Red Hat builds SQLite with
      # SQLITE_DISABLE_DIRSYNC, so their policy never needed this.
      gen_require(`
      	attribute login_pgm;
      	type lastlog_t;
      ')
      allow login_pgm lastlog_t:dir read;

      # Since audit 4.2.2 auditd opens every directory above its log to check
      # who may write there, and does not start if it can't. Fedora's policy lets
      # it read all of them but /var.
      gen_require(`
      	type auditd_t, var_t;
      ')
      allow auditd_t var_t:dir list_dir_perms;

      ########################################
      # The hooks systemd-sleep runs before and after a suspend. Fedora lets
      # systemd_sleep_t start any bin_t program as an unconfined service, and
      # in the store that is nearly every program. Here only what is declared
      # as a hook (environment.etc."systemd/system-sleep/<name>") leaves the
      # domain, for the one in which the scripts of NixOS' units run,
      # powerManagement.resumeCommands and its siblings among them.
      # nixos_sleep_hooks.cil takes Fedora's transition away.
      type nixos_sleep_hook_exec_t;
      gen_require(`
      	type systemd_sleep_t;
      ')
      domain_entry_file(initrc_t, nixos_sleep_hook_exec_t)
      domtrans_pattern(systemd_sleep_t, nixos_sleep_hook_exec_t, initrc_t)
    ''
    + ''

      ########################################
      # Rules contributed by NixOS modules (security.selinux.policy.extraRules)

    ''
    + cfg.policy.extraRules
  );

  # Nix keeps a security.selinux xattr on what a build leaves in its output.
  # Without these constraints any user could have the daemon build a path
  # whose files carry a type of the user's choosing (an entrypoint, or the
  # trusted store type), which voids both store tiers. Nix's seccomp filter
  # refuses only setxattr and its two siblings, not setxattrat, io_uring or a
  # creation context written to /proc/self/attr/fscreate (an ordinary write);
  # a constraint refuses the permission itself, whatever the system call, and
  # holds against every allow rule (unconfined_domain grants all of these).
  # They hold for the daemon, and with nixBuildDomain for the build and hook
  # domains. The daemon itself never relabels (Nix does not use libselinux).
  # A module of its own because only CIL modules can carry constraints.
  nixBuilds = pkgs.writeTextDir "nixos_builds.cil" ''
    (typeattribute nixos_nix_domain)
    (typeattributeset nixos_nix_domain (nix_daemon_t ${lib.optionalString nixBuildDomain "nix_build_t nix_hook_t"}))
    ; no labelling: neither choosing an object's label ...
    ${lib.concatMapStrings
      (c: ''
        (constrain (${c} (relabelto)) (neq t1 nixos_nix_domain))
      '')
      [
        "file"
        "dir"
        "lnk_file"
        "chr_file"
        "blk_file"
        "sock_file"
        "fifo_file"
      ]
    }
    ; ... nor the label of what it creates
    (constrain (process (setfscreate)) (neq t1 nixos_nix_domain))
    ; and no way out into a domain without these constraints (the policy lets
    ; the unconfined nix_daemon_t and nix_hook_t enter container_runtime_t,
    ; also unconfined, by running a container runtime)
    ${
      if nixBuildDomain then
        ''
          (constrain (process (transition dyntransition)) (or (neq t1 nixos_nix_domain) (or (eq t1 t2) (and (eq t1 nix_daemon_t) (eq t2 (nix_build_t nix_hook_t))))))
          ; Builders run with no_new_privs: they may enter nix_build_t, and
          ; nothing else (nix_hook_t is unconfined)
          (constrain (process2 (nnp_transition)) (or (neq t1 nix_daemon_t) (eq t2 nix_build_t)))
          ; and whatever the daemon (or a builder before its exec) executes
          ; leaves nix_daemon_t: a program with no transition does not run
          (constrain (file (execute_no_trans)) (neq t1 nix_daemon_t))
        ''
      else
        ''
          (constrain (process (transition dyntransition)) (or (neq t1 nix_daemon_t) (eq t2 nix_daemon_t)))
        ''
    }
  '';

  # Fedora's rule that systemd-sleep starts any program as an unconfined service
  # (unconfined_server_domtrans). The hooks have a rule of their own (nixosTe).
  # A program that is not labelled as a hook does not run: the type_transition
  # is still there, and the domain it names is refused.
  # A CIL module: `deny` takes away what the policy allows, whichever module
  # the rule is in, so Fedora's policy stays as it is.
  sleepHooks = pkgs.writeTextDir "nixos_sleep_hooks.cil" ''
    (deny systemd_sleep_t unconfined_service_t (process (transition)))
  '';

  # The system bus starts no program itself: dbus-broker, NixOS' default, has
  # systemd start every service, also one whose D-Bus file names no unit.
  # Fedora's rules are for both buses. They let system_dbusd_t start any
  # ordinary program as an unconfined service, and many others in a domain of
  # their own. Here it enters no other domain, whichever rule a later policy
  # adds. dbus-daemon starts services itself (through its setuid helper), so
  # with services.dbus.implementation = "dbus" the rules stay.
  systemBus = pkgs.writeTextDir "nixos_system_bus.cil" ''
    (typeattribute nixos_bus_other_domain)
    (typeattributeset nixos_bus_other_domain (and (domain) (not (system_dbusd_t))))
    (deny system_dbusd_t nixos_bus_other_domain (process (transition dyntransition)))
  '';

  # The store's files, and the domains Fedora lets change every file that holds
  # no secret (non_security_file_type). Some of these rules are meant for files
  # another program hands over open, but every domain may open what is in the
  # store. On Fedora only root's ownership protects /usr from them, here also
  # the read-only mount. None of them has a use for programs, unit files or
  # kernel modules, whether in the store or in /run/wrappers. They keep reading.
  #
  # The links in /etc lead to the store: unit files, /etc/static and most of the
  # configuration. Who replaces one chooses what root's programs read. So the
  # same domains, and five tools that nixpkgs does not have, change no
  # link there and rename no directory. Links in /etc are etc_t
  # (localFileContexts below), but for /etc/systemd/system and .../user, which
  # have the label of unit files. Files that a service writes in /etc are not
  # affected.
  #
  # `deny` takes the right away whichever rule gives it, also from a rule in
  # policy.extraRules. So this names the domains, and a program with a policy
  # of its own may still update itself.
  # Two of them may write every unit file on Fedora: certmonger and a part of
  # OpenLMI. nixpkgs has neither, and on NixOS units come from the configuration.
  # A few types are left out: Fedora counts files on NFS and CIFS, web content
  # and CGI scripts as programs, and file servers share those.
  storeFiles =
    let
      deny =
        classes: perms:
        lib.concatMapStrings (c: ''
          (deny nixos_store_no_write nixos_store_file (${c} (${perms})))
        '') classes;
    in
    pkgs.writeTextDir "nixos_store_files.cil" ''
      (typeattribute nixos_store_file)
      (typeattributeset nixos_store_file (or
        (${
          toString [
            storeType
            "nix_store_t"
            "modules_object_t"
            "systemd_unit_file_type"
          ]
        })
        (and (entry_type) (not (
          usr_t nfs_t cifs_t httpd_sys_content_t httpd_script_exec_type
          mock_tmp_t mock_var_lib_t shorewall_var_lib_t)))))
      (typeattribute nixos_store_no_write)
      (typeattributeset nixos_store_no_write (
        abrt_dump_oops_t automount_t certmonger_t chronyc_t cupsd_t ftpd_t glusterd_t neutron_t
        nmbd_t pegasus_openlmi_admin_t pegasus_t rpmdb_t samba_dcerpcd_t sandbox_t smbd_t
        system_dbusd_t tmpreaper_t xdm_t))
      ; not in nixpkgs: insights-client, rhc, ricci, system-config-kdump, Likewise
      (typeattribute nixos_etc_no_link)
      (typeattributeset nixos_etc_no_link (or (nixos_store_no_write) (
        insights_client_t kdumpgui_t lsassd_t rhcd_t ricci_modservice_t)))
      (deny nixos_etc_no_link etc_t (lnk_file (
        append create link relabelfrom relabelto rename setattr unlink write)))
      (deny nixos_etc_no_link etc_t (dir (rename reparent)))
      ${deny [
        "file"
        "lnk_file"
        "sock_file"
        "fifo_file"
        "chr_file"
        "blk_file"
      ] "append create link relabelfrom relabelto rename setattr unlink write"}
      ${deny [
        "dir"
      ] "add_name create relabelfrom relabelto remove_name rename reparent rmdir setattr write"}
    '';

  # /proc/sys/user: the limits of the user namespaces (max_user_namespaces,
  # ...), each a namespace's own, set by a process only in a namespace it
  # owns. bubblewrap's --disable-userns lowers max_user_namespaces to 1 in
  # the sandbox's namespace (flatpak, flatnix). Fedora gives them sysctl_t,
  # the type of what is left of /proc/sys (abi/, debug/, ...), which a login
  # may not write: a type of their own, writable by logins; every domain
  # reads and searches it as it does sysctl_t, and sysctl_type's rules hold.
  # A CIL module: genfscon.
  sysctlUser = pkgs.writeTextDir "nixos_sysctl_user.cil" ''
    (type nixos_sysctl_user_t)
    (roletype object_r nixos_sysctl_user_t)
    (typeattributeset sysctl_type (nixos_sysctl_user_t))
    (genfscon proc "/sys/user" (system_u object_r nixos_sysctl_user_t ((s0) (s0))))
    (allow domain nixos_sysctl_user_t (dir (getattr open search)))
    (allow domain nixos_sysctl_user_t (file (getattr open read ioctl lock)))
    (allow login_userdomain nixos_sysctl_user_t (file (write)))
  '';

  policy = pkgs.callPackage ../pkgs/selinux-policy {
    src = fedoraPolicySrc;
    inherit containerSelinuxSrc selinuxPython;
    packageModules = lib.filterAttrs (_: dir: dir != null) cfg.policy.packageModules;
    version = "fedora";
    extraModules.nixos = {
      te = nixosTe;
      fc = nixosFc;
    };
    extraLinkModules =
      cfg.policy.extraModules
      ++ lib.optional nixDomain "${nixBuilds}/nixos_builds.cil"
      ++ [
        "${sysctlUser}/nixos_sysctl_user.cil"
        "${sleepHooks}/nixos_sleep_hooks.cil"
        "${storeFiles}/nixos_store_files.cil"
      ]
      ++ lib.optional (
        config.services.dbus.implementation == "broker"
      ) "${systemBus}/nixos_system_bus.cil";
    inherit (cfg.policy) disableDontaudit;
    inherit (cfg) logins;
    # (two modules may declare the same entry)
    ports = lib.unique cfg.ports ++ servicePorts;
    permissiveDomains = lib.unique cfg.permissiveDomains;
    loginUsers = map (
      name:
      let
        user = config.users.users.${name};
        gid = config.users.groups.${user.group}.gid or null;
      in
      {
        inherit name;
        inherit (user) uid home;
        gid = if gid == null then 65534 else gid;
      }
    ) (lib.filter (name: name != "root") (lib.attrNames userLogins ++ groupLoginMembers));
    # libsemanage looks up every `%group` mapping (and fails without it); its
    # members get home entries of their own, as for a user mapping.
    loginGroups = map (g: {
      name = g;
      # (no member has this gid: the members are listed)
      gid =
        let
          gid = config.users.groups.${g}.gid or null;
        in
        if gid == null then 4294967294 else gid;
      members = membersOf g;
    }) loginGroupNames;
    extraSubs = lib.concatStrings (lib.mapAttrsToList (from: to: "${from} ${to}\n") aliases);
    bindMounts = aliasedBinds;
    # (only those that a mount can show, so that another user makes no other
    # policy elsewhere)
    userHomes = lib.filter (
      home: lib.any (b: lib.any (path: covers path home || covers home path) (lib.take 2 b)) aliasedBinds
    ) userHomes;
    # NixOS declaring "/etc/<x> lives in <state path>" (environment.etc with a
    # source outside the store, e.g. cups' /etc/cups -> /var/lib/cups): the state
    # path holds what upstream keeps in /etc/<x>. The policy build keeps the
    # candidates upstream does not label otherwise (pkgs/selinux-policy).
    subsCandidates = lib.concatMapStrings (e: "${toString e.source} /etc/${e.target}\n") (
      lib.filter (
        e:
        let
          s = toString e.source;
        in
        # /etc/selinux is the policy itself, built from these: not looked at
        !lib.hasPrefix "selinux" e.target
        && !inStore e.source
        && (lib.hasPrefix "/var/" s || lib.hasPrefix "/run/" s)
      ) etcEntries
    );
    inherit (cfg) booleans;
    # Most of /etc is a farm of symlinks into the store. A symlink's own label is
    # only ever checked for `read`, and upstream grants that for etc_t to everyone
    # but for, say, selinux_config_t or auditd_etc_t only as *files*. Entries in
    # file_contexts.local take precedence over the policy's, so this one line makes
    # every symlink below /etc generic while regular files keep their types.
    # The same for the links that systemd makes for DynamicUser= units: it must
    # be able to read them at the next start, which it may not with the type of
    # a service's data. systemd-journal-upload's is in systemd's own unit file.
    localFileContexts = ''
      /etc/.*	-l	system_u:object_r:etc_t:s0
      /var/lib/systemd/journal-upload	-l	system_u:object_r:init_var_lib_t:s0
    ''
    + lib.concatMapStrings (
      link:
      let
        type =
          if lib.hasPrefix "/var/lib/" link then
            "var_lib_t"
          else if lib.hasPrefix "/var/log/" link then
            "var_log_t"
          else
            "var_t";
      in
      "${lib.escapeRegex link}\t-l\tsystem_u:object_r:${type}:s0\n"
    ) dynamicUserLinks
    # NixOS' /etc overlay mounts its image below /run (at boot, and anew at
    # every switch): read-only, its entries labelled as /etc on purpose. Left
    # alone, like the store, so that a restorecon of /run does not try (and
    # fail) to give them /run's labels.
    + lib.optionalString config.system.etc.overlay.enable ''
      /run/nixos-etc-metadata(\.[^/]+)?(/.*)?	<<none>>
    '';
  };

  policyRoot = "${policy}/etc/selinux/targeted";

  # --- labels ---------------------------------------------------------------

  etcEntries = lib.filter (e: e.enable) (lib.attrValues config.environment.etc);
  inStore = p: isStorePath "${p}";

  # Literal paths below /var, /run and /etc that a setup script names (whatever
  # it does with them: it is a shell script, its commands are not worth
  # parsing). A path with a store path in front of it is the store's, a base
  # directory or one of NixOS's own is nobody's to relabel.
  setupPaths =
    script:
    let
      found = lib.concatMap (m: if lib.isList m then [ (lib.elemAt m 1) ] else [ ]) (
        builtins.split "(^|[^A-Za-z0-9._/+@-])(/(var|run|etc)/[A-Za-z0-9._@+-]+(/[A-Za-z0-9._@+-]+)*)" script
      );
      paths = lib.unique (map (lib.removeSuffix "/") found);
      bases = [
        "/var/lib"
        "/var/cache"
        "/var/spool"
        "/var/log"
        "/var/db"
        "/var/empty"
      ];
      nixos = [
        "/run/current-system"
        "/run/booted-system"
        "/run/wrappers"
        "/run/opengl-driver"
        "/run/opengl-driver-32"
        "/run/binfmt"
        "/etc/static"
      ];
    in
    lib.filter (
      p: !(lib.elem p bases) && !(lib.any (n: p == n || lib.hasPrefix "${n}/" p) nixos)
    ) paths;

  # Restores the contexts of the given paths and everything below them, as
  # root, for paths below directories that a service owns. Not restorecon: it
  # resolves symlinks in a path's parents, so a service could point the walk
  # at any tree by replacing a directory of its own with a link (that tree
  # keeps the policy's labels, but loses hand-set ones, and a big one holds
  # up the start). This setfiles (../pkgs/setfiles) opens each component without
  # following links and refuses such a path, also when the link appears after
  # resolve() has looked. Symlinks that root owns, in a directory only root
  # can change (/var/run, /etc/static), are resolved first, as restorecon
  # would; from the first other link on, the path is passed as it is (a
  # service could move a root-owned link around in its own directories).
  # Unlike restorecon -R, setfiles does not cross into other mounts below a
  # path. One thread (-T 1): since 3.12 the default is one per CPU, started
  # anew for each path.
  relabelPaths = pkgs.writeShellScript "selinux-relabel-paths" ''
    # owned by root; a directory also writable by nobody else (or sticky, /tmp)
    safe() {
      local u m
      read -r u m < <(${pkgs.coreutils}/bin/stat -c '%u %a' -- "$1") || return 1
      [ "$u" = 0 ] && { [ -L "$1" ] || [ $((8#$m & 8#22)) = 0 ] || [ $((8#$m & 8#1000)) != 0 ]; }
    }
    resolve() {
      # trusted: every directory so far is one only root can change
      local out="" rest=$1 c t n=0 trusted=1
      while [ -n "$rest" ]; do
        rest=''${rest#/}
        c=''${rest%%/*}
        rest=''${rest:''${#c}}
        if [ -n "$rest" ] && [ -L "$out/$c" ]; then
          if [ $trusted = 0 ] || ! safe "$out/$c" || [ $((n += 1)) -gt 40 ]; then
            printf '%s\n' "$out/$c$rest"
            return
          fi
          t=$(${pkgs.coreutils}/bin/readlink -- "$out/$c")
          case $t in /*) out= ;; esac
          rest=/$t$rest
        elif [ "$c" = .. ]; then
          out=''${out%/*}
        elif [ -n "$c" ] && [ "$c" != . ]; then
          out=$out/$c
          [ -z "$rest" ] || safe "$out" || trusted=0
        fi
      done
      printf '%s\n' "''${out:-/}"
    }
    # booted with SELinux off (selinux=0): nothing to restore, as restorecon
    # did; setfiles would fail on a file system without xattrs
    if ! ${lib.getBin pkgs.libselinux}/bin/selinuxenabled; then
      echo "selinux-relabel-paths: SELinux is disabled, not relabelling $*"
      exit 0
    fi
    ${setfilesEscape}
    paths=()
    for p in "$@"; do
      setfiles_escape "$(resolve "$p")"
      paths+=("$escaped")
    done
    exec ${setfiles} -A -q -T 1 ${fileContexts} "''${paths[@]}"
  '';

  # For each path: relabelled with everything below it if its own context is
  # not the policy's (just created by the script); otherwise the same for each
  # entry directly in it. Deeper entries of a directory that was right are
  # left alone, so a large state directory costs a lookup per top-level entry.
  # Failures are logged; they do not keep the service from starting. The check
  # is restorecon -n without -R: it only reads, and only the paths themselves
  # (setfiles always walks the whole tree).
  relabelSetup = pkgs.writeShellScript "selinux-relabel-setup" ''
    restorecon=${pkgs.policycoreutils}/bin/restorecon
    relabel=${relabelPaths}
    ${setfilesEscape}
    ${builtins.readFile ../tools/relabel-setup.sh}
    relabel_setup "$@"
    exit 0
  '';

  # What a unit's shell script is, as a path on Fedora: the shell itself
  # (shell_exec_t). Not an init script (/etc/rc.d/init.d, initrc_exec_t): PID 1
  # enters initrc_t from both, but Fedora also lets several confined daemons
  # (NetworkManager_t, system_dbusd_t, logrotate_t, ...) enter initrc_t, which
  # is unconfined, by running an init script, and a unit script takes PATH and
  # BASH_ENV from whoever runs it. Every transition the policy keys on a shell
  # is one that domain already has by running bash.
  unitScriptFhs = "/usr/bin/bash";

  # Services whose script is a program of its own, not an init script: it
  # runs in the generic service domain, with no onward transitions. For a
  # script that does what no single domain of Fedora's does, where entering
  # each program's domain would break it.
  # - mandb (documentation.man.cache.generateAtRuntime): rsync copies the man
  #   pages into /var/cache/man (rsync_t may not write there), mandb reads the
  #   configuration the script writes to /run/mandb (mandb_t may not). Fedora
  #   runs mandb alone, from cron.
  programScripts = [ "mandb" ];

  # Services that run as a login user (User= an account with isNormalUser):
  # their script is that user's own program, not an init script. As an init
  # script, in initrc_t, a program it ran with a daemon's entrypoint type
  # entered that daemon's *system* domain: Home Manager's activation
  # (home-manager-<user>.service) starts a session bus with dbus-run-session,
  # which became system_dbusd_t, could neither read the user's home nor start
  # the user's services, and timed out.
  loginUserUnits = lib.attrNames (
    lib.filterAttrs (
      _: svc:
      (svc.enable or true)
      && (config.users.users.${toString (svc.serviceConfig.User or "")}.isNormalUser or false)
    ) config.systemd.services
  );
  scriptsAsPrograms = programScripts ++ loginUserUnits;

  # Of those, the units that run nothing but scripts written for them (NixOS'
  # `script =` and friends, or a script of its own in the store, such as Home
  # Manager's hm-setup-env) run as that login does when systemd starts it, the
  # way `systemd --user` does: a PAM session with pam_selinux alone, which takes
  # the context from the policy (contexts/users/<SELinux user>: unconfined_t,
  # staff_t, user_t). What they start then gets the user's domains
  # (unconfined_dbusd_t, staff_dbusd_t for a session bus).
  # A unit that runs a program keeps the domain the policy gives the program,
  # unconfined_service_t if none, as on Fedora: a login's domain may not enter a
  # daemon's program, so forcing it would make the program fail to start.
  # Units that choose a PAM service or a context themselves are left alone.
  loginContextUnits = lib.filter (
    name:
    let
      svc = config.systemd.services.${name};
      sc = svc.serviceConfig;
      scripts = map toString (svc.jobScripts or [ ]);
      commands = lib.filter (c: c != "") (
        lib.concatMap (k: map toString (lib.toList (sc.${k} or [ ]))) [
          "ExecCondition"
          "ExecStartPre"
          "ExecStart"
          "ExecStartPost"
          "ExecReload"
          "ExecStop"
          "ExecStopPost"
        ]
      );
      isScript =
        cmd:
        let
          # systemd's prefixes, then the program (either may be in quotes, as
          # escapeSystemdExecArgs writes it); "+" and "!" run a command with
          # other credentials, not as the login
          m = builtins.match " *([-@:|+!]*)([^ ]+).*" (
            builtins.replaceStrings [ "\n" "\t" "\"" "'" ] [ " " " " "" "" ] cmd
          );
          prefix = lib.elemAt m 0;
          program = lib.elemAt m 1;
        in
        m != null
        && !(lib.hasInfix "+" prefix || lib.hasInfix "!" prefix)
        && (lib.elem program scripts || builtins.match "${builtins.storeDir}/[^/]+" program != null);
    in
    !(sc ? PAMName) && !(sc ? SELinuxContext) && commands != [ ] && lib.all isScript commands
  ) loginUserUnits;
  loginUnitPam = "selinux-login-unit";

  # "NixOS already knows the FHS name" equivalences, as a list of
  # { path = <store path or path below one>; fhs = <what it is on an FHS system>; }
  equivalences =
    # every /etc entry: its source in the store *is* /etc/<target>
    map (e: {
      path = lib.removeSuffix "/*" "${e.source}";
      fhs = "/etc/${e.target}";
    }) (lib.filter (e: inStore e.source) etcEntries)
    # every generated unit file is what a distribution ships in /usr/lib/systemd
    ++ lib.mapAttrsToList (_: u: {
      path = "${u.unit}";
      fhs = "/usr/lib/systemd/system";
    }) (lib.filterAttrs (_: u: u.enable or true) config.systemd.units)
    ++ lib.mapAttrsToList (_: u: {
      path = "${u.unit}";
      fhs = "/usr/lib/systemd/user";
    }) (lib.filterAttrs (_: u: u.enable or true) config.systemd.user.units)
    # The shell scripts NixOS generates for `script`, `preStart`, ... are
    # labelled as the shell that runs them (unitScriptFhs). PID 1 runs a shell
    # in initrc_t, as it runs a unit's `ExecStart=/bin/sh ...` on Fedora, and a
    # daemon the script starts enters its own domain; left as ordinary programs
    # they would run in the generic service domain, which has no onward
    # transitions, and the daemon would silently stay unconfined. Any other
    # domain runs a shell in its own domain (or where it runs bash anyway).
    # Except scriptsAsPrograms: programs of their own, or a login user's.
    ++ lib.concatLists (
      lib.mapAttrsToList (
        name: svc:
        map (script: {
          path = "${script}";
          fhs =
            if lib.elem name scriptsAsPrograms then "/usr/libexec/${baseNameOf "${script}"}" else unitScriptFhs;
        }) (lib.toList (svc.jobScripts or [ ]))
      ) (lib.filterAttrs (_: svc: svc.enable or true) config.systemd.services)
    )
    ++ cfg.fhsEquivalents;

  # Everything the booted system refers to, except what would make the manifest
  # depend on itself (the manifest is only linked from the top-level).
  labelRoots = [
    config.system.build.etc
    config.system.path
    config.systemd.package
    config.system.modulesTree
    # same store references as the real activation script
    (pkgs.writeText "activation-script-references" config.system.activationScripts.script)
  ]
  ++ map (e: e.path) cfg.fhsEquivalents
  ++ lib.mapAttrsToList (_: w: w.source) config.security.wrappers;

  # Which upstream types have a *function* (as opposed to describing read-only
  # data) is read off the policy itself.
  functionalAttributes = [
    "entry_type"
    "systemd_unit_file_type"
  ];
  # Types that must come out of functionalAttributes: if one is missing,
  # upstream renamed it or the attributes no longer mean what they did, and
  # the build fails rather than run every daemon unconfined.
  anchorTypes = [
    "init_exec_t"
    "sshd_exec_t"
    "shell_exec_t"
    "systemd_unit_file_t"
  ];

  labels =
    pkgs.runCommand "selinux-labels"
      {
        nativeBuildInputs = [
          pkgs.python3
          pkgs.setools
        ];
        closure = pkgs.closureInfo { rootPaths = labelRoots; };
        # attribute names cannot carry string context, hence a list
        equiv = pkgs.writeText "selinux-equivalences.json" (
          builtins.toJSON (
            map (e: [
              e.path
              e.fhs
            ]) equivalences
          )
        );
        # which store program each setuid wrapper runs: a launcher script's
        # target may be a wrapper (tools/compute-labels.py)
        wrappers = pkgs.writeText "selinux-wrappers.json" (
          builtins.toJSON (
            lib.mapAttrs' (
              _: w: lib.nameValuePair "${config.security.wrapperDir}/${w.program}" "${w.source}"
            ) config.security.wrappers
          )
        );
      }
      ''
        mkdir -p $out
        cp $equiv $out/equivalences.json
        # the closure this manifest speaks for (the trusted tier, with two tiers)
        cp $closure/store-paths $out/trusted-paths
        policy=$(echo ${policyRoot}/policy/policy.*)

        bash ${../tools/keep-types.sh} "$policy" $out/keep-types \
          ${lib.concatMapStringsSep " " (a: "--attr ${a}") functionalAttributes} \
          ${lib.concatMapStringsSep " " (t: "--anchor ${t}") anchorTypes} \
          --extra modules_object_t \
          --generic-attr base_ro_file_type \
          --drop unconfined_munin_plugin_exec_t --drop nagios_unconfined_plugin_exec_t

        python3 -I ${tool "compute-labels.py"} \
          --libselinux ${pkgs.libselinux.out}/lib/libselinux.so.1 \
          --file-contexts ${policyRoot}/contexts/files/file_contexts \
          --store-paths $closure/store-paths \
          --equiv $equiv \
          --wrappers $wrappers \
          --units ${config.system.build.etc}/etc/systemd/system \
          --unit-script-fhs ${unitScriptFhs} \
          ${
            lib.concatMapStringsSep " " (
              n: "--program-unit ${lib.escapeShellArg "${n}.service"}"
            ) scriptsAsPrograms
          } \
          --default-type ${storeType} \
          --keep-types $out/keep-types \
          --manifest-tsv $out/manifest.tsv \
          --stats $out/stats.txt \
          --collisions $out/collisions.tsv
        # A high-privilege type that packages of different names get by a
        # program's name (a second passwd): named here and at activation,
        # except the ones every ordinary system has (expectedCollisions).
        awk -F '\t' 'NR == FNR { ok[$1 "\t" $2] = 1; next }
          $3 == "COLLISION" && !(($1 "\t" $2) in ok) && !(($1 "\t*") in ok)' \
          ${expectedCollisionsFile} $out/collisions.tsv > $out/unexpected-collisions.tsv
        if [ -s $out/unexpected-collisions.tsv ]; then
          echo "warning: SELinux: programs of different packages get the same high-privilege type by their name (collisions.tsv):" >&2
          sed 's/^/  /' $out/unexpected-collisions.tsv >&2
        fi
        # Every type of the manifest is one of this policy. The labeller relies
        # on it: a context that the loaded policy refuses is deferred until this
        # policy is loaded (tools/apply-labels.py).
        seinfo -t "$policy" | sed -n 's/^[[:space:]]\+\([A-Za-z0-9_]\+\)$/\1/p' > all-types
        if cut -f1 $out/manifest.tsv | cut -d: -f3 | sort -u | grep -v -x -F -f all-types; then
          echo "the label manifest names types the policy does not define (above)" >&2
          exit 1
        fi
      '';

  # Programs of the same name, and so the same high-privilege type, that
  # packages of different names ship on ordinary systems, by type: the build and
  # the switch do not warn about these (collisions.tsv still lists them). They
  # are known programs that do what the type is for: PAM's and tcb's password
  # checkers, the login of shadow and util-linux, the SELinux management tools
  # of libsemanage, policycoreutils and selinux-python, this module's own
  # setfiles next to policycoreutils' (../pkgs/setfiles), and su from shadow and
  # Kerberos (ksu). "*" is any package: Fedora gives mount_exec_t to every
  # program whose name starts with mount or umount (mount.fc: /usr/bin/mount.*,
  # an unescaped dot), whichever package ships it, so the helpers of NFS, ZFS,
  # FUSE, ... (and nfs-utils' mountstats) have it there too. The match is by
  # package name, which a package chooses itself: this keeps the warning
  # readable, it checks nothing.
  expectedCollisions = {
    chkpwd_exec_t = [
      "linux-pam"
      "tcb"
    ];
    login_exec_t = [
      "shadow"
      "util-linux"
    ];
    mount_exec_t = [ "*" ];
    semanage_exec_t = [
      "libsemanage"
      "policycoreutils"
      "selinux-python"
    ];
    setfiles_exec_t = [
      "policycoreutils"
      "setfiles"
    ];
    su_exec_t = [
      "krb5"
      "shadow"
    ];
  };
  expectedCollisionsFile = pkgs.writeText "expected-collisions.tsv" (
    lib.concatStrings (
      lib.mapAttrsToList (t: lib.concatMapStrings (p: "${t}\t${p}\n")) expectedCollisions
    )
  );

  # The warnings a switch prints about the system switched to (its directory
  # is the argument). A script of its own with its own PATH: the activation
  # script's PATH has no sed, and a bare sed there failed every switch.
  activationWarnings = pkgs.writeShellScript "selinux-activation-warnings" (
    ''
      PATH=${
        lib.makeBinPath [
          pkgs.coreutils
          pkgs.gnugrep
          pkgs.gnused
        ]
      }
      # file-name collisions of high-privilege types (the labels' build),
      # without the expected ones
      if [ -s "$1/selinux/labels/unexpected-collisions.tsv" ]; then
        echo "warning: SELinux: programs of different packages get the same high-privilege type by their name. Check that each of them should have it (type, package, path):" >&2
        cut -f1,2,4 "$1/selinux/labels/unexpected-collisions.tsv" | sed 's/^/  /' >&2
      fi
    ''
    + lib.optionalString (cfg.checks.domains == "warn") ''
      if [ -s "$1/selinux/domains/problems" ]; then
        echo "warning: SELinux: these services would not run as the upstream policy intends (they run unconfined, or are refused):" >&2
        sed 's/^/  /' "$1/selinux/domains/problems" >&2
      fi
    ''
    + ''
      exit 0
    ''
  );

  # Which domain each service will run in, predicted from the units, the
  # manifest and the policy without booting anything (tools/predict-domains.py).
  domainReport =
    pkgs.runCommand "selinux-domain-report"
      {
        nativeBuildInputs = [ pkgs.python3 ];
        units = "${config.system.build.etc}/etc/systemd/system";
      }
      ''
        mkdir -p $out
        PYTHONPATH=${pkgs.setools}/${pkgs.python3.sitePackages} \
        python3 ${tool "predict-domains.py"} \
          --policy $(echo ${policyRoot}/policy/policy.*) \
          --manifest ${labels}/manifest.tsv \
          --default-type ${storeType} \
          --units $units \
          --sw ${config.system.path} \
          --search ${config.systemd.package}/bin \
          --libselinux ${pkgs.libselinux.out}/lib/libselinux.so.1 \
          --file-contexts ${policyRoot}/contexts/files/file_contexts \
          ${lib.concatMapStringsSep " " (u: "--ignore ${lib.escapeShellArg u}") cfg.checks.ignoreUnits} \
          --user-contexts ${policyRoot}/contexts/users \
          ${
            lib.concatMapStringsSep " " (
              name:
              let
                user = toString config.systemd.services.${name}.serviceConfig.User;
              in
              "--login-unit ${lib.escapeShellArg "${name}.service=${seuserOf user config.users.users.${user}}"}"
            ) loginContextUnits
          } \
          --report $out/report.txt --json $out/report.json \
          ${lib.optionalString (cfg.checks.domains == "error") "--fail"}
      '';

  applyLabels = pkgs.writeShellScript "selinux-apply-labels" ''
    # usage: apply-labels <toplevel> [extra args]
    PATH=${
      lib.makeBinPath [
        pkgs.coreutils
        pkgs.util-linux
      ]
    }:$PATH
    ${builtins.readFile ../tools/system-argument.sh}
    if wants_help "$@"; then
      echo "apply-labels TOPLEVEL [OPTIONS]: label the Nix store for the NixOS system TOPLEVEL"
      echo "(/run/current-system). It sets --manifest and the contexts itself. Its options:"
      exec ${pkgs.python3}/bin/python3 -I ${tool "apply-labels.py"} --help
    fi
    toplevel=$(system_argument "''${1:-}") || exit
    shift
    # SELINUX_LABELS: another system's label directory (its manifest), applied
    # with this system's tools (selinux-pre-switch)
    labels=''${SELINUX_LABELS:-${labels}}
    args=(
      --manifest "$labels/manifest.tsv"
      --default-context ${storeContext}
      --alias "$toplevel/init=${config.systemd.package}/lib/systemd/systemd"
    )
    ${lib.optionalString cfg.store.canonicalLinks ''
      args+=(--register-links)
    ''}
    ${lib.optionalString twoTier ''
      args+=(--untrusted-context ${newPathContext} --trusted-paths "$labels/trusted-paths")
      # The manifest's closure cannot contain the system that contains the
      # manifest. Add the system itself and what it directly consists of
      # (kernel, initrd, bin/switch-to-configuration, ...); specialisations
      # are systems of their own and not part of this one.
      args+=(--trust "$toplevel")
      for link in "$toplevel"/* "$toplevel"/bin/* "$toplevel"/bin/.[!.]*; do
        [ -L "$link" ] || continue
        target=$(${pkgs.coreutils}/bin/readlink -f "$link") || continue
        case "$target" in
          ${builtins.storeDir}/*)
            target=''${target#${builtins.storeDir}/}
            args+=(--trust "${builtins.storeDir}/''${target%%/*}")
            ;;
        esac
      done
    ''}
    ${builtins.readFile ../tools/state-lock.sh}
    lock_state /nix/var/nix/selinux 1800 || exit
    # SELINUX_IN_USE: systems still in use, whose labels stay (relabelStore).
    # Read with the lock held: the run waited for may have been a switch's.
    ${builtins.readFile ../tools/in-use.sh}
    # (no <( ): this also runs in the initrd's chroot, which has no /dev/fd)
    for manifest in $(in_use_manifests ''${SELINUX_IN_USE:-}); do
      args+=(--in-use "$manifest")
    done
    ${lib.optionalString (!twoTier) ''
      # (what the system itself contains, which it wants the default for)
      [ -z "''${SELINUX_IN_USE:-}" ] || args+=(--trusted-paths "$labels/trusted-paths")
    ''}
    exec ${pkgs.python3}/bin/python3 -I ${tool "apply-labels.py"} "''${args[@]}" "$@"
  '';

  # At activation: which system it switches from (relabelStore)
  rememberSwitch = pkgs.writeShellScript "selinux-remember-switch" ''
    PATH=${lib.makeBinPath [ pkgs.coreutils ]}
    ${builtins.readFile ../tools/in-use.sh}
    remember_switch "$1"
  '';

  # The store is mounted read-only; work in a private mount namespace, like the
  # Nix daemon does.
  relabelStore = pkgs.writeShellScriptBin "selinux-relabel-store" ''
    # usage: selinux-relabel-store [toplevel [apply-labels options]]
    # Re-applies the label manifest of a system generation (default: the
    # running one) to the Nix store. Run by activation and after the store
    # optimiser; by hand after `nix-store --optimise` or `--repair-path`.
    case "''${1:-}" in
      -h | --help)
        cat <<'EOF'
    Usage: selinux-relabel-store [TOPLEVEL [APPLY-LABELS OPTIONS]]

    Apply the store labels of a system generation (default: the running one,
    /run/current-system) to the Nix store. The labels of the running system stay, and
    so do those of the booted one and of the one before the last switch. The others
    are reset. Activation and the store optimiser run it. Run it by hand as root
    after `nix-store --optimise` or `nix-store --repair-path`. Without arguments it
    checks every file of the running system. Options after TOPLEVEL go to its
    selinux/apply-labels (TOPLEVEL/selinux/apply-labels --help lists them. With two
    tiers, --deep checks every file of the trusted paths instead of only the paths
    that are new).

    Examples:
      sudo selinux-relabel-store
      sudo selinux-relabel-store /nix/var/nix/profiles/system --deep

    Exit status: 0 when the labels were applied, non-zero when that failed.
    EOF
        exit 0
        ;;
    esac
    # (by hand: what the optimiser replaced is in paths that are not new)
    [ $# -gt 0 ] || set -- /run/current-system --deep
    toplevel=$1
    shift
    # What these systems labelled keeps its label until they are no longer in
    # use (tools/apply-labels.py, step 2). While a switch activates,
    # /run/current-system is the system it switches from: Home Manager stops
    # the units that changed only after that. After the activation, and when
    # the same switch is done again, the link in /run names that system
    # (tools/in-use.sh). The booted system has the running kernel's modules,
    # and units that no switch restarts.
    # In the environment, as a system from before this has no such option.
    export SELINUX_IN_USE="/run/current-system /run/booted-system /run/selinux-switched-from"
    exec ${withWritableStore ''"$0/selinux/apply-labels" "$0" "$@"''} "$toplevel" "$@"
  '';

  # --- a read-only store image ----------------------------------------------

  # The file system the store is on: the deepest of fileSystems at or above
  # /nix/store, and for a bind mount, the one its source is on (the verity
  # store's /nix/store is a bind mount of /usr/nix/store).
  storeFileSystem =
    let
      on =
        depth: path:
        let
          fs = deepestCovering "mountPoint" (lib.attrValues config.fileSystems) path;
          source = toString fs.device;
        in
        if fs != null && depth < 4 && isBind fs.options && lib.hasPrefix "/" source && source != path then
          on (depth + 1) (source + lib.removePrefix fs.mountPoint path)
        else
          fs;
    in
    on 0 builtins.storeDir;

  # A file system that keeps labels across a reboot (labelledFsTypes); "auto"
  # might be one.
  keptLabels = lib.any (fs: lib.elem fs.fsType ([ "auto" ] ++ labelledFsTypes)) (
    lib.attrValues config.fileSystems
  );

  # What an image writer labels a store image with: the policy's file
  # contexts, with the manifest for the store (tools/image-file-contexts.py).
  # The system's init is a copy of systemd's program, labelled like it.
  imageFileContexts =
    pkgs.runCommand "selinux-image-file-contexts" { nativeBuildInputs = [ pkgs.python3 ]; }
      ''
        python3 -I ${tool "image-file-contexts.py"} \
          --file-contexts ${policyRoot}/contexts/files/file_contexts \
          --manifest ${labels}/manifest.tsv \
          --default-context ${storeContext} \
          --alias ${config.system.build.toplevel}/init=${config.systemd.package}/lib/systemd/systemd \
          --out $out
      '';

  # image.repart (nixpkgs' nixos/modules/image/repart.nix, where it is
  # imported): the partitions that hold store paths, in a format that can
  # carry labels from its build (erofs) or not (squashfs), and for the
  # former the path the partition's root has when the system runs, which is
  # what mkfs.erofs looks its files up under. With nixStorePrefix "/" the
  # partition is the store itself; with the default it holds nix/store: a
  # root file system, or the verity store, mounted at /usr, its nix/store
  # bind mounted to /nix/store.
  repartStoresOf =
    format:
    lib.filterAttrs (_: p: (p.repartConfig.Format or null) == format && p.storePaths != [ ]) (
      if config.image.repart.enable or false then config.image.repart.partitions else { }
    );
  repartStores = repartStoresOf "erofs";
  verityStore = config.image.repart.verityStore.enable or false;
  repartRoots = lib.unique (
    lib.mapAttrsToList (
      id: p:
      if verityStore && id == config.image.repart.verityStore.partitionIds.store then
        "/usr"
      else
        {
          "/" = builtins.storeDir;
          ${builtins.storeDir} = "/";
        }
        .${toString p.nixStorePrefix} or null
    ) repartStores
  );

  # systemd-repart finds mkfs.erofs on PATH, and nixpkgs builds erofs-utils
  # without libselinux: one with it comes first.
  repartWithLabels =
    let
      bp = pkgs.buildPackages;
    in
    bp.symlinkJoin {
      name = "systemd-repart-selinux-${bp.systemd.version}";
      paths = [ bp.systemd ];
      nativeBuildInputs = [ bp.makeWrapper ];
      postBuild = ''
        rm $out/bin/systemd-repart
        makeWrapper ${bp.systemd}/bin/systemd-repart $out/bin/systemd-repart \
          --prefix PATH : ${bp.erofs-utils.override { selinuxSupport = true; }}/bin
      '';
      passthru.selinuxErofs = true;
    };

  # The domains services really run in, against domainReport's prediction
  # (tools/selinux-audit.py); a command for people, no service. Through
  # `tool` so that the file is selinux-audit.py, not a store hash.
  auditTool = pkgs.writeShellScriptBin "selinux-audit" ''
    exec ${pkgs.python3}/bin/python3 -I ${tool "selinux-audit.py"} "$@"
  '';

  # What a label, a boolean or the policy has to do with a denial
  # (tools/selinux-why.py); setools from its own store path (-I ignores
  # PYTHONPATH), the tools by store path so that it works without them on PATH.
  whyTool = pkgs.writeShellScriptBin "selinux-why" ''
    exec ${pkgs.python3}/bin/python3 -I ${tool "selinux-why.py"} \
      --setools ${pkgs.setools}/${pkgs.python3.sitePackages} \
      --ausearch ${lib.getBin pkgs.audit}/bin/ausearch \
      --libselinux ${pkgs.libselinux.out}/lib/libselinux.so.1 \
      --known ${../tools/known-denials.txt} \
      "$@"
  '';

  # audit2allow, audit2why, semanage, sepolicy, chcat: nixpkgs' selinux-python.
  # libselinux's Python bindings, which it needs, do not build with SWIG 4.4
  # and later, which no longer define PyString_FromString (libselinux's SWIG
  # file still calls it; on Python 3 it was PyUnicode_FromString). The rest:
  # programs it runs by FHS path; the policy's description of every boolean
  # where the system profile has it (policyDoc); and semanage refuses to
  # change a store that is part of the system generation, saying what to set
  # instead (reading works: /var/lib/selinux/<type>/active leads to the store).
  libselinuxPython =
    (pkgs.libselinux.override {
      enablePython = true;
      inherit (pkgs) python3 python3Packages;
    }).overrideAttrs
      (old: {
        postPatch = (old.postPatch or "") + ''
          sed -i 's/PyString_FromString/PyUnicode_FromString/g' src/selinuxswig_python.i
        '';
      });
  selinuxPython = pkgs.selinux-python.overrideAttrs (old: {
    pythonPath = [
      libselinuxPython.py
    ]
    ++ lib.filter (p: (p.pname or "") != "libselinux") old.pythonPath;
    postPatch = (old.postPatch or "") + ''
      substituteInPlace sepolgen/src/sepolgen/audit.py \
        --replace-fail /sbin/ausearch ${lib.getBin pkgs.audit}/bin/ausearch
      substituteInPlace sepolgen/src/sepolgen/module.py \
        --replace-fail /usr/bin/checkmodule ${pkgs.checkpolicy}/bin/checkmodule \
        --replace-fail /usr/bin/semodule_package ${pkgs.semodule-utils}/bin/semodule_package
      # perm_map where nixpkgs installs it; the index of the policy's
      # interfaces (audit2allow -R) where the running system links it
      # (policy.interfaceInfo, systemBuilderCommands)
      substituteInPlace sepolgen/src/sepolgen/defaults.py \
        --replace-fail 'return "/var/lib/sepolgen"' 'return "${placeholder "out"}/var/lib/sepolgen"' \
        --replace-fail 'return data_dir() + "/interface_info"' 'return "/run/current-system/selinux/interface_info"'
      # sepolicy (interface -l, generate) would rebuild that index when the
      # headers are newer, and finds none (no /usr/share/selinux/default);
      # it is built with the policy, so there is nothing to do
      substituteInPlace sepolicy/sepolicy/__init__.py \
        --replace-fail '    ifile = defaults.interface_info()' '    return'
      substituteInPlace sepolicy/sepolicy/{__init__,manpage,interface}.py \
        --replace-fail /usr/share/selinux/devel/policy.xml /run/current-system/sw/share/selinux/devel/policy.xml
    '';
    postFixup = (old.postFixup or "") + ''
      # ahead of the wrapper's own lines (which run the program)
      cat > guard <<'EOF'
      for arg in "$@"; do
        case "$arg" in
          -a | --add | -d | --delete | -m | --modify | -D | --deleteall | -e | --enable | --disable | --remove)
            write=1 ;;
          # --remove for module; --range elsewhere, where it comes with -a or -m
          -r) if [ "''${1-}" = module ]; then write=1; fi ;;
        esac
      done
      case "''${1-}" in import | dontaudit) write=1 ;; esac
      if [ -n "''${write-}" ]; then
        echo "semanage: the policy store is part of the NixOS system and read-only." >&2
        echo "Declare the change in the configuration instead: security.selinux.booleans," >&2
        echo "logins, ports, permissiveDomains, pathAliases, policy.extraFileContexts," >&2
        echo "policy.extraModules or policy.disableDontaudit (README: \"Fedora's commands and their options here\")." >&2
        exit 1
      fi
      EOF
      sed -i '1r guard' $out/bin/semanage
      # audit2why and sepolgen are links that the programs tell apart by the
      # name they are run as, which the wrapper replaces with its own
      rm $out/bin/audit2why $out/bin/sepolgen
      printf '#!%s\nexec %s "$@"\n' ${pkgs.runtimeShell} "$out/bin/audit2allow -w" > $out/bin/audit2why
      printf '#!%s\nexec %s "$@"\n' ${pkgs.runtimeShell} "$out/bin/sepolicy generate" > $out/bin/sepolgen
      chmod +x $out/bin/audit2why $out/bin/sepolgen
    '';
  });
  # The policy's documentation of its modules and booleans (doc/policy.xml,
  # which Fedora installs as /usr/share/selinux/devel/policy.xml): where
  # sepolicy and semanage read the description of a boolean.
  # Copied (a few MB): a link would keep all modules (about 90 MB) in the
  # system's closure.
  policyDoc = pkgs.runCommand "selinux-policy-doc" { disallowedReferences = [ policy.modules ]; } ''
    install -Dm0644 -t $out/share/selinux/devel ${policy.modules}/usr/share/selinux/devel/policy.xml
  '';

  # selinux-pre-switch: the closure of the system whose switch-to-configuration
  # the transient unit is about to run, labelled with its own manifest by the
  # running system's labeller (this system's own would make the system depend
  # on itself). The running policy is still loaded: a label whose type only
  # the new policy defines is deferred (tools/apply-labels.py), and applied by
  # the new system's activation after it loads that policy, or at its boot.
  # Labels are only added (--add-only): with `boot`, dry-activate or a switch
  # that fails before its activation, the running system goes on running from
  # its own; the activation, or the next boot, resets what is stale.
  preSwitch = pkgs.writeShellScript "selinux-pre-switch" ''
    ${builtins.readFile ../tools/until-reboot.sh}
    unit=nixos-rebuild-switch-to-configuration.service
    exec_start=$(${config.systemd.package}/bin/systemctl show -P ExecStart "$unit")
    [[ $exec_start =~ path=([^\ \;]+) ]] || exit 0
    # not a system's switch-to-configuration: nothing to do
    [[ ''${BASH_REMATCH[1]} == */bin/switch-to-configuration ]] || exit 0
    toplevel=$(${pkgs.coreutils}/bin/readlink -f "''${BASH_REMATCH[1]%/bin/switch-to-configuration}")
    [[ $toplevel == ${builtins.storeDir}/* ]] || exit 0
    labels=$toplevel/selinux/labels
    if [ ! -e "$labels/manifest.tsv" ]; then
      # A system without this module (it is turned off, or a generation from
      # before it): no labels of its own, but with two tiers PID 1 would not
      # execute its switch-to-configuration either. Its closure is trusted as
      # that of a system with the module is: who may start this unit may
      # activate the system.
      labels=$(${pkgs.coreutils}/bin/mktemp -d)
      trap '${pkgs.coreutils}/bin/rm -rf "$labels"' EXIT
      : > "$labels/manifest.tsv"
      ${config.nix.package.out}/bin/nix-store -qR "$toplevel" > "$labels/trusted-paths" || exit
      until_reboot "$exec_start"
    fi
    echo "SELinux: labelling $toplevel before switching to it"
    SELINUX_LABELS=$labels ${withWritableStore ''/run/current-system/selinux/apply-labels "$0" --deep --add-only''} "$toplevel"
  '';

  # Directories NixOS activation creates for users.
  homeDirs = lib.unique (
    [ "/root" ]
    ++ lib.mapAttrsToList (_: u: u.home) (lib.filterAttrs (_: u: u.createHome) config.users.users)
  );

  # follows no link above a path, with every version of policycoreutils
  setfiles = "${pkgs.callPackage ../pkgs/setfiles { }}/bin/setfiles";
  # setfiles and restorecon glob every path they are given (tools/selinux_lib.py
  # setfiles_path): the shell function setfiles_escape, and the same in Nix
  setfilesEscape = builtins.readFile ../tools/setfiles-escape.sh;
  setfilesPath =
    lib.replaceStrings
      [
        "\\"
        "*"
        "?"
        "["
        "]"
        "{"
        "}"
        "~"
      ]
      [
        "\\\\"
        "\\*"
        "\\?"
        "\\["
        "\\]"
        "\\{"
        "\\}"
        "\\~"
      ];
  fileContexts = "/etc/selinux/targeted/contexts/files/file_contexts";

  # The one-off relabel of everything outside the store, with this
  # generation's file contexts; reads the initrd's mountinfo on stdin.
  relabel = pkgs.writeShellScript "selinux-relabel" ''
    exec ${pkgs.python3}/bin/python3 -I -u ${tool "relabel.py"} \
      --file-contexts ${policyRoot}/contexts/files/file_contexts \
      --setfiles ${setfiles} \
      --state ${stateDir} ${lib.optionalString permissiveFirstBoot "--permissive-first-boot"} \
      --not-at ${policy}/relabel-not-at \
      ${lib.escapeShellArgs (map (home: "--user-home=${home}") userHomes)} \
      ${
        lib.concatMapStringsSep " " (
          b:
          "--bind ${
            lib.escapeShellArgs [
              b.what
              b.where
            ]
          }"
        ) laterBinds
      } "$@"
  '';

  # The boot of the first labelling runs permissive, once. The initrd runs
  # this after the relabel, whether that worked or not: it makes this boot
  # permissive if it is that one (tools/relabel.py --first-boot).
  firstBoot = pkgs.writeShellScript "selinux-first-boot" ''
    exec ${relabel} --first-boot "$@"
  '';
  # What it mounts over /etc/selinux for that boot (COVER in tools/relabel.py).
  # Stays until the reboot: the notices tell by it which boot this is.
  firstBootCover = "/run/selinux-first-boot";
  # There while the initrd labels the store, and after that if it failed
  # (LABEL_FAILED in tools/relabel.py).
  labelFailed = "/run/selinux-label-failed";

  # Bind mounts of directories and files: from fileSystems, and from
  # systemd.mounts, where impermanence declares them (some in both). `later`:
  # made only after the initrd. `recursive`: with what is mounted below the
  # source. A directory bound onto itself (to make it a mount point of its own)
  # shows nothing new and is left out.
  bindMounts =
    let
      norm = p: if p == "/" then p else lib.removeSuffix "/" p;
      fromFileSystems = map (fs: {
        what = fs.device;
        where = fs.mountPoint;
        later = !utils.fsNeededForBoot fs;
        recursive = lib.elem "rbind" (mountOptions fs.options);
      }) (lib.filter (fs: isBind fs.options) (lib.attrValues config.fileSystems));
      # (`options` ends up in mountConfig.Options, which can be set by itself)
      unitOptions = m: m.mountConfig.Options or "";
      fromUnits = map (m: {
        inherit (m) what where;
        later = true;
        recursive = lib.elem "rbind" (mountOptions (unitOptions m));
      }) (lib.filter (m: isBind (unitOptions m)) config.systemd.mounts);
    in
    lib.filter (b: b.what != b.where) (
      map (
        b:
        b
        // {
          what = norm b.what;
          where = norm b.where;
        }
      ) (lib.filter (b: lib.hasPrefix "/" (toString b.what)) (fromFileSystems ++ fromUnits))
    );

  # Bind mounts the system makes only after the initrd: with impermanence,
  # every persisted directory not needed for boot. While the initrd runs,
  # what will be there is still at the source; one that the initrd has
  # mounted after all is left alone by the relabel. One per mount point.
  laterBinds = lib.attrValues (
    lib.listToAttrs (
      map (b: lib.nameValuePair b.where { inherit (b) what where; }) (lib.filter (b: b.later) bindMounts)
    )
  );

  # All paths of a bind mount show the same inodes, so a lookup by any of them
  # must give the same label, whoever looks it up: tmpfiles' `z`/`Z` on the
  # source (an impermanence setup fixing the owner of /persistent/home/<user>)
  # or a restorecon of the persistent volume, which without an alias
  # (file_contexts.subs) gave the home default_t. Which path is the alias of
  # the other depends on what the policy says of them: the source of a
  # persisted directory, the mount point of a standard directory shown a second
  # time. Homes stay homes wherever they are shown (/home at /export/home, whose
  # label would let every domain read them). So the policy build decides
  # (pkgs/selinux-policy/bind-subs.py). Not the store or what holds it, on
  # either side: its labels are the module's own, and `/` bound a second time
  # would make every path an alias.
  aliasedBinds =
    let
      store = builtins.storeDir;
      holdsStore = path: covers store path || covers path store;
    in
    lib.unique (
      map (b: [
        b.what
        b.where
        b.recursive
      ]) (lib.filter (b: !(holdsStore b.what || holdsStore b.where)) (bindMounts ++ sameFileSystem))
    );
  # A disk or a subvolume mounted at two places shows the same files too: the
  # first place and each other one, like a bind mount.
  sameFileSystem =
    let
      # (what the mount shows of the disk)
      part =
        o:
        lib.optional (lib.any (p: lib.hasPrefix p o) [
          "subvol="
          "subvolid="
          "X-mount.subdir="
        ]) (lib.replaceStrings [ "=/" ] [ "=" ] o);
      # (groupBy takes no key that refers to the store: an image in it)
      key =
        fs:
        builtins.unsafeDiscardStringContext (
          lib.concatStringsSep "," (
            [ (toString fs.device) ] ++ lib.sort lib.lessThan (lib.concatMap part (mountOptions fs.options))
          )
        );
      onDisk =
        fs:
        lib.elem fs.fsType ([ "auto" ] ++ labelledFsTypes)
        && fs.device != null
        && !isBind fs.options
        && !covers fs.mountPoint builtins.storeDir;
      places = lib.mapAttrsToList (_: map (fs: noSlash fs.mountPoint)) (
        lib.groupBy key (lib.filter onDisk (lib.attrValues config.fileSystems))
      );
    in
    lib.concatMap (
      at:
      map (where: {
        what = lib.head at;
        inherit where;
        recursive = false;
      }) (lib.tail at)
    ) places;
  # Where users who log in have their homes: these keep the label of a home
  # wherever else a mount shows them.
  userHomes = lib.unique (
    lib.filter (home: home != "/" && home != "/var/empty") (
      map (u: noSlash u.home) (
        lib.attrValues (
          lib.filterAttrs (n: u: n == "root" || u.isNormalUser || cfg.logins ? ${n}) config.users.users
        )
      )
    )
  );
  # Where the module's state directory is while the initrd runs: the source
  # of the bind mount that will cover it, if there is one (impermanence
  # persisting /var/lib/selinux). The initrd reads and writes the record of
  # the one-off relabel there, so that it is the one the system sees.
  stateDir =
    let
      deepest = deepestCovering "where" laterBinds "/var/lib/selinux";
    in
    if deepest == null then
      "/var/lib/selinux"
    else
      deepest.what + lib.removePrefix deepest.where "/var/lib/selinux";

  pamPackage = config.security.pam.package;

  # Settings that build but leave the system with less SELinux than it
  # declares, in one list. A fatal one stops the evaluation (logins that fail
  # at pam_selinux, a policy never loaded, a bus that asks no policy, a kernel
  # that runs without SELinux); the others are warnings. The programs are
  # checked at evaluation, without building them: one built with SELinux
  # links libselinux (nixpkgs' withSelinux, or this module's dbus and sudo).
  withLibselinux =
    pkg:
    lib.any (p: lib.isDerivation p && lib.getName p == "libselinux") (
      (pkg.buildInputs or [ ]) ++ (pkg.propagatedBuildInputs or [ ])
    );
  builtWithout =
    option: fix:
    "${option} is built without SELinux: ${fix}, or leave ${option} unset (security.selinux sets one built with SELinux).";
  params = config.boot.kernelParams;
  lsmWithoutSelinux = lib.filter (
    p: lib.hasPrefix "lsm=" p && !lib.elem "selinux" (lib.splitString "," (lib.removePrefix "lsm=" p))
  ) params;
  bus =
    if config.services.dbus.implementation == "broker" then
      {
        option = "services.dbus.brokerPackage";
        pkg = config.services.dbus.brokerPackage;
        flag = "-Dselinux=true";
      }
    else
      {
        option = "services.dbus.dbusPackage";
        pkg = config.services.dbus.dbusPackage;
        flag = "-Dselinux=enabled";
      };
  fallOpen = [
    {
      fatal = true;
      ok = !config.security.apparmor.enable;
      # Both evaluate, but the kernel runs one major LSM: with SELinux
      # first, AppArmor is silently inactive.
      message = "security.selinux and security.apparmor cannot both be enabled: the kernel runs only one of them, and AppArmor would silently be inactive.";
    }
    {
      fatal = true;
      ok = withLibselinux pamPackage;
      message = builtWithout "security.pam.package" "every login's PAM stack requires pam_selinux.so, which it lacks, so no one could log in (console, ssh, user sessions). Use pkgs.linux-pam.override { withSelinux = true; }";
    }
    {
      fatal = true;
      ok = withLibselinux config.systemd.package;
      message = builtWithout "systemd.package" "systemd would load no policy at boot, and the system would run without SELinux. Use pkgs.systemd.override { withSelinux = true; }";
    }
    {
      fatal = true;
      ok = !config.services.dbus.enable || withLibselinux bus.pkg;
      message = builtWithout bus.option "the bus would not ask the policy who may own a name or send a message (Fedora's policy controls both). Build it with libselinux and ${bus.flag}";
    }
    {
      fatal = true;
      ok = !lib.elem "selinux=0" params;
      message = "security.selinux: selinux=0 in boot.kernelParams turns SELinux off at every boot. Remove it (security.selinux.mode = \"permissive\" logs without enforcing).";
    }
    {
      fatal = true;
      ok = lsmWithoutSelinux == [ ];
      message = "security.selinux: an lsm= without selinux in boot.kernelParams (${lib.concatStringsSep " " lsmWithoutSelinux}) starts the kernel without SELinux. Remove it and list the LSMs in security.lsm, which security.selinux adds selinux to.";
    }
    {
      fatal = false;
      ok = !(cfg.mode == "enforcing" && lib.elem "enforcing=0" params);
      message = "security.selinux.mode is \"enforcing\", but enforcing=0 in boot.kernelParams boots every generation permissive. Remove it, or set security.selinux.mode = \"permissive\" if that is what you want.";
    }
    {
      # Fatal while a login is a confined administrator: their sudo would
      # stay staff_t, and `sudo nixos-rebuild` that could repair it is refused.
      fatal = sudoRoleConfig != "";
      ok = !config.security.sudo.enable || withLibselinux config.security.sudo.package;
      message = builtWithout "security.sudo.package" "sudo cannot change roles (sudo -r, role= in sudoers), so a confined administrator's sudo stays in their own domain${
        lib.optionalString (staffLogins != { })
          " (security.selinux.logins maps ${lib.concatStringsSep ", " (lib.attrNames staffLogins)} to staff_u: `sudo nixos-rebuild` would be refused)"
      }. Build it with libselinux and --with-selinux";
    }
    {
      fatal = false;
      ok = !config.services.openssh.enable || withLibselinux config.services.openssh.package;
      message = builtWithout "services.openssh.package" "sshd does not set the SELinux context of a login itself and relies on pam_selinux alone (Fedora builds it with SELinux). Use pkgs.openssh.override { withSelinux = true; }";
    }
  ];

  # The system being booted, for the initrd's units: initrd-find-nixos-closure
  # links it as /nixos-closure. nixos-init has no such unit; with it, this
  # finds the system the way nixos-init does, as the directory of the last
  # init= of the kernel command line, its links resolved inside /sysroot.
  # Sets $closure (empty: none).
  findClosure =
    if config.system.nixos-init.enable then
      ''
        init=
        for o in $(< /proc/cmdline); do
          case $o in
            init=*) init=''${o#init=} ;;
          esac
        done
        closure=$(${config.system.nixos-init.package}/bin/resolve-in-root /sysroot "$init") || closure=
        closure=''${closure%/*}
      ''
    else
      ''
        closure="$(realpath /nixos-closure)"
      '';

  # --- the /etc overlay (system.etc.overlay) --------------------------------

  etcOverlay = config.system.etc.overlay;
  # With a mutable overlay, what is written to /etc lands in the upper
  # directory, next to the overlay's work directory (NixOS' own paths,
  # nixos/modules/system/etc/etc-activation.nix).
  etcRw = "/.rw-etc";
  etcUpper = "${etcRw}/upper";
  # What of /etc every boot labels after activation (selinux-relabel): /etc,
  # or with the overlay only the upper directory, where activation's files
  # are, never through the overlay (see etcMetadataImage); and the work
  # directory, whose own work/ each mount of the overlay makes anew (in the
  # initrd: without a label).
  etcRelabel = if !etcOverlay.enable then [ "/etc" ] else lib.optional etcOverlay.mutable etcRw;
  # setfiles does not cross mount points (it walks with
  # SELINUX_RESTORECON_XDEV), and a switch also writes to file systems mounted
  # below /etc: a directory impermanence persists, such as /etc/NetworkManager,
  # where activation copies NetworkManager's dispatcher scripts anew. A new
  # file there gets its directory's type (NetworkManager_dispatcher_script_t,
  # or NetworkManager_etc_t in a dispatcher.d activation has just made; not
  # the script's own), and keeps it, as the next boot's initrd does not see
  # it (impermanence mounts the directory after the initrd). This prints
  # those mount points, to be walked each on its own: those that are writable
  # and of a file system that keeps labels (labelledFsTypes, and tmpfs). One
  # whose name /proc/mounts had to escape (a space) is left out.
  # (escaped for setfiles, which globs them)
  etcMounts = ''
    ${setfilesEscape}
    while read -r _ _target _fstype _opts _; do
      case "$_target" in /etc/*) ;; *) continue ;; esac
      case "$_target" in *\\*) continue ;; esac
      case ",$_opts," in *,ro,*) continue ;; esac
      case " ${lib.concatStringsSep " " labelledFsTypes} tmpfs " in
        *" $_fstype "*) setfiles_escape "$_target" && printf '%s\n' "$escaped" ;;
      esac
    done < /proc/mounts
  '';

  # NixOS' own image of /etc (nixos/modules/system/etc/etc.nix), from the
  # definitions of system.build: the one below must be the same, but for the
  # labels.
  nixosEtcImages = map (d: d.value.etcMetadataImage) (
    lib.filter (
      d: lib.hasSuffix "/nixos/modules/system/etc/etc.nix" (toString d.file) && d.value ? etcMetadataImage
    ) options.system.build.definitionsWithLocations
  );

  # The lower layer of the /etc overlay: an erofs image of /etc's entries,
  # built from a composefs dump. NixOS builds it without labels, so that every
  # file of /etc would be file_t, and the image is read-only. Labelling
  # through the overlay instead (setfiles -F /etc, as without it) would copy
  # every file up into the upper directory, a symlink whole: it would then
  # hide what later generations bring there, for good. So the labels go into
  # the image, each entry the one its /etc path has (tools/label-etc-image.py),
  # between NixOS' own steps, which are repeated here. Not by taking NixOS'
  # image apart afterwards: composefs-info prints the dump of an image with
  # its payloads (the data layer's paths) mangled. If nixpkgs changes its
  # steps, the image without labels is no longer the same as NixOS' own, and
  # the build stops here.
  etcMetadataImage =
    pkgs.runCommandLocal "etc-metadata.erofs"
      {
        nativeBuildInputs = with pkgs.buildPackages; [
          composefs
          erofs-utils
          python3
        ];
        etcJson = pkgs.writeText "etc-json" (builtins.toJSON etcEntries);
        dumpScript = /. + modulesPath + "/system/etc/build-composefs-dump.py";
        nixosImage = lib.head nixosEtcImages;
      }
      ''
        python3 -P $dumpScript $etcJson > dump
        mkcomposefs --from-file dump plain.erofs
        if ! cmp -s plain.erofs $nixosImage; then
          echo "selinux: NixOS builds its /etc image ($nixosImage) other than this module, which repeats its steps to add the labels (modules/selinux.nix: etcMetadataImage): nixpkgs' nixos/modules/system/etc/etc.nix has changed, and the module has to follow." >&2
          exit 1
        fi
        python3 -I ${tool "label-etc-image.py"} \
          --libselinux ${pkgs.buildPackages.libselinux.out}/lib/libselinux.so.1 \
          --file-contexts ${policyRoot}/contexts/files/file_contexts \
          < dump > labelled
        mkcomposefs --from-file labelled $out
        fsck.erofs $out
      '';
in
{
  # Options of earlier versions: setting one stops the build with what to do.
  imports = lib.mapAttrsToList (
    option:
    lib.mkRemovedOptionModule (
      [
        "security"
        "selinux"
      ]
      ++ lib.splitString "." option
    )
  ) removedOptions;

  options = {
    # Each service derives its own relabelling from its own setup script (a
    # definition over all of systemd.services would depend on itself).
    systemd.services = mkOption {
      type = types.attrsOf (
        types.submodule (
          { config, ... }:
          let
            # the directories systemd creates for the unit, which a setup script
            # usually reaches through $STATE_DIRECTORY and the like
            dirs = unitDirs {
              bases = {
                StateDirectory = "/var/lib";
                RuntimeDirectory = "/run";
                CacheDirectory = "/var/cache";
                LogsDirectory = "/var/log";
                ConfigurationDirectory = "/etc";
              };
            } config.serviceConfig;
            # (the condition does not look at serviceConfig, which this defines)
            paths = lib.unique (setupPaths config.preStart ++ dirs);
          in
          {
            config.serviceConfig.ExecStartPre = lib.mkIf (
              cfg.enable && cfg.relabelAfterSetup && config.preStart != ""
            ) (lib.mkAfter [ "+${relabelSetup} ${lib.escapeShellArgs paths}" ]);
          }
        )
      );
    };

    # In every pool's own settings: `phpOptions` may be a string or a set, and one
    # of each cannot be merged.
    services.phpfpm.pools = mkOption {
      type = types.attrsOf (
        types.submodule {
          config.settings = lib.mkIf noPhpJit { "php_admin_value[pcre.jit]" = lib.mkDefault 0; };
        }
      );
    };
  };

  options.security.selinux = {
    enable = mkEnableOption "SELinux with Fedora's targeted policy";

    selinuxCoreutils = mkOption {
      type = types.bool;
      default = true;
      description = "Install coreutils built with SELinux support (ls -Z, id -Z, ...).";
    };

    mode = mkOption {
      type = types.enum [
        "enforcing"
        "permissive"
      ];
      default = "enforcing";
      description = ''
        `enforcing` blocks what the policy doesn't allow. `permissive` only logs it.
        Start with `permissive`. `docs/install.md`, section 5, lists what to check
        before you enforce.

        The mode applies from the next boot. With `enforcing`, the boot that labels
        the files for the first time still runs permissive, once
        (`docs/first-boot.md`). An image with a read-only store enforces from its
        first boot. A switch changes the running mode only if this value
        differs from the previous generation's. After `setenforce 0` or a boot with
        `enforcing=0` the system stays permissive until the next boot.

        `enforcing=1` or `enforcing=0` in {option}`boot.kernelParams` wins over this
        option at every boot.
      '';
    };

    policy = {
      nnpTransitions = mkOption {
        type = types.enum [
          "init"
          "services"
          "all"
        ];
        default = "services";
        description = ''
          Which domain transitions may happen under NoNewPrivileges.

          `init`: only those the service manager makes when it starts a unit. A helper
          started by a unit with `NoNewPrivileges=` then stays in the daemon's domain
          and may lack what it needs.

          `services` (the default): every transition the policy allows, except from
          login users' domains. NixOS sets NoNewPrivileges on many units the policy
          wasn't written for, and everything below a unit inherits it. A login user's
          sandboxed application stays in its domain.

          `all`: every transition the policy allows, for login users too. A process
          that sets NoNewPrivileges and a seccomp filter on itself can then still
          enter another domain by running that domain's entrypoint. Setuid bits and
          file capabilities stay ignored.
        '';
      };
      disableDontaudit = mkOption {
        type = types.bool;
        default = false;
        description = "Link the policy without dontaudit rules (like `semodule -DB`), to see every denial.";
      };
      extraRules = mkOption {
        type = types.lines;
        default = "";
        example = ''
          gen_require(`
            type staff_t, var_run_t, unconfined_service_t;
          ')
          allow staff_t var_run_t:sock_file write;
          allow staff_t unconfined_service_t:unix_stream_socket connectto;
        '';
        description = ''
          Rules of your own, in the language of Fedora's policy source. Besides `allow`
          lines these can be calls of its macros and interfaces. `gen_require` names the
          types they use. `audit2allow -r` prints rules in this form.

          A rule is for all programs of its domain. `docs/recipes.md`, "A rule of your own",
          goes from a denial to a rule.
        '';
      };
      extraFileContexts = mkOption {
        type = types.lines;
        default = "";
        description = ''
          Extra file context specifications for the NixOS add-on module.

          The module looks up `/var/lib/private` as `/var/lib`, where Fedora has the
          types of the services, and the same for `/var/log` and `/var/cache`. It does
          that for other directories of services too, such as `/var/lib/postfix/queue`. A
          line for such a directory, or for a path in it, turns that off for the whole
          directory, and its service may then no longer be able to write there. To label
          only one path in it, use {option}`security.selinux.fileAliases` instead.
        '';
      };
      extraModules = mkOption {
        type = types.listOf types.path;
        default = [ ];
        example = lib.literalExpression "[ ./local.cil ]";
        description = ''
          Policy modules of your own to link into the policy, compiled (`.pp`) or in CIL
          (`.cil`). For a few rules {option}`security.selinux.policy.extraRules` is easier.
        '';
      };
      packageModules = mkOption {
        type = types.attrsOf (types.nullOr types.path);
        example = lib.literalExpression ''
          {
            # leave one out
            cockpit = null;
            # or add one in source form: ./policy/foo.te (and foo.if, foo.fc)
            foo = ./policy;
          }
        '';
        description = ''
          Policy modules that Fedora ships in packages of their own, for example
          mysql-selinux with MariaDB. The attribute name is the module name. The
          value is the directory with its `.te` file, and `.if` and `.fc` if it has
          them.

          All of Fedora's modules listed here are built into the policy by default,
          whether the service is enabled or not. Set one to `null` to leave it out,
          or the whole option to `lib.mkForce { }`.
        '';
      };
      package = mkOption {
        type = types.package;
        readOnly = true;
        default = policy;
        description = "The linked policy.";
      };
    };

    booleans = mkOption {
      type = types.attrsOf types.bool;
      default = { };
      description = "SELinux booleans to set when linking the policy.";
    };

    ports = mkOption {
      type = types.listOf (
        types.submodule {
          options = {
            port = mkOption {
              type = types.either types.port (
                types.addCheck (types.strMatching "[0-9]{1,5}-[0-9]{1,5}") (
                  s: lib.head (portEnds s) <= lib.last (portEnds s) && lib.last (portEnds s) <= 65535
                )
                // {
                  description = "range of ports, \"<lowest>-<highest>\"";
                }
              );
              example = "8000-8010";
              description = "A port, or a range of them (`\"8000-8010\"`).";
            };
            protocol = mkOption {
              type = types.enum [
                "tcp"
                "udp"
                "sctp"
                "dccp"
              ];
              default = "tcp";
              description = "The protocol.";
            };
            type = mkOption {
              type = types.strMatching "[A-Za-z0-9_]+";
              example = "ssh_port_t";
              description = "The port type a service's domain may bind or connect to.";
            };
          };
        }
      );
      default = [ ];
      example = [
        {
          port = 2222;
          type = "ssh_port_t";
        }
      ];
      description = ''
        Port labels, as `semanage port -a` sets them elsewhere. A service may bind
        a port only if its domain may bind the port's type. For example, sshd on
        port 2222 needs that port labelled `ssh_port_t`. An entry replaces the
        policy's own label for the port. `seinfo --portcon <port>` shows the label.
      '';
    };

    permissiveDomains = mkOption {
      type = types.listOf (types.strMatching "[A-Za-z0-9_]+");
      default = [ ];
      example = [ "httpd_t" ];
      description = ''
        Domains that are permissive while the rest of the system enforces. Their
        denials are logged (with `permissive=1`) and nothing is refused. This is
        what `semanage permissive -a` does elsewhere. `seinfo --permissive` lists
        them, including Fedora's own.
      '';
    };

    fileAliases = mkOption {
      type = types.attrsOf absolutePath;
      default = { };
      example = {
        "/etc/NetworkManager/dispatcher.d/03userscript0001" =
          "/etc/NetworkManager/dispatcher.d/20-chrony-onoffline";
      };
      description = ''
        Like {option}`security.selinux.pathAliases`, but creates nothing. Use it
        for single files that have another name on NixOS, and for directories that
        something else creates, such as a unit's `RuntimeDirectory=`.
      '';
    };

    labelSecrets = mkOption {
      type = types.bool;
      default = true;
      description = ''
        Label the secrets of sops-nix and agenix (`nixos_secret_t`) so that
        confined services can read them. The domains in `secretReaders` may then
        read all of these secrets, as far as the owner and mode of each file
        allow. Turning it off takes effect at the next boot.
      '';
    };

    secretReaders = mkOption {
      type = types.listOf (types.strMatching "[A-Za-z][A-Za-z0-9_]*");
      default = [
        # what systemd starts as a daemon
        "daemon"
        # and what such a daemon starts, or a unit, to do its work: Postfix's
        # and Dovecot's own processes, sshd's, CGI scripts, swanctl, openconnect
        "postfix_domain"
        "dovecot_domain"
        "sshd_session_t"
        "httpd_sys_script_t"
        "ipsec_mgmt_t"
        # postmap -F, which copies keys into a map (tls_server_sni_maps)
        "postfix_map_t"
        "vpnc_t"
        # sendmail and msmtp, as services call them
        "sendmail_t"
        "system_mail_t"
        "logrotate_mail_t"
        "logwatch_mail_t"
      ];
      defaultText = lib.literalMD "the group `daemon` and the programs daemons start for their work";
      example = [
        "httpd_t"
        "postgresql_t"
      ];
      description = ''
        The confined domains that may read the secrets of sops-nix and agenix, and
        the keys of `security.acme`. A name that ends in `_t` is a domain, any
        other a group of domains (an attribute of the policy). A list of your own
        replaces this one, so name your web and mail servers in it too. systemd,
        services that are not confined and a few system tools that may read
        nearly every file can always read them.
      '';
    };

    pathAliases = mkOption {
      type = types.attrsOf absolutePath;
      default = { };
      example = {
        "/var/lib/postfix/queue" = "/var/spool/postfix";
      };
      description = ''
        Labels a path outside the store like another path. Everything below the
        left-hand path is labelled as if it were below the right-hand one. Use it
        when a service keeps its data somewhere Fedora's policy doesn't expect. The
        left-hand path is created as a directory.
      '';
    };

    nixDaemonDomain = mkOption {
      type = types.bool;
      default = true;
      description = ''
        Run the Nix daemon in a domain of its own (`nix_daemon_t`), so that the
        policy can say who may connect to it. The daemon stays unconfined. By
        default the policy then refuses confined logins (`user_t`, `staff_t`), see
        {option}`security.selinux.nixForConfinedLogins`. Root through sudo
        (`sysadm_t`) can always use the daemon.
      '';
    };

    nixBuildDomain = mkOption {
      type = types.bool;
      default = lib.getName config.nix.package == "nix";
      defaultText = lib.literalMD "`true` with Nix (`nix.package` named `nix`), `false` otherwise";
      description = ''
        Run Nix builds in a confined domain, `nix_build_t`. A build may use the
        store, its output and build directory, the sandbox's devices and the
        network. It may not read home directories, `/root` or other system files,
        signal or trace other processes, change labels or the policy, or use
        capabilities outside its user namespace.

        This needs `nixDaemonDomain`. Leave `allow-new-privileges` off (the
        default), or a builder could start the unconfined hook domain. Trusted
        users can set `allow-new-privileges` and the hooks for their own builds, so
        their builds are not confined. They are root-equivalent anyway. Only
        builds the daemon runs are confined.

        The build hook for remote builds stays unconfined. So do `pre-build-hook`,
        `post-build-hook` and `diff-hook` when they are store paths. Hooks at other
        paths run as a build does, or not at all if the file has no program type.
        The module warns about these. `ssh` for `ssh://` substituters also runs as
        a build does and can't read its keys.

        Builds can't use files outside the store and the build directory, even with
        `sandbox-paths` or without the sandbox. The module warns about such sandbox
        paths. Two of them work. One is the directory of `programs.ccache`, where
        every build can then change what later builds take from the cache. The other
        is `/run/binfmt` for `boot.binfmt.emulatedSystems`.

        Off by default with Lix. Its daemon starts the sandbox and the build hook
        through helper programs that the policy can't tell apart, so they would run
        confined.
      '';
    };

    relabelAfterSetup = mkOption {
      type = types.bool;
      default = true;
      description = ''
        Relabel what a service's setup script (`preStart`) created, before the
        service starts. This covers the paths the script names below /var, /run and
        /etc, and the unit's `StateDirectory=` and similar directories.

        A path with the wrong label is relabelled with everything below it. If its
        label is right, only the entries directly in it are checked. Wrong ones are
        relabelled with everything below them.

        Paths that a script computes and other `ExecStartPre=` commands are not
        covered. `docs/recipes.md` shows how to relabel those.
      '';
    };

    logins = mkOption {
      # SELinux user names end in _u: "staff" fails here, not after a link
      type = types.attrsOf (types.strMatching "[A-Za-z0-9_]+_u");
      default = { };
      example = {
        alice = "staff_u";
      };
      description = ''
        The SELinux user for a login, as `semanage login -a -s` sets it elsewhere.
        Everyone else gets the policy's default, `unconfined_u`.

        A mapped user needs a fixed {option}`users.users.<name>.uid` because the
        file contexts name `/run/user/<uid>`. A login mapped to `staff_u` needs
        sudo to become `sysadm_r`. sudo-rs doesn't work for that.

        `"%<group>"` maps the members of a group and `__default__` everyone else.
        Declared users of a mapped group get file contexts of their own if they
        have a fixed uid. Without one their home keeps the generic ones of
        `__default__`.

        A normal user in two mapped groups needs an entry of their own, and an
        assertion names them. A normal user's group is `users` by default, so if
        you map `%users` and `%wheel`, each member of `wheel` needs an entry.
        Without a uid the first group by name wins, with a warning.
      '';
    };

    pamServices = mkOption {
      type = types.listOf types.str;
      default = [ ];
      example = [ "xrdp-sesman" ];
      description = ''
        More PAM services whose sessions get the login's SELinux context. `login`,
        `sshd`, systemd's user manager, `run0` and cockpit have it already. GDM uses
        the rules of `login`. A session whose PAM service has no such rules doesn't
        get the login's context, even if the login is mapped to a confined user.
        The build warns about such services when
        {option}`security.selinux.logins` confines anyone.
      '';
    };

    nixForConfinedLogins = mkOption {
      type = types.bool;
      default = false;
      description = ''
        Let logins mapped to a confined SELinux user use the Nix daemon and read
        Nix's database, as `nh` does to compare two systems. The daemon
        is not confined and its builds may do more than a confined login, so with
        `true` such a user can get around their confinement.

        With `false` the daemon refuses them. When {option}`security.selinux.logins`
        confines anyone, {option}`nix.settings.allowed-users` defaults to every other
        user declared in {option}`users.users`. Users that are not declared there and
        `DynamicUser=` services are then refused too. A list of your own replaces this
        default. Confined users can still run what is in the store. A confined
        administrator upgrades as root, with `sudo nixos-rebuild switch` or
        `sudo nh os switch -R`.

        With {option}`nixDaemonDomain` (the default) the policy also keeps the
        confined login domains from the daemon's socket, whatever nix.conf says.
        This covers a system user that logs in confined through `%group` or
        `__default__`, which nix.conf alone lets in. The user's services keep the
        daemon.

        The build fails if {option}`nix.settings` or {option}`nix.extraOptions`
        lets a confined login in through `allowed-users` or `trusted-users`. It
        does not check files that an `include` line names, `NIX_CONFIG`, root's
        `~/.config/nix/nix.conf` or `/etc/xdg/nix/nix.conf`. Without
        {option}`nixDaemonDomain` these can let confined logins in.
      '';
    };

    fhsEquivalents = mkOption {
      type = types.listOf (
        types.submodule {
          options = {
            path = mkOption {
              type = types.path;
              description = "A store path, or a path below one.";
            };
            fhs = mkOption {
              type = types.str;
              description = "The path this is on an FHS distribution.";
            };
          };
        }
      );
      default = [ ];
      example = lib.literalExpression ''
        [ { path = "''${pkgs.nsncd}/bin/nsncd"; fhs = "/usr/bin/nscd"; } ]
      '';
      description = ''
        Tells the labeller which path a store file would have on another
        distribution, when its place in the store doesn't say so. The file gets the
        label of that path.

        Most files need no entry. `<pkg>/bin/x` is looked up as `/usr/bin/x`,
        `<pkg>/etc/y` as `/etc/y`, every {option}`environment.etc` source as its
        target and every generated unit as `/usr/lib/systemd/system/<unit>`.
      '';
    };

    store = {
      trust = mkOption {
        type = types.enum [
          "everything"
          "system"
        ];
        default = "system";
        description = ''
          Which store content counts as installed software (`bin_t`).

          `system` (the default): only the closure of system generations that were
          activated on this machine. Everything else is `nix_store_t` until a
          generation with it is activated. Every domain can read that type. Login
          users, the service manager acting for an administrator and domains with
          unconfined file access can run it. A confined daemon can't. On Fedora a
          confined daemon also only runs what root installed.

          `everything`: every store path. Nothing has to be relabelled on a switch,
          but a confined daemon may then run what any user built.

          A change applies to the whole store at the next boot. With `system`, paths
          outside the booted closure go to `nix_store_t`, and paths of another
          generation are raised again when you activate it.
        '';
      };
      canonicalLinks = mkOption {
        type = types.bool;
        default = true;
        description = ''
          Put every specially labelled file into `/nix/store/.links` when it is
          labelled, as `nix-store --optimise` would. With
          {option}`security.selinux.store.trust` `= "system"` that is every file of
          the system closure.

          The optimiser replaces identical files with hard links to the first one it
          met. Any user can add a copy of a daemon's program to the store. Without
          this option the program could become a link to that copy, take its label and
          start unconfined.

          This relies on the layout of `/nix/store/.links`, an internal of Nix. If
          Nix changed it, the labels would stay right but this protection would be
          lost. It is needed until Nix keeps files with different labels apart (see
          upstream-proposals/ in this repository).
        '';
      };
      readOnlyImage = mkOption {
        type = types.bool;
        default =
          storeFileSystem != null
          && lib.elem storeFileSystem.fsType [
            "erofs"
            "squashfs"
          ]
          || verityStore;
        defaultText = lib.literalMD ''
          `true` if the file system the store is on (in `fileSystems`, through
          bind mounts) is erofs or squashfs, or with `image.repart.verityStore`
        '';
        description = ''
          The store is a read-only image that was labelled when it was built. Nothing
          labels it at boot, on a switch or after the store optimiser. Everything
          outside the store is labelled as usual. Such a system enforces from its
          first boot.

          An erofs store that `image.repart` builds is labelled by itself. Other
          image builders can use
          {option}`security.selinux.store.imageFileContexts`. A squashfs store can't
          have labels because mksquashfs doesn't support file contexts.
        '';
      };
      imageFileContexts = mkOption {
        type = types.package;
        readOnly = true;
        default = imageFileContexts;
        defaultText = lib.literalMD "the policy's file contexts, with the label manifest for the store";
        description = ''
          The file contexts to label a store image with while it is built.
          `image.repart` uses them by itself for an erofs store. For another image
          builder use `mkfs.erofs --hard-dereference
          --file-contexts=<this>/file_contexts`, and `--mount-point=/nix/store` for
          an image of the store alone.
        '';
      };
    };

    checks = {
      domains = mkOption {
        type = types.enum [
          "off"
          "warn"
          "error"
        ];
        default = "error";
        description = ''
          Predict the SELinux domain of every system service at build time. A finding
          is a service that would run unconfined although the policy has a domain for
          its program (UNCONFINED), or that would be refused (DENIED). `"error"`
          fails the build on these and `"warn"` lists them when the system is
          activated. Accept single units with
          {option}`security.selinux.checks.ignoreUnits`.

          Three other findings never fail or warn and are only in `report.txt`.
          UPSTREAM-POLICY means the service runs unconfined although the policy has a
          domain with its name, because its program is installed elsewhere, such as
          tomcat's. UNRESOLVED means the unit's program was not found.
          MISPLACED means the service runs unconfined, but its program would have a
          domain at its usual path on Fedora. The report suggests the
          {option}`security.selinux.fhsEquivalents` line for it.

          With `"error"` and `"warn"` the report is in `$toplevel/selinux/domains`.
          `"off"` skips the check and there is no report.

          With libvirtd enabled, this module adds `libvirt-guests.service` to
          {option}`security.selinux.checks.ignoreUnits`. Fedora runs it unconfined
          too.
        '';
      };
      ignoreUnits = mkOption {
        type = types.listOf types.str;
        default = [ ];
        example = [ "firewall.service" ];
        description = ''
          Units to leave out of {option}`security.selinux.checks.domains`. They still
          run unconfined, or are refused, at run time. The check after each boot and
          switch (`selinux-self-check`) doesn't report them either. `foo@.service`
          stands for every instance. A program that runs in the kernel's domain
          outside every service has no unit to name here and is always reported.
        '';
      };
    };

    domainReport = mkOption {
      type = types.package;
      readOnly = true;
      default = domainReport;
      description = "Build-time prediction of the domain of every service (tools/predict-domains.py).";
    };

    labels = mkOption {
      type = types.package;
      readOnly = true;
      default = labels;
      description = "Build-time label manifest for the system closure.";
    };
  };

  config = lib.mkMerge [
    {
      # one by one, so that setting one to null leaves the others
      security.selinux.policy.packageModules = lib.mapAttrs (_: lib.mkDefault) packageModuleSrcs;

      # In every system that has the module, SELinux on or off (in nixpkgs: in
      # every system). A machine that once ran with SELinux and is now booted
      # without it creates files without labels; mark it so that the next boot
      # with SELinux relabels everything. Fedora: selinux-autorelabel-mark.service.
      systemd.services.selinux-record-boot = lib.mkIf cfg.enable {
        description = "Record this boot as one with SELinux";
        wantedBy = [ "sysinit.target" ];
        # Before the journal on disk has this boot, and not only after
        # local-fs.target: a boot that ended while it waited for another disk
        # (its passphrase) would look like one without SELinux.
        after = [ "systemd-remount-fs.service" ];
        before = [
          "systemd-journal-flush.service"
          "sysinit.target"
        ];
        unitConfig = {
          DefaultDependencies = false;
          ConditionSecurity = "selinux";
          RequiresMountsFor = "/var/lib/selinux";
        };
        serviceConfig.Type = "oneshot";
        # The last hundred are plenty: the check looks at one boot, the one
        # before; the list only keeps boots with a volatile journal from
        # looking like boots without SELinux.
        script = ''
          mkdir -p /var/lib/selinux
          f=/var/lib/selinux/boots
          { [ -e $f ] && tail -n 99 $f; tr -d - < /proc/sys/kernel/random/boot_id; } > $f.new
          sync $f.new
          mv $f.new $f
          sync /var/lib/selinux
        '';
      };
      systemd.services.selinux-autorelabel-mark = {
        description = "Mark the need to relabel after a boot without SELinux";
        wantedBy = [ "sysinit.target" ];
        after = [ "local-fs.target" ];
        before = [ "sysinit.target" ];
        unitConfig = {
          DefaultDependencies = false;
          ConditionSecurity = "!selinux";
          ConditionPathExists = "/var/lib/selinux/.relabelled";
        };
        serviceConfig.Type = "oneshot";
        # The record that the relabel is done goes, and the next boot with
        # SELinux relabels everything. Not Fedora's /.autorelabel: a touch
        # fails where / is read-only, and a tmpfs root loses it.
        script = "rm -f /var/lib/selinux/.relabelled";
      };
    }
    (lib.mkIf cfg.enable (
      lib.mkMerge [
        {
          assertions = [
            {
              # The policy stops builds from labelling their output (nixBuilds above);
              # the sandbox's seccomp filter is the second guard for setxattr and the
              # only one against setuid files (design 6).
              assertion = nixConfBool "filter-syscalls" true;
              message = "security.selinux needs nix.settings.filter-syscalls (the default), in nix.settings and nix.extraOptions: it keeps builds from creating setuid files and is a second guard, after the policy, against a build labelling its own output.";
            }
            {
              # staff_u logins rely on sudo changing the role (sudoRoleConfig),
              # by their own mapping, a `%group` or __default__.
              assertion = sudoRoleConfig != "" -> !(config.security.sudo-rs.enable or false);
              message = "security.selinux.logins needs sudo, not sudo-rs, when it maps a login to staff_u (by its own entry, a `%group` or __default__): sudo-rs cannot change SELinux roles, so that login's sudo would stay staff_t and could not administer the system.";
            }
            {
              assertion = nixBuildDomain -> !(nixConfBool "allow-new-privileges" false);
              message = "security.selinux.nixBuildDomain needs nix.settings.allow-new-privileges = false, in nix.settings and nix.extraOptions: builders started without no_new_privs could enter the unconfined domain of the build hook. (Trusted users can still set it for their own builds: nixBuildDomain does not confine them.)";
            }
            {
              # labelled for every build to write: a directory of its own
              assertion =
                nixBuildCache != null
                ->
                  builtins.match "(/[^/[:space:]]+){2,}" nixBuildCache != null
                  && !lib.any (top: lib.hasPrefix "/${top}/" "${nixBuildCache}/") [
                    "nix"
                    "etc"
                    "proc"
                    "sys"
                    "dev"
                    "run"
                    "boot"
                  ];
              message = "security.selinux.nixBuildDomain: programs.ccache.cacheDir (${nixBuildCache}) is labelled for every build to read and write, so it must be a directory of its own: at least two levels deep, without spaces, and not in /nix, /etc, /run, /boot or a kernel file system.";
            }
            {
              # (as written to file_contexts.subs: "//" would be /)
              assertion = lib.all (p: p != "/" && builtins.match "/[^[:space:]]+" p != null) (
                lib.attrNames aliases
              );
              message = "security.selinux.pathAliases, fileAliases: the paths must be absolute, not /, and contain no spaces (file_contexts.subs cannot hold them).";
            }
            (
              let
                ports = lib.unique cfg.ports;
                # (each overlaps itself)
                twice = lib.filter (p: lib.count (portsOverlap p) ports > 1) ports;
              in
              {
                # libsemanage refuses any overlap within a protocol, the same
                # type too, but only when it links the policy, and without
                # naming the option.
                assertion = twice == [ ];
                message = "security.selinux.ports: a port has one type per protocol, but these entries overlap: ${
                  lib.concatMapStringsSep ", " (p: "${p.protocol} ${toString p.port} (${p.type})") twice
                }.";
              }
            )
          ]
          ++ map (c: {
            assertion = c.ok;
            inherit (c) message;
          }) (lib.filter (c: c.fatal) fallOpen)
          ++ lib.mapAttrsToList (name: _: {
            assertion = (config.users.users ? ${name}) && config.users.users.${name}.uid != null;
            message = "security.selinux.logins.${name}: users.users.${name}.uid must be set (the user's file contexts name /run/user/<uid>).";
          }) userLogins
          ++ [
            {
              assertion = loginGroupConflicts == { };
              message = "security.selinux.logins: ${describeClashes loginGroupConflicts}. A login with a uid in more than one mapped group needs a mapping of its own, for example security.selinux.logins.${lib.head (lib.attrNames loginGroupConflicts)} = \"staff_u\";: the policy build refuses it otherwise (\"Add an explicit mapping\"). By default every normal user's group is users, so mapping %users and %wheel needs this for each member of wheel.";
            }
          ]
          ++ map (name: {
            assertion = !(lib.hasInfix "\n" name || lib.hasInfix "\r" name || lib.hasInfix "\t" name);
            message = "security.selinux.logins: the name ${builtins.toJSON name} has a line break or a tab. sudoers and seusers cannot hold it.";
          }) (lib.attrNames cfg.logins)
          ++ map (g: {
            assertion = builtins.match "[:#+].*" g == null;
            message = "security.selinux.logins.\"%${g}\": a group name that starts with :, # or + means something else to sudoers (a non-Unix group, a gid, a netgroup).";
          }) loginGroupNames
          ++ lib.optionals lockout (
            map (n: {
              assertion = false;
              message = "${lockoutMessage n} No other administrator with a password or SSH key keeps a role, and root has no way in either (users.mutableUsers = false, no password or SSH key in users.users.root): nobody could change the configuration back.";
            }) (lib.filter (n: fullAdmins ? ${n}) lockedOutAdmins)
          )
          ++ [
            {
              assertion = !(cfg.logins ? ALL);
              message = "security.selinux.logins.ALL: ALL is a reserved word of sudoers (it means every user). Use __default__ to map every login that has no mapping of its own.";
            }
          ];

          warnings =
            map (c: c.message) (lib.filter (c: !c.fatal && !c.ok) fallOpen)
            ++
              lib.optional (loginGroupShadows != { })
                "security.selinux.logins: ${describeClashes loginGroupShadows}, which map to different SELinux users. The first by name wins (the order of seusers). Map such a login by name (with a uid) to choose."
            # A by-name staff_u line for root or a system user: sudo run by a
            # service as that user (system_u, without sysadm_r) fails.
            ++
              map
                (
                  n:
                  "security.selinux.logins.${n} = \"staff_u\": sudo takes ${n} to sysadm_r, so sudo run by a service as ${n} fails (a service runs as system_u, which may not have sysadm_r)${
                    lib.optionalString (n == "root") ": every `sudo -u <user>` in a root service or timer"
                  }. Leave ${n} unmapped if a service as ${n} uses sudo."
                )
                (
                  lib.optionals config.security.sudo.enable (
                    lib.filter (n: n == "root" || !(config.users.users.${n}.isNormalUser or true)) (
                      lib.attrNames staffLogins
                    )
                  )
                )
            ++ lib.optionals (!lockout) (map lockoutMessage lockedOutAdmins);

          security.lsm = [ "selinux" ];
          # x86_64 kernels have SELinux from the kernel's defconfig; arm64's
          # defconfig leaves it out, and nixpkgs does not add it. Without it the
          # kernel ignores lsm=selinux and the system runs without SELinux.
          boot.kernelPatches = lib.optional (!pkgs.stdenv.hostPlatform.isx86) {
            name = "selinux";
            patch = null;
            structuredExtraConfig = {
              SECURITY_SELINUX = lib.kernel.yes;
            };
          };

          # Denials in /var/log/audit/audit.log (ausearch, audit2allow), as on Fedora;
          # without auditd they only reach the kernel log, rate-limited.
          security.audit.enable = lib.mkDefault true;
        }
        {
          security.auditd.enable = lib.mkDefault true;

          systemd.package = lib.mkDefault (pkgs.systemd.override { withSelinux = true; });
          security.pam.package = lib.mkDefault (pkgs.callPackage ../pkgs/linux-pam { });
          services.openssh.package = lib.mkDefault (pkgs.openssh.override { withSelinux = true; });

        }
        {
          # The bus asks the policy whether a domain may own a name or send a
          # message to another (dbus acquire_svc and send_msg), as on Fedora: a
          # good part of what the targeted policy controls. nixpkgs builds both
          # buses without it, and then those checks never happen.
          services.dbus.brokerPackage = lib.mkDefault (
            pkgs.dbus-broker.overrideAttrs (old: {
              buildInputs = old.buildInputs ++ [
                pkgs.libselinux
                pkgs.audit
                pkgs.libcap_ng
              ];
              mesonFlags = old.mesonFlags ++ [
                "-Dselinux=true"
                "-Daudit=true"
              ];
            })
          );
          services.dbus.dbusPackage = lib.mkDefault (
            pkgs.dbus.overrideAttrs (old: {
              buildInputs = old.buildInputs ++ [ pkgs.libselinux ];
              mesonFlags = map (f: if f == "-Dselinux=disabled" then "-Dselinux=enabled" else f) old.mesonFlags;
            })
          );

        }
        {
          # sudo that can change the SELinux role and type (ROLE=/TYPE= in
          # sudoers, `sudo -r`), as Fedora builds it. Without it a confined user's
          # sudo leaves root in that user's own domain.
          security.sudo.package = lib.mkDefault (
            pkgs.sudo.overrideAttrs (old: {
              buildInputs = (old.buildInputs or [ ]) ++ [ pkgs.libselinux ];
              configureFlags = (old.configureFlags or [ ]) ++ [ "--with-selinux" ];
            })
          );
          # sudo's lecture records, which Fedora's package ships (sudo_db_t).
          # Created by the first sudo instead, they would inherit /var/db's
          # generic type, and a confined administrator's sudo (staff_sudo_t)
          # could not record that it lectured (found by the VM test).
          systemd.tmpfiles.rules = lib.mkIf config.security.sudo.enable [
            "d /var/db/sudo 0711 root root -"
            "d /var/db/sudo/lectured 0700 root root -"
            "Z /var/db/sudo - - - -"
          ];
          # staff_u's administrator role, the way Fedora documents confined
          # administrators: what such a user runs with sudo runs as sysadm_t.
          security.sudo.extraConfig = sudoRoleConfig;

        }
        (lib.mkIf (!cfg.nixForConfinedLogins && config.nix.enable) {
          # The daemon only knows lists of who may connect, so everyone else
          # is named. In place of the option's own default only (so weaker
          # than mkDefault): merged with a list of the owner's it would let in
          # whom that list leaves out. The assertion below catches an entry
          # that lets a confined login in. Only where a mapping confines
          # someone, declared in users.users or not.
          nix.settings.allowed-users =
            lib.mkIf (lib.any (u: u != "unconfined_u") (lib.attrValues (removeAttrs cfg.logins [ "root" ])))
              (
                lib.mkOverride 1400 (
                  lib.filter (name: !lib.elem name confinedLogins) (lib.attrNames config.users.users)
                )
              );
          assertions = map (name: {
            assertion =
              let
                user = config.users.users.${name};
                lists = map nixConfWords [
                  "allowed-users"
                  "extra-allowed-users"
                  "trusted-users"
                  "extra-trusted-users"
                ];
              in
              !lib.any (list: admits list name user) lists;
            message = "security.selinux.nixForConfinedLogins = false, but nix.settings or nix.extraOptions lets the confined login ${name} use the Nix daemon after all: `*`, \"${name}\" or a group of theirs is in allowed-users or trusted-users (or their extra- variants).";
          }) confinedLogins;
        })
        # Containers and guests kept apart by SELinux, as on Fedora: each one
        # in container_t/svirt_t with categories of its own. podman does it as
        # built; dockerd only when told to; libvirt needs its SELinux driver,
        # which nixpkgs builds without (it builds the AppArmor one).
        (lib.mkIf config.virtualisation.docker.enable {
          virtualisation.docker.daemon.settings.selinux-enabled = lib.mkDefault true;
        })
        # A host directory given to a container without :z or :Z keeps its
        # label, and container_t may use few host types (docs/recipes.md,
        # "Container volumes"). Read from the option values alone: a volume
        # whose host side is an absolute path outside the store and /etc
        # (container_t reads etc_t), not below an alias, in a container not
        # run with label=disable.
        {
          warnings =
            let
              aliased = lib.attrNames (cfg.pathAliases // cfg.fileAliases);
              unlabelled =
                volume:
                let
                  parts = lib.splitString ":" volume;
                  host = lib.head parts;
                  opts = if lib.length parts > 2 then lib.splitString "," (lib.elemAt parts 2) else [ ];
                in
                lib.hasPrefix "/" host
                && !lib.hasPrefix "${builtins.storeDir}/" host
                && !lib.hasPrefix "/etc/" host
                && !lib.any (a: host == a || lib.hasPrefix "${lib.removeSuffix "/" a}/" host) aliased
                && !lib.elem "z" opts
                && !lib.elem "Z" opts;
              found = lib.concatLists (
                lib.mapAttrsToList (
                  name: c:
                  lib.optionals (!lib.any (lib.hasInfix "label=disable") (c.extraOptions or [ ])) (
                    map (v: "${name}: ${v}") (lib.filter unlabelled (c.volumes or [ ]))
                  )
                ) (config.virtualisation.oci-containers.containers or { })
              );
            in
            lib.optional (found != [ ])
              "security.selinux: these virtualisation.oci-containers volumes give a host directory without :z or :Z, so the container may not use it once the machine enforces (container_t may not use most host labels): ${lib.concatStringsSep "; " found}. Add :Z (one container) or :z (shared), never on a home, /, /var/lib or another system directory. Or label a directory of its own with security.selinux.pathAliases.\"<dir>\" = \"/srv/containers\". Or, for a socket or system path, extraOptions = [ \"--security-opt=label=disable\" ]. See docs/recipes.md, \"Container volumes\".";
        }
        (lib.mkIf config.virtualisation.libvirtd.enable {
          virtualisation.libvirtd.package = lib.mkDefault (
            pkgs.libvirt.overrideAttrs (old: {
              buildInputs = old.buildInputs ++ [ pkgs.libselinux ];
              mesonFlags = old.mesonFlags ++ [
                "-Dselinux=enabled"
                "-Dsecdriver_selinux=enabled"
              ];
            })
          );
          # NixOS' unit has PID 1 create /var/log/libvirt/qemu (LogsDirectory=),
          # which Fedora's packages ship instead, and which init_t may not add
          # to virt_log_t; tmpfiles creates it first, labelled
          systemd.tmpfiles.rules = [ "d /var/log/libvirt/qemu 0755 root root -" ];
        })
        {
          # Every executable lives in the store. NixOS mounts it nosuid, and on a
          # nosuid mount the kernel silently skips an automatic domain transition
          # (and refuses an explicit one) unless the policy allows
          # nosuid_transition. That permission is per process, not per mount: it
          # would open every nosuid mount, removable media included. So the store
          # is mounted without nosuid instead. Nix never registers a store file as
          # setuid, setgid or with file capabilities. A build without the sandbox
          # could make its output setuid to its own build user while it runs.
          #
          # NixOS only ever adds the options of boot.nixStoreMountOpts that the
          # store's mount lacks, so leaving nosuid out of that list does not
          # help when /nix underneath is nosuid already (a file system of its
          # own, a ZFS dataset with setuid=off), and replacing the list would
          # override what other modules put there (the Nix daemon's: no `ro`
          # when it does not run as root). Instead, once NixOS has mounted the
          # store, clear just that flag on its top mount.
          boot.initrd.systemd.services.selinux-store-suid = {
            description = "SELinux: mount the Nix store without nosuid";
            unitConfig = {
              DefaultDependencies = false;
              RequiresMountsFor = [ "/sysroot/nix/store" ];
            };
            # initrd-nixos-activation applies boot.nixStoreMountOpts (nixos-init:
            # initrd-switch-root.service, see below)
            after = [
              "initrd-fs.target"
              "initrd-nixos-activation.service"
            ];
            before = [
              "initrd-switch-root.service"
              "shutdown.target"
            ];
            conflicts = [ "shutdown.target" ];
            wantedBy = [ "initrd-switch-root.service" ];
            serviceConfig = {
              Type = "oneshot";
              RemainAfterExit = true;
              StandardOutput = "journal+console";
            };
            # the initrd has mount, but neither findmnt nor grep
            script = ''
              export PATH=/bin
              store=/sysroot/nix/store
              # options of the store's top mount, or of the mount it lies on
              top= opts= best=0
              while read -r -a f; do
                mp=''${f[4]}
                if [ "$mp" = "$store" ]; then
                  top=1 opts=''${f[5]}
                elif [ -z "$top" ] && [ "''${store#"$mp"/}" != "$store" ] && [ ''${#mp} -gt "$best" ]; then
                  best=''${#mp} opts=''${f[5]}
                fi
              done < /proc/self/mountinfo
              case ",$opts," in
                *,nosuid,*) ;;
                *) exit 0 ;;
              esac
              [ -n "$top" ] || mount --bind "$store" "$store"
              mount -o remount,bind,suid "$store"
              echo "SELinux: /nix/store mounted without nosuid"
            '';
          };

          # nixos-init applies boot.nixStoreMountOpts in the very process that
          # then switches root (initrd-switch-root.service), so nothing can
          # clear the flag after it: it gets the list without nosuid. (Should
          # the store's mount be nosuid all the same, the unit above has made
          # it a mount of its own without it before, and nixos-init only adds
          # the options that mount lacks.)
          boot.bootspec.extensions = lib.mkIf config.system.nixos-init.enable {
            "org.nixos.nixos-init.v1".nix_store_mount_opts = lib.mkForce (
              lib.filter (o: o != "nosuid") config.boot.nixStoreMountOpts
            );
          };

          # Fails (the system shows as degraded) if the store is nosuid all
          # the same: programs in the store would then not enter their domains.
          systemd.services.selinux-store-suid = {
            description = "Check that the Nix store is mounted without nosuid";
            wantedBy = [ "multi-user.target" ];
            serviceConfig = {
              Type = "oneshot";
              RemainAfterExit = true;
              ExecStart = pkgs.writeShellScript "selinux-store-suid" ''
                ${firstInstallGuard}
                opts=$(${pkgs.util-linux}/bin/findmnt -n -o OPTIONS --target /nix/store)
                case ",$opts," in
                  *,nosuid,*)
                    echo "<2>/nix/store is mounted nosuid: programs in the store do not enter their SELinux domains"
                    exit 1
                    ;;
                esac
              '';
            };
          };
        }
        # An image built by image.repart, where a configuration imports it:
        # mkfs.erofs labels the store's partition from the file contexts while
        # it writes it (repartStores, repartRoots above).
        (lib.optionalAttrs (options ? image.repart) {
          image.repart = lib.mkMerge [
            (lib.mkIf (repartStores != { }) {
              package = lib.mkDefault repartWithLabels;
              mkfsOptions.erofs = [
                "--file-contexts=${imageFileContexts}/file_contexts"
                # the store optimiser makes identical files one inode, which
                # has one label
                "--hard-dereference"
              ]
              ++ lib.optional (
                lib.length repartRoots == 1 && lib.head repartRoots != "/"
              ) "--mount-point=${lib.head repartRoots}";
              assertions = [
                {
                  assertion = lib.length repartRoots == 1 && !lib.elem null repartRoots;
                  message = ''
                    security.selinux: the image's erofs partitions with store paths
                    (${lib.concatStringsSep ", " (lib.attrNames repartStores)}) must all
                    be mounted the same way, as one of: the store itself
                    (nixStorePrefix "/"), the root file system (nixStorePrefix
                    "/nix/store"), the verity store (/usr). mkfs.erofs looks every
                    file of the image up below one mount point.
                  '';
                }
              ];
              warnings = lib.optional (!(config.image.repart.package.selinuxErofs or false)) ''
                security.selinux: image.repart.package is not the module's
                systemd-repart, which finds an erofs-utils with SELinux support
                first on its PATH. Without that, mkfs.erofs cannot label the store
                image (--file-contexts) and the build fails. Put
                (erofs-utils.override { selinuxSupport = true; }) first on your
                package's PATH and give it passthru.selinuxErofs = true.
              '';
            })
            {
              assertions = [
                {
                  assertion = repartStoresOf "squashfs" == { };
                  message = ''
                    security.selinux: the image's squashfs partitions with store paths
                    (${lib.concatStringsSep ", " (lib.attrNames (repartStoresOf "squashfs"))})
                    cannot carry labels: mksquashfs has no file contexts, and the
                    store of a read-only image is not labelled when the system runs.
                    Use Format = "erofs".
                  '';
                }
              ];
            }
          ];
          # The verity store's /usr/nix/store is the store: looked up as such
          # by mkfs.erofs and by restorecon.
          security.selinux.fileAliases = lib.mkIf verityStore { "/usr/nix" = "/nix"; };
        })
        (lib.mkIf config.services.printing.enable {
          security.selinux = {
            # /var/lib/cups -> /etc/cups is derived from cups' environment.etc
            # entry, and the directories its setup script recreates on every
            # start are relabelled after it (relabelAfterSetup).
            #
            # cups-pdf's output and spool: /var/spool/cups-pdf-<instance> on NixOS,
            # /var/spool/cups-pdf on Fedora, where the package ships it (an alias
            # also creates the directory at boot); cups_pdf_t may not create it
            # in /var/spool itself
            pathAliases = lib.optionalAttrs config.services.printing.cups-pdf.enable (
              lib.mapAttrs' (name: _: lib.nameValuePair "/var/spool/cups-pdf-${name}" "/var/spool/cups-pdf") (
                lib.filterAttrs (_: i: i.enable) config.services.printing.cups-pdf.instances
              )
            );
          };
        })
        # The setup unit makes Postfix' directories anew, with the right types from
        # the policy (the transitions below). It is one script, so what it left
        # with another label is put right after it.
        (lib.mkIf config.services.postfix.enable {
          systemd.services.postfix-setup.serviceConfig.ExecStartPost = lib.mkIf cfg.relabelAfterSetup [
            "+${relabelSetup} /var/lib/postfix /var/lib/postfix/queue /var/lib/postfix/conf /var/spool/mail /var/mail"
          ];
        })
        # kdb5_util leaves the lock file of a new database with its directory's
        # type (Fedora's sets the right one). The server may not write to it then,
        # and does not count wrong passwords.
        (lib.mkIf (cfg.relabelAfterSetup && serviceAliases ? "/var/lib/krb5kdc") {
          systemd.services = lib.genAttrs [ "kdc" "kadmind" ] (_: {
            serviceConfig.ExecStartPre = [ "+${relabelSetup} /var/lib/krb5kdc" ];
          });
        })
        # Caddy gets its certificates itself, from a server on port 443. Fedora's
        # package turns on httpd_can_network_connect for that (every port). This
        # boolean allows the web servers' ports only.
        (lib.mkIf config.services.caddy.enable {
          security.selinux.booleans.httpd_graceful_shutdown = lib.mkDefault true;
        })
        # Apache's PHP: see services.phpfpm.pools above
        (lib.mkIf (noPhpJit && config.services.httpd.enable && config.services.httpd.enablePHP) {
          services.httpd.extraConfig = lib.mkBefore "php_admin_value pcre.jit 0";
        })
        # Only the daemon runs in nix_daemon_t (see the policy text). (Nix can
        # be there without its unit, with the daemon on another machine.)
        (lib.mkIf (nixDomain && config.nix.daemon.enable or true) {
          systemd.services.nix-daemon.serviceConfig.SELinuxContext = "system_u:system_r:nix_daemon_t:s0";
        })
        # Root's own nix writes the store itself and builds in the domain of its
        # caller. For this unit's script that is initrc_t, from which about 590
        # types of programs change to the domain of a service. Most of those may
        # not write a build's files: hwdb.bin failed to build, and the upgrade
        # with it. The daemon's builds change to no such domain.
        (lib.mkIf
          (config.nix.enable && (config.nix.daemon.enable or true) && config.system.autoUpgrade.enable)
          {
            systemd.services.nixos-upgrade.environment.NIX_REMOTE = lib.mkDefault "daemon";
          }
        )
        # updatedb runs in locate_t, which may write its database only in
        # Fedora's directory for it (locate_var_lib_t), not in /var/cache, NixOS'
        # default: it creates the new database next to the old one. Keep it
        # where Fedora does; locate is built with the same path. The directory
        # has to exist for the unit's ReadWritePaths=, and tmpfiles labels it.
        (
          let
            name = lib.getName config.services.locate.package;
            dir = "/var/lib/${name}";
          in
          lib.mkIf
            (
              config.services.locate.enable
              && lib.elem name [
                "plocate"
                "mlocate"
              ]
            )
            {
              services.locate.output = lib.mkDefault "${dir}/${name}.db";
              systemd.tmpfiles.rules = [ "d ${dir} 0755 root root -" ];
              warnings =
                lib.optional (dirOf config.services.locate.output != dir)
                  "security.selinux: services.locate.output is outside ${dir}, where updatedb (locate_t) may not write: the locate database is not updated.";
            }
        )
        # nsncd binds its socket and only then makes it 0777: in between it is
        # 0755 and owned by nscd, and a root client in a confined domain (one
        # without dac_override, as Fedora's policy has most) is denied, and
        # logged; glibc then reads /etc/passwd itself. NixOS restarts nsncd on
        # every network change, just when NetworkManager's dispatcher scripts
        # (chrony's: NetworkManager_dispatcher_chronyc_t) look a user up. With
        # no umask the socket is 0777 from the start; nsncd creates no other file.
        (lib.mkIf (config.services.nscd.enable && config.services.nscd.enableNsncd) {
          systemd.services.nscd.serviceConfig.UMask = lib.mkDefault "0000";
        })
        # When sops-nix's and agenix' secrets get their label (nixosFc), or the
        # one the user gave their directory (docs/recipes.md, "Secrets").
        # Mounted by activation, a new mount gets it at boot from systemd
        # (relabel-extra.d) and on a switch from tmpfiles; mounted by a unit,
        # right after that unit has run. What is created in it later inherits
        # the type. (The drop-in of a unit that does not exist does nothing.)
        (lib.mkIf (secretDirs != [ ]) {
          systemd.tmpfiles.rules = map (d: "Z ${d} - - - -") secretDirs;
          systemd.packages = map (
            name:
            pkgs.writeTextDir "etc/systemd/system/${name}.service.d/selinux-secrets.conf" ''
              [Service]
              ExecStartPost=-+${config.systemd.package}/bin/systemd-tmpfiles --create ${
                lib.concatMapStringsSep " " (d: "--prefix=${d}") secretDirs
              }
            ''
          ) secretUnits;
          # The alias from the recipe before nixos_secret_t still wins.
          warnings =
            lib.concatMap
              (
                option:
                map
                  (
                    dir:
                    "security.selinux.${option}.\"${dir}\" is from an old recipe. It gives your secrets the label cert_t, which about 610 confined domains may read, confined logins and virtual machines among them. Remove this line. The module then labels the directory itself (docs/recipes.md, \"Secrets\")."
                  )
                  (
                    lib.attrNames (
                      lib.filterAttrs (
                        dir: to: lib.elem (noSlash dir) secretDirs && noSlash to == "/etc/pki/tls/private"
                      ) cfg.${option}
                    )
                  )
              )
              [
                "fileAliases"
                "pathAliases"
              ];
        })
        # NixOS' /etc overlay: the image with labels (etcMetadataImage above).
        (lib.mkIf etcOverlay.enable {
          system.build.etcMetadataImage = lib.mkForce etcMetadataImage;
          assertions = [
            {
              assertion = lib.length nixosEtcImages == 1 && lib.isDerivation (lib.head nixosEtcImages);
              message = "security.selinux: NixOS' /etc image (system.build.etcMetadataImage of nixos/modules/system/etc/etc.nix) is not where the module looks for it, to compare with its own image with labels: nixpkgs has changed, and the module has to follow.";
            }
          ];
        })
        # The upper directory holds what is written to /etc: each of its files
        # has the label of its /etc path (and its root is the overlay's root,
        # /etc), in every relabel. NixOS creates it: a lookup alias only.
        (lib.mkIf (etcOverlay.enable && etcOverlay.mutable) {
          security.selinux.fileAliases.${etcUpper} = "/etc";
        })
        # userborn writes the password files as a program of its own, without
        # SELinux: every run puts new files in place (renamed over the old
        # ones), which get their directory's type (etc_t, var_lib_t), not
        # passwd_file_t or shadow_t. Labelled right after it, before its own
        # read-only bind mounts over them (users.mutableUsers = false).
        (lib.mkIf (config.services.userborn.enable && !config.services.userborn.static) (
          let
            location = config.services.userborn.passwordFilesLocation;
            files = [
              "passwd"
              "group"
              "shadow"
              "subuid"
              "subgid"
            ];
          in
          {
            systemd.services.userborn.serviceConfig.ExecStartPost = lib.mkBefore [
              "-+${pkgs.policycoreutils}/bin/restorecon -i ${
                lib.concatMapStringsSep " " (f: "${location}/${f}") files
              }"
            ];
            # Kept elsewhere (an immutable /etc: /var/lib/nixos), with links or
            # bind mounts to them in /etc: they are what upstream has in /etc.
            security.selinux.fileAliases = lib.mkIf (location != "/etc") (
              lib.listToAttrs (map (f: lib.nameValuePair "${location}/${f}" "/etc/${f}") files)
            );
          }
        ))
        # systemd-sysusers labels what it writes as the /etc file it is, also
        # below another root: with an immutable /etc, the files /etc links to
        # in /var/lib/nixos/etc. The relabels have to agree.
        (lib.mkIf (config.systemd.sysusers.enable && etcOverlay.enable && !etcOverlay.mutable) {
          security.selinux.fileAliases."/var/lib/nixos/etc" = "/etc";
        })
        {

          # Fedora runs /usr/libexec/libvirt-guests.sh as bin_t too: the script is
          # unconfined there and virsh inherits that. Same behaviour, not a loss.
          security.selinux.checks.ignoreUnits =
            lib.optional config.virtualisation.libvirtd.enable "libvirt-guests.service"
            # started by a script of brltty's, on Fedora too
            ++ lib.optional config.services.brltty.enable "brltty@.service"
            # started by a wrapper, which gives pppd its files with LD_PRELOAD. A
            # change of domain would drop that.
            ++ lib.optional config.services.xl2tpd.enable "xl2tpd.service"
            # unconfined on purpose (programScripts)
            ++ map (n: "${n}.service") (lib.filter (n: config.systemd.services ? ${n}) programScripts);

          # Layout quirks of individual packages, stated once where the quirk lives.
          security.selinux.fhsEquivalents = [
            # nixpkgs' systemd installs the upstream units and tmpfiles under example/
            {
              path = "${config.systemd.package}/example";
              fhs = "/usr/lib";
            }
          ]
          # NixOS runs nsncd as its nscd; every program's NSS lookups talk to it.
          ++ lib.optional (config.services.nscd.enable && config.services.nscd.enableNsncd) {
            path = "${pkgs.nsncd}/bin/nsncd";
            fhs = "/usr/bin/nscd";
          }
          # nixpkgs' openldap installs slapd in libexec/ (found by the service matrix,
          # the checker's MISPLACED warning; it suggested exactly this line)
          ++ lib.optional config.services.openldap.enable {
            path = "${config.services.openldap.package}/libexec/slapd";
            fhs = "/usr/sbin/slapd";
          }
          # The server is bin/mysqld in nixpkgs (MariaDB: a link to bin/mariadbd);
          # Fedora installs it as /usr/libexec/mysqld or /usr/libexec/mariadbd,
          # mysqld_exec_t in mysql-selinux (policy.packageModules), whose
          # /usr/sbin entries no lookup reaches (Fedora's policy takes /usr/sbin
          # for /usr/bin).
          ++ lib.optional config.services.mysql.enable {
            path = "${config.services.mysql.package}/bin/mysqld";
            fhs = "/usr/libexec/mysqld";
          }
          # Munin's plugins, for the domains Fedora has for many of them. The rest
          # would be unconfined there (/usr/share/munin/plugins/.*). Here they are
          # plain programs, in munin_t (--drop, in `labels` above). That domain
          # may not connect to apcupsd: its plugin gets the type of the one for NUT.
          ++ lib.optionals config.services.munin-node.enable [
            {
              path = "${pkgs.munin}/lib/plugins";
              fhs = "/usr/share/munin/plugins";
            }
            {
              path = "${pkgs.munin}/lib/plugins/apc_nis";
              fhs = "/usr/share/munin/plugins/nut";
            }
          ]
          # Nagios' plugins, the same way (the rest: nagios_unconfined_plugin_exec_t)
          ++ lib.optionals config.services.nagios.enable (
            map (p: {
              path = "${p}/bin";
              fhs = "/usr/lib/nagios/plugins";
            }) (lib.filter (p: lib.getName p == "monitoring-plugins") config.services.nagios.plugins)
          )
          # nixpkgs installs rabbitmq as upstream's `make install` lays it out, the
          # package being its Erlang application directory (RMQ_ERLAPP_DIR), which
          # Fedora installs at /usr/lib/rabbitmq/lib/rabbitmq_server-<version>. The
          # program is the one NixOS' unit starts; sbin/ may be a link to bin/.
          ++ lib.optional config.services.rabbitmq.enable {
            path = "${config.services.rabbitmq.package}/sbin/rabbitmq-server";
            fhs = "/usr/lib/rabbitmq/lib/rabbitmq_server-${lib.getVersion config.services.rabbitmq.package}/sbin/rabbitmq-server";
          }
          # `nix-daemon` is a symlink to the multi-call program `nix`.
          ++ lib.optional nixDomain {
            path = "${config.nix.package.out}/bin/nix";
            fhs = "/usr/bin/nix-daemon";
          }
          # Hooks the daemon runs itself, outside any build: labelled as its
          # program, they run as the build hook does (nix_hook_t), not as a
          # build (nixBuildDomain).
          ++ lib.optionals nixBuildDomain (
            map (hook: {
              path = toString hook;
              fhs = "/usr/bin/nix-daemon";
            }) (lib.filter isStorePath nixHooks)
          );
        }
        {

          # NixOS-specific behaviour of individual services. In nixpkgs these would
          # live in the respective service modules.
          security.selinux.policy.extraRules = lib.mkMerge [
            ''
              # systemd-udevd keeps its sockets in PID 1's file descriptor store
              # across the switch to the real root (FileDescriptorStorePreserve=).
              # One created in the initrd, before the policy, is kernel_t; PID 1
              # cannot fstat it, drops it, and udevd opens a new one. Harmless, but
              # it was logged now and then (VM test, two tiers).
              gen_require(`
              	type kernel_t;
              ')
              dontaudit init_t kernel_t:netlink_kobject_uevent_socket getattr;
            ''
            (lib.mkIf (!config.system.etc.overlay.enable && !(config.i18n.imperativeLocale or false)) ''
              # A desktop may ask systemd-localed to change the keyboard layout of X11.
              # localed would then replace /etc/X11/xorg.conf.d/00-keyboard.conf, which
              # is NixOS' own link (services.xserver.xkb). The refusal is right: NixOS
              # keeps localed from locale.conf and vconsole.conf too, on the same
              # condition. Where the user may change them, a refusal has to be seen.
              gen_require(`
              	type systemd_localed_t, etc_t;
              ')
              dontaudit systemd_localed_t etc_t:lnk_file unlink;
            '')
            ''
              # A service with a root directory of its own (RootDirectory=, so also
              # `confinement` and Tor) gets the journal's sockets bound into it.
              # Fedora lets PID 1 do that with sockets marked as mount points only,
              # and these are not: the service would not start.
              gen_require(`
              	type devlog_t, syslogd_var_run_t;
              	attribute pidfile;
              ')
              allow init_t { devlog_t syslogd_var_run_t }:sock_file mounton;
              # When a service stops, systemd removes its RuntimeDirectory= with all
              # that is in it. Fedora lets it delete files, sockets and pipes there,
              # but not links (Dovecot has one to its configuration).
              allow init_t pidfile:lnk_file delete_lnk_file_perms;
            ''
            (lib.mkIf config.security.auditd.enable ''
              # NixOS' auditd unit has systemd create /var/log/audit (LogsDirectory=).
              gen_require(`
              	type auditd_log_t;
              ')
              allow init_t auditd_log_t:dir { create getattr setattr };
              allow init_t auditd_log_t:file setattr;
            '')
            (lib.mkIf acmeLabels ''
              # The ACME units have systemd create their directories in
              # /var/lib/acme (StateDirectory=), and give the account keys to
              # the group of the certificate at hand (certificates of several
              # groups share an account). It does the same for all that is in
              # /var/lib/acme when the directory has another owner, say after a
              # restore from a backup (cert.pem is a symlink), or the unit fails.
              # Fedora lets it create such directories, but not add them to one
              # of these types, nor change the owner of files in them. (The general
              # rule for that needs init_create_dirs. Certificates do not.)
              gen_require(`
              	type cert_t, certmonger_var_lib_t, initrc_t;
              ')
              allow init_t { cert_t certmonger_var_lib_t }:dir add_name;
              allow init_t cert_t:{ file lnk_file } setattr;
              allow init_t { certmonger_var_lib_t nixos_acme_key_t }:file setattr;
              # (the link `account` from a certificate to its account)
              allow init_t certmonger_var_lib_t:lnk_file setattr;
              # The units' scripts create the keys under these names, next to
              # the certificates. A renewal writes into the same files.
              type_transition initrc_t cert_t:file nixos_acme_key_t "key.pem";
              type_transition initrc_t cert_t:file nixos_acme_key_t "full.pem";
            '')
            (lib.mkIf acmeLabels ''
              # The boolean that lets containers read certificates, for a volume
              # with one of security.acme.
              gen_require(`
              	attribute container_domain;
              	bool container_read_certs;
              ')
              tunable_policy(`container_read_certs',`
              	allow container_domain nixos_acme_key_t:file read_file_perms;
              ')
            '')
            (lib.mkIf config.services.openldap.enable ''
              # systemd makes the database's directory inside slapd's
              # (StateDirectory=openldap openldap/ldap).
              gen_require(`
              	type slapd_db_t;
              ')
              allow init_t slapd_db_t:dir add_name;
            '')
            (lib.mkIf config.services.caddy.enable ''
              # Caddy's admin API. A type of its own, so that only the web servers'
              # domain gets it, not what may use http_port_t.
              gen_require(`
              	type httpd_t;
              ')
              type nixos_caddy_admin_port_t;
              corenet_port(nixos_caddy_admin_port_t)
              allow httpd_t nixos_caddy_admin_port_t:tcp_socket { name_bind name_connect };
            '')
            (lib.mkIf config.services.zabbixAgent.enable ''
              # The agent's pid file: in /tmp on NixOS, in /run on Fedora, which
              # has a type for the server's temporary files only.
              gen_require(`
              	type zabbix_agent_t;
              ')
              type nixos_zabbix_agent_tmp_t;
              files_tmp_file(nixos_zabbix_agent_tmp_t)
              manage_files_pattern(zabbix_agent_t, nixos_zabbix_agent_tmp_t, nixos_zabbix_agent_tmp_t)
              files_tmp_filetrans(zabbix_agent_t, nixos_zabbix_agent_tmp_t, file)
            '')
            (lib.mkIf config.services.prosody.enable ''
              # Prosody's admin socket (`prosodyctl shell`) is in its data
              # directory on NixOS, in /run on Fedora. prosodyctl runs in prosody_t
              # when a unit's script starts it, else as the administrator.
              gen_require(`
              	type prosody_t, prosody_var_lib_t, sysadm_t;
              ')
              manage_sock_files_pattern(prosody_t, prosody_var_lib_t, prosody_var_lib_t)
              allow { prosody_t sysadm_t } prosody_t:unix_stream_socket connectto;
            '')
            (lib.mkIf config.services.openntpd.enable ''
              # OpenNTPD's control socket, for ntpctl. Fedora has another ntpd.
              gen_require(`
              	type ntpd_t, ntpd_var_run_t, sysadm_t;
              ')
              manage_sock_files_pattern(ntpd_t, ntpd_var_run_t, ntpd_var_run_t)
              files_pid_filetrans(ntpd_t, ntpd_var_run_t, sock_file)
              allow { ntpd_t sysadm_t } ntpd_t:unix_stream_socket connectto;
            '')
            (lib.mkIf config.hardware.sensor.hddtemp.enable ''
              # Its list of drives is in a directory of its own, on Fedora in /etc
              gen_require(`
              	type hddtemp_t, hddtemp_etc_t;
              ')
              allow hddtemp_t hddtemp_etc_t:dir search;
            '')
            (lib.mkIf (config.networking.wg-quick.interfaces != { }) ''
              # The copy of a tunnel's configuration, with the private key in it.
              # Fedora has no type for one: what wireguard_t may read, hundreds of
              # domains may read too. A security file, as the secrets above.
              gen_require(`
              	type wireguard_t;
              ')
              type nixos_wireguard_conf_t;
              files_security_file(nixos_wireguard_conf_t)
              # (written when the tunnel stops, if the file has SaveConfig)
              manage_files_pattern(wireguard_t, nixos_wireguard_conf_t, nixos_wireguard_conf_t)
              # systemd makes the directory when the unit starts and deletes it with
              # the copy when the unit stops (RuntimeDirectory=).
              allow init_t nixos_wireguard_conf_t:dir { create_dir_perms delete_dir_perms rw_dir_perms setattr };
              allow init_t nixos_wireguard_conf_t:file delete_file_perms;
            '')
            (lib.mkIf (config.networking.wg-quick.interfaces != { } && config.networking.resolvconf.enable) ''
              # A tunnel with DNS servers: wg-quick calls openresolv, which runs in the
              # same domain. It writes resolv.conf and its files in /run/resolvconf,
              # as Fedora lets the domains of other VPNs do, and makes directories
              # there (Fedora's policy has no rules for openresolv).
              gen_require(`
              	type wireguard_t, NetworkManager_t, net_conf_t;
              	type systemd_systemctl_exec_t, avahi_var_run_t;
              ')
              sysnet_manage_config(wireguard_t)
              create_dirs_pattern(wireguard_t, net_conf_t, net_conf_t)
              delete_dirs_pattern(wireguard_t, net_conf_t, net_conf_t)
              fs_getattr_tmpfs(wireguard_t)
              # It asks with signal 0 whether the process that has its lock still
              # runs, and takes the lock away if not. That is often dhcpcd's hook,
              # which has a user of its own. NetworkManager asks about wg-quick.
              allow wireguard_t self:capability kill;
              domain_signull_all_domains(wireguard_t)
              allow NetworkManager_t wireguard_t:process signull;
              # In the end it restarts nscd and sends a signal to Avahi. Neither needs
              # that: nscd keeps no answers on NixOS, and Avahi asks a DNS server only
              # with services.avahi.wideArea.
              dontaudit wireguard_t systemd_systemctl_exec_t:file exec_file_perms;
              dontaudit wireguard_t avahi_var_run_t:file read_file_perms;
            '')
            # openresolv rewrites its part of dnsmasq's configuration in place
            # (dnsmasqFiles). The shell asks whether it is a terminal (ioctl).
            (lib.mkIf (config.networking.resolvconf.enable && dnsmasqFiles != { }) (
              lib.optionalString (config.networking.wg-quick.interfaces != { }) ''
                gen_require(`
                	type wireguard_t, dnsmasq_etc_t, dnsmasq_var_run_t;
                ')
                allow wireguard_t dnsmasq_etc_t:file { getattr ioctl open read write };
                # It also looks for dnsmasq's pid file, which it needs only if it can
                # use D-Bus. nixpkgs' openresolv has no program for that.
                dontaudit wireguard_t dnsmasq_var_run_t:file getattr;
              ''
              + lib.optionalString config.networking.networkmanager.enable ''
                gen_require(`
                	type NetworkManager_t, dnsmasq_etc_t;
                ')
                allow NetworkManager_t dnsmasq_etc_t:file { getattr ioctl open read write };
              ''
            ))
            (lib.mkIf config.services.samba.enable ''
              # nixpkgs' Samba has its pid files in /run/samba, Fedora's in /run.
              gen_require(`
              	type nmbd_t, nmbd_var_run_t, smbd_var_run_t;
              	type samba_dcerpcd_t, samba_dcerpcd_var_run_t, samba_spool_t;
              	type urandom_device_t;
              ')
              filetrans_pattern(nmbd_t, smbd_var_run_t, nmbd_var_run_t, file, "nmbd.pid")
              filetrans_pattern(samba_dcerpcd_t, smbd_var_run_t, samba_dcerpcd_var_run_t,
              	file, "samba-dcerpcd.pid")
              # The printing helper. rpcd_spoolss and rpcd_classic, in the same
              # domain, look it up by its pid file.
              filetrans_pattern(samba_dcerpcd_t, smbd_var_run_t, samba_dcerpcd_var_run_t,
              	file, "samba-bgqd.pid")
              # smbd writes a print job to the spool directory, or rpcd_spoolss does
              # for a client that prints over RPC. rpcd_spoolss then prints it and
              # deletes it. Fedora's policy still has smbd do all of that, and
              # hides the denial. The same rights as smbd_t has there.
              manage_files_pattern(samba_dcerpcd_t, samba_spool_t, samba_spool_t)
              # The helpers open it for writing as they start, and go on without.
              # Fedora hides the same denial of smbd_t.
              dontaudit samba_dcerpcd_t urandom_device_t:chr_file write;
            '')
            (lib.mkIf config.power.ups.enable ''
              # A driver gives its socket to the group of the UPS users.
              gen_require(`
              	type nut_upsdrvctl_t;
              ')
              allow nut_upsdrvctl_t self:capability chown;
              # (only to keep a setgid bit, and there is none)
              dontaudit nut_upsdrvctl_t self:capability fsetid;
            '')
            (lib.mkIf config.services.postfix.enable ''
              # postfix-setup deletes and makes its directories on every start and
              # uses them at once, so mkdir itself has to give them their types.
              gen_require(`
              	type initrc_t, var_lib_t, var_spool_t, mail_spool_t;
              	type postfix_data_t, postfix_etc_t, postfix_spool_t, postfix_public_t;
              	type postfix_master_t, postfix_map_t, postfix_private_t, postfix_var_run_t;
              	type sendmail_t, dovecot_t, dovecot_auth_t, postgrey_t, procmail_t;
              	type mailman_mail_t, nagios_mail_plugin_t, mail_munin_plugin_t, spamd_t, spamc_t;
              	type mailman_cgi_t, pppd_t, redis_t;
              	attribute postfix_domain, user_mail_domain, userdomain;
              ')
              filetrans_pattern(initrc_t, var_lib_t, postfix_data_t, dir, "postfix")
              filetrans_pattern(initrc_t, postfix_data_t, postfix_etc_t, dir, "conf")
              filetrans_pattern(initrc_t, postfix_data_t, postfix_spool_t, dir, "queue")
              filetrans_pattern(initrc_t, postfix_spool_t, postfix_public_t, dir, "public")
              filetrans_pattern(initrc_t, postfix_spool_t, postfix_var_run_t, dir, "pid")
              filetrans_pattern(initrc_t, var_spool_t, mail_spool_t, dir, "mail")
              # The queue and the configuration are below the data directory, so
              # who may use them has to get through it. Fedora hides this denial.
              allow { postfix_domain postfix_map_t user_mail_domain userdomain sendmail_t dovecot_t dovecot_auth_t postgrey_t procmail_t mailman_mail_t nagios_mail_plugin_t mail_munin_plugin_t spamd_t spamc_t mailman_cgi_t pppd_t redis_t } postfix_data_t:dir search;
              # `postfix set-permissions` runs on every start. On Fedora the package
              # manager sets them, unconfined.
              allow postfix_master_t self:capability fowner;
              dontaudit postfix_master_t self:capability fsetid;
              allow postfix_master_t { postfix_etc_t postfix_private_t postfix_public_t postfix_var_run_t }:dir setattr;
            '')
            (lib.mkIf (config.networking.networkmanager.enable && config.networking.resolvconf.enable) (
              ''
                # NixOS has NetworkManager drive openresolv (Fedora: NetworkManager
                # writes resolv.conf itself), which takes a lock *directory* below
                # /run/resolvconf: it creates and removes directories there, and
                # nothing more (no rename, reparent or setattr).
                gen_require(`
                	type NetworkManager_t, net_conf_t;
                ')
                create_dirs_pattern(NetworkManager_t, net_conf_t, net_conf_t)
                delete_dirs_pattern(NetworkManager_t, net_conf_t, net_conf_t)
              ''
              + lib.optionalString config.services.avahi.enable ''
                # openresolv's avahi hook reads avahi's pid file
                gen_require(`
                	type avahi_var_run_t;
                ')
                allow NetworkManager_t avahi_var_run_t:dir search_dir_perms;
                allow NetworkManager_t avahi_var_run_t:file read_file_perms;
              ''
            ))
            (lib.mkIf config.services.colord.enable (
              ''
                # nixpkgs builds colord with its SANE helper, which colord runs; it is
                # labelled like colord itself (upstream: /usr/lib/*/colord/colord-sane).
                gen_require(`
                	type colord_t, colord_exec_t;
                ')
                can_exec(colord_t, colord_exec_t)
              ''
              + lib.optionalString config.services.avahi.enable ''
                # ... and SANE's network backends look for scanners through avahi,
                # over D-Bus (seen once the bus asks the policy: tests, GNOME).
                avahi_dbus_chat(colord_t)
              ''
            ))
          ];

          # NetworkManager dispatcher scripts are installed as 03userscriptNNNN; the
          # upstream policy recognises chrony's by its name. (Upstream fix: a `name`
          # for networking.networkmanager.dispatcherScripts, chrony using Fedora's.)
          security.selinux.fileAliases = lib.listToAttrs (
            lib.filter (a: a != null) (
              lib.imap1
                (
                  i: s:
                  if lib.hasInfix "chrony" (toString s.source) then
                    lib.nameValuePair "/etc/NetworkManager/dispatcher.d/03userscript${lib.fixedWidthNumber 4 i}" "/etc/NetworkManager/dispatcher.d/20-chrony-onoffline"
                  else
                    null
                )
                (
                  lib.optionals config.networking.networkmanager.enable config.networking.networkmanager.dispatcherScripts
                )
            )
          );

          systemd.services = lib.mkMerge [
            # openresolv's first update of a boot copies the resolv.conf it did
            # not write to resolv.conf.bak; created by this unit, the copy gets
            # etc_runtime_t instead of the net_conf_t its name has (Fedora's policy
            # has no rules for openresolv). Seen on a real machine. The files it
            # makes for dnsmasq get that type too. (-i: until then there is no copy,
            # and restorecon would fail on it.)
            (lib.mkIf config.networking.resolvconf.enable {
              resolvconf.serviceConfig.ExecStartPost = [
                "-+${pkgs.policycoreutils}/bin/restorecon -i /etc/resolv.conf /etc/resolv.conf.bak ${toString (lib.attrNames dnsmasqFiles)}"
              ];
            })
            # What openresolv keeps in /run/resolvconf belongs to who made it, such as
            # dhcpcd. nixpkgs lets this group write all of it, so wg-quick does not need
            # to pass over the mode of files (dac_override).
            (lib.mkIf config.networking.resolvconf.enable (
              lib.mapAttrs' (
                name: _:
                lib.nameValuePair "wg-quick-${name}" { serviceConfig.SupplementaryGroups = [ "resolvconf" ]; }
              ) config.networking.wg-quick.interfaces
            ))
            # (without Nix there is no such unit)
            (lib.mkIf (labelStore && config.nix.enable) {

              # `nix-store --optimise` replaces files by hard links to one inode per
              # content, and which of several identical files provides that inode is
              # up to the order it meets them in. A specially labelled program can so
              # end up as a link to an identical copy that somebody put into the
              # store, with the copy's generic label. Put the labels back as soon as
              # it is done.
              nix-optimise.serviceConfig.ExecStartPost = [
                "${relabelStore}/bin/selinux-relabel-store /run/current-system ${lib.optionalString twoTier "--deep"}"
              ];
            })
          ];

        }
        {

          # The wrapper directory is a tmpfs that systemd mounts after the policy is
          # loaded; without a context its root is tmpfs_t and every wrapper created
          # in it inherits that. Label it before the wrappers are created. Not with
          # `rootcontext=` on the mount: a kernel without SELinux (selinux=0, or one
          # built without it) refuses that option, and then there are no wrappers,
          # no sudo and no PAM logins (seen on aarch64).
          systemd.services.suid-sgid-wrappers = lib.mkIf config.security.enableWrappers {
            preStart = lib.mkBefore ''
              ${pkgs.policycoreutils}/bin/restorecon /run/wrappers || true # skip-ok: fails without SELinux (selinux=0), says why, and the wrappers must come all the same
            '';
          };

          # Fedora's packages ship these directories, or its units make them. Here
          # the first to need one makes it, with a type the others may not write
          # to: nmbd (smbd and winbindd follow), winbindd, the script that installs NUT's
          # passwords, the script that also runs squid once, Dovecot, and PID 1
          # for the mount in /var/lib/nfs. The z and Z lines fix what was made so
          # before. In a file that comes last: a line of yours for the same
          # directory, with another mode or owner, counts.
          systemd.tmpfiles = {
            settings."zz-selinux-services" =
              let
                root = {
                  mode = "0755";
                  user = "root";
                  group = "root";
                };
              in
              lib.mkMerge [
                # A relocated state directory should exist, labelled, before the
                # service's own setup script gets to `mkdir` it with an inherited
                # generic type. tmpfiles looks the label up (through the alias).
                # No mode and owner: those of an existing directory stay.
                (lib.mapAttrs (_: _: { d = { }; }) cfg.pathAliases)
                (lib.mkIf config.services.samba.enable {
                  "/run/samba" = {
                    d = root;
                    Z = { };
                  };
                  "/run/lock/samba".Z = { };
                })
                (lib.mkIf (config.services.samba.enable && config.services.samba.winbindd.enable) {
                  # (the mode winbindd asks for; the group may be another one,
                  # of the programs that use its privileged pipe)
                  "/var/lib/samba/winbindd_privileged" = {
                    d.mode = "0750";
                    Z = { };
                  };
                })
                (lib.mkIf config.power.ups.enable {
                  "/run/nut" = {
                    d = root;
                    Z = { };
                  };
                })
                (lib.mkIf config.services.squid.enable {
                  "/var/log/squid" = {
                    d = { };
                    Z = { };
                  };
                })
                # Munin runs a plugin as root, munin or nobody and makes a
                # directory for its state first, as root in munin's /run/munin.
                # Fedora's munin_t may not pass over the mode (dac_override).
                (lib.mkIf config.services.munin-node.enable (
                  lib.genAttrs' [ "root" "munin" "nobody" ] (user: {
                    name = "/run/munin/${user}";
                    value.d = root // {
                      inherit user;
                    };
                  })
                ))
                (lib.mkIf config.services.dovecot2.enable {
                  "/var/lib/dovecot" = {
                    d = { };
                    Z = { };
                  };
                })
                # Those that a unit's or NixOS' own script makes, which would give
                # them the type of the directory they are in.
                (lib.genAttrs
                  (lib.filter (d: serviceAliases ? ${d}) [
                    "/repos"
                    "/var/postgrey"
                    "/var/syslog-ng"
                  ])
                  (_: {
                    d = { };
                  })
                )
                (lib.mkIf config.services.openiscsi.enable (
                  lib.genAttrs' iscsiRecords (
                    d:
                    lib.nameValuePair "/etc/iscsi/${d}" {
                      # (passwords too)
                      d = root // {
                        mode = "0700";
                      };
                    }
                  )
                ))
                # The label of a tunnel's copy of its configuration, for one that was up
                # before an update brought the label: wg-quick reads it to take the
                # tunnel down.
                (lib.mapAttrs' (
                  name: _: lib.nameValuePair "/run/wg-quick-${name}" { Z = { }; }
                ) config.networking.wg-quick.interfaces)
                # ntpd may write this file, but not make one in /var/db
                (lib.mkIf config.services.openntpd.enable { "/var/db/ntpd.drift".f = { }; })
                (lib.mkIf config.services.nfs.server.enable {
                  "/var/lib/nfs" = {
                    d = root;
                    z = { };
                  };
                  "/var/lib/nfs/nfsdcld".Z = { };
                })
              ];

            # openresolv keeps its state below /run/resolvconf; have it exist (and be
            # labelled by tmpfiles) before the first client creates it with a generic type.
            rules =
              lib.optional config.networking.resolvconf.enable "d /run/resolvconf 0755 root root -"
              # avahi's unit has systemd create this (ConfigurationDirectory=), which
              # init_t may not do inside avahi_conf_t; tmpfiles may
              ++ lib.optional config.services.avahi.enable "d /etc/avahi/services 0755 root root -"
              # plymouthd records how long the boot took in /var/lib/plymouth,
              # which Fedora's package ships (plymouthd_var_lib_t). The plymouthd
              # that would create it comes from the initrd and runs unconfined
              # (kernel_t), so it would get /var/lib's type; Z fixes one made so.
              ++ lib.optionals config.boot.plymouth.enable [
                "d /var/lib/plymouth 0755 root root -"
                "Z /var/lib/plymouth - - - -"
              ]
              # see the file context entry for this directory
              ++ [ "d /run/nixos/network 0755 root root -" ]
              # The Nix daemon creates its build-log directory with the first build,
              # inheriting var_lib_t from /nix/var; the file contexts say var_log_t.
              # Created by tmpfiles it is labelled, and the logs inherit that.
              ++ lib.optional config.nix.enable "d /nix/var/log/nix/drvs 0755 root root -"
              # Nix's database: made by the first Nix that runs, or restored from
              # a backup, it would keep the type of /nix/var
              ++ lib.optionals config.nix.enable [
                "d /nix/var/nix/db 0755 ${config.nix.daemonUser} ${config.nix.daemonGroup} -"
                "Z /nix/var/nix/db - - - -"
              ]
              # A build-dir of its own choosing (nixpkgs creates the default
              # one): the daemon would create it with the type of what holds it,
              # and one made before nixBuildDomain keeps the type it has.
              ++ lib.optionals (nixBuildDomain && nixBuildDir != "/nix/var/nix/builds") [
                "d ${nixBuildDir} 0755 root root -"
                "z ${nixBuildDir} - - - -"
              ]
              # programs.ccache creates its directory: one made before gets
              # its label here (a switch relabels what is in it)
              ++ lib.optional (nixBuildCache != null) "z ${nixBuildCache} - - - -";
          };

          warnings =
            # None for vixie cron, which cannot set a job's context (a crontab runs as
            # system_cronjob_t): a confined login cannot make one, the policy
            # keeps crontab_t from its files (var_t), and crontab then lets
            # only root in (tests/lab.py). Unconfined logins lose nothing.
            # A login's session that does not pass pam_selinux does not get
            # the login's context (only what the opener's domain leads to): a
            # confined login is not confined as such there. (Services that
            # take their session rules from another one, as GDM's take
            # login's, are not marked startSession and not looked at.)
            lib.optionals (confinedLogins != [ ]) (
              map
                (
                  name:
                  "security.selinux: the PAM service ${name} starts sessions without pam_selinux, so they do not get the login's SELinux context: the confined logins (${lib.concatStringsSep ", " confinedLogins}) are not confined as their SELinux user there. Add it to security.selinux.pamServices for them to get it, as on Fedora, or keep them from logging in through it."
                )
                (
                  lib.attrNames (
                    lib.filterAttrs (
                      _: s: (s.enable or true) && s.startSession && !lib.hasInfix "pam_selinux.so" (toString s.text)
                    ) config.security.pam.services
                  )
                )
            )
            ++
              lib.optional (config.nix.enable && !nixDomain)
                "security.selinux.nixDaemonDomain is off: builds run in unconfined_service_t, where the policy cannot stop a build from giving its output any label it likes (an entrypoint type, or the trusted store type)."
            ++ map (
              hook:
              "security.selinux.nixBuildDomain: the Nix daemon would run ${hook} (a hook in nix.settings, not a store path) as a build, in nix_build_t: it could read no home directory and no file outside the store and the build directory, and a hook in /etc would not run at all. Give it as a store path (pkgs.writeShellScript, say), which runs unconfined as the build hook does, or set security.selinux.nixBuildDomain = false."
            ) (lib.optionals nixBuildDomain (lib.filter (hook: !isStorePath hook) nixHooks))
            ++ map (
              path:
              "security.selinux.nixBuildDomain: builds get ${path} (a sandbox path in nix.settings), but run in nix_build_t, which may use the store, its build directory${
                lib.optionalString (nixBuildCache != null) " and the compiler cache of programs.ccache"
              }, and only what every domain may read elsewhere: a build that uses ${path} is likely refused (\"Permission denied\", an AVC denial of nix_build_t). If it is a directory for builds to share, label it as their build directories are, in security.selinux.policy.extraFileContexts: \"${lib.escapeRegex path}(/.*)? gen_context(system_u:object_r:${newPathType},s0)\" (every build may then read and write it), or set security.selinux.nixBuildDomain = false."
            ) (lib.optionals nixBuildDomain nixUnlabelledSandboxPaths)
            ++ map (
              path:
              "security.selinux.policy.extraFileContexts has a line for something in ${path}. That turns off the module's labels for the whole directory, and its service may no longer be able to write there. To label only that path, remove the line and use security.selinux.fileAliases, which gives it the label of another path."
            ) partlyLabelled
            ++
              map
                (
                  fs:
                  "security.selinux: ${fs.mountPoint} (holding /var/lib/selinux) is mounted only after the initrd, which keeps the record of the one-off relabel there: the record goes underneath the mount, and every boot relabels everything. Set fileSystems.\"${fs.mountPoint}\".neededForBoot = true."
                )
                (
                  lib.filter (
                    fs:
                    covers fs.mountPoint "/var/lib/selinux"
                    && fs.mountPoint != "/"
                    && !isBind fs.options
                    && !utils.fsNeededForBoot fs
                  ) (lib.attrValues config.fileSystems)
                )
            ++
              lib.optional (storeFileSystem != null && storeFileSystem.fsType == "squashfs")
                "security.selinux: the Nix store is a squashfs image, which cannot carry labels from its build (mksquashfs has no file contexts) and is not labelled when the system runs: its programs enter no domains, and enforcing mode denies them. Build the store image as erofs (security.selinux.store.imageFileContexts)."
            ++
              lib.optional (!cfg.store.canonicalLinks && labelStore)
                "security.selinux.store.canonicalLinks is off: `nix-store --optimise` can replace a labelled file of the system by a hard link to an identical copy that any user may have added to the store, and the file then carries the copy's label until labels are next applied (boot, switch, selinux-relabel-store)."
            # systemd sets it to 1; the full relabel (setfiles -A) keeps no
            # table of hard links, so a link in a home gets the home's label
            ++
              lib.optional
                (lib.elem (config.boot.kernel.sysctl."fs.protected_hardlinks" or null) [
                  0
                  "0"
                  false
                ])
                "security.selinux: fs.protected_hardlinks is 0, so users can hard-link files they do not own (a program in the store, a file in /etc) into their home. A full relabel then gives such a file the home's label, and a program loses its domain until labels are next applied. Leave the sysctl at 1, its default.";

        }
        {
          # With two tiers PID 1 does not execute store content that no activated
          # system contains, and `<new system>/bin/switch-to-configuration` is exactly
          # that. nixos-rebuild starts it as a transient unit of a fixed name
          # (`systemd-run --unit=nixos-rebuild-switch-to-configuration`), and
          # systemd applies drop-ins to transient units too: before the program
          # runs, label the new system's closure with this system's tools, as its
          # activation would a moment later. Only whoever may start units
          # (root, or what polkit lets do that) gets there, the same who may
          # activate a system. Independent of where nixos-rebuild runs.
          systemd.services.nixos-rebuild-switch-to-configuration = lib.mkIf (twoTier && labelStore) {
            overrideStrategy = "asDropin";
            serviceConfig.ExecStartPre = [ "+${preSwitch}" ];
            # The pre-switch counts against the start timeout (90 s by default;
            # nixos-rebuild and nh set none), and on a large update or a slow
            # disk it takes longer, and so may its wait for another labeller.
            # Killed, it would stop the switch before it starts.
            serviceConfig.TimeoutStartSec = "infinity";
          };

        }
        {
          # The boot of the first labelling runs permissive, as Fedora's
          # selinux-autorelabel makes its own boot: what the pass missed is
          # logged, and locks nobody out. The initrd has mounted a configuration
          # that says so over /etc/selinux, from /run (tools/relabel.py
          # cover_config), and PID 1 has loaded the policy with it. Taken away
          # again before anything else reads it. Should that fail: the mount
          # is gone at the next boot, as /run is.
          # On a tmpfs root PID 1 labels everything right after it loaded the
          # policy, but not what is below a mount: /etc/selinux gets its labels
          # here. Elsewhere they are right already. (Not if the mount is still
          # there: the script ends with a umount that fails.)
          systemd.services.selinux-first-boot = lib.mkIf permissiveFirstBoot {
            description = "SELinux: permissive first boot";
            wantedBy = [ "sysinit.target" ];
            before = [
              "local-fs-pre.target"
              "shutdown.target"
              "selinux-record-boot.service"
              "selinux-relabel-mounts.service"
              "sysinit.target"
              "systemd-journald.service"
              "systemd-remount-fs.service"
              "systemd-tmpfiles-setup-dev-early.service"
              "systemd-udevd.service"
            ];
            conflicts = [ "shutdown.target" ];
            unitConfig = {
              DefaultDependencies = false;
              ConditionPathExists = firstBootCover;
              ConditionPathIsMountPoint = "/etc/selinux";
            };
            serviceConfig = {
              Type = "oneshot";
              RemainAfterExit = true;
              StandardOutput = "journal+console";
            };
            restartIfChanged = false;
            script = ''
              echo "<4>SELinux is not enforcing yet: this boot labelled the files for the first time and only logs what it would deny. Reboot to turn enforcing on."
              ${pkgs.util-linux}/bin/umount -l /etc/selinux
              ${pkgs.policycoreutils}/bin/restorecon -R /etc/selinux || true # skip-ok: says why, and this boot is permissive
            '';
          };
        }
        {
          # The one-off relabel runs in the initrd and reaches only what is mounted
          # there. File systems mounted later (a /home partition not needed for
          # boot, ZFS datasets that zfs-mount.service mounts) are labelled here,
          # once after each full pass, before anything but early boot uses them:
          # where Fedora's selinux-autorelabel relabels all file systems. Also
          # what a change of the file contexts touches in them (tools/relabel.py
          # --late).
          systemd.services.selinux-relabel-mounts = {
            description = "SELinux: label file systems mounted after the initrd";
            wantedBy = [ "sysinit.target" ];
            after = [ "local-fs.target" ];
            before = [
              # which gives /home itself its label (Q /home): a /home made
              # anew, whose root has no label, would then look labelled
              "systemd-tmpfiles-setup.service"
              "sysinit.target"
              "shutdown.target"
            ];
            conflicts = [ "shutdown.target" ];
            unitConfig = {
              DefaultDependencies = false;
              ConditionSecurity = "selinux";
            };
            serviceConfig = {
              Type = "oneshot";
              # Once per boot: a live switch starts sysinit.target again, which
              # would start an exited oneshot again and walk whatever has been
              # mounted by hand since (a disk to repair, a backup).
              RemainAfterExit = true;
              # a large /home takes minutes
              TimeoutStartSec = "infinity";
              StandardOutput = "journal+console";
              # as in the initrd: a setfiles the kernel kills for its memory
              # fails its own walk (tools/relabel.py), not the unit
              OOMPolicy = "continue";
            };
            restartIfChanged = false;
            # (the policy is built from the units: not this generation's path)
            # And what activation copied below a mount in /etc (etcMounts), as a
            # switch does: after `nixos-rebuild boot`, or a switch of a
            # generation without this, a file there kept its directory's type
            # for good (chrony's NetworkManager dispatcher script ran as
            # NetworkManager_dispatcher_custom_t, and chronyd may not answer it).
            script = ''
              /run/current-system/selinux/relabel --late --sysroot / < /proc/self/mountinfo
              mapfile -t mounts < <(
                ${etcMounts}
              )
              if [ ''${#mounts[@]} -gt 0 ]; then
                ${setfiles} -F -q ${fileContexts} "''${mounts[@]}" \
                  || echo "SELinux: labelling the mounts below /etc failed" >&2
              fi
            '';
          };
        }
        # After each boot and each switch: does each service run in the domain
        # the build predicted? A notice (journal and administrators' terminals),
        # never a failed unit (tools/selinux-audit.py: self_check).
        (lib.mkIf (cfg.checks.domains != "off") {
          systemd.timers.selinux-self-check = {
            wantedBy = [ "timers.target" ];
            unitConfig.ConditionSecurity = "selinux";
            # after the timer starts: at boot, and at each switch
            # (activationScripts.selinux)
            timerConfig.OnActiveSec = "1min";
          };
          systemd.services.selinux-self-check = {
            description = "Compare the SELinux domains of services with those the build predicted";
            unitConfig.ConditionSecurity = "selinux";
            serviceConfig = {
              # Not oneshot: it waits for the boot to finish, which a start job
              # under way would hold up.
              Type = "exec";
              ExecStart = "-${pkgs.writeShellScript "selinux-self-check" ''
                exec ${auditTool}/bin/selinux-audit --self-check ${
                  lib.concatMapStringsSep " " (u: "--accept ${lib.escapeShellArg u}") cfg.checks.ignoreUnits
                }
              ''}";
              Nice = 19;
              IOSchedulingClass = "idle";
            };
          };
        })
        {
          # policyDoc's policy.xml, where selinuxPython looks for it
          environment.pathsToLink = [ "/share/selinux" ];
          environment.systemPackages = [
            auditTool
            whyTool
            pkgs.policycoreutils
            pkgs.libselinux
            pkgs.checkpolicy
            pkgs.semodule-utils
            pkgs.setools
            selinuxPython
            policyDoc
            # lsattr/chattr: to look at the immutable files the one-off relabel
            # lists or lifts the flag of
            pkgs.e2fsprogs
          ]
          ++ lib.optional labelStore relabelStore
          # ls -Z, id -Z, stat %C, cp --preserve=context: NixOS's coreutils are built
          # without SELinux. This one takes precedence over the core package (which
          # NixOS installs at a lower priority) and rebuilds nothing else.
          ++ lib.optional cfg.selinuxCoreutils (
            (pkgs.coreutils-full.override { selinuxSupport = true; }).overrideAttrs (old: {
              # With SELinux support ls reads every file's context, which is
              # exactly what this test asserts ls does not do.
              postPatch = (old.postPatch or "") + ''
                sed '2i echo Skipping ls getxattr-speedup test && exit 77' -i ./tests/ls/getxattr-speedup.sh
              '';
            })
          );
        }
        {

          environment.etc = {
            "selinux/config".text = ''
              SELINUX=${cfg.mode}
              SELINUXTYPE=targeted
            '';
            "selinux/targeted".source = policyRoot;
            "selinux/semanage.conf".source = policy.semanageConf;
            # What `sestatus -v` shows besides the process contexts, as
            # Fedora's policycoreutils has it: the contexts of a few files (of a
            # link, and of the store file it leads to). Names longer than its
            # 32 columns run into their context, so no store paths and no
            # [process] section (whose entries could only be store paths).
            "sestatus.conf".text = ''
              [files]
              /etc/passwd
              /etc/shadow
              /bin/sh
              /run/current-system/sw/bin/bash
              /run/current-system/sw/bin/sudo
            '';
          };

          # The module store the build made, where semanage and semodule read it
          # (Fedora's path): a link to the running system's, in a directory of its
          # own with their lock files. Read-only: what they would change is declared
          # instead (README). Not ${policy} itself: the policy looks at every
          # /etc entry (subsCandidates), tmpfiles.d's included, a cycle.
          systemd.tmpfiles.rules = [
            "d /var/lib/selinux/targeted 0700 root root -"
            # created here, as Fedora's package ships them, so that they get their
            # own types (semanage_read_lock_t, ...), not the directory's
            "f /var/lib/selinux/targeted/semanage.read.LOCK 0600 root root -"
            "f /var/lib/selinux/targeted/semanage.trans.LOCK 0600 root root -"
            "L+ /var/lib/selinux/targeted/active - - - - /run/current-system/selinux/policy/var/lib/selinux/targeted/active"
          ]
          # Time zones where glibc looks without TZDIR (its zonedir, which
          # nixpkgs leaves at /usr/share/zoneinfo). Most domain transitions run
          # the new program with AT_SECURE, and glibc's loader then drops TZDIR
          # (NixOS: /etc/zoneinfo) from its environment: a zone name in TZ
          # would resolve to nothing (UTC). Labelled locale_t by tmpfiles, as
          # Fedora's file contexts say; an existing file there is left alone
          # ("L", not "L+"). Not on the verity store, whose /usr is read-only.
          ++ lib.optional (!verityStore) "L /usr/share/zoneinfo - - - - /etc/zoneinfo";

          system.systemBuilderCommands = ''
            mkdir -p $out/selinux
            ln -s ${labels} $out/selinux/labels
            ln -s ${applyLabels} $out/selinux/apply-labels
            ln -s ${relabel} $out/selinux/relabel
            ln -s ${policy} $out/selinux/policy
            # what audit2allow -R reads (selinuxPython). Not in the system
            # profile: the policy looks at every /etc entry, dbus' included,
            # whose configuration names the profile; a cycle.
            ln -s ${policy.interfaceInfo} $out/selinux/interface_info
            # the mode this generation declares: a switch compares it with the
            # one of the generation switched from (activationScripts.selinux)
            echo ${cfg.mode} > $out/selinux/mode
            ${lib.optionalString permissiveFirstBoot "ln -s ${firstBoot} $out/selinux/first-boot"}
            # what selinux-audit names as permissive in enforcing mode too
            cp ${pkgs.writeText "permissive-domains" (lib.concatLines (lib.unique cfg.permissiveDomains))} $out/selinux/permissive-domains
          ''
          + lib.optionalString (cfg.checks.domains != "off") ''
            ln -s ${domainReport} $out/selinux/domains
          '';

          # Sessions get their context from PAM, as on other distributions. Without it
          # `systemd --user` stays in init_t and login shells keep system_u:system_r.
          security.pam.services =
            let
              selinuxRules = openArgs: {
                rules.session = {
                  selinux-close = {
                    order = 10010;
                    control = "required";
                    modulePath = "${pamPackage}/lib/security/pam_selinux.so";
                    args = [ "close" ];
                  };
                  selinux-open = {
                    order = 10020;
                    control = "required";
                    modulePath = "${pamPackage}/lib/security/pam_selinux.so";
                    args = openArgs;
                  };
                };
              };
            in
            lib.genAttrs cfg.pamServices (_: selinuxRules [ "open" ])
            # as in the cockpit.pam that Fedora installs: its policy leaves
            # cockpit-session in cockpit_session_t until pam_selinux sets the
            # login's context, also for an unconfined login
            // lib.optionalAttrs config.services.cockpit.enable {
              cockpit = selinuxRules [
                "open"
                "env_params"
              ];
            }
            // {
              systemd-user = selinuxRules [
                "nottys"
                "open"
              ];
              login = selinuxRules [ "open" ];
              sshd = selinuxRules [
                "open"
                "env_params"
              ];
              # run0's sessions, as systemd's own PAM file for it has them
              # (src/run/systemd-run0.in); NixOS defines the service with polkit
              systemd-run0 = lib.mkIf config.security.polkit.enable (selinuxRules [ "open" ]);
              # For systemd (PAMName=), in the units of login users that run nothing
              # but their own scripts (loginContextUnits): the context the login
              # gets, and nothing else of a session (no pam_env, no loginuid, no
              # logind session). Account and credentials as they are: the unit ran
              # as that user before as well. Nothing authenticates through it.
              ${loginUnitPam}.text = ''
                account required ${pamPackage}/lib/security/pam_permit.so
                auth required ${pamPackage}/lib/security/pam_deny.so
                password required ${pamPackage}/lib/security/pam_deny.so
                session required ${pamPackage}/lib/security/pam_selinux.so close
                session required ${pamPackage}/lib/security/pam_selinux.so nottys open
              '';
            };

          # Their drop-ins (a package's: these units are chosen by reading
          # systemd.services, which can therefore not be where they are set).
          systemd.packages = map (
            name:
            pkgs.writeTextDir "etc/systemd/system/${name}.service.d/selinux-login.conf" ''
              [Service]
              PAMName=${loginUnitPam}
            ''
          ) loginContextUnits;

          # Label the store before activation runs and long before the real root's
          # systemd loads the policy. Uses only programs from the closure being booted,
          # so every generation labels with its own manifest (rollback included); the
          # initrd grows only by journalctl.
          boot.initrd.systemd = {
            # for selinux-relabel's check for a boot without SELinux (store image or not)
            storePaths = [ "${config.boot.initrd.systemd.package}/bin/journalctl" ];
            # not a store image, which got its labels when it was built (store.readOnlyImage)
            services.selinux-label = lib.mkIf labelStore {
              description = "SELinux: label the Nix store for the system being booted";
              unitConfig = {
                DefaultDependencies = false;
                RequiresMountsFor = [
                  "/sysroot/nix/store"
                  "/sysroot/run"
                ];
              };
              after = [
                "initrd-find-nixos-closure.service"
                "initrd-fs.target"
              ];
              # (with nixos-init, initrd-switch-root.service activates, and
              # mounts the store read-only)
              before = [
                "initrd-nixos-activation.service"
                "initrd-switch-root.service"
                "shutdown.target"
              ];
              conflicts = [ "shutdown.target" ];
              wantedBy = [
                "initrd-nixos-activation.service"
                "initrd-switch-root.service"
              ];
              serviceConfig = {
                Type = "oneshot";
                RemainAfterExit = true;
                StandardOutput = "journal+console";
              };
              script = ''
                export PATH=/bin
                ${findClosure}
                # A symlink with an absolute target: it only resolves inside the chroot,
                # so test for the link, not for what it points to.
                if ! [ -L "/sysroot$closure/selinux/apply-labels" ]; then
                  echo "$closure has no SELinux labels - skipping"
                  exit 0
                fi
                # Before anything of the store runs, so a change to two tiers may
                # lower what one tier labelled as installed software.
                : > ${labelFailed} || true # skip-ok: only a notice needs it
                if chroot /sysroot "$closure/selinux/apply-labels" "$closure" ${lib.optionalString twoTier "--allow-lower"}; then
                  rm -f ${labelFailed}
                else
                  echo "SELinux: labelling the store failed, at least in part. Programs without a label may not start while SELinux enforces. If this boot gets stuck: add enforcing=0 to the kernel command line in the boot menu" >&2
                  exit 1
                fi
              '';
            };

            # Everything outside the store. Runs after activation because activation
            # creates much of /etc and /var, and it does so before any policy is loaded,
            # so those files are born without a label. setfiles needs no loaded policy.
            # (nixos-init activates in initrd-switch-root.service, right before it
            # switches root, and makes only /bin/sh and /usr/bin/env there: systemd
            # labels them, nixos.relabel below.)
            services.selinux-relabel = {
              description = "SELinux: label what activation created";
              unitConfig.DefaultDependencies = false;
              after = [
                "initrd-nixos-activation.service"
                "initrd-switch-root.target"
                "selinux-label.service"
              ];
              before = [
                "initrd-switch-root.service"
                "shutdown.target"
              ];
              conflicts = [ "shutdown.target" ];
              wantedBy = [ "initrd-switch-root.service" ];
              serviceConfig = {
                Type = "oneshot";
                RemainAfterExit = true;
                StandardOutput = "journal+console";
                # A setfiles the kernel kills when memory runs out fails its own walk
                # (tools/relabel.py), not the rest.
                OOMPolicy = "continue";
              };
              script = ''
                export PATH=/bin
                ${findClosure}
                [ -L "/sysroot$closure/selinux/apply-labels" ] || exit 0
                ${lib.optionalString (!labelStore) ''
                  # A store image got its labels when it was built; without them
                  # no program in it enters its domain.
                  if ! chroot /sysroot ${pkgs.attr}/bin/getfattr -h -n security.selinux "$closure/init" >/dev/null 2>&1; then
                    echo "SELinux: the store image carries no labels: build it with security.selinux.store.imageFileContexts (image.repart does for an erofs store)" >&2
                  fi
                ''}
                # First, as nothing below may keep it from being there (a full disk, a
                # relabel killed for its memory): systemd relabels /run right after it
                # has loaded the policy, but it does not cross mount points, and
                # activation mounts tmpfs instances below /run (setuid wrappers, keys).
                # Name them, so systemd does those as well.
                mkdir -p /run/systemd/relabel-extra.d
                {
                  while read -r _ target fstype opts _; do
                    # A read-only mount cannot be relabelled, and systemd would log
                    # every entry it fails to fix: the /etc overlay's image (labelled
                    # as /etc when it is built; at /run/nixos-etc-metadata, and seen
                    # again through /sysroot/run, /run bind mounted), the credentials
                    # systemd gives a service (/run/credentials/<unit>).
                    case ",$opts," in
                      *,ro,*) continue ;;
                    esac
                    case "$target" in
                      # A tmpfs root: the labels the relabel writes below do not survive the
                      # policy load (on tmpfs the kernel gives every inode that existed
                      # before it tmpfs_t; verified on a real machine). systemd relabels
                      # it right after loading the policy, before any service runs, and
                      # does not descend into /nix or other mounts.
                      /sysroot) [ "$fstype" = tmpfs ] && echo / ;;
                      /sysroot/run/?*) echo "''${target#/sysroot}" ;;
                      /run/systemd/*) ;;
                      /run/?*) echo "$target" ;;
                    esac
                  done < /proc/mounts
                  ${lib.optionalString config.system.nixos-init.enable ''
                    # what nixos-init makes after this unit: /bin/sh and /usr/bin/env,
                    # anew on every boot, and the directories, should they be missing
                    echo /bin
                    echo /usr
                  ''}
                } | sort -u > /run/systemd/relabel-extra.d/nixos.relabel

                # /var/lib/selinux, where it is now (stateDir above: the source of an impermanence bind mount)
                state=/sysroot${stateDir}
                mkdir -p "$state" || true # skip-ok: a full disk; the relabel runs all the same
                # Where no file system keeps labels across a reboot (an image with a
                # tmpfs root), everything is new on every boot: nothing to warn of.
                ${lib.optionalString keptLabels ''
                  if [ "$(stat -f -c %T "$state")" = tmpfs ]; then
                    # A tmpfs root, and the directory is not persisted: the record that
                    # the one-off relabel is done is lost with every reboot.
                    echo "SELinux: ${stateDir} is on a tmpfs and lost at shutdown, so every boot relabels everything: persist /var/lib/selinux (impermanence: environment.persistence.<path>.directories)" >&2
                  fi
                ''}

                # A full pass when none has gone through yet, when one is asked
                # for (/.autorelabel and `autorelabel` on the kernel command line,
                # as on Fedora; /var/lib/selinux/autorelabel, which a tmpfs root
                # keeps), or when the last boot ran without SELinux (the journal's
                # boots, outside the chroot, which has no journalctl of its own);
                # else what activation (re)writes on every boot (it does so here,
                # in the initrd, so whatever it creates has no label at all; /etc:
                # etcRelabel), what a change of the file contexts touches
                # (--since), and the home directories it has just created; then the
                # mount points of the bind mounts made later (laterBinds). Which
                # file systems, what each walk leaves out, immutable files, and
                # when a pass counts as done: tools/relabel.py. (A failure does
                # not stop the boot: what is not labelled shows up as denials.)
                read -r cmdline < /proc/cmdline
                chroot /sysroot "$closure/selinux/relabel" --boot --cmdline="$cmdline" \
                  ${
                    lib.escapeShellArgs (
                      map (p: "--label=${p}") (
                        etcRelabel
                        ++ [
                          "/var/lib/nixos"
                          "/bin"
                          "/usr/bin"
                        ]
                      )
                      ++ map (h: "--home=${h}") homeDirs
                    )
                  } \
                  --boots-fd 3 < /proc/self/mountinfo \
                  3< <(${config.boot.initrd.systemd.package}/bin/journalctl \
                    -D /sysroot/var/log/journal --list-boots --no-pager -q 2>/dev/null) || true # skip-ok: relabel prints and keeps its failures (selinux-why status)

                # The first labelling of a machine: this boot, once, is
                # permissive. Last, and before PID 1 loads the policy. A kernel
                # without SELinux (selinux=0) does not use that up.
                if [ -L "/sysroot$closure/selinux/first-boot" ] \
                  && [[ $(< /proc/filesystems) == *selinuxfs* ]]; then
                  chroot /sysroot "$closure/selinux/first-boot" --cmdline="$cmdline" || true # skip-ok: any other boot, which enforces
                fi
              '';
            };
          };

          system.activationScripts.selinux = {
            # After everything that writes to /etc.
            deps = [
              "etc"
              "users"
              "groups"
              "specialfs"
              # which makes /usr/bin, or removes it (environment.usrbinenv)
              "usrbinenv"
            ];
            text =
              # The report through the system's own link to it (systemBuilderCommands):
              # it is computed from the labels, which are computed from what this
              # script refers to (labelRoots), so naming its store path here is a loop.
              ''
                ${activationWarnings} "$systemConfig"
                # / is not the root of the running system (a chroot). Where
                # /proc/1/root cannot be read (no /proc), nixos-enter's variable
                # decides; where it can, the variable is ignored (one left over
                # in a shell of the running system would skip the switch).
                _selinux_init_root=$(stat -L -c %d:%i /proc/1/root 2>/dev/null) || _selinux_init_root=
                if [ -e /sys/fs/selinux/enforce ] && {
                  if [ -n "$_selinux_init_root" ]; then
                    [ "$_selinux_init_root" != "$(stat -c %d:%i /)" ]
                  else
                    [ -n "''${IN_NIXOS_ENTER:-}" ]
                  fi
                }; then
                  # Another installation, entered with nixos-enter (as nixos-install
                  # does) or in a chroot: /sys is the running system's, and so is
                  # the policy loaded. Its policy, booleans, mode and labels are
                  # not this system's to change; this system gets its own on its
                  # boot (the initrd labels the store and /etc, and a new installation's
                  # first boot relabels all file systems).
                  echo "SELinux: not the running system (nixos-enter or a chroot). Its policy, booleans and mode are left alone. This system is labelled when it boots" >&2
                elif [ -e /sys/fs/selinux/enforce ]; then
                  # Live switch. Load the new policy first so that its types are known,
                  # then fix up what activation wrote and label the new closure. The
                  # store is mounted read-only here, so work in a private mount
                  # namespace like the Nix daemon does.
                  # Everything else only with the new policy loaded: booleans, labels
                  # and the mode set against the old one would be wrong, and the
                  # switch would still report success. A step that fails leaves
                  # booleans or labels other than the generation declares: it is
                  # reported, the steps after it still run (the mode is still set,
                  # the rest is still labelled), and the snippet fails at the end, so
                  # that switch-to-configuration exits non-zero. (With `switch` the
                  # boot entry is written before activation, so it stays; nh runs
                  # `test` first and adds no boot entry then.)
                  _selinux_failed=
                  ${lib.optionalString labelStore ''
                    # also if the policy does not load: /run/current-system moves then too
                    ${rememberSwitch} "$systemConfig" || echo "SELinux: /run/selinux-switched-from was not written. Labels that programs still use can go with the next labelling" >&2
                  ''}
                  # Set when this generation's booleans are not applied (the policy
                  # did not load, or setsebool failed): /run/current-system names
                  # it all the same, so the next switch must not compare with it.
                  _selinux_unapplied=/run/selinux-booleans-unapplied
                  # file systems mounted below /etc, which setfiles walks only when
                  # named (etcMounts)
                  mapfile -t _selinux_etc_mounts < <(
                    ${etcMounts}
                    # gone with environment.usrbinenv = null, and setfiles fails
                    # for a path that does not exist
                    [ ! -d /usr/bin ] || echo /usr/bin
                  )
                  # The same for the mode, set only when a switch had to change it
                  # and did not, so that a mode set at run time also survives a
                  # failed switch that would have left it as it was.
                  _selinux_mode_unapplied=/run/selinux-mode-unapplied
                  # The mode the generation switched from declares (none: one from
                  # before it was recorded, or not applied).
                  _selinux_prev_mode=
                  if [ ! -e "$_selinux_mode_unapplied" ] && [ -e /run/current-system/selinux/mode ]; then
                    _selinux_prev_mode=$(cat /run/current-system/selinux/mode)
                  fi
                  if ${pkgs.policycoreutils}/bin/load_policy; then
                    # A reload keeps the running boolean values. Set those whose
                    # value this generation declares differently from the one
                    # switched from (or whose default the new policy changed: the
                    # list has every boolean's value in the linked policy); a
                    # boolean set at run time (setsebool without -P) that neither
                    # touches stays until the next boot, as on Fedora. Rolling back
                    # compares the same way. /run/current-system is still the
                    # generation switched from: activation moves it last. After a
                    # switch whose booleans were not applied, all are set.
                    _selinux_prev=/run/current-system/selinux/policy/booleans
                    [ -e "$_selinux_prev" ] && [ ! -e "$_selinux_unapplied" ] || _selinux_prev=/dev/null
                    # (grep's 1: no boolean changed; 2, a list it cannot read, fails
                    # and keeps the marker: no boolean is known to be applied)
                    if ! _selinux_booleans=$(${pkgs.gnugrep}/bin/grep -v -x -F -f "$_selinux_prev" $systemConfig/selinux/policy/booleans || [ $? = 1 ]); then
                      echo "SELinux: comparing the booleans failed (the next switch sets them all)" >&2
                      : > "$_selinux_unapplied"
                      _selinux_failed=1
                    elif [ -z "$_selinux_booleans" ] || ${pkgs.policycoreutils}/bin/setsebool $_selinux_booleans; then
                      rm -f "$_selinux_unapplied"
                    else
                      echo "SELinux: setting the booleans failed (the next switch sets them all)" >&2
                      : > "$_selinux_unapplied"
                      _selinux_failed=1
                    fi
                    # With the /etc overlay, activation has mounted the new image, whose
                    # entries have their labels already: this labels the upper
                    # directory's files, through the overlay (which keeps their labels
                    # in memory), and copies nothing up.
                    ${setfiles} -F -q ${fileContexts} /etc /bin "''${_selinux_etc_mounts[@]}" || {
                      echo "SELinux: relabelling /etc failed" >&2
                      _selinux_failed=1
                    }
                    # What a change of the file contexts touches (tools/relabel.py
                    # --since). Fails if setfiles itself failed (the next switch or
                    # boot tries again). Lenient by design (notes/02-design.md 3.4):
                    # single files that refuse their label (listed in
                    # /var/lib/selinux/relabel-failures), and changes too broad to
                    # walk on a switch (relabel-pending, a notice at logins of root and wheel).
                    $systemConfig/selinux/relabel --since --sysroot / < /proc/self/mountinfo || {
                      echo "SELinux: relabelling what the new file contexts change failed" >&2
                      _selinux_failed=1
                    }
                    # a home directory activation has just created (not its contents;
                    # one that does not exist is no failure: -i)
                    ${pkgs.policycoreutils}/bin/restorecon -F -i ${lib.escapeShellArgs (map setfilesPath homeDirs)} || true # skip-ok: best effort, restorecon says what it could not label
                    ${lib.optionalString labelStore ''
                      ${relabelStore}/bin/selinux-relabel-store "$systemConfig" ${lib.optionalString twoTier "--deep"} || {
                        echo "SELinux: labelling the new closure failed. Run selinux-relabel-store" >&2
                        _selinux_failed=1
                      }
                    ''}
                    # The mode this generation declares, once its labels are in place
                    # (at boot the kernel reads it from /etc/selinux/config), when it
                    # differs from the one the generation switched from declares, as
                    # with the booleans. Otherwise the running mode stays: one set at
                    # run time (setenforce, enforcing=0 on the kernel command line)
                    # lasts until the next boot, as on Fedora.
                    if [ "$_selinux_prev_mode" != ${cfg.mode} ]; then
                      if echo ${modeBit} > /sys/fs/selinux/enforce; then
                        rm -f "$_selinux_mode_unapplied"
                      else
                        echo "SELinux: setting the mode failed (the next switch sets it)" >&2
                        : > "$_selinux_mode_unapplied"
                        _selinux_failed=1
                      fi
                    elif [ "$(cat /sys/fs/selinux/enforce)" != ${modeBit} ]; then
                      echo "SELinux: the mode set at run time stays. The configuration says ${cfg.mode} (setenforce ${modeBit}, or the next boot)" >&2
                    fi
                  else
                    echo "SELinux: the new policy did not load. Booleans, labels of the new closure and mode left as they were" >&2
                    : > "$_selinux_unapplied"
                    [ "$_selinux_prev_mode" = ${cfg.mode} ] || : > "$_selinux_mode_unapplied"
                    # What activation has just written to /etc carries the label it
                    # inherited (a symlink below /etc/selinux: selinux_config_t,
                    # which programs may not read as a link): label it anyway, with
                    # the file contexts of the policy still loaded (the system
                    # switched from, still /run/current-system). setfiles refuses
                    # file contexts that name a type the loaded policy lacks, as
                    # the new ones do after a policy update brought types.
                    _selinux_fc=/run/current-system/selinux/policy/etc/selinux/targeted/contexts/files/file_contexts
                    [ -e "$_selinux_fc" ] || _selinux_fc=${fileContexts}
                    ${setfiles} -F -q "$_selinux_fc" /etc /bin "''${_selinux_etc_mounts[@]}" || true # skip-ok: the switch fails just below either way
                    _selinux_failed=1
                  fi
                  ${lib.optionalString (cfg.checks.domains != "off") ''
                    # selinux-self-check.service, a minute from now and not before
                    # this switch is done. (A generation without it yet: the
                    # switch starts the timer.)
                    ${config.systemd.package}/bin/systemctl --no-block restart selinux-self-check.timer 2>/dev/null || true # skip-ok: a notice only
                  ''}
                  # (a plain failing command: activation's ERR trap marks the snippet
                  # failed; a condition would not)
                  if [ -n "$_selinux_failed" ]; then
                    false
                  fi
                fi
              '';
          };
        }
        {
          # Configured, but not active: a kernel without SELinux (one built
          # without it, as arm64's defconfig, or a custom one), selinux=0 given
          # at the boot prompt (fallOpen refuses it in the configuration). The
          # system then runs entirely without SELinux and nothing else says so.
          # Fail a unit (the system shows as degraded) and tell every login shell.
          systemd.services.selinux-inactive = {
            description = "Report that SELinux is configured but not active";
            wantedBy = [ "multi-user.target" ];
            unitConfig.ConditionSecurity = "!selinux";
            serviceConfig = {
              Type = "oneshot";
              ExecStart = pkgs.writeShellScript "selinux-inactive" ''
                ${firstInstallGuard}
                echo "<2>SELinux is enabled in the configuration, but no policy is loaded (a kernel built without SELinux, an lsm= without selinux, selinux=0, or a systemd built without SELinux)"
                exit 1
              '';
            };
          };
          # Notices on a terminal, once per session: at login (/etc/profile,
          # also for `su - user -c cmd` on one), and else in the first
          # interactive shell, such as a desktop session's terminal (the
          # session ran /etc/profile without one). Not for `ssh host command`
          # or scripts. The logic is a script, so that every shell (fish
          # through babelfish too) runs the same code; the hook is one line
          # each shell reads alike. checks.login-notice tests it.
          environment.extraInit = noticeHook;
          environment.interactiveShellInit = noticeHook;
        }
      ]
    ))
  ];
}
