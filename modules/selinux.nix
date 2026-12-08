# `security.selinux` for NixOS.
#
# Principles (see ../notes for the reasoning and the experiments behind them):
#
#  * The upstream policy (Fedora's selinux-policy or the Reference Policy) is
#    built unmodified. NixOS adds one small module of its own.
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
  refpolicySrc ? null,
}:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  inherit (lib) mkOption mkEnableOption types;
  cfg = config.security.selinux;

  storeType = cfg.store.defaultType;
  storeContext = "system_u:object_r:${storeType}:s0";

  # Two tiers: what Nix creates is born with a type of its own, and only the
  # closure of an activated system is raised to storeType.
  twoTier = cfg.store.trust == "system";
  newPathType = if twoTier then "nix_store_t" else storeType;
  newPathContext = "system_u:object_r:${newPathType}:s0";

  isFedora = cfg.policy.flavor == "fedora";

  # A domain of its own for the Nix daemon (see the policy text below).
  nixDomain = isFedora && config.nix.enable && cfg.nixDaemonDomain;

  # login mappings that name a user (not `__default__`, not a `%group`)
  userLogins = lib.filterAttrs (name: _: name != "__default__" && !lib.hasPrefix "%" name) cfg.logins;

  nixosFc = pkgs.writeText "nixos.fc" ''
    # NixOS specific file contexts. Only upstream types are used.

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
    /nix/var/nix/daemon-socket(/.*)?	gen_context(system_u:object_r:${
      if nixDomain then "nix_var_run_t" else "var_run_t"
    },s0)
    ${lib.optionalString nixDomain ''
      # nix-daemon is the multi-call program nix. The module states that
      # equivalence (fhsEquivalents); this is the name it is looked up under.
      /usr/bin/nix-daemon	--	gen_context(system_u:object_r:nix_daemon_exec_t,s0)
    ''}
    /nix/var/log(/.*)?		gen_context(system_u:object_r:var_log_t,s0)

    # Symlinks into the store that everything resolves.
    /run/current-system	-l	gen_context(system_u:object_r:${storeType},s0)
    /run/booted-system	-l	gen_context(system_u:object_r:${storeType},s0)

    # openresolv state (NixOS default resolver configuration tool)
    /run/resolvconf(/.*)?		gen_context(system_u:object_r:net_conf_t,s0)
    # State of NixOS scripted networking. Without an entry (and the tmpfiles
    # line that goes with it) the directory gets dnsmasq_var_run_t: upstream has
    # a named type transition for a directory called network created in /run.
    /run/nixos/network(/.*)?	gen_context(system_u:object_r:net_conf_t,s0)

    # setuid wrappers: transparent launchers. The real program in the store carries
    # the entrypoint type, so the domain transition happens there.
    /run/wrappers(/.*)?		gen_context(system_u:object_r:bin_t,s0)
    ${cfg.policy.extraFileContexts}
  '';

  nixosTe = pkgs.writeText "nixos.te" (
    ''
      policy_module(nixos, 0.2.0)

      gen_require(`
      	attribute domain;
      	type init_t, initrc_t;
      	type ${storeType};
      	class process2 { nnp_transition nosuid_transition };
      ')

      ########################################
      # Consequences of the NixOS layout. Each rule is general: none of them
      # names a package or a service.

      # Every executable lives in the store, and the store is mounted nosuid.
      # On a nosuid mount the kernel silently skips an automatic domain
      # transition (and refuses an explicit one) unless this is allowed. The
      # transition itself still needs its own `process transition` rule, so this
      # only restores what the same policy means on a distribution whose
      # programs are on a suid-capable /usr.
      allow domain domain:process2 nosuid_transition;

      # NixOS service modules set NoNewPrivileges= far more often than the unit
      # files the upstream policy was written against. The service manager
      # entering the service's own domain is not a privilege gain.
      ${
        if cfg.policy.nnpTransitions == "all" then
          "allow domain domain:process2 nnp_transition;"
        else
          "allow { init_t initrc_t } domain:process2 nnp_transition;"
      }
    ''
    + lib.optionalString (!isFedora) ''

      # The Reference Policy has no notion of content every domain may read
      # (Fedora: base_ro_file_type, which bin_t/lib_t/usr_t/etc_t belong to).
      # The store is world-readable by design.
      allow domain ${storeType}:dir list_dir_perms;
      allow domain ${storeType}:file read_file_perms;
      allow domain ${storeType}:lnk_file read_lnk_file_perms;
    ''
    + lib.optionalString (cfg.store.labeling == "uniform") ''

      # Uniform store labelling: shared libraries carry the store type too, and
      # upstream lets every domain map libraries (libs_use_shared_libs(domain)).
      allow domain ${storeType}:file { execute map };
      # Watching immutable directories is harmless (dbus-broker watches its
      # configuration directories, which are store paths here).
      allow domain ${storeType}:dir watch;
    ''
    + lib.optionalString twoTier ''

      ########################################
      # Two tiers of store content. ${storeType} is installed software: the
      # closure of every system generation that was activated on this machine.
      # nix_store_t is the rest of the store, which any user of the Nix daemon
      # can fill with whatever he likes; a new store path is born with it.
      type nix_store_t;
      files_type(nix_store_t)

      # The store is world-readable by design, so reading is for everyone.
      allow domain nix_store_t:dir list_dir_perms;
      allow domain nix_store_t:file { read_file_perms map };
      allow domain nix_store_t:lnk_file read_lnk_file_perms;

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
    ''
    + lib.optionalString nixDomain ''

      ########################################
      # The Nix daemon. Unconfined, like every service the upstream policy
      # does not know, but in a domain of its own, so that there is a name for
      # "may talk to the Nix daemon": confined login users get that, without
      # getting access to every other unconfined service's sockets.
      type nix_daemon_t;
      type nix_daemon_exec_t;
      init_daemon_domain(nix_daemon_t, nix_daemon_exec_t)
      unconfined_domain(nix_daemon_t)

      type nix_var_run_t;
      files_pid_file(nix_var_run_t)

      gen_require(`
      	attribute userdomain, user_usertype, staff_usertype, sysadm_usertype;
      ')
      # the daemon's program is also everybody's `nix`
      can_exec(userdomain, nix_daemon_exec_t)
      # Not the guest users: the daemon fetches from the network on behalf of
      # its clients, which those users may not do themselves.
      stream_connect_pattern({ user_usertype staff_usertype sysadm_usertype }, nix_var_run_t, nix_var_run_t, nix_daemon_t)
    ''
    + lib.optionalString isFedora ''

      # pam_lastlog2 keeps an SQLite database. nixpkgs' SQLite syncs the
      # directory after creating or deleting its journal, for which it opens
      # the directory for reading; Red Hat builds SQLite with
      # SQLITE_DISABLE_DIRSYNC, so their policy never needed this.
      gen_require(`
      	attribute login_pgm;
      	type lastlog_t;
      ')
      allow login_pgm lastlog_t:dir read;
    ''
    + ''

      ########################################
      # Rules contributed by NixOS modules (security.selinux.policy.extraRules)

    ''
    + cfg.policy.extraRules
  );

  policy = pkgs.callPackage ../pkgs/selinux-policy {
    src =
      if isFedora then
        fedoraPolicySrc
      else
        (if refpolicySrc != null then refpolicySrc else pkgs.selinux-refpolicy.src);
    inherit containerSelinuxSrc;
    inherit (cfg.policy) flavor;
    name = cfg.type;
    version = cfg.policy.flavor;
    extraModules.nixos = {
      te = nixosTe;
      fc = nixosFc;
    };
    extraLinkModules = cfg.policy.extraModules;
    inherit (cfg.policy) disableDontaudit;
    inherit (cfg) logins;
    loginUsers = lib.mapAttrsToList (
      name: _:
      let
        user = config.users.users.${name};
        gid = config.users.groups.${user.group}.gid or null;
      in
      {
        inherit name;
        inherit (user) uid home;
        gid = if gid == null then 65534 else gid;
      }
    ) (lib.filterAttrs (name: _: name != "root") userLogins);
    extraSubs = lib.concatStrings (
      lib.mapAttrsToList (from: to: "${from} ${to}\n") (cfg.pathAliases // cfg.fileAliases)
    );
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
    localFileContexts = ''
      /etc/.*	-l	system_u:object_r:etc_t:s0
    '';
  };

  policyRoot = "${policy}/etc/selinux/${cfg.type}";

  # --- labels ---------------------------------------------------------------

  etcEntries = lib.filter (e: e.enable) (lib.attrValues config.environment.etc);
  inStore = p: lib.hasPrefix "${builtins.storeDir}/" "${p}";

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

  # restorecon -R for each path whose own context is not the policy's; the
  # rest (labelled by an earlier start, and what is created below them since
  # inherits that) is left alone, so a large state directory costs one lookup.
  relabelSetup = pkgs.writeShellScript "selinux-relabel-setup" ''
    for p in "$@"; do
      [ -e "$p" ] || [ -L "$p" ] || continue
      if [ -n "$(${pkgs.policycoreutils}/bin/restorecon -n -v "$p")" ]; then
        ${pkgs.policycoreutils}/bin/restorecon -R "$p" || true
      fi
    done
  '';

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
    # The shell scripts NixOS generates for `script`, `preStart`, ... are this
    # distribution's init scripts. Labelled like init scripts they run in
    # initrc_t, and a daemon they start enters its own domain; left as ordinary
    # programs they run in the generic service domain, which has no onward
    # transitions, and the daemon would silently stay unconfined.
    ++ lib.concatLists (
      lib.mapAttrsToList (
        _: svc:
        map (script: {
          path = "${script}";
          fhs = "/etc/rc.d/init.d/${baseNameOf "${script}"}";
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
  functionalAttributes =
    if isFedora then
      [
        "entry_type"
        "systemd_unit_file_type"
      ]
    else
      [
        "entry_type"
        "systemdunit"
      ];
  genericAttribute = if isFedora then "base_ro_file_type" else null;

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

        types_of() { seinfo -a "$1" -x "$policy" | sed -n 's/^[[:space:]]\+\([A-Za-z0-9_]\+\)$/\1/p'; }
        {
          ${lib.concatMapStringsSep "\n" (a: "types_of ${a}") functionalAttributes}
          printf '%s\n' ${lib.escapeShellArgs cfg.store.extraFunctionalTypes}
        } | sort -u > functional
        ${
          if genericAttribute != null then
            ''
              # Types the upstream policy already lets every domain read are plain
              # content. Shells stay special: transitions are keyed on them.
              types_of ${genericAttribute} | grep -v -x -e shell_exec_t > generic
            ''
          else
            ''
              printf '%s\n' bin_t lib_t usr_t etc_t src_t > generic
            ''
        }
        grep -v -x -F -f generic functional > $out/keep-types
        echo "functional types kept: $(wc -l < $out/keep-types)"

        python3 ${../tools/compute-labels.py} \
          --libselinux ${pkgs.libselinux.out}/lib/libselinux.so.1 \
          --file-contexts ${policyRoot}/contexts/files/file_contexts \
          --store-paths $closure/store-paths \
          --equiv $equiv \
          --wrappers $wrappers \
          --units ${config.system.build.etc}/etc/systemd/system \
          --mode ${cfg.store.labeling} \
          --default-type ${storeType} \
          --keep-types $out/keep-types \
          --manifest-tsv $out/manifest.tsv \
          --stats $out/stats.txt \
          --top 400 > /dev/null
        head -8 $out/stats.txt
      '';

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
        python3 ${../tools/predict-domains.py} \
          --policy $(echo ${policyRoot}/policy/policy.*) \
          --manifest ${labels}/manifest.tsv \
          --default-type ${storeType} \
          --units $units \
          --sw ${config.system.path} \
          --search ${config.systemd.package}/bin \
          --libselinux ${pkgs.libselinux.out}/lib/libselinux.so.1 \
          --file-contexts ${policyRoot}/contexts/files/file_contexts \
          ${lib.concatMapStringsSep " " (u: "--ignore ${lib.escapeShellArg u}") cfg.checks.ignoreUnits} \
          --report $out/report.txt --json $out/report.json
        n=$(sed -n 's/^# \([0-9]\+\) warnings$/\1/p' $out/report.txt)
        ${lib.optionalString (cfg.checks.domains == "error") ''
          if [ "$n" != 0 ]; then
            echo "selinux: $n service(s) would not run as the upstream policy intends (security.selinux.checks)" >&2
            exit 1
          fi
        ''}
      '';

  applyLabels = pkgs.writeShellScript "selinux-apply-labels" ''
    # usage: apply-labels <toplevel> [extra args]
    toplevel=$(${pkgs.coreutils}/bin/readlink -f "$1")
    shift
    args=(
      --manifest ${labels}/manifest.tsv
      --default-context ${storeContext}
      --alias "$toplevel/init=${config.systemd.package}/lib/systemd/systemd"
    )
    ${lib.optionalString cfg.store.canonicalLinks ''
      args+=(--register-links)
    ''}
    ${lib.optionalString twoTier ''
      args+=(--untrusted-context ${newPathContext} --trusted-paths ${labels}/trusted-paths)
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
    exec ${pkgs.python3}/bin/python3 ${../tools/apply-labels.py} "''${args[@]}" "$@"
  '';

  # The store is mounted read-only; work in a private mount namespace, like the
  # Nix daemon does.
  relabelStore = pkgs.writeShellScriptBin "selinux-relabel-store" ''
    # usage: selinux-relabel-store [toplevel [apply-labels options]]
    # Re-applies the label manifest of a system generation (default: the
    # running one) to the Nix store. Run by activation and after the store
    # optimiser; by hand after `nix-store --optimise` or `--repair-path`.
    toplevel=''${1:-/run/current-system}
    [ $# -eq 0 ] || shift
    exec ${pkgs.util-linux}/bin/unshare --mount ${pkgs.runtimeShell} -c \
      '${pkgs.util-linux}/bin/mount -o remount,rw /nix/store && exec "$0/selinux/apply-labels" "$0" "$@"' \
      "$toplevel" "$@"
  '';

  # Directories NixOS activation creates for users.
  homeDirs = lib.unique (
    [ "/root" ]
    ++ lib.mapAttrsToList (_: u: u.home) (lib.filterAttrs (_: u: u.createHome) config.users.users)
  );

  setfiles = "${pkgs.policycoreutils}/bin/setfiles";
  fileContexts = "/etc/selinux/${cfg.type}/contexts/files/file_contexts";

  pamPackage = config.security.pam.package;
in
{
  # Each service derives its own relabelling from its own setup script (a
  # definition over all of systemd.services would depend on itself).
  options.systemd.services = mkOption {
    type = types.attrsOf (
      types.submodule (
        { config, ... }:
        let
          paths = setupPaths config.preStart;
        in
        {
          config.serviceConfig.ExecStartPre = lib.mkIf (cfg.enable && cfg.relabelAfterSetup && paths != [ ]) (
            lib.mkAfter [ "+${relabelSetup} ${lib.escapeShellArgs paths}" ]
          );
        }
      )
    );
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
      description = "SELinux mode written to /etc/selinux/config.";
    };

    type = mkOption {
      type = types.str;
      default = "targeted";
      description = "SELINUXTYPE: name of the policy below /etc/selinux.";
    };

    policy = {
      flavor = mkOption {
        type = types.enum [
          "fedora"
          "refpolicy"
        ];
        default = "fedora";
        description = "Which upstream policy to build.";
      };
      nnpTransitions = mkOption {
        type = types.enum [
          "init"
          "all"
        ];
        default = "all";
        description = ''
          Which domain transitions may happen under NoNewPrivileges.

          `init`: only those made by the service manager when it starts a unit
          (what the Reference Policy does). A helper started by a unit that sets
          `NoNewPrivileges=` then silently stays in the daemon's domain.

          `all`: every transition the policy allows at all. NoNewPrivileges is
          inherited by everything below a unit, and NixOS sets it on many units
          the upstream policy never saw it on, so this is what makes the
          upstream domain structure apply unchanged. The cost: a process that
          sets NNP and a seccomp filter on itself can still enter another
          SELinux domain by executing that domain's entrypoint (setuid bits and
          file capabilities stay ignored under NNP).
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
        description = "Policy source (refpolicy macro language) appended to the NixOS add-on module.";
      };
      extraFileContexts = mkOption {
        type = types.lines;
        default = "";
        description = "Extra file context specifications for the NixOS add-on module.";
      };
      extraModules = mkOption {
        type = types.listOf types.path;
        default = [ ];
        description = "Additional compiled policy modules (.cil or .pp) to link into the policy.";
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

    fileAliases = mkOption {
      type = types.attrsOf types.str;
      default = { };
      example = {
        "/etc/NetworkManager/dispatcher.d/03userscript0001" =
          "/etc/NetworkManager/dispatcher.d/20-chrony-onoffline";
      };
      description = ''
        Like {option}`security.selinux.pathAliases`, for single files that
        NixOS installs under another name than upstream does: only the label
        lookup is redirected, nothing is created.
      '';
    };

    pathAliases = mkOption {
      type = types.attrsOf types.str;
      default = { };
      example = {
        "/var/lib/postfix/queue" = "/var/spool/postfix";
      };
      description = ''
        Paths outside the store that NixOS uses in place of the path the
        upstream policy expects, written to `file_contexts.subs`. Content below
        the left-hand path is labelled as if it were below the right-hand one.
        This is how a NixOS service module says "my state directory is
        upstream's /var/spool/foo".
      '';
    };

    nixDaemonDomain = mkOption {
      type = types.bool;
      default = true;
      description = ''
        Run the Nix daemon in a domain of its own (`nix_daemon_t`) instead of
        the generic `unconfined_service_t`. It stays unconfined; the point is
        that the policy can then say who may connect to it, and confined login
        users (`user_u`, `staff_u`) may.
      '';
    };

    relabelBeforeStart = mkOption {
      type = types.attrsOf (types.listOf types.str);
      default = { };
      example = {
        postfix = [ "/var/lib/postfix" ];
      };
      description = ''
        Per systemd service: paths whose contexts are restored after the unit's
        other `ExecStartPre=` commands and before `ExecStart=`.

        On other distributions the package manager lays down a service's
        directories already labelled. NixOS creates them at run time from setup
        scripts with plain `mkdir`, so they inherit a generic type. This is the
        hook that puts them right; it goes together with
        {option}`security.selinux.pathAliases`.
      '';
    };

    relabelAfterSetup = mkOption {
      type = types.bool;
      default = true;
      description = ''
        Restore the contexts of the paths a service's NixOS setup script
        (`preStart`) names below /var, /run and /etc, after it ran and before
        `ExecStart=`: the generic form of
        {option}`security.selinux.relabelBeforeStart`. A path that already has
        the context the policy gives it is left alone; one that has not (just
        created by the script, which runs as the service manager) is relabelled
        with everything below it.
      '';
    };

    logins = mkOption {
      type = types.attrsOf types.str;
      default = { };
      example = {
        alice = "staff_u";
      };
      description = ''
        SELinux user for individual Linux users: what `semanage login -a -s`
        records on other distributions. Everyone else gets the policy's
        default, `unconfined_u` with the targeted policy.

        Such a user needs a static {option}`users.users.<name>.uid`: the
        per-user file contexts (`file_contexts.homedirs`) that go with a
        mapping name `/run/user/<uid>`, and they are generated when the policy
        is built.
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
        Statements of the form "this path in the store is that path on an FHS
        system", for content whose place in the store does not say what it is.
        The upstream file contexts are then looked up for the FHS path.

        Most store content needs no entry: `<pkg>/bin/x` is looked up as
        `/usr/bin/x`, `<pkg>/etc/y` as `/etc/y`, every {option}`environment.etc`
        source as its target and every generated unit as
        `/usr/lib/systemd/system/<unit>`.
      '';
    };

    store = {
      labeling = mkOption {
        type = types.enum [
          "uniform"
          "faithful"
        ];
        default = "uniform";
        description = ''
          How store content is labelled.

          `uniform`: directories, symlinks and plain data all get
          {option}`security.selinux.store.defaultType`; a regular file keeps the
          type upstream gives its FHS-equivalent path only when that type has a
          function (entrypoints, unit files, kernel modules). Safe with hard
          links (`nix-store --optimise`) and identical to what a new store path
          inherits from `/nix/store` the moment Nix creates it.

          `faithful`: every entry gets exactly what upstream gives the
          FHS-equivalent path (`bin_t`, `lib_t`, `usr_t`, `etc_t`, ...).
        '';
      };
      defaultType = mkOption {
        type = types.str;
        default = if cfg.store.labeling == "uniform" then "bin_t" else "usr_t";
        defaultText = ''"bin_t" for uniform, "usr_t" for faithful labelling'';
        description = "Type of store content that needs no specific label.";
      };
      extraFunctionalTypes = mkOption {
        type = types.listOf types.str;
        default = [ "modules_object_t" ];
        description = ''
          Types to keep under uniform labelling in addition to those the policy
          marks as entrypoints or unit files. Kernel modules are checked against
          their file's type when loaded.
        '';
      };
      trust = mkOption {
        type = types.enum [
          "everything"
          "system"
        ];
        default = "everything";
        description = ''
          Which store content counts as installed software, that is, carries
          {option}`security.selinux.store.defaultType`.

          `everything`: every store path. A new path is born correctly
          labelled and nothing has to be done when a system is activated,
          but what any user builds is then, to the policy, the same as a
          program the administrator installed: a confined daemon may execute
          it wherever it may execute programs from `/usr/bin`.

          `system`: only the closure of system generations that have been
          activated on this machine. Everything else, and every new path until
          a generation containing it is activated, has the type `nix_store_t`:
          readable by every domain, executable only by domains that are not
          confined with respect to files, by the service manager on an
          administrator's behalf and by login users. Activation then relabels
          the new paths of the closure.
        '';
      };
      canonicalLinks = mkOption {
        type = types.bool;
        default = true;
        description = ''
          Enter every specially labelled file (with
          {option}`security.selinux.store.trust` `= "system"`: every file of
          the system closure) into `/nix/store/.links` when it is labelled,
          the way `nix-store --optimise` would.

          The optimiser replaces identical files by hard links to whichever
          of them it met first. Any user can add a byte-identical copy of,
          say, a daemon's program to the store; without this the program can
          end up as a link to that copy and carry the copy's label, and the
          daemon then starts unconfined. With it the copy becomes a link to
          the program.
        '';
      };
      allowSuidMount = mkOption {
        type = types.bool;
        default = false;
        description = ''
          Drop `nosuid` from the store's mount options instead of allowing
          `nosuid_transition` in the policy.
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
        default = "warn";
        description = ''
          Predict at build time which SELinux domain every system service runs
          in, from its unit, the label manifest and the policy, and report
          services that would run unconfined although the upstream policy has a
          domain for a program they start (UNCONFINED), or that would be
          refused (DENIED). "warn" prints the warnings in the build log and
          keeps the report in `$toplevel/selinux/domains`; "error" fails the
          build.
        '';
      };
      ignoreUnits = mkOption {
        type = types.listOf types.str;
        default = [ ];
        example = [ "firewall.service" ];
        description = "Units whose warnings are known and accepted.";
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
      # In every system that has the module, SELinux on or off (in nixpkgs: in
      # every system). A machine that once ran with SELinux and is now booted
      # without it creates files without labels; mark it so that the next boot
      # with SELinux relabels everything. Fedora: selinux-autorelabel-mark.service.
      systemd.services.selinux-autorelabel-mark = {
        description = "Mark the need to relabel after a boot without SELinux";
        wantedBy = [ "sysinit.target" ];
        after = [ "local-fs.target" ];
        before = [ "sysinit.target" ];
        unitConfig = {
          DefaultDependencies = false;
          ConditionSecurity = "!selinux";
          ConditionPathExists = [
            "/var/lib/selinux/.relabelled"
            "!/.autorelabel"
          ];
        };
        serviceConfig = {
          Type = "oneshot";
          ExecStart = "${pkgs.coreutils}/bin/touch /.autorelabel";
        };
      };
    }
    (lib.mkIf cfg.enable (
      lib.mkMerge [
        {
          assertions = [
            {
              # Builders run unconfined and Nix keeps a security.selinux xattr on build
              # outputs; only the sandbox's seccomp filter stops a build from labelling
              # its own output with a privileged type (design 6).
              assertion = (config.nix.settings.filter-syscalls or true) != false;
              message = "security.selinux needs nix.settings.filter-syscalls (the default): without it a build can set SELinux labels on its own output.";
            }
            {
              assertion = twoTier -> isFedora && cfg.store.labeling == "uniform";
              message = "security.selinux.store.trust = \"system\" is only implemented for the Fedora policy with uniform labelling.";
            }
          ]
          ++ lib.mapAttrsToList (name: _: {
            assertion = (config.users.users ? ${name}) && config.users.users.${name}.uid != null;
            message = "security.selinux.logins.${name}: users.users.${name}.uid must be set (the user's file contexts name /run/user/<uid>).";
          }) userLogins;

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
          security.pam.package = lib.mkDefault (pkgs.linux-pam.override { withSelinux = true; });
          services.openssh.package = lib.mkDefault (pkgs.openssh.override { withSelinux = true; });

          boot.nixStoreMountOpts = lib.mkIf cfg.store.allowSuidMount (
            lib.mkForce [
              "x-initrd.mount"
              "ro"
              "nodev"
            ]
          );
        }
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
        {

          # Fedora runs /usr/libexec/libvirt-guests.sh as bin_t too: the script is
          # unconfined there and virsh inherits that. Same behaviour, not a loss.
          security.selinux.checks.ignoreUnits = lib.optional config.virtualisation.libvirtd.enable "libvirt-guests.service";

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
          # `nix-daemon` is a symlink to the multi-call program `nix`.
          ++ lib.optional nixDomain {
            path = "${config.nix.package.out}/bin/nix";
            fhs = "/usr/bin/nix-daemon";
          };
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
            (lib.mkIf config.security.auditd.enable ''
              # NixOS' auditd unit has systemd create /var/log/audit (LogsDirectory=).
              gen_require(`
              	type auditd_log_t;
              ')
              allow init_t auditd_log_t:dir { create getattr setattr };
            '')
            (lib.mkIf (config.networking.networkmanager.enable && config.networking.resolvconf.enable) (
              ''
                # NixOS has NetworkManager drive openresolv (Fedora: NetworkManager
                # writes resolv.conf itself), which takes a lock *directory* below
                # /run/resolvconf.
                gen_require(`
                	type NetworkManager_t, net_conf_t;
                ')
                allow NetworkManager_t net_conf_t:dir manage_dir_perms;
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
            (lib.mkIf config.services.colord.enable ''
              # nixpkgs builds colord with its SANE helper, which colord runs; it is
              # labelled like colord itself (upstream: /usr/lib/*/colord/colord-sane).
              gen_require(`
              	type colord_t, colord_exec_t;
              ')
              can_exec(colord_t, colord_exec_t)
            '')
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
            (lib.mapAttrs (_: paths: {
              serviceConfig.ExecStartPre = lib.mkAfter [
                "+${pkgs.policycoreutils}/bin/restorecon -R ${lib.escapeShellArgs paths}"
              ];
            }) cfg.relabelBeforeStart)
            # openresolv's first update of a boot copies the resolv.conf it did
            # not write to resolv.conf.bak; created by this unit, the copy gets
            # etc_runtime_t instead of the net_conf_t its name has (Fedora has no
            # openresolv). Seen on a real machine (results 28).
            (lib.mkIf config.networking.resolvconf.enable {
              resolvconf.serviceConfig.ExecStartPost = [
                "-+${pkgs.policycoreutils}/bin/restorecon /etc/resolv.conf /etc/resolv.conf.bak"
              ];
            })
            {

              # `nix-store --optimise` replaces files by hard links to one inode per
              # content, and which of several identical files provides that inode is
              # up to the order it meets them in. A specially labelled program can so
              # end up as a link to an identical copy that somebody put into the
              # store, with the copy's generic label. Put the labels back as soon as
              # it is done.
              nix-optimise.serviceConfig.ExecStartPost = [
                "${relabelStore}/bin/selinux-relabel-store /run/current-system ${lib.optionalString twoTier "--deep"}"
              ];
            }
          ];

        }
        {

          # The wrapper directory is a tmpfs that systemd mounts after the policy is
          # loaded; without a context its root is tmpfs_t and every wrapper created
          # in it inherits that. Label it before the wrappers are created. Not with
          # `rootcontext=` on the mount: a kernel without SELinux (selinux=0, or one
          # built without it) refuses that option, and then there are no wrappers,
          # no sudo and no PAM logins (seen on aarch64, results 28).
          systemd.services.suid-sgid-wrappers.preStart = lib.mkBefore ''
            ${pkgs.policycoreutils}/bin/restorecon /run/wrappers || true
          '';

          # openresolv keeps its state below /run/resolvconf; have it exist (and be
          # labelled by tmpfiles) before the first client creates it with a generic type.
          systemd.tmpfiles.rules =
            lib.optional config.networking.resolvconf.enable "d /run/resolvconf 0755 root root -"
            # avahi's unit has systemd create this (ConfigurationDirectory=), which
            # init_t may not do inside avahi_conf_t; tmpfiles may
            ++ lib.optional config.services.avahi.enable "d /etc/avahi/services 0755 root root -"
            # see the file context entry for this directory
            ++ [ "d /run/nixos/network 0755 root root -" ]
            # A relocated state directory should exist, labelled, before the service's
            # own setup script gets to `mkdir` it with an inherited generic type.
            # tmpfiles looks the label up (through the alias); "-" leaves mode and
            # owner of an existing directory alone.
            ++ map (path: "d ${path} - - - -") (lib.attrNames cfg.pathAliases);

          warnings =
            lib.optional (!cfg.store.canonicalLinks)
              "security.selinux.store.canonicalLinks is off: `nix-store --optimise` can replace a labelled file of the system by a hard link to an identical copy that any user may have added to the store, and the file then carries the copy's label until labels are next applied (boot, switch, selinux-relabel-store).";

          # With two tiers PID 1 does not execute store content that no activated
          # system contains, and `<new system>/bin/switch-to-configuration` is exactly
          # that. nixos-rebuild starts it with `systemd-run`; until it does so through
          # a launcher that is installed software (`systemd-run ... env <path>`),
          # have it run the program itself, as it did before it used systemd-run.
          environment.variables = lib.mkIf twoTier { NIXOS_REBUILD_NO_SYSTEMD_RUN = "1"; };

          environment.systemPackages = [
            relabelStore
            pkgs.policycoreutils
            pkgs.libselinux
            pkgs.checkpolicy
            pkgs.semodule-utils
            pkgs.setools
            # lsattr/chattr: the one-off relabel lifts the immutable flag of
            # /var/empty with them, from the system closure (they are not there by
            # default unless the root file system is ext*)
            pkgs.e2fsprogs
          ]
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
              SELINUXTYPE=${cfg.type}
            '';
            "selinux/${cfg.type}".source = policyRoot;
            "selinux/semanage.conf".source = policy.semanageConf;
          };

          system.systemBuilderCommands = ''
            mkdir -p $out/selinux
            ln -s ${labels} $out/selinux/labels
            ln -s ${applyLabels} $out/selinux/apply-labels
            ln -s ${policy} $out/selinux/policy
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
            {
              systemd-user = selinuxRules [
                "nottys"
                "open"
              ];
              login = selinuxRules [ "open" ];
              sshd = selinuxRules [
                "open"
                "env_params"
              ];
            };

          # Label the store before activation runs and long before the real root's
          # systemd loads the policy. Uses only programs from the closure being booted,
          # so every generation labels with its own manifest (rollback included) and the
          # initrd does not grow.
          boot.initrd.systemd.services.selinux-label = {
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
            before = [
              "initrd-nixos-activation.service"
              "shutdown.target"
            ];
            conflicts = [ "shutdown.target" ];
            wantedBy = [ "initrd-nixos-activation.service" ];
            serviceConfig = {
              Type = "oneshot";
              RemainAfterExit = true;
              StandardOutput = "journal+console";
            };
            script = ''
              export PATH=/bin
              closure="$(realpath /nixos-closure)"
              # A symlink with an absolute target: it only resolves inside the chroot,
              # so test for the link, not for what it points to.
              if ! [ -L "/sysroot$closure/selinux/apply-labels" ]; then
                echo "$closure has no SELinux labels - skipping"
                exit 0
              fi
              chroot /sysroot "$closure/selinux/apply-labels" "$closure"
            '';
          };

          # Everything outside the store. Runs after activation because activation
          # creates much of /etc and /var, and it does so before any policy is loaded,
          # so those files are born without a label. setfiles needs no loaded policy.
          boot.initrd.systemd.services.selinux-relabel = {
            description = "SELinux: label what activation created";
            unitConfig.DefaultDependencies = false;
            after = [ "initrd-nixos-activation.service" ];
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
            script = ''
              export PATH=/bin
              closure="$(realpath /nixos-closure)"
              [ -L "/sysroot$closure/selinux/apply-labels" ] || exit 0
              fc=$closure/selinux/policy/etc/selinux/${cfg.type}/contexts/files/file_contexts

              if [ ! -e /sysroot/var/lib/selinux/.relabelled ] || [ -e /sysroot/.autorelabel ]; then
                # First boot with SELinux, or explicitly requested: everything, like
                # other distributions' autorelabel.
                echo "relabelling all file systems (one-off)..."
                # The marker is created first, so that it gets labelled like
                # everything else, and renamed when the pass is through.
                mkdir -p /sysroot/var/lib/selinux
                : > /sysroot/var/lib/selinux/.relabelling
                # An installation that ran without SELinux has /var/empty marked
                # immutable (NixOS' tmpfiles rule), and an immutable inode refuses a
                # new label too. Lift the flag for the pass. (A fresh image never
                # ran tmpfiles, which is why only enabling SELinux later shows it.)
                immutable=()
                for p in /var/empty; do
                  # (only shell builtins and the system's own programs here)
                  attrs=$(chroot /sysroot ${pkgs.e2fsprogs}/bin/lsattr -d "$p" 2>/dev/null) || continue
                  case "''${attrs%% *}" in
                    *i*) chroot /sysroot ${pkgs.e2fsprogs}/bin/chattr -i "$p" && immutable+=("$p") ;;
                  esac
                done
                # setfiles does not descend into other file systems, so name every
                # mounted one that stores labels (a separate /nix, /home or /var,
                # a btrfs subvolume), as fixfiles does elsewhere. The store itself
                # belongs to the labeller.
                mounts=()
                while read -r -a f; do
                  mp=''${f[4]}
                  fs=
                  for ((i = 6; i < ''${#f[@]} - 1; i++)); do
                    if [ "''${f[i]}" = "-" ]; then fs=''${f[i+1]}; break; fi
                  done
                  case "$mp" in /sysroot | /sysroot/*) ;; *) continue ;; esac
                  case "$fs" in
                    ext2 | ext3 | ext4 | xfs | btrfs | f2fs | bcachefs | zfs | jfs) ;;
                    # A tmpfs root ("impermanence"): activation has just filled it,
                    # unlabelled, and the marker below does not survive the reboot,
                    # so this pass runs on every boot - as it must.
                    tmpfs) [ "$mp" = /sysroot ] || continue ;;
                    *) continue ;;
                  esac
                  rel=''${mp#/sysroot}
                  rel=''${rel:-/}
                  case "$rel" in /nix/store | /nix/store/*) continue ;; esac
                  case " ''${mounts[*]} " in *" $rel "*) ;; *) mounts+=("$rel") ;; esac
                done < /proc/self/mountinfo
                echo "file systems: ''${mounts[*]:-/}"
                relabel_ok=1
                chroot /sysroot ${setfiles} -F -q \
                  -e /nix/store -e /proc -e /sys -e /dev -e /run \
                  "$fc" "''${mounts[@]:-/}" || relabel_ok=0
                for p in "''${immutable[@]}"; do
                  chroot /sysroot ${pkgs.e2fsprogs}/bin/chattr +i "$p" || true
                done
                if [ "$relabel_ok" = 1 ]; then
                  mv /sysroot/var/lib/selinux/.relabelling /sysroot/var/lib/selinux/.relabelled
                  rm -f /sysroot/.autorelabel
                else
                  # Not marked done: the next boot tries again. The boot goes on;
                  # what setfiles could not label shows up as denials.
                  echo "SELinux: the one-off relabel failed; it will run again on the next boot" >&2
                fi
              else
                # Every boot: what activation (re)writes. It does so here, in the
                # initrd, so whatever it creates has no label at all. /bin/sh and
                # /usr/bin/env are replaced on every boot.
                chroot /sysroot ${setfiles} -F -q "$fc" /etc /var/lib/nixos /bin /usr/bin || true
                # Home directories it has just created (a user added in this
                # generation): the directory has no label yet, so it is new and empty.
                for home in ${lib.escapeShellArgs homeDirs}; do
                  [ -d "/sysroot$home" ] || continue
                  chroot /sysroot ${pkgs.attr}/bin/getfattr -h -n security.selinux "$home" >/dev/null 2>&1 \
                    || chroot /sysroot ${setfiles} -F -q "$fc" "$home" || true
                done
              fi

              # systemd relabels /run right after it has loaded the policy, but it does
              # not cross mount points, and activation mounts tmpfs instances below /run
              # (setuid wrappers, keys). Name them, so systemd does those as well.
              mkdir -p /run/systemd/relabel-extra.d
              while read -r _ target fstype _; do
                case "$target" in
                  # A tmpfs root: the labels setfiles wrote above do not survive the
                  # policy load (on tmpfs the kernel gives every inode that existed
                  # before it tmpfs_t; verified on a real machine). systemd relabels
                  # it right after loading the policy, before any service runs, and
                  # does not descend into /nix or other mounts.
                  /sysroot) [ "$fstype" = tmpfs ] && echo / ;;
                  /sysroot/run/?*) echo "''${target#/sysroot}" ;;
                  /run/systemd/*) ;;
                  /run/?*) echo "$target" ;;
                esac
              done < /proc/mounts | sort -u > /run/systemd/relabel-extra.d/nixos.relabel
            '';
          };

          system.activationScripts.selinux = {
            # After everything that writes to /etc.
            deps = [
              "etc"
              "users"
              "groups"
              "specialfs"
            ];
            text = ''
              if [ -e /sys/fs/selinux/enforce ]; then
                # Live switch. Load the new policy first so that its types are known,
                # then fix up what activation wrote and label the new closure. The
                # store is mounted read-only here, so work in a private mount
                # namespace like the Nix daemon does.
                ${pkgs.policycoreutils}/bin/load_policy || echo "SELinux: loading the new policy failed" >&2
                # A reload keeps the running boolean values; make them what this
                # generation declares.
                ${pkgs.policycoreutils}/bin/setsebool $(< $systemConfig/selinux/policy/booleans) || echo "SELinux: setting the booleans failed" >&2
                ${setfiles} -F -q ${fileContexts} /etc /bin /usr/bin || echo "SELinux: relabelling /etc failed" >&2
                # a home directory activation has just created (not its contents)
                ${pkgs.policycoreutils}/bin/restorecon -F ${lib.escapeShellArgs homeDirs} 2>/dev/null || true
                ${relabelStore}/bin/selinux-relabel-store "$systemConfig" ${lib.optionalString twoTier "--deep"} || echo "SELinux: labelling the new closure failed; run selinux-relabel-store" >&2
                # The mode this generation declares, once its labels are in place
                # (at boot the kernel reads it from /etc/selinux/config).
                echo ${
                  if cfg.mode == "enforcing" then "1" else "0"
                } > /sys/fs/selinux/enforce || echo "SELinux: setting the mode failed" >&2
              fi
            '';
          };
        }
        {
          # Configured, but not active: a kernel without SELinux (one built
          # without it, as arm64's defconfig, or a custom one) or selinux=0. The
          # system then runs entirely without SELinux and nothing else says so.
          # Fail a unit (the system shows as degraded) and tell every login.
          systemd.services.selinux-inactive = {
            description = "Report that SELinux is configured but not active";
            wantedBy = [ "multi-user.target" ];
            unitConfig.ConditionSecurity = "!selinux";
            serviceConfig = {
              Type = "oneshot";
              ExecStart = pkgs.writeShellScript "selinux-inactive" ''
                echo "<2>SELinux is enabled in the configuration, but the kernel runs without it (built without SELinux, or booted with selinux=0)"
                exit 1
              '';
            };
          };
          environment.extraInit = ''
            if [ ! -e /sys/fs/selinux/enforce ]; then
              echo "WARNING: SELinux is configured but not active; see: systemctl status selinux-inactive" >&2
            elif [ "$(cat /sys/fs/selinux/enforce)" != ${if cfg.mode == "enforcing" then "1" else "0"} ]; then
              echo "Note: SELinux runs $( [ "$(cat /sys/fs/selinux/enforce)" = 1 ] && echo enforcing || echo permissive ), the configuration says ${cfg.mode}" >&2
            fi
          '';
        }
      ]
    ))
  ];
}
