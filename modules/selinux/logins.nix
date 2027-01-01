# The logins: which SELinux user each one gets, who of them administers the
# machine, whether the mappings lock the last one out, and what nix.conf lets
# them do. This file only reads the configuration. What follows from it (rules,
# assertions, warnings) is in ../selinux.nix.
{
  lib,
  config,
  cfg, # config.security.selinux
}:
let
  # Who gets the administrators' notices at login: root, wheel, and the users
  # and groups the rules of sudo, sudo-rs and doas name. A rule that names a
  # user or group by number, or one in sudo's extraConfig text, is not seen.
  adminRules =
    lib.optionals config.security.sudo.enable config.security.sudo.extraRules
    ++ lib.optionals (config.security.sudo-rs.enable or false) config.security.sudo-rs.extraRules
    ++ lib.optionals config.security.doas.enable config.security.doas.extraRules;
  adminNames =
    attr: lib.unique (lib.filter lib.isString (lib.concatMap (rule: rule.${attr} or [ ]) adminRules));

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
  # staff_u logins that become root without a password, outside SELinux's limits
  freeRun0 = lib.optionals (!(config.security.run0.wheelNeedsPassword or true)) (
    lib.attrNames (
      lib.filterAttrs (
        n: u: (u.enable or true) && seuserOf n u == "staff_u" && inGroups [ "wheel" ] n u
      ) config.users.users
    )
  );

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
in
{
  inherit
    adminNames
    userLogins
    loginGroupNames
    membersOf
    groupLoginMembers
    staffLogins
    seuserOf
    confinedLogins
    loginGroupConflicts
    loginGroupShadows
    describeClashes
    sudoRoleConfig
    lockedOutAdmins
    fullAdmins
    lockout
    lockoutMessage
    freeRun0
    admits
    nixConfWords
    nixConfBool
    ;
}
