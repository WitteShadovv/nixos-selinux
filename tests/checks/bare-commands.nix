# The module's shell code where the PATH is short: its activation
# snippets (NixOS's activation PATH has no sed: once a bare sed there
# failed every switch), the scripts of its units in the initrd (/bin
# there is the initrd's) and after it (the unit's PATH), and every
# script these name by store path. Each command must be a builtin, a
# function, a store path or on that PATH (tests/bare-commands.py).
# Checked: the minimal system, and with checks.domains = "warn".
{
  lib,
  pkgs,
  system,
  minimal,
}:
let
  # what one definition sets, without mkIf, mkMerge, mkBefore, mkForce
  values =
    v:
    let
      t = v._type or "";
    in
    if t == "if" then
      lib.optionals v.condition (values v.content)
    else if t == "merge" then
      lib.concatMap values v.contents
    else if t == "order" || t == "override" then
      values v.content
    else
      [ v ];
  strings = v: lib.concatMap (x: map toString (lib.toList x)) (values v);
  # this module's definitions of an option, from every file in modules/.
  # (None at all means that they moved and this check reads nothing.)
  ours =
    opt:
    let
      defs = lib.filter (
        d: lib.hasPrefix "${toString ../../modules}/" d.file
      ) opt.definitionsWithLocations;
    in
    assert lib.assertMsg (
      defs != [ ]
    ) "bare-commands: no file in modules/ sets ${lib.showOption opt.loc}";
    lib.concatMap (d: values d.value) defs;
  contexts =
    sys:
    let
      inherit (sys) config options;
      initrd = config.boot.initrd.systemd;
      units =
        where: opt: pathOf: dirs:
        let
          defs = ours opt;
          names = lib.unique (lib.concatMap lib.attrNames defs);
          unit =
            name:
            let
              svc = lib.concatMap (d: lib.optionals (d ? ${name}) (values d.${name})) defs;
              sc = lib.concatMap (s: values (s.serviceConfig or { })) svc;
            in
            {
              where = "${where} ${name}";
              path = pathOf name;
              inherit dirs;
              scripts = lib.concatMap (
                s:
                lib.concatMap (a: strings (s.${a} or [ ])) [
                  "script"
                  "preStart"
                  "postStart"
                  "reload"
                  "preStop"
                  "postStop"
                ]
              ) svc;
              refs = lib.concatMap (
                s: lib.concatMap strings (lib.attrValues (lib.filterAttrs (k: _: lib.hasPrefix "Exec" k) s))
              ) sc;
            };
        in
        map unit names;
    in
    map (name: {
      where = "activation snippet ${name}";
      activation = config.system.activationScripts.script;
      scripts = [ config.system.activationScripts.${name}.text ];
    }) (lib.unique (lib.concatMap lib.attrNames (ours options.system.activationScripts)))
    ++
      units "initrd unit" options.boot.initrd.systemd.services
        (name: initrd.services.${name}.environment.PATH or "/bin:/sbin")
        # nixpkgs after 2026-12-13 merges /usr in the initrd: /bin
        # and /sbin are links to usr/bin, and only /usr/bin is in
        # contents
        {
          "/bin" = (initrd.contents."/bin" or initrd.contents."/usr/bin").source;
          "/sbin" = (initrd.contents."/sbin" or initrd.contents."/usr/bin").source;
        }
    ++ units "unit" options.systemd.services (
      name: config.systemd.services.${name}.environment.PATH
    ) { };
  # A larger system: the options and services whose snippets and
  # units only exist when enabled (two-tier store, the relabel after
  # a setup script, a staff_u login, services with rules of their
  # own), and one with an immutable /etc overlay and userborn.
  larger = (minimal system).extendModules {
    modules = [
      {
        security.selinux = {
          mode = "enforcing";
          logins.alice = "staff_u";
        };
        users.users.alice = {
          isNormalUser = true;
          uid = 1000;
          extraGroups = [ "wheel" ];
        };
        services = {
          nginx.enable = true;
          postfix.enable = true;
          printing.enable = true;
          usbguard.enable = true;
          nscd.enableNsncd = true;
          haproxy = {
            enable = true;
            config = "";
          };
          colord.enable = true;
          openssh.enable = true;
          postgresql.enable = true;
          resolved.enable = false;
        };
        networking.networkmanager.enable = true;
        networking.resolvconf.enable = true;
        security.auditd.enable = true;
        virtualisation.docker.enable = true;
        virtualisation.libvirtd.enable = true;
      }
    ];
  };
  etcOverlay = (minimal system).extendModules {
    modules = [
      {
        system.etc.overlay = {
          enable = true;
          mutable = false;
        };
        services.userborn.enable = true;
        boot.initrd.systemd.enable = true;
      }
    ];
  };
  spec = pkgs.writeText "bare-commands.json" (
    builtins.toJSON (
      contexts (minimal system)
      ++ contexts (
        (minimal system).extendModules {
          modules = [ { security.selinux.checks.domains = "warn"; } ];
        }
      )
      ++ contexts larger
      ++ contexts etcOverlay
    )
  );
in
pkgs.runCommand "selinux-bare-commands"
  {
    nativeBuildInputs = [ pkgs.python3 ];
    passthru = { inherit spec; };
  }
  ''
    ${pkgs.bashInteractive}/bin/bash -c 'compgen -b; compgen -k' > builtins
    python3 -I ${../bare-commands.py} ${spec} builtins ${pkgs.shfmt}/bin/shfmt
    touch $out
  ''
