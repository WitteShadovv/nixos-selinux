# The units this module adds or adds to.
{ lib, evaluate }:
let
  plain = evaluate { };
in
# What the module adds to a unit of nixpkgs is not there without that
# unit: alone it would be a unit without ExecStart=, which systemd
# refuses.
assert
  let
    unit =
      name: system:
      let
        inherit (system.config.systemd) units;
      in
      units."${name}.service".text or null;
    has = infix: text: text != null && lib.hasInfix infix text;
    optimise = unit "nix-optimise" plain;
    # these units are not there with the module `extra`
    absent =
      extra: names:
      let
        system = evaluate extra;
      in
      lib.all (name: unit name system == null) names;
  in
  has "\nExecStart=" optimise
  && has "/bin/selinux-relabel-store /run/current-system" optimise
  && has "SELinuxContext=system_u:system_r:nix_daemon_t:s0" (unit "nix-daemon" plain)
  && absent { nix.enable = false; } [
    "nix-optimise"
    "nix-daemon"
  ]
  && absent { nix.daemon.enable = false; } [ "nix-daemon" ]
  && has "suid-sgid-wrappers-pre-start" (unit "suid-sgid-wrappers" plain)
  && absent { security.enableWrappers = false; } [ "suid-sgid-wrappers" ];
# The late relabel labels a /home made anew before systemd-tmpfiles
# gives /home itself its label (Q /home), which would make it look
# labelled.
assert lib.elem "systemd-tmpfiles-setup.service"
  plain.config.systemd.services.selinux-relabel-mounts.before;
# The initrd names what systemd must relabel (a tmpfs root, /run's
# mounts) before it starts what can fail or run out of memory, and
# a setfiles killed for its memory fails its own walk, not the unit.
assert
  let
    inherit (plain.config) boot systemd;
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
    unit = plain.config.systemd.services.selinux-autorelabel-mark;
  in
  !(lib.hasInfix "/.autorelabel" unit.script)
  && unit.unitConfig.ConditionPathExists == "/var/lib/selinux/.relabelled";
# The boot is on record before the journal on disk has it: one that
# ends while it waits for another disk (after local-fs.target) would
# look like one without SELinux.
assert
  let
    unit = plain.config.systemd.services.selinux-record-boot;
  in
  lib.elem "systemd-journal-flush.service" unit.before
  && !(lib.elem "local-fs.target" unit.after)
  && unit.unitConfig.RequiresMountsFor == "/var/lib/selinux"
  && lib.hasInfix "sync" unit.script;
true
