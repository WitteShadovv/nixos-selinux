# Each nixpkgs draft applies on its own to the pinned nixpkgs (flake.lock),
# and the package it changes evaluates with the new flag on and does what the
# draft says; with the flag off nothing is rebuilt (same derivation as the pin).
# Apply and evaluate only, no package build: the module builds dbus and sudo
# with the same settings in minimal-system already, and a kernel build is too
# heavy for CI. Reading the patched tree is import-from-derivation.
{ pkgs, nixpkgs }:
let
  inherit (pkgs) lib;
  inherit (pkgs.stdenv.hostPlatform) system;
  patched =
    patch:
    import (pkgs.applyPatches {
      name = "nixpkgs-${lib.removeSuffix ".patch" (baseNameOf patch)}";
      src = nixpkgs;
      patches = [ patch ];
    }) { inherit system; };
  check = msg: cond: lib.assertMsg cond "upstream-proposals/nixpkgs: ${msg}";
  hasLibselinux = drv: lib.any (d: (d.pname or "") == "libselinux") drv.buildInputs;

  inherit (patched ./01-dbus-selinux.patch) dbus;
  dbusOn = dbus.override { withSelinux = true; };
  inherit (patched ./02-sudo-selinux.patch) sudo;
  sudoOn = sudo.override { withSelinux = true; };
  kernel = (patched ./03-kernel-security-selinux.patch).linux;
  kernelSet =
    name:
    let
      c = kernel.configfile.structuredConfig.${name} or { };
    in
    (c.tristate or null) == "y" && !(c.optional or false);

  results = [
    (check "dbus: default changed" (dbus.drvPath == pkgs.dbus.drvPath))
    (check "dbus: no -Dselinux=enabled" (lib.elem "-Dselinux=enabled" dbusOn.mesonFlags))
    (check "dbus: no libselinux" (hasLibselinux dbusOn))
    (check "sudo: default changed" (sudo.drvPath == pkgs.sudo.drvPath))
    (check "sudo: no --with-selinux" (lib.elem "--with-selinux" sudoOn.configureFlags))
    (check "sudo: no libselinux" (hasLibselinux sudoOn))
    (check "kernel: SECURITY_SELINUX not set" (kernelSet "SECURITY_SELINUX"))
    (check "kernel: AUDIT not set" (kernelSet "AUDIT"))
  ];
in
assert lib.all lib.id results;
pkgs.runCommand "upstream-drafts" { } ''
  echo ${
    builtins.unsafeDiscardStringContext (toString [
      dbusOn.drvPath
      sudoOn.drvPath
      kernel.configfile.drvPath
    ])
  } > $out
''
