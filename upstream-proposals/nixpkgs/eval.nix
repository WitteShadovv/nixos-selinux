# The drafts' evaluation (check.nix): nixpkgs at the pin, patched = a copy of
# the directories the drafts change, with all of them applied.
{
  nixpkgs,
  patched,
  system,
}:
let
  pkgs = import nixpkgs { inherit system; };
  inherit (pkgs) lib;
  check = msg: cond: lib.assertMsg cond "upstream-proposals/nixpkgs: ${msg}";
  hasLibselinux = drv: lib.any (d: (d.pname or "") == "libselinux") drv.buildInputs;

  dbus = pkgs.callPackage (patched + "/pkgs/by-name/db/dbus/package.nix") { };
  dbusOn = dbus.override { withSelinux = true; };
  sudo = pkgs.callPackage (patched + "/pkgs/by-name/su/sudo/package.nix") { };
  sudoOn = sudo.override { withSelinux = true; };
  # an option of the common kernel config, set and not optional
  kernelSet =
    arch: name:
    let
      c =
        (import (patched + "/pkgs/os-specific/linux/kernel/common-config.nix") {
          inherit lib;
          inherit (import nixpkgs { system = arch; }) stdenv;
          inherit (pkgs.linux) version;
          rustAvailable = true;
        }).${name} or { };
    in
    (c.tristate or null) == "y" && !(c.optional or false);
in
lib.all lib.id [
  (check "dbus: the default changed" (dbus.drvPath == pkgs.dbus.drvPath))
  (check "dbus: no -Dselinux=enabled" (lib.elem "-Dselinux=enabled" dbusOn.mesonFlags))
  (check "dbus: no libselinux" (hasLibselinux dbusOn))
  (check "sudo: the default changed" (sudo.drvPath == pkgs.sudo.drvPath))
  (check "sudo: no --with-selinux" (lib.elem "--with-selinux" sudoOn.configureFlags))
  (check "sudo: no libselinux" (hasLibselinux sudoOn))
  (check "kernel: SECURITY_SELINUX on x86_64" (kernelSet "x86_64-linux" "SECURITY_SELINUX"))
  (check "kernel: SECURITY_SELINUX on aarch64" (kernelSet "aarch64-linux" "SECURITY_SELINUX"))
  (check "kernel: AUDIT on aarch64" (kernelSet "aarch64-linux" "AUDIT"))
]
