# One enforcing machine, booted once, for two things (build-and-soft-reboot.py):
# a real nixpkgs package built from source in nix_build_t, and a soft reboot
# (systemctl soft-reboot: a new user space on the running kernel).
{
  pkgs,
  module,
  # tests/lib.nix
  tests,
}:
let
  # Everything stdenv.mkDerivation passes to Nix for hello. The text names each
  # build input, so this one file brings them all into the image, and into the
  # sandbox. (Not the .drv: whatever holds one in its closure asks Nix for the
  # outputs of every derivation below it, down to the bootstrap tools.)
  helloAttrs = pkgs.writeText "hello-attrs.json" (builtins.toJSON pkgs.hello.drvAttrs);
in
pkgs.testers.runNixOSTest {
  name = "selinux-build-and-soft-reboot";
  globalTimeout = 7200;
  nodes.machine = {
    imports = [
      module
      ./test-system.nix
      ./lab-vm.nix
    ];
    security.selinux.mode = "enforcing";
    # hello again, plus a file that says which domain its builder ran in
    environment.etc."selinux-lab-hello.nix".text = ''
      let
        json = "${helloAttrs}";
        attrs = builtins.fromJSON (builtins.unsafeDiscardStringContext (builtins.readFile json));
      in
      derivation (attrs // {
        buildInputsOfHello = builtins.storePath json;
        postInstall = (attrs.postInstall or "") + "\ntr -d '\\0' < /proc/self/attr/current > $out/context\n";
      })
    '';
  };
  testScript =
    { nodes, ... }:
    ''
      ROOT_IMAGE = "${tests.mkRootImage nodes.machine.system.build.toplevel}"
      QEMU_IMG = "${pkgs.qemu_test}/bin/qemu-img"
      DISK_NAME = "${nodes.machine.virtualisation.diskImage}"
      EXTRA_DISKS: list[str] = []
      # what else tests/lab.py expects (tests/lib.nix: mkLabPart)
      PART = ""
      DESKTOP = ""
      NEW_PATH_TYPE = "${
        if nodes.machine.security.selinux.store.trust == "system" then "nix_store_t" else "bin_t"
      }"
      STORE_TYPE = "bin_t"
      KNOWN_DENIALS = "${../tools/known-denials.txt}"
      CONFINED_NIX = False
      ALICE_SEUSER = "unconfined_u"
      ALICE_KEY = ""
      ${tests.labHelpers}
      ${builtins.readFile ./build-and-soft-reboot.py}
    '';
}
