# Evaluation only, as optionMatrix: each file in examples/ on a
# minimal system, the template's selinux.nix, the list of modules
# its flake.nix gives nixosSystem (nix flake init -t), and the demo VM's
# launcher (nix run .#demo-vm) with the VM in it. (Part of
# checks.assertions.)
{
  lib,
  pkgs,
  system,
  module,
  demoVm,
  welcomeText,
}:
let
  base = lib.nixosSystem {
    modules = [
      module
      {
        nixpkgs.hostPlatform = system;
        boot.loader.grub.enable = false;
        fileSystems."/" = lib.mkDefault {
          device = "/dev/vda";
          fsType = "ext4";
        };
        system.stateVersion = lib.trivial.release;
      }
    ];
  };
  drvPath = c: builtins.unsafeDiscardStringContext c.config.system.build.toplevel.drvPath;
  # (a real machine starts permissive: a wrong label can lock its user out)
  example =
    file:
    let
      c = base.extendModules { modules = [ file ]; };
    in
    assert lib.assertMsg (
      c.config.security.selinux.mode == "permissive"
    ) "${toString file}: does not start with mode = \"permissive\"";
    drvPath c;
  template = import ../../../templates/default/flake.nix;
  # the template's flake, with a nixosSystem that returns its modules
  templateModules =
    (template.outputs {
      nixpkgs.lib.nixosSystem = args: args.modules;
      nixos-selinux.nixosModules.default = "module";
    }).nixosConfigurations.myhost;
  # nix flake init renders the welcome text as Markdown, which
  # joins a command continued with a backslash into the prose
  welcomeLines = lib.splitString "\n" welcomeText;
in
assert
  templateModules == [
    ../../../templates/default/configuration.nix
    "module"
    ../../../templates/default/selinux.nix
  ];
assert lib.assertMsg (lib.all (l: !lib.hasSuffix "\\" l) welcomeLines)
  "templates.default.welcomeText: a line ends in a backslash; put the command on one line in a fenced block";
# flakes are off on a machine that starts with the template
assert lib.assertMsg (lib.all (
  l: lib.hasInfix "nix flake" l -> lib.hasInfix "--extra-experimental-features" l
) welcomeLines) "templates.default.welcomeText: nix flake without --extra-experimental-features";
assert lib.assertMsg (lib.hasInfix "nixos-selinux.url = \"${template.inputs.nixos-selinux.url}\"" (
  builtins.readFile ../../../README.md
)) "templates/default/flake.nix: not the version of nixos-selinux that the README names";
lib.concatLines (
  map (name: "${name} ${example ../../../examples/${name}.nix}") [
    "desktop-permissive"
    "server"
    "impermanence"
    "confined-admin"
  ]
  ++ [
    "template ${example ../../../templates/default/selinux.nix}"
    "demo-vm ${builtins.unsafeDiscardStringContext (demoVm pkgs).drvPath}"
  ]
)
