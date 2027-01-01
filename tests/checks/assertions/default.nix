# Assertions that must stop an evaluation: SELinux next to AppArmor
# (only one of them would run), and an option that is gone.
# And none fires on a valid configuration (optionMatrix).
# One file per topic: each is true, or stops the evaluation at the assertion
# that does not hold.
{
  lib,
  pkgs,
  system,
  minimal,
  module,
  demoVm,
  optionVariants,
  welcomeText,
}:
let
  optionMatrix = import ./option-matrix.nix {
    inherit
      lib
      system
      minimal
      optionVariants
      ;
  };
  examples = import ./examples.nix {
    inherit
      lib
      pkgs
      system
      module
      demoVm
      welcomeText
      ;
  };
  fails =
    extra:
    !(builtins.tryEval
      ((minimal system).extendModules { modules = [ extra ]; }).config.system.build.toplevel.drvPath
    ).success;
  # the assertion whose message has `infix` fails
  trips =
    infix: extra:
    lib.any (a: !a.assertion && lib.hasInfix infix a.message)
      ((minimal system).extendModules { modules = [ extra ]; }).config.assertions;
  # a warning whose text has `infix`
  warns =
    infix: extra:
    lib.any (lib.hasInfix infix)
      ((minimal system).extendModules { modules = [ extra ]; }).config.warnings;
in
assert import ./fall-open.nix {
  inherit
    lib
    pkgs
    trips
    warns
    ;
};
assert import ./administrators.nix {
  inherit
    lib
    pkgs
    system
    minimal
    trips
    warns
    ;
};
assert import ./logins.nix {
  inherit
    lib
    system
    minimal
    trips
    warns
    ;
};
assert import ./nix.nix {
  inherit
    lib
    pkgs
    system
    minimal
    trips
    ;
};
assert import ./options.nix {
  inherit
    lib
    system
    minimal
    fails
    trips
    ;
};
assert import ./units.nix { inherit lib system minimal; };
assert import ./containers.nix {
  inherit
    lib
    pkgs
    system
    minimal
    ;
};
pkgs.runCommand "selinux-assertions" { inherit optionMatrix examples; } ''
  echo "$optionMatrix"
  echo "$examples"
  touch $out
''
