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
  # The minimal system with the module `extra`. Evaluating one takes a second
  # or more. To ask it several questions, give it a name. It stays in memory
  # as long as the name, so that belongs in the let of the assertion.
  evaluate = extra: (minimal system).extendModules { modules = [ extra ]; };
  # The questions. `about` is a module, for one question about it, or a
  # system that evaluate made.
  configOf = about: (if lib.isType "configuration" about then about else evaluate about).config;
  # it does not build
  fails = about: !(builtins.tryEval (configOf about).system.build.toplevel.drvPath).success;
  # the assertion whose message has `infix` fails
  trips =
    infix: about: lib.any (a: !a.assertion && lib.hasInfix infix a.message) (configOf about).assertions;
  # a warning whose text has `infix`
  warns = infix: about: lib.any (lib.hasInfix infix) (configOf about).warnings;
in
assert import ./fall-open.nix {
  inherit
    lib
    pkgs
    evaluate
    trips
    warns
    ;
};
assert import ./administrators.nix {
  inherit
    lib
    pkgs
    evaluate
    trips
    warns
    ;
};
assert import ./logins.nix {
  inherit
    lib
    evaluate
    trips
    warns
    ;
};
assert import ./nix.nix {
  inherit
    lib
    pkgs
    system
    evaluate
    trips
    ;
};
assert import ./options.nix {
  inherit
    lib
    evaluate
    fails
    trips
    ;
};
assert import ./units.nix { inherit lib evaluate; };
assert import ./containers.nix { inherit lib pkgs evaluate; };
pkgs.runCommand "selinux-assertions" { inherit optionMatrix examples; } ''
  echo "$optionMatrix"
  echo "$examples"
  touch $out
''
