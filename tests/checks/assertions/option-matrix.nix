# Evaluation only: a nixpkgs change that makes an assertion (the
# fall-open checks above all) fire on a valid configuration fails here,
# not on a user's machine. drvPath evaluates the whole system and builds
# nothing. (Part of checks.assertions.) checks.policy-variants builds
# their policies.
{
  lib,
  system,
  minimal,
  optionVariants,
}:
let
  drvPath =
    modules:
    builtins.unsafeDiscardStringContext
      ((minimal system).extendModules { inherit modules; }).config.system.build.toplevel.drvPath;
in
lib.concatLines (lib.mapAttrsToList (name: modules: "${name} ${drvPath modules}") optionVariants)
