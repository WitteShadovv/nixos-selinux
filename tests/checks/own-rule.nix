# The example in docs/recipes.md, "A rule of your own", as it stands there.
{ lib }:
let
  after = mark: text: lib.concatStringsSep mark (lib.tail (lib.splitString mark text));
  section = after "\n## A rule of your own\n" (builtins.readFile ../../docs/recipes.md);
  example = lib.head (lib.splitString "```" (after "```nix\n" section));
in
assert lib.hasInfix "policy.extraRules" example;
import (builtins.toFile "own-rule.nix" "{ ${example} }")
