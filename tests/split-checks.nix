# The checks, with the policy of each option variant as a check of its own.
# Together in one process the variants need several GB (flake-check.sh and
# same-result.sh evaluate the checks in shares).
checks:
let
  variants = checks.policy-variants.entries;
in
if checks ? policy-variants then
  removeAttrs checks [ "policy-variants" ]
  // builtins.listToAttrs (
    map (name: {
      name = "policy-variants-${name}";
      value = variants.${name};
    }) (builtins.attrNames variants)
  )
else
  checks
