# The policy of each option variant, built. That compiles its rules and
# checks its file contexts, which an evaluation can't. In 0.2.0 the
# policy did not build with Lix: a type was defined for confined builds
# only, and a file context needed it always.
{
  lib,
  pkgs,
  system,
  minimal,
  optionVariants,
}:
pkgs.linkFarm "selinux-policy-variants" (
  lib.mapAttrs (
    _: modules:
    ((minimal system).extendModules { inherit modules; }).config.security.selinux.policy.package
  ) optionVariants
)
