# The minimal system with each option away from its default, one at a
# time.
{ pkgs, ownRule }:
{
  own-rule = [ ownRule ];
  mode-permissive = [ { security.selinux.mode = "permissive"; } ];
  no-selinux-coreutils = [ { security.selinux.selinuxCoreutils = false; } ];
  nnp-init = [ { security.selinux.policy.nnpTransitions = "init"; } ];
  nnp-all = [ { security.selinux.policy.nnpTransitions = "all"; } ];
  disable-dontaudit = [ { security.selinux.policy.disableDontaudit = true; } ];
  no-nix-daemon-domain = [ { security.selinux.nixDaemonDomain = false; } ];
  no-nix-build-domain = [ { security.selinux.nixBuildDomain = false; } ];
  no-nix = [ { nix.enable = false; } ];
  lix = [ { nix.package = pkgs.lix; } ];
  no-relabel-after-setup = [ { security.selinux.relabelAfterSetup = false; } ];
  nix-for-confined-logins = [ { security.selinux.nixForConfinedLogins = true; } ];
  trust-everything = [ { security.selinux.store.trust = "everything"; } ];
  no-canonical-links = [ { security.selinux.store.canonicalLinks = false; } ];
  read-only-image = [ { security.selinux.store.readOnlyImage = true; } ];
  domains-warn = [ { security.selinux.checks.domains = "warn"; } ];
  domains-off = [ { security.selinux.checks.domains = "off"; } ];
}
