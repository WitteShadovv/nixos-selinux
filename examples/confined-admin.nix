# A confined administrator: alice logs in as the SELinux user staff_u. Her
# session runs in staff_t: on top of the file permissions, the policy decides
# what her programs may do. `sudo` moves her to sysadm_t, the administrator's
# domain, for the command it runs.
#
# Use: copy it next to your flake.nix (`git add` it in a git repository),
# add `./confined-admin.nix` to `modules`, next to
# `nixos-selinux.nixosModules.default`. Put in your own user's name and the
# uid it has now (`id -u`): NixOS does not change an existing user's
# uid (it only warns), and the file contexts would then name the wrong
# /run/user/<uid>.
#
# Before you enforce, keep a way in that is not confined: a root password
# (`sudo passwd root` now, unless users.mutableUsers = false), or a second
# wheel user that is not mapped here, and a console.
#
# This file is evaluated in CI. The same setup is booted there: the enforcing
# VM test (a staff_u login over ssh, sudo, the steps of `sudo nixos-rebuild
# switch`) and `desktop-staff` (GNOME as staff_u, with Nix allowed).
{
  security.selinux = {
    enable = true;
    # Permissive first. Delete this line once each denial `sudo selinux-why`
    # shows for her session is marked "known and harmless" or "never refused".
    # docs/install.md, section 5, has the checks for the rest of the system.
    mode = "permissive";
  };

  users.users.alice = {
    isNormalUser = true;
    # A mapped login needs a fixed uid: its file contexts name
    # /run/user/<uid>, and they are written when the policy is built.
    uid = 1000;
    extraGroups = [ "wheel" ];
  };

  security.selinux.logins.alice = "staff_u";
  # Or every member of a group:
  #   security.selinux.logins."%wheel" = "staff_u";
  # Everyone not mapped stays unconfined_u.

  # staff_u needs sudo (the NixOS default), not sudo-rs: only sudo, built
  # with SELinux (the module does that), changes the role to sysadm_r. The
  # build fails with sudo-rs.

  # What it costs:
  # - alice cannot use the Nix daemon as herself (nix build, nix shell,
  #   nix profile install): the daemon is not confined, and its builds may do
  #   more than her login may, so through them she could get around her
  #   confinement. She upgrades
  #   the system as root: `sudo nixos-rebuild switch`. That also rules out
  #   `nix develop`, direnv with Nix, and Home Manager (standalone or as a
  #   NixOS module: its activation goes through the daemon).
  #   `security.selinux.nixForConfinedLogins = true;` gives her Nix back, and
  #   with it a way around the confinement.
  # - Some programs need more than staff_t has. `sudo selinux-why` shows what
  #   was refused.

  # Check after logging in as alice:
  #   id -Z                 # staff_u:staff_r:staff_t:...
  #   sudo id -Z            # staff_u:sysadm_r:sysadm_t:...
}
