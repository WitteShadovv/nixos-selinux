# A desktop, permissive first: SELinux logs what it would deny and blocks
# nothing. Use the machine for some days, read `sudo selinux-why`, then
# remove the `mode` line to enforce.
#
# Use: copy it next to your flake.nix (`git add` it in a git repository) and
# add `./desktop-permissive.nix` to `modules`, next to
# `nixos-selinux.nixosModules.default`. It is what the template's selinux.nix
# sets, without the binary cache: use one of the two. Keep the desktop you
# have; SELinux needs nothing from it.
#
# This file is evaluated in CI. The same desktops are booted enforcing in
# CI's VM tests (x86_64): GNOME (GDM), KDE Plasma 6 (SDDM) and Xfce
# (LightDM). On bare metal: one desktop so far. Other desktops: untested.
{
  security.selinux = {
    enable = true;

    # Permissive: nothing is refused, so nothing breaks while you look.
    # The cost: nothing is protected either. Denials go to the audit log
    # (auditd is switched on with SELinux) and `sudo selinux-why` explains
    # them. When it shows only denials marked "known and harmless", delete
    # this line (the default is "enforcing"), `sudo nixos-rebuild boot` and
    # reboot: if something breaks, the previous generation in the boot menu
    # is permissive again. For other denials selinux-why prints what would
    # allow each; when unsure, stay permissive and open an issue with
    # `sudo selinux-why --report`.
    mode = "permissive";
  };

  # No desktop yet? The one tested most in CI (already have one: leave these out,
  # two display managers do not go together):
  #   services.displayManager.gdm.enable = true;
  #   services.desktopManager.gnome.enable = true;

  # Your login is not confined: everyone maps to unconfined_u, as on Fedora.
  # Daemons (sshd, NetworkManager, CUPS, ...) run in their Fedora domains.
  # Desktop applications are not sandboxed one by one; Fedora does not do
  # that either. For a confined login see confined-admin.nix.

  # The first boot labels every file once, before the login screen: seconds
  # to minutes, longer with a big /home or a hard disk. Do not power off
  # during it.
}
