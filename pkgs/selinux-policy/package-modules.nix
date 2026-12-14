# Fedora's per-package policy modules (security.selinux.policy.packageModules),
# from the flake's inputs (../../flake.nix): module name -> the directory with
# its .te (and .if, .fc). Data only: nothing treats one of them differently.
inputs: {
  mysql = inputs.mysql-selinux;
  usbguard = inputs.usbguard-selinux;
  flatpak = "${inputs.flatpak}/selinux";
  cockpit = "${inputs.cockpit}/selinux";
  fail2ban = inputs.fedora-fail2ban;
  frr = inputs.fedora-frr;
  grafana = inputs.fedora-grafana;
}
