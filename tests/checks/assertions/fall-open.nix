# Settings that turn SELinux off or leave it out of a program.
{
  lib,
  pkgs,
  evaluate,
  trips,
  warns,
}:
let
  # Fall-open settings: they build, but the system runs with less
  # SELinux than it declares. Fatal ones stop the evaluation, the
  # others are named; the defaults trip neither.
  fallOpen = {
    pam = trips "security.pam.package is built without SELinux";
    systemd = trips "systemd.package is built without SELinux";
    dbus = trips "services.dbus.dbusPackage is built without SELinux";
    broker = trips "services.dbus.brokerPackage is built without SELinux";
    selinuxOff = trips "selinux=0 in boot.kernelParams";
    lsm = trips "an lsm= without selinux in boot.kernelParams";
    permissive = warns "enforcing=0 in boot.kernelParams";
    sudo = warns "security.sudo.package is built without SELinux";
    openssh = warns "services.openssh.package is built without SELinux";
  };
  sshd = {
    services.openssh.enable = true;
  };
in
assert
  let
    plain = evaluate { };
  in
  lib.all (check: !(check plain)) (lib.attrValues fallOpen);
assert !(fallOpen.openssh sshd);
assert fallOpen.pam { security.pam.package = pkgs.linux-pam; };
assert fallOpen.systemd { systemd.package = pkgs.systemd; };
assert fallOpen.broker { services.dbus.brokerPackage = pkgs.dbus-broker; };
# only the bus that runs (broker by default)
assert !(fallOpen.dbus { services.dbus.dbusPackage = pkgs.dbus; });
assert fallOpen.dbus {
  services.dbus.implementation = "dbus";
  services.dbus.dbusPackage = pkgs.dbus;
};
assert !(fallOpen.dbus { services.dbus.implementation = "dbus"; });
assert fallOpen.selinuxOff { boot.kernelParams = [ "selinux=0" ]; };
assert fallOpen.lsm { boot.kernelParams = [ "lsm=landlock,yama" ]; };
assert fallOpen.lsm { security.lsm = lib.mkForce [ "landlock" ]; };
assert !(fallOpen.lsm { boot.kernelParams = [ "lsm=landlock,selinux" ]; });
assert fallOpen.permissive { boot.kernelParams = [ "enforcing=0" ]; };
assert
  !(fallOpen.permissive {
    boot.kernelParams = [ "enforcing=0" ];
    security.selinux.mode = "permissive";
  });
assert fallOpen.sudo { security.sudo.package = pkgs.sudo; };
assert fallOpen.openssh (lib.recursiveUpdate sshd { services.openssh.package = pkgs.openssh; });
assert !(fallOpen.openssh { services.openssh.package = pkgs.openssh; });
true
