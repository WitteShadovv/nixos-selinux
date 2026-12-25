# shellcheck shell=bash
# until_reboot EXEC_START [ENFORCE]: for a live switch to a system without
# SELinux (EXEC_START: `systemctl show -P ExecStart` of the unit that runs its
# switch-to-configuration), say what the running policy does until the next
# boot. The kernel keeps it, and the new system has neither its rules for
# NixOS' services nor its labels: a service may not start, and PID 1 may not
# execute the switch-to-configuration of the system after it.
until_reboot() {
  local mode=
  [[ $1 =~ /switch-to-configuration\ (switch|test)\  ]] || return 0
  read -r mode 2> /dev/null < "${2:-/sys/fs/selinux/enforce}" || [ -n "$mode" ] || return 0
  [ "$mode" = 1 ] || return 0
  echo "SELinux: the new system has no SELinux, but the kernel enforces the loaded policy until you reboot."
  echo "SELinux: services can fail to start now, and the next nixos-rebuild switch fails with 203/EXEC (Permission denied)."
  echo "SELinux: reboot soon, or stop enforcing: echo 0 | sudo tee /sys/fs/selinux/enforce"
}
