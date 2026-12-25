#!/usr/bin/env bash
# Unit test of tools/until-reboot.sh, the notice of a live switch to a system
# without SELinux:
#   bash tests/pre-switch.sh tools/until-reboot.sh
set -euo pipefail
# shellcheck source=/dev/null
source "$1"
enforce=$(mktemp)
trap 'rm -f "$enforce"' EXIT

stc=/nix/store/x-nixos-system-lab/bin/switch-to-configuration
# what `systemctl show -P ExecStart` prints
exec_start() {
  echo "{ path=$stc ; argv[]=$stc $1 ; ignore_errors=no ; start_time=[n/a] ; pid=0 ; status=0/0 }"
}
notice() { # MODE ACTION
  echo "$1" > "$enforce"
  until_reboot "$(exec_start "$2")" "$enforce"
}

for action in switch test; do
  out=$(notice 1 "$action")
  grep -q 'until you reboot' <<< "$out"
  grep -q '203/EXEC' <<< "$out"
  grep -q '/sys/fs/selinux/enforce' <<< "$out"
  echo "ok   $action: says that the policy stays"
done
for action in boot dry-activate check; do
  [ -z "$(notice 1 "$action")" ]
  echo "ok   $action: nothing to say, the running system stays"
done
[ -z "$(notice 0 switch)" ]
echo "ok   permissive: the next switch works"
[ -z "$(until_reboot "$(exec_start switch)" /nonexistent)" ]
echo "ok   no SELinux in the kernel"
