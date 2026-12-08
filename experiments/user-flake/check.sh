#!/usr/bin/env bash
# Runs on the installed machine (ssh root@<ip> bash -s < check.sh): what a user
# would look at, printed for the record. Exit status: 1 if a check fails.
set -u
fail=0
ok() { printf 'ok    %s\n' "$*"; }
bad() { printf 'FAIL  %s\n' "$*"; fail=1; }
# check <description> <command...>: ok if the command succeeds
check() {
  local what=$1
  shift
  if "$@"; then ok "$what"; else bad "$what"; fi
}
domain() { # unit expected-domain
  local pid ctx
  pid=$(systemctl show -p MainPID --value "$1")
  if [ "$pid" = 0 ]; then
    bad "$1 not running"
    return
  fi
  ctx=$(tr -d '\0' <"/proc/$pid/attr/current")
  case "$ctx" in
    *":$2:"*) ok "$1 $ctx" ;;
    *) bad "$1 runs as $ctx, expected $2" ;;
  esac
}

echo "== $(uname -m) $(uname -r), boot $(cat /proc/sys/kernel/random/boot_id)"
check "getenforce: $(getenforce)" test "$(getenforce)" = Enforcing
pid1=$(tr -d '\0' </proc/1/attr/current)
check "PID 1 $pid1" test "$pid1" = system_u:system_r:init_t:s0
state=$(systemctl is-system-running --wait)
check "system $state" test "$state" = running
[ "$state" = running ] || systemctl --failed --no-legend

domain sshd.service sshd_t
domain nginx.service httpd_t
domain systemd-journald.service syslogd_t
domain auditd.service auditd_t
if systemctl cat postgresql.service >/dev/null 2>&1; then domain postgresql.service postgresql_t; fi

login=$(id -Z)
check "ssh login $login" test "${login%%:s0*}" = unconfined_u:unconfined_r:unconfined_t
passwd=$(stat -c %C /etc/passwd)
check "/etc/passwd $passwd" test "$passwd" = system_u:object_r:passwd_file_t:s0
check "ls -Z shows it" test "$(ls -Z /etc/passwd)" = "$passwd /etc/passwd"

differing=$(restorecon -R -n -v /etc /bin /usr /nix/var 2>/dev/null | grep '^Would relabel')
check "labels outside the store as the policy says" test -z "$differing"
[ -z "$differing" ] || echo "$differing" | head

check "nginx serves" curl -fsS -o /dev/null http://localhost/
journalctl -b -o cat -u selinux-label | grep selinux-apply-labels | tail -1

# dhcpc_hook_t is permissive in Fedora's own policy (excluded in tests/lab.py too)
denied=$(ausearch --input-logs -m avc,user_avc -ts boot 2>/dev/null | grep 'avc:  denied' | grep -v 'scontext=system_u:system_r:dhcpc_hook_t:')
check "no denials this boot" test -z "$denied"
[ -z "$denied" ] || echo "$denied" | head -20
exit "$fail"
