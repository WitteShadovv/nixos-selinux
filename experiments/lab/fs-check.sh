#!/usr/bin/env bash
# Runs on a target machine (fed over ssh by fs-test.sh): SELinux state after a boot.
echo "getenforce: $(getenforce)"
echo "system: $(systemctl is-system-running)"
echo "failed units: $(systemctl --failed --no-legend | tr '\n' ' ')"
echo "mounts: $(findmnt -rn -o TARGET,FSTYPE | awk '$2 ~ /^(ext4|xfs|btrfs|zfs|tmpfs|vfat)$/ && $1 !~ /^\/(run|dev|sys|proc)/' | tr '\n' ' ')"
journalctl -b -o cat --no-pager -u selinux-relabel -u selinux-label | grep -E "one-off|file systems|selinux-apply-labels|Could not" | cut -c1-200
B=$(awk '/^btime/{print $2}' /proc/stat)
echo "denials since boot (source target class):"
grep "avc:  denied" /var/log/audit/audit.log 2>/dev/null | sed -E 's/.*audit\(([0-9]+)\..*scontext=[^:]*:[^:]*:([^:]*):.*tcontext=[^:]*:[^:]*:([^:]*):.*tclass=([a-z_]*).*/\1 \2 \3 \4/' | awk -v b="$B" '$1>=b {print "  ", $2, $3, $4}' | sort | uniq -c
echo "label audit (outside the store; known: ManagedOOM socket):"
for m in $(findmnt -rn -o TARGET,FSTYPE | awk '$2 ~ /^(ext4|xfs|btrfs|zfs|tmpfs)$/ && $1 !~ /^\/(run|dev|sys|proc|nix\/store)/ {print $1}'); do
  restorecon -n -v -R -x "$m" -e /nix/store 2>&1 | grep -v ManagedOOM | sed 's/^/  /' | head -5
done
echo "domains:"
# by unit, not by process name (pgrep -x cannot match names longer than 15 characters)
for u in sshd nginx chronyd cron auditd systemd-journald; do
  pid=$(systemctl show -p MainPID --value $u)
  printf "  %-18s %s\n" $u "$( [ "$pid" -gt 0 ] && tr -d '\0' < /proc/"$pid"/attr/current)"
done
