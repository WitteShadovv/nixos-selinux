#!/usr/bin/env bash
# Enabling SELinux on an installation whose store is already fully optimised, with
# hard links that join system programs to copies an ordinary user put in the store.
# (Log §28; the question raised on Discourse: existing hard links on migration.)
#   usage: migrate-optimised.sh <target-host>
# Runs on a builder with root ssh to the target (e.g. its rescue system) and your
# SSH public key in prototype/hetzner-key.pub (git-ignored).
# Output: experiments/results/26-hetzner-migrate-optimised-store.txt
set -u
T=$1
repo=$(cd "$(dirname "$0")/../.." && pwd)
out=$repo/experiments/results/26-hetzner-migrate-optimised-store.txt
flake="path:$repo?dir=prototype"
ssh_t() { ssh -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 "root@$T" "$@"; }
bootid() { ssh_t -o BatchMode=yes cat /proc/sys/kernel/random/boot_id </dev/null 2>/dev/null; }
# reboot and wait until the machine answers with a new boot id
reboot_wait() {
  local old; old=$(bootid); echo "reboot at $(date +%T)"
  ssh_t 'systemctl reboot' </dev/null 2>/dev/null
  local t0; t0=$(date +%s)
  while :; do
    sleep 10; wait_up || return 1
    [ "$(bootid)" != "$old" ] && { echo "  (rebooted: new boot id after $(( $(date +%s) - t0 ))s)"; return 0; }
    [ $(( $(date +%s) - t0 )) -gt 900 ] && return 1
  done
}
wait_up() {
  # every attempt is logged (to stderr, which goes into the result file)
  sleep 25; local t0 rc; t0=$(date +%s)
  while :; do
    ssh_t -o BatchMode=yes -o ServerAliveInterval=5 -o ServerAliveCountMax=2 true </dev/null >/dev/null 2>/tmp/wait_up.err; rc=$?
    echo "  [wait_up $(date +%T) +$(( $(date +%s) - t0 ))s rc=$rc $(tr '
' ' ' </tmp/wait_up.err | cut -c1-120)]" >&2
    [ $rc -eq 0 ] && return 0
    [ $(( $(date +%s) - t0 )) -gt 900 ] && return 1
    sleep 10
  done
}

# What is checked after each step: the daemons' programs, the user's copies of
# them, inode sharing, labels, domains.
# shellcheck disable=SC2016 # expanded on the target, not here
check='
prog() { systemctl show -p ExecStart "$1" | grep -o "/nix/store/[^ ;]*" | head -1; }
G=$(ls /nix/store/*-libselinux-*-bin/bin/getfilecon 2>/dev/null | head -1)
lab() { [ -n "$G" ] && $G "$1" | cut -f2 || echo "(no label)"; }
echo "getenforce: $(getenforce 2>/dev/null || echo "(no SELinux)")"
echo "system: $(systemctl is-system-running)"
for u in sshd nginx chronyd cron auditd; do
  p=$(prog $u); c=$(cat /root/copies/$u 2>/dev/null)
  pid=$(systemctl show -p MainPID --value $u)
  printf "%-8s program  %-12s links=%-3s %s\n" $u "$(stat -c %i "$p")" "$(stat -c %h "$p")" "$(lab "$p")"
  printf "%-8s bob copy %-12s links=%-3s %s\n" $u "$(stat -c %i "$c")" "$(stat -c %h "$c")" "$(lab "$c")"
  printf "%-8s running in %s\n" $u "$( [ "$pid" -gt 0 ] && tr -d "\0" < /proc/$pid/attr/current)"
done
e=$(cat /root/copies/empty); echo "empty file of bob: inode $(stat -c "%i links=%h" "$e") $(lab "$e")"
echo "store files with more than one link: $(find /nix/store -xdev -type f -links +1 | wc -l)"
if command -v getenforce >/dev/null; then
  echo "AVC denials (other than dhcpc_hook_t, which Fedora declares permissive):"
  grep "avc:  denied" /var/log/audit/audit.log | grep -v dhcpc_hook_t | sed -E "s/msg=audit\([0-9.:]+\)//" || echo "  none"
fi
'

{
echo "# hetzner-plain, store fully optimised with user copies of system programs,"
echo "# then switched to hetzner-selinux and rebooted"
echo "# $(date -Is)"
nix run github:nix-community/nixos-anywhere -- --flake "$flake#hetzner-plain" --target-host "root@$T" > install-migrate.log 2>&1
tail -1 install-migrate.log
ssh-keygen -R "$T" >/dev/null 2>&1
wait_up || { echo "plain system not reachable"; exit 1; }

echo "## 1. plain system: bob adds byte-identical copies of five daemons' programs and an empty file"
ssh_t 'bash -s' <<'EOF'
mkdir -p /root/copies
prog() { systemctl show -p ExecStart "$1" | grep -o "/nix/store/[^ ;]*" | head -1; }
for u in sshd nginx chronyd cron auditd; do
  p=$(prog $u)
  d=$(su bob -s /bin/sh -c "mktemp -d")
  cp "$p" "$d/$(basename "$p")"; chown -R bob "$d"
  su bob -s /bin/sh -c "nix-store --add $d/$(basename "$p")" > /root/copies/$u
  echo "$u: $p -> bob's copy $(cat /root/copies/$u)"
done
d=$(su bob -s /bin/sh -c "mktemp -d"); su bob -s /bin/sh -c ": > $d/empty; nix-store --add $d/empty" > /root/copies/empty
echo "## 2. nix-store --optimise (as on any installation that ever ran it)"
nix-store --optimise 2>&1 | tail -1
EOF
ssh_t 'bash -s' <<<"$check"

echo "## 3. switch to hetzner-selinux (boot), reboot"
sys=$(nix build --no-link --print-out-paths "$flake#nixosConfigurations.hetzner-selinux.config.system.build.toplevel")
NIX_SSHOPTS="-o StrictHostKeyChecking=accept-new" nix copy --to "ssh://root@$T" "$sys"
ssh_t "nix-env -p /nix/var/nix/profiles/system --set $sys && $sys/bin/switch-to-configuration boot" </dev/null 2>&1 | tail -2
reboot_wait || { echo "SELinux system not reachable after 15 min ($(date +%T))"; exit 1; }
echo "## 4. first boot with SELinux"
ssh_t 'journalctl -b -o cat | grep -E "SELinux: relabel|labelled|relabelling" | head -5'
ssh_t 'bash -s' <<<"$check"
echo "## 4b. bob logs in (confined) and runs his copies, which now carry the daemons' labels"
n=$(ssh_t cat /root/copies/nginx </dev/null); s=$(ssh_t cat /root/copies/sshd </dev/null)
ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new "bob@$T" "echo \"bob runs as \$(cat /proc/self/attr/current)\"; $n -v; echo \"nginx copy: exit \$?\"; $s -V; echo \"sshd copy: exit \$?\"" </dev/null 2>&1
sleep 2
ssh_t 'grep "avc:  denied" /var/log/audit/audit.log | grep -v dhcpc_hook_t | grep -E "scontext=user_u" | sed -E "s/.*avc:  denied/  denied/; s/ pid=[0-9]+//; s/ ino=[0-9]+//"' </dev/null
echo "## 5. nix-store --verify --check-contents"
ssh_t 'nix-store --verify --check-contents 2>&1 | tail -3; echo "exit $?"'
echo "## 6. nix-store --optimise again, restart the daemons"
ssh_t 'nix-store --optimise 2>&1 | tail -1; systemctl restart sshd nginx chronyd cron && echo "restarted sshd nginx chronyd cron (auditd refuses manual restarts)"; sleep 5'
ssh_t 'bash -s' <<<"$check"
echo "## 7. reboot"
reboot_wait || { echo "not reachable after the second reboot"; exit 1; }
ssh_t 'bash -s' <<<"$check"
} 2>&1 | tee "$out"
