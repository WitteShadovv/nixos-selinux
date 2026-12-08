#!/usr/bin/env bash
# Install each configuration of flake.nix on the same target in turn, boot it
# five times and run bench.sh. Runs on a builder with root ssh to the target.
#   usage: run.sh <target-host> [config...]   (default: all four)
# Output: experiments/results/27-bench-<config>.txt
set -u
T=$1; shift
cfgs=${*:-ours-plain ours senix-plain senix}
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
# nixos-anywhere cannot pass --override-input: a copy with the absolute path
flake=$(mktemp -d)
sed "s|path:../../prototype|path:$repo?dir=prototype|" "$here/flake.nix" > "$flake/flake.nix"
# (no flake.lock in git: it would record the absolute path of the prototype)
ssh_t() { ssh -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 "root@$T" "$@"; }
wait_up() {
  # every attempt is logged (to stderr, which goes into the result file)
  sleep 25; local t0 rc; t0=$(date +%s)
  while :; do
    ssh_t -o BatchMode=yes -o ServerAliveInterval=5 -o ServerAliveCountMax=2 true </dev/null >/dev/null 2>/tmp/wait_up.err; rc=$?
    echo "  [wait_up $(date +%T) +$(( $(date +%s) - t0 ))s rc=$rc $(tr '\n' ' ' </tmp/wait_up.err | cut -c1-120)]" >&2
    [ $rc -eq 0 ] && return 0
    [ $(( $(date +%s) - t0 )) -gt 900 ] && return 1
    sleep 10
  done
}
for c in $cfgs; do
  out=$repo/experiments/results/27-bench-$c.txt
  {
    echo "# bench: $c"
    nix run github:nix-community/nixos-anywhere -- --flake "path:$flake#$c" --target-host "root@$T" > "install-$c.log" 2>&1
    tail -1 "install-$c.log"
    ssh-keygen -R "$T" >/dev/null 2>&1
    wait_up || echo "not reachable after install"
    # SENix labels the whole store at boot; let first-boot work finish
    ssh_t 'systemctl is-system-running --wait' </dev/null
    echo "## five boots (systemd-analyze; reachable = reboot command to ssh answering)"
    for i in 1 2 3 4 5; do
      t0=$(date +%s); ssh_t 'systemctl reboot' </dev/null 2>/dev/null
      wait_up || { echo "boot $i: not reachable"; break; }
      ssh_t 'systemctl is-system-running --wait >/dev/null' </dev/null
      echo "boot $i: reachable after $(( $(date +%s) - t0 ))s; $(ssh_t 'systemd-analyze | head -1' </dev/null)"
    done
    echo "## slowest units of the last boot"
    ssh_t 'systemd-analyze blame | head -8' </dev/null
    echo "## micro-benchmarks"
    ssh_t 'bash -s' < "$here/bench.sh"
    echo "## AVC denials during the benchmark (count)"
    ssh_t 'grep -c "avc:  denied" /var/log/audit/audit.log 2>/dev/null || echo none' </dev/null
  } 2>&1 | tee "$out"
done
