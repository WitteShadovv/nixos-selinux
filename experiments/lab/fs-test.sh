#!/usr/bin/env bash
# The file system matrix of log §26: install a hetzner-* configuration on a target
# with nixos-anywhere, check it after the first boot and after a reboot.
#   usage: fs-test.sh <rootFs> <target-host>
#   rootFs: ext4 | xfs | btrfs | split | zfs | tmpfs   (nixosConfigurations.hetzner-*)
# Needs your SSH public key in prototype/hetzner-key.pub (git-ignored) and root ssh
# access to the target (e.g. its rescue system). Output: experiments/results/22-hetzner-fs-<rootFs>.txt
set -u
fs=$1; T=$2
cfg=hetzner-$fs-selinux; [ "$fs" = ext4 ] && cfg=hetzner-selinux
repo=$(cd "$(dirname "$0")/../.." && pwd)
out=$repo/experiments/results/22-hetzner-fs-$fs.txt
ssh_t() { ssh -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 "root@$T" "$@"; }
wait_up() { sleep 25; local t0; t0=$(date +%s); until ssh_t true </dev/null 2>/dev/null; do sleep 10; [ $(( $(date +%s) - t0 )) -gt 900 ] && return 1; done; }
{
echo "# $cfg: fresh install with SELinux enforcing from the start"
echo "# $(date -Is)"
t0=$(date +%s)
# path: so that Nix sees the untracked key file
nix run github:nix-community/nixos-anywhere -- --flake "path:$repo?dir=prototype#$cfg" --target-host "root@$T" > "install-$fs.log" 2>&1
tail -1 "install-$fs.log"
ssh-keygen -R "$T" >/dev/null 2>&1   # the installed system has a new host key
if ! wait_up; then echo "FIRST BOOT: not reachable after 15 min"; exit 1; fi
echo "## first boot (install + boot: $(( $(date +%s) - t0 ))s)"
ssh_t 'bash -s' < "$repo/experiments/lab/fs-check.sh"
ssh_t 'systemctl reboot' </dev/null 2>/dev/null
if ! wait_up; then echo "SECOND BOOT: not reachable after 15 min"; exit 1; fi
echo "## second boot"
ssh_t 'bash -s' < "$repo/experiments/lab/fs-check.sh"
} 2>&1 | tee "$out"
