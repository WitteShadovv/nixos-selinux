#!/usr/bin/env bash
# Start a lab VM (see prototype/tests/lab.py) and keep it serving commands.
# usage: start-lab.sh <driver store path or out-link> [labdir]
# Runs in the foreground until <labdir>/quit is created; meant to be backgrounded.
set -euo pipefail
driver=$1
lab=${2:-${TMPDIR:-/tmp}/selinux-lab}
# Reuse only a directory this script made before (or an empty one).
if [ -e "$lab" ] && [ ! -e "$lab/.selinux-lab" ] && [ -n "$(ls -A "$lab")" ]; then
  echo "start-lab: $lab exists and is not a lab directory; refusing to delete it" >&2
  exit 1
fi
rm -rf "$lab"
mkdir -p "$lab/cmd" "$lab/out" "$lab/tmp"
touch "$lab/.selinux-lab"
export SELINUX_LAB=$lab
export TMPDIR=$lab/tmp
# The driver prefers XDG_RUNTIME_DIR for VM state; that is a small RAM-backed tmpfs.
export XDG_RUNTIME_DIR=$lab/tmp
cd "$lab"
exec "$driver/bin/nixos-test-driver" > "$lab/driver.log" 2>&1
