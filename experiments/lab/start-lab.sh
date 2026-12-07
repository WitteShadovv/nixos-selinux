#!/usr/bin/env bash
# Start a lab VM (see prototype/tests/lab.py) and keep it serving commands.
# usage: start-lab.sh <driver store path or out-link> [labdir]
# Runs in the foreground until <labdir>/quit is created; meant to be backgrounded.
set -euo pipefail
driver=$1
lab=${2:-/tmp/opencode/lab}
rm -rf "$lab"
mkdir -p "$lab/cmd" "$lab/out" "$lab/tmp"
export SELINUX_LAB=$lab
export TMPDIR=$lab/tmp
# The driver prefers XDG_RUNTIME_DIR for VM state; that is a small RAM-backed tmpfs.
export XDG_RUNTIME_DIR=$lab/tmp
cd "$lab"
exec "$driver/bin/nixos-test-driver" > "$lab/driver.log" 2>&1
