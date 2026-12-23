#!/usr/bin/env bash
# Record the README's terminal pictures from a real VM, then draw them.
#
# Boots docs/media/vm.nix (the VM tests' system, enforcing) as a lab VM, runs
# each command below in it, in a root shell (so without sudo), saves the command
# and its output unchanged in docs/media/raw/<name>.txt, and draws the SVGs from
# those files (docs/media/render.py). Nothing runs on the host's own SELinux.
#
# usage, from the repository root (x86_64-linux, KVM recommended, ~2 GB RAM):
#   docs/media/capture.sh            # build, boot, record, draw
#   docs/media/capture.sh --render   # only draw again from raw/
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
raw=$here/raw

if [ "${1:-}" != --render ]; then
  # a short path: QEMU's and virtiofsd's sockets live below it (at most 108 bytes)
  lab=$(mktemp -d "${CAPTURE_DIR:-/tmp}/selinux-media.XXXXXX")
  nix build --impure -o "$lab/driver" --expr \
    "import $here/vm.nix { flake = builtins.getFlake \"git+file://$root\"; }"
  # start-lab.sh wants an empty or lab directory of its own
  "$root/experiments/lab/start-lab.sh" "$(readlink -f "$lab/driver")" "$lab/vm" &
  trap 'touch "$lab/vm/quit"; wait' EXIT
  "$root/experiments/lab/wait-ready" "$lab/vm" 1800
  # the command's output; a status other than 0 is recorded as a line of its own
  run() { LAB=$lab/vm "$root/experiments/lab/vmrun" "$1" || echo "#=status $?"; }

  mkdir -p "$raw"
  # record NAME COMMAND...: each command (a line "#=cmd ...") with its output
  record() {
    local name=$1
    shift
    : > "$raw/$name.txt"
    for c in "$@"; do
      printf '#=cmd %s\n' "$c" >> "$raw/$name.txt"
      run "$c" >> "$raw/$name.txt"
    done
    echo "recorded $name"
  }

  # let the boot settle (its own denials, dhcpcd's hook's, are in denials-all)
  run 'systemctl is-system-running --wait'
  record status \
    'getenforce' \
    "ps -eZ | grep -E ' (nginx|sshd|chronyd|cron|auditd|busybox)\$' | sort -u -k5,5"
  record first-boot \
    'journalctl -b -o cat -u selinux-label -u selinux-relabel -u selinux-relabel-mounts'
  record denial \
    'curl -s -w "%{http_code}\n" -o /dev/null http://localhost/app/' \
    'ausearch -m avc -ts boot -c nginx --raw | selinux-why -'
  # all of this boot's denials, the known and harmless ones included
  record denials-all \
    'selinux-why'
  # the narrower of the booleans selinux-why names, set until the next boot
  # (in a configuration: security.selinux.booleans), and the request again
  record fixed \
    'setsebool httpd_can_network_relay 1' \
    'curl -s http://localhost/app/'
  record service \
    'selinux-why --service nginx'
fi

python3 -I "$here/render.py" "$raw" "$here"
