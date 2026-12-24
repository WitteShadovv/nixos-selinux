#!/usr/bin/env bash
# Record the README's demo from a real VM, then draw it.
#
# Boots docs/media/vm.nix (the VM tests' system, enforcing) as a lab VM, runs
# each command below in it, in a root shell (so without sudo), saves the command
# and its output unchanged in docs/media/raw/<scene>.txt, and checks in
# raw/checks.txt what the video claims but does not show. Then render.py draws
# the frames (it checks the recordings first), and ffmpeg makes the MP4 and
# the GIF.
# Nothing runs on the host's own SELinux.
#
# usage, from the repository root (x86_64-linux, KVM recommended, ~2 GB RAM):
#   docs/media/capture.sh            # build, boot, record, draw
#   docs/media/capture.sh --render   # only draw again from raw/
#   LAB=<dir> docs/media/capture.sh  # record in a lab of vm.nix already booted
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
raw=$here/raw

if [ "${1:-}" != --render ]; then
  if [ -n "${LAB:-}" ]; then
    # a lab VM of vm.nix already booted (experiments/lab/start-lab.sh)
    lab=; vm=$LAB
  else
    # a short path: QEMU's and virtiofsd's sockets live below it (at most 108 bytes)
    lab=$(mktemp -d "${CAPTURE_DIR:-/tmp}/selinux-media.XXXXXX")
    vm=$lab/vm
    nix build --impure -o "$lab/driver" --expr \
      "import $here/vm.nix { flake = builtins.getFlake \"git+file://$root\"; }"
    # start-lab.sh wants an empty or lab directory of its own
    "$root/experiments/lab/start-lab.sh" "$(readlink -f "$lab/driver")" "$vm" &
    trap 'touch "$vm/quit"; wait' EXIT
    "$root/experiments/lab/wait-ready" "$vm" 1800
  fi
  # the command's output; a status other than 0 is recorded as a line of its own
  run() { LAB=$vm "$root/experiments/lab/vmrun" "$1" || echo "#=status $?"; }

  mkdir -p "$raw"
  rm -f "$raw"/*.txt
  # record SCENE COMMAND...: each command (a line "#=cmd ...") with its output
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
  # hidden NAME COMMAND: a line "NAME: <output>" in checks.txt, not drawn
  hidden() { printf '%s: %s\n' "$1" "$(run "$2" | tr '\n' ' ' | sed 's/ *$//')" >> "$raw/checks.txt"; }
  : > "$raw/checks.txt"

  # let the boot settle (its own denials are dhcpcd's hook's, never refused)
  run 'systemctl is-system-running --wait'

  # every recording comes from this one boot (render.py checks it)
  boot() { hidden "boot $1" 'cat /proc/sys/kernel/random/boot_id'; }

  # 1: each service in its own domain
  record confined \
    'getenforce' \
    'id -Z' \
    'ps -C nginx,sshd,chronyd,busybox -o label,user,comm'
  boot confined
  # seinfo lists the policy's permissive domains; none shown in scene 1 is one
  hidden 'permissive domains listed' "seinfo --permissive | grep -c '^ '"
  hidden 'permissive among them' "seinfo --permissive | grep -c -E '^ +(httpd_t|sshd_t|chronyd_t)\$' || :"
  hidden 'initrc_t unconfined' "seinfo -a unconfined_domain_type -x | grep -c -x '[[:space:]]*initrc_t'"

  # 2: a stand-in for an attacker with root in nginx: a copy of bash labelled
  # as nginx's program, so that runcon may start it in httpd_t (modelled on
  # tests/lab.py's "a compromised web server cannot read secrets"). The same
  # command reads both files in the unconfined shell (the control), and is
  # refused both in httpd_t. `cd /` first: httpd_t may not search /root, the
  # shell's directory.
  hidden 'modes' 'stat -c "%A %U %n" /etc/shadow /etc/ssh/ssh_host_ed25519_key'
  # shellcheck disable=SC2016 # the commands run in the VM, unexpanded here
  record contained \
    'cp "$(readlink -f "$(command -v bash)")" /tmp/nginx-shell && chcon -t httpd_exec_t /tmp/nginx-shell' \
    'wc -c /etc/shadow /etc/ssh/ssh_host_ed25519_key' \
    "cd / && runcon system_u:system_r:httpd_t:s0 /tmp/nginx-shell -c 'id; wc -c /etc/shadow /etc/ssh/ssh_host_ed25519_key'" \
    'ausearch -m avc -ts recent --raw | grep "^type=AVC.* name=\"shadow\""'
  boot contained
  run 'rm -f /tmp/nginx-shell'
  # the audited denials of httpd_t in the last 10 minutes are all on those
  # two files (wc's getattr and read of each)
  hidden 'stand-in denials' "ausearch -m avc -ts recent --raw | grep -c 'scontext=[^ ]*:httpd_t:'"
  hidden 'stand-in denials on the two files' "ausearch -m avc -ts recent --raw | grep 'scontext=[^ ]*:httpd_t:' | grep -c -E ' (path=\"/etc/shadow\"|name=\"shadow\"|path=\"/etc/ssh/ssh_host_ed25519_key\"|name=\"ssh_host_ed25519_key\") .* tcontext=[^ ]*:(shadow_t|sshd_key_t):[^ ]* tclass=file permissive=0'"
  hidden 'stand-in shadow read' "ausearch -m avc -ts recent --raw | grep -c 'denied  { read } .* name=\"shadow\" .*scontext=[^ ]*:httpd_t:[^ ]* tcontext=[^ ]*:shadow_t:[^ ]* tclass=file permissive=0'"
  hidden 'stand-in host key read' "ausearch -m avc -ts recent --raw | grep -c 'denied  { read } .* name=\"ssh_host_ed25519_key\" .*scontext=[^ ]*:httpd_t:[^ ]* tcontext=[^ ]*:sshd_key_t:[^ ]* tclass=file permissive=0'"

  # 3: a reverse proxy refused, explained
  hidden 'relay ports' "sesearch -A -s httpd_t -c tcp_socket -p name_connect -b httpd_can_network_relay | grep -F '[ httpd_can_network_relay ]:True' | awk '{print \$3}'"
  hidden 'connect ports' "sesearch -A -s httpd_t -c tcp_socket -p name_connect -b httpd_can_network_connect | grep -F '[ httpd_can_network_connect ]:True' | awk '{print \$3}'"
  record denial \
    'curl -s http://127.0.0.1:8080/' \
    'curl -s -w "%{http_code}\n" -o /dev/null http://localhost/app/' \
    'ausearch -m avc -ts recent -c nginx --raw | selinux-why -'
  boot denial
  hidden 'nginx denied port' "ausearch -m avc -ts boot -c nginx --raw | grep -c 'denied  { name_connect } .* dest=8080 .*scontext=[^ ]*:httpd_t:[^ ]* tcontext=[^ ]*:http_cache_port_t:[^ ]* tclass=tcp_socket permissive=0'"
  hidden 'nginx error' "journalctl -b -u nginx -o cat | grep -c 'connect() to 127.0.0.1:8080 failed (13: Permission denied)'"

  # 4: the fix: the same system plus the boolean (vm.nix: specialisation proxy)
  # its booleans differ from the booted system's in that one only
  hidden 'booleans changed' 'diff /run/booted-system/selinux/policy/booleans /run/booted-system/specialisation/proxy/selinux/policy/booleans | grep "^[<>]"'
  record fix \
    '/run/booted-system/specialisation/proxy/bin/switch-to-configuration test' \
    'getsebool httpd_can_network_relay' \
    'curl -s http://localhost/app/'
  boot fix
  # and back: the generation before turns it off
  hidden 'after switching back' '/run/booted-system/bin/switch-to-configuration test >/dev/null 2>&1; getsebool httpd_can_network_relay'
  if [ -n "$lab" ]; then
    touch "$vm/quit"
    wait
    trap - EXIT
  fi
fi

# the tools from this flake's pinned nixpkgs, not the host's
nixpkgs() {
  nix build --no-link --print-out-paths --impure --expr \
    "with (builtins.getFlake \"git+file://$root\").inputs.nixpkgs.legacyPackages.\${builtins.currentSystem}; $1"
}
python=$(nixpkgs 'python3.withPackages (p: [ p.pillow ])')/bin/python3
ffmpeg=$(nixpkgs 'lib.getBin ffmpeg-headless')/bin/ffmpeg
fonts=(
  "$(nixpkgs jetbrains-mono)/share/fonts"
  "$(nixpkgs inter)/share/fonts"
)
frames=$(mktemp -d)
trap 'rm -rf "$frames"' EXIT
"$python" -I "$here/render.py" "$raw" "$here" "$frames" "$here/vm.nix" "${fonts[@]}"
cp "$frames/chapters.txt" "$here/raw/chapters.txt"

enc() { "$ffmpeg" -hide_banner -loglevel error -y -framerate 25 -i "$frames/v%05d.png" "$@"; }
enc -vf fps=25,format=yuv420p -c:v libx264 -preset slow -crf 22 -tune stillimage \
  -movflags +faststart "$here/demo.mp4"
# the GIF for the README: 10 pictures a second, 64 colours, only the changed
# part of each picture stored; the palette first (in one pass ffmpeg would
# hold every picture in memory)
enc -vf fps=10,palettegen=max_colors=64:stats_mode=diff "$frames/palette.png"
"$ffmpeg" -hide_banner -loglevel error -y -framerate 25 -i "$frames/v%05d.png" -i "$frames/palette.png" \
  -lavfi 'fps=10[v];[v][1:v]paletteuse=dither=none:diff_mode=rectangle' "$here/demo.gif"
ls -l "$here"/demo.{mp4,gif} "$here"/poster.png
