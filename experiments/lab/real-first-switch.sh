#!/usr/bin/env bash
# Real-machine scenario: the first switch of a used installation to SELinux.
#  1. plain NixOS (cloud-plain), a big home directory (uneven: one heavy subtree)
#  2. first live switch to SELinux (cloud-selinux): must exit 0, no failed units
#  3. reboot: the one-off relabel (parallel runs) - its time and result
#  4. the same tree walked by one setfiles vs the split runs, cold cache, for timings
# Runs from the agent VM; builds on the builder, deploys from the builder.
# shellcheck disable=SC2016  # the remote commands expand on the target
#   usage: real-first-switch.sh <checkout dir>
set -u
lab=${LAB:-$(cd "$(dirname "$0")/../.." && pwd)/.lab}   # builder-ip, target-ip, ssh-key, hssh, logs/
src=$(cd "$1" && pwd)
B=$(cat "$lab"/builder-ip); T=$(cat "$lab"/target-ip)
b() { "$lab"/hssh "$B" ". /nix/var/nix/profiles/default/etc/profile.d/nix-daemon.sh; export NIX_SSHOPTS='-o StrictHostKeyChecking=accept-new'; $*"; }
t() { "$lab"/hssh "$T" "$@"; }
pause() { timeout "$1" tail -f /dev/null 2>/dev/null; true; }
wait_up() { pause 30; local end=$(( $(date +%s) + 900 )); until t true </dev/null 2>/dev/null; do pause 10; [ "$(date +%s)" -gt "$end" ] && return 1; done; }
dst=/root/w/$(basename "$src")
rsync -a --delete --exclude .lab --exclude result -e "ssh -i $lab/ssh-key -o UserKnownHostsFile=$lab/known_hosts" "$src/" "root@$B:$dst/"
flake="path:$dst?dir=prototype"
echo "## $(date -Is) build both systems on the builder"
for c in cloud-plain cloud-selinux; do
  b "nix build --accept-flake-config --no-link --print-out-paths '$flake#nixosConfigurations.$c.config.system.build.toplevel' 2>&1 | tail -1" | tee "$lab"/logs/toplevel-$c
  command grep -q '^/nix/store/[a-z0-9]*-nixos-system' "$lab"/logs/toplevel-$c || { echo "build of $c failed"; exit 1; }
done
echo "## $(date -Is) install cloud-plain with nixos-anywhere"
b "ssh-keygen -R $T >/dev/null 2>&1; nix run github:nix-community/nixos-anywhere -- --flake '$flake#cloud-plain' --target-host root@$T > /root/install-plain.log 2>&1; tail -2 /root/install-plain.log"
ssh-keygen -f "$lab"/known_hosts -R "$T" >/dev/null 2>&1; b "ssh-keygen -R $T >/dev/null 2>&1"
wait_up || { echo "plain: not reachable"; exit 1; }
t 'test -e /etc/NIXOS' || { echo "the target is not NixOS: install failed"; exit 1; }
t 'uname -r; test -e /sys/fs/selinux/enforce && echo selinux-on || echo selinux-off'
echo "## $(date -Is) a big home directory: 400k files, one heavy subtree"
t 'set -e; useradd -m alice 2>/dev/null || true; cd /home/alice
for top in $(seq 1 8); do for d in $(seq 1 50); do mkdir -p proj$top/d$d; for f in $(seq 1 100); do : > proj$top/d$d/f$f; done; done; done
for d in $(seq 1 1000); do mkdir -p .cache/heavy/x$d; for f in $(seq 1 360); do : > .cache/heavy/x$d/f$f; done; done
chown -R alice: /home/alice; find /home/alice | wc -l'
echo "## $(date -Is) first live switch to SELinux"
SEL=$(tail -1 "$lab"/logs/toplevel-cloud-selinux)
b "nix copy --to ssh://root@$T $SEL"
t "nix-env -p /nix/var/nix/profiles/system --set $SEL && $SEL/bin/switch-to-configuration switch; echo switch-exit=\$?; systemctl list-units --failed --no-legend; journalctl -b -o cat -u selinux-inactive -u selinux-store-suid | tail -3"
echo "## $(date -Is) reboot into SELinux"
t 'systemctl reboot' </dev/null 2>/dev/null
wait_up || { echo "selinux boot: not reachable"; exit 1; }
t 'getenforce; systemctl is-system-running; systemctl list-units --failed --no-legend; journalctl -b -o cat -u selinux-relabel | command grep -E "relabelling|: [0-9]+ s$|relabelled in|could not" | cut -c1-200; ls -Z /home/alice/.cache/heavy/x1000/f360 /home/alice/proj8/d50/f100; cat /var/lib/selinux/relabel-failures 2>/dev/null | head; ausearch -m avc -ts boot 2>/dev/null | command grep -c "avc:" '
echo "## $(date -Is) timings: one setfiles over /home vs the split, cold cache"
PY=$(cat "$lab"/logs/builder-python)
b "nix copy --to ssh://root@$T $PY"
cat "$src/tools/relabel.py" | t 'cat > /root/relabel.py'
cat "$src/tools/selinux_lib.py" | t 'cat > /root/selinux_lib.py'
cat "$lab"/relabel-timing.py | t 'cat > /root/relabel-timing.py'
t "FC=\$(ls /etc/selinux/*/contexts/files/file_contexts | head -1); $PY/bin/python3 -I /root/relabel-timing.py /root/relabel.py \$(command -v setfiles) \$FC /home"
echo "## $(date -Is) done"
