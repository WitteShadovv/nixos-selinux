#!/usr/bin/env bash
# Store-heavy micro-benchmarks, run as root on the machine under test:
#   ssh root@<host> 'bash -s' < bench.sh
# Each measurement is repeated N times (default 7); printed: all runs and the median, in ms.
# "cold" drops the page, dentry and inode caches first.
set -u
N=${N:-7}
sw=/run/current-system/sw/bin
ms() { local s; s=$(date +%s%N); "$@" >/dev/null 2>&1; echo $(( ($(date +%s%N) - s) / 1000000 )); }
drop() { sync; echo 3 > /proc/sys/vm/drop_caches; }
median() { tr ' ' '\n' | grep . | sort -n | awk '{a[NR]=$1} END {print a[int((NR+1)/2)]}'; }
bench() {
  local name=$1 prep=$2; shift 2; local runs=""
  for _ in $(seq "$N"); do $prep; runs="$runs $(ms "$@")"; done
  printf "%-26s median %6s ms   runs:%s\n" "$name" "$(echo "$runs" | median)" "$runs"
}
nop() { :; }

closure=$(nix-store -qR /run/current-system)
walk() { find /nix/store/ -type f | wc -l; }
readall() { tar cf - "$closure" | wc -c; }
execs() { for _ in $(seq 2000); do $sw/true; done; }
lsloop() { for _ in $(seq 200); do $sw/ls -l /run/current-system/sw/bin/ > /dev/null; done; }
add() { local d; d=$(mktemp -d); for i in $(seq 2000); do echo "$RANDOM $i $(date +%s%N)" > "$d/f$i"; done; nix-store --add "$d"; rm -rf "$d"; }

echo "# $(date -Is) $(uname -r)"
echo "# selinux: $(getenforce 2>/dev/null || echo none); /nix/store: $(findmnt -no FSTYPE --target /nix/store/)"
echo "# $(nproc) cpus, $(free -g | awk '/Mem:/{print $2}') GiB; store: $(walk) files, closure $(echo "$closure" | wc -l) paths"
echo "# boot: $(systemd-analyze 2>/dev/null | head -1)"
bench "walk store (cold)"        drop find /nix/store/ -type f
bench "walk store (warm)"        nop  find /nix/store/ -type f
bench "read closure (cold)"      drop readall
bench "read closure (warm)"      nop  readall
bench "exec true x2000"          nop  execs
bench "ls -l sw/bin x200"        nop  lsloop
bench "systemctl daemon-reload"  nop  systemctl daemon-reload
bench "nix-store --add 2000"     nop  add
