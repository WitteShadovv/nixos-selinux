#!/usr/bin/env bash
# Tier transitions of tools/apply-labels.py, without root and without SELinux:
#   unshare -Urm bash tests/applier-tiers.sh tools/apply-labels.py   (just test-applier)
# In a user namespace a tmpfs mounted there accepts security.* xattrs; the mount
# goes away with the namespace.
set -eu
AP=$(realpath "$1")
work=$(mktemp -d)
mount -t tmpfs none "$work"
cd "$work"
S=$PWD/store
mkdir -p "$S"/aaa-sys/bin "$S"/bbb-user/bin "$S"/.links
echo sys > "$S"/aaa-sys/bin/tool
echo same > "$S"/aaa-sys/bin/same
# a user's file the optimiser made one inode with a system file
ln "$S"/aaa-sys/bin/same "$S"/bbb-user/bin/same
echo hello > "$S"/bbb-user/bin/hello
: > manifest
echo "$S"/aaa-sys > trusted
T=system_u:object_r:bin_t:s0
U=system_u:object_r:nix_store_t:s0

lab() { getfattr -h --only-values -n security.selinux "$1" 2> /dev/null | cut -d: -f3; }
run() {
  python3 -I "$AP" --store "$S" --state "$PWD"/state --tiers-state "$PWD"/tiers \
    --manifest manifest --default-context "$T" "$@" | tail -1
}
two() { run --untrusted-context "$U" --trusted-paths trusted "$@"; }
want() {
  local got
  got=$(lab "$1")
  [ "$got" = "$2" ] || {
    echo "FAIL ${1#"$S"/}: $got, wanted $2"
    exit 1
  }
}
mode() { [ "$(cat tiers)" = "$1" ] || {
  echo "FAIL: recorded mode $(cat tiers), wanted $1"
  exit 1
}; }

echo "== one tier: everything is installed software"
run
want "$S"/bbb-user bin_t
want "$S"/bbb-user/bin/hello bin_t
mode one

echo "== two tiers, live switch: nothing lowered while the old system runs"
two
want "$S"/bbb-user bin_t
mode one

echo "== two tiers, boot: what is not the system's is lowered"
two --allow-lower
want "$S"/bbb-user nix_store_t
want "$S"/bbb-user/bin nix_store_t
want "$S"/bbb-user/bin/hello nix_store_t
want "$S"/bbb-user/bin/same bin_t # the system's inode keeps its label
want "$S"/aaa-sys/bin/tool bin_t
want "$S"/aaa-sys/bin/same bin_t
want "$S" nix_store_t
mode two

echo "== two tiers, next boot: nothing to do"
out=$(two --allow-lower)
echo "$out"
case "$out" in
  *" lowered_paths=0 "*) ;;
  *)
    echo "FAIL: lowered again"
    exit 1
    ;;
esac

echo "== one tier again: what two tiers lowered is raised"
run
want "$S"/bbb-user bin_t
want "$S"/bbb-user/bin/hello bin_t
want "$S" bin_t
mode one
echo "OK"
