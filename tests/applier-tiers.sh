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
# a user's file the optimiser hard-linked only to its own entry in .links, and
# two identical files of the same user path it made one inode
echo payload > "$S"/bbb-user/bin/opt
ln "$S"/bbb-user/bin/opt "$S"/.links/0payloadhash
echo twin > "$S"/bbb-user/bin/twin1
ln "$S"/bbb-user/bin/twin1 "$S"/bbb-user/bin/twin2
# a user's single-file store path that is one inode with a system file
ln "$S"/aaa-sys/bin/same "$S"/bbb-single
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
want "$S"/bbb-single bin_t           # also as a single-file path
# one inode only with .links or within the user's path: nothing of the system
want "$S"/bbb-user/bin/opt nix_store_t
want "$S"/bbb-user/bin/twin1 nix_store_t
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

echo "== a relabel that walked the store through another path: repaired"
D=system_u:object_r:default_t:s0
for f in "$S"/bbb-user "$S"/bbb-user/bin "$S"/bbb-user/bin/hello "$S"/aaa-sys/bin/tool; do
  setfattr -h -n security.selinux -v "$D" "$f"
done
out=$(run)
echo "$out"
case "$out" in
  *" repaired_paths=1 "*) ;; # bbb-user; aaa-sys' top was not touched
  *)
    echo "FAIL: not repaired once"
    exit 1
    ;;
esac
want "$S"/bbb-user bin_t
want "$S"/bbb-user/bin bin_t
want "$S"/bbb-user/bin/hello bin_t
# a top that looks done is not walked: what lies below it stays (the relabel
# that damages a store labels the top as well)
want "$S"/aaa-sys/bin/tool default_t

# A loaded policy that does not know a type of the manifest (the manifest of a
# generation whose policy brings it, applied before that policy is loaded):
# the kernel refuses the context with EINVAL, and so does its check of the
# context (CHECK=kernel), or the check cannot be made (CHECK=denied). Which
# type it does not know is made up (REFUSE): a real one, so that the last
# step, with that type known, also works where this runs with SELinux on.
loaded() {
  CHECK=$1 REFUSE=$2 python3 -I - "$AP" --store "$S" --state "$PWD"/state \
    --tiers-state "$PWD"/tiers --manifest manifest --default-context "$T" <<'PY'
import errno, os, runpy, sys

refuse = os.environ["REFUSE"].encode()
known = os.environ.get("KNOWN", "").encode()
vanish = os.environ.get("VANISH", "")
real_getxattr, real_setxattr = os.getxattr, os.setxattr
real_open, real_write, real_exists = os.open, os.write, os.path.exists
checks = set()


def getxattr(path, name, *a, **kw):
    # a context the policy does not know reads as unlabeled_t (no mac_admin)
    value = real_getxattr(path, name, *a, **kw)
    if name == "security.selinux" and refuse in value:
        return b"system_u:object_r:unlabeled_t:s0\0"
    return value


def setxattr(path, name, value, *a, **kw):
    if vanish and vanish in str(path):
        # the garbage collector got there between the read and the write
        raise FileNotFoundError(errno.ENOENT, "No such file or directory", path)
    if name == "security.selinux" and (refuse in value or (known and known in value)):
        raise OSError(errno.EINVAL, "Invalid argument", path)
    return real_setxattr(path, name, value, *a, **kw)


def open_(path, *a, **kw):
    if path == "/sys/fs/selinux/context":
        if os.environ["CHECK"] == "denied":
            raise PermissionError(errno.EACCES, "Permission denied", path)
        fd = real_open("/dev/null", os.O_WRONLY)
        checks.add(fd)
        return fd
    return real_open(path, *a, **kw)


def write(fd, data):
    if fd in checks and refuse in data:
        raise OSError(errno.EINVAL, "Invalid argument")
    return real_write(fd, data)


os.getxattr, os.setxattr, os.open, os.write = getxattr, setxattr, open_, write
os.path.exists = lambda p: p == "/sys/fs/selinux/enforce" or real_exists(p)
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
PY
}
mkdir -p "$S"/ccc-new/bin
echo new > "$S"/ccc-new/bin/new
echo daemon > "$S"/ccc-new/bin/daemon
NEW=system_u:object_r:xdm_exec_t:s0
printf '%s\t%s\n' "$NEW" "$S"/ccc-new/bin/new system_u:object_r:sshd_exec_t:s0 "$S"/ccc-new/bin/daemon > manifest
run > /dev/null
setfattr -h -n security.selinux -v "$U" "$S"/ccc-new/bin/new # as born with two tiers

for check in kernel denied; do
  echo "== a type the loaded policy does not know (check: $check): deferred"
  out=$(loaded $check :xdm_exec_t: 2> err | tail -1)
  echo "$out"
  cat err
  case "$out" in *" deferred=1 "*) ;; *)
    echo "FAIL: not deferred"
    exit 1
    ;;
  esac
  grep -q "1 path(s) deferred: the loaded policy does not know xdm_exec_t" err || {
    echo "FAIL: no summary"
    exit 1
  }
  want "$S"/ccc-new/bin/new nix_store_t # left as it was
  want "$S"/ccc-new/bin/daemon sshd_exec_t
  if grep -q /ccc-new/bin/new state; then
    echo "FAIL: a deferred path recorded as applied"
    exit 1
  fi
  grep -q /ccc-new/bin/daemon state
done

echo "== a context refused although the loaded policy knows it: an error"
setfattr -h -n security.selinux -v "$T" "$S"/ccc-new/bin/daemon
if KNOWN=:sshd_exec_t: loaded kernel :xdm_exec_t: > /dev/null 2>&1; then
  echo "FAIL: accepted"
  exit 1
fi

echo "== a deferred path keeps the label an earlier generation gave it on record"
OLD=system_u:object_r:sshd_exec_t:s0
setfattr -h -n security.selinux -v "$OLD" "$S"/ccc-new/bin/new
printf '%s\t%s\n' "$OLD" "$S"/ccc-new/bin/new > state
cp manifest manifest.gen2
loaded kernel :xdm_exec_t: > /dev/null 2> /dev/null
want "$S"/ccc-new/bin/new sshd_exec_t
grep -q "^$OLD	$S/ccc-new/bin/new$" state || {
  echo "FAIL: the earlier label is no longer on record"
  exit 1
}
# a later generation without the path resets it
: > manifest
run > /dev/null
want "$S"/ccc-new/bin/new bin_t
cp manifest.gen2 manifest

echo "== the policy that knows it loaded: labelled"
run > /dev/null
want "$S"/ccc-new/bin/new xdm_exec_t
want "$S"/ccc-new/bin/daemon sshd_exec_t
grep -q /ccc-new/bin/new state

echo "== a switch back to a policy without that type: the file is reset"
# (reads as unlabeled_t now; it is on record, and the manifest has no label for it)
: > manifest
loaded kernel :xdm_exec_t: > /dev/null
want "$S"/ccc-new/bin/new bin_t

echo "== a path collected between the read and the write: skipped"
mkdir -p "$S"/fff-gone/bin
echo gone > "$S"/fff-gone/bin/gone
find "$S"/fff-gone -exec setfattr -h -n security.selinux -v "$U" {} + # to be raised
VANISH=fff-gone loaded kernel :xdm_exec_t: > /dev/null 2> err || {
  cat err
  echo "FAIL: the run stopped"
  exit 1
}

# selinux-pre-switch (--add-only): the running generation g1 goes on running
# (`boot`, dry-activate, a switch that fails before its activation) while g2,
# its daemon another store path after an update, is labelled.
echo "== the pre-switch labels the next generation, and takes nothing from the running one"
mkdir -p "$S"/g1-pg/bin "$S"/g2-pg/bin "$S"/g3-nosel/bin
echo pg1 > "$S"/g1-pg/bin/postgres
echo pg2 > "$S"/g2-pg/bin/postgres
echo sys > "$S"/g3-nosel/bin/switch-to-configuration
# a single-file path with a label of its own that g1 and the system without
# labels share (a hook script, say)
echo hook > "$S"/g1-hook
for f in "$S"/g[123]-*; do # as born with two tiers
  find "$f" -exec setfattr -h -n security.selinux -v "$U" {} +
done
PG=system_u:object_r:postgresql_exec_t:s0
HOOK=system_u:object_r:xdm_exec_t:s0
printf '%s\t%s\n' "$PG" "$S"/g1-pg/bin/postgres "$HOOK" "$S"/g1-hook > manifest
printf '%s\n' "$S"/g1-pg "$S"/g1-hook > trusted
two > /dev/null # g1's activation
want "$S"/g1-pg/bin/postgres postgresql_exec_t
want "$S"/g1-hook xdm_exec_t
printf '%s\t%s\n' "$PG" "$S"/g2-pg/bin/postgres > manifest
echo "$S"/g2-pg > trusted
out=$(two --deep --add-only)
echo "$out"
case "$out" in *" stale_reset=0 "*) ;; *)
  echo "FAIL: reset something"
  exit 1
  ;;
esac
want "$S"/g2-pg/bin/postgres postgresql_exec_t
want "$S"/g1-pg/bin/postgres postgresql_exec_t
grep -q /g1-pg/bin/postgres state || {
  echo "FAIL: the running generation's label is no longer on record"
  exit 1
}
grep -q /g2-pg/bin/postgres state

echo "== ... also for a system without labels of its own: its closure is trusted"
: > manifest
: > trusted
two --deep --add-only --trust "$S"/g3-nosel --trust "$S"/g1-hook --trust "$S"/g1-pg > /dev/null
want "$S"/g3-nosel/bin/switch-to-configuration bin_t
want "$S"/g1-hook xdm_exec_t # neither raised nor repaired to the default
want "$S"/g1-pg/bin/postgres postgresql_exec_t
want "$S"/g2-pg/bin/postgres postgresql_exec_t

echo "== g2's activation (or boot) resets what g1 alone wanted"
printf '%s\t%s\n' "$PG" "$S"/g2-pg/bin/postgres > manifest
echo "$S"/g2-pg > trusted
two --deep > /dev/null
want "$S"/g1-pg/bin/postgres bin_t
want "$S"/g2-pg/bin/postgres postgresql_exec_t
if grep -q /g1-pg/ state; then
  echo "FAIL: still on record"
  exit 1
fi
echo "== a record line that is not well formed is dropped, its path left alone"
# (as an earlier version may have written it: the file carries the label on record)
SH=system_u:object_r:shadow_t:s0
echo secret > outside
setfattr -h -n security.selinux -v "$SH" outside
{
  printf '%s\t%s\n' "$PG" "$S"/g2-pg/bin/postgres
  printf '%s\t%s\n' "$SH" "$PWD"/outside "$SH" "$S"/g2-pg/../../outside "$SH" "$S/g2-pg/bin/x\r"
} > state
two --deep 2> err > /dev/null
want outside shadow_t
grep -q "rejected line" err || {
  echo "FAIL: not reported"
  exit 1
}
if grep -q outside state; then
  echo "FAIL: kept on record"
  exit 1
fi

echo "== a manifest line that is not well formed is dropped, the rest applied"
{
  printf '%s\t%s\n' "$PG" "$S"/g2-pg/bin/postgres
  printf '%s\t%s\n' "$SH" "$PWD"/outside
} > manifest
setfattr -h -n security.selinux -v "$T" "$S"/g2-pg/bin/postgres
# (not run(): its pipe would hide the exit status)
python3 -I "$AP" --store "$S" --state "$PWD"/state --tiers-state "$PWD"/tiers \
  --manifest manifest --default-context "$T" 2> err > /dev/null || {
  echo "FAIL: refused"
  cat err
  exit 1
}
grep -q "rejected line" err || {
  echo "FAIL: not reported"
  exit 1
}
want outside shadow_t
want "$S"/g2-pg/bin/postgres postgresql_exec_t

echo "== pre-switch to a generation whose manifest the old writer made"
# Before names were checked, compute-labels wrote any name: a tab, a carriage
# return, C1 controls, a Unicode line separator, a byte that is not UTF-8. The
# running system's labeller must apply the good lines of such a manifest, not
# refuse it, or a switch (--rollback) to that generation fails.
mkdir -p "$S"/g4-old/bin
good="$S"/g4-old/bin/good
echo good > "$good"
bad_names=("$(printf 'a\tb')" "$(printf 'a\rb')" "$(printf 'a\302\205b')" "$(printf 'a\342\200\250b')" "$(printf 'a\351b')")
for n in "${bad_names[@]}"; do echo bad > "$S/g4-old/bin/$n"; done
{
  printf '%s\t%s\n' "$PG" "$good"
  for n in "${bad_names[@]}"; do printf '%s\t%s\n' "$PG" "$S/g4-old/bin/$n"; done
} > manifest
python3 -I "$AP" --store "$S" --state "$PWD"/state --tiers-state "$PWD"/tiers \
  --manifest manifest --default-context "$T" --untrusted-context "$U" --trusted-paths trusted \
  --deep --add-only --trust "$S"/g4-old 2> err > /dev/null || {
  echo "FAIL: refused"
  cat err
  exit 1
}
want "$good" postgresql_exec_t
for n in "${bad_names[@]}"; do want "$S/g4-old/bin/$n" bin_t; done
[ "$(grep -c "rejected line" err)" = "${#bad_names[@]}" ] || {
  echo "FAIL: not every bad line reported"
  cat err
  exit 1
}
echo "OK"
