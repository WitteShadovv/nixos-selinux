#!/usr/bin/env bash
# Tier transitions of tools/apply-labels.py, without root and without SELinux:
#   unshare -Urm bash tests/applier-tiers.sh tools/apply-labels.py   (just test-applier)
# In a user namespace a tmpfs mounted there accepts security.* xattrs; the mount
# goes away with the namespace.
set -euo pipefail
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

# what links in a user's path lead to, outside the store: never touched
mkdir outside
echo secret > outside/f
ln -s "$PWD"/outside/f "$S"/bbb-user/bin/link
ln -s "$PWD"/outside "$S"/bbb-user/bin/linkdir
for f in outside outside/f; do
  setfattr -h -n security.selinux -v system_u:object_r:etc_t:s0 "$f"
done

lab() { getfattr -h --only-values -n security.selinux "$1" 2> /dev/null | cut -d: -f3; }
run() {
  python3 -I "$AP" --store "$S" --state "$PWD"/state --tiers-state "$PWD"/tiers \
    --manifest manifest --default-context "$T" "$@" | tail -1
}
two() { run --untrusted-context "$U" --trusted-paths trusted "$@"; }
want() {
  local got
  got=$(lab "$1") || true # (no label at all: a host without SELinux)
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

echo "== links are labelled themselves, not what they lead to"
want "$S"/bbb-user/bin/link nix_store_t
want "$S"/bbb-user/bin/linkdir nix_store_t
want "$PWD"/outside etc_t
want "$PWD"/outside/f etc_t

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

echo "== ... only in users' paths: a file they share with the system stays the system's"
# (one made before the system's path and one after: whatever order they are read in)
mkdir -p "$S"/p1-user "$S"/p2-sys "$S"/p3-user
for n in 1 3; do
  echo "shared $n" > "$S"/p2-sys/$n
  ln "$S"/p2-sys/$n "$S"/p$n-user/f
done
setfattr -h -n security.selinux -v "$T" "$S"/p2-sys
setfattr -h -n security.selinux -v system_u:object_r:default_t:s0 "$S"/p[13]-user "$S"/p[13]-user/f
cp trusted trusted.kept
echo "$S"/p2-sys >> trusted
two --deep > /dev/null
want "$S"/p1-user nix_store_t
want "$S"/p2-sys/1 bin_t
want "$S"/p2-sys/3 bin_t
mv trusted.kept trusted
rm -r "$S"/p1-user "$S"/p2-sys "$S"/p3-user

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
# (one whose type the loaded policy no longer knows is no use to anybody)
echo gone > "$S"/g1-pg/bin/gone
setfattr -h -n security.selinux -v system_u:object_r:unlabeled_t:s0 "$S"/g1-pg/bin/gone
printf 'system_u:object_r:gone_exec_t:s0\t%s\n' "$S"/g1-pg/bin/gone >> state
out=$(two --deep --add-only)
want "$S"/g1-pg/bin/gone bin_t
echo "$out"
case "$out" in *" stale_reset=1 "*) ;; *)
  echo "FAIL: reset something else"
  exit 1
  ;;
esac
want "$S"/g2-pg/bin/postgres postgresql_exec_t
want "$S"/g1-pg/bin/postgres postgresql_exec_t
# g2 has the hook too, and no label for it: `boot` leaves g1 its label ...
printf '%s\n' "$S"/g2-pg "$S"/g1-hook > trusted
two --deep --add-only > /dev/null
want "$S"/g1-hook xdm_exec_t
# ... a live switch does what g2 says, and still leaves g1's own programs theirs
cp state state.before
two --deep --live > /dev/null
want "$S"/g1-hook bin_t
want "$S"/g1-pg/bin/postgres postgresql_exec_t
if grep -q g1-hook state; then
  echo "FAIL: a label that was reset is still on record"
  exit 1
fi
setfattr -h -n security.selinux -v "$HOOK" "$S"/g1-hook
mv state.before state
# ... and with one tier the same
cp state state.before
run --trusted-paths trusted --live > /dev/null
want "$S"/g1-hook bin_t
want "$S"/g1-pg/bin/postgres postgresql_exec_t
setfattr -h -n security.selinux -v "$HOOK" "$S"/g1-hook
mv state.before state
echo "$S"/g2-pg > trusted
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

echo "== a manifest line for a path outside the store is not obeyed"
echo x > "$work"/beyond
printf '%s\t%s\n' "$PG" "$work"/beyond "$PG" "$S"/../beyond > manifest
two --deep --add-only > /dev/null
[ "$(lab "$work"/beyond)" != postgresql_exec_t ] || {
  echo "FAIL: a file outside the store was labelled"
  exit 1
}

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
echo secret > outside-file
setfattr -h -n security.selinux -v "$SH" outside-file
{
  printf '%s\t%s\n' "$PG" "$S"/g2-pg/bin/postgres
  printf '%s\t%s\n' "$SH" "$PWD"/outside-file "$SH" "$S"/g2-pg/../../outside-file "$SH" "$S/g2-pg/bin/x\r"
} > state
two --deep 2> err > /dev/null
want outside-file shadow_t
grep -q "rejected line" err || {
  echo "FAIL: not reported"
  exit 1
}
if grep -q outside-file state; then
  echo "FAIL: kept on record"
  exit 1
fi

echo "== a manifest line that is not well formed is dropped, the rest applied"
{
  printf '%s\t%s\n' "$PG" "$S"/g2-pg/bin/postgres
  printf '%s\t%s\n' "$SH" "$PWD"/outside-file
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
want outside-file shadow_t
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

# A damaged file system or a full disk: entries that cannot be read or
# labelled (BAD: a part of their path, comma separated) are left out and
# counted; init, sshd and login get their types all the same.
broken() {
  BAD=$1 python3 -I - "$AP" --store "$S" --state "$PWD"/state --tiers-state "$PWD"/tiers \
    --manifest manifest --default-context "$T" "${@:2}" <<'PY'
import errno, os, runpy, sys

bad = [x for x in os.environ["BAD"].split(",") if x]


def refuse(f, e):
    def g(path, *a, **kw):
        if isinstance(path, str) and any(b in path for b in bad):
            raise OSError(e, os.strerror(e), path)
        return f(path, *a, **kw)

    return g


real_setxattr = os.setxattr


def cut(path, name, value, *a, **kw):
    """The power goes right after the first label that is not a default one."""
    real_setxattr(path, name, value, *a, **kw)
    if b"init_exec_t" in value:
        os._exit(9)


if os.environ.get("CUT"):
    os.setxattr = cut
junk, real_getxattr = os.environ.get("JUNK"), os.getxattr


def damaged(path, *a, **kw):
    if junk and str(path).endswith(junk):
        return b"system_u:object_r:b\xff\xfen_t:s0\0"
    return real_getxattr(path, *a, **kw)


os.getxattr = refuse(damaged, errno.EIO)
os.setxattr = refuse(os.setxattr, errno.ENOSPC)
os.lstat = refuse(os.lstat, errno.EUCLEAN)
os.scandir = refuse(os.scandir, errno.EIO)
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
PY
}
echo "== entries that fail: the others are labelled, exit 1, the path done again later"
rm -f state tiers
mkdir -p "$S"/h1-sys/bin "$S"/h1-sys/lost "$S"/h2-sys/bin
echo init > "$S"/h1-sys/bin/init
echo eio > "$S"/h1-sys/bin/eio
echo deep > "$S"/h1-sys/lost/deep
echo sshd > "$S"/h2-sys/bin/sshd
echo eio > "$S"/h2-sys/bin/eio2
INIT=system_u:object_r:init_exec_t:s0
SSHD=system_u:object_r:sshd_exec_t:s0
printf '%s\t%s\n' "$SSHD" "$S"/h1-sys/bin/eio "$INIT" "$S"/h1-sys/bin/init "$SSHD" "$S"/h2-sys/bin/sshd > manifest
for args in "" "--deep"; do
  # shellcheck disable=SC2086
  if out=$(broken /bin/eio,/lost,/h3 $args 2> err); then
    echo "FAIL: exit 0 with entries left out"
    exit 1
  fi
  echo "$out"
  if grep Traceback err; then
    cat err
    exit 1
  fi
  grep -q "/h1-sys/bin/eio: " err
  want "$S"/h1-sys/bin/init init_exec_t
  want "$S"/h2-sys/bin/sshd sshd_exec_t
  want "$S"/h1-sys bin_t # a directory no domain may enter would lose all of it
  want "$S"/h1-sys/bin bin_t
  [ "$(lab "$S"/h1-sys/lost/deep)" != bin_t ] # (its label is that it was born with)
  if grep -q /bin/eio state; then
    echo "FAIL: recorded as applied"
    exit 1
  fi
done
run > /dev/null # the file system is well again
want "$S"/h1-sys/bin/eio sshd_exec_t
want "$S"/h1-sys/lost bin_t
want "$S"/h1-sys/lost/deep bin_t
want "$S"/h2-sys/bin/eio2 bin_t
out=$(run)
case "$out" in *" bulk_paths=0 deep_paths=0 "* | *" bulk_paths=0 "*) ;; *)
  echo "FAIL: still repeated: $out"
  exit 1
  ;;
esac
echo "== a label to take back that fails stays on record"
: > manifest
broken /h2-sys/bin/sshd > /dev/null 2>&1 && exit 1
want "$S"/h2-sys/bin/sshd sshd_exec_t
want "$S"/h1-sys/bin/init bin_t
grep -q /h2-sys/bin/sshd state
run > /dev/null
want "$S"/h2-sys/bin/sshd bin_t
echo "== lowering that fails is not on record as done"
echo "$S"/h1-sys > trusted
broken /h2-sys/bin/eio2 --untrusted-context "$U" --trusted-paths trusted --allow-lower > /dev/null 2>&1 && exit 1
mode one
want "$S"/h2-sys/bin/sshd nix_store_t
two --allow-lower > /dev/null
mode two
want "$S"/h2-sys/bin/eio2 nix_store_t
want "$S"/h2-sys nix_store_t
echo "== a full disk: no state, the labels all the same"
mkdir -p "$S"/h4-new
echo x > "$S"/h4-new/x
rm -rf state
mkdir state.tmp
echo "$S"/h4-new > trusted
printf '%s\t%s\n' "$INIT" "$S"/h4-new/x > manifest
two > /dev/null 2>&1 || :
want "$S"/h4-new/x init_exec_t
want "$S"/h4-new bin_t
rmdir state.tmp

echo "== the power goes between a label and its record: an older system resets it"
mkdir -p "$S"/h5-both/bin
echo d > "$S"/h5-both/bin/daemon
echo "$S"/h5-both > trusted
: > manifest
two > /dev/null
printf '%s\t%s\n' "$INIT" "$S"/h5-both/bin/daemon > manifest
CUT=1 broken "" --untrusted-context "$U" --trusted-paths trusted > /dev/null 2>&1 || :
want "$S"/h5-both/bin/daemon init_exec_t # (cut off after this label)
: > manifest
two > /dev/null
want "$S"/h5-both/bin/daemon bin_t

echo "== the power goes on the way to one tier: what was raised is lowered again"
want "$S"/h2-sys/bin/eio2 nix_store_t
printf '%s\t%s\n' "$INIT" "$S"/h5-both/bin/daemon > manifest
CUT=1 broken "" > /dev/null 2>&1 || :
want "$S"/h2-sys/bin/eio2 bin_t # (cut off after this label)
: > manifest
two --allow-lower > /dev/null # a boot of the system before it
want "$S"/h2-sys/bin/eio2 nix_store_t
want "$S"/h2-sys nix_store_t
want "$S"/h5-both/bin/daemon bin_t

echo "== what failed is not on record either (a full disk): the message says what to do"
mkdir -p "$S"/h6-new/bin state.redo.tmp
echo x > "$S"/h6-new/bin/enospc
for f in "$S"/h6-new{,/bin,/bin/enospc}; do # (whatever this machine gives new files)
  setfattr -h -n security.selinux -v "$U" "$f"
done
out=$(broken enospc 2>&1 || :)
case $out in
  *"selinux-relabel-store /run/current-system --deep"*) ;;
  *)
    echo "FAIL: no way out named: $out"
    exit 1
    ;;
esac
rmdir state.redo.tmp
run > /dev/null
want "$S"/h6-new/bin/enospc nix_store_t # (nothing looks again by itself)
run --deep > /dev/null # (what that command runs)
want "$S"/h6-new/bin/enospc bin_t

# --register-links: the labeller enters the system's files into .links itself,
# as the optimiser would, so that no copy a user adds can take their place (and
# their label with it).
one() { [ "$(stat -c %i "$1")" = "$(stat -c %i "$2")" ] || {
  echo "FAIL: $1 and $2 are not one file"
  exit 1
}; }
# Nix's own hash of a file (nix-hash --type sha256 --base32), not ours twice
echo hello > hello
[ "$(python3 -I "$AP" --hash-file hello)" = 04zwf782yjwnh3q6hz5izfd6jyip8kgw6g6yj43fiqhbyhdd0dqw ] || {
  echo "FAIL: --hash-file is not Nix's hash"
  exit 1
}
chmod +x hello
[ "$(python3 -I "$AP" --hash-file hello)" = 1yhh619m3cy1mird7f0l7zsmiv9rayqn075zinda2g7rscwn0hv5 ] || {
  echo "FAIL: --hash-file is not Nix's hash of a program"
  exit 1
}
entry() { echo "$S/.links/$(python3 -I "$AP" --hash-file "$1")"; }
twin() { # the optimiser, on a copy a user added: a link to the entry in .links
  cp -p "$1" "$2"
  setfattr -h -n security.selinux -v "$U" "$2"
  ln -f "$(entry "$2")" "$2"
}
echo "== canonical copies: a user's copy cannot take the place of the system's file"
rm -rf "$S" state state.links tiers
mkdir -p "$S"/aaa-sys/bin "$S"/bbb-user/bin "$S"/.links
echo svc > "$S"/aaa-sys/bin/svc
echo lib > "$S"/aaa-sys/bin/lib
echo lib2 > "$S"/aaa-sys/bin/lib2
echo svc2 > "$S"/aaa-sys/bin/svc2
# somebody's copies of these are the canonical ones already
for f in lib2 svc2; do
  cp -p "$S"/aaa-sys/bin/$f "$S"/bbb-user/bin/$f
  ln "$S"/bbb-user/bin/$f "$(entry "$S"/bbb-user/bin/$f)"
done
SVC=system_u:object_r:httpd_exec_t:s0
printf '%s\t%s\n' "$SVC" "$S"/aaa-sys/bin/svc "$SVC" "$S"/aaa-sys/bin/svc2 > manifest
echo "$S"/aaa-sys > trusted
# a run that was killed between its two steps; and the store's directories keep
# their time, which Nix sets to 1
# (and every empty file of an optimised store is one inode: no special label)
: > "$S"/aaa-sys/bin/empty
ln "$S"/aaa-sys/bin/empty "$S"/bbb-user/bin/empty
printf '%s\t%s\n' "$SVC" "$S"/aaa-sys/bin/empty >> manifest
: > "$S"/.tmp-selinux-link-1
touch -d @1 "$S"/aaa-sys/bin
two --register-links > /dev/null
[ ! -e "$S"/.tmp-selinux-link-1 ] || { echo "FAIL: a killed run's file stays"; exit 1; }
[ "$(stat -c %Y "$S"/aaa-sys/bin)" = 1 ] || { echo "FAIL: a directory's time changed"; exit 1; }
want "$S"/.links nix_store_t
want "$S"/bbb-user/bin/empty nix_store_t
for f in svc svc2 lib lib2; do one "$S"/aaa-sys/bin/$f "$(entry "$S"/aaa-sys/bin/$f)"; done
one "$S"/aaa-sys/bin/lib2 "$S"/bbb-user/bin/lib2
want "$S"/aaa-sys/bin/svc httpd_exec_t
want "$S"/aaa-sys/bin/svc2 httpd_exec_t
want "$S"/aaa-sys/bin/lib bin_t
want "$S"/aaa-sys/bin/lib2 bin_t
for f in svc lib; do
  twin "$S"/aaa-sys/bin/$f "$S"/bbb-user/bin/$f
  one "$S"/aaa-sys/bin/$f "$S"/bbb-user/bin/$f
done
want "$S"/aaa-sys/bin/svc httpd_exec_t
want "$S"/aaa-sys/bin/lib bin_t
out=$(two --register-links --deep)
case "$out" in *" links_made=0 links_adopted=0"*) ;; *)
  echo "FAIL: not settled: $out"
  exit 1
  ;;
esac
# The record of earlier runs is a file on disk: cut off by a crash, or written
# by someone who should not. The labeller runs as root and must do no more
# than reset special labels inside the store.
echo "== a record that names what this tool never labelled"
ln -s "$PWD"/outside "$S"/aaa-sys/lead-out
echo planted > "$S"/bbb-user/bin/planted
setfattr -h -n security.selinux -v "$U" "$S"/bbb-user/bin/planted
E=system_u:object_r:etc_t:s0
{
  cat state
  printf '%s\t%s\n' "$E" "$PWD"/outside/f "$E" "$S"/../beyond/f \
    "$E" "$S"/aaa-sys/lead-out/f "$E" "$S"/.. "$U" "$S"/bbb-user/bin/planted
} > state.new
mv state.new state
setfattr -h -n security.selinux -v "$E" "$PWD"
two
want "$PWD" etc_t
want "$PWD"/outside/f etc_t
want "$S"/bbb-user/bin/planted nix_store_t

echo "== damaged records"
for f in state state.links state.redo tiers; do
  for bad in 'no tab here\n' '\0\0\0\0' "x\t$S/a\0b\n" 'x\t/y\n' '\377\376\n'; do
    # shellcheck disable=SC2059 # the escapes are the point
    printf "$bad" > "$f"
    python3 -I "$AP" --store "$S" --state "$PWD"/state --tiers-state "$PWD"/tiers \
      --manifest manifest --default-context "$T" --untrusted-context "$U" \
      --trusted-paths trusted --register-links > out 2>&1 || {
      echo "FAIL: $f with '$bad'"
      tail -3 out
      exit 1
    }
  done
done

echo "== --brief: a sentence if something changed, else nothing"
two > /dev/null
echo new > "$S"/aaa-sys/bin/new
setfattr -h -n security.selinux -v "$E" "$S"/aaa-sys/bin/svc
for want in "SELinux: labelled 1 file(s) in the store" ""; do
  got=$(two --brief)
  [ "$got" = "$want" ] || {
    echo "FAIL: '$got', wanted '$want'"
    exit 1
  }
done
echo "== a full disk: a few lines on the console, not one for each file"
mkdir full
mount -t tmpfs -o nr_inodes=300 none full
F=$PWD/full/store
mkdir -p "$F"/aaa-sys/bin "$F"/.links
for i in $(seq 250); do echo "$i" > "$F/aaa-sys/bin/$i"; done
n=0
while { : > full/fill$n; } 2> /dev/null; do n=$((n + 1)); done
echo "$F"/aaa-sys > trusted-full
: > manifest-full
python3 -I "$AP" --store "$F" --state "$PWD"/state-full --tiers-state "$PWD"/tiers-full \
  --manifest manifest-full --default-context "$T" --untrusted-context "$U" \
  --trusted-paths trusted-full --register-links > /dev/null 2> full-messages || true
if [ "$(wc -l < full-messages)" -ge 50 ] || ! grep -q "not entered into" full-messages; then
  echo "FAIL: $(wc -l < full-messages) lines of messages"
  exit 1
fi

echo "== the optimiser's repair, for a system switched from meanwhile: the new one's labels stay"
O=$PWD/after
mkdir -p "$O"/shared/bin
echo tool > "$O"/shared/bin/tool
echo "$O"/shared > trusted-after
: > manifest-old
printf '%s\t%s\n' system_u:object_r:su_exec_t:s0 "$O"/shared/bin/tool > manifest-new
after() {
  python3 -I "$AP" --store "$O" --state "$PWD"/state-after --tiers-state "$PWD"/tiers-after \
    --default-context "$T" --untrusted-context "$U" --trusted-paths trusted-after "$@" > /dev/null
}
after --manifest manifest-old --allow-lower
after --manifest manifest-new --live --deep
after --manifest manifest-old --add-only --deep # what nix-optimise.service runs
S=$O want "$O"/shared/bin/tool su_exec_t

# Nix makes identical files one inode (nix.optimise, auto-optimise-store), so
# what a path of its own is labelled as is also the label of every copy.
echo "== a user's copy of a daemon's program: the running daemon keeps its label"
rm -rf "$S" state state.links state.redo tiers
mkdir -p "$S"/g1-pg/bin "$S"/g2-pg/bin "$S"/.links
echo pg1 > "$S"/g1-pg/bin/postgres
echo pg2 > "$S"/g2-pg/bin/postgres
printf '%s\t%s\n' "$PG" "$S"/g1-pg/bin/postgres > manifest
echo "$S"/g1-pg > trusted
two --register-links --allow-lower > /dev/null
twin "$S"/g1-pg/bin/postgres "$S"/u-pg # (`nix-store --add`: a file, no directory)
one "$S"/g1-pg/bin/postgres "$S"/u-pg
printf '%s\t%s\n' "$PG" "$S"/g2-pg/bin/postgres > manifest
echo "$S"/g2-pg > trusted
two --register-links --deep --add-only > /dev/null # the pre-switch, also of `boot`
want "$S"/g1-pg/bin/postgres postgresql_exec_t
# ... also when the next generation has such a copy, with no label for it
echo "$S"/u-pg >> trusted
two --register-links --deep --add-only > /dev/null
want "$S"/g1-pg/bin/postgres postgresql_exec_t

echo "== a boot without a script that had a label: a copy of it in the system stays the system's"
mkdir -p "$S"/g3-sys/bin
echo hook > "$S"/g1-hook
echo hook > "$S"/g3-sys/bin/hook
printf '%s\t%s\n' "$HOOK" "$S"/g1-hook > manifest
printf '%s\n' "$S"/g1-hook "$S"/g3-sys > trusted
two --register-links --allow-lower > /dev/null
one "$S"/g1-hook "$S"/g3-sys/bin/hook
want "$S"/g3-sys/bin/hook xdm_exec_t
: > manifest
echo "$S"/g3-sys > trusted
two --register-links --allow-lower > /dev/null
want "$S"/g3-sys/bin/hook bin_t

echo "== the power goes when a path on record has just got another label: still reset"
echo job > "$S"/g3-sys/bin/job
printf '%s\t%s\n' "$HOOK" "$S"/g3-sys/bin/job > manifest
two > /dev/null
printf '%s\t%s\n' "$INIT" "$S"/g3-sys/bin/job > manifest
CUT=1 broken "" --untrusted-context "$U" --trusted-paths trusted > /dev/null 2>&1 || :
want "$S"/g3-sys/bin/job init_exec_t # (cut off after this label)
: > manifest
two --allow-lower > /dev/null
want "$S"/g3-sys/bin/job bin_t

echo "== a label that is no text (a damaged file system): this path is repaired, the others labelled"
echo unit > "$S"/i1-junk
echo sshd > "$S"/i2-sshd
SSHD=system_u:object_r:sshd_exec_t:s0
printf '%s\t%s\n' "$SSHD" "$S"/i2-sshd > manifest
JUNK=/i1-junk broken "" > /dev/null
want "$S"/i1-junk bin_t
want "$S"/i2-sshd sshd_exec_t

echo "OK"
