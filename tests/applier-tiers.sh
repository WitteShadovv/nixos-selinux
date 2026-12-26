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

lab() { getfattr -h --only-values -n security.selinux "$1" 2> /dev/null | cut -d: -f3; }
run() {
  python3 -I "$AP" --store "$S" --state "$PWD"/state --tiers-state "$PWD"/tiers \
    --manifest manifest --default-context "$T" "$@" | tail -1
}
two() { run --untrusted-context "$U" --trusted-paths trusted "$@"; }
want() {
  local got
  got=$(lab "$1") || true # (no label at all)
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
    --tiers-state "$PWD"/tiers --manifest manifest --default-context "$T" "${@:3}" <<'PY'
import errno, os, runpy, sys

refuse = os.environ["REFUSE"].encode()
known = os.environ.get("KNOWN", "").encode()
vanish = os.environ.get("VANISH", "")
raw = os.environ.get("RAW", "")
real_getxattr, real_setxattr = os.getxattr, os.setxattr
real_open, real_write, real_exists = os.open, os.write, os.path.exists
checks = set()


def getxattr(path, name, *a, **kw):
    # a context the policy does not know reads as unlabeled_t (no mac_admin;
    # RAW: with it, as it is on disk)
    value = real_getxattr(path, name, *a, **kw)
    if name == "security.selinux" and refuse in value and not raw:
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

# The record of earlier runs is a file on disk. The labeller acts on it as
# root, so it must do no more than reset special labels inside the store.
echo "== a record entry reached through a link out of the store: left alone"
mkdir -p outdir
echo f > outdir/f
setfattr -h -n security.selinux -v "$SH" outdir/f
ln -s "$PWD"/outdir "$S"/g4-old/lead-out
{
  cat state
  printf '%s\t%s\n' "$SH" "$S"/g4-old/lead-out/f
} > state.new
mv state.new state
two > /dev/null 2> err
want outdir/f shadow_t
grep -q "lead-out/f is not in" err || {
  echo "FAIL: not reported"
  cat err
  exit 1
}

echo "== a record entry with the untrusted label: not raised by the reset"
mkdir -p "$S"/j1-user
echo planted > "$S"/j1-user/planted
find "$S"/j1-user -exec setfattr -h -n security.selinux -v "$U" {} +
printf '%s\t%s\n' "$U" "$S"/j1-user/planted >> state
two > /dev/null
want "$S"/j1-user/planted nix_store_t

# Nix makes identical files one inode (nix.optimise, auto-optimise-store), so
# the label of a path of the manifest is also the label of every copy of it.
echo "== a user's copy of a daemon's program: the daemon keeps its label"
rm -rf "$S" state state.links state.redo tiers
mkdir -p "$S"/k1-pg/bin "$S"/k2-pg/bin "$S"/.links
echo pg1 > "$S"/k1-pg/bin/postgres
echo pg2 > "$S"/k2-pg/bin/postgres
INIT=system_u:object_r:init_exec_t:s0
SSHD=system_u:object_r:sshd_exec_t:s0
printf '%s\t%s\n' "$PG" "$S"/k1-pg/bin/postgres > manifest
echo "$S"/k1-pg > trusted
two --register-links --allow-lower > /dev/null
# `nix-store --add` of a copy (a file, no directory), made one inode with it
ln "$S"/k1-pg/bin/postgres "$S"/u-pg
printf '%s\t%s\n' "$PG" "$S"/k2-pg/bin/postgres > manifest
echo "$S"/k2-pg > trusted
two --register-links --deep --add-only > /dev/null # the pre-switch
want "$S"/k1-pg/bin/postgres postgresql_exec_t
# ... also when the next generation has the copy, with no label for it
echo "$S"/u-pg >> trusted
two --register-links --deep --add-only > /dev/null
want "$S"/k1-pg/bin/postgres postgresql_exec_t

echo "== a labelled script leaves, one inode with a file of the system: the system's"
mkdir -p "$S"/k3-sys/bin
echo hook > "$S"/k1-hook
printf '%s\t%s\n' "$HOOK" "$S"/k1-hook > manifest
printf '%s\n' "$S"/k1-hook "$S"/k3-sys > trusted
two --register-links > /dev/null
ln "$S"/k1-hook "$S"/k3-sys/bin/hook
: > manifest
echo "$S"/k3-sys > trusted
two --register-links --allow-lower > /dev/null
want "$S"/k3-sys/bin/hook bin_t

echo "== cut off just after a path on record got another label: still reset"
echo job > "$S"/k3-sys/bin/job
printf '%s\t%s\n' "$HOOK" "$S"/k3-sys/bin/job > manifest
two > /dev/null
setfattr -h -n security.selinux -v "$INIT" "$S"/k3-sys/bin/job # what the cut-off run set
: > manifest
two > /dev/null
want "$S"/k3-sys/bin/job bin_t

# A damaged file system or a full disk: entries that cannot be read or
# labelled (BAD: parts of their paths, comma separated) are left out and
# counted; init, sshd and login get their types all the same. CUT=n stops
# the run (as a power cut) after its n-th label; JUNK gives the path that
# ends in it a label that is no text; SETERR: only labels are refused, with
# that error.
broken() {
  BAD=$1 python3 -I - "$AP" --store "$S" --state "$PWD"/state --tiers-state "$PWD"/tiers \
    --manifest manifest --default-context "$T" "${@:2}" << 'PY'
import errno, os, runpy, sys

bad = [x for x in os.environ["BAD"].split(",") if x]
cut = int(os.environ.get("CUT") or 0)
junk = os.environ.get("JUNK")
real_getxattr, real_setxattr = os.getxattr, os.setxattr
labelled = 0


def refuse(f, e):
    def g(path, *a, **kw):
        if isinstance(path, str) and any(b in path for b in bad):
            raise OSError(e, os.strerror(e), path)
        return f(path, *a, **kw)

    return g


def getxattr(path, *a, **kw):
    if junk and str(path).endswith(junk):
        return b"system_u:object_r:b\xff\xfen_t:s0\0"
    return real_getxattr(path, *a, **kw)


def setxattr(path, name, *a, **kw):
    global labelled
    real_setxattr(path, name, *a, **kw)
    labelled += 1
    if cut and labelled >= cut:
        os._exit(9)


seterr = os.environ.get("SETERR")
os.setxattr = refuse(setxattr, getattr(errno, seterr or "ENOSPC"))
if seterr:  # (only the labels are refused)
    os.getxattr = getxattr
else:
    os.getxattr = refuse(getxattr, errno.EIO)
    os.lstat = refuse(os.lstat, errno.EUCLEAN)
    os.scandir = refuse(os.scandir, errno.EIO)
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
PY
}
# A switch (--in-use: the manifest of the system switched from, and of the
# booted one): what those labelled is still used, Home Manager's user units
# until its sd-switch has stopped them, the running kernel's modules until the
# next boot.
stat_is() { # LINE NAME VALUE
  case "$1" in *" $2=$3 "*) ;; *)
    echo "FAIL: not $2=$3: $1"
    exit 1
    ;;
  esac
}
on_record() { grep -q "	$1$" state || {
  echo "FAIL: $1 is not on record"
  exit 1
}; }
off_record() { if grep -q "	$1$" state; then
  echo "FAIL: $1 is still on record"
  exit 1
fi; }
UNIT=system_u:object_r:systemd_unit_file_t:s0
KO=system_u:object_r:modules_object_t:s0
# apply SYSTEM OPTIONS: SYSTEM's manifest and closure, as its apply-labels
apply() {
  local system=$1
  shift
  python3 -I "$AP" --store "$S" --state "$PWD"/state --tiers-state "$PWD"/tiers --register-links \
    --manifest "$system".m --trusted-paths "$system".c --default-context "$T" "${TIER[@]}" "$@" 2> err | tail -1
}
for tier in two one; do
  TIER=()
  [ $tier = one ] || TIER=(--untrusted-context "$U" --deep)
  echo "== $tier tier(s): a switch keeps the labels of the system it switches from"
  rm -rf "$S" state state.links state.redo tiers
  mkdir -p "$S"/q1-unit "$S"/q2-unit "$S"/q1-mod "$S"/q3-pkg "$S"/.links
  echo unit1 > "$S"/q1-unit/hm.service
  echo unit2 > "$S"/q2-unit/hm.service
  echo ko > "$S"/q1-mod/x.ko
  echo both > "$S"/q3-pkg/other
  echo gone > "$S"/q3-pkg/plain
  echo hook > "$S"/q1-hook # (a store path that is a file)
  # A's manifest and closure, and B's, which has no label for q3-pkg/plain and
  # another one for q3-pkg/other
  printf '%s\t%s\n' "$UNIT" "$S"/q1-unit/hm.service "$KO" "$S"/q1-mod/x.ko "$HOOK" "$S"/q1-hook \
    "$PG" "$S"/q3-pkg/other "$PG" "$S"/q3-pkg/plain > A.m
  printf '%s\n' "$S"/q1-unit "$S"/q1-mod "$S"/q1-hook "$S"/q3-pkg > A.c
  printf '%s\t%s\n' "$UNIT" "$S"/q2-unit/hm.service "$SSHD" "$S"/q3-pkg/other > B.m
  printf '%s\n' "$S"/q2-unit "$S"/q3-pkg > B.c
  apply A > /dev/null
  [ $tier = one ] || apply B --add-only > /dev/null # the pre-switch
  out=$(apply B --in-use A.m --in-use A.m)
  echo "$out"
  stat_is "$out" in_use_kept 3
  stat_is "$out" stale_reset 1
  want "$S"/q1-unit/hm.service systemd_unit_file_t
  want "$S"/q1-mod/x.ko modules_object_t
  want "$S"/q1-hook xdm_exec_t
  want "$S"/q2-unit/hm.service systemd_unit_file_t
  # B's closure has these two, so B says what label they get
  want "$S"/q3-pkg/other sshd_exec_t
  want "$S"/q3-pkg/plain bin_t
  for f in q1-unit/hm.service q1-mod/x.ko q1-hook q2-unit/hm.service; do on_record "$S"/$f; done
  off_record "$S"/q3-pkg/plain

  echo "== ... B again, where A is the booted system: still kept"
  out=$(apply B --in-use B.m --in-use A.m)
  stat_is "$out" in_use_kept 3
  stat_is "$out" links_adopted 0
  want "$S"/q1-mod/x.ko modules_object_t

  echo "== ... back to A: B's label stays until the next run"
  out=$(apply A --in-use B.m --in-use A.m)
  stat_is "$out" in_use_kept 1
  want "$S"/q2-unit/hm.service systemd_unit_file_t
  want "$S"/q3-pkg/other postgresql_exec_t
  want "$S"/q3-pkg/plain postgresql_exec_t
  apply A --in-use A.m --in-use A.m > /dev/null
  want "$S"/q2-unit/hm.service bin_t
  off_record "$S"/q2-unit/hm.service

  echo "== ... a boot into B, or a switch from a system without the module: all reset"
  apply B --in-use A.m > /dev/null
  want "$S"/q1-unit/hm.service systemd_unit_file_t
  out=$(apply B)
  stat_is "$out" in_use_kept 0
  for f in q1-unit/hm.service q1-mod/x.ko q1-hook; do
    want "$S"/$f bin_t
    off_record "$S"/$f
  done

  echo "== ... cut off, then again: kept, and reset later"
  apply A > /dev/null
  CUT=1 broken "" --manifest B.m --trusted-paths B.c --in-use A.m "${TIER[@]}" > /dev/null 2>&1 || :
  want "$S"/q1-unit/hm.service systemd_unit_file_t
  # (A's label for it, which B's run replaces when it is done)
  on_record "$S"/q2-unit/hm.service
  grep -qxF "$PG	$S/q3-pkg/other" state || {
    echo "FAIL: a cut-off run replaced a line on record"
    exit 1
  }
  apply B --in-use A.m > /dev/null
  grep -qxF "$SSHD	$S/q3-pkg/other" state
  want "$S"/q1-unit/hm.service systemd_unit_file_t
  want "$S"/q3-pkg/other sshd_exec_t
  apply B > /dev/null
  want "$S"/q1-unit/hm.service bin_t

  echo "== ... cut off after any of its labels, then the other system: none is left"
  n=0 cut=9
  while [ $cut = 9 ]; do
    n=$((n + 1)) cut=0
    apply B > /dev/null
    CUT=$n broken "" --manifest A.m --trusted-paths A.c "${TIER[@]}" > /dev/null 2>&1 || cut=$?
    apply B > /dev/null
    for f in q1-unit/hm.service q1-mod/x.ko q1-hook q3-pkg/plain; do
      want "$S"/$f bin_t
      off_record "$S"/$f
    done
    want "$S"/q3-pkg/other sshd_exec_t
  done
  [ $cut = 0 ] && [ $n -gt 5 ] || {
    echo "FAIL: exit $cut after $n rounds"
    exit 1
  }

  echo "== ... --force and --deep leave them alone too"
  apply A > /dev/null
  apply B --in-use A.m --force --deep > /dev/null
  want "$S"/q1-hook xdm_exec_t
  want "$S"/q1-unit/hm.service systemd_unit_file_t

  echo "== ... one inode with a file of B: B's; with a user's copy: kept"
  apply A > /dev/null
  ln "$S"/q1-mod/x.ko "$S"/q2-unit/copy
  ln "$S"/q1-unit/hm.service "$S"/u-copy
  apply B --in-use A.m > /dev/null
  want "$S"/q2-unit/copy bin_t
  off_record "$S"/q1-mod/x.ko
  want "$S"/q1-unit/hm.service systemd_unit_file_t
  rm "$S"/q2-unit/copy "$S"/u-copy

  echo "== ... also without an entry in .links (canonicalLinks off, or .links deleted)"
  apply A > /dev/null
  rm -r "$S"/.links # (the record of what was entered stays)
  mkdir "$S"/.links
  ln "$S"/q1-mod/x.ko "$S"/q2-unit/copy
  python3 -I "$AP" --store "$S" --state "$PWD"/state --tiers-state "$PWD"/tiers --manifest B.m \
    --trusted-paths B.c --default-context "$T" "${TIER[@]}" --in-use A.m > /dev/null
  want "$S"/q2-unit/copy bin_t
  want "$S"/q1-unit/hm.service systemd_unit_file_t
  rm "$S"/q2-unit/copy

  # C was built and not switched to (`nixos-rebuild boot`: the pre-switch), and
  # has A's unit under another store path. Then the switch to B.
  echo "== ... one inode with a path on record that no system in use has: kept, both on record"
  apply A > /dev/null
  mkdir "$S"/q0-unit
  ln "$S"/q1-unit/hm.service "$S"/q0-unit/hm.service
  printf '%s\t%s\n' "$UNIT" "$S"/q0-unit/hm.service > C.m
  echo "$S"/q0-unit > C.c
  apply C --add-only > /dev/null
  apply B --in-use A.m > /dev/null
  want "$S"/q1-unit/hm.service systemd_unit_file_t
  on_record "$S"/q0-unit/hm.service
  # (A is collected, and the inode lives on under C's name)
  rm "$S"/q1-unit/hm.service
  apply B > /dev/null
  want "$S"/q0-unit/hm.service bin_t
  off_record "$S"/q0-unit/hm.service
  rm -r "$S"/q0-unit
  echo unit1 > "$S"/q1-unit/hm.service

  echo "== ... collected: no longer on record"
  apply A > /dev/null
  rm -r "$S"/q1-unit
  apply B --in-use A.m > /dev/null
  off_record "$S"/q1-unit/hm.service
  on_record "$S"/q1-mod/x.ko
  mkdir "$S"/q1-unit
  echo unit1 > "$S"/q1-unit/hm.service

  echo "== ... a manifest that cannot be read: labelled all the same, nothing kept"
  apply A > /dev/null
  apply B --in-use "$PWD"/no-such-manifest > /dev/null
  grep -q "no-such-manifest: No such file or directory; its labels are not kept" err || {
    cat err
    echo "FAIL: not reported"
    exit 1
  }
  want "$S"/q1-unit/hm.service bin_t
  want "$S"/q2-unit/hm.service systemd_unit_file_t
done

# Which files of the new system are one inode with one that is kept: looked up
# by the names of their packages first. With one tier nothing else walks the
# closure, which has some 500000 files. (q9-big/deep fails the run that does.)
echo "== ... the new system's closure is walked only if nothing else says where a link is"
mkdir -p "$S"/q9-big/deep "$S"/q0-unit
echo "$S"/q9-big >> B.c
switch_unwalked() { # the switch from A to B
  broken /q9-big/deep --manifest B.m --trusted-paths B.c --in-use A.m > /dev/null 2> err || {
    cat err
    echo "FAIL: walked"
    exit 1
  }
}
u="$S"/q1-unit/hm.service
apply A > /dev/null
switch_unwalked
want "$u" systemd_unit_file_t
# an older generation has the same unit
apply A > /dev/null
ln "$u" "$S"/q0-unit/hm.service
switch_unwalked
want "$u" systemd_unit_file_t
rm "$S"/q0-unit/hm.service
# ... in another version of its package
apply A > /dev/null
mkdir "$S"/q0-unit-1.2
ln "$u" "$S"/q0-unit-1.2/hm.service
switch_unwalked
want "$u" systemd_unit_file_t
rm -r "$S"/q0-unit-1.2
# the new system has it as well, with the same label
apply A > /dev/null
ln "$u" "$S"/q9-big/same.service
cp B.m B.m.before
printf '%s\t%s\n' "$UNIT" "$S"/q9-big/same.service >> B.m
switch_unwalked
want "$u" systemd_unit_file_t
mv B.m.before B.m
rm "$S"/q9-big/same.service
# ... under the same name, without a label of its own: the default, at once
apply A > /dev/null
ln "$u" "$S"/q0-unit/hm.service
cp B.c B.c.before
echo "$S"/q0-unit >> B.c
switch_unwalked
want "$u" bin_t
off_record "$u"
mv B.c.before B.c
rm -r "$S"/q0-unit
# an empty file is one inode with every other, and never has a label
apply A > /dev/null
: > "$S"/q1-unit/empty
for i in 1 2 3; do ln "$S"/q1-unit/empty "$S"/u-empty$i; done
setfattr -h -n security.selinux -v "$T" "$S"/q1-unit/empty
printf '%s\t%s\n' "$UNIT" "$S"/q1-unit/empty >> A.m
printf '%s\t%s\n' "$UNIT" "$S"/q1-unit/empty >> state
switch_unwalked
want "$u" systemd_unit_file_t
sed -i '/empty/d' A.m
rm "$S"/q1-unit/empty "$S"/u-empty?

echo "== ... a label the loaded policy does not know: reset at once"
apply A > /dev/null
cp B.m manifest
# (it reads as unlabeled_t, or as it is where the labeller has mac_admin, which
# only the policy check tells from a label to keep)
for how in "kernel " "denied " "kernel raw"; do
  setfattr -h -n security.selinux -v "$HOOK" "$S"/q1-hook
  cp A.m state
  RAW=${how#* } loaded "${how% *}" :xdm_exec_t: --in-use A.m > /dev/null
  want "$S"/q1-hook bin_t
  off_record "$S"/q1-hook
  want "$S"/q1-unit/hm.service systemd_unit_file_t
done

# The optimiser makes identical files of several systems one inode, and a
# user's copy as well. What is on record has to outlive each of its names.
for tier in two one; do
  TIER=()
  [ $tier = one ] || TIER=(--untrusted-context "$U" --deep)
  new_modules() { # systems 1 to 4 with a module each, those of 1 and 2 identical
    rm -rf "$S" state state.links state.redo tiers
    mkdir -p "$S"/.links "$S"/u-dir # (a user's store path)
    for n in 1 2 3 4; do
      mkdir "$S"/r$n-mod
      echo ko$n > "$S"/r$n-mod/x.ko
      printf '%s\t%s\n' "$KO" "$S"/r$n-mod/x.ko > $n.m
      echo "$S"/r$n-mod > $n.c
    done
    echo ko1 > "$S"/r2-mod/x.ko
    entry="$S"/.links/$(python3 -I "$AP" --hash-file "$S"/r1-mod/x.ko)
  }

  echo "== $tier tier(s): the booted system's file is one inode with the next system's: kept until the boot"
  new_modules
  apply 1 > /dev/null
  ln -f "$S"/r1-mod/x.ko "$S"/r2-mod/x.ko
  apply 2 --in-use 1.m --in-use 1.m > /dev/null
  on_record "$S"/r1-mod/x.ko
  apply 3 --in-use 2.m --in-use 1.m > /dev/null
  apply 4 --in-use 3.m --in-use 1.m > /dev/null
  want "$S"/r1-mod/x.ko modules_object_t
  want "$S"/r3-mod/x.ko modules_object_t
  apply 4 > /dev/null
  want "$S"/r1-mod/x.ko bin_t
  want "$S"/r3-mod/x.ko bin_t
  want "$S"/r4-mod/x.ko modules_object_t
  [ "$(wc -l < state)" = 1 ] || {
    cat state
    echo "FAIL: more on record than the system's label"
    exit 1
  }

  echo "== ... the next system is collected, the file of the one before it lives on: reset"
  new_modules
  apply 1 > /dev/null
  ln -f "$S"/r1-mod/x.ko "$S"/r2-mod/x.ko
  apply 2 --in-use 1.m --in-use 4.m > /dev/null
  apply 3 --in-use 2.m --in-use 4.m > /dev/null
  want "$S"/r1-mod/x.ko modules_object_t
  rm -r "$S"/r2-mod
  apply 3 --in-use 4.m > /dev/null
  want "$S"/r1-mod/x.ko bin_t
  off_record "$S"/r1-mod/x.ko
  off_record "$entry"

  echo "== ... a system is collected, a user's copy of its file lives on: reset"
  new_modules
  apply 1 --in-use 4.m > /dev/null
  ln "$S"/r1-mod/x.ko "$S"/u-dir/copy
  out=$(apply 4 --in-use 1.m --in-use 4.m)
  stat_is "$out" in_use_kept 1
  want "$S"/u-dir/copy modules_object_t
  on_record "$entry"
  out=$(apply 4 --in-use 1.m --in-use 4.m) # (the same switch again)
  stat_is "$out" in_use_kept 1
  on_record "$entry"
  rm -r "$S"/r1-mod
  apply 4 --in-use 4.m > /dev/null
  want "$S"/u-dir/copy bin_t
  off_record "$entry"

  echo "== ... a system is collected and Nix has deleted the entry in .links: nothing left"
  apply 3 > /dev/null
  apply 4 --in-use 3.m > /dev/null
  entry="$S"/.links/$(python3 -I "$AP" --hash-file "$S"/r3-mod/x.ko)
  on_record "$entry"
  rm -r "$S"/r3-mod "$entry"
  apply 4 --in-use 4.m > /dev/null
  [ ! -s err ] && [ "$(wc -l < state)" = 1 ] || {
    cat err state
    echo "FAIL: reported, or still on record"
    exit 1
  }

  echo "== ... the entry in .links is another file's: not on record, its label left alone"
  new_modules
  apply 1 > /dev/null
  rm "$entry"
  echo ko1 > "$entry"
  setfattr -h -n security.selinux -v "$HOOK" "$entry"
  apply 4 --in-use 1.m > /dev/null
  off_record "$entry"
  want "$S"/r1-mod/x.ko modules_object_t
  apply 4 > /dev/null
  want "$entry" xdm_exec_t
  want "$S"/r1-mod/x.ko bin_t

  echo "== ... there is no entry in .links: made with --register-links only"
  apply 1 > /dev/null
  ln "$S"/r1-mod/x.ko "$S"/u-dir/copy
  rm "$S"/.links/*
  python3 -I "$AP" --store "$S" --state "$PWD"/state --tiers-state "$PWD"/tiers --manifest 4.m \
    --trusted-paths 4.c --default-context "$T" "${TIER[@]}" --in-use 1.m > /dev/null
  want "$S"/r1-mod/x.ko modules_object_t
  off_record "$entry"
  [ ! -e "$entry" ]
  apply 4 --in-use 1.m > /dev/null
  on_record "$entry"
  [ "$entry" -ef "$S"/r1-mod/x.ko ]
  rm -r "$S"/r1-mod
  apply 4 > /dev/null
  want "$S"/u-dir/copy bin_t
done

echo "== entries that fail: the others are labelled, exit 1, the path done again later"
rm -rf "$S" state state.links state.redo tiers
mkdir -p "$S"/h1-sys/bin "$S"/h1-sys/lost "$S"/h2-sys/bin
echo init > "$S"/h1-sys/bin/init
echo eio > "$S"/h1-sys/bin/eio
echo deep > "$S"/h1-sys/lost/deep
echo sshd > "$S"/h2-sys/bin/sshd
echo eio > "$S"/h2-sys/bin/eio2
printf '%s\t%s\n' "$SSHD" "$S"/h1-sys/bin/eio "$INIT" "$S"/h1-sys/bin/init "$SSHD" "$S"/h2-sys/bin/sshd > manifest
for args in "" "--force"; do
  # shellcheck disable=SC2086 # (no option, or one)
  if out=$(broken /bin/eio,/lost $args 2> err); then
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
  [ "$(lab "$S"/h1-sys/lost/deep)" != bin_t ] # (it has the label it was born with)
  if grep -q /bin/eio state; then
    echo "FAIL: recorded as applied"
    exit 1
  fi
done
grep -qx "$S"/h1-sys state.redo
run > /dev/null # the file system is well again
want "$S"/h1-sys/bin/eio sshd_exec_t
want "$S"/h1-sys/lost bin_t
want "$S"/h1-sys/lost/deep bin_t
want "$S"/h2-sys/bin/eio2 bin_t
out=$(run)
case "$out" in *" bulk_paths=0 "*) ;; *)
  echo "FAIL: still repeated: $out"
  exit 1
  ;;
esac
[ ! -s state.redo ] || {
  echo "FAIL: still to be done again"
  exit 1
}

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

echo "== cut off on the way to one tier: the next boot with two lowers again"
CUT=1 broken "" > /dev/null 2>&1 || :
mode one
two --allow-lower > /dev/null
for f in "$S"/h2-sys "$S"/h2-sys/bin "$S"/h2-sys/bin/sshd "$S"/h2-sys/bin/eio2; do
  want "$f" nix_store_t
done
mode two

echo "== a full disk: no record, the labels all the same"
mkdir -p "$S"/h4-new
echo x > "$S"/h4-new/x
rm -f state
mkdir state.tmp
echo "$S"/h4-new > trusted
printf '%s\t%s\n' "$INIT" "$S"/h4-new/x > manifest
two > /dev/null 2>&1 || :
want "$S"/h4-new/x init_exec_t
want "$S"/h4-new bin_t
rmdir state.tmp

echo "== a label that is no text (a damaged file system): repaired, the others labelled"
echo unit > "$S"/i1-junk
echo sshd > "$S"/i2-sshd
printf '%s\t%s\n' "$SSHD" "$S"/i2-sshd > manifest
JUNK=/i1-junk broken "" > /dev/null
want "$S"/i1-junk bin_t
want "$S"/i2-sshd sshd_exec_t

echo "== a copy made the canonical one: the temporary link is the store's, the time kept"
mkdir -p "$S"/m1-sys/bin "$S"/m2-user "$S"/.links
echo svc > "$S"/m1-sys/bin/svc
echo svc > "$S"/m2-user/svc
ln "$S"/m2-user/svc "$S/.links/$(python3 -I "$AP" --hash-file "$S"/m2-user/svc)"
SVC=system_u:object_r:httpd_exec_t:s0
printf '%s\t%s\n' "$SVC" "$S"/m1-sys/bin/svc > manifest
echo "$S"/m1-sys > trusted
: > "$S"/.tmp-selinux-link-1 # left by a run that was killed
touch -d @1 "$S"/m1-sys/bin  # (Nix gives every directory the time 1)
out=$(two --register-links)
case "$out" in *" links_adopted=1"*) ;; *)
  echo "FAIL: not adopted: $out"
  exit 1
  ;;
esac
[ "$(stat -c %i "$S"/m1-sys/bin/svc)" = "$(stat -c %i "$S"/m2-user/svc)" ]
want "$S"/m1-sys/bin/svc httpd_exec_t
[ ! -e "$S"/.tmp-selinux-link-1 ] || {
  echo "FAIL: a killed run's link stays"
  exit 1
}
[ "$(stat -c %Y "$S"/m1-sys/bin)" = 1 ] || {
  echo "FAIL: the directory's time changed"
  exit 1
}

# A package built here can have two names for one file (`ln` in its install
# phase); Nix keeps the link. Its link count says nothing about .links.
echo "== hard links within a path of the system: canonical, whatever the link count"
mkdir -p "$S"/p1-sys/bin "$S"/p1-sys/sbin "$S"/p2-user "$S"/p3-user
echo linked > "$S"/p1-sys/bin/one
ln "$S"/p1-sys/bin/one "$S"/p1-sys/sbin/two
echo copied > "$S"/p1-sys/bin/three
ln "$S"/p1-sys/bin/three "$S"/p1-sys/sbin/four
# here a user's copy was canonical first
echo copied > "$S"/p3-user/copy
find "$S"/p[13]-* -exec setfattr -h -n security.selinux -v "$U" {} +
ln "$S"/p3-user/copy "$S/.links/$(python3 -I "$AP" --hash-file "$S"/p3-user/copy)"
printf '%s\n' "$S"/m1-sys "$S"/p1-sys > trusted
two --register-links > /dev/null
linked=$S/.links/$(python3 -I "$AP" --hash-file "$S"/p1-sys/bin/one)
[ "$linked" -ef "$S"/p1-sys/bin/one ] && [ "$linked" -ef "$S"/p1-sys/sbin/two ] || {
  echo "FAIL: two names of one file, not the canonical copy"
  exit 1
}
for f in bin/three sbin/four; do
  [ "$S"/p3-user/copy -ef "$S"/p1-sys/$f ] || {
    echo "FAIL: $f is not a link to the canonical copy"
    exit 1
  }
done
for f in bin/one sbin/two bin/three sbin/four; do want "$S"/p1-sys/$f bin_t; done

echo "== a store that cannot be labelled at all (read-only, no permission): the run stops"
echo ro > "$S"/m3-ro # (born untrusted: trusted, it is raised)
for e in EROFS EACCES EPERM; do
  if SETERR=$e broken /m3-ro --untrusted-context "$U" --trusted-paths trusted --trust "$S"/m3-ro > /dev/null 2> err; then
    echo "FAIL: $e: went on"
    exit 1
  fi
  grep -q Traceback err || { cat err; exit 1; }
done
rm "$S"/m3-ro

echo "== on the way to one tier, the mode cannot be recorded: nothing is raised"
two --allow-lower > /dev/null
mode two
mkdir tiers.tmp
run > /dev/null 2>&1 && exit 1
rmdir tiers.tmp
mode two
want "$S"/m2-user nix_store_t
want "$S"/m2-user/svc httpd_exec_t # (one inode with the system's, see above)
want "$S"/h2-sys/bin/sshd nix_store_t

echo "== a lowering boot: a directory that cannot be read is walked again"
rm -rf "$S" state state.links state.redo tiers
mkdir -p "$S"/n1-sys/bin "$S"/n1-sys/lost "$S"/n2-user
echo a > "$S"/n1-sys/bin/t
echo l > "$S"/n1-sys/lost/x
echo u > "$S"/n2-user/u
: > manifest
echo "$S"/n1-sys > trusted
find "$S" -exec setfattr -h -n security.selinux -v "$U" {} +
echo one > tiers
broken /n1-sys/lost --untrusted-context "$U" --trusted-paths trusted --allow-lower > /dev/null 2>&1 && exit 1
mode one # (the system's files were not all seen: nothing lowered)
grep -qx "$S"/n1-sys state.redo
two --allow-lower > /dev/null
want "$S"/n1-sys/lost/x bin_t
want "$S"/n2-user/u nix_store_t
mode two

echo "== a lowering boot: a failure elsewhere does not keep it from being done"
mkdir -p "$S"/n3-user
echo u > "$S"/n3-user/u
setfattr -h -n security.selinux -v "$T" "$S"/n3-user "$S"/n3-user/u # (labelled under one tier)
echo sshd > "$S"/n1-sys/bin/sshd
printf '%s\t%s\n' "$SSHD" "$S"/n1-sys/bin/sshd > manifest
echo one > tiers
SETERR=ENOSPC broken /n1-sys/bin/sshd --untrusted-context "$U" --trusted-paths trusted --allow-lower > /dev/null 2>&1 && exit 1
want "$S"/n3-user/u nix_store_t
mode two
echo "OK"
