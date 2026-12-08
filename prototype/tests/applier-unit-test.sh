#!/usr/bin/env bash
# Logic test of tools/apply-labels.py without root and without SELinux. From prototype/:
#   nix shell nixpkgs#python3 nixpkgs#attr -c unshare -Urm bash tests/applier-unit-test.sh
# In a user namespace a tmpfs mounted there accepts security.* xattrs; the mount
# goes away with the namespace. Prints the labels for inspection (no assertions).
set -eu
PY=${PY:-python3}
AP=$(cd "$(dirname "$0")/../.." && pwd)/tools/apply-labels.py
work=$(mktemp -d)
mount -t tmpfs none "$work"
cd "$work"
S=$PWD/store
mkdir -p "$S"/aaa-sys/bin "$S"/aaa-sys/lib "$S"/bbb-user/bin "$S"/ccc-newsys/bin "$S"/.links
echo tool > "$S"/aaa-sys/bin/tool; echo lib > "$S"/aaa-sys/lib/x; echo same > "$S"/aaa-sys/bin/same
ln "$S"/aaa-sys/bin/same "$S"/bbb-user/bin/same
echo hello > "$S"/bbb-user/bin/hello
echo new > "$S"/ccc-newsys/bin/new; echo svc > "$S"/ccc-newsys/bin/svc
echo single > "$S"/ddd-file
lab() { getfattr -h --only-values -n security.selinux "$1" 2>/dev/null | cut -d: -f3; }
# label, inode number and link count of each file
inodes() { local p ino nl; for p; do read -r ino nl < <(stat -c '%i %h' "$p"); printf '  %-22s %-14s ino=%s nlink=%s\n' "${p#"$S"/}" "$(lab "$p")" "$ino" "$nl"; done; }
show() { for p in $S $S/aaa-sys $S/aaa-sys/bin/tool $S/aaa-sys/lib/x $S/aaa-sys/bin/same $S/bbb-user $S/bbb-user/bin/hello $S/bbb-user/bin/same $S/ccc-newsys $S/ccc-newsys/bin/new $S/ccc-newsys/bin/svc $S/ddd-file; do printf '  %-28s %s\n' "${p#"$S"/}" "$(lab "$p")"; done; }
T=system_u:object_r:bin_t:s0; U=system_u:object_r:nix_store_t:s0
printf 'system_u:object_r:sshd_exec_t:s0\t%s\n' "$S"/aaa-sys/bin/tool > m1
echo "$S"/aaa-sys > t1
echo "== run 1: nothing labelled; aaa-sys trusted"
$PY "$AP" --store "$S" --state "$PWD"/state --manifest m1 --default-context $T --untrusted-context $U --trusted-paths t1; show
echo "== a new generation: ccc-newsys (born untrusted) joins, with a special file; ddd-file too"
printf 'system_u:object_r:sshd_exec_t:s0\t%s\nsystem_u:object_r:httpd_exec_t:s0\t%s\n' "$S"/aaa-sys/bin/tool "$S"/ccc-newsys/bin/svc > m2
printf '%s\n' "$S"/aaa-sys "$S"/ccc-newsys "$S"/ddd-file > t2
$PY "$AP" --store "$S" --state "$PWD"/state --manifest m2 --default-context $T --untrusted-context $U --trusted-paths t2; show
echo "== run 3: same again (must be read-only)"
$PY "$AP" --store "$S" --state "$PWD"/state --manifest m2 --default-context $T --untrusted-context $U --trusted-paths t2
echo "== rollback to the first generation: svc no longer special, ccc stays trusted"
$PY "$AP" --store "$S" --state "$PWD"/state --manifest m1 --default-context $T --untrusted-context $U --trusted-paths t1; show | grep -E 'ccc|ddd'
echo "== single tier on a fresh store"
rm -rf "$S" state; mkdir -p "$S"/aaa-sys/bin "$S"/bbb-user/bin; echo tool > "$S"/aaa-sys/bin/tool; echo hello > "$S"/bbb-user/bin/hello
printf 'system_u:object_r:sshd_exec_t:s0\t%s\n' "$S"/aaa-sys/bin/tool > m1
$PY "$AP" --store "$S" --state "$PWD"/state --manifest m1 --default-context $T; for p in $S $S/aaa-sys $S/aaa-sys/bin/tool $S/bbb-user/bin/hello; do printf '  %-28s %s\n' "${p#"$S"/}" "$(lab "$p")"; done
echo "== single tier -> two tiers (existing paths keep their label, the store directory changes)"
echo "$S"/aaa-sys > t1
$PY "$AP" --store "$S" --state "$PWD"/state --manifest m1 --default-context $T --untrusted-context $U --trusted-paths t1; for p in $S $S/aaa-sys $S/bbb-user/bin/hello; do printf '  %-28s %s\n' "${p#"$S"/}" "$(lab "$p")"; done
echo "== the optimiser replaces a trusted file by a link to an untrusted twin"
rm -rf "$S" state; mkdir -p "$S"/aaa-sys/bin "$S"/bbb-user/bin; echo twin > "$S"/aaa-sys/bin/tool; echo twin > "$S"/bbb-user/bin/copy; echo other > "$S"/aaa-sys/bin/other
: > m0
$PY "$AP" --store "$S" --state "$PWD"/state --manifest m0 --default-context $T --untrusted-context $U --trusted-paths t1 >/dev/null
ln -f "$S"/bbb-user/bin/copy "$S"/aaa-sys/bin/tool
for p in $S/aaa-sys/bin/tool $S/bbb-user/bin/copy; do printf '  %-28s %s\n' "${p#"$S"/}" "$(lab "$p")"; done
echo "-- ordinary run (looks at top-level entries only):"
$PY "$AP" --store "$S" --state "$PWD"/state --manifest m0 --default-context $T --untrusted-context $U --trusted-paths t1
for p in $S/aaa-sys/bin/tool; do printf '  %-28s %s\n' "${p#"$S"/}" "$(lab "$p")"; done
echo "-- deep run:"
$PY "$AP" --store "$S" --state "$PWD"/state --manifest m0 --default-context $T --untrusted-context $U --trusted-paths t1 --deep
for p in $S/aaa-sys/bin/tool $S/bbb-user/bin/copy $S/aaa-sys $S/aaa-sys/bin/other; do printf '  %-28s %s\n' "${p#"$S"/}" "$(lab "$p")"; done
echo "== canonical copies: a special file, an earlier-registered twin, and a later twin"
rm -rf "$S" state state.links; mkdir -p "$S"/aaa-sys/bin "$S"/bbb-user/bin "$S"/ccc-user/bin "$S"/.links
echo daemon1 > "$S"/aaa-sys/bin/d1; echo daemon2 > "$S"/aaa-sys/bin/d2; chmod 555 "$S"/aaa-sys/bin/d1 "$S"/aaa-sys/bin/d2
# somebody's copy of d2 is the canonical inode already (auto-optimise-store, or an earlier optimise run)
cp -p "$S"/aaa-sys/bin/d2 "$S"/bbb-user/bin/copy2; ln "$S"/bbb-user/bin/copy2 "$S"/.links/"$($PY "$AP" --hash-file "$S"/bbb-user/bin/copy2)"
printf 'system_u:object_r:sshd_exec_t:s0\t%s\nsystem_u:object_r:httpd_exec_t:s0\t%s\n' "$S"/aaa-sys/bin/d1 "$S"/aaa-sys/bin/d2 > m3
$PY "$AP" --store "$S" --state "$PWD"/state --manifest m3 --default-context $T --register-links
inodes "$S"/aaa-sys/bin/d1 "$S"/aaa-sys/bin/d2 "$S"/bbb-user/bin/copy2
echo "-- a copy of d1 arrives later and the optimiser runs (simulated: link to the .links entry, as Nix does):"
cp -p "$S"/aaa-sys/bin/d1 "$S"/ccc-user/bin/copy1; setfattr -h -n security.selinux -v $T "$S"/ccc-user/bin/copy1
e=$S/.links/$($PY "$AP" --hash-file "$S"/ccc-user/bin/copy1); ls "$e" >/dev/null && ln -f "$e" "$S"/ccc-user/bin/copy1
inodes "$S"/aaa-sys/bin/d1 "$S"/ccc-user/bin/copy1
echo "-- again: nothing to do"
$PY "$AP" --store "$S" --state "$PWD"/state --manifest m3 --default-context $T --register-links
echo "== two tiers with canonical copies: an untrusted twin can no longer displace a trusted file"
rm -rf "$S" state state.links; mkdir -p "$S"/aaa-sys/bin "$S"/bbb-user/bin "$S"/ccc-user/bin "$S"/.links
echo lib > "$S"/aaa-sys/bin/lib; echo lib2 > "$S"/aaa-sys/bin/lib2; echo svc > "$S"/aaa-sys/bin/svc
cp -p "$S"/aaa-sys/bin/lib2 "$S"/bbb-user/bin/copy2; ln "$S"/bbb-user/bin/copy2 "$S"/.links/"$($PY "$AP" --hash-file "$S"/bbb-user/bin/copy2)"
printf 'system_u:object_r:httpd_exec_t:s0\t%s\n' "$S"/aaa-sys/bin/svc > m4.tsv; echo "$S"/aaa-sys > t4
$PY "$AP" --store "$S" --state "$PWD"/state --manifest m4.tsv --default-context $T --untrusted-context $U --trusted-paths t4 --register-links
inodes "$S"/aaa-sys/bin/lib "$S"/aaa-sys/bin/lib2 "$S"/aaa-sys/bin/svc "$S"/bbb-user/bin/copy2
echo "-- second run:"
$PY "$AP" --store "$S" --state "$PWD"/state --manifest m4.tsv --default-context $T --untrusted-context $U --trusted-paths t4 --register-links --deep
