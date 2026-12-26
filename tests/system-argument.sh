#!/usr/bin/env bash
# The arguments of a system's selinux/apply-labels (tools/system-argument.sh):
#   bash tests/system-argument.sh tools/system-argument.sh   (just test-applier)
# checks.generated-shell runs the built wrapper.
set -euo pipefail
# shellcheck source=tools/system-argument.sh
. "$1"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

fail() {
  echo "FAIL: $1"
  exit 1
}

for args in "--help" "-h" "/run/current-system --help" "/run/current-system --deep -h"; do
  # shellcheck disable=SC2086 # (words)
  wants_help $args || fail "no help for: $args"
done
for args in "" "/run/current-system" "/run/current-system --deep --add-only"; do
  # shellcheck disable=SC2086
  ! wants_help $args || fail "help for: $args"
done
echo "ok   --help and -h are found wherever they are"

# a system, through the links it is usually named by
mkdir -p "$work/system" "$work/other"
touch "$work/system/init" "$work/system/nixos-version"
ln -s system "$work/profile-1-link"
ln -s profile-1-link "$work/profile"
for name in system system/ profile; do
  [ "$(system_argument "$work/$name")" = "$work/system" ] || fail "not taken: $name"
done
cd "$work"
[ "$(system_argument profile)" = "$work/system" ] || fail "not taken: a relative path"
echo "ok   a system is taken, by its links too"

touch "$work/file"
ln -s nowhere "$work/dangling"
# (an option is never a path, even if there is one of that name)
cp -r "$work/system" "$work/--deep"
for bad in "" --deep --hepl - "$work/other" "$work/file" "$work/dangling" "$work/none"; do
  s=0
  out=$(system_argument "$bad" 2> "$work/err") || s=$?
  [ "$s" = 2 ] && [ -z "$out" ] || fail "'$bad': exit $s, $out"
  [ "$(wc -l < "$work/err")" = 1 ] || fail "'$bad': $(cat "$work/err")"
  grep -q -- "--help" "$work/err" || fail "'$bad': does not name --help"
done
echo "ok   options and what is no system are refused, with a word on why"
