#!/usr/bin/env bash
# The store labeller's lock (tools/state-lock.sh), without root:
#   unshare -Ur bash tests/state-lock.sh tools/state-lock.sh   (just test-applier)
set -euo pipefail
# shellcheck source=tools/state-lock.sh
. "$1"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
D=$work/state

fail() {
  echo "FAIL: $1"
  exit 1
}
mode() { stat -c %a "$D"; }
# a run: takes the lock with a wait of $1 seconds, then executes the rest (in a
# shell of its own)
run() {
  lock_state "$D" "$1" || exit 3
  shift
  exec "$@"
}

umask 022
(run 1 true)
[ "$(mode)" = 700 ] || fail "a new state directory has mode $(mode)"
echo "ok   a new state directory is root's alone"

chmod 0755 "$D"
(run 1 true)
[ "$(mode)" = 700 ] || fail "an existing state directory keeps mode $(mode)"
echo "ok   so is one an earlier version made"

mkfifo "$work"/held
run 1 bash -c "echo > '$work/held'; exec sleep 60" &
holder=$!
read -r _ < "$work"/held
s=0
(run 1 true) 2> "$work"/err || s=$?
[ "$s" = 3 ] || fail "a held lock: exit $s"
grep -q "waiting for the process that holds the lock on $D" "$work"/err || fail "waits without a word"
grep -q "was not released in 1 seconds" "$work"/err || fail "gives up without a word"
echo "ok   a lock that is held across exec: waits, says so, gives up"

run 30 true 2> /dev/null &
waiter=$!
kill "$holder"
wait "$waiter" || fail "the lock was not taken after its release"
echo "ok   taken once it is released"
