# shellcheck shell=bash
# One run of the store labeller at a time: activation, the optimiser's
# ExecStartPost and selinux-pre-switch can overlap, and each rewrites the
# state files and /nix/store/.links.
# lock_state DIR SECONDS locks the state directory DIR on descriptor 9, which
# stays open across exec, so the lock is held until the labeller exits. The
# directory itself is locked, so that no new (unlabelled, in the initrd) file
# is created for it. Its records are for root alone, so the directory is too.
# Waits for another run, says so, and fails after SECONDS. A directory that
# cannot be opened (a read-only file system) is no reason not to label.
lock_state() {
  local s=0
  # (another user cannot label: --help, --dry-run)
  [ "$EUID" = 0 ] || return 0
  # shellcheck disable=SC2174 # (its parent, Nix's, is there)
  mkdir -p -m 0700 -- "$1"
  chmod 0700 -- "$1"
  exec 9< "$1"
  flock -n 9 || s=$?
  # (1: held; anything else: no lock to be had)
  [ "$s" = 1 ] || return 0
  echo "selinux-apply-labels: waiting for the process that holds the lock on $1 (lslocks shows it)" >&2
  flock -w "$2" 9 || {
    echo "selinux-apply-labels: the lock on $1 was not released in $2 seconds; end the process that holds it (lslocks shows it) and try again" >&2
    return 1
  }
}
