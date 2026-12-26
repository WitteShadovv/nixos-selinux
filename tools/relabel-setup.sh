# shellcheck shell=bash
# shellcheck disable=SC2154 # ($restorecon, $relabel, $escaped: see below)
# What selinux-relabel-setup does, after setfiles-escape.sh and with
# $restorecon and $relabel (selinux-relabel-paths) set.

# wrong_labels PATH...: sets the array `wrong` to those whose context is not
# the policy's. One restorecon for all of them: each one that starts loads the
# file contexts, and a directory can have thousands of entries. It names a
# path with its parents resolved, so its lines are told by the last component
# (a name made to look like a line only gets its neighbour relabelled, to the
# label it has).
wrong_labels() {
  local LC_ALL=C p out
  local -a args=()
  wrong=()
  for p in "$@"; do
    setfiles_escape "$p"
    args+=("$escaped")
  done
  out=$("$restorecon" -n -v "${args[@]}" 2> /dev/null)
  [ -n "$out" ] || return 0
  for p in "$@"; do
    [[ $out != *"/${p##*/} from "* ]] || wrong+=("$p")
  done
}

relabel_wrong() {
  wrong_labels "$@"
  [ ${#wrong[@]} -gt 0 ] || return 1
  "$relabel" "${wrong[@]}" || echo "selinux-relabel-setup: could not relabel all of ${wrong[*]:0:5}" >&2
}

relabel_setup() {
  local p i
  local -a entries
  shopt -s nullglob dotglob
  for p in "$@"; do
    [ -e "$p" ] || [ -L "$p" ] || continue
    if ! relabel_wrong "$p" && [ -d "$p" ] && [ ! -L "$p" ]; then
      entries=("$p"/*)
      # (a command line holds more than 256 of the longest names)
      for ((i = 0; i < ${#entries[@]}; i += 256)); do
        relabel_wrong "${entries[@]:i:256}"
      done
    fi
  done
}
