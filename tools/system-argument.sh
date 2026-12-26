# shellcheck shell=bash
# The arguments of a system's selinux/apply-labels: TOPLEVEL [OPTIONS]. Looked
# at before the lock is taken, so that a wrong call changes nothing.

# wants_help ARGUMENTS...: whether one of them asks for help
wants_help() {
  local a
  for a in "$@"; do
    case "$a" in
      -h | --help) return 0 ;;
    esac
  done
  return 1
}

# system_argument ARGUMENT prints the path of the NixOS system ARGUMENT names,
# with its links resolved. Fails with 2, and says why, if it is an option or
# names no system.
system_argument() {
  local system=
  case "$1" in
    "" | -*) ;;
    *) system=$(readlink -e -- "$1") || system= ;;
  esac
  # (every system has these two, one without SELinux as well)
  if [ -z "$system" ] || [ ! -e "$system/init" ] || [ ! -e "$system/nixos-version" ]; then
    echo "selinux-apply-labels: '$1' is no NixOS system: name one first, such as /run/current-system (--help lists the options)" >&2
    return 2
  fi
  printf '%s\n' "$system"
}
