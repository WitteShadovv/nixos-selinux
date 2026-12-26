# shellcheck shell=bash
# Whose labels a labelling run leaves in place (tools/apply-labels.py --in-use).

# remember_switch SYSTEM [RUN]: SYSTEM is about to be activated. If it is not
# the one that runs, RUN/selinux-switched-from names the one that does: the
# activation moves /run/current-system, and a later run for the same system
# (the switch done again, the store optimiser) still has to know whose user
# units Home Manager may not have stopped yet. The next switch to another
# system replaces the link, and a boot begins with an empty /run. A link there
# keeps nothing from the garbage collector.
remember_switch() {
  local run=${2:-/run} from
  # (a boot: nothing ran before)
  from=$(readlink -e -- "$run/current-system") || return 0
  [ "$from" != "$(readlink -e -- "$1")" ] || return 0
  ln -sfn -- "$from" "$run/selinux-switched-from"
}

# in_use_manifests SYSTEM... prints the label manifests of those that have one
# (not a system without the module, nor one that is collected).
in_use_manifests() {
  local system
  for system in "$@"; do
    [ -e "$system/selinux/labels/manifest.tsv" ] || continue
    printf '%s\n' "$system/selinux/labels/manifest.tsv"
  done
}
