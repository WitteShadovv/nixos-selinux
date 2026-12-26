#!/usr/bin/env bash
# Which systems' labels a labelling run keeps (tools/in-use.sh), and that they
# go again (tools/apply-labels.py --in-use), without root and without SELinux:
#   unshare -Urm bash tests/in-use.sh tools/in-use.sh tools/apply-labels.py   (just test-applier)
set -euo pipefail
# shellcheck source=tools/in-use.sh
. "$1"
AP=$(realpath "$2")
work=$(mktemp -d)
mount -t tmpfs none "$work" # (it takes security.* xattrs, applier-tiers.sh)
cd "$work"
S=$PWD/store
R=$PWD/run
T=system_u:object_r:bin_t:s0
UNIT=system_u:object_r:systemd_unit_file_t:s0

fail() {
  echo "FAIL: $1"
  exit 1
}
# Systems A to D, each with a user unit of its own, and N, one without the module
new_store() {
  local s
  rm -rf "$S" "$R" state* tiers
  mkdir -p "$S" "$R"
  for s in A B C D; do
    mkdir -p "$S/unit$s" "$S/$s/selinux/labels"
    echo "$s" > "$S/unit$s/hm.service"
    printf '%s\t%s\n' "$UNIT" "$S/unit$s/hm.service" > "$S/$s/selinux/labels/manifest.tsv"
    printf '%s\n' "$S/unit$s" "$S/$s" > "$S/$s/selinux/labels/trusted-paths"
  done
  mkdir "$S/N"
}
# as selinux-relabel-store SYSTEM: the module's list of systems (SELINUX_IN_USE)
relabel() {
  local labels m args=()
  labels=$(readlink -e "$1")/selinux/labels
  for m in $(in_use_manifests "$R/current-system" "$R/booted-system" "$R/selinux-switched-from"); do
    args+=(--in-use "$m")
  done
  python3 -I "$AP" --store "$S" --state "$PWD/state" --tiers-state "$PWD/tiers" \
    --manifest "$labels/manifest.tsv" --trusted-paths "$labels/trusted-paths" \
    --default-context "$T" "${args[@]}" > /dev/null
}
boot() { # /run is a new tmpfs, and the initrd names no system in use
  rm -rf "$R"
  mkdir "$R"
  [ ! -e "$S/$1/selinux" ] || (in_use_manifests() { :; } && relabel "$S/$1")
  ln -s "$S/$1" "$R/booted-system"
  ln -s "$S/$1" "$R/current-system"
}
activate() { # SYSTEM [cut]: its activation, which moves /run/current-system last
  if [ -e "$S/$1/selinux" ]; then
    remember_switch "$S/$1" "$R"
    relabel "$S/$1"
  fi
  [ "${2:-}" = cut ] || ln -sfn "$S/$1" "$R/current-system"
}
# the systems whose unit has its label
labelled() {
  local s out=
  for s in A B C D; do
    if getfattr -h --only-values -n security.selinux "$S/unit$s/hm.service" 2> /dev/null \
      | grep -q :systemd_unit_file_t:; then
      out+=$s
    fi
  done
  [ "$out" = "$1" ] || fail "$2: the units of '$out' have their label, not those of '$1'"
  echo "ok   $2"
}

new_store
boot D
activate A
activate B
labelled ABD "a switch keeps the labels of the system before it, and of the booted one"
activate B
labelled ABD "... also when it is done again"
relabel "$R/current-system"
labelled ABD "... and when the store is labelled again (the optimiser, by hand)"
relabel "$S/C"
relabel "$R/current-system"
labelled ABD "... also in between for a system that was not switched to"
activate C
labelled BCD "the next switch to another system ends it"
activate C
labelled BCD "... and keeps those of the system before that one"
activate B
labelled BCD "a rollback keeps the labels of the system it leaves"
activate A
labelled ABD "a switch to a third system"
activate A cut
activate A
labelled ABD "a switch that is cut off and done again"
activate C cut
activate A
labelled AD "a switch that is cut off, then back to the system that still runs"
activate B
activate N
activate C
labelled CD "a system without the module in between"
activate B
boot B
labelled B "a boot ends it"
activate B
labelled B "... for the same system, too"

new_store
boot A
activate B
activate C
rm -r "$S/B"
relabel "$R/current-system" 2> err
labelled AC "a system that is collected is no error"
[ ! -s err ] || fail "... but there is a warning: $(cat err)"
echo "ok   ... and nothing is said about it"
echo OK
