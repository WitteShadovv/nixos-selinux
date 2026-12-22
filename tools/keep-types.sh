#!/usr/bin/env bash
# The types uniform labelling keeps (modules/selinux.nix, labels): every type
# of the functional attributes and the extra types, less the generic ones.
#   keep-types.sh POLICY OUT [--attr A]... [--extra T]...
#                 [--generic-attr G | --generic T...]
#                 [--anchor T]...
# Needs seinfo (setools) on PATH.
set -euo pipefail
policy=$1 out=$2
shift 2
attrs=() extra=() generic=() anchors=() generic_attr=
while [ $# -gt 0 ]; do
  case $1 in
    --attr) attrs+=("$2") ;;
    --extra) extra+=("$2") ;;
    --anchor) anchors+=("$2") ;;
    --generic) generic+=("$2") ;;
    --generic-attr) generic_attr=$2 ;;
    *)
      echo "keep-types: unknown argument $1" >&2
      exit 2
      ;;
  esac
  shift 2
done

types_of() { seinfo -a "$1" -x "$policy" | sed -n 's/^[[:space:]]\+\([A-Za-z0-9_]\+\)$/\1/p'; }

{
  for a in "${attrs[@]}"; do types_of "$a"; done
  if [ ${#extra[@]} -gt 0 ]; then printf '%s\n' "${extra[@]}"; fi
} | sort -u > functional
if [ -n "$generic_attr" ]; then
  # Types the upstream policy already lets every domain read are plain
  # content. Shells stay special: transitions are keyed on them.
  types_of "$generic_attr" | grep -v -x -e shell_exec_t > generic
else
  printf '%s\n' "${generic[@]}" > generic
fi
grep -v -x -F -f generic functional > "$out"
echo "functional types kept: $(wc -l < "$out")"
