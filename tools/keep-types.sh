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

# seinfo exits 0 and lists nothing for an attribute the policy lacks: an empty
# attribute fails here, or every program would fold into the default type.
types_of() {
  seinfo -a "$1" -x "$policy" | sed -n 's/^[[:space:]]\+\([A-Za-z0-9_]\+\)$/\1/p' > "attr-$1"
  if [ ! -s "attr-$1" ]; then
    echo "keep-types: the policy has no types with attribute $1;" \
      "upstream (Fedora) may have renamed or removed it (modules/selinux.nix, functionalAttributes)" >&2
    exit 1
  fi
  cat "attr-$1"
}

for a in "${attrs[@]}"; do types_of "$a"; done > functional-attrs
{
  cat functional-attrs
  if [ ${#extra[@]} -gt 0 ]; then printf '%s\n' "${extra[@]}"; fi
} | sort -u > functional
if [ -n "$generic_attr" ]; then
  # Types the upstream policy already lets every domain read are plain
  # content. Shells stay special: transitions are keyed on them.
  types_of "$generic_attr" > generic-all
  grep -v -x -e shell_exec_t generic-all > generic
else
  printf '%s\n' "${generic[@]}" > generic
fi
grep -v -x -F -f generic functional > "$out"
# Types the module relies on being kept: one missing means upstream renamed
# it or moved it out of the attributes above.
for t in "${anchors[@]}"; do
  if ! grep -q -x -F -e "$t" "$out"; then
    echo "keep-types: $t is not among the types kept;" \
      "upstream (Fedora) may have renamed it or taken it out of ${attrs[*]}" >&2
    exit 1
  fi
done
echo "functional types kept: $(wc -l < "$out")"
