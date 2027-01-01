#!/usr/bin/env bash
# Usage: tests/same-result.sh [--quick] [COMMIT]
# Compares the derivation of every check and package in the working tree with
# the one in COMMIT (default: HEAD's parent), on the locked nixpkgs and on the
# newest release. Prints what differs and fails if anything does. Nothing is
# built. --quick takes only the locked nixpkgs and the checks in `quick`.
#
# One process after another, each for a share of the checks, for the reason
# given in tests/flake-check.sh. A commit's derivations never change: they are
# kept in ~/.cache, by commit and by version of this script. A working tree
# without changes counts as HEAD.
set -euo pipefail

cd "$(dirname "$0")/.."
release=github:NixOS/nixpkgs/nixos-26.11
# The policy with each option variant and with many services, small and large
# systems, and the main VM test with the tests' own code
quick='[ "bare-commands" "enforcing" "minimal-system" "policy-options" "policy-variants" "state-labels" ]'

mode=full chosen='all: all' shares=${FLAKE_CHECK_SHARES:-16}
[[ $shares =~ ^[1-9][0-9]*$ ]] || { echo "$0: FLAKE_CHECK_SHARES must be a positive number" >&2; exit 2; }
if [ "${1:-}" = --quick ]; then
    mode=quick chosen="all: builtins.listToAttrs (map (name: { inherit name; value = all.\${name}; }) $quick)" shares=4
    shift
fi
before=$(git rev-parse --verify "${1:-HEAD^}^{commit}")
after=$(git rev-parse HEAD)
git diff --quiet HEAD || after=working-tree
[ "$before" != "$after" ] || { echo "$0: the working tree is that commit, nothing to compare" >&2; exit 2; }

cache=${XDG_CACHE_HOME:-$HOME/.cache}/nixos-selinux/same-result/$(cat tests/same-result.sh tests/split-checks.nix | git hash-object --stdin)
system=$(nix eval --impure --raw --expr builtins.currentSystem)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# part COMMIT NIXPKGS KIND SHARE SHARES: a line "name derivation" for every
# SHARES-th output of KIND (checks, packages), from number SHARE on. COMMIT is
# "working-tree" for one with changes, NIXPKGS "locked" or a revision.
part() {
    local dir=$cache/$1 args=()
    local flake="git+file://$PWD?rev=$1" file=$dir/$system-$2-$mode-$3-$4-of-$5
    [ "$1" != working-tree ] || flake="git+file://$PWD" dir=$tmp file=$tmp/part
    [ "$2" = locked ] || args=(--override-input nixpkgs "${release%/*}/$2")
    if [ "$1" = working-tree ] || [ ! -e "$file" ]; then
        mkdir -p "$dir"
        nix eval --raw "$flake#$3.$system" "${args[@]}" --apply "
          all:
          let
            inherit (builtins) attrNames concatStringsSep elemAt genList length;
            outputs = ($(cat tests/split-checks.nix)) (($chosen) all);
            names = attrNames outputs;
            line = name: \"$3.\${name} \${outputs.\${name}.drvPath}\n\";
          in
          concatStringsSep \"\" (
            genList (i: line (elemAt names (i * $5 + $4))) ((length names + $5 - 1 - $4) / $5)
          )" > "$file.new"
        mv "$file.new" "$file"
    fi
    cat "$file"
}

# list COMMIT NIXPKGS: the lines of all outputs
list() {
    local share
    [ $mode = quick ] || part "$1" "$2" packages 0 1
    for ((share = 0; share < shares; share++)); do part "$1" "$2" checks "$share" "$shares"; done
}

revisions=(locked)
# (one revision for both sides, also when the branch moves meanwhile)
[ $mode = quick ] ||
    revisions+=("$(nix eval --impure --raw --expr "(builtins.getFlake \"$release\").rev")")
status=0
for nixpkgs in "${revisions[@]}"; do
    echo "same-result: $before and $after, nixpkgs: $nixpkgs"
    list "$before" "$nixpkgs" > "$tmp/before"
    list "$after" "$nixpkgs" > "$tmp/after"
    if diff "$tmp/before" "$tmp/after"; then
        echo "same-result: all $(wc -l < "$tmp/after") derivations are the same"
    else
        echo "same-result: the derivations above differ"
        status=1
    fi
done
[ $mode = full ] || echo "same-result: --quick left out ${release##*/}, the packages and the checks" \
    "$(nix eval --raw "git+file://$PWD#checks.$system" \
        --apply "checks: toString (builtins.attrNames (removeAttrs checks $quick))")"
exit $status
