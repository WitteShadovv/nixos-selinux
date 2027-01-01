#!/usr/bin/env bash
# `nix flake check --no-build` in several processes, one after another.
#
# One process keeps all it has evaluated in memory until it ends, more than
# 7 GB for this flake. Here every process checks a share of the outputs and
# exits. A share is a small flake that takes this one as its input and passes
# some of its outputs on, so Nix checks each output as it always does. The first
# share is everything but the checks. The others have the checks in turn.
# FLAKE_CHECK_SHARES sets the number of shares with checks. A share that needs
# more than 5 GB fails: on a small machine the next one would run out of memory.
set -euo pipefail

cd "$(dirname "$0")/.."
shares=${FLAKE_CHECK_SHARES:-16}
[[ $shares =~ ^[1-9][0-9]*$ ]] || { echo "$0: FLAKE_CHECK_SHARES must be a positive number" >&2; exit 2; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp tests/split-checks.nix "$tmp"
export NIX_SHOW_STATS=1 NIX_SHOW_STATS_PATH=$tmp/stats

for ((share = 0; share <= shares; share++)); do
    cat > "$tmp/flake.nix" <<EOF
{
  inputs.whole.url = "git+file://$PWD";
  outputs = { whole, ... }:
    let
      inherit (builtins) attrNames elemAt genList length listToAttrs mapAttrs;
      # every $shares-th check, from number $share on
      pick = all:
        let checks = import ./split-checks.nix all; names = attrNames checks; in
        listToAttrs (genList (i: rec {
          name = elemAt names (i * $shares + $share - 1);
          value = checks.\${name};
        }) ((length names + $shares - $share) / $shares));
    in
    if $share == 0 then removeAttrs whole.outputs [ "checks" ]
    else { checks = mapAttrs (_: pick) whole.outputs.checks; };
}
EOF
    echo "flake-check: share $share of $shares"
    nix flake check --no-build "path:$tmp"
    heap=$(sed -n 's/.*"heapSize": *\([0-9]*\).*/\1/p' "$NIX_SHOW_STATS_PATH")
    echo "flake-check: share $share needed $((heap / 1000000)) MB"
    if ((heap > 5000000000)); then
        echo "$0: that is more than 5 GB. Split its largest check (tests/split-checks.nix) or raise FLAKE_CHECK_SHARES" >&2
        exit 1
    fi
    rm "$NIX_SHOW_STATS_PATH"
done
