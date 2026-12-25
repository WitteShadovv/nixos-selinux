#!/usr/bin/env bash
# `nix flake check --no-build` in several processes, one after another.
#
# One process keeps all it has evaluated in memory until it ends, more than
# 7 GB for this flake. Here every process checks a share of the outputs and
# exits. A share is a small flake that takes this one as its input and passes
# some of its outputs on, so Nix checks each output as it always does. The first
# share is everything but the checks. The others have the checks in turn.
# FLAKE_CHECK_SHARES sets the number of shares with checks.
set -euo pipefail

cd "$(dirname "$0")/.."
shares=${FLAKE_CHECK_SHARES:-8}
[[ $shares =~ ^[1-9][0-9]*$ ]] || { echo "$0: FLAKE_CHECK_SHARES must be a positive number" >&2; exit 2; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

for ((share = 0; share <= shares; share++)); do
    cat > "$tmp/flake.nix" <<EOF
{
  inputs.whole.url = "git+file://$PWD";
  outputs = { whole, ... }:
    let
      inherit (builtins) attrNames elemAt genList length listToAttrs mapAttrs;
      # every $shares-th check, from number $share on
      pick = checks:
        let names = attrNames checks; in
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
done
