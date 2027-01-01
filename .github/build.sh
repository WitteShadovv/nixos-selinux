#!/usr/bin/env bash
# Usage: .github/build.sh OUTPUT...   (checks.enforcing, packages.policy)
# Builds outputs of the flake for a CI job. The log stays in
# $RUNNER_TEMP/build.log for what-failed.sh.
set -euo pipefail

args=()
# The scheduled runs take today's unstable, all others the lock file's.
if [ "$NIXPKGS_BRANCH" != unstable ] || [ "$GITHUB_EVENT_NAME" = schedule ]; then
  args+=(--override-input nixpkgs "github:NixOS/nixpkgs/nixos-$NIXPKGS_BRANCH")
fi
system=$(nix eval --impure --raw --expr builtins.currentSystem)
for output; do args+=(".#${output%%.*}.$system.${output#*.}"); done

log=$RUNNER_TEMP/build.log
build() { nix build -L "${args[@]}" 2>&1 | tee "$log"; }

if build; then exit 0; fi
# If a binary cache does not answer once, Nix leaves it out for a minute and
# builds everything from source, compilers too. That fails. A git server with
# sources of the policy can be down for a moment too. Only then a second try,
# never after a failed test: it could hide a test that fails now and then.
if ! grep -qE 'disabling binary cache|Failed to fetch git repository' "$log" ||
  grep -qE '!!! Test|failed subtests:|vm-test-run.*AssertionError' "$log"; then
  exit 1
fi
echo "::warning::a binary cache or a source server did not answer, so this job builds once more"
sleep 60
build
