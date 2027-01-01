#!/usr/bin/env bash
# Usage: tests/ci-build.sh .github/build.sh
# When the build script of CI tries a second time, with a fake nix.
set -euo pipefail

script=$(realpath "$1")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin"
# the first build prints $tmp/first and fails, a later one works
cat > "$tmp/bin/nix" <<'EOF'
#!/usr/bin/env bash
if [ "$1" = eval ]; then echo -n x86_64-linux; exit; fi
echo "$*" >> "$FAKE/calls"
[ "$(wc -l < "$FAKE/calls")" = 1 ] || exit 0
cat "$FAKE/first"
exit "$(cat "$FAKE/status")"
EOF
printf '#!/bin/sh\n' > "$tmp/bin/sleep"
chmod +x "$tmp/bin/nix" "$tmp/bin/sleep"

# run FIRST_LOG FIRST_STATUS: the script's status and how often it built
run() {
  rm -f "$tmp/calls"
  echo "$1" > "$tmp/first"
  echo "$2" > "$tmp/status"
  local status=0
  PATH=$tmp/bin:$PATH FAKE=$tmp RUNNER_TEMP=$tmp NIXPKGS_BRANCH=${3:-unstable} GITHUB_EVENT_NAME=${4:-push} \
    bash "$script" checks.enforcing packages.policy > /dev/null 2>&1 || status=$?
  echo "$status $(wc -l < "$tmp/calls")"
}
expect() { [ "$1" = "$2" ] || { echo "$3: expected '$2', got '$1'" >&2; exit 1; }; }

lost="disabling binary cache 'https://cache.nixos.org' for 60 seconds"
expect "$(run built 0)" "0 1" "a build that works"
expect "$(run 'error: builder failed' 1)" "1 1" "a build that fails"
expect "$(run "$lost" 0)" "0 1" "a cache is lost, the build works"
expect "$(run "$lost" 1)" "0 2" "a cache is lost, the build fails"
expect "$(run "       error: Failed to fetch git repository 'https://src.fedoraproject.org/rpms/frr'" 1)" "0 2" "a source server does not answer"
expect "$(run "$lost
vm-test-run-selinux-enforcing> failed subtests: labels" 1)" "1 1" "a cache is lost, a test fails"
expect "$(cat "$tmp/calls")" "build -L .#checks.x86_64-linux.enforcing .#packages.x86_64-linux.policy" "the outputs"
run built 0 26.11 > /dev/null
grep -q 'override-input nixpkgs github:NixOS/nixpkgs/nixos-26.11 ' "$tmp/calls"
run built 0 unstable schedule > /dev/null
grep -q 'override-input nixpkgs github:NixOS/nixpkgs/nixos-unstable ' "$tmp/calls"
echo "ci-build: ok"
