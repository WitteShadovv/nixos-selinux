#!/usr/bin/env bash
# The "What failed" step of each CI job (ci.yml). The tail of a job's log is the
# Cachix daemon's (thousands of lines at its end), so this puts the failures,
# short, in the step summary and in $RUNNER_TEMP/failure.md, which the job
# uploads for the failures jobs.
set -u
log="$RUNNER_TEMP/build.log"
{
  echo "## $GITHUB_JOB ${NIXPKGS_BRANCH:-} ${TEST:-}"
  echo '```'
  grep -aA60 'failed subtests:' "$log" | cut -c1-3000 | head -n 300
  echo '--- errors, assertions and denials'
  grep -aE '!!! Test|AssertionError|avc: +denied|(^|> )error:|[Tt]imed out' "$log" \
    | cut -c1-3000 | awk '!seen[$0]++' | head -n 200
  echo '--- the last subtests'
  grep -a 'subtest: ' "$log" | tail -n 5
  echo '--- the end of the build'
  tail -n 80 "$log" | cut -c1-3000
  echo '```'
} > "$RUNNER_TEMP/failure.md"
tee -a "$GITHUB_STEP_SUMMARY" < "$RUNNER_TEMP/failure.md"
