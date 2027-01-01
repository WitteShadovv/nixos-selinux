# Tasks for local development and CI; `just` lists them. The tools come from
# the dev shell (`nix develop`, or direnv with .envrc).

[private]
default:
    @{{ just_executable() }} --list --justfile {{ justfile() }}

# Format everything in place.
fmt:
    git ls-files '*.nix' | xargs nixfmt
    git ls-files '*.py' | xargs ruff format
    git ls-files '*.py' | xargs ruff check --fix

# Every linter over the whole tree, without rewriting anything (CI runs this).
lint: nix-lint py-lint sh-lint actions-lint

nix-lint:
    #!/usr/bin/env bash
    set -euo pipefail
    mapfile -t files < <(git ls-files '*.nix')
    nixfmt --check "${files[@]}"
    deadnix --fail "${files[@]}"
    for f in "${files[@]}"; do statix check "$f"; done

py-lint:
    git ls-files '*.py' | xargs ruff format --check
    git ls-files '*.py' | xargs ruff check
    python3 -I tests/lint-silent.py
    # the list of tested services and the numbers taken from it
    python3 -I docs/gen-tested-services.py --check
    python3 -I docs/changelog.py check
    # it finds neither systemd's and D-Bus' denials nor a refused login
    ! git grep -nE 'ausearch -m avc( |$)' -- 'tools/' 'docs/*.md'

# Every tracked shell script: *.sh and anything with a sh/bash shebang.
sh-lint:
    { git ls-files '*.sh'; git ls-files -z | xargs -0 awk 'FNR == 1 && /^#!.*sh/ {print FILENAME}'; } | sort -u | xargs shellcheck -e SC1091

actions-lint:
    actionlint
    zizmor --offline .github/workflows

# Lint, test the labeller, then evaluate every output of the flake (no VM tests built).
check: lint test-applier flake-check

# Every output of the flake evaluates (nothing is built), in several small
# processes (tests/flake-check.sh). FLAKE_CHECK_NIX (split into words) runs one
# `nix flake check` instead: a wrapper that runs Nix on a remote machine
# in a copy of the working tree (CONTRIBUTING.md).
# With it set, the tree must be clean and, in the pre-push hook, HEAD the
# commit being pushed, so that the copy is that commit.
flake-check:
    #!/usr/bin/env bash
    set -euo pipefail
    if [ -n "${FLAKE_CHECK_NIX:-}" ]; then
        read -r -a nix_cmd <<< "$FLAKE_CHECK_NIX"
        if [ -n "$(git status --porcelain --untracked-files=all)" ]; then
            echo "flake-check: FLAKE_CHECK_NIX is set, but the working tree has changes or untracked files:" >&2
            echo "flake-check: commit or stash them, or unset FLAKE_CHECK_NIX to evaluate here" >&2
            exit 2
        fi
        # PRE_COMMIT_TO_REF: the commit pre-commit's pre-push hook is pushing
        if [ -n "${PRE_COMMIT_TO_REF:-}" ] &&
            [ "$(git rev-parse HEAD)" != "$(git rev-parse --verify "$PRE_COMMIT_TO_REF^{commit}")" ]; then
            echo "flake-check: FLAKE_CHECK_NIX is set, but the push is of $PRE_COMMIT_TO_REF, not of HEAD:" >&2
            echo "flake-check: check it out first, or unset FLAKE_CHECK_NIX" >&2
            exit 2
        fi
        echo "flake-check: evaluating with FLAKE_CHECK_NIX ($FLAKE_CHECK_NIX) at $(git rev-parse HEAD)"
        "${nix_cmd[@]}" flake check --no-build
    else
        tests/flake-check.sh
    fi

# `just same-result [--quick] [COMMIT]`: every check and package has the same
# derivation as in COMMIT, so a refactoring changed nothing (CONTRIBUTING.md). Builds nothing.
same-result *args:
    tests/same-result.sh {{ args }}

# `just changelog check`, `join VERSION` at a release and `notes VERSION` for its
# GitHub release (CONTRIBUTING.md): the changelog's entries in changelog.d/.
changelog *args:
    @python3 -I docs/changelog.py {{ args }}

# Build the policy and a whole system with SELinux (no VM).
build:
    nix build -L .#checks.$(nix eval --impure --raw --expr builtins.currentSystem).minimal-system .#packages.$(nix eval --impure --raw --expr builtins.currentSystem).policy

# Run one VM test by its flake check name (enforcing, desktop, containers, ...;
# the list is in flake.nix). Slow without KVM.
test name="enforcing":
    nix build -L .#checks.$(nix eval --impure --raw --expr builtins.currentSystem).{{ name }}

# Logic tests of the store labeller (no root, no SELinux: a user namespace's
# tmpfs takes security.* xattrs), of whose labels it keeps, of its lock and
# arguments, of the lists of file systems that keep labels, of the one-off
# relabel's plan, of its walks on hostile names with the real setfiles (-n: nothing written), of the
# tests' fake setfiles against the real one (dry runs only where SELinux
# runs), of what is relabelled after a service's setup script, and of
# selinux-audit on fake /proc and /sys trees, of policy-diff on fake policy
# packages, of selinux-why with a fake policy and fake files, of the labels
# of the /etc overlay's image on a fake dump, of the file contexts a store
# image is built with, of the label manifest with hostile file names, of the
# tools' shared helpers (the file contexts lookup with the dev shell's
# libselinux), of the store labelling decision, of the domain prediction and
# of the changelog's entries.
test-applier:
    unshare -Urm bash tests/applier-tiers.sh tools/apply-labels.py
    unshare -Urm bash tests/in-use.sh tools/in-use.sh tools/apply-labels.py
    unshare -Ur bash tests/state-lock.sh tools/state-lock.sh
    bash tests/system-argument.sh tools/system-argument.sh
    bash tests/ci-build.sh .github/build.sh
    python3 -I tests/bind-subs.py pkgs/selinux-policy/bind-subs.py
    python3 -I tests/labelled-fs.py modules/selinux.nix tools/relabel.py tests/lab.py
    python3 -I tests/relabel-plan.py tools/relabel.py
    python3 -I tests/relabel-split-props.py tools/relabel.py
    python3 -I tests/relabel-run.py tools/relabel.py
    python3 -I tests/relabel-boot.py tools/relabel.py
    python3 -I tests/relabel-glob.py tools/relabel.py tools/setfiles-escape.sh
    bash tests/pre-switch.sh tools/until-reboot.sh
    python3 -I tests/setfiles-contract.py tools/relabel.py tests/relabel-run.py
    bash tests/relabel-setup.sh tools/relabel-setup.sh tools/setfiles-escape.sh
    python3 -I tests/selinux-audit.py tools/selinux-audit.py
    python3 -I tests/policy-diff.py tools/policy-diff.py
    python3 -I tests/selinux-why.py tools/selinux-why.py
    python3 -I tests/label-etc-image.py tools/label-etc-image.py
    python3 -I tests/image-file-contexts.py tools/image-file-contexts.py
    python3 -I tests/label-manifest.py tools
    python3 -I tests/selinux-lib.py tools/selinux_lib.py
    python3 -I tests/compute-labels.py tools/compute-labels.py
    python3 -I tests/predict-domains.py tools/predict-domains.py
    python3 -I tests/parser-props.py tools
    python3 -I tests/changelog.py docs/changelog.py
