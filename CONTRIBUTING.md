# Contributing

## Development shell

The flake's dev shell has every tool the checks use, `just` and
`pre-commit`:

```sh
nix develop        # or, with direnv: direnv allow
just               # lists the tasks
```

On first entry the shell installs the git hooks (`pre-commit`,
`commit-msg`, `pre-push`). They call tools from the shell, so run
`git commit` and `git push` inside it, or with direnv active.

## Git hooks

| Hook | What it runs |
|---|---|
| pre-commit | linters, formatters and detect-secrets over the staged files |
| commit-msg | checks that the subject is a Conventional Commit |
| pre-push | `just check`, which runs every linter over the whole tree, the labeller's tests and `just flake-check` |

Do not bypass the hooks with `--no-verify`. CI runs the linters and the labeller's tests
again, then the builds and the VM tests. `just flake-check` runs only here.

## Where the checks are

`flake.nix` lists all checks. Those that need no VM are files in `tests/checks/`, with a comment
on top that says what they check. Each file is a function of what it uses. `assertions` is a
folder with one file per topic. A check of a line or two stands in `flake.nix` itself. The VM
tests come from `tests/lib.nix` and `tests/lab.py`.

## Memory of the flake check

`just flake-check` checks the same outputs as `nix flake check --no-build`. That command needs
more than 7 GB in one process. `tests/flake-check.sh` therefore runs one process after another,
each for a share of the outputs, and prints how much memory each one needed. A share with more
than 5 GB fails. Then split its largest check in `tests/split-checks.nix`, as it is done for
`policy-variants`. `FLAKE_CHECK_SHARES` sets the number of shares (16 by default).

## Showing that a change has no effect

A refactoring should leave the result alone. If Nix computes the same derivation for a check
before and after, both build the same thing. `just same-result` compares the derivations of all
checks and packages in your working tree with those of the commit before `HEAD`. It does so on
the locked nixpkgs and on the newest release. The derivations cover the policy, the labels, the
examples and every VM test. The command builds nothing. It prints what differs and fails if
anything does.

```sh
just same-result --quick              # while you work: six checks on the locked nixpkgs
just same-result                      # the last commit
just same-result origin/development   # a whole branch, once it has the newest development
```

- On a laptop one commit takes about 25 minutes, with `--quick` about 2 minutes. Its derivations
  are kept in `~/.cache/nixos-selinux/same-result`, so each commit is evaluated only once. You
  can delete that folder at any time.
- A comment in Nix code changes no derivation. A comment inside a policy rule or a script does,
  because it is part of the text.
- The texts of warnings and assertions are in no derivation. Compare those by reading.
- To see why two derivations differ, run `nix run nixpkgs#nix-diff -- BEFORE AFTER`.

## Evaluating on another machine

To run `nix flake check --no-build` on another machine, set `FLAKE_CHECK_NIX` to a command that
runs `nix` there with the arguments it is given. It has to work in a copy of the working tree.
For example, a wrapper can copy the tree over SSH and run `nix "$@"` in it:

```sh
FLAKE_CHECK_NIX=/path/to/remote-nix git push
```

The variable may contain arguments, separated by spaces. The linters and the labeller's tests still run locally.

- With `FLAKE_CHECK_NIX` set, the working tree must be clean, with no changes and no
  untracked files. In the pre-push
  hook, HEAD must be the commit you are pushing. `just flake-check` refuses to run otherwise,
  so that it evaluates what you push.
- The other machine must evaluate for the same system, such as x86_64-linux.
- Copy only the tracked files. A path flake sees every file it is given.

## What a pull request needs

Open it into `development`. If users will notice the change, add a file to `changelog.d/`.
[Its README](changelog.d/README.md) shows the format. Leave `CHANGELOG.md` alone, so that two pull
requests don't conflict there.

## Releasing

1. In a pull request into `development`, run `just changelog join 0.1.0`. It moves the files of
   `changelog.d/` into a new section of `CHANGELOG.md`. Write above the entries who should update.
   Then change the version in the flake URL of the README and of `templates/default/flake.nix`.
2. Create the branch `release/0.1.0` from `development`. Open a pull request from it into `main`
   and merge that with a merge commit once CI is green. Nobody pushes to the release branch after
   that, so `development` can move on while the release waits. If the release needs a fix, merge it
   into `development` first and start again from a new release branch.
3. Wait for green CI on `main`. Then tag the merge commit with a signed tag. A `v` tag can't be
   moved or deleted on GitHub, so this checks the commit, the changelog, the README and CI
   first and stops at the first mismatch. Set `pr` to the number of the release pull request:

   ```sh
   v=0.1.0 pr=123
   git fetch origin main &&
     c=$(gh pr view "$pr" --json state,baseRefName,mergeCommit \
       --jq 'select(.state == "MERGED" and .baseRefName == "main").mergeCommit.oid') &&
     test -n "$c" && test "$c" = "$(git rev-parse origin/main)" &&
     test -n "$(git show "$c:CHANGELOG.md" | grep -Fx "## $v")" &&
     test -n "$(git show "$c:README.md" | grep -F "nixos-selinux/v$v\"")" &&
     test "$(gh run list --workflow ci.yml --branch main --event push --commit "$c" \
       --json conclusion --jq '.[0].conclusion')" = success &&
     git tag -s "v$v" -m "nixos-selinux $v" "$c" && git tag -v "v$v" &&
     test "$(git rev-parse "v$v^{commit}")" = "$c" && echo "v$v is ready to push: $c"
   ```

4. If it says the tag is ready, push it and create the GitHub release:

   ```sh
   just changelog notes "$v" > notes.md &&
     git push origin "refs/tags/v$v" &&
     gh release create "v$v" --verify-tag --title "nixos-selinux $v" --notes-file notes.md
   ```

5. Merge `main` back into `development` through a pull request. In the same pull request, point
   `prevModule` in `flake.nix` at the tagged commit and empty `sinceRelease` in `tests/lib.nix`.
   Then the upgrade test starts from the new release. If `just lint` names files in
   `changelog.d/` that the release has already, delete them. Delete the release branch afterwards.
