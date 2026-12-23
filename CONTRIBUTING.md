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
| pre-commit | over the staged files: file hygiene, detect-secrets, nixfmt, deadnix, statix, a check for hard-coded store paths, ruff, shellcheck, actionlint, zizmor |
| commit-msg | checks that the subject is a Conventional Commit |
| pre-push | `just check`: every linter over the whole tree, the labeller's tests, then `just flake-check` (`nix flake check --no-build`) |

Do not bypass the hooks with `--no-verify`. CI runs the same checks, plus
the builds and the VM tests.

## Evaluating on another machine

`nix flake check --no-build` needs a few GiB of memory. To run it on
another machine instead, set `FLAKE_CHECK_NIX` to a command that runs
`nix` there with the arguments it is given, in a copy of the working
tree, for example a wrapper that copies the tree to a remote machine
over SSH and runs `nix "$@"` in it:

```sh
FLAKE_CHECK_NIX=/path/to/remote-nix git push
```

`just flake-check` then runs `$FLAKE_CHECK_NIX flake check --no-build`
(the variable split into words) instead of `nix flake check --no-build`;
the linters and the labeller's tests stay local. Unset, it runs `nix`, as
before. As the wrapper copies the working tree and not a commit, `just
flake-check` refuses to use it unless the tree is clean (no changes, no
untracked files), and, in the pre-push hook, unless HEAD is the commit
being pushed: the commit that is evaluated is then the one that is
pushed. The other machine must evaluate for the same system
(x86_64-linux, say), and the copy must hold the tracked files only (a
path flake there sees every file it is given, where `.` here sees only
what git tracks).
