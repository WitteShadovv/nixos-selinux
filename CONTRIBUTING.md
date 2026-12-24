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

Do not bypass the hooks with `--no-verify`. CI runs the same checks, plus
the builds and the VM tests.

## Evaluating on another machine

`just flake-check` runs `nix flake check --no-build`, which needs a few GiB of memory. To run
it on another machine, set `FLAKE_CHECK_NIX` to a command that runs `nix` there with the
arguments it is given. It has to work in a copy of the working tree. For example, a wrapper
can copy the tree over SSH and run `nix "$@"` in it:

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

## Releasing

1. In a pull request into `development`, add the version's section to `CHANGELOG.md` and
   change the version in the README's flake URL.
2. Merge `development` into `main` through a pull request with green CI.
3. Tag the merge commit on `main` with a signed tag and create the GitHub release:

   ```sh
   git fetch origin
   git tag -s v0.1.0 -m "nixos-selinux 0.1.0" origin/main
   git push origin v0.1.0
   gh release create v0.1.0 --verify-tag --title "nixos-selinux 0.1.0" --notes-file notes.md
   ```
