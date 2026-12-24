# Security

## Reporting a vulnerability

Please report privately, not in a public issue. GitHub's private vulnerability
reporting is not switched on for this repository yet. Until it is, open an issue that
asks for a private contact, and leave out the details. Once it is, use "Report a
vulnerability" on the repository's Security tab.

Fixes go to the head of `main`. There are no older releases to patch.

In scope:

- a rule, label or transition this project adds that gives a domain more than it should,
  including the rules that allow more than Fedora does
  ([docs/status.md](docs/status.md#rules-beyond-fedora)) and the Nix daemon's and
  builds' domains;
- a way to make the module run with less SELinux than it declares without a warning
  (unlabelled or mislabelled files, a policy not loaded, a step that fails open);
- the tools that run as root: the store labeller, the relabel, the switch steps;
- the CI workflows and the binary cache: anything that lets someone other than CI
  upload to the cache or change what reaches `main`.

Out of scope: bugs in Fedora's policy itself (report them to Fedora's
selinux-policy project), in nixpkgs or in the kernel, unless this project makes them
worse.

## What you trust when you use this

- **nixpkgs.** Your own nixpkgs, through `inputs.nixos-selinux.inputs.nixpkgs.follows`.
- **Fedora's policy sources.** Fedora's selinux-policy, container-selinux and the
  policy modules of Fedora's packages are built unmodified. Each is pinned in `flake.lock`
  by revision and hash: a release tag of the project where it has one, else the head of a
  branch (Fedora's rawhide dist-git, usbguard's master). They move only through a weekly
  workflow that opens a pull request with what changes on machines, and a person merges
  it. Of the flake inputs, Dependabot updates nixpkgs only (and, outside the flake, the
  pinned GitHub Actions and pre-commit hooks).
- **This repository.** The module, its added rules and the root tools, as they are on the
  revision your `flake.lock` pins. Branch rules on `main` require a pull request and a
  passing CI run; the owner, as admin, can override them.
- **The binary cache, if you add it.** Nix accepts any store path signed with its key,
  not only this project's, and cannot limit a key to some paths: you trust the cache for
  everything it serves, including the SELinux rebuilds of systemd, PAM, OpenSSH, coreutils,
  sudo and D-Bus, which run as root. Cachix holds the signing key; only this repository's CI has
  the token that uploads, and the workflows hand it only to CI runs on `main` and
  `development` that are not pull requests. Anyone who can push a branch here can still
  change a workflow, so the token is only as safe as write access to this repository.
  Code on `development` is often merged by an LLM coding agent on green CI, without a
  person reading every line (see the README), and CI on `development` uploads to the
  cache. The cache only has
  what CI built for the nixpkgs revisions it tested. It is optional: without it your
  machine builds these packages itself (systemd 10-30 minutes, the aarch64 kernel about
  an hour) and trusts only cache.nixos.org. To use it only for the first install, pass
  the options on the command line (README, "Try it", step 3) and leave them out of
  `nix.settings`.
- **The maintainer.** One person maintains this project and can change all of the above.
