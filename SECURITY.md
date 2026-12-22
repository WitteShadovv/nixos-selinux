# Security

## Reporting a vulnerability

Please report privately, not in a public issue: use "Report a vulnerability" on the
repository's Security tab (GitHub private vulnerability reporting). The repository owner
has to switch this on; if the button is missing, open an issue that asks for a private
contact and leave out the details.

Fixes go to the head of `main`. There are no older releases to patch.

In scope:

- a rule, label or transition this project adds that gives a domain more than it should;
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
  it. Dependabot updates nixpkgs only.
- **This repository.** The module, its added rules and the root tools, as they are on the
  revision your `flake.lock` pins. Branch rules on `main` require a pull request and a
  passing CI run; the owner, as admin, can override them.
- **The binary cache, if you add it.** Nix applies its key to every path you fetch from
  it, including the SELinux rebuilds of systemd, PAM, OpenSSH, sudo and D-Bus, which run
  as root. Cachix holds the signing key; only CI runs on `main` and `development` that
  are not pull requests get the upload token.
  The cache is optional: without it you build these yourself. See the README, "Use the
  binary cache".
- **The maintainer.** One person maintains this project and can change all of the above.
