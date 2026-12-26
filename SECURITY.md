# Security

## Reporting a vulnerability

Report it privately through GitHub. On the repository page, open **Security** and then
**Report a vulnerability**. Please don't open a public issue or pull request for it. The fix
is made in the private advisory, which is published once the fix is on `main`.

Only the newest version and `main` get security fixes. Older versions are not patched, so
update to the newest one.

In scope:

- a rule, label or transition from this project that gives a domain more than it should.
  This includes the [rules that allow more than Fedora does](docs/status.md#rules-beyond-fedora)
  and the domains of the Nix daemon and its builds.
- a way to make the module run with less SELinux than it declares, without a warning.
  Examples are wrong labels, a policy that isn't loaded or a step that fails open.
- the tools that run as root, such as the store labeller, the relabel and the switch steps
- the CI workflows and the binary cache, if someone other than CI could upload to the cache
  or change what reaches `main`

Out of scope are bugs in Fedora's policy, nixpkgs or the kernel, unless this project makes
them worse. Report policy bugs to Fedora's selinux-policy project.

## What you trust when you use this

### nixpkgs

The module uses your own nixpkgs if you set `inputs.nixos-selinux.inputs.nixpkgs.follows`.

### Fedora's policy sources

Fedora's selinux-policy, container-selinux and the policy modules of Fedora's packages are
built unmodified. `flake.lock` pins each one by revision and hash. That is a release tag
where the project has one. Otherwise it is the head of a branch (Fedora's rawhide dist-git,
or usbguard's master).

They only move through a weekly workflow. It opens a pull request that shows what changes on
machines, and a person merges it. Dependabot updates nixpkgs, the GitHub Actions and the
pre-commit hooks, but not these inputs.

### This repository

You run the module, its added rules and the root tools at the revision your `flake.lock`
pins. Changes are merged when CI passes, which means lint, the builds and the x86_64 VM
tests. Not every line is reviewed by a person. On `main` a branch rule requires a pull
request and a passing CI run. The owner is an admin and can override it.

### The binary cache, if you add it

Nix accepts any store path signed with the cache's key. You can't limit a key to some paths.
So you trust the cache for everything it serves. That includes the rebuilt systemd, PAM,
OpenSSH, coreutils, sudo and D-Bus, which run as root.

Cachix holds the signing key. Only this repository's CI has the upload token. The workflows
use it for CI runs on `main` and `development` that are not pull requests. Someone who can
push a branch here could change a workflow, so the token is only as safe as write access to
this repository.

The cache is optional. It only has what CI built for the nixpkgs revisions it tested. Without
it your machine builds these packages itself and trusts only cache.nixos.org. systemd takes
10 to 30 minutes and the aarch64 kernel about an hour. To use the cache for the first install
only, pass it on the command line
([install guide](docs/install.md#3-rebuild-and-reboot)) and leave it out of `nix.settings`.

### The maintainer

One person maintains this project and can change all of the above.
