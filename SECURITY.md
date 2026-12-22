# Security

Report a hole privately: **Security > Report a vulnerability** on
[GitHub](https://github.com/WitteShadovv/nixos-selinux/security/advisories/new). One
person maintains this in spare time; expect an answer in days, not hours.

A fix is announced as a security advisory there and in a release. To hear of it, watch the
repository on GitHub for releases and security alerts (**Watch > Custom**).

## What counts

A confined service, login or Nix build that gets out of its domain because of
this module (its labels, its rules, its labeller), a file it labels as trusted that is
not, a system that says it enforces and does not.

Not:

- a service without a Fedora policy runs unconfined (`selinux-audit` lists them);
- a unit's own setup scripts (`preStart`, `script`) run unconfined: a service that can
  change what they read or run can get out through them;
- what root, or a user in `nix.settings.trusted-users`, can do;
- a rule of Fedora's policy: report that to
  [Fedora](https://github.com/fedora-selinux/selinux-policy).

## Whom you trust with it

- **nixpkgs**, your own (the module builds with it, `follows` or not), and **Fedora's policy
  sources**, unmodified, each pinned by its hash in `flake.lock`. A person merges their
  updates, after CI has booted them.
- **This repository**, at the revision in your `flake.lock`: the module, its few rules, and the
  tools that run as root. One person maintains it.
- **The binary cache, if you add it.** Nix cannot limit a key to some paths: with this one,
  the cache can give your machine any program, systemd and sudo among them, which run as
  root. Cachix holds the key; the token that uploads is this repository's CI's. Without the
  cache your machine builds these itself.
