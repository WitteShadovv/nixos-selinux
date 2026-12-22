# Maintaining nixos-selinux

What a second maintainer needs and the code does not say.

## The one idea to understand first

Fedora's policy names files by their paths (`/usr/sbin/nginx`). On NixOS the same file
is `/nix/store/<hash>-nginx/bin/nginx`. The build works out which Fedora path each store
file stands for and writes a list, store path to label. Four moments apply it: the build
of an image, before a switch, the switch itself, and the boot (initrd). Everything else
follows from that; `notes/02-design.md` has the details, `modules/selinux.nix` the code.

Rules for one application are not added here. A denial is a wrong label (fix the general
mapping), a gap in Fedora's policy (report it there), or the user's own setup
(`security.selinux.policy.extraRules`).

## Making a change

`nix develop` has every tool, and installs the git hooks. Most changes need neither
KVM nor a VM:

| What to change | Where | What shows it works |
|---|---|---|
| A service runs unconfined, its program lies where Fedora does not have it (the build stops with `MISPLACED`) | `security.selinux.fhsEquivalents` in `modules/selinux.nix`; the message has the line. Try it in your own configuration first | the service in `tests/service-matrix.nix`, then `nix build .#service-matrix-domains`: `result/report.txt` names it with its domain |
| A message or a decision of a tool | `tools/<tool>.py` | its test in `tests/`: `just test-applier` runs them all in about a minute, without root |
| An option, a warning, a refusal | `modules/selinux.nix` | `nix build .#checks.x86_64-linux.assertions` |
| What a running system does | anywhere | `tests/lab.py`: `just test enforcing` (minutes with KVM, about an hour without). A single subtest in seconds: the lab in `notes/README.md` |

Before a commit: `just lint`. CI runs the rest, all VM tests included.

What asks something of users goes into `CHANGELOG.md`, below a heading with the day
(`## 2027-01-31`). The next switch of each user names the file, once per heading: a new entry
after a merge to `main` needs a new one.

When a policy update does not build, the failing check names what Fedora changed:

- `keep-types: the policy has no types with attribute ...`: renamed or removed, see
  `functionalAttributes` in `modules/selinux.nix`;
- `neverallow`: a rule of Fedora's that is new or gone. Read it, then update
  `tests/neverallow-upstream.txt`;
- `domain-check`: a service's domain or its program's path changed;
- anything else: `nix run .#policy-diff -- <old> <new>` on two builds of `.#policy` lists
  the file contexts, booleans and types that changed.

## What to review first

Much of the code, the tests and the notes were written with an AI coding assistant. The
notes name the test or experiment behind each claim, CI runs the VM tests on every
change, and it runs on one desktop on bare metal. No part has had an independent
line-by-line review yet. These change how the machine boots, labels its files and logs
users in:

| Part | Where |
|---|---|
| the store labeller (runs as root, in the initrd and on every switch) | `tools/apply-labels.py` |
| the full relabel in the initrd, and of mounts after it | `tools/relabel.py`; `modules/selinux.nix`: `relabel`, `selinux-relabel-mounts` |
| the switch: labelling before it, the activation step | `modules/selinux.nix`: `preSwitch`, `system.activationScripts.selinux` |
| the label computation at build time | `tools/compute-labels.py` |
| the policy added to Fedora's (NixOS-specific rules) | `modules/selinux.nix`, `pkgs/selinux-policy` |

## The calendar

| When | What |
|---|---|
| Mondays | The policy pull request (`policy-update.yml`), see below |
| Monthly | Dependabot: nixpkgs, GitHub Actions, hooks |
| May, November | A new NixOS release: add its branch to the matrices in `ci.yml` and to the README. Once the old one is out of support, tag the last commit tested with it and drop it |
| Spring, autumn | A new Fedora release: a large policy pull request |

GitHub turns off scheduled workflows in a repository without activity for 60 days. The
cache is then no longer filled for new nixpkgs revisions, and nobody is told.

## Reading a policy pull request

A green CI says that machines boot and the tested services work, not that a new rule
grants nothing it should not. Look at (the first three stand at the top of its text):

- programs that get a domain, or lose it: these services become confined on users' machines,
  or unconfined;
- modules removed: Fedora may ship them in a package of their own from now on. Without a
  line in `pkgs/selinux-policy/package-modules.nix` their services run unconfined;
- domains that became permissive or unconfined, or are no longer: then what was only logged
  for them is refused (Fedora did that to 14 at once in the summer of 2026);
- removed types and booleans: they stop the build of whoever names them;
- "Too broad to relabel at a switch": users must ask for a full pass.

## What is not in the repository

- The Cachix account and its token (`CACHIX_AUTH_TOKEN`). If the account is lost, every
  user has to change a key in their configuration: a second person should have access.
- That token's use. Who has it can give every user a changed sudo or systemd, and as long
  as it is the repository's own secret, every branch's run has it. To give it to `main`
  alone, in this order:
  1. In the repository's settings, create two environments: `cache` for the branch `main`
     only, with the token and `CACHIX_NAME`; `cache-ci` with those of a second Cachix cache
     that no user trusts.
  2. Merge the workflow that asks for them (`environment:` in `ci.yml`), and see a run of
     `main` push to the cache.
  3. Only then delete the repository's own secret and variable, and revoke the old token.
     Before step 2 this would stop the cache for everyone.
- If the token leaks: revoke it, disable the workflows, and publish an advisory that tells
  users to remove the cache and its key. Start a new cache with a new key; what was pushed
  since the leak cannot be trusted.
- The ruleset of `main` (requires `ci-result`; no direct pushes).
- Actions settings: "Allow GitHub Actions to create and approve pull requests", without
  which the policy update pushes its branch and then fails.
- Private vulnerability reporting (`SECURITY.md`).
