# Proposal for Nix: do not hard-link files whose security labels differ

**Status: a tested patch, not sent to Nix yet**
([`nix-optimiser-respect-security-labels.patch`](nix-optimiser-respect-security-labels.patch),
against Nix 2.35.6; it applies to 2.36.0 too). It compiles, Nix's own tests pass, and it
brings a VM test: files that differ only in `security.selinux` keep their labels through
`nix-store --optimise`, files that do not differ are still linked, and `--verify
--check-contents` stays content. The attack of log §69, run in a VM against both, fails with the patch. The same test fails on Nix 2.35.6 without the patch
(2026-12-22). The behaviour of the current code is also shown by two experiments
(`notes/00-research-log.md` §12(d) and §18,
`experiments/results/12-optimiser-planted-twin-strips-label.txt`).

## Why it matters: an unprivileged user can remove a daemon's confinement

Demonstrated in a VM (enforcing, Fedora's targeted policy):

1. a user adds a byte-identical copy of the nginx binary to the store
   (`nix-store --add`, through the daemon), under a name whose store path sorts before
   nginx's (the optimiser walks the valid paths in sorted order; first try);
2. `nix-store --optimise` runs: the copy becomes `/nix/store/.links/<hash>`, and the
   system's nginx binary is replaced by a hard link to it;
3. the binary now carries the copy's label (`bin_t` instead of `httpd_exec_t`);
4. on its next start nginx runs in `unconfined_service_t`. Nothing is logged.

The NixOS module now defends against this without a change in Nix: its labeller enters every
specially labelled file into `.links` itself, so that the copy becomes a link to the
program instead (§18 of the log; verified by an automated test that mounts this attack).
That works, but it depends on the layout of `.links`, which is an internal of Nix. The
change below is the fix at the right place.

## The problem

`LocalStore::optimisePath_()` replaces a file by a hard link to
`/nix/store/.links/<hash of the NAR serialisation of the file>`. The key covers the
content and the executable bit, nothing else. A hard link is one inode, and an inode has
exactly one `security.selinux` xattr. So after optimisation:

- two paths with the same bytes cannot carry different labels;
- the label that survives is that of whichever file reached `.links` first;
- because there is no size threshold, **all empty files in the store are one inode**.

Nix already knows that `security.selinux` is special: it is in the default
`ignored-acls`, so canonicalisation leaves it alone. The optimiser is the one place that
then silently destroys it.

Every project that labels the real store has to work around this:

- SENix puts a FUSE filesystem with synthetic inodes over the store and forbids
  `auto-optimise-store`;
- nix-selinux re-applies labels on every run and installs a systemd path unit watching
  every specially labelled file;
- the Nix installers on Fedora exclude `.links` from `restorecon` and still get reports of
  reset labels;
- the NixOS module restricts special labels to types where "same bytes, same label" is
  harmless, never labels empty files specially, re-verifies on boot, on switch and after
  `nix-optimise.service`, and makes every special file the canonical `.links` entry of its
  contents.

OSTree, which has the same content-addressed, hard-linked design, avoids the problem at
the root: the xattrs are part of the object's checksum, so identical bytes with different
labels are different objects.

## The change

In `optimisePath_`, after the existing "already linked" check and before creating the
temporary link, compare the attributes Nix has been told to preserve (`ignored-acls`,
`security.selinux` by default), and do not link two files that differ in one. About 50
lines with the helper that reads an attribute; see the patch.

Properties:

- On a system without SELinux (or any of the ignored attributes) both reads return
  "absent" for every file, so deduplication is exactly as today.
- On a labelled store, files with the same label still deduplicate against each other;
  only a file whose label differs from the one in `.links` is left alone. With one label
  for the whole store and a few special ones (the first experiment) that was on the
  order of a few hundred files out of tens of thousands. With two tiers of store trust
  (installed software versus everything else, the default of the NixOS module that
  motivated this) the cost is larger: every file of the activated systems carries one
  type and every other store path another, so a byte-identical file in a user's build
  and in the system no longer shares an inode. How much that is depends on how much of
  a store sits outside the system closures; it has not been measured.
- No change to the `.links` naming scheme, so `nix-store --verify --check-contents`
  (which requires each entry's name to equal its content hash) is unaffected.
- It does not make the *first* file for a given content special: whichever file is in
  `.links` keeps its label, and differently labelled twins simply stay separate.

What it does not do: keep one inode per label (that would need the label in the `.links`
key, e.g. `<hash>` vs `<hash>-<label hash>`, and a matching change to `--verify`). That
would recover the lost deduplication for specially labelled duplicates, which is too
little data to be worth the format change.

## Why this is worth asking Nix for

It is the only thing in the whole design that cannot be done from NixOS. With it, the
rule "a label once applied stays until the labeller changes it" holds unconditionally, and
the workarounds listed above become unnecessary. The same change is needed in Lix and
Determinate Nix, whose optimiser code is the same in this respect (reported by the
prior-art survey; checked for Nix 2.35.6 and 2.36.0 and for Lix 2.95.4).
