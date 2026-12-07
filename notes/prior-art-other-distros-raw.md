# Prior art: SELinux on immutable / image-based / content-addressed systems (raw survey)

Web + source survey done 2026-12-06/07 by a research subagent. Scope: how *other* systems with
unusual filesystem layouts solved SELinux labelling and policy distribution, to find techniques
NixOS can borrow.

`prior-art/<name>` paths below are local clones made for the survey; they are not part of
this repository. Each project's URL is given where it is discussed.

## How to read this file

- **VERIFIED** = I fetched the primary source (upstream source file, man page, official doc) in
  this session and read the quoted text myself. Quotes are verbatim.
- **UNVERIFIED** = search-result snippet, secondary source, or my own recollection. Treat as a
  lead, not a fact.
- **INFERENCE** = my own reasoning from verified facts. Not something a source states.
- Nothing here was *executed*. No policy was built, no label was set, no VM was booted. Every
  "this would work for NixOS" statement is therefore an inference that still needs a test.

## Headlines (details and sources in the numbered sections)

1. **libselinux 3.12 (released 2026-12-02) added `*` path-component wildcards to
   `file_contexts.subs`/`.subs_dist`**, built for systemd-sysext trees, which have the same shape
   as a store path. `/nix/store/* /usr` would let unmodified upstream `file_contexts` label the
   inside of store paths. nixpkgs is on 3.11, where such a line seems to be silently ignored.
   Section 2(a).
2. Substitution is **single-pass** (one rewrite from `.subs`, then one from `.subs_dist`) and
   happens **before** regex matching. rpm-ostree already had to work around the single pass, and
   rules written against the pre-substitution path go dead. Sections 1(c), 2(a), 6.4.
3. The same 3.12 release lets the policy live outside `/etc` (fallback root, default
   `/usr/lib/selinux`) and adds a read-only vendor module store with a writable local delta.
   Section 2(f).
4. Systems that label a read-only OS tree well do it **at image build time by giving the image
   writer a path-to-context map**, never by setting xattrs: Android, Bottlerocket, Talos, OSTree,
   composefs. That is also the only approach compatible with the Nix sandbox. Section 3.
5. OSTree avoids "one inode, two labels" by **hashing the label into the object id**; composefs
   avoids it by **keeping labels in a metadata image** separate from content-addressed data. Nix
   does neither. Sections 1(a), 5(c).
6. On a `nosuid` mount, an automatic domain transition without `process2 nosuid_transition` is
   **silently skipped** (the exec succeeds in the old domain); an explicit one fails with
   `EACCES`. refpolicy and Fedora grant that permission only from init. Section 5(a).
7. SELinux mount options (`context=` etc.) are per superblock and **rejected before the first
   policy load**; conversely, before the first load any label may be written, which is what
   initrd labelling (Ignition, MicroOS) relies on. Sections 5(b), 5(f), 1(e).
8. Both big policies send a service without its own policy to a fallback domain keyed on
   `bin_t`: `initrc_t` (refpolicy), `unconfined_service_t` (Fedora). Section 6.1.
9. Flatcar is the cautionary case: `/usr` unlabelled, host in `kernel_t`, permissive by default.
   Bottlerocket and Talos wrote small custom CIL policies instead of porting refpolicy. GNOME OS
   has no SELinux. Section 4.
10. I found **no general tool** that relocates an existing policy's file contexts to another
    layout. The closest are `subs_dist` itself and rpm-ostree's generator for it. Section 6.4.

## Source snapshots used

Shallow clones live in `prior-art/` (commit pinned so quotes can be re-checked):

| Clone | Upstream | Commit | Date |
|---|---|---|---|
| `prior-art/selinux` | github.com/SELinuxProject/selinux | `c8a3d306` (= tag `libselinux-3.12` / `v3.12`) | 2026-12-02 |
| `prior-art/selinux-notebook` | github.com/SELinuxProject/selinux-notebook | `7cd56dc9` | 2026-10-21 |
| `prior-art/refpolicy` | github.com/SELinuxProject/refpolicy | `cb849ccd` | 2026-12-04 |
| `prior-art/fedora-selinux-policy` | github.com/fedora-selinux/selinux-policy (branch `rawhide`) | `2f55041d` | 2026-12-04 |
| `prior-art/ostree` | github.com/ostreedev/ostree | `91a4ea84` | 2026-12-03 |
| `prior-art/rpm-ostree` | github.com/coreos/rpm-ostree | `df86a4b9` | 2026-11-20 |
| `prior-art/bootc` | github.com/bootc-dev/bootc | `fb3813dc` | 2026-12-04 |
| `prior-art/composefs` | github.com/composefs/composefs | `ec2573a0` | 2026-07-28 |
| `prior-art/composefs-rs` | github.com/composefs/composefs-rs | `0be2e954` | 2026-12-02 |
| `prior-art/systemd` (sparse) | github.com/systemd/systemd | `36c8cc57` | 2026-12-06 |
| `prior-art/meta-selinux` | git.yoctoproject.org/meta-selinux | `2765bc2c` | 2026-12-04 |
| `prior-art/mkosi` | github.com/systemd/mkosi | `64ec65d4` | 2026-12-04 |
| `prior-art/erofs-utils` | github.com/erofs/erofs-utils | `aa42697d` | 2026-12-03 |
| `prior-art/bottlerocket-core-kit` | github.com/bottlerocket-os/bottlerocket-core-kit | `71ae7415` | 2026-12-02 |
| `prior-art/transactional-update` | github.com/openSUSE/transactional-update | `df0a8f20` | 2026-11-23 |
| `prior-art/microos-tools` | github.com/openSUSE/microos-tools | `3a9480dd` | 2026-12-03 |
| `prior-art/linux-excerpts/` (single files, not a clone) | github.com/torvalds/linux | `292ac9b6` (v7.4-rc6) | 2026-12 |

Sparse / blobless clones (only the listed paths are checked out; use `git show HEAD:<path>` for
anything else):

| Clone | Upstream | Commit | Date |
|---|---|---|---|
| `prior-art/talos` | github.com/siderolabs/talos | `a9a472f9` | 2026-12-05 |
| `prior-art/flatcar-scripts` | github.com/flatcar/scripts | `f71587b2` | 2026-12-05 |
| `prior-art/gnome-build-meta` | gitlab.gnome.org/GNOME/gnome-build-meta | `49548603` | 2026-12-04 |

Read as single files over HTTP (not kept on disk). For Ignition and util-linux I fetched from
the branch name and recorded the branch head a few minutes later, so the commit could be off by
one; the others were fetched by the commit shown:

| What | URL base | Commit |
|---|---|---|
| Bottlerocket image builder | github.com/bottlerocket-os/twoliter `twoliter/embedded/{rpm2img,imghelper}` | `249c0361` |
| Bottlerocket security doc | github.com/bottlerocket-os/bottlerocket `SECURITY_FEATURES.md` | branch `develop` |
| Ignition | github.com/coreos/ignition | `dc10e970` |
| e2fsprogs | github.com/tytso/e2fsprogs | `76b5934a` |
| squashfs-tools | github.com/plougher/squashfs-tools | `3bd46f82` |
| AOSP build | android.googlesource.com/platform/build | `045a3d6a` |
| util-linux mount(8) | github.com/util-linux/util-linux `sys-utils/mount.8.adoc` | `e840a17e` |
| Flatcar image build script | github.com/flatcar/scripts `build_library/build_image_util.sh` | `f71587b2` |
| Flatcar docs | https://www.flatcar.org/docs/latest/security/encryption/selinux/ | fetched 2026-12-06 |
| Talos docs | https://docs.siderolabs.com/talos/v1.14/security/selinux.md | fetched 2026-12-06 |
| openSUSE policy | github.com/openSUSE/selinux-policy `README.md`, `config/file_contexts.subs_dist` | branch `factory` |
| Debian packaging | salsa.debian.org/selinux-team/refpolicy `debian/control` | branch `debian` |
| Guix | codeberg.org/guix/guix `etc/guix-daemon.cil.in`, `doc/guix.texi` | branch `master` |
| virtiofsd | gitlab.com/virtio-fs/virtiofsd `README.md` | branch `main` |
| nfs-utils exports(5) | git.linux-nfs.org steved/nfs-utils `utils/exportfs/exports.man` | `HEAD` |
| libselinux release notes | github.com/SELinuxProject/selinux/releases (`RELEASE-3.8.txt` ... `RELEASE-3.12.txt`) | - |
| nixpkgs erofs-utils | github.com/NixOS/nixpkgs `pkgs/by-name/er/erofs-utils/package.nix` | `dd3cfca` |

Clones made by other agents that I only read: `prior-art/NixOS-nix` @ `7bfa23b`,
`prior-art/NixOS-nix-installer` @ `ef7650b`, `prior-art/SENix` @ `1f046a4`.

Search hygiene note for whoever re-checks this: the project `.gitignore` contains
`/prior-art/*/`, so `rg <pattern> .` run from `prior-art/` silently matches nothing. Pass the
clone directory explicitly or use `rg --no-ignore`. (I hit this once; the affected negative
result was redone.)

Kernel caveat: kernel quotes are from **mainline v7.4-rc6**, while the research host runs 6.18.
The SELinux code paths quoted (nosuid check, mount options, setxattr) are long-standing, but I
did not diff them against 6.18.

URL convention: `gh:<org>/<repo>@<commit>:<path>` below means
`https://github.com/<org>/<repo>/blob/<commit>/<path>`. Where a section says "all quotes are
from tree X" and then names only a file, the URL is that tree's base plus the file path. Full
commit ids for building URLs:

```
SELinuxProject/selinux           c8a3d306e9be02f3bb6401f7e7718863bb4841ce
SELinuxProject/selinux-notebook  7cd56dc9beb67babed079dbbf57ffb9c472d5080
SELinuxProject/refpolicy         cb849ccdf8c21a272ecfa67abc8505f5a237d9bb
fedora-selinux/selinux-policy    2f55041dfeda22498d1696510de1ac60eb4fb9a1
ostreedev/ostree                 91a4ea846860b8c9719b4e1d634ff068614496c9
coreos/rpm-ostree                df86a4b99accb0bac09fb90e48882fbf85e557b2
bootc-dev/bootc                  fb3813dc138cf1273763760755fdf3cb61647785
composefs/composefs              ec2573a0f68f548ae91f3e10acc990a08f9122dc
composefs/composefs-rs           0be2e954e93ac2b32070063e8f97803ba580aa17
systemd/systemd                  36c8cc57cc3d033222fff73b893f9164ad193376
systemd/mkosi                    64ec65d461a2aad8b6d4039094fc5f092f7b7119
erofs/erofs-utils                aa42697d3297404dcbe9ae3df2337ad2b9550ff0
bottlerocket-os/bottlerocket-core-kit  71ae7415cd345f7c47018f9426354233301f7a65
bottlerocket-os/twoliter         249c0361b0d30c3a6adc6d4bea4f494aafd6eb55
openSUSE/transactional-update    df0a8f20e74d051b03b424d749740b624061ae74
openSUSE/microos-tools           3a9480dd702fe6608746ffcf5f380033b8161d67
siderolabs/talos                 a9a472f9271a01ba795c253bb80a8a40c735afa6
flatcar/scripts                  f71587b2a15f552acc2f8a79a7211017c6c283f1
coreos/ignition                  dc10e970f45fbf89486ffa8a4e04fe3bfb35b630
torvalds/linux                   292ac9b693fa0ccb541abb54c60a8507507ce364
tytso/e2fsprogs                  76b5934a82daa43cd54125c7f31c66139c49bd3c
plougher/squashfs-tools          3bd46f82c9163459bd78cbe6917e595ac2459a7d
util-linux/util-linux            e840a17ee4d9a9232d64d35d8d4c66baabae615a
meta-selinux (git.yoctoproject.org)       2765bc2c79dd232a41b48eb42a3793a311e638a1
gnome-build-meta (gitlab.gnome.org/GNOME) 49548603cb5a6394f0fd760a3ed117abc4277220
```

---

## 1. OSTree / rpm-ostree / Fedora CoreOS / Silverblue / bootc

### 1(a) Is the label part of the object checksum? What about hard links?

**VERIFIED — yes, xattrs (and so the SELinux label) are hashed into the content object ID.**

- `gh:ostreedev/ostree@91a4ea84:docs/repo.md` ("Content objects"):
  > "The header contains uid, gid, mode, and symbolic link target (for symlinks), as well as
  > extended attributes. After the header, for regular files, the content follows. These parts
  > together form the SHA256 hash for content objects."
- Source confirms it, `gh:ostreedev/ostree@91a4ea84:src/libostree/ostree-core.c`,
  `_ostree_file_header_new()`:
  ```c
  // We always sort the xattrs now to ensure everything is in normal/canonical form.
  g_autoptr (GVariant) tmp_xattrs = _ostree_canonicalize_xattrs (xattrs);
  g_autoptr (GVariant) ret
      = g_variant_new ("(uuuus@a(ayay))", GUINT32_TO_BE (uid), GUINT32_TO_BE (gid),
                       GUINT32_TO_BE (mode), 0, symlink_target, tmp_xattrs);
  ```
  and `ostree_checksum_file_from_input()` feeds that header, then the file content, into the
  SHA-256.

**Consequence (VERIFIED from the above + INFERENCE):** two files with identical bytes but
different labels are *different objects* with different checksums. OSTree therefore never has
the "one inode, two wanted labels" problem: it only hard-links files whose (content, uid, gid,
mode, xattrs) tuple is identical. The price is that identical content is stored twice if it is
labelled differently, and a label change is a "content change" as far as the object store is
concerned. This is the opposite trade-off from Nix. VERIFIED from `prior-art/NixOS-nix` @
`7bfa23b` (another agent's clone): `doc/manual/source/store/file-system-object.md`: "Nix does
not encode any other file system notions such as hard links, permissions, timestamps, or other
metadata."; `src/libstore/optimise-store.cc`: "hashPath() returns the hash over the NAR
serialisation, which includes the execute bit on the file. Thus, executable and non-executable
files with the same contents *won't* be linked". So Nix's deduplication key is content plus the
execute bit; a label is not part of it.

- Deployments are hard-link farms into that store:
  `gh:ostreedev/ostree@91a4ea84:docs/deployment.md`:
  > "Besides the exceptions of `/var` and `/etc` then, the rest of the contents of the tree are
  > checked out as hard links into the repository."
- In a `bare` repo the label is physically on the object file:
  `gh:ostreedev/ostree@91a4ea84:docs/formats.md`:
  > "The `bare` repository format is the simplest one. In this mode regular files are directly
  > stored to disk, and all metadata (e.g. uid/gid and xattrs) is reflected to the filesystem."
- OSTree also has a mode that keeps xattrs *out of band*, exactly because of SELinux:
  `gh:ostreedev/ostree@91a4ea84:docs/repo.md`:
  > "The `bare-split-xattrs` mode is similar to the above one, but it does store xattrs as
  > separate objects. This is meant to avoid conflicts with kernel-enforced constraints (e.g. on
  > SELinux labels) and with other softwares that may perform ephemeral changes to xattrs (e.g.
  > container runtimes)."

**VERIFIED — the newer composefs backend separates labels from data completely.**

- `gh:composefs/composefs@ec2573a0:README.md`:
  > "A key aspect of the way composefs works is that it's designed to store "data" (i.e.
  > non-empty regular files) distinct from "metadata" (i.e. everything else). composefs reads and
  > writes a filesystem image which is really just an EROFS [...] However, this EROFS filesystem
  > tree is just metadata; the underlying non-empty data files can be shared in a distinct
  > "backing store" directory."
  >
  > "This allows sharing of content files between images, even if the metadata (like the
  > timestamps or file ownership) vary between images."
- OSTree writes the commit's xattrs (label included) into that EROFS metadata image:
  `gh:ostreedev/ostree@91a4ea84:src/libostree/ostree-repo-composefs.c`,
  `_ostree_composefs_set_xattrs()` calls `lcfs_node_set_xattr (node, name, value_data, value_len)`
  for every xattr of the object.
- The `composefs-dump` man page shows the label as plain per-path metadata, next to the
  content digest: `gh:composefs/composefs@ec2573a0:man/composefs-dump.md`:
  > `/a-dir/a-file 259 100644 1 1000 1000 0 1695368732.385062094 35/d02f81... - 35d02f81... security.selinux=unconfined_u:object_r:unlabeled_t:s0\x00`
- Kernel side (why the data file's own label does not matter), mainline
  `Documentation/filesystems/overlayfs.rst` ("Data-only lower layers"):
  > "The paths of files in the "data-only" lower layers are not visible in the merged overlayfs
  > directories and the metadata and st_ino/st_dev of files in the "data-only" lower layers are
  > not visible in overlayfs inodes."

- composefs's own repository keys data by content only. composefs-rs
  (`gh:composefs/composefs-rs@0be2e954`) README: "composefs separates metadata (directories,
  permissions, xattrs) from data (file content). An EROFS image carries only the metadata; data
  files live in a content-addressed backing store"; `crates/composefs/src/repository.rs`: "All
  content is stored in `objects/` using fs-verity hashes as filenames".

  **INFERENCE:** in the composefs-native model the label lives only in a small per-image EROFS
  file and the data store is keyed by content. That is the only design in this survey where
  "same bytes, different label in two places" costs no extra data storage, and it maps naturally
  onto a content-addressed `/nix/store`. (OSTree's own composefs integration still points into
  its xattr-keyed object store, so there identical bytes with different labels remain two
  objects.)

### 1(b) How labels are computed from the policy inside the tree

**VERIFIED — labels are computed at commit (build) time by loading `file_contexts` from the
tree being committed, not from the build host.**

- `gh:coreos/rpm-ostree@df86a4b9:docs/architecture-core.md` ("SELinux"):
  > "Handling SELinux is very tricky, because it is a package that can affect *every other
  > package*. [...] The way rpm-ostree handles this is by:
  > - Recompiling the policy as a `%posttrans` equivalent
  > - Loading the policy from the target root, and pass that loaded policy to libostree, which
  >   consults it to use for the label of each committed file.
  >
  > This means that on an OSTree based system, the labels for the files in the booted deployment
  > (e.g. in `/usr`) are always correct and set atomically - there's no need to relabel."
- `gh:coreos/rpm-ostree@df86a4b9:docs/background.md`:
  > "To emphasize, replication is at a filesystem level - that means things like SELinux labels
  > and uid/gid mappings are assigned on the server side."
- Mechanism, `gh:ostreedev/ostree@91a4ea84:src/libostree/ostree-sepolicy.c`, `initable_init()`:
  it looks for `etc/selinux` and falls back to `usr/etc/selinux` in the target root, parses
  `SELINUXTYPE=` from `config`, then
  ```c
  if (selinux_set_policy_root (policy_rootpath) != 0) ...
  self->selinux_hnd = selabel_open (SELABEL_CTX_FILE, NULL, 0);
  ```
  i.e. plain libselinux pointed at an alternate policy root. Lookups are
  `selabel_lookup_raw (self->selinux_hnd, &con, relpath, unix_mode)`.
- At commit, the looked-up label replaces whatever xattr was on disk:
  `gh:ostreedev/ostree@91a4ea84:src/libostree/ostree-repo-commit.c` (`get_final_xattrs`):
  ```c
  /* drop out any existing SELinux policy from the set, so we don't end up
   * counting it twice in the checksum */
  GVariant *new_ret_xattrs = _ostree_filter_selinux_xattr (ret_xattrs);
  ...
  g_variant_builder_add_value (builder, g_variant_new ("(@ay@ay)",
      g_variant_new_bytestring ("security.selinux"), g_variant_new_bytestring (label)));
  ```
  So for the repo modes used on build servers the label is just data in the object header: no
  SELinux-enabled host is needed and no xattr is set (`docs/repo.md` on `bare-user`: "extended
  attributes are stored in extended attributes under the name `user.ostreemeta` but not actually
  applied"). Only a `bare` repo, as on the deployed client, carries it as a real xattr.
- CLI surface: `ostree commit --selinux-policy=PATH`, `--selinux-policy-from-base`,
  `--selinux-labeling-epoch`; `ostree checkout --selinux-policy=PATH`
  (`gh:ostreedev/ostree@91a4ea84:man/ostree-checkout.xml`):
  > "Set SELinux labels based on policy in root filesystem PATH (may be /). This implies
  > `--force-copy`."

  The "implies force-copy" is enforced in code
  (`ostree-repo-checkout.c`: `g_return_val_if_fail (!options->sepolicy || options->force_copy, FALSE);`):
  **relabel-on-checkout cannot hard-link**, it must copy, because the label belongs to the inode.
- The policy's identity is the SHA-256 of the newest `policy.NN` file
  (`get_policy_checksum()` in `ostree-sepolicy.c`), exposed as `ostree_sepolicy_get_csum()`.
  rpm-ostree uses it as a cache key, see 1(d).
- bootc (OCI images as the transport) does the same thing at import time, because OCI layers do
  not carry labels: `gh:bootc-dev/bootc@fb3813dc:docs/src/bootc-compatible-images.7.md`:
  > "The default mechanism for labeling today is that bootc will load the file contexts from the
  > image (e.g. `/etc/selinux/policy`) and apply labels dynamically. This is the only mechanism
  > that will work today with a generic bootc-unaware build tooling.
  >
  > It is not supported to add `security.selinux` extended attributes into the OCI tar layers"
- composefs-rs has a **pure-userspace re-implementation** of file-context matching used to label
  an in-memory tree before the EROFS image is written, so no xattr is ever set on a real file:
  `gh:composefs/composefs-rs@0be2e954:crates/composefs-boot/src/selabel.rs`:
  > "This module implements SELinux policy parsing and file labeling functionality. It reads
  > SELinux policy files (file_contexts, file_contexts.subs, etc.) and applies appropriate
  > security.selinux extended attributes to filesystem nodes."

  It reads `file_contexts`, `.local`, `.homedirs`, `.subs`, `.subs_dist`. **Caveat (VERIFIED by
  reading `process_subs_file`):** its substitution parser stores aliases in a plain `HashMap`
  and has no handling for the `*` wildcard added in libselinux 3.12 (see 2(a)); it is not a
  drop-in for libselinux semantics.

**VERIFIED — labelling a tree for a policy the running kernel does not know needs `mac_admin`.**

- `gh:bootc-dev/bootc@fb3813dc:docs/src/bootc-compatible-images.7.md`:
  > "bootc runs in the `install_t` domain, which lets it write labels unknown to the running
  > policy."
- `gh:bootc-dev/bootc@fb3813dc:crates/lib/src/lsm.rs`:
  > "In the general case of both upgrade or install, we may e.g. jump major versions or even
  > operating systems, and we need the ability to write arbitrary labels. If the current process
  > doesn't already have `mac_admin/install_t` then we make a new temporary copy of our binary,
  > and give it the same label as /usr/bin/ostree"
- Kernel reason (mainline `security/selinux/hooks.c`, `selinux_inode_setxattr()`):
  ```c
  rc = security_context_to_sid(value, size, &newsid, GFP_KERNEL);
  if (rc == -EINVAL) {
          if (!has_cap_mac_admin(true)) { ... return rc; }
          rc = security_context_to_sid_force(value, size, &newsid);
  }
  ```
  **INFERENCE for NixOS:** `nixos-rebuild switch`/`boot` to a generation whose policy adds types
  has the same problem if store paths are labelled with physical xattrs *before* the new policy
  is loaded. Designs that keep labels as metadata (object header, EROFS image) do not hit this.

### 1(c) `/usr/etc` -> `/etc` and file-context equivalence

**VERIFIED.** OSTree ships the default config as `/usr/etc` and materialises `/etc` per
deployment, so the same file needs the same label under two paths. Three layers handle that:

1. libostree labels `/usr/etc/...` as if it were `/etc/...` when the "v1" epoch is on.
   `ostree-repo-commit.c`:
   ```c
   bool using_v1 = (modifier->flags & OSTREE_REPO_COMMIT_MODIFIER_FLAGS_SELINUX_LABEL_V1) > 0;
   bool is_usretc = g_str_equal (relpath, "/usr/etc") || g_str_has_prefix (relpath, "/usr/etc/");
   if (using_v1 && is_usretc)
     path_for_labeling += strlen ("/usr");
   ```
   Man page (`man/ostree-commit.xml`): "`--selinux-labeling-epoch` 0 | 1 — When SELinux labeling
   is enabled, epoch `1` ensures that `/usr/etc` is labeled as if it was `/etc`."
   rpm-ostree exposes it as treefile `selinux-label-version: 1` (`docs/treefile.md`): "This is
   important to aid in having a "transient" `/etc`."
2. At deploy time `/usr/etc` is *copied* (not linked) to `/etc` with a lookup-prefix rewrite,
   `ostree-sysroot-deploy.c`, `prepare_deployment_etc()`:
   ```c
   /* We need copies of /etc from /usr/etc (so admins can use vi), and if
    * SELinux is enabled, we need to relabel. */
   OstreeRepoCheckoutAtOptions etc_co_opts
       = { .force_copy = TRUE, .subpath = "/usr/etc", .sepolicy_prefix = "/etc" };
   ```
3. The policy's `file_contexts.subs_dist` carries the equivalence so that a later plain
   `restorecon` agrees. Fedora's policy ships it upstream now
   (`gh:fedora-selinux/selinux-policy@2f55041d:config/file_contexts.subs_dist`; excerpt, only
   the OSTree-layout lines, in file order, other lines omitted):
   ```
   /var/home            /home
   /var/roothome        /root
   /sysroot/tmp         /tmp
   /var/usrlocal        /usr/local
   /var/mnt             /mnt
   /usr/etc             /etc
   /var/opt             /opt
   ```

**VERIFIED — rpm-ostree mechanically rewrites the policy's `file_contexts.subs_dist` at image
build time.** This is the closest thing I found to "automatically adapt an existing policy to a
different layout". `gh:coreos/rpm-ostree@df86a4b9:rust/src/composepost.rs`,
`postprocess_subs_dist()`:
```rust
// This function does two things: (1) make sure there is a /home --> /var/home substitution rule,
// and (2) make sure there *isn't* a /var/home -> /home substition rule.
...
if line.starts_with("/var/home ") { ... write!(w, "# ")?; }      // comment the upstream rule out
if line.starts_with("/usr/etc ") { has_usr_etc = true }
if line.starts_with("/etc/") { etc_aliases.push(line.clone()) }
...
writeln!(w, "/home /var/home")?;
if !has_usr_etc { writeln!(w, "/usr/etc /etc")?; }
if etc_aliases.len() > 0 {
    writeln!(w, "# https://github.com/coreos/rpm-ostree/pull/5485")?;
    for line in etc_aliases { writeln!(w, "/usr{}", line)?; }
}
writeln!(w, "/usr/lib/opt /opt")?;
writeln!(w, "/var/lib/selinux /etc/selinux")?;
```

The `etc_aliases` block is a workaround for a libselinux limitation that matters a lot for
NixOS: **a substitution is applied once, not transitively** (details in 2(a)). Upstream has
`/etc/systemd/system /usr/lib/systemd/system`; with only `/usr/etc /etc`, the path
`/usr/etc/systemd/system` became `/etc/systemd/system` and stopped there, getting `etc_t`.
VERIFIED from the bug that motivated the code, coreos/fedora-coreos-tracker#2030 (fetched via
GitHub API): "Would relabel /usr/etc/systemd/system from system_u:object_r:etc_t:s0 to
system_u:object_r:systemd_unit_file_t:s0 [...] There are 96 mislabeled files." The fix
pre-composes the two substitutions into one line (`/usr/etc/systemd/system
/usr/lib/systemd/system`).

Also VERIFIED: rpm-ostree moves the policy *store* back under `/etc`
(`docs/architecture-core.md`: "rpm-ostree overrides it to be back in `/etc`, when it was moved
to `/var` in the RPM package around the Fedora 24 timeframe") so that the policy travels with
the image rather than with mutable state.

### 1(d) What happens to labels when the policy changes in an update

**VERIFIED, by area:**

- **`/usr` (image content):** nothing to do on the client. The new commit was labelled with the
  new policy at build time, and since the label is in the object hash, re-labelled files are
  simply new objects. Quote in 1(b): "always correct and set atomically - there's no need to
  relabel."
- **Client-side layered packages (rpm-ostree `install`)**: cached per-package commits record
  which policy labelled them and are re-labelled when the base policy checksum changes.
  `gh:coreos/rpm-ostree@df86a4b9:src/libpriv/rpmostree-core.cxx`:
  > "/* Given @pkg, return its state in the pkgcache repo. It could be not present, or present
  > but have been imported with a different SELinux policy version (and hence in need of
  > relabeling). */"

  `relabel_in_thread_impl()`: "checkout the pkg and relabel, breaking hardlinks", re-commit with
  `ostree_repo_commit_modifier_set_sepolicy (modifier, self->sepolicy)`, and stamp
  `g_variant_dict_insert (meta_dict, "rpmostree.sepolicy", "s", ostree_sepolicy_get_csum (self->sepolicy));`.
  At final assembly the policy is re-read from the composed root "in case it was changed by a
  scriptlet; this covers the foobar/foobar-selinux path", and only if the checksum is unchanged
  are on-disk xattrs trusted (`OSTREE_REPO_COMMIT_MODIFIER_FLAGS_DEVINO_CANONICAL`).
  **INFERENCE:** "cache key = hash of the binary policy; relabel only what was labelled under a
  different key" is directly reusable for a per-store-path label cache on NixOS.
- **`/etc`:** the 3-way merge ignores xattrs, so a label change alone is never carried over.
  `ostree-sysroot-deploy.c`, `merge_configuration_from()`:
  > "For now, ignore changes to xattrs; the problem is that security.selinux will be different
  > between the /usr/etc labels and the ones in the real /etc, so they all show up as different.
  > This means that if you want to change the security context of a file, to have that change
  > persist across upgrades, you must also modify the content of the file."

  After the merge, `sysroot_finalize_selinux_policy()` runs `semodule -N --refresh` inside the
  new deployment ("Run semodule to check if the module content changed after merging /etc and
  rebuild the policy if needed"; semodule(8): `--refresh` is "Like --build, but reuses existing
  linked policy if no changes to module files are detected").
  Why that exists (VERIFIED, ostreedev/ostree PR #2569 description, merged 2022-03-29, fetched
  via GitHub API): "Whenever the user has SELinux enabled and has any local
  modules/modifications installed, it is necessary to rebuild the policy in the final
  deployment, otherwise ostree will leave the binary policy files unchanged from last deployment
  as it detects difference against the base content". **INFERENCE:** this is the cost of keeping
  the compiled policy in a mutable, merged `/etc`: one local `semodule -i` makes the binary
  policy "locally modified" and the vendor's new policy stops arriving. libselinux/libsemanage
  3.12's read-only vendor store plus writable delta (2(f)) is the structural fix; bootc's
  composefs backend still lists the equivalent step as open ("Client side SELinux policy is not
  automatically recompiled", `docs/src/bootc-composefs.7.md`).
- **`/var`:** labelled exactly once. `selinux_relabel_var_if_needed()` checks the stamp file
  `var/.ostree-selabeled` and does a recursive relabel only if it is missing; the function
  comment says "this is slated to be deleted". There is no automatic re-relabel of `/var` on a
  later policy change in this code.
- **Admin tool:** `ostree admin instutil selinux-ensure-labeled` — "Ensure all files and
  directories are labeled according to SELinux policy of the first deployment."
  (`man/ostree-admin-instutil.xml`).
- **Could not find** an OSTree/rpm-ostree mechanism that relabels pre-existing `/etc` or `/var`
  content when `file_contexts` changes between two deployments. Looked at
  `ostree-sysroot-deploy.c`, `ostree-remount.c`, rpm-ostree `rpmostree-core.cxx` and
  `composepost.rs`. The generic upstream position (UNVERIFIED, search snippet of a
  selinux@lists.fedoraproject.org thread "How to properly upgrade policy"): "Relabeling is not
  presently automatically performed upon a policy update."

### 1(e) Files created before the policy is loaded: `relabel-extra.d` and friends

**VERIFIED — systemd mechanism, added in v240.** `gh:systemd/systemd@36c8cc57:NEWS` (section
"CHANGES WITH 240"):
> "After loading the SELinux policy systemd will now recursively relabel all files and
> directories listed in /run/systemd/relabel-extra.d/*.relabel (which should be simple newline
> separated lists of paths) in addition to the ones it already implicitly relabels in /run, /dev
> and /sys. After the relabelling is completed the *.relabel files (and
> /run/systemd/relabel-extra.d/) are removed. This is useful to permit initrds (i.e. code running
> before the SELinux policy is in effect) to generate files in the host filesystem safely and
> ensure that the correct label is applied during the transition to the host OS."

Implementation: `gh:systemd/systemd@36c8cc57:src/shared/mount-setup.c`, `relabel_extra()` and
`mount_setup()`. PID 1 does this right after loading the policy and before starting units:
```c
if (loaded_policy) {
        FOREACH_STRING(i, "/dev", "/dev/shm", "/run")
                (void) relabel_tree(i);
        n_extra = relabel_extra();
        log_info("Relabeled /dev/, /dev/shm/, /run/%s in %s.", ...);
```
Notes from the code: one absolute path per line, no comments; `relabel_tree()` uses
`RECURSE_DIR_SAME_MOUNT` (does not cross mount points) and skips `/run/initramfs` and
`/run/nextroot` ("static data and big, no need to dynamically relabel its contents at boot").

**Why it was added (VERIFIED from the NEWS text above):** code in the initrd creates files on
the real root before any policy exists, so they come out unlabelled/mislabelled, and something
must fix them at the exact point between "policy loaded" and "first service started". This is
the same problem as the NixOS friction "files created by activation before the policy is loaded
end up mislabelled".

Who uses it: among the repositories cloned for this survey, only SENix references
`relabel-extra.d` (`rg --no-ignore` over `prior-art/`: `SENix/nixos/default.nix` writes `/etc`,
`/var`, `/home`, `/usr`, `/nix`, `/nix/store` into `10-senix.relabel`). OSTree, rpm-ostree,
bootc, mkosi, microos-tools and Ignition do not. I could not establish which project it was
originally written for; the NEWS text only says "initrds".

**VERIFIED — Ignition (Fedora CoreOS's initrd provisioner) does not use it; it labels directly
from the initramfs with the *target's* file_contexts.**

- Ignition release notes, 2.1.0 (2019-12-12), `gh:coreos/ignition@dc10e970:docs/release-notes.md`:
  > "Ignition now relabels files directly instead of writing systemd units to do so. Requires
  > Linux 5.4.0+ or a patch."
- `gh:coreos/ignition@dc10e970:internal/exec/util/selinux.go`:
  ```go
  cmd := exec.Command(distro.SetfilesCmd(), "-vF0", "-r", ut.DestDir, file_contexts, "-f", "-")
  ```
  with `file_contexts` taken from `<sysroot>/etc/selinux/<SELINUXTYPE>/contexts/files/file_contexts`.
- `gh:coreos/ignition@dc10e970:docs/operator-notes.md`:
  > "It requires that the distribution ships the `setfiles` utility. The kernel must be at least
  > v5.5 or alternatively have [this patch] backported."
- The kernel behaviour that makes this possible (mainline `selinux_inode_setxattr()`):
  ```c
  if (!selinux_initialized())
          return (inode_owner_or_capable(idmap, inode) ? 0 : -EPERM);
  ```
  i.e. before the first policy load any `security.selinux` string may be written by the owner /
  a capable process, with no validation. `selinux_inode_post_setxattr()`: "If we haven't even
  been initialized, then we can't validate against a policy, so leave the label as invalid. It
  may resolve to a valid label on the next revalidation try if we've since initialized."
  (I could not open the lore.kernel.org link for the original patch: the site served a bot
  challenge. The behaviour is verified from current source, the patch history is not.)

**VERIFIED — OSTree has its own post-pivot fix-up for the same reason.**
`gh:ostreedev/ostree@91a4ea84:src/switchroot/ostree-remount.c`:
> "If the initramfs created any files in /etc (directly or via overlay copy-up) they will be
> unlabeled, because the selinux policy is not loaded until after the pivot-root. So, for all
> files in the upper dir, relabel the corresponding overlay file."

bootc generates a similar oneshot (`bootc-early-overlay-relabel.service`,
`crates/lib/src/generator.rs`): "Relabel transient overlay mount point inodes using the running
SELinux policy."

---

## 2. libselinux file-context machinery

All quotes are from the **3.12** tree (`prior-art/selinux`, tag `libselinux-3.12`, released
2026-12-02) unless marked. The research log says nixpkgs is at 3.11; differences between 3.11
and 3.12 are called out because several of them matter for NixOS.

### 2(a) `file_contexts.subs` / `file_contexts.subs_dist`

**VERIFIED — what `semanage fcontext -e` does.** `python/semanage/semanage-fcontext.8`:
> "-e TARGET_PATH, --equal TARGET_PATH: Substitute FILE_SPEC with TARGET_PATH for file label
> lookup. This is used with fcontext. Requires source and target path arguments to be path
> prefixes and does not support regular expressions. The context labeling for the target subtree
> is made equivalent to that defined for the source. Note that substitution based on another
> substitution does not work."

It writes the pair into `file_contexts.subs` (the local file); `file_contexts.subs_dist` is the
one shipped by the policy package. Format (`selabel_file(5)`): "`subs_pathname pathname`".

**VERIFIED — exact matching semantics**, `libselinux/src/label_file.c`:

```c
static char *selabel_apply_subs(const struct selabel_sub *subs, uint32_t num,
				const char *src, size_t slen)
{
	for (uint32_t i = 0; i < num; i++) {
		const struct selabel_sub *ptr = &subs[i];
		if (strncmp(src, ptr->src, ptr->plen) != 0)
			continue;
		if (!ptr->has_wild) {
			if (src[ptr->slen] != '/' && src[ptr->slen] != '\0')
				continue;
			len = ptr->slen;
		} else if (!selabel_sub_match_wild(ptr, src, &len))
			continue;
		if (src[len] == '/' && ptr->dlen == 1 && ptr->dst[0] == '/')
			len++;
		... /* build dst + rest of src */
		return dst;
	}
	return NULL;
}
```
```c
static char *selabel_sub_key(const struct saved_data *data, const char *key, size_t key_len)
{
	ptr = selabel_apply_subs(data->subs, data->subs_num, key, key_len);
	if (ptr) {
		dptr = selabel_apply_subs(data->dist_subs, data->dist_subs_num, ptr, strlen(ptr));
		if (dptr) { free(ptr); ptr = dptr; }
	} else {
		ptr = selabel_apply_subs(data->dist_subs, data->dist_subs_num, key, key_len);
	}
	return ptr;
}
```
and in `selabel_subs_init()`: `/* LIFO order for backward compatibility */` (the array is
reversed after reading).

Reading that code, the rules are:

| Question | Answer (VERIFIED from the code above) |
|---|---|
| Prefix-only? | Yes. Literal prefix compare, and the match must end on a path-component boundary (`/` or end of string). No regex. |
| Applied once or repeatedly? | **Once per file.** The first matching entry returns immediately; there is no loop. |
| Order between the two files | `.subs` (local) first. If it matched, `.subs_dist` is applied **to the result**; otherwise `.subs_dist` is applied to the original path. So at most two rewrites, and only in the order local -> dist. |
| Order within a file | LIFO: the **last** matching line in the file wins. |
| Target `/` | Special-cased so `/x/foo` with `/x /` yields `/foo`, not `//foo`. |
| Then what? | The rewritten path goes through the normal regex lookup (`sub = selabel_sub_key(data, key, len)` at the top of `lookup_all()`). |

The same logic is present in 3.11 (checked `libselinux-3.11:libselinux/src/label_file.c`:
identical `selabel_sub_key`, identical first-match-returns `selabel_apply_subs` minus the
wildcard branch). 3.9 release notes list "libselinux: Fix order for path substitutions"
(commit `b1802386`, "retain LIFO order for path substitutions"), a regression fix after the 3.8
rework.

**VERIFIED — new in libselinux 3.12: a `*` wildcard for one path component in the substitution
source.** This did not exist in 3.11 (grepped the 3.7–3.11 tags: no `has_wild`).

- Commit `3340da21` (Stephen Smalley, 2026-09-03), "libselinux: allow a '*' wildcard in
  file_contexts.subs_dist/.subs", https://github.com/SELinuxProject/selinux/commit/3340da21a78933519028785bfa3bf94464bdca20 :
  > "The natural place to express this mapping is file_contexts.subs_dist, but substitution
  > sources are a literal prefix match and cannot express the <name> component.
  >
  > Allow a '*' as a whole-component wildcard in the subtitution sources. Each '*' matches
  > exactly one non-empty component of the input. When the pattern ends in '*' the substitution
  > only applies when the input has a further '/' after the matched component so any entry such
  > as: `/var/lib/extensions/* /` remaps the contents of each named directory but leaves the
  > directory itself and any sibling regular files unchanged. Multiple '*' components are
  > supported for layouts such as /var/lib/flatpak/app/*/*/active/files."
- `selabel_file(5)` in 3.12:
  > "A path component consisting of a single **\*** matches exactly one non-empty component of
  > the input path. When the last component of *subs_pathname* is **\*** the substitution only
  > applies when the input has a further **/** after the matched component [...] a path of
  > /var/lib/extensions/example/usr/lib/foo.so is looked up as /usr/lib/foo.so, while
  > /var/lib/extensions/example and /var/lib/extensions/example.raw are left unchanged."
- A `*` that is only part of a component is rejected at load: "`%s: '*' in substitution source
  '%s' is not a whole path component`" (so `/nix/store/*-systemd` is **not** expressible).
- 3.12 release notes (`RELEASE-3.12.txt`, GitHub release `v3.12`): "Allowed a '*'
  whole-component wildcard in file_contexts.subs_dist/.subs substitution rules, e.g. to remap
  systemd-sysext/confext staging trees (#491)."
- Both policies already use it. `refpolicy@cb849ccd:config/file_contexts.subs_dist` and
  `fedora selinux-policy@2f55041d:config/file_contexts.subs_dist`:
  ```
  /etc/extensions/* /
  /run/extensions/* /
  /var/lib/extensions/* /
  ...
  ```
  with the comment "earlier restorecon/setfiles/selabel_open refuse the file at load time with
  "'*' ... is not a whole path component"". **That comment does not match the 3.11 source I
  read:** `selabel_subs_init()` at tag `libselinux-3.11` has no check on `*` at all (no `'*'`
  anywhere in that `label_file.c`; the quoted error string only exists from 3.12 on, and there
  it rejects a `*` that is *part* of a component). Reading the 3.11 code, a line
  `/nix/store/* /usr` would be accepted as a literal prefix containing an asterisk and simply
  never match. **INFERENCE (untested):** on libselinux <= 3.11 a wildcard line is silently
  inert rather than fatal, which is worse for debugging: no error, and the store falls through
  to whatever the unsubstituted path matches.

**INFERENCE — this is the single most relevant finding for NixOS.** `/nix/store/<hash>-<name>/`
is structurally the same thing as `/var/lib/extensions/<name>/`: a per-package root whose
*inside* follows FHS. A line such as

```
/nix/store/*   /usr
```

would make `/nix/store/abc…-openssh-10.0/bin/sshd` look up as `/usr/bin/sshd`, so the
*unmodified* upstream `file_contexts` (`/usr/bin/sshd -- sshd_exec_t`) applies, with upstream's
own rule ordering intact. Things to check before relying on it (none tested here):

1. Needs libselinux >= 3.12 everywhere labels are computed (nixpkgs has 3.11 per the log).
2. Single-pass rule: `/nix/store/* /` followed by the distro's `/bin /usr/bin` only chains if the
   wildcard line is in `.subs` and the alias in `.subs_dist` (local -> dist order). Mapping
   straight to `/usr` avoids needing the chain for `bin`, `lib`, `share`, `libexec`. What the
   generic rules then give (VERIFIED they exist in both trees: `kernel/files.fc` `/usr/.* ->
   usr_t`; `kernel/corecommands.fc` `/usr/(.*/)?bin(/.*)? -> bin_t`, `/usr/libexec(/.*)? ->
   bin_t`; `system/libraries.fc` `/usr/(.*/)?lib(/.*)? -> lib_t`): every file in a store path
   gets at least `usr_t`, with `bin_t`/`lib_t` in the usual places, before any specific rule.
   Store-path `etc/` lands on `/usr/etc`: refpolicy labels that `etc_t` directly
   (`/usr/etc(/.*)? -> etc_t`) but its specific `/etc/...` rules do not apply; Fedora has the
   alias `/usr/etc /etc` in `.subs_dist`, so there the full `/etc` rules apply via the
   local -> dist chain. `lib64`, `sbin` chain via the existing dist aliases in both.
3. Trailing-wildcard rule: the store path directory itself (`/nix/store/<hash>-<name>`) and
   single-file store paths (`/nix/store/<hash>-foo.conf`) are **not** rewritten. They need
   ordinary `file_contexts` regexes.
4. The label then depends only on the path *inside* the package, not on the package name. Two
   packages shipping `bin/foo` get the same type; a user-built derivation containing
   `bin/sshd` gets `sshd_exec_t`. Guix documents the same weakness for its regex approach
   (see section 4).
5. Digest interaction, see 2(e): directories affected by a substitution get a coarser
   `security.sehash`.
6. `/nix/store/.links` (Nix's hard-link pool; `local-store.cc`: `linksDir(config->realStoreDir.get()
   / ".links")`) is itself matched by the wildcard: by the code above,
   `/nix/store/.links/<hash>` would be looked up as `/usr/<hash>` and get the generic `usr_t`,
   while the *same inode* under its real store path wants e.g. `bin_t`. With store optimisation
   on, every deduplicated file then has conflicting specifications and the walk order decides
   (2(f)). The pool has to be shielded, e.g. by a later (LIFO-winning) literal line for
   `/nix/store/.links` or by excluding it from the walk (`setfiles -e`).

### 2(b) `setfiles -r <rootpath>`

**VERIFIED.** `policycoreutils/setfiles/setfiles.8`:
> "-r rootpath: use an alternate root path. Used in meta-selinux for OpenEmbedded/Yocto builds
> to label files under rootpath as if they were at /"

Implementation is a plain prefix strip before lookup, `libselinux/src/selinux_restorecon.c`,
`restorecon_sb()`:
```c
if (rootpath) {
	if (strncmp(rootpath, lookup_path, rootpathlen) != 0) {
		selinux_log(SELINUX_ERROR, "%s is not located in alt_rootpath %s\n", ...);
		return -1;
	}
	lookup_path += rootpathlen;
}
if (rootpath != NULL && lookup_path[0] == '\0')
	/* this is actually the root dir of the alt root. */
	rc = selabel_lookup_raw(fc_sehandle, &newcon, "/", sb->st_mode & S_IFMT);
```
Related options from the same man page that matter for offline/build-time use:

- `spec_file` is an explicit argument, so the policy does not have to be the host's.
- "-c: check the validity of the contexts against the specified binary policy."
- "-m: do not read /proc/mounts to obtain a list of non-seclabel mounts to be excluded from
  relabeling checks."
- "-E: treat conflicting specifications as errors, such as where two hardlinks for the same
  inode have different contexts."

`setfiles -r` still *writes real xattrs*: it needs a filesystem that stores `security.selinux`
and, if a policy is loaded on the build host, permission to set labels that policy may not know
(see the `mac_admin` note in 1(b)). The upstream maintainer points at it as the pre-3.12 answer
to the sysext case (issue #491 comment, 2026-09-03): "Note btw that you can already do this via
setfiles -r /var/lib/extensions/name ... but I assume you want this done transparently for
restorecon."

**INFERENCE:** `setfiles -r /nix/store/<hash>-name <file_contexts> /nix/store/<hash>-name`
labels one store path as if it were `/`. Unlike the wildcard substitution it leaves a later
plain `restorecon -R /nix/store` disagreeing with the labels it set, unless the substitution is
also configured.

### 2(c) Precedence when several specs match; did 3.8/3.9 change it?

**VERIFIED — the documented rule:** `setfiles(8)`:
> "The last matching specification is used. If there are multiple hard links to a file that
> match different specifications and those specifications indicate different security contexts,
> then a warning is displayed but the file is still labeled based on the last matching
> specification other than <<none>>."

**VERIFIED — "last" refers to a file that has been sorted by specificity.** The installed
`file_contexts` is not in authoring order; libsemanage sorts it least-specific-first.
`libsemanage/src/semanage_store.c`, `semanage_fc_compare()`:
> "The comparison is based on the following heuristics, in order from most important to least
> important, given a and b:
> If a is a regular expression and b is not, -> a is less specific than b.
> If a's stem length is shorter than b's stem length, -> a is less specific than b.
> If a's string length is shorter than b's string length, -> a is less specific than b.
> If a does not have a specified type and b does not, -> a is less specific than b.
> FIXME: These heuristics are imperfect, but good enough for now."

("stem" = the literal prefix before the first regex metacharacter.)

**INFERENCE — why naive path rewriting is dangerous.** If a tool rewrites every upstream rule
`/usr/bin/foo` into `/nix/store/[^/]+/bin/foo`, then (1) every rule becomes a regex, losing the
"literal beats regex" tier, and (2) every rule gets the *same* stem `/nix/store/`, so the second
heuristic stops discriminating and ordering falls through to raw string length. Upstream rule
pairs whose relative order was decided by stem length can swap. Substitution (2(a)) does not
have this problem because the original rules, in their original order, do the matching.

**VERIFIED — `file_contexts.local` and `.homedirs` are separate inputs with their own
priority.** `semanage-fcontext(8)`:
> "file context definitions specified using 'semanage fcontext' (i.e. local file context
> modifications stored in file_contexts.local) have higher priority than those specified in
> policy modules. This means that whenever a match for given file path is found in
> file_contexts.local, no other file context definitions are considered. Entries in
> file_contexts.local are processed from most recent one to the oldest, with first match being
> used (as opposed to the most specific match, which is used when matching other file context
> definitions)."

3.12 adds an option to change that (release notes): "Added a semanage.conf option to sort file_contexts.local
by specificity so that the most specific local file-context customization wins instead of the
most recently added one (#40)."

**VERIFIED — the 3.8 rework changed the data structure, not the intended rule.**

- 3.8 release notes: "The internal representation of file_contexts.*.bin files is completely
  rewritten and new format stores all multi-byte data in network byte-order, so that such
  compiled files can be cross-compiled, e.g. for embedded devices with read-only filesystems."
  and "Regex spec ordering is restored to pre 3.8-rc1" and "Binary fcontext files format
  changed, files using old format are ignored".
- Old backend (checked tag `libselinux-3.7`): one flat array, `sort_specs()` "Move exact pathname
  specifications to the end", then `lookup_all()`: "Check for matching specifications in reverse
  order, so that the last matching specification is used."
- New backend (3.8+, read at 3.12): specs live in a tree keyed by literal directory components
  (`struct spec_node`, "stem"). `lookup_check_node()` first binary-searches *literal* specs in
  the deepest node matching the path, returning immediately on a hit; otherwise it walks from
  that node up to the root testing *regex* specs "in reverse order", and when moving to a parent
  only considers regexes defined later than the current candidate
  (`rspec->inputno < child_regex_match_inputno || (... && rspec->lineno < child_regex_match_lineno)) break;`).
  `sort_spec_node()` comment: "Sort for comparison support and binary search lookup, except for
  regex specs which are matched in reverse input order."

  Net effect as I read it: an exact literal spec wins; otherwise the latest-defined matching
  regex wins. Same as before.
- Two real regressions from the rework were fixed in 3.9 (release notes: "libselinux: Fix local
  literal fcontext definitions priority", "libselinux: Fix order for path substitutions";
  commits `98110193`, `b1802386`, both 2025-05-30). **So libselinux 3.8.x specifically had
  wrong precedence for literal entries in `.local` and wrong substitution order.**
- One edge I noticed in the 3.12 code and did not test: a regex spec with `<<none>>` makes
  `lookup_check_node()` `goto fail` as soon as it is reached in the child-to-parent walk, before
  later-defined regexes in *parent* nodes are considered.

**VERIFIED — 3.12 allows several spec files in one handle.** Commit `1550c8aa` (2026-07-27):
"Update the file labeling backend to support specifying multiple SELABEL_OPT_PATH options in
selabel_open(). [...] Duplicate checking is only performed within each context file. The current
behavior expects the ability for a later file to overwrite a previous declaration (e.g.,
.local)."

### 2(d) `<<none>>`

**VERIFIED.** `selabel_file(5)`:
> "A value of **<<none>>** can be used to indicate that the matching files should not be
> re-labeled and causes selabel_lookup(3) to return -1 with errno set to ENOENT."

`restorecon_sb()` treats that as "leave alone": `if (errno == ENOENT) { ... return 0; /* no
match, but not an error */ }`. `setfiles(8)`: "the string <<none>> to specify that the file is
not to have its context changed."

A second, independent "leave alone" mechanism (VERIFIED, `restorecon(8)`):
> "If a file is labeled with customizable SELinux type (for list of customizable types see
> {/etc,/usr/lib}/selinux/{SELINUXTYPE}/contexts/customizable_types), restorecon won't reset the
> label unless the -F option is used."

**INFERENCE:** `/nix/store(/.*)? <<none>>` would make every generic relabel (`fixfiles`,
`restorecon -R /`, `.autorelabel`) skip the store, leaving it to a Nix-aware labeller. The cost
is that `matchpathcon`/`restorecon -n` can no longer be used to audit the store.

### 2(e) The `security.sehash` digest optimisation

**VERIFIED — what it is.** `selinux_restorecon(3)`:
> "If this is a directory and the restorecon_flags SELINUX_RESTORECON_RECURSE has been set [...]
> selinux_restorecon() will write an SHA1 digest of specfile entries calculated by
> selabel_get_digests_all_partial_matches(3) to an extended attribute of security.sehash once
> the relabeling has been completed successfully [...] These digests will be checked should
> selinux_restorecon() be rerun with the restorecon_flags SELINUX_RESTORECON_RECURSE flag set. If
> any of the specfile entries had been updated, the digest will also be updated. However if the
> digest is the same, no relabeling checks will take place."

- It is per directory, and a match prunes the whole subtree. `selinux_restorecon.c`:
  `check_context_match_for_dir(ent_path, ...)` then
  `selinux_log(SELINUX_INFO, "Skipping restorecon on directory(%s)\n", ent_path);`
- The digest covers only the specs that can match *below that directory* ("partial matches"),
  so an unrelated policy change does not invalidate it.
- CLI: `restorecon -D` / `setfiles -D`: "Set or update any directory SHA1 digests. Use this
  option to enable usage of the security.sehash extended attribute." `-I`: "ignore digest to
  force checking of labels even if the stored SHA1 digest matches".
- Not on tmpfs: "/sys and in-memory filesystems do not support the security.sehash extended
  attribute and are automatically excluded" (code: `RAMFS_MAGIC`, `TMPFS_MAGIC`, `SYSFS_MAGIC`).
- Writing it needs `CAP_SYS_ADMIN`: it is a `security.*` xattr that SELinux does not own.
  Mainline `security/commoncap.c`, `cap_inode_setxattr()`: `if (!ns_capable(user_ns,
  CAP_SYS_ADMIN)) return -EPERM;` (SELinux only exempts `security.selinux`, see
  `selinux_inode_xattr_skipcap()`).

**Caveats (VERIFIED from the same sources):**

- The digest says "the rules for this subtree are unchanged since the last full pass", **not**
  "the files are correctly labelled". A file added or mislabelled later is not noticed until
  `-I`. Acceptable for an immutable store path, wrong for mutable trees.
- 3.12 makes the digest coarse wherever substitutions apply. `selabel_file(5)` NOTES:
  > "For paths that may be affected by substitutions, including their ancestor directories,
  > partial-match digests cover all loaded labeling rules and substitution entries. A change to
  > any of those inputs invalidates the cached digest for such a directory. This can cause
  > additional relabeling after an unrelated rule change"

  **INFERENCE:** with a `/nix/store/*` substitution, every store directory's digest becomes
  "hash of the entire file_contexts + subs". Any policy change then re-walks the whole store.
  rpm-ostree's approach (1(d): record the *policy checksum* per package and compare) gives the
  same granularity with less machinery.

### 2(f) Other libselinux/policycoreutils facts relevant to an immutable store

All **VERIFIED** in the 3.12 tree / release notes. The version that introduced each item is
given per item (checked with `git merge-base --is-ancestor <commit> libselinux-3.11`); release
dates from the tags: 3.8 2025-01-29, 3.9 2025-07-16, 3.10 2026-02-01, 3.11 2026-07-01, 3.12
2026-12-02.

- **Hard links.** One inode has one label, and `selinux_restorecon` knows it. `filespec_add()`
  logs `"conflicting specifications for %s and %s, using %s.\n"` and keeps the context of the
  path it saw first; `-E` turns that into an error. New in 3.11:
  `SELINUX_RESTORECON_SKIP_MULTILINK` ("Skip any non-directory files that have more than one
  hard link"), and in 3.12 `setfiles -j`/`restorecon -j`. **INFERENCE:** with
  `nix-store --optimise`, files in different store paths share an inode, so path-derived labels
  can conflict (e.g. the same bytes as `bin/x` in one path and `share/x` in another). OSTree
  avoids this by hashing the label (1(a)); composefs avoids it by not using the inode's xattr.
- **Read-only filesystems are skipped, not fatal** (3.11, commit `fd411d50`, from SUSE for
  read-only btrfs snapshots): "With this change, restorecon logs the encounter of a ro file
  system, continues and finishes with return code 0: "Read only filesystem, relabel not
  possible: <path>"". Code: `else if (errno == EROFS) { selinux_log(SELINUX_INFO, "Read only
  filesystem, relabel not possible: %s\n", pathname); goto out; }`. **INFERENCE:** on NixOS a
  plain `restorecon -R /nix/store` through the read-only bind mount now silently does nothing
  instead of failing; labelling must go through a writable view (as the Nix daemon does for
  builds).
- **Policy can live outside `/etc`** (3.12 release notes):
  > "Introduced a fallback configuration-root search in libselinux: the config file, binary
  > policies, contexts/*, seusers, file_contexts and other runtime files are now looked up under
  > /etc/selinux first and then under /usr/lib/selinux (the fallback list is overridable at
  > build time), supporting hermetic-/usr and factory-reset systems where /etc is empty at
  > boot."

  `libselinux/src/selinux_internal.h`: `#define SELINUXDIR "/etc/selinux/"`, and
  `#ifndef SELINUXFALLBACKDIRS / #define SELINUXFALLBACKDIRS "/usr/lib/selinux/"`. Commit
  `6522265a`: "On a hermetic-/usr or factory-reset system where /etc is empty at boot, neither
  is_selinux_enabled() nor selinux_mkload_policy() find anything and the box comes up with
  SELinux disabled." **INFERENCE:** nixpkgs can compile libselinux with
  `-DSELINUXFALLBACKDIRS='"/run/current-system/sw/lib/selinux/"'` (or similar) so the policy is
  found even before `/etc` is populated by activation.
- **Read-only vendor module store + writable local delta** (3.12, `semanage.conf(5)`):
  > "ro-store-root: Specify a colon-separated list of additional, read-only module-store roots
  > to search after store-root when reading, e.g. "/usr/lib/selinux". Only the active subtree of
  > a listed root is read; the sandbox, previous store, and lock files always live under
  > store-root. Module listing is the union across all roots [...] semodule -r on a module that
  > exists only in a read-only root is refused"

  **INFERENCE:** this is the upstream answer to "the policy store is in the read-only image but
  admins still want `semanage`/`semodule -i`": ship the built store in the Nix store, point
  `ro-store-root` at it, keep `/var/lib/selinux` for local changes.
- **Cross-compilable `file_contexts.bin`** (3.8, quoted in 2(c)) and 3.12 `sefcontext_compile
  -r` "to omit precompiled regular expressions from the output": the compiled form can be
  produced in a Nix build.
- **`setfiles` canonicalises paths by default in 3.12** (commit `c1941c0e`, "enable
  SELINUX_RESTORECON_REALPATH by default [...] we always want to label files based on their
  canonical pathname"), after the 3.11 TOCTOU rewrite stopped following intermediate symlinks.
  Ignition had to adapt (`release-notes.md`: "Resolve intermediate symlinks in relabel paths,
  fixing SELinux relabeling failures [...] after policycoreutils 3.11"). **INFERENCE:** relevant
  because nearly every NixOS path (`/run/current-system/...`, `/etc/...`) is reached through
  symlinks into the store.
- **Parallel by default** (3.12): "setfiles now uses all available CPU cores by default, honors
  the RESTORECON_THREADS environment variable".

---

## 3. Build-time labelling of images

Common thread: there are two families. **(A) set real xattrs on a staging tree, then let the
mkfs tool copy them** (Yocto, mkosi, Flatcar, systemd-repart) and **(B) never touch xattrs;
compute `path -> context` and hand it to the image writer** (Android, Bottlerocket, Talos,
OSTree, composefs). Family A needs privileges and a cooperative host; family B runs anywhere.

**Constraint that decides which family NixOS can use (VERIFIED from the Nix source another
agent cloned, `prior-art/NixOS-nix` @ `7bfa23b`):** Nix's Linux sandbox makes the xattr syscalls
fail. `doc/manual/source/release-notes/rl-2.35.md`:
> "The Linux sandbox now also returns `ENOTSUP` for `listxattr`, `llistxattr` and `flistxattr`,
> matching the existing treatment of `getxattr`/`setxattr`/`removexattr`. This prevents host
> xattrs (e.g. `security.selinux`) from leaking into builds"

So `setfiles` cannot label anything inside a derivation. **INFERENCE:** only family B works in
a Nix build; family A is only usable at activation/boot time on the target.

### 3.1 Yocto / OpenEmbedded `meta-selinux` (family A)

**VERIFIED** (`prior-art/meta-selinux` @ `2765bc2c`, https://git.yoctoproject.org/meta-selinux).

- `classes/selinux-image.bbclass`:
  ```sh
  selinux_set_labels() {
      if ${@oe.utils.vartrue('FIRST_BOOT_RELABEL', 'true', 'false', d)}; then
          echo "# first boot relabelling" > ${IMAGE_ROOTFS}/.autorelabel
      elif [ -f ${IMAGE_ROOTFS}/${sysconfdir}/selinux/config ]; then
          POL_TYPE=$(sed -n -e "s&^SELINUXTYPE[[:space:]]*=[[:space:]]*\([0-9A-Za-z_]\+\)&\1&p" ${IMAGE_ROOTFS}/${sysconfdir}/selinux/config)
          if ! setfiles -m -r ${IMAGE_ROOTFS} ${IMAGE_ROOTFS}/${sysconfdir}/selinux/${POL_TYPE}/contexts/files/file_contexts ${IMAGE_ROOTFS}
          then
              bbwarn "Failed to set security contexts. Restoring security contexts will run on first boot."
              echo "# first boot relabelling" > ${IMAGE_ROOTFS}/.autorelabel
  ```
  Run as `IMAGE_PREPROCESS_COMMAND` ("should run as late as possible"); also
  `IMAGE_CMD_TAR:append = " --selinux"`.
- `README`: "By default, the system will label selinux contexts during build. To enable labeling
  on first boot. Set FIRST_BOOT_RELABEL to 1 in local.conf".
- The fallback is the classic `/.autorelabel` + `selinux-autorelabel` service (`fixfiles -f -F
  relabel` on first boot).
- **Policy store is built offline** in `recipes-security/refpolicy/refpolicy_common.inc`: modules
  are unpacked by hand into `${POL_STORE}/active/modules/100/<name>/{cil,hll,lang_ext}`, a
  temporary `semanage.conf` points at the *native* tools
  (`[setfiles] path = ${STAGING_DIR_NATIVE}.../setfiles`, `[sefcontext_compile] path = ...`),
  then `semodule -p ${D} -s ${POLICY_NAME} -n -B`. refpolicy is built with
  `DISTRO=${POLICY_DISTRO}` and `SYSTEMD=${POLICY_SYSTEMD}`.
- **Layout adaptation is done with patches plus `subs_dist` aliases**, not tooling.
  `recipes-security/refpolicy/refpolicy/` holds 62 patches; 25 are named `00NN-fc-*` ("apply
  policy to X alternatives" etc.). Examples of the alias approach
  (`0002-fc-subs-busybox-set-aliases-for-bin-sbin-and-usr.patch`): "The objects in
  /usr/lib/busybox/* should have the same policy applied as the corresponding objects in the /
  hierarchy." -> `/usr/lib/busybox/bin /usr/bin`, `/usr/lib/busybox/usr /usr`; and
  `/var/volatile/log /var/log`. All marked `Upstream-Status: Inappropriate [embedded specific]`.
- UNVERIFIED (recollection, not checked in this session): the xattrs written by `setfiles`
  during a non-root bitbake build are captured by OE's `pseudo` fakeroot layer and replayed
  into the filesystem image.

### 3.2 Android (family B)

**VERIFIED** (AOSP `platform/build` @ `045a3d6a`,
https://android.googlesource.com/platform/build/+/refs/heads/main/tools/releasetools/build_image.py).
One Python driver passes the compiled `file_contexts` (`selinux_fc`) to whichever image tool
builds the partition; no xattr is set on the host tree:

```python
if fs_type.startswith("ext"):      build_command = [prop_dict["ext_mkuserimg"]] ... build_command.append(prop_dict["selinux_fc"])
elif fs_type.startswith("erofs"):  build_command = ["mkfs.erofs"] ...
    build_command.extend(["--mount-point", prop_dict["mount_point"]])
    if fs_config: build_command.extend(["--fs-config-file", fs_config])
    if "selinux_fc" in prop_dict: build_command.extend(["--file-contexts", prop_dict["selinux_fc"]])
elif fs_type.startswith("squash"): build_command = ["mksquashfsimage"] ... build_command.extend(["-c", prop_dict["selinux_fc"]])
elif fs_type.startswith("f2fs"):   build_command = ["mkf2fsuserimg"] ... build_command.extend(["-s", prop_dict["selinux_fc"]])
```

For ext4 the labels are injected by `e2fsdroid` (in e2fsprogs `contrib/android/`, read at
tytso/e2fsprogs @ `76b5934a`): usage `e2fsdroid [-C fs_config] [-S file_contexts] [-a
mountpoint] [-f src_dir] ... image`; `perms.c` does `selabel_lookup(params->sehnd, &secontext,
params->filename, ...)` then `ino_add_xattr(fs, ino, "security." XATTR_SELINUX_SUFFIX,
secontext, ...)`.

Android does not use refpolicy; SELinux Notebook `src/seandroid.md`: "private - This is policy
specifically for the core components of Android that looks much like the reference policy".
Its `file_contexts` comes from more than one source (same page: "Contains default file contexts
[...] The device/vendor may also produce these."); the libselinux 3.12 change "support multiple
context files for the file backend" (commit `1550c8aa`, author at google.com) fits that shape.
UNVERIFIED: how AOSP names and merges those fragments today (not read).

### 3.3 `mkfs.erofs --file-contexts` (family B)

**VERIFIED** (`prior-art/erofs-utils` @ `aa42697d`).

- `man/mkfs.erofs.1`: "`--file-contexts=file` Read SELinux label configuration/overrides from
  file in the selinux_file(5) format." and "`--mount-point=path` Specify the prefix of target
  filesystem path (default: /)."
- Needs a build with `./configure --with-selinux` ("enable and build with selinux support
  [default=no]"). nixpkgs has the switch but off: `pkgs/by-name/er/erofs-utils/package.nix` at
  rev `dd3cfca`: `selinuxSupport ? false` -> `lib.optional selinuxSupport "--with-selinux"`
  (fetched from GitHub raw).
- Implementation, `lib/config.c` / `lib/xattr.c`: it is plain libselinux,
  `selabel_open(SELABEL_CTX_FILE, {SELABEL_OPT_PATH = file_contexts}, 1)`, then per inode
  ```c
  if (cfg.mount_point)
          ret = asprintf(&fspath, "/%s/%s", cfg.mount_point, erofs_fspath(srcpath));
  else    ret = asprintf(&fspath, "/%s", erofs_fspath(srcpath));
  ret = selabel_lookup(cfg.sehnd, &secontext, fspath, mode);
  ```
  and any label already on the source file is dropped: "`/* if sehnd is valid, selabels will be
  overridden */`".
- **INFERENCE:** because it goes through `selabel_open` with `SELABEL_OPT_PATH`, the sibling
  `<file>.subs` / `<file>.subs_dist` are honoured (selabel_file(5): "This value is also used as
  the base name for determining the names of local customization files"). So
  `mkfs.erofs --file-contexts=fc --mount-point=/nix/store img.erofs ./store-contents`, with a
  wildcard substitution next to `fc` and libselinux >= 3.12, would label a store image entirely
  inside a derivation. Untested.
- Kernel side: `CONFIG_EROFS_FS_SECURITY` ("EROFS Security Labels ... default y"), and both
  refpolicy and Fedora have `fs_use_xattr erofs`.

### 3.4 `mksquashfs` (family A by default, family B via pseudo files)

**VERIFIED** (plougher/squashfs-tools @ `3bd46f82`, `squashfs-tools/mksquashfs_help.c` and
`action.c`). Upstream has **no** `file_contexts` option (grepped the help text for
`selinux`/`context`: nothing). What exists:

- "-xattrs: store extended attributes" (copies whatever the source files carry),
  "-no-xattrs", "-xattrs-exclude <regex>", "-xattrs-include <regex>".
- "-xattrs-add <name=val>: add the xattr <name> with <val> to files. [...] <val> by default will
  be treated as binary [...] but it can be prefixed with 0s, where it will be treated as base64
  encoded, or prefixed with 0x" — one value for all files.
- Per-file, without touching the source tree: pseudo-file definition
  `"filename x name=val"` — "create an extended attribute" (`-p`, `-pf <pseudo-file>`).
- Actions `xattrs-add(...)@expr`, `xattrs-exclude`, `xattrs-include` (table in `action.c`).
- Android carries its own wrapper with `-c <file_contexts>` (seen in 3.2; wrapper source not
  read).

**VERIFIED — Talos builds its labelled root exactly this way** (siderolabs/talos @ `a9a472f9`,
`tools/labeled-squashfs/main.go`):
> "Package main builds a SELinux-labeled squashfs image without requiring fakeroot or write
> access to security.* xattrs on the source tree. It walks the source rootfs, looks up each
> path's SELinux context against the supplied file_contexts, and emits a mksquashfs pseudo-file
> definition list. mksquashfs is then invoked with -xattrs-exclude '.*' so it ignores any xattrs
> on the source filesystem and -pf <pseudo> so it embeds the SELinux labels directly into the
> image."

Emitted line: `fmt.Fprintf(bw, "%s x security.selinux=0s%s\n", imgPath, b64)` with the value
`base64(ctx + "\x00")` ("libselinux's setfilecon writes the xattr with a trailing NUL byte").
Caveat (VERIFIED by reading it): the matcher is a ~30-line Go re-implementation (Go `regexp`,
"last matching entry wins" in file order, no substitutions, no literal-beats-regex tier). Fine
for Talos's 32-line `file_contexts`, not a general replacement for libselinux.

**INFERENCE:** NixOS ISO/netboot images already ship the store as squashfs; a pseudo-file list
generated by a real libselinux lookup (`setfiles -n -d`, see 3.6, or `selabel_lookup`) would
label it at build time.

### 3.5 `mke2fs -d` plus label tools

**VERIFIED** (tytso/e2fsprogs @ `76b5934a`, `misc/mke2fs.8.in`, `misc/create_inode.c`).

- "-d root-directory|tarball|-: Copy the contents of the given directory or tarball into the root
  directory of the file system. Tarball input is only available if mke2fs was compiled with
  libarchive support".
- xattrs are copied by default (`set_inode_xattr()` uses `llistxattr`/`lgetxattr`); opt out with
  `-E no_copy_xattrs`: "Normally mke2fs will copy the extended attributes of the files in the
  directory hierarchy specified via the (optional) -d option. This will disable the copy".
- `-E root_selinux=label`: "Specify the root directory SELinux security context as label,
  typically system_u:object_r:root_t".
- Tarball input carries xattrs too (`set_inode_xattr_tar()` in `create_inode_libarchive.c`
  iterates `archive_entry_xattr_*`). INFERENCE: a tar stream with synthetic
  `security.selinux` pax headers is a family-B route into ext4; not tested.
- Family-B injectors after the fact: `e2fsdroid -S file_contexts` (3.2) and `debugfs -w` with
  `ea_set` (3.6).

### 3.6 Bottlerocket's image builder (family B, two variants)

**VERIFIED** (bottlerocket-os/twoliter @ `249c0361`, `twoliter/embedded/rpm2img` and
`imghelper`). This is the cleanest recipe I found for ext4:

```sh
ROOT_LABELS=$(setfiles -n -d -F -m -r "${ROOT_MOUNT}" \
    "${SELINUX_FILE_CONTEXTS}" "${ROOT_MOUNT}" |
    awk -v root="${ROOT_MOUNT}" '{gsub(root"/","/"); gsub(root,"/"); print "ea_set", $1, "security.selinux", $4}')
mkfs.ext4 ... -d "${ROOT_MOUNT}" "${ROOT_IMAGE}" "${partsize["ROOT-A"]}M"
echo "${ROOT_LABELS}" | debugfs -w -f - "${ROOT_IMAGE}"
```
`setfiles -n` ("don't change any file labels") `-d` ("show what specification matched each
file") is used purely as a **label calculator**; its output is turned into `debugfs` `ea_set`
commands. Other partitions use `-E ...,no_copy_xattrs` with the comment "`no_copy_xattrs` keeps
out the build host's SELinux labels."

For an EROFS root the same script calls
`mkfs.erofs --file-contexts="${selinux_file_contexts}" --all-root -U ... -T ... "${root_image}" "${root_mount}"`.

The data partition is deliberately left unlabelled: "If we build on a host with SELinux enabled,
we could end up with labels that do not match our policy. Since we allow replacing the data
volume at runtime, we can't count on these labels being correct in any case, so the ext4 DATA
filesystem is created without them."

### 3.7 `systemd-repart`

**VERIFIED — no SELinux-specific logic** (`prior-art/systemd` @ `36c8cc57`, `src/repart/`: the
only match for `selinux|relabel|label_fix|mac_` is `LIBSELINUX_NOTE(recommended);`).

- `CopyFiles=` copies xattrs verbatim: `CopyFlags flags =
  COPY_HOLES|COPY_MERGE|COPY_REPLACE|COPY_SIGINT|COPY_HARDLINKS|COPY_ALL_XATTRS|...`
  (`repart.c`), and for the root dir `copy_xattr(sfd, NULL, rfd, NULL, COPY_ALL_XATTRS)`.
- Offline population delegates to the mkfs tool with a staging dir (`src/shared/mkfs-util.c`):
  ext2/3/4 `-d root`, squashfs `mksquashfs root node -noappend`, erofs `mkfs.erofs ... node root`.
- Extra mkfs arguments come from the environment (`docs/ENVIRONMENT.md`):
  "`$SYSTEMD_REPART_MKFS_OPTIONS_<FSTYPE>` – configure additional arguments to use for `mkfs`
  when formatting partition file systems." **INFERENCE:**
  `SYSTEMD_REPART_MKFS_OPTIONS_EROFS="--file-contexts=..."` turns repart into family B for erofs.
- So with repart alone the source tree must already be labelled (family A). Flatcar hit a
  practical problem with that (`build_library/build_image_util.sh` @ `f71587b2`):
  "systemd-repart stages in /var/tmp by default. Inside the SDK, this is within Docker's
  overlay, which may silently fail to accept SELinux labelling changes. We must therefore
  repoint TMPDIR to a bind-mounted directory."
- Could not find, in `man/repart.d.xml` or `man/systemd-repart.xml`, any documented SELinux
  option (grepped both for `selinux`: no match).

### 3.8 `mkosi` (family A)

**VERIFIED** (`prior-art/mkosi` @ `64ec65d4`).

- `mkosi/__init__.py`, `run_selinux_relabel()`:
  ```python
  run([setfiles, "-mFr", "/buildroot", "-T0", "-c", binpolicy, fc, "/buildroot"], sandbox=..., check=...)
  ```
  with `fc = <root>/etc/selinux/<SELINUXTYPE>/contexts/files/file_contexts` and `binpolicy` the
  image's own `policy.NN` (so contexts are validated against the *image's* policy via `-c`).
- Man page, `SELinuxRelabel=`: "Takes a boolean value or `auto`. Defaults to `auto`. [...] If set
  to `auto`, files will be relabeled if mkosi is not building a directory image, an SELinux
  policy is installed in the image and if setfiles is available."
- Documented limits: "Note that when running unprivileged, setfiles will fail to set any labels
  that are not in the host's SELinux policy. To ensure setfiles succeeds without errors, make
  sure to run mkosi as root or build from a host system with the same SELinux policy as the
  image you're building." and, for XFS: "Because mkfs.xfs does not support populating an XFS
  filesystem with extended attributes, loopback devices have to be used".

### 3.9 Flatcar's image build (family A, partial)

**VERIFIED** (flatcar/scripts @ `f71587b2`, `build_library/build_image_util.sh`).

- Policy assembled into the image root offline:
  `sudo semodule -n -s mcs -p "${root_fs_dir}" -i "${root_fs_dir}"/usr/share/selinux/mcs/*.pp`.
- Only `/etc` is labelled:
  ```sh
  # setfiles from version 3.11 requires the passed path to have no symlinks
  real_root_fs_dir=$(realpath "${root_fs_dir}")
  # TODO: Breaks the system:
  # sudo setfiles -Dv -r "${real_root_fs_dir}" -c .../policy/policy.* .../file_contexts "${real_root_fs_dir}"
  # sudo setfiles -Dv -r "${real_root_fs_dir}" -c .../policy/policy.* .../file_contexts "${real_root_fs_dir}"/usr
  # For now we only try it with /etc
  sudo setfiles -Dv -r "${real_root_fs_dir}" -c .../policy/policy.* .../file_contexts "${real_root_fs_dir}"/etc
  ```
  Reason given for doing it at build time: "the relabeling on boot would cause upcopies in the
  overlay." See 4.2 for what leaving `/usr` unlabelled means at run time.

### 3.10 OSTree / bootc / composefs (family B)

Covered in section 1(b): label is written into the object header (OSTree) or the EROFS
metadata image (composefs) from a `selabel_lookup` against the tree's own policy; composefs-rs
does the lookup with its own Rust matcher.

---

## 4. Other immutable / container-oriented distros (and two content-addressed stores)

| System | Policy | Host confinement | Default mode | How the read-only OS tree gets labels |
|---|---|---|---|---|
| Fedora CoreOS / Silverblue / bootc | Fedora `selinux-policy` (targeted) | yes | enforcing (UNVERIFIED here, not re-checked) | at image build, label in object hash / EROFS metadata (section 1) |
| Bottlerocket | own CIL policy "fortified" | yes, coarse | enforcing, cannot be disabled | at image build, `mkfs.erofs --file-contexts` or `debugfs ea_set`; `context=` mounts |
| Flatcar | refpolicy via Gentoo + 1 patch, type `mcs` | **no** (host runs as `kernel_t`) | permissive | `/usr` not labelled at all; `/etc` at build |
| Talos | own CIL policy | yes, coarse | permissive ("experimental") | at image build, squashfs pseudo-file xattrs |
| openSUSE MicroOS / SL Micro | Fedora policy downstream | yes | `setup-selinux` sets enforcing (install default not checked) | packages installed into a writable snapshot; full relabel from the initrd on request |
| GNOME OS | none | - | - | SELinux compiled out |
| Guix (on foreign distro) | one CIL module for the daemon | daemon only | host's | `restorecon -R /gnu` with regexes over store paths |

### 4.1 Bottlerocket

**VERIFIED** (`prior-art/bottlerocket-core-kit` @ `71ae7415`, `packages/selinux-policy/`, plus
twoliter in 3.6).

- **Custom policy, not refpolicy/Fedora.** 14 hand-written CIL files, 2,188 lines total,
  compiled with `secilc --policyvers=32 *.cil`; `SELINUXTYPE=fortified`, `SELINUX=enforcing`;
  spec says `License: Apache-2.0 OR MIT`. Design goals,
  https://github.com/bottlerocket-os/bottlerocket/blob/develop/SECURITY_FEATURES.md :
  > "Bottlerocket enables SELinux by default, sets it to enforcing mode, and loads the policy
  > during boot. There is no way to disable it. [...] The policy in Bottlerocket has the following
  > objectives: 1) Prevent most components from directly modifying the API settings. 2) Block
  > most components from modifying the container archives saved on disk. 3) Stop containers from
  > directly modifying the layers for other running containers."
- Kernel command line carries `selinux=1 enforcing=1` (`rpm2img`: `BASE_KERNEL_ARGS=...`).
- **File contexts are prefix-agnostic.** `fs.cil`:
  ```
  (filecon "/.*" any os)
  (filecon "/.*/usr/lib/systemd/systemd" file init_exec)
  (filecon "/.*/usr/bin/mount" file mount_exec)
  (filecon "/.*/usr(/fips)?/bin/containerd.*" file runtime_exec)
  ```
  The leading `/.*` makes a rule match the same file under any root prefix. Writable areas are
  exempted with empty contexts: `(filecon "/local/.*" any ())`, `(filecon "/var/.*" any ())`
  (CIL reference, `secilc/docs/cil_file_labeling_statements.md`: "An empty context list
  represented by `()` can be used to indicate that matching files should not be re-labeled. This
  will be interpreted as `<<none>>` within the file_contexts(5) file.").
  **INFERENCE:** the `/.*/...` trick is a regex-only way to get what the 3.12 `*` substitution
  does; it would also catch `/nix/store/<hash>-x/usr/...` but not NixOS's `/nix/store/<hash>-x/bin`
  unless the pattern drops `/usr`.
- **Whole-filesystem labels via mount options** for everything that is not the root image.
  Examples from `packages/release/*.mount`:
  `Options=defaults,ro,loop,nosuid,nodev,noexec,noatime,context=system_u:object_r:os_t:s0`
  (loop-mounted image), `Options=nosuid,nodev,noatime,lowerdir=/usr/libexec/cni,upperdir=...,context=system_u:object_r:cni_exec_t:s0`
  (overlay), and tmpfs secrets with `context=system_u:object_r:secret_t:s0`. The policy gates who
  may do that (`rules.cil`): "Only trusted components are allowed to relabel all files, and to
  override filesystem labels through "*context=" mount options."
- **`/etc` is a tmpfs, so the policy has to be copied there at boot.**
  `selinux-policy-files.service`:
  > "Userspace expects the SELinux policy files to be available in /etc/selinux. Because our /etc
  > is a tmpfs mount, we need to copy the policy files from the root filesystem during startup.
  > Ordinarily we would use a tmpfiles.d snippet for this, but we need to ensure that the
  > file_contexts are available before tmpfiles.d runs, so that relabel directives work as
  > expected."

  (`ExecStart=/usr/bin/cp -r -n /usr/share/factory/etc/selinux /etc`; the image itself has
  `/etc/selinux -> ../usr/share/factory/etc/selinux`.) A drop-in orders early systemd units
  after it: "Early systemd units that import credentials look up SELinux labels in /etc/selinux
  before they start, and fail if the policy files are only partially copied." **This is the
  exact problem libselinux 3.12's `/usr/lib/selinux` fallback (2(f)) removes.**
- Run-time fix-ups are explicit and narrow: `prepare-var.service` runs
  `setfiles -F /etc/selinux/fortified/contexts/files/file_contexts /var/lib/kernel-devel ...` on
  six directories it has just created; tmpfiles lines set labels directly
  (`T /var/log/kdump - - - - security.selinux=system_u:object_r:secret_t:s0`).

### 4.2 Flatcar Container Linux

**VERIFIED** (docs page https://www.flatcar.org/docs/latest/security/encryption/selinux/ ,
`prior-art/flatcar-scripts` sparse @ `f71587b2`).

- Docs: "Flatcar Container Linux implements SELinux, but currently does not enforce SELinux
  protections by default." Making enforcing permanent means replacing the `/etc/selinux/config`
  symlink ("replace the symbolic link /etc/selinux/config with the file it targets"), and the
  docs' debugging recipe starts with "copy the policy store from Flatcar Container Linux's
  read-only /usr to a writable file system location" (`cp -a /usr/lib/selinux/mcs /etc/selinux`,
  `cp -a /usr/lib/selinux/policy /var/lib/selinux`). Also: "SELinux enforcement is currently
  incompatible with Btrfs volumes and volumes that are shared between multiple containers."
- Policy = upstream refpolicy tag + the Gentoo patch tarball + one Flatcar patch
  (`coreos/user-patches/sec-policy/flatcar-selinux-patches/README.md`: "Clone the refpolicy
  repo [...] Checkout the appropriate tag [...] Apply the Gentoo patch [...] Apply our changes").
  The Flatcar patch is 562 lines touching 9 files.
- **The host is effectively unconfined; SELinux is there for containers.** Evidence:
  - the AVCs quoted in that patch show host programs in `kernel_t` and `/usr` content as
    `unlabeled_t`, e.g. `comm="systemd" ... scontext=system_u:system_r:kernel_t:s0` and
    `path="/usr/lib/modules/6.6.56-flatcar/extra/spl.ko" dev="overlay" ...
    tcontext=system_u:object_r:unlabeled_t:s0`, with matching additions like
    `allow kernel_t unlabeled_t:system { module_load };`
  - a carried systemd patch `0004-systemd-Disable-SELinux-permissions-checks.patch` (`#if
    HAVE_SELINUX` -> `#if 0` in `src/core/selinux-access.c`): "We don't care about the
    interaction between systemd and SELinux policy [...] This has no impact on our SELinux
    use-case, which is purely intended to limit containers and not anything running directly on
    the host."
  - labelling `/usr` at build is commented out as "TODO: Breaks the system" (3.9).
- **INFERENCE:** Flatcar is the documented example of the fallback "do not label the immutable
  tree, let everything on the host run in one domain". It works only because nothing on the host
  is expected to be confined. It is the opposite of the stated NixOS goal, and worth knowing as
  the place a half-finished port ends up.

### 4.3 Talos Linux

**VERIFIED** (`prior-art/talos` sparse @ `a9a472f9`; docs
https://docs.siderolabs.com/talos/v1.14/security/selinux.md).

- Docs: "Talos Linux 1.10 introduces initial SELinux support. Talos currently contains a basic
  SELinux policy that is designed to protect the OS from workloads, including privileged pods.
  [...] it is out of its scope to secure the Kubernetes components themselves." and "The default
  mode is permissive, as currently some CNI and CSI solutions as well as extensions are
  incompatible with it." Enforcing is opt-in with `enforcing=1` on the kernel command line; the
  page still labels the feature "(experimental)".
- Custom CIL policy under `internal/pkg/selinux/policy/selinux/` (3,638 lines of CIL in 24 files),
  compiled in the Dockerfile with
  `secilc -o /policy/policy.33 -f /policy/file_contexts -c 33 /selinux/**/*.cil`. The binary
  policy is embedded in the init binary (`//go:embed policy/policy.33` in
  `internal/pkg/selinux/selinux.go`); enabling is keyed off the kernel command line
  (`selinux=1`), "By default if SELinux is enabled we consider it to be permissive".
- The generated `file_contexts` is 32 lines, plain FHS (`/usr/bin(/.*)? ... bin_exec_t`,
  `/usr/bin/init -- init_exec_t`, `/usr/lib/udev/[^/.]+ -- udev_exec_t`).
- Root filesystem labelled at build by the pseudo-file method in 3.4.
- Volumes Talos does not mount itself get a single label by mount option (docs, "CSI volumes"):
  `mountOptions: - context=system_u:object_r:ephemeral_t:s0`.

### 4.4 openSUSE MicroOS / SL Micro

**VERIFIED** (`prior-art/transactional-update` @ `df0a8f20`, `prior-art/microos-tools` @
`3a9480dd`, openSUSE/selinux-policy `factory` README and `config/file_contexts.subs_dist`
fetched from GitHub raw).

- **Policy is a Fedora downstream.** README: "The openSUSE SELinux policy is a downstream of the
  Fedora SELinux policy with additional openSUSE specific changes. [...] Every month the openSUSE
  SELinux group fetches the new updates in the Fedora `rawhide` branch into the openSUSE
  `factory` branch".
- **Layout differences are expressed as `subs_dist` aliases**, on top of Fedora's list:
  ```
  /usr/local /usr
  /srv/www /var/www
  /srv/www/htdocs /var/www/html
  /srv/tftpboot /var/lib/tftpboot
  /usr/lib/postfix/bin /usr/libexec/postfix
  /var/lib/kerberos /var/kerberos
  ```
  This is the best existing example of porting the Fedora policy to another distro's paths with
  equivalence rules instead of rewriting `.fc` files.
- **Normal updates have no separate labelling pass in this code.** `transactional-update`
  creates a writable btrfs snapshot and runs the package manager chrooted into it, with
  `/var/lib/selinux` bind-mounted (`lib/Transaction.cpp`); the snapshot is sealed read-only
  afterwards. (UNVERIFIED, general RPM behaviour not checked here: the files get their labels
  from RPM's SELinux plugin as on any RPM system.) One wrinkle handled explicitly: "If packages installed files
  into /var (which is not allowed, but still happens), they will end up in the root file system,
  but will always be shadowed by the real /var mount. Due to that they also won't be relabelled
  at any time" -> it chroots and runs `selinux_restorecon("/var",
  SELINUX_RESTORECON_RECURSE | SELINUX_RESTORECON_IGNORE_DIGEST)` on the snapshot's `/var`.
- **Full relabel of the read-only root happens in the initrd**, before pivot, by temporarily
  flipping the snapshot writable. `selinux/98selinux-microos/selinux-microos-relabel.sh`:
  ```sh
  mount -o remount,rw "${ROOT_SELINUX}"
  oldrovalue="$(btrfs prop get "${ROOT_SELINUX}" ro | cut -d= -f2)"
  btrfs prop set "${ROOT_SELINUX}" ro false
  ...
  LANG=C chroot "$ROOT_SELINUX" /sbin/setfiles $FORCE -T 0 -e /proc -e /sys -e /dev "/etc/selinux/${SELINUXTYPE}/contexts/files/file_contexts" $(chroot "$ROOT_SELINUX" cut -d" " -f2 /proc/mounts)
  btrfs prop set "${ROOT_SELINUX}" ro "${oldrovalue}"
  ```
  It is triggered by a marker, not by policy change: `/etc/selinux/.autorelabel`, a newer
  `/.autorelabel`, or `autorelabel` on the kernel command line. `transactional-update` moves the
  marker because `/` is read-only: "Move an /.autorelabel file from initial installation to
  writeable location". Remaining filesystems get generated units
  (`selinux-autorelabel-generator`): `ExecStart=/sbin/restorecon -R -T 0 <mountpoint>` ordered
  `Before=local-fs.target`.
- **Overlayfs `/etc` needed three workarounds** (same script):
  > "On overlayfs, st_dev isn't consistent so setfiles thinks it's a different mountpoint,
  > ignoring it. st_dev changes also on copy-up triggered by setfiles itself, so the only way to
  > relabel properly is to list every file explicitly. That's not all: There's a kernel bug that
  > security.selinux of parent directories is lost on copy-up (bsc#1210690). Work around that by
  > visiting children first and only then the parent directories."

  (`find /etc -depth -exec /sbin/setfiles ... {} +`.) Relevant to NixOS `system.etc.overlay`.
- SUSE upstreamed the read-only tolerance into libselinux 3.11 (commit `fd411d50`, quoted in
  2(f)); its message records the alternatives they rejected, including "-x skip all subvolumes:
  break cases of subvolumes which aren't mounted explicitly but still need to be relabelled".
- `transactional-update setup-selinux` (man page: "Sets up a SELinux system: Installs the default
  SELinux "Targeted policy" and enables it") appends `security=selinux selinux=1` to the kernel
  command line and sets `SELINUX=enforcing`, `SELINUXTYPE=targeted`.
- Could not determine from these two repos whether a policy *update* schedules a relabel
  automatically (that would be in the `selinux-policy` RPM scriptlets on src.opensuse.org, not
  fetched).

### 4.5 GNOME OS

**VERIFIED — GNOME OS does not ship SELinux.** `prior-art/gnome-build-meta` (sparse) @
`49548603`, `git grep -i selinux` over the tree finds only switches turning it off:
`elements/core-deps/systemd-base.bst: -Dselinux=disabled`,
`elements/sdk/glib.bst: -Dselinux=disabled`, `elements/core/gdm.bst: -Dselinux=disabled` with the
comment "Our configuration is similar to redhat but without selinux",
`elements/core-deps/NetworkManager.bst: -Dselinux=false`,
`elements/core-deps/flatpak.bst: -Dselinux_module=disabled`. There is an optional AppArmor
sysupdate feature (`files/sysupdate/apparmor.feature`). Nothing to borrow.

### 4.6 GNU Guix on a foreign distro (content-addressed store, regex labelling)

**VERIFIED** (codeberg.org/guix/guix `master`: `etc/guix-daemon.cil.in` and `doc/guix.texi`
node "SELinux Support").

- Scope: "Since Guix System does not provide an SELinux base policy, the daemon policy cannot be
  used on Guix System." It is a single CIL module that confines `guix-daemon` on Fedora-like
  hosts.
- Store labelling is by regex, with one type for all store content and regexes picking out the
  daemon binary:
  ```
  (filecon "@storedir@(/.+)?"      any  (unconfined_u object_r guix_store_content_t (low low)))
  (filecon "@storedir@/.+-(guix-.+|profile)/bin/guix-daemon" file (system_u object_r guix_daemon_exec_t (low low)))
  (filecon "@storedir@/[a-z0-9]+-guix-daemon"                file (system_u object_r guix_daemon_exec_t (low low)))
  ```
  applied with `mount -o remount,rw /gnu/store; restorecon -R /gnu /var/guix`.
- The manual lists the weaknesses of that approach itself:
  > "Currently all files with a name matching the regular expression
  > `/gnu/store/.+-(guix-.+|profile)/bin/guix-daemon` are assigned the label
  > `guix_daemon_exec_t`; this means that *any* file with that name in any profile would be
  > permitted to run in the `guix_daemon_t` domain. This is not ideal. An attacker could build a
  > package that provides this executable and convince a user to install and run it"

  > "You will need to relabel the store directory after all upgrades to guix-daemon"

  > "We could generate a much more restrictive policy at installation time, so that only the
  > *exact* file name of the currently installed `guix-daemon` executable would be labelled
  > [...] The downside is that root would have to install or upgrade the policy at installation
  > time whenever the Guix package [...] is upgraded."

  and a symlink issue that NixOS shares: "By design, the file label of the destination of a
  symlink is independent of the file label of the link itself. [...] the links to these profiles
  inherit the label of the directory they are in."
- **INFERENCE:** Guix names the two poles a NixOS design has to choose between: label by a
  pattern on the path inside the package (cheap, closure-independent, spoofable by any package
  that ships the same relative path) or label exact store paths (precise, but something must be
  regenerated per closure — which is what SENix does inside the policy build).

### 4.7 Nix installers on SELinux hosts (same pattern, for completeness)

**VERIFIED** (`prior-art/NixOS-nix-installer` @ `ef7650b`, cloned by another agent,
`src/action/linux/selinux/nix.fc`): eight regexes keyed on the path inside a store path, e.g.
`/nix/store/[^/]+/s?bin(/.*)? system_u:object_r:bin_t:s0`,
`/nix/store/[^/]+/lib/systemd/system(/.*)? system_u:object_r:systemd_unit_file_t:s0`,
`/nix/store/[^/]+/lib(/.*)? ...lib_t`, `/nix/store/[^/]+/etc(/.*)? ...etc_t`. With everything
executable as `bin_t`, the Fedora fallback in section 6 puts `nix-daemon` in
`unconfined_service_t`. I did not look further; presumably covered elsewhere in this project.

---

## 5. The kernel side

Kernel quotes are from mainline v7.4-rc6 (`prior-art/linux-excerpts/`, commit `292ac9b6`);
URL form `https://github.com/torvalds/linux/blob/292ac9b693fa0ccb541abb54c60a8507507ce364/<path>`.
Man page quotes are mount(8) from util-linux `master` @ `e840a17e`
(`sys-utils/mount.8.adoc`). Notebook = SELinux Notebook @ `7cd56dc9`.

### 5(a) `nosuid` mounts and domain transitions

**VERIFIED — the rule.** mount(8), option `nosuid`:
> "Do not honor set-user-ID and set-group-ID bits or file capabilities when executing programs
> from this filesystem. In addition, SELinux domain transitions require permission
> *nosuid_transition*, which in turn needs also policy capability *nnp_nosuid_transition*."

Notebook, `src/computing_security_contexts.md`:
> "If the loaded SELinux policy has the nnp_nosuid_transition policy capability enabled there are
> potentially two additional permissions that are required to permit a domain transition:
> nosuid_transition for nosuid mounted filesystems, and nnp_transition for threads with the
> no_new_privs flag. If the nnp_nosuid_transition policy capability is disabled, such domain
> transitions are denied but bounded domain transitions are still allowed."

**VERIFIED — the code, including the different failure modes.** `security/selinux/hooks.c`:
```c
static int check_nnp_nosuid(const struct linux_binprm *bprm, ...)
{
	int nnp = (bprm->unsafe & LSM_UNSAFE_NO_NEW_PRIVS);
	int nosuid = !mnt_may_suid(bprm->file->f_path.mnt);
	...
	if (new_crsec->sid == old_crsec->sid)
		return 0; /* No change in credentials */
	if (selinux_policycap_nnp_nosuid_transition()) {
		av = 0;
		if (nnp)    av |= PROCESS2__NNP_TRANSITION;
		if (nosuid) av |= PROCESS2__NOSUID_TRANSITION;
		rc = avc_has_perm(old_crsec->sid, new_crsec->sid, SECCLASS_PROCESS2, av, NULL);
		if (!rc) return 0;
	}
	/* We also permit NNP or nosuid transitions to bounded SIDs ... */
	rc = security_bounded_transition(old_crsec->sid, new_crsec->sid);
	if (!rc) return 0;
	/* NNP:  Operation not permitted for caller.  nosuid:  Permission denied to file. */
	if (nnp) return -EPERM;
	return -EACCES;
}
```
and in `selinux_bprm_creds_for_exec()`:
```c
if (old_crsec->exec_sid) {                      /* explicit: setexeccon() */
	new_crsec->sid = old_crsec->exec_sid;
	/* Fail on NNP or nosuid if not an allowed transition. */
	rc = check_nnp_nosuid(bprm, old_crsec, new_crsec);
	if (rc) return rc;
} else {                                        /* automatic: type_transition */
	rc = security_transition_sid(old_crsec->sid, isec->sid, SECCLASS_PROCESS, NULL, &new_crsec->sid);
	...
	/* Fallback to old SID on NNP or nosuid if not an allowed transition. */
	rc = check_nnp_nosuid(bprm, old_crsec, new_crsec);
	if (rc) new_crsec->sid = old_crsec->sid;
}
```

So, on a nosuid mount without `process2 nosuid_transition` (and without a typebounds
relationship):

| Kind of transition | Result |
|---|---|
| **Automatic** (`type_transition` on exec) | **Not taken, and the exec still succeeds.** The program runs in the caller's domain; the exec then needs `execute_no_trans` on the file's type. The failed `process2` check goes through `avc_has_perm()`, so a `nosuid_transition` denial should appear in the audit log (not tested), but nothing fails visibly. |
| **Explicit** (`setexeccon`, i.e. `runcon`, login/sshd/PAM picking a user context, systemd `SELinuxContext=`) | **`execve` fails with `EACCES`** (`EPERM` if NNP is the cause). |

- "nosuid" here is a property of the **mount the executable was opened through**, and it is also
  forced for foreign mount namespaces and user-namespace mounts. `fs/namespace.c`:
  ```c
  bool mnt_may_suid(struct vfsmount *mnt)
  {
  	/* Foreign mounts (accessed via fchdir or through /proc symlinks) are always treated as if
  	 * they are nosuid. This prevents namespaces from trusting potentially unsafe suid/sgid
  	 * bits, file caps, or security labels that originate in other namespaces. */
  	return !(mnt->mnt_flags & MNT_NOSUID) && check_mnt(real_mount(mnt)) &&
  	       current_in_userns(mnt->mnt_sb->s_user_ns);
  }
  ```
- It is a per-mount (VFS) flag, changeable on a bind mount. mount(8): "It's also possible to
  change nosuid, nodev, noexec, noatime, nodiratime, relatime and nosymfollow VFS entry flags via
  a "remount,bind" operation."

**VERIFIED — what the two big policies grant.** Both enable the capability
(`policy/policy_capabilities`: `policycap nnp_nosuid_transition;` in refpolicy @ `cb849ccd` and
Fedora @ `2f55041d`), but grant the permission only for init-started domains and a few specials:

- refpolicy `policy/modules/system/init.te`:
  `allow { init_t initrc_t } { daemon init_domain_type init_script_domain_type systemprocess }:process2 { nnp_transition nosuid_transition };`
  plus `container.te`/`bubblewrap.if`. It also ships opt-in macros in
  `policy/support/misc_patterns.spt`: `nosuid_domtrans_pattern` ("Automatic domain transition
  patterns on nosuid filesystem": `domtrans_pattern($1,$2,$3)` + `allow $1 $3:process2
  nosuid_transition;`) and `nnp_domtrans_pattern`. The ordinary `domtrans_pattern` does **not**
  include it, and no module in this tree calls `nosuid_domtrans_pattern` (grep: only the
  definition; `nnp_domtrans_pattern` has two callers).
- Fedora `policy/modules/system/init.if`: `allow init_t $1:process2 { nnp_transition
  nosuid_transition };` inside the daemon-domain interfaces, an explicit
  `init_nosuid_domain()` ("Allow nosuid_transition from systemd into a confined domain"), and
  one-offs in `mount.if`, `sysnetwork.if`, `selinuxutil.if`, `xserver.if`, `kpatch.if`,
  `thumb.if`.

**INFERENCE for NixOS** (store mounted `nosuid`, per the research log): transitions *from
systemd into services* already work with either policy; every other transition does not. With
upstream rules unchanged, `sshd_t -> user shell`, `unconfined_t -> passwd_t`, `crond_t -> job`,
`sudo`/`newrole`/`run_init` are either silently skipped or fail with `EACCES`. The fix has to be
systematic. Three shapes, none tested here: (1) drop `nosuid` from the store mount when SELinux
is on; (2) one global rule such as `allow domain domain:process2 nosuid_transition;`, which makes
the nosuid check a no-op while `process transition` and `file entrypoint` still gate every
transition; (3) derive one `process2 nosuid_transition` rule per existing `type_transition ...
:process` rule from the compiled policy. The Notebook's guidance on the sibling permission is
worth reading before choosing (2): "a reasonable criterion could be that the target domain and
any domains that it can possibly transition into are reasonably confined".

### 5(b) `context=`, `fscontext=`, `defcontext=`, `rootcontext=`

**VERIFIED — semantics** (mount(8)):
> "The **context=** option is useful when mounting filesystems that do not support extended
> attributes [...] Even where xattrs are supported, you can save time not having to label every
> file by assigning the entire disk one security context."
>
> "The **fscontext=** option works for all filesystems, regardless of their xattr support. The
> fscontext option sets the overarching filesystem label to a specific security context. [...]
> Individual file labels are still obtained from the xattrs on the files themselves."
>
> "You can set the default security context for unlabeled files using **defcontext=** option.
> This overrides the value set for unlabeled files in the policy and requires a filesystem that
> supports xattr labeling."
>
> "The **rootcontext=** option allows you to explicitly label the root inode of a FS being
> mounted before that FS or inode becomes visible to userspace. This was found to be useful for
> things like stateless Linux. The special value *@target* can be used to assign the current
> context of the target mountpoint location."
>
> "Note that the kernel rejects any remount request that includes the context option, *even*
> when unchanged from the current context."

**VERIFIED — restrictions, from the code** (`security/selinux/hooks.c`):

- **Per superblock, not per mount.** The values live in
  `struct superblock_security_struct { u32 sid; u32 def_sid; u32 mntpoint_sid; ... unsigned short
  flags; /* which mount options were specified */ }` (`include/objsec.h`). A second mount of the
  same superblock with different options fails: `pr_warn("SELinux: mount invalid.  Same
  superblock, different security settings for (dev %s, type %s)\n", ...)`, `rc = -EINVAL`; also
  "previously mounted with options, but not on this attempt?" -> same error. **Consequence for
  bind mounts:** a bind mount is a new mount of the same superblock, so it cannot carry its own
  `context=`; mount(8) on `remount,bind`: "The other flags (for example filesystem-specific
  flags) are silently ignored."
- **Not available before the first policy load.** `selinux_set_mnt_opts()` and the option
  parser: `pr_warn("SELinux: Unable to set superblock options before the security server is
  initialized\n"); return -EINVAL;`. Without options the superblock is simply queued: "Defer
  initialization until selinux_complete_init, after the initial policy is loaded and the
  security server is ready to handle calls." **INFERENCE:** anything the initrd mounts before
  the policy is loaded (on NixOS: `/`, `/nix/store`) cannot use these options at all, unless
  the policy is loaded in the initrd first.
- **`context=` excludes `defcontext=`** (parser: `case Opt_context: if (opts->context_sid ||
  opts->defcontext_sid) goto err;`), and **`defcontext=` needs an xattr filesystem**:
  "SELinux: defcontext option is invalid for this filesystem type".
- **A `context=` mount cannot be relabelled.** `selinux_is_sblabel_mnt()`: "/* Never allow
  relabeling on context mounts */ case SECURITY_FS_USE_MNTPOINT: ... return 0;" and then
  `selinux_inode_setxattr()`: `if (!(sbsec->flags & SBLABEL_MNT)) return -EOPNOTSUPP;`. Every
  inode reports `sbsec->mntpoint_sid`, and new files get it too
  (`selinux_determine_inode_label()`).
- **User-namespace mounts lose labels.** "If this is a user namespace mount and the filesystem
  type is not explicitly whitelisted, then no contexts are allowed on the command line and
  security labels must be ignored." (whitelist in code: tmpfs, ramfs, devpts, overlay).
- **xattr filesystem without xattr support falls back or fails.** `sb_check_xattr_support()`:
  "SELinux: (dev %s, type %s) has no xattr support" -> "falling back to genfs" if the policy
  has a `genfscon` for that type, else `-EOPNOTSUPP`.

**INFERENCE:** a `context=` mount gives every executable on that filesystem the *same* type, so
`type_transition` rules keyed on `sshd_exec_t` etc. can never fire there. It suits secrets
tmpfs, `/boot`, or a whole-store "everything is `usr_t`/`bin_t`" fallback, not a confined
system. Bottlerocket and Talos use it exactly for the non-OS filesystems (4.1, 4.3).

### 5(c) Hard links: one inode, one label

**VERIFIED.** The label is stored per inode: `struct inode_security_struct { struct inode
*inode; ... u32 sid; /* SID of this object */ ... }` (`security/selinux/include/objsec.h`), and
for xattr filesystems it is the inode's `security.selinux` xattr
(`inode_doinit_with_dentry()` -> `inode_doinit_use_xattr()`). All names of an inode therefore
share one label. Userspace acknowledges it: setfiles(8) "If there are multiple hard links to a
file that match different specifications and those specifications indicate different security
contexts, then a warning is displayed"; code path and the 3.11/3.12 `SKIP_MULTILINK` / `-j`
additions are in 2(f).

### 5(d) overlayfs

**VERIFIED.**

- **Whose label is shown.** overlayfs has `fs_use_xattr overlay` in both policies, and its xattr
  handler reads from the real inode — the upper one if it exists, else the topmost lower one —
  using the mounter's credentials. `fs/overlayfs/xattrs.c`:
  ```c
  ovl_i_path_real(inode, &realpath);
  with_ovl_creds(dentry->d_sb)
  	return vfs_getxattr(mnt_idmap(realpath.mnt), realpath.dentry, name, value, size);
  ```
  `fs/overlayfs/util.c`, `ovl_i_path_real()`: `path->dentry = ovl_i_dentry_upper(inode); if
  (!path->dentry) { path->dentry = lowerpath->dentry; ...}`. The libselinux 3.12 commit message
  says the same in one line: "overlayfs presents the underlying layer's on-disk
  security.selinux xattrs".
- **Two permission checks, both include MAC.** `Documentation/filesystems/overlayfs.rst`,
  "Permission model":
  > "a) check if current task is allowed access based on local DAC (owner, group, mode and posix
  > acl), as well as MAC checks
  > b) check if stashed credentials would be allowed real operation on lower or upper layer based
  > on underlying filesystem permissions, again including MAC checks"

  "In the old mount api the credentials of the task calling mount(2) are stashed." INFERENCE:
  whatever mounts the overlay (an initrd process before policy load, or `mount_t`/`init_t`
  later) must itself be allowed to read the lower files' types.
- **Copy-up preserves the label.** `selinux_inode_copy_up()`: "Get label from overlay inode and
  set it in create_sid"; `selinux_inode_copy_up_xattr()`: "The copy_up hook above sets the
  initial context on an inode, but we don't then want to overwrite it by blindly copying all the
  lower xattrs up. Instead, filter out SELinux-related xattrs following policy load."
- **Relabelling through an overlay copies files up.** Flatcar's build script: "the relabeling on
  boot would cause upcopies in the overlay" (3.9). MicroOS documents further traps (4.4):
  inconsistent `st_dev`, and a kernel bug losing the parent directory's label on copy-up
  (bsc#1210690, not independently checked).
- **`context=` works on overlay mounts** (Bottlerocket units in 4.1), with the 5(b) limits.
- **Data-only lower layers hide the data file's metadata entirely** (quote in 1(a)); that is
  what composefs relies on. Doc: "Since kernel version v6.8, "data-only" lower layers can also be
  added using the "datadir+" mount options".

### 5(e) Filesystem types NixOS uses for the store

How a type is labelled is decided by the **policy** (`fs_use_xattr` / `fs_use_trans` /
`genfscon`), provided the kernel driver implements `security.*` xattrs. `security_fs_use()` in
`security/selinux/ss/services.c`: look for an `fs_use_*` entry; else try `genfscon` ->
`SECURITY_FS_USE_GENFS`; else `sbsec->behavior = SECURITY_FS_USE_NONE` with
`*sid = SECINITSID_UNLABELED`.

| FS | Kernel support (VERIFIED) | refpolicy @ `cb849ccd` | Fedora @ `2f55041d` | Result |
|---|---|---|---|---|
| ext4, xfs, btrfs, f2fs, zfs, bcachefs | xattr | `fs_use_xattr` | `fs_use_xattr` | per-file labels, relabel possible |
| **tmpfs** | `mm/shmem.c` has `shmem_security_xattr_handler` | `fs_use_trans tmpfs ... tmpfs_t` | same | label by transition from creator + fs label; can be set explicitly (`SBLABEL_MNT` covers `SECURITY_FS_USE_TRANS`); `rootcontext=`/`context=` usable; no `security.sehash` |
| **erofs** | `CONFIG_EROFS_FS_SECURITY` ("EROFS Security Labels", default y) | `fs_use_xattr erofs` | `fs_use_xattr erofs` | per-file labels fixed at image build; read-only |
| **squashfs** | `CONFIG_SQUASHFS_XATTR` + security handler in `fs/squashfs/xattr.c` | `fs_use_xattr squashfs` | `fs_use_xattr squashfs` | as erofs |
| **overlay** | pass-through, 5(d) | `fs_use_xattr overlay` | `fs_use_xattr overlay` | labels of the underlying layer |
| **FUSE** | xattr ops are forwarded to the daemon; `FUSE_SECURITY_CTX` passes the creation context | `genfscon fuse / fusefs_t` (also `fuseblk`) | same | **one label for the whole mount** unless the policy is changed to `fs_use_xattr fuse` *and* the daemon stores the xattr |
| **virtiofs** | FUSE transport, own fstype | `fs_use_xattr virtiofs` + fallback `genfscon virtiofs / virtiofs_t` | same | per-file labels if the daemon supports xattrs, otherwise "falling back to genfs" |
| **9p** | `CONFIG_9P_FS_SECURITY` ("9P Security Labels") | **no statement at all** (grepped `policy/modules/kernel/*.te`) -> `SECURITY_FS_USE_NONE`, everything `unlabeled_t` | `genfscon 9p / nfs_t` | no per-file labels with either policy as shipped |
| **NFS** | labeled NFS (v4.2): `fs/nfs/getroot.c` `if (server->caps & NFS_CAP_SECURITY_LABEL) kflags \|= SECURITY_LSM_NATIVE_LABELS;` -> SELinux `SECURITY_FS_USE_NATIVE` | `genfscon nfs / nfs_t`, `nfs4` | same | one label (`nfs_t`) unless server exports with `security_label` |

Supporting quotes:

- Notebook `src/file_labeling_statements.md`: "The *fs_use_trans* statement is used to allocate
  a security context to pseudo filesystems such as pseudo terminals and temporary objects. The
  assigned context is derived from the creating process and that of the filesystem type based on
  transition rules." / "The *genfscon* statement is used to allocate a security context to
  filesystems that cannot support any of the other file labeling statements".
- virtiofsd README (gitlab.com/virtio-fs/virtiofsd, `main`): "`--security-label[=<always|auto|never>]`
  Enable support for security label (SELinux), implies --xattr. [...] The default is `never`."
  and "it is recommended to remap guest's "security.selinux" xattr to say
  "trusted.virtiofs.security.selinux" on host [...] `--xattrmap=:map:security.selinux:trusted.virtiofs.:`
  [...] Setting trusted xattr on host requires CAP_SYS_ADMIN."
- exports(5) (nfs-utils): "security_label: With this option set, clients using NFSv4.2 or higher
  will be able to set and retrieve security labels (such as those used by SELinux). This will
  only work if all clients use a consistent security policy." Notebook
  `src/network_support.md`: "Labeled NFS clients must use a consistent security policy."
- UNVERIFIED (not looked up): how QEMU's 9p server maps guest `security.*` xattr operations for
  each `security_model`.

**INFERENCE for NixOS VM tests:** a store shared from the host over 9p cannot have per-file
labels under refpolicy or Fedora policy; SELinux tests need a disk-image store (ext4/erofs,
labelled at build per section 3) or virtiofs with `--security-label` and an xattr map.

### 5(f) Before the first policy load

**VERIFIED** (same `hooks.c`):

- Any `security.selinux` value can be written by the file owner / a capable task
  (`if (!selinux_initialized()) return (inode_owner_or_capable(idmap, inode) ? 0 : -EPERM);`),
  unvalidated. This is what makes initrd labelling with the target's `file_contexts` possible
  (1(e)).
- After load, writing a context the loaded policy does not define needs `CAP_MAC_ADMIN` plus
  SELinux `capability2 mac_admin` (code in 1(b)). In Fedora's policy that permission exists only
  for `install_t` (`contrib/anaconda.te`: `allow install_t self:capability2 mac_admin;` — the
  domain of `/usr/bin/bootc`, `/usr/bin/ostree`, `/usr/bin/rpm-ostree` per `anaconda.fc`),
  `setfiles_mac_t` and `livecd_t`; it is explicitly withheld from unconfined domains
  (`kernel/domain.te`: `allow unconfined_domain_type self:capability2 ~{ mac_admin mac_override };`).
  In refpolicy I found no domain with `capability2 mac_admin` at all (grep over `*.te`).
- Programs exec'd before load are labelled with the `init` initial SID ("Before policy is
  loaded, label any task outside kernel space as SECINITSID_INIT"); refpolicy enables the
  matching `policycap userspace_initial_context;` ("Enable separate user space context for
  processes started before first policy load. Requires libsepol 3.7 and kernel 6.8."), Fedora
  has it commented out.
- systemd as PID 1 loads the policy itself and switches its own context without re-exec
  (`prior-art/systemd`, `src/core/selinux-setup.c`): `sym_selinux_init_load_policy(&enforce)`,
  then `mac_selinux_get_create_label_from_exe(SYSTEMD_BINARY_PATH, &label)` and
  `sym_setcon_raw(label)`. In an initrd it only does so if a policy is present: "Don't load
  policy in the initrd if we don't appear to have it." INFERENCE: PID 1 ends up in `init_t` only
  if the systemd binary's *file* is labelled `init_exec_t` at that moment.

---

## 6. Reference Policy vs. Fedora policy, for porting

Compared trees: refpolicy @ `cb849ccd` (2026-12-04), Fedora selinux-policy `rawhide` @
`2f55041d` (2026-12-04). All counts below are from `rg`/`wc` on those trees.

| Aspect | refpolicy | Fedora selinux-policy |
|---|---|---|
| Lineage | upstream | "This is SELinux policy based on refpolicy used in Fedora, Red Hat Enterprise Linux and CentOS Stream." (`README.md`) |
| License | GPL v2 (`COPYING`) | GPL v2 (`COPYING`) |
| Releases | dated tags, about 3 a year: `RELEASE_2_20250213`, `_20250618`, `_20250923`, `_20260312`, `_20260616`, `_20260922` | continuous: 143 tags of the form `v4N.M` from `v40.1` to `v45.27` (26 in the `v45` series so far); one branch per release (`f15` ... `f44`, `rawhide`, `c9s`, `c10s`) |
| Size (crude `wc`/`grep` counts) | 413 `.te` modules, ~205k lines of `.te/.if/.fc`, ~6.0k file-context lines | 506 `.te` modules (extra `contrib` layer), ~269k lines, ~7.3k file-context lines |
| Default build options | `TYPE = standard`, `UNK_PERMS = deny`, `UBAC = y`, `SYSTEMD = n`, `#DISTRO = redhat` (`build.conf`) | README: "Fedora `targeted` policy uses the following options: DISTRO=redhat UBAC=n DIRECT_INITRC=n MONOLITHIC=n MLS_CATS=1024 MCS_CATS=1024 UNK_PERMS=allow NAME=targeted TYPE=mcs" |
| systemd | optional: `SYSTEMD=y` -> `-D init_systemd=true`; 89 uses of `init_systemd` in 56 files | unconditional: 0 uses of `init_systemd` |
| systemd module size (crude) | `systemd.te` 2,581 lines / 125 `type` declarations, `systemd.fc` 138 lines | `systemd.te` 2,255 lines / 62 `type` declarations, `systemd.fc` 186 lines |
| Service with no policy of its own | runs in `initrc_t` | runs in `unconfined_service_t` |
| Type names diverge (example) | `/usr/lib/systemd/system(/.*)?` -> `systemd_unit_t` (`init.fc`, declared in `init.te`); per-service `auditd_unit_t` | same path -> `systemd_unit_file_t` (`systemd.fc`/`systemd.te`); per-service `auditd_unit_file_t` |
| Same in both (example) | `/usr/bin/sshd -- sshd_exec_t` (`services/ssh.fc`) | `/usr/bin/sshd -- sshd_exec_t` (`services/ssh.fc`) |
| `policycap` differences seen | `ioctl_skip_cloexec`, `userspace_initial_context` enabled | both commented out |

**INFERENCE from the type-name row:** any NixOS-specific add-on written as policy source
(`require { type systemd_unit_file_t; }`, as the Nix installer's `nix.te` does) binds to one
family. Adaptations expressed purely as path equivalences (`file_contexts.subs`) do not name
types and so work unchanged with either.

### 6.1 Services without a dedicated policy

**VERIFIED.** Both hang the fallback on the generic executable type `bin_t`:

- Fedora `policy/modules/system/unconfined.te`:
  ```
  type unconfined_service_t;
  domain_type(unconfined_service_t)
  role system_r types unconfined_service_t;
  init_nnp_daemon_domain(unconfined_service_t)
  unconfined_domain(unconfined_service_t)
  corecmd_bin_entry_type(unconfined_service_t)
  corecmd_shell_entry_type(unconfined_service_t)
  ```
  wired up in `init.te` by `unconfined_server_domtrans(init_t)`, whose body
  (`unconfined.if`) is `corecmd_bin_domtrans($1, unconfined_service_t)`. Shells go elsewhere:
  `corecmd_shell_domtrans(init_t, initrc_t)`.
- refpolicy `policy/modules/system/init.te`, inside `ifdef(`init_systemd',` ...`:
  ```
  # run systemd misc initializations
  # in the initrc_t domain, as would be
  # done in traditional sysvinit/upstart.
  corecmd_bin_domtrans(init_t, initrc_t)
  corecmd_shell_domtrans(init_t, initrc_t)
  ```
  and `initrc_t` becomes unconfined only if the `unconfined` module is present:
  `optional_policy(` ... `unconfined_domain(initrc_t)` ...`)`.

**INFERENCE:** with either policy, "label every store executable `bin_t`" is a complete first
milestone: PID 1 can start every unit, each landing in the fallback domain, and confinement is
then added per service by giving its binary the right `*_exec_t`. The fallback transition is
`init_t -> {initrc_t | unconfined_service_t}`, which is covered by the existing
`nosuid_transition` grants (5(a)).

### 6.2 How distro-specific parts are selected

**VERIFIED** (refpolicy `Makefile`):
```make
ifneq ($(DISTRO),)
	M4PARAM += -D distro_$(DISTRO)=true
endif
ifeq "$(DISTRO)" "ubuntu"
	M4PARAM += -D distro_debian=true
endif
ifeq "$(SYSTEMD)" "y"
	M4PARAM += -D init_systemd=true
endif
ifneq "$(CUSTOM_BUILDOPT)" ""
	M4PARAM += $(foreach opt,$(CUSTOM_BUILDOPT),-D $(opt)=true)
endif
```
`build.conf`: "redhat, gentoo, debian, suse, and rhel4 are current options."

- Occurrences of each symbol in `policy/`: refpolicy `distro_redhat` 56, `distro_debian` 53,
  `distro_gentoo` 38, `distro_ubuntu` 20, `distro_suse` 14. Fedora: `distro_redhat` 80,
  `distro_debian` 51, `distro_gentoo` 38, `distro_ubuntu` 20, `distro_suse` 17, `distro_rhel4`
  11, `distro_rhel5` 2.
- **There is no `distro_nixos` anywhere** (grepped both trees for `nixos`, `/nix`, `guix`,
  `/gnu/store`: no hits in `.te/.if/.fc`). nixpkgs' `DISTRO=nixos` (per the research log)
  therefore only defines an m4 symbol nothing tests.
- refpolicy supports an **out-of-tree overlay** via `LOCAL_ROOT` (`Makefile`):
  `-include $(LOCAL_ROOT)/build.conf`, `local_poldir := $(LOCAL_ROOT)/policy`, extra layers
  (`all_layers += $(shell find $(local_moddir)/* -maxdepth 0 -type d)`), its own
  `modules.conf`/`booleans.conf`, and extra m4 support files appended after upstream's:
  `m4support += $(wildcard $(local_poldir)/support/*.spt)`. INFERENCE (m4 semantics, untested):
  a later `define` of e.g. `domain_transition_pattern` in a local `.spt` would replace
  upstream's for every module, which is one way to add `nosuid_transition` globally without
  patching the tree.

### 6.3 Who consumes which

| Consumer | Base | Evidence |
|---|---|---|
| Fedora, RHEL, CentOS Stream | Fedora policy | VERIFIED, Fedora `README.md` |
| openSUSE Tumbleweed/MicroOS, SLE 16, SL Micro | Fedora policy, merged monthly | VERIFIED, openSUSE/selinux-policy `README.md` (4.4) |
| Debian | refpolicy | VERIFIED, salsa.debian.org/selinux-team/refpolicy `debian/control`: `Source: refpolicy`, "This is the reference policy for SE Linux." |
| Gentoo | refpolicy fork `gentoo/hardened-refpolicy` | VERIFIED that the repo is a refpolicy tree (README) and receives upstream commits (event on selinux#491) |
| Arch (unofficial, archlinuxhardened) | refpolicy fork `selinux-policy-arch` | VERIFIED repo README is refpolicy's; packaging status not checked |
| Yocto `meta-selinux` | refpolicy + ~60 patches | VERIFIED (3.1) |
| Flatcar | refpolicy + Gentoo patches + 1 patch | VERIFIED (4.2) |
| Android | own `system/sepolicy` | VERIFIED via Notebook `seandroid.md` (3.2) |
| Bottlerocket, Talos | own CIL | VERIFIED (4.1, 4.3) |
| nixpkgs | refpolicy 2.20250923 | from the research log, not re-checked |

### 6.4 Is there tooling that mechanically relocates file-context paths?

**Could not find a general-purpose tool.** Tried: web search ("rewrite SELinux file_contexts
paths for different filesystem layout", "prefix relocation refpolicy"), reading how Yocto,
Flatcar, openSUSE, rpm-ostree, Bottlerocket, Talos, Guix and the Nix installer each adapt
paths, and grepping the SELinux userspace tree. What exists, all VERIFIED above:

1. **`file_contexts.subs` / `.subs_dist`** — the only upstream mechanism, prefix aliasing done at
   lookup time; with libselinux 3.12, `*` component wildcards (2(a)). Used as the porting tool by
   openSUSE (4.4) and Yocto (3.1).
2. **rpm-ostree `postprocess_subs_dist()`** — an actual program that rewrites the shipped
   `.subs_dist` at image-build time, including pre-composing chains (1(c)).
3. **`genhomedircon`** — template expansion of `HOME_DIR`/`HOME_ROOT`/`USER`/`ROLE` in `.fc`
   sources into `file_contexts.homedirs` from the passwd database (`genhomedircon(8)`:
   "create the labels for each user home directory based on directory paths returned by calls
   to getpwent()"); refpolicy has 217 such lines. It shows the pitfall of generating patterns
   next to substitutions: 3.12 commit `ff54a2d3`, "libsemanage/genhomedircon: apply path
   substitution rules to home directories": on ostree systems "the generated patterns therefore
   use the aliased prefix, while libselinux canonicalizes lookup paths to the original path
   before matching. None of the generated patterns can ever match, so any relabel of user home
   directories produces default_t, which breaks confined services reading user files - most
   visibly sshd".
4. **Prefix-agnostic regexes** written by hand: Bottlerocket's `/.*/usr/...` (4.1), the Nix
   installer's and Guix's `/nix/store/[^/]+/...` (4.6, 4.7).
5. **Per-distro patch stacks**: Yocto's 25 `fc-*` patches, Flatcar's single patch.

**INFERENCE from (3) that applies directly to a NixOS wildcard substitution:** substitution
happens before matching (`lookup_all()`: `sub = selabel_sub_key(data, key, len); if (sub) key =
sub;`), so once `/nix/store/* -> /usr` is active, a `file_contexts` rule written with a
`/nix/store/<...>/bin/foo` path can never match anything below a store path. Rules must be
written in post-substitution form.

---

## Techniques worth borrowing for NixOS

Each item: what to borrow, where it is proven, and the caveat. Unless marked otherwise the
"for NixOS" part is my inference and **untested**.

1. **Map store paths onto FHS with a wildcard substitution instead of rewriting the policy.**
   One line (`/nix/store/* /usr`) in `file_contexts.subs`, and unmodified refpolicy/Fedora
   `file_contexts` label the inside of every store path, with upstream's rule ordering intact.
   Source: libselinux 3.12 `*` substitutions (2(a)), designed for the structurally identical
   sysext case; adopted by refpolicy, Fedora, openSUSE, Gentoo within three months.
   Caveats: needs libselinux >= 3.12 in every tool that looks up labels (nixpkgs: 3.11); on
   older libselinux the line appears to be silently inert, not an error (2(a)); substitution is
   single-pass per file and ordered `.subs` then `.subs_dist` (rpm-ostree had to pre-compose
   chains, 1(c)); the store-path directory itself and single-file store paths are not covered;
   labels depend only on the path inside the package, so any package shipping `bin/sshd` gets
   `sshd_exec_t` (Guix documents this weakness, 4.6); rules written against `/nix/store/...`
   become dead (6.4); wrapper scripts and `.foo-wrapped` binaries will not match upstream names.

2. **If exact-store-path precision is wanted, put the closure-specific part in
   `file_contexts.subs`, not in the policy.** Literal lines placed after the wildcard win
   (LIFO, 2(a)), so a generated list `"/nix/store/<hash>-openssh-10.0 /some/virtual/root"` could
   steer chosen packages to dedicated rules while the compiled policy and `file_contexts` stay
   independent of the system closure. Source: substitution semantics in 2(a); the
   pattern-vs-exact trade-off is spelled out by Guix (4.6); SENix's eval cycle comes from doing
   this inside the policy derivation. Caveat: my construction, not something any surveyed
   system does; linear scan over substitution entries per lookup.

3. **Label at image-build time by handing `path -> context` to the image writer; never set
   xattrs in the build.** `mkfs.erofs --file-contexts=... --mount-point=...` (Android,
   Bottlerocket; 3.2, 3.3, 3.6), mksquashfs pseudo-file `x` definitions (Talos, 3.4),
   `setfiles -n -d` as a label calculator feeding `debugfs ea_set` (Bottlerocket, 3.6),
   `mke2fs -E no_copy_xattrs` to keep host labels out. This is the only family that works in the
   Nix sandbox (xattr syscalls return `ENOTSUP`). Caveats: nixpkgs' erofs-utils has
   `selinuxSupport ? false`; Talos's matcher is not libselinux-equivalent; systemd-repart has no
   SELinux logic of its own and needs `SYSTEMD_REPART_MKFS_OPTIONS_EROFS` or a pre-labelled tree
   (3.7).

4. **Keep labels in a metadata image, not on the content-addressed files (composefs model).**
   Per-image EROFS carrying `security.selinux` for every path, overlayfs data-only layers
   pointing at content-addressed files. Same bytes can carry different labels in different
   paths, hard-link deduplication stops mattering, a policy change regenerates a small image
   instead of relabelling a store, and no `mac_admin` is needed. Source: composefs README,
   OSTree `ostree-repo-composefs.c`, kernel overlayfs doc (1(a), 5(d)); composefs-rs computes
   the labels in pure userspace (1(b)). Caveats: large architectural change for `/nix/store`
   (paths created at run time by builds are not in any image); OSTree still documents its
   composefs integration as "experimental" (`docs/composefs.md`); bootc lists "Client side
   SELinux policy is not automatically recompiled" as a known issue of its composefs backend;
   `datadir+` needs kernel >= 6.8. Smaller, nearer use: NixOS's `/etc` overlay metadata image
   could get its labels the same way (UNVERIFIED: I did not read how NixOS builds that image).

5. **Record which policy labelled what, and relabel only on mismatch.** rpm-ostree stores the
   SHA-256 of the binary policy in each cached package commit (`rpmostree.sepolicy`) and
   relabels only packages whose value differs (1(d)); OSTree exposes the checksum as
   `ostree_sepolicy_get_csum()`. Alternative already in libselinux: per-directory
   `security.sehash` with `restorecon -D` (2(e)). Caveats for the libselinux digest: needs
   `CAP_SYS_ADMIN`; says "rules unchanged", not "files correct"; with a store-wide substitution
   it degrades to "hash of all rules" in 3.12; Nix strips unknown xattrs when it canonicalises a
   path (default `ignored-acls` keeps only `security.selinux`, `system.nfs4_acl`,
   `security.csm` — `prior-art/NixOS-nix` `local-settings.hh`), so a digest must be written
   after registration.

6. **Build the policy store offline and ship it read-only.**
   `semodule -n -p <root> ...` (`-B` in Yocto with a private `semanage.conf` pointing at
   build-host `setfiles`/`sefcontext_compile`, 3.1; `-i *.pp` in Flatcar, 3.9; `-S` selects an
   alternate store root per semodule(8)), or `secilc` for CIL-only policies
   (Bottlerocket, Talos). At run time use libselinux 3.12's configuration-root fallback
   (`SELINUXFALLBACKDIRS`, default `/usr/lib/selinux`) and libsemanage's `ro-store-root` so the
   vendor policy sits in the immutable tree and only local changes go to `/var/lib/selinux`
   (2(f)). Bottlerocket's boot-time `cp` into a tmpfs `/etc` and Flatcar's symlinks are the
   workarounds this replaces (4.1, 4.2). Caveats: 3.12 only; `SELINUXDIR` (`/etc/selinux/`)
   stays the hard-coded first root; `file_contexts.bin` format changed in 3.8 and old files are
   ignored.

7. **Label from the initrd, before the policy exists, using the target's `file_contexts`.**
   The kernel accepts any label before the first load (Ignition's docs say kernel >= 5.5, its
   2.1.0 release note says 5.4.0+); Ignition runs
   `setfiles -vF0 -r /sysroot <target file_contexts> -f -` (1(e)); MicroOS relabels its read-only
   root there by flipping it writable for the duration (4.4). For the handful of files that
   early boot creates, systemd's `/run/systemd/relabel-extra.d/*.relabel` gets them fixed
   between policy load and the first unit (1(e)); OSTree and bootc ship equivalent post-pivot
   fix-ups for overlay `/etc`. Caveats: `relabel_tree()` does not cross mount points; `context=`
   style mount options are rejected before load (5(b)); labelling a whole store every boot is
   what SENix does and is not acceptable without item 5; relabelling through an overlay copies
   files up (5(d)).

8. **Treat `nosuid` on the store as a policy problem to solve once, globally.** Both policies
   enable `nnp_nosuid_transition` but grant `nosuid_transition` only from init; automatic
   transitions are silently skipped and explicit ones fail with `EACCES` otherwise (5(a)).
   Borrowable pieces: refpolicy's `nosuid_domtrans_pattern`, Fedora's `init_nosuid_domain()`,
   and refpolicy's `LOCAL_ROOT` support-macro overlay (6.2) as the place to change behaviour
   for all modules. Caveat: a blanket grant removes a check upstream added on purpose; dropping
   `nosuid` from the store mount is the alternative with different trade-offs.

9. **Give the component that writes labels for a *new* policy the `mac_admin` permission, or
   order the switch so it is not needed.** bootc re-execs itself into `install_t` for exactly
   this; Fedora grants `mac_admin` only to `install_t`, `setfiles_mac_t`, `livecd_t`; refpolicy
   to nobody (1(b), 5(f)). Caveat: on refpolicy this means adding a domain, or loading the new
   policy before labelling new store paths, or using a metadata-only design (item 4).

10. **Use the generic fallback domain as milestone one.** Label store executables `bin_t` and
    every service starts in `initrc_t` (refpolicy) or `unconfined_service_t` (Fedora); tighten
    per service afterwards (6.1). Caveat: Flatcar shows where stopping early leads — host in
    `kernel_t`, `/usr` `unlabeled_t`, systemd's SELinux access checks patched out, permissive by
    default (4.2).

11. **Adapt distro path differences with `subs_dist` entries rather than `.fc` patches.**
    openSUSE ports Fedora's policy largely this way (`/srv/www /var/www`, `/usr/local /usr`,
    ...), Yocto does it for busybox and volatile dirs, rpm-ostree generates such lines
    (4.4, 3.1, 1(c)). Candidates on NixOS: `/run/current-system/sw`, `/run/wrappers/bin`,
    `/nix/var/nix/profiles/...`. Caveat: prefix-only, single-pass, and it also redirects
    lookups for rules you might have wanted to keep (6.4).

12. **`context=` mounts for filesystems where one label is enough.** Bottlerocket and Talos
    label tmpfs secrets, loop images, overlays and CSI volumes this way (4.1, 4.3). On NixOS:
    `/boot` (vfat), secrets tmpfs, a 9p-shared store in VM tests. Caveats: per superblock, so
    bind mounts cannot differ; not usable before policy load; cannot be relabelled; one type
    for all executables means no type-keyed domain transitions (5(b)).

13. **Exclude the store from generic relabels and own it with one labeller.** `<<none>>` for
    `/nix/store(/.*)?` or a `customizable_types` entry makes `fixfiles`/`.autorelabel` leave
    it alone (2(d)); MicroOS ships `fixfiles_exclude_dirs` for `/var/lib/overlay` (4.4).
    Caveat: does not combine with item 1 for the same paths. With the substitution active,
    lookups below a store path are rewritten before matching, so a `/nix/store(/.*)? <<none>>`
    rule would only still apply to `/nix/store` itself, the store-path directories and
    single-file store paths. Pick one owner per path class.

14. **Make hard-link deduplication label-aware, or detect conflicts.** OSTree includes the
    label in the object identity so identical bytes with different labels are never linked
    (1(a)). libselinux can at least detect the problem (`setfiles -E`, "conflicting
    specifications for %s and %s") or skip such files (`-j`, 3.12). Caveat: with
    `nix-store --optimise`, path-derived labels can legitimately conflict; neither refpolicy nor
    Fedora anticipates that. No surveyed system has a content-only-addressed, hard-linked store
    with per-path labels on the inodes — composefs (item 4) is how the OSTree world got out of
    it.

### Known traps collected along the way

- `restorecon -R /nix/store` through a read-only mount now logs "Read only filesystem, relabel
  not possible" and exits 0 (libselinux >= 3.11, 2(f)). Silent no-op.
- libselinux 3.8.x had wrong precedence for literal `.local` entries and wrong substitution
  order; fixed in 3.9 (2(c)).
- `setfiles` >= 3.11 no longer follows intermediate symlinks unless realpath mode is on; 3.12
  turns it on by default; Flatcar and Ignition both had to adapt (2(f), 3.9).
- Rewriting every `.fc` regex to `/nix/store/[^/]+/...` defeats libsemanage's specificity sort
  (2(c)).
- Overlayfs: relabelling causes copy-up; label of parent directories can be lost on copy-up;
  `st_dev` confuses `setfiles` mount detection (MicroOS, 4.4).
- 9p has no per-file labels under either policy; FUSE is one label per mount unless the policy
  is changed (5(e)).

### Things I looked for and did not find

- A general tool that relocates an existing policy's file contexts to another layout (6.4).
- Any OSTree/rpm-ostree code that relabels existing `/etc` or `/var` content when
  `file_contexts` changes between deployments (1(d)).
- SELinux support in GNOME OS (4.5).
- A documented SELinux option in systemd-repart (3.7).
- The original kernel patch thread for "allow labeling before policy is loaded"
  (lore.kernel.org returned a bot challenge); behaviour verified from current source only.
- QEMU 9p xattr semantics per `security_model`; OE `pseudo` xattr capture; openSUSE
  `selinux-policy` RPM scriptlets (whether a policy update schedules a relabel). Not fetched.

