# Each nixpkgs draft applies on its own to the pinned nixpkgs (flake.lock),
# and the package it changes evaluates with the new flag on and does what the
# draft says; with the flag off nothing is rebuilt (same derivation as the pin).
# Apply and evaluate only, no package build: the module builds dbus and sudo
# with the same settings in minimal-system already, and a kernel build is too
# heavy for CI. The evaluation runs inside the build (nix-instantiate
# --readonly-mode), so `nix flake check --no-build` needs no
# import-from-derivation.
{ pkgs, nixpkgs }:
let
  patches = "${./01-dbus-selinux.patch} ${./02-sudo-selinux.patch} ${./03-kernel-security-selinux.patch}";
  dirs = "pkgs/by-name/db/dbus pkgs/by-name/su/sudo pkgs/os-specific/linux/kernel";
in
pkgs.runCommand "upstream-drafts"
  {
    nativeBuildInputs = [
      pkgs.nix
      pkgs.gnupatch
    ];
  }
  ''
    export HOME=$TMPDIR NIX_STATE_DIR=$TMPDIR/state NIX_CONF_DIR=$TMPDIR
    # a copy of the files the drafts change
    copy() { for d in ${dirs}; do mkdir -p $1/$d && cp -r --no-preserve=mode ${nixpkgs}/$d/. $1/$d/; done; }
    # each patch on its own
    for p in ${patches}; do
      t=$(mktemp -d); copy $t
      patch -p1 -d $t --forward --no-backup-if-mismatch < $p
    done
    # all of them together, for the evaluation
    t=$TMPDIR/patched; copy $t
    cat ${patches} | patch -p1 -d $t --forward --no-backup-if-mismatch
    result=$(nix-instantiate --readonly-mode --store dummy:// --eval --strict ${./eval.nix} \
      --arg nixpkgs ${nixpkgs} --arg patched $t \
      --argstr system ${pkgs.stdenv.hostPlatform.system})
    test "$result" = true
    touch $out
  ''
