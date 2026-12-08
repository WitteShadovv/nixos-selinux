#!/usr/bin/env bash
# Experiment 01: build Fedora's targeted policy, unmodified, outside of rpmbuild,
# following the steps of Fedora's selinux-policy.spec (%makeCmds / %installCmds).
# Purpose: find out what is needed to build it with the nixpkgs SELinux toolchain
# before turning it into a derivation.
#
# usage: 01-build-fedora-policy-by-hand.sh <tools-env> <policy-src> <workdir>
# <tools-env>: a profile with checkpolicy, policycoreutils, semodule-utils, python3,
# m4, gawk, getopt, e.g.
#   nix build --impure --expr 'with import <nixpkgs> {}; buildEnv { name = "t"; paths = [ checkpolicy policycoreutils semodule-utils python3 gnum4 gawk getopt gnumake ]; }'
# Historical: superseded by prototype/pkgs/selinux-policy; assumes a NixOS host.
set -euo pipefail
T=$1
SRC=$2
W=$3

export PATH=$T/bin:/run/current-system/sw/bin
rm -rf "$W"
mkdir -p "$W"
cp -r "$SRC" "$W/src"
chmod -R u+w "$W/src"
cd "$W/src"
rm -rf .git

# FINDING: Fedora's policy is not self-contained. Its base module calls
# container_spc_stream_connect(), an interface from containers/container-selinux,
# which the Fedora spec untars into policy/modules/contrib (Source4).
if [ -n "${CONTAINER_SELINUX:-}" ]; then
  cp "$CONTAINER_SELINUX"/container.{te,if,fc} policy/modules/contrib/
fi

OUT=$W/root
mkdir -p "$OUT"

# The Makefile hardcodes /usr/bin tool locations and /bin/bash.
sed -i "s|/bin/bash|$(command -v bash)|" Makefile

PARAMS=(
  DISTRO=redhat UBAC=n DIRECT_INITRC=n MONOLITHIC=n MLS_CATS=1024 MCS_CATS=1024
  UNK_PERMS=allow NAME=targeted TYPE=mcs
)

# FINDING: tool paths must come from the ENVIRONMENT, not from the make command
# line. Fedora's Makefile does `CHECKMODULE += -M` (no `override`), and a
# command-line assignment silently wins over that, dropping -M and failing with
# "sensitivity definition in non-MLS configuration". refpolicy's Makefile uses
# `override CHECKMODULE += -M`, which is why the nixpkgs refpolicy package gets
# away with makeFlags.
export CHECKPOLICY=$T/bin/checkpolicy
export CHECKMODULE=$T/bin/checkmodule
export SEMODULE=$T/bin/semodule
export SEMOD_PKG=$T/bin/semodule_package
export SEMOD_LNK=$T/bin/semodule_link
export SEMOD_EXP=$T/bin/semodule_expand
export SETFILES=$T/bin/setfiles
export PYTHON=$T/bin/python3
export AWK=$T/bin/awk
export M4=$T/bin/m4
export GREP="grep -E"

step() { echo; echo "=== $* ==="; date +%T; }

step bare;  make "${PARAMS[@]}" bare
step conf;  make "${PARAMS[@]}" conf
install -m0644 dist/targeted/booleans.conf policy/booleans.conf
install -m0644 dist/targeted/users policy/users
install -m0644 dist/targeted/modules.conf policy/modules.conf

step base.pp; make -j2 "${PARAMS[@]}" base.pp
step modules; make -j2 "${PARAMS[@]}" modules
step install; make "${PARAMS[@]}" DESTDIR="$OUT" install
step install-appconfig; make "${PARAMS[@]}" DESTDIR="$OUT" install-appconfig

# semodule needs a semanage.conf that points at the store-path tools.
mkdir -p "$OUT/etc/selinux"
cat > "$W/semanage.conf" <<EOF
module-store = direct
expand-check = 0
usepasswd = false
compiler-directory = $T/libexec/selinux/hll
# FINDING: libsemanage shells out to setfiles (to validate file contexts against
# the freshly linked policy) and to sefcontext_compile. Its built-in defaults are
# /sbin/setfiles etc., which do not exist in a Nix build; without these sections
# the link fails with "setfiles returned error code 1".
[load_policy]
path = $T/bin/load_policy
[end]
[setfiles]
path = $T/bin/setfiles
args = -q -c \$@ \$<
[end]
[sefcontext_compile]
path = $T/bin/sefcontext_compile
args = -r \$@
[end]
EOF

step load
make "${PARAMS[@]}" DESTDIR="$OUT" \
  SEMODULE="$T/bin/fakeroot $T/bin/semodule -g $W/semanage.conf -p $OUT -X 100 -n" load

step "done"
find "$OUT/etc" -maxdepth 4 | sort | head -80
