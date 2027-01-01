# The build probes' system call numbers (tests/lab.py), against the
# kernel headers of both architectures the VM tests run on.
{ pkgs }:
pkgs.runCommand "selinux-syscall-numbers" { nativeBuildInputs = [ pkgs.python3 ]; } ''
  python3 -I ${../syscall-numbers.py} ${../lab.py} \
    x86_64=${pkgs.pkgsCross.gnu64.linuxHeaders} \
    aarch64=${pkgs.pkgsCross.aarch64-multiplatform.linuxHeaders}
  touch $out
''
