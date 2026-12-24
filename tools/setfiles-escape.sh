# shellcheck shell=bash
# setfiles and restorecon glob every path they are given (braces, *, ?,
# [...], ~): a name a user or a service chose could point the walk at
# another tree, or hide one. setfiles_escape PATH sets $escaped to PATH with
# a backslash before each of \ * ? [ ] { } ~, which they then take literally.
# (A variable, not $(...), which would drop a trailing newline. Byte by
# byte, LC_ALL=C: glob, without setlocale, takes every 0x5c byte for a
# backslash, also the second byte of a BIG5 or GBK character.)
setfiles_escape() {
  local LC_ALL=C s=$1 c
  escaped=
  while [ -n "$s" ]; do
    c=${s:0:1}
    s=${s:1}
    case $c in "\\" | '*' | '?' | '[' | ']' | '{' | '}' | '~') escaped+="\\" ;; esac
    escaped+=$c
  done
}
