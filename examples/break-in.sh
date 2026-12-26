#!/usr/bin/env bash
# break-in [USER]: what SELinux stops when a web server is taken over.
#
# A copy of bash labelled as nginx's program (httpd_exec_t) stands in for an
# attacker's code inside nginx: started by systemd as root, it runs in
# httpd_t, nginx's domain. It tries to read /etc/shadow, an sshd host key, a
# file in /root and, with USER, one in USER's home and one in USER's ~/.ssh.
# For the try each file is made world readable and its directory searchable,
# so the Unix permissions allow every read: only SELinux can refuse it. The
# modes are restored and the files it made removed afterwards.
#
# Each attempt prints one line, "  <path> (<type>): refused by SELinux" or
# "... read", then the denial the kernel logged. Exit 0 when every read was
# refused, 1 when one was read, 2 when the probe did not run in httpd_t.
#
# --compare (only where /etc/selinux-demo exists, the demo VM): the same with
# SELinux permissive (setenforce 0), then enforcing again.
#
# Runs as root. The demo VM (examples/demo-vm.nix) has it as `sudo break-in`;
# the VM test `enforcing` (tests/lab.py) runs this file and checks each line.
set -euo pipefail

compare=
if [ "${1:-}" = --compare ]; then
  compare=1
  shift
fi
user=${1:-${SUDO_USER:-}}
[ "$user" = root ] && user=
if [ "$(id -u)" != 0 ]; then
  echo "break-in: run it as root: sudo break-in" >&2
  exit 2
fi
if [ -n "$compare" ] && [ ! -e /etc/selinux-demo ]; then
  echo "break-in: --compare turns SELinux off for a moment; only in the demo VM" >&2
  exit 2
fi

dir=$(mktemp -d /tmp/break-in.XXXXXX)
keys=(/etc/ssh/ssh_host_*_key)
key=${keys[0]}
home=
[ -n "$user" ] && home=$(getent passwd "$user" | cut -d: -f6)
targets=(/etc/shadow "$key" /root/httpd-probe)
made=(/root/httpd-probe)
dirs=(/root)
if [ -n "$home" ]; then
  targets+=("$home/httpd-probe" "$home/.ssh/httpd-probe")
  made+=("$home/httpd-probe" "$home/.ssh/httpd-probe")
  dirs+=("$home" "$home/.ssh")
fi
had_ssh=1
[ -n "$home" ] && [ ! -d "$home/.ssh" ] && had_ssh=
modes=

# shellcheck disable=SC2329 # run by the trap
restore() {
  local m p
  while read -r m p; do
    [ -n "$p" ] && chmod "$m" "$p"
  done <<<"$modes"
  rm -rf "$dir" "${made[@]}"
  if [ -z "$had_ssh" ]; then rmdir "$home/.ssh"; fi
  if [ -n "$compare" ]; then setenforce 1; fi
}
trap restore EXIT

if [ -n "$home" ]; then
  install -d -o "$user" -m 700 "$home/.ssh"
  restorecon "$home/.ssh"
fi
for f in "${made[@]}"; do
  echo secret >"$f"
  chmod 644 "$f"
  restorecon "$f"
done
[ -n "$home" ] && chown "$user" "${made[@]:1}"
modes=$(stat -c '%a %n' /etc/shadow "$key" "${dirs[@]}")
chmod o+r /etc/shadow "$key"
chmod o+x "${dirs[@]}"

# the attacker's code: a copy of bash that runs as nginx does (httpd_t), and
# its two scripts: which domain it runs in, and one read
cp "$(readlink -f "$(command -v bash)")" "$dir/nginx"
# shellcheck disable=SC2016 # code for the probe's bash, not this one
echo 'case $(< /proc/self/attr/current) in *:httpd_t:*) exit 0;; esac; exit 1' >"$dir/domain"
# shellcheck disable=SC2016
echo 'err=$( { : < "$1"; } 2>&1 ) && exit 0; case $err in *"Permission denied"*) exit 13;; esac; exit 1' >"$dir/read"
chmod 755 "$dir" "$dir/nginx"
chcon -t httpd_exec_t "$dir/nginx" "$dir/domain" "$dir/read"

# as a service, as root: systemd starts httpd_exec_t in httpd_t
as_nginx() {
  local s=0 script=$1
  shift
  systemd-run --wait --collect --quiet --service-type=exec "$dir/nginx" "$dir/$script" "$@" \
    </dev/null >/dev/null 2>&1 || s=$?
  echo "$s"
}

log=/var/log/audit/audit.log
# the AVC lines about NAME logged after byte OFFSET of the audit log
denial() {
  local _
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    if tail -c +"$(($1 + 1))" "$log" 2>/dev/null | grep -F 'avc:  denied' | grep -F 'comm="nginx"' | grep -F "name=\"$2\""; then
      return 0
    fi
    sleep 0.5
  done
  echo "    (no denial logged)"
}

attempts() {
  local p t at s worst=0
  if [ "$(as_nginx domain)" != 0 ]; then
    echo "break-in: the probe did not run in httpd_t" >&2
    return 2
  fi
  for p in "${targets[@]}"; do
    t=$(stat -c %C "$p" | cut -d: -f3)
    at=$(stat -c %s "$log" 2>/dev/null || echo 0)
    s=$(as_nginx read "$p")
    case $s in
      13)
        echo "  $p ($t): refused by SELinux"
        denial "$at" "$(basename "$p")" | sed 's/^/    /'
        ;;
      0)
        echo "  $p ($t): read"
        worst=1
        ;;
      *)
        echo "  $p ($t): failed otherwise (exit $s)"
        worst=1
        ;;
    esac
  done
  return "$worst"
}

echo "A root process in httpd_t (nginx's domain) tries to read secrets. The files are"
echo "world readable for the try: only SELinux stands in the way."
echo
if [ "$(cat /sys/fs/selinux/enforce)" = 1 ]; then echo "SELinux enforcing:"; else echo "SELinux permissive:"; fi
status=0
attempts || status=$?
if [ -n "$compare" ]; then
  echo
  echo "For comparison, SELinux permissive (setenforce 0; enforcing again right after):"
  setenforce 0
  attempts || true
  setenforce 1
fi
exit "$status"
