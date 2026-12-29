# NixOS test script (tests/lib.nix: nixosEnter, the VM test nixos-enter): the
# demo VM of `nix run .#demo-vm` (examples/demo-vm.nix). Each command its motd
# lists, run as its admin (staff_u) the way the motd says, gives what the motd
# promises. A command the motd lists and this file does not check, or one
# checked here that the motd no longer lists, fails the test: they must not
# drift apart. Then its specialisation default-staff (logins.__default__ =
# "staff_u"): sudo run by services (system users, root) still works.
#
# MAKE_DEMO_IMAGE (writes the demo's root image), DEMO_DISK (its disk's name), DEMO_MOTD
# (users.motd) and QEMU are prepended by tests/lib.nix; `demo` is the node.
# os, re and subprocess come from the nixos-enter script before it (the test
# driver's lint refuses a second import).
import shlex

SSH = "ssh -n -o StrictHostKeyChecking=no -o BatchMode=yes"
SUDO = "echo demo | sudo -S -p '' "

os.makedirs(demo.state_dir, exist_ok=True)
DEMO_IMAGE = os.path.join(demo.state_dir, "root.img")
subprocess.run([MAKE_DEMO_IMAGE, DEMO_IMAGE], check=True)
subprocess.run(
    [QEMU, "create", "-f", "qcow2", "-b", DEMO_IMAGE, "-F", "raw",
     os.path.join(demo.state_dir, os.path.basename(DEMO_DISK)), "10G"],
    check=True,
)  # fmt: skip
demo.start()
# the first boot labels the store
demo.wait_for_unit("multi-user.target", timeout=3600)
demo.wait_for_unit("nginx.service")
demo.wait_for_unit("postgresql.service")
demo.wait_for_open_port(22)
demo.wait_for_open_port(80)

# admin logs in over ssh (pam_selinux, as on the console) with a key of root's
demo.succeed(
    "mkdir -p /root/.ssh && ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/id_ed25519"
    " && mkdir -p /home/admin/.ssh && cp /root/.ssh/id_ed25519.pub /home/admin/.ssh/authorized_keys"
    " && chown -R admin:users /home/admin/.ssh && chmod 700 /home/admin/.ssh"
    " && restorecon -R /root/.ssh /home/admin/.ssh"
)


def as_admin(cmd):
    """cmd as admin, logged in; a leading `sudo ` gets admin's password."""
    if cmd.startswith("sudo "):
        cmd = SUDO + cmd.removeprefix("sudo ")
    return demo.succeed(f"{SSH} admin@localhost {shlex.quote(cmd)}")


def sestatus(out):
    mode = re.search(r"^Current mode:\s*(\S+)", out, re.M)
    name = re.search(r"^Loaded policy name:\s*(\S+)", out, re.M)
    assert mode and mode[1] == "enforcing", out
    assert name and name[1] == "targeted", out


def id_z(out):
    assert out.startswith("staff_u:staff_r:staff_t:"), out


def sudo_id_z(out):
    assert out.startswith("staff_u:sysadm_r:sysadm_t:"), out


def ps(out):
    lines = [line.split() for line in out.splitlines()]
    for name, domain in (("sshd", "sshd_t"), ("nginx", "httpd_t"), ("postgres", "postgresql_t")):
        assert any(
            f":{domain}:" in fields[0] and name in fields[-1] for fields in lines if fields
        ), f"no {name} in {domain}:\n{out}"


def curl(out):
    assert "hello from nginx, running in httpd_t" in out, out


def why(out):
    # the denials of this boot: each known and harmless, or fixable; none
    # unresolved (the summary line counts them)
    if "unresolved" in out:
        # the whole audit events, to triage them
        print(demo.succeed("ausearch -m avc,user_avc,selinux_err -ts boot -i || true"))
    assert "unresolved" not in out, out


def why_nginx(out):
    first = out.splitlines()[0]
    assert first.startswith("nginx.service:") and "httpd_t" in first, out
    assert "http_port_t" in out and "booleans that give httpd_t more" in out, out


SECRETS = (
    "/etc/shadow",
    "/root/httpd-probe",
    "/home/admin/httpd-probe",
    "/home/admin/.ssh/httpd-probe",
)


def break_in(out):
    # the same script as the enforcing test's subtest (examples/break-in.sh)
    enforcing = out.split("For comparison")[0]
    for path in (*SECRETS, "/etc/ssh/ssh_host_"):
        line = next((x for x in enforcing.splitlines() if x.startswith(f"  {path}")), "")
        assert line.endswith("refused by SELinux"), (path, out)
    assert enforcing.count("avc:  denied") >= 5, out
    assert demo.succeed("cat /sys/fs/selinux/enforce").strip() == "1"
    demo.succeed("! ls -d /tmp/break-in.?????? /root/httpd-probe /home/admin/httpd-probe")


def break_in_compare(out):
    break_in(out)
    permissive = out.split("For comparison")[1]
    for path in SECRETS:
        assert f"  {path} (" in permissive and any(
            x.startswith(f"  {path} (") and x.endswith(": read") for x in permissive.splitlines()
        ), (path, out)


CHECKS = {
    "sestatus": sestatus,
    "id -Z": id_z,
    "sudo id -Z": sudo_id_z,
    "ps -eZ | grep -E 'sshd|nginx|postgres'": ps,
    "curl localhost": curl,
    "sudo selinux-why": why,
    "sudo selinux-why --service nginx": why_nginx,
    "sudo break-in": break_in,
    "sudo break-in --compare": break_in_compare,
}

# the commands of the motd: the lines after "Try:", up to the first empty
# one, each without its comment
listed = []
lines = DEMO_MOTD.splitlines()
start = [line.strip() for line in lines].index("Try:") + 1
for line in lines[start:]:
    if not line.strip():
        break
    listed.append(line.split("#")[0].strip())
missing = [c for c in listed if c not in CHECKS]
stale = [c for c in CHECKS if c not in listed]
assert not missing and not stale, f"motd and tests/demo-vm.py differ: {missing=} {stale=}"

# sudo on the console, as admin's autologin (a login process in
# local_login_t, unlike ssh): what a user of the demo does first
try:
    demo.wait_for_unit("getty@tty1.service", timeout=120)
    demo.wait_until_succeeds("pgrep -u admin -t tty1 bash", timeout=120)
    demo.send_chars("echo demo | sudo -S -p '' id -Z > /tmp/console-sudo 2>&1\n")
    demo.wait_until_succeeds("test -s /tmp/console-sudo", timeout=60)
    print("console sudo:", demo.succeed("cat /tmp/console-sudo"))
except Exception as e:
    print(f"PROBLEM console sudo: {e}")

# the keymap is set although loadkeys is refused a console (known-denials.txt)
demo.succeed("! systemctl is-failed systemd-vconsole-setup.service")
# every command is checked, and all that fail are reported at the end
failed = []
for cmd in listed:
    with subtest(f"demo motd: {cmd}"):
        try:
            CHECKS[cmd](as_admin(cmd))
        except Exception as e:
            print(f"PROBLEM demo motd: {cmd}: {e}")
            failed.append(cmd)

# With __default__ = "staff_u" the role line is for ALL but system users
# and root: a service's sudo (system_u) must not ask for sysadm_r.
with subtest("demo, __default__ = staff_u: sudo from services works"):
    demo.succeed(
        "/run/current-system/specialisation/default-staff/bin/switch-to-configuration test"
    )
    sudoers = demo.succeed("cat /etc/sudoers")
    assert re.search(r"^Defaults:ALL,.*!svc\b", sudoers, re.M), sudoers
    # StandardOutput=file:, not --pipe: PID 1 takes no pipes of the test
    # driver's shell (init_t may not write to them: "Connection reset by peer")
    run = "systemd-run --wait --collect --quiet"
    demo.succeed(
        f"{run} -p User=svc -p StandardOutput=file:/run/svc-id /run/current-system/sw/bin/id -Z"
    )
    ctx = demo.succeed("cat /run/svc-id")
    assert ctx.startswith("system_u:"), ctx
    demo.succeed(f"{run} -p User=svc /run/wrappers/bin/sudo -n /run/current-system/sw/bin/true")
    demo.succeed(f"{run} /run/wrappers/bin/sudo -n -u nobody /run/current-system/sw/bin/true")
    # admin's sudo still changes the role
    sudo_id_z(as_admin("sudo id -Z"))

assert not failed, f"demo motd commands that fail: {failed}"
demo.shutdown()
