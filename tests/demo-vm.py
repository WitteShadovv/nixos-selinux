# NixOS test script (tests/lib.nix: nixosEnter, the VM test nixos-enter): the
# demo VM of `nix run .#demo-vm` (examples/demo-vm.nix). Each command its motd
# lists, run as its admin (staff_u) the way the motd says, gives what the motd
# promises. A command the motd lists and this file does not check, or one
# checked here that the motd no longer lists, fails the test: they must not
# drift apart. Then its specialisation default-staff (logins.__default__ =
# "staff_u"): sudo run by services (system users, root) still works.
#
# DEMO_IMAGE (the demo's root image), DEMO_DISK (its disk's name), DEMO_MOTD
# (users.motd) and QEMU are prepended by tests/lib.nix; `demo` is the node.
# os, re and subprocess come from the nixos-enter script before it (the test
# driver's lint refuses a second import).
import json
import shlex

SSH = "ssh -n -o StrictHostKeyChecking=no -o BatchMode=yes"
SUDO = "echo demo | sudo -S -p '' "

os.makedirs(demo.state_dir, exist_ok=True)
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
            f":{domain}:" in fields[0] and fields[-1].startswith(name) for fields in lines if fields
        ), f"no {name} in {domain}:\n{out}"


def curl(out):
    assert "hello from nginx, running in httpd_t" in out, out


def why(out):
    # the denials of this boot: none, or only known and harmless ones
    results = json.loads(as_admin("sudo selinux-why --json"))
    left = [r for r in results if not r.get("known")]
    assert not left, json.dumps(left, indent=1) + "\n" + out


def why_nginx(out):
    first = out.splitlines()[0]
    assert first.startswith("nginx.service:") and "httpd_t" in first, out
    assert "http_port_t" in out and "booleans that give httpd_t more" in out, out


CHECKS = {
    "sestatus": sestatus,
    "id -Z": id_z,
    "sudo id -Z": sudo_id_z,
    "ps -eZ | grep -E 'sshd|nginx|postgres'": ps,
    "curl localhost": curl,
    "sudo selinux-why": why,
    "sudo selinux-why --service nginx": why_nginx,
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

for cmd in listed:
    with subtest(f"demo motd: {cmd}"):
        CHECKS[cmd](as_admin(cmd))

# With __default__ = "staff_u" the role line is for ALL but system users
# and root: a service's sudo (system_u) must not ask for sysadm_r.
with subtest("demo, __default__ = staff_u: sudo from services works"):
    demo.succeed(
        "/run/current-system/specialisation/default-staff/bin/switch-to-configuration test"
    )
    sudoers = demo.succeed("cat /etc/sudoers")
    assert re.search(r"^Defaults:ALL,.*!svc\b", sudoers, re.M), sudoers
    run = "systemd-run --wait --pipe --collect --quiet"
    ctx = demo.succeed(f"{run} -p User=svc /run/current-system/sw/bin/id -Z")
    assert ctx.startswith("system_u:"), ctx
    demo.succeed(f"{run} -p User=svc /run/wrappers/bin/sudo -n true")
    demo.succeed(f"{run} /run/wrappers/bin/sudo -n -u nobody true")
    # admin's sudo still changes the role
    sudo_id_z(as_admin("sudo id -Z"))

demo.shutdown()
