# The first boot when something goes wrong in it (tests/lib.nix, firstBoot).
# MAKE_ROOT_IMAGE, QEMU_IMG and DISK_NAME are prepended there. Each scenario begins
# with a new disk. test.break=... on the kernel command line breaks the initrd
# of that one boot (cover in tests/lib.nix):
#   label   labelling the store fails before it has labelled anything
#   relabel setfiles fails on every file
#   hang    setfiles never ends (the power is cut then)
# The rule in all of them: the boot that comes up after the first labelling is
# permissive, whatever became of the labels, and no other one is.
import os
import subprocess

NOTICE = "Reboot to turn enforcing on."
FAILED = "WARNING: labelling the files failed."
MARK = "/run/selinux-first-boot"


def start(*params):
    os.environ["QEMU_KERNEL_PARAMS"] = " ".join(params)
    machine.start()


def boot(*params):
    start(*params)
    machine.wait_for_unit("multi-user.target", timeout=3600)


def new_disk():
    machine.shutdown()  # (if it runs)
    os.makedirs(machine.state_dir, exist_ok=True)
    disk = os.path.join(machine.state_dir, os.path.basename(DISK_NAME))
    if os.path.exists(disk):
        os.unlink(disk)
    image = os.path.join(machine.state_dir, "root.img")
    if not os.path.exists(image):
        subprocess.run([MAKE_ROOT_IMAGE, image], check=True)
    subprocess.run(
        [QEMU_IMG, "create", "-f", "qcow2", "-b", image, "-F", "raw", disk, "10G"],
        check=True,
    )


def mode():
    return machine.succeed("getenforce").strip()


def relabel_log():
    return machine.succeed("journalctl -b -o cat -u selinux-label -u selinux-relabel")


def logins():
    """alice logs in on the console and over SSH."""
    machine.succeed("systemctl restart getty@tty1")
    machine.wait_until_tty_matches("1", "login: ")
    machine.send_chars("alice\n")
    machine.wait_until_tty_matches("1", "Password: ")
    machine.send_chars("alice\n")
    machine.wait_until_succeeds("pgrep -t tty1 -u alice -x bash", timeout=300)
    machine.send_chars("exit\n")
    machine.wait_until_fails("pgrep -t tty1 -u alice -x bash", timeout=120)
    machine.wait_for_unit("sshd.service")
    machine.succeed(
        "ssh -n -i /etc/test-key -o StrictHostKeyChecking=no -o BatchMode=yes alice@localhost true",
        timeout=300,
    )


def notice():
    return machine.succeed("script -qec 'su - alice -c true' /dev/null")


def denials(permissive):
    """What SELinux refused (0), or only logged (1), in the first boot of a
    disk: all of auditd's log, for which the kernel keeps the early records."""
    log = "/var/log/audit/audit.log*"
    machine.succeed(f"grep -qh '^type=MAC_POLICY_LOAD ' {log}")
    status, out = machine.execute(f"grep -ahE 'avc: +denied .* permissive={permissive}' {log}")
    # (1: no such line, 2: an error)
    assert status in (0, 1), (status, out)
    return out.splitlines()


def permissive_once(failed):
    """This boot is the permissive one, from the start, and says so."""
    assert mode() == "Permissive", mode()
    log = machine.succeed("journalctl -b -o cat -u selinux-first-boot")
    assert "this boot labelled the files for the first time" in log, log
    out = notice()
    assert NOTICE in out and (FAILED in out) == failed, out
    # the configuration is the machine's own again
    machine.fail("mountpoint -q /etc/selinux")
    machine.succeed("grep -qx SELINUX=enforcing /etc/selinux/config", f"test -d {MARK}")
    logins()
    # not enforcing for a moment either, before the unit that says so ran
    assert not denials(permissive=0), denials(permissive=0)


def enforces():
    """Any other boot."""
    assert mode() == "Enforcing", mode()
    machine.succeed(f"test ! -e {MARK}")
    machine.fail("mountpoint -q /etc/selinux")
    out = notice()
    assert NOTICE not in out and FAILED not in out, out
    logins()


def next_boot(*params):
    machine.shutdown()
    boot(*params)


def power_cut():
    """A new machine loses its power in the middle of the first labelling."""
    new_disk()
    start("test.break=hang")
    machine.wait_for_console_text(r"runs done, .* still running", timeout=3600)
    machine.crash()


with subtest("the store cannot be labelled: permissive, and logins work"):
    new_disk()
    boot("test.break=label")
    log = relabel_log()
    assert "labelling the store failed" in log and "enforcing=0" in log, log
    assert "the labelling failed" in log, log
    # (so that it is this case)
    init = machine.succeed("readlink -f /run/current-system/init").strip()
    label = machine.succeed(f"getfattr -h --only-values -n security.selinux {init}")
    assert label.split(":")[2] == "unlabeled_t", label
    permissive_once(failed=True)
    # (it would have been locked out)
    assert denials(permissive=1), "no denials without labels?"

with subtest("... the next boot labels it, and enforces"):
    next_boot()
    enforces()

with subtest("setfiles fails: permissive, and logins work"):
    new_disk()
    boot("test.break=relabel")
    assert "the labelling failed" in relabel_log(), relabel_log()
    machine.succeed("test ! -e /var/lib/selinux/.relabelled")
    permissive_once(failed=True)

with subtest("... the next boot labels the files, and enforces"):
    next_boot()
    assert "relabelling all file systems" in relabel_log(), relabel_log()
    machine.succeed("test -e /var/lib/selinux/.relabelled")
    enforces()

with subtest("a power cut in the first labelling: the next boot is the permissive one"):
    power_cut()
    boot()
    assert "relabelling all file systems" in relabel_log(), relabel_log()
    permissive_once(failed=False)

with subtest("... and the one after it enforces"):
    next_boot()
    enforces()

with subtest("a power cut, then enforcing=1 in the boot menu: it enforces, also after that"):
    power_cut()
    boot("enforcing=1")
    enforces()
    next_boot()
    enforces()

with subtest("a soft reboot of the permissive boot enforces"):
    new_disk()
    boot()
    permissive_once(failed=False)
    machine.succeed("systemd-run --on-active=2 --collect systemctl soft-reboot")
    machine.connected = False
    machine.connect()
    machine.wait_for_unit("multi-user.target", timeout=3600)
    assert mode() == "Enforcing", mode()
    machine.fail("mountpoint -q /etc/selinux")
    assert NOTICE not in notice(), notice()
    logins()

machine.shutdown()
