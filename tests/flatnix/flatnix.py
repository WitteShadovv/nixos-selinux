# NixOS test script, after the helpers of tests/lab.py (flake.nix puts the two
# together): their names are defined there.
# ruff: noqa: F821
import shlex

# Every step runs, also when others failed: which denials there are is the result.
MAX_FAILED = 100
STAFF = "staff_u:staff_r:staff_t:"


def in_session(cmd):
    """`cmd` run by alice's user manager, which runs what her session starts,
    with its environment. (Through a login of hers, as desktop_checks does it:
    a confined login's user manager does not answer the test's shell.)"""
    run = "XDG_RUNTIME_DIR=/run/user/1000 systemd-run --user --quiet --collect --wait --pipe"
    return f"{SSH} alice@localhost {shlex.quote(f'{run} -- sh -c {shlex.quote(cmd)}')}"


def shell_eval(js):
    """JavaScript run by GNOME Shell (tests/lib.nix: gnomeDesktop)."""
    return in_session(
        "gdbus call --session -d org.gnome.Shell -o /org/gnome/Shell"
        f" -m org.gnome.Shell.Eval {shlex.quote(js)}"
    )


def connect(address, port):
    """Prints the first line the server at `address` sends."""
    return f"bash -c 'exec 3<>/dev/tcp/{address}/{port} && head -n 1 <&3' 2>&1"


def session():
    assert machine.succeed("getenforce").strip() == "Enforcing"
    machine.succeed("mkdir -p /root/.ssh")
    machine.copy_from_host(ALICE_KEY, "/root/.ssh/id_ed25519")
    machine.succeed("chmod 600 /root/.ssh/id_ed25519 && restorecon -R /root/.ssh")
    machine.wait_until_succeeds(
        shell_eval("Main.layoutManager._startingUp") + " | grep -q \"'false'\"",
        timeout=BOOT_TIMEOUT,
    )
    ctx = machine.succeed(in_session("id -Z")).strip()
    assert ctx.startswith(STAFF), ctx


def window():
    """GTK (zenity) in the strict profile: its window, its context, its sandbox."""
    machine.succeed(
        in_session(
            "systemd-run --user --collect --unit=lab-window"
            " lab-window zenity --info --title=lab-title --text=hello"
        )
    )
    titles = shell_eval("global.get_window_actors().map(a => a.meta_window.title).join()")
    machine.wait_until_succeeds(f"{titles} | grep lab-title", timeout=900)
    pid = machine.succeed("pgrep -u alice '^\\.?zenity'").split()[0]
    assert context_of(pid).startswith(STAFF), context_of(pid)
    info = machine.succeed(f"cat /proc/{pid}/root/.flatpak-info")
    print(info)
    assert "name=org.flatnix.lab-window\n" in info, info
    # strict: neither the network nor files of the host
    assert "shared=ipc;\n" in info and "filesystems=" not in info, info
    status = machine.succeed(f"cat /proc/{pid}/status")
    assert re.search(r"^NoNewPrivs:\s1$", status, re.M), status
    assert re.search(r"^Seccomp:\s2$", status, re.M), status


def document():
    """A file of alice's, from the document portal: how an app without access
    to her files gets the one she picks in the file chooser."""
    machine.succeed(in_session("echo from-alice > ~/lab-document"))
    machine.fail(in_session("lab-window cat /home/alice/lab-document"))
    path = machine.succeed(
        in_session(f"{FLATPAK} document-export -r -a org.flatnix.lab-window ~/lab-document")
    ).strip()
    assert path.startswith("/run/user/1000/doc/"), path
    out = machine.succeed(in_session(f"lab-window cat {path}"))
    assert out == "from-alice\n", out


def shell():
    machine.succeed(in_session("mkdir -p ~/lab-project"))
    machine.succeed(in_session("cd ~/lab-project && flatnix-shell -- true"))
    probe = "test -e /.flatpak-info && cat /proc/self/attr/current && echo written > file"
    ctx = machine.succeed(
        in_session(f"cd ~/lab-project && flatnix-shell -- sh -c {shlex.quote(probe)}")
    )
    assert ctx.startswith(STAFF), ctx
    assert machine.succeed("cat /home/alice/lab-project/file") == "written\n"


def doctor():
    status, out = machine.execute(in_session("flatnix doctor 2>&1"))
    print(out)
    assert status == 0, out


def no_lan():
    # outside the sandbox: the server answers
    out = machine.succeed(in_session(connect("203.0.113.80", 80)))
    assert out == "internet\n", out
    out = machine.succeed(in_session("lab-net " + connect("203.0.113.80", 80)))
    assert out.endswith("internet\n"), out
    # refused by flatnix's routing rules (EACCES), not only unanswered
    out = machine.fail(in_session("lab-net " + connect("192.168.1.99", 80)))
    assert "Permission denied" in out, out


prepare_disk()
boot()
if LAB:
    serve(LAB)
else:
    for title, step in {
        "the session of alice, a confined administrator": session,
        "a GTK app in the strict profile": window,
        "a document for the strict app": document,
        "flatnix-shell": shell,
        "flatnix doctor": doctor,
        'an app with network = "no-lan"': no_lan,
    }.items():
        with subtest(title):
            denied = audit_window()
            try:
                step()
            finally:
                print(machine.execute("journalctl -b -o cat -t flatnix-run | tail -n 40")[1])
            denied.clean()
    end_of_suite()
    # (what a failed subtest was denied is not in end_of_suite's list)
    print("denials that are not known ones, all steps:")
    print(
        summary(
            line
            for _, line, avc in records()
            if avc["source"] not in KNOWN["exclude"] and not expected_by(avc, KNOWN["expected"])
        )
    )
    assert not FAILED, "failed subtests:\n" + "\n".join(FAILED)

machine.shutdown()
