# NixOS test script, after the helpers of tests/lab.py
# (tests/build-and-soft-reboot.nix puts the two together): their names are defined there.
# ruff: noqa: F821


def real_build():
    """pkgs.hello from source, all phases of its stdenv build, by the daemon."""
    since = audit_offset()
    build = (
        "nix-build --store daemon --no-out-link --option substitute false"
        " /etc/selinux-lab-hello.nix"
    )
    # it is built, not found in the store
    out = machine.succeed(f"{build} --dry-run 2>&1")
    assert "will be built" in out, out
    status, out = machine.execute(f"{build} 2>/tmp/hello-build.log", timeout=5400)
    print(machine.succeed("tail -n 40 /tmp/hello-build.log"))
    # the denials first: they say why a build failed
    unexpected = denials(exclude=["dhcpc_hook_t"], since=since)
    assert not unexpected, explain(unexpected)
    assert status == 0, f"nix-build exited {status}"
    hello = out.strip()
    assert machine.succeed(f"{hello}/bin/hello").strip() == "Hello, world!"
    ctx = machine.succeed(f"cat {hello}/context").strip()
    assert ctx == "system_u:system_r:nix_build_t:s0", ctx


def soft_reboot():
    """A new user space, started by the same kernel with the policy loaded:
    NixOS' initrd and activation do not run again."""
    core_setup()
    window = audit_window()
    boot_id = machine.succeed("tr -d - < /proc/sys/kernel/random/boot_id").strip()
    count = "systemctl show -P SoftRebootsCount"
    assert machine.succeed(count).strip() == "0"

    # as nixpkgs' kexec test does it: the shell goes away under the command
    machine.execute("systemctl soft-reboot >&2 &", check_return=False)
    machine.connected = False
    # (connect() alone gives up after 300 s: see boot())
    machine.wait_for_console_text(r"connecting to host|emergency mode", timeout=BOOT_TIMEOUT)
    machine.connect()
    machine.wait_for_unit("multi-user.target", timeout=BOOT_TIMEOUT)
    wait_running()

    # the same kernel, one soft reboot
    now = machine.succeed("tr -d - < /proc/sys/kernel/random/boot_id").strip()
    assert now == boot_id, (boot_id, now)
    assert machine.succeed(count).strip() == "1"

    assert machine.succeed("getenforce").strip() == "Enforcing"
    assert context_of(1) == "system_u:system_r:init_t:s0", context_of(1)
    for unit in ("sshd", "nginx", "chronyd", "cron", "auditd", "dbus-broker"):
        wait_unit_context(unit, DAEMONS[unit])
    assert "hello from nginx" in machine.succeed("curl -sS http://127.0.0.1/")

    machine.wait_for_open_port(22)
    ctx = machine.succeed(f"{SSH} alice@localhost id -Z").strip()
    assert ctx == "unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023", ctx
    ctx = machine.succeed(f"{SSH} bob@localhost id -Z").strip()
    assert ctx.startswith("user_u:user_r:user_t:"), ctx

    # the unit that records the boot ran again (its state is the new user
    # space's) and saw that this boot is on the list
    ran = machine.succeed(
        "systemctl show -P ExecMainExitTimestampMonotonic selinux-record-boot"
    ).strip()
    assert ran not in ("", "0"), "selinux-record-boot did not run after the soft reboot"
    boots = machine.succeed("cat /var/lib/selinux/boots").split()
    assert boots.count(boot_id) == 1, (boot_id, boots)

    # PID 1 loads the policy again, and then sets the context it already has
    # (systemd's mac_selinux_setup). Fedora's policy refuses that; systemd says
    # "ignoring", and goes on in init_t (above).
    window.may(expect("init_t", "init_t", "process", "setcurrent", comm="systemd"))
    window.clean()
    failed = machine.succeed("systemctl --failed --no-legend").strip()
    assert failed == "", failed
    relabel_failures()


prepare_disk()
boot()
if LAB:
    serve(LAB)
else:
    wait_running()
    with subtest("pkgs.hello builds from source in nix_build_t"):
        real_build()
    with subtest("a soft reboot: enforcing, everything in its domain, one boot on record"):
        soft_reboot()
    end_of_suite()
    assert not FAILED, "failed subtests:\n" + "\n".join(FAILED)

machine.shutdown()
