# Recovery

What to do when a boot, a login or a switch goes wrong, and how to turn SELinux off.
If the machine does not boot or nobody can log in, add `enforcing=0` to the kernel command
line or boot the previous generation.

## The machine does not come up

If it boots but nobody can log in, see [Nobody can log in](recipes.md#nobody-can-log-in).

1. In the boot menu, edit the entry and add `enforcing=0` to the kernel command line.
   That boot is permissive. [How to do it](recipes.md#nobody-can-log-in) depends on your boot
   loader. It doesn't work with lanzaboote.
2. `sudo selinux-why` shows what this boot would have denied, and what fixes it.
3. Fix the configuration, and `sudo nixos-rebuild switch`.

Or boot the previous generation. If it has SELinux, `sudo selinux-why --all` also reads the
denials of the failed boot, as far as they reached the audit log. Versions before 0.1.0 have
no `--all`. Use `enforcing=0` there.

If it has no SELinux, there is no `selinux-why` in it. The next boot with SELinux then relabels
every file again, as the first one did. It finds that boot in the journal. If your journal is
not kept on disk, ask for the relabel yourself with
`sudo touch /var/lib/selinux/autorelabel` and a reboot.

## Why a fix stays permissive until the next boot

A switch sets the mode only when the new generation declares a **different** mode than
the one it replaces. So:

- After booting with `enforcing=0`, a `nixos-rebuild switch` that fixes the problem
  keeps the system permissive. The next boot enforces again.
- The same holds after `setenforce 0`.

A switch does set the mode in these cases:

- the first switch from a generation built before the mode was recorded
- a switch or rollback *to* such a generation
- the switch after one that tried to change the mode and failed (because the policy did
  not load)

## A switch fails

A switch whose SELinux steps fail (the policy does not load, booleans or labels cannot
be set) still does what it can. It says what failed and exits non-zero, so
`nixos-rebuild` reports the failure.

## After a live rollback to an older release

An older release leaves the labels in `/run` as they are. After a rollback with `switch`,
the secrets of sops-nix and agenix keep the label of the newer release. The older policy does
not know it, so confined services can't read them. Reboot, or reset the label:

```sh
sudo restorecon -RF /run/secrets.d   # sops-nix
sudo restorecon -RF /run/agenix.d    # agenix
```

## Upgrading from a version before 2026-12-16

This applies with `store.trust = "system"` (the default). The first rebuild still runs
the old labeller. It stops at the first file of a type the running policy does not know
(`OSError: [Errno 22] Invalid argument`), and no boot entry is written.

Run that one rebuild in permissive mode. The labeller runs as root, and in permissive
mode the kernel stores a label it does not know yet as it is (until the new policy is
loaded it reads as `unlabeled_t`):

```sh
sudo setenforce 0
sudo nixos-rebuild boot ...    # or nh os boot ..., or switch
sudo setenforce 1
```

Or, staying enforcing: the failed run has labelled the rest of the new system. Run its
switch directly, once:

```sh
# the path from "SELinux: labelling /nix/store/...-nixos-system-... before switching to it"
sudo nix-env -p /nix/var/nix/profiles/system --set /nix/store/...-nixos-system-...
sudo /nix/var/nix/profiles/system/bin/switch-to-configuration boot   # or switch
```

## The relabel gave up

A full relabel that fails or never finishes (out of memory, power loss) is counted.
After three, it gives up: it writes `/var/lib/selinux/relabel-gave-up`,
administrators' shells warn, and `selinux-relabel-mounts` fails at every
boot. Read these files with `sudo cat`.
[State files and units](state-and-units.md) lists all of them.

- `/var/lib/selinux/relabel-failures` lists the files it could not label, and btrfs
  subvolumes it could not find.
- `/var/lib/selinux/relabel-report.json` has how long it took.
- `sudo touch /var/lib/selinux/autorelabel` and a reboot ask for a new pass.
  `/.autorelabel` works too, as on Fedora, but not on a tmpfs root (impermanence): it is
  gone before the next boot looks for it. `autorelabel` on the kernel command line asks
  for a pass for that boot only.

## `SELinux is configured but not active`

After the first `nixos-rebuild switch` to SELinux (instead of `boot`), logins say
`SELinux is configured and starts with the next boot`. That is expected: reboot.

If the warning shows after a reboot (and the unit `selinux-inactive` failed), the kernel
runs without SELinux. Causes: a custom kernel built without `CONFIG_SECURITY_SELINUX`, or an
`lsm=` on the command line that leaves selinux out (or `selinux=0`, where the kernel honours
it). Nothing is enforced or labelled until that is fixed.

The evaluation refuses what it can see in the configuration:

- `security.apparmor` enabled too. SELinux and AppArmor can't both be on.
- `selinux=0` or an `lsm=` without selinux in `boot.kernelParams`
- a systemd, PAM or D-Bus package built without SELinux. A PAM without `pam_selinux.so` would
  stop every login.

It warns about `enforcing=0` in `boot.kernelParams` while `security.selinux.mode =
"enforcing"` (set the mode instead), and about sudo or OpenSSH built without SELinux. For
sudo it refuses the configuration if a login is mapped to `staff_u`. Each message names the
option to fix.

## Turning it off

Boot a generation without SELinux. Or rebuild with `security.selinux.enable = false`
(`nixos-rebuild boot`) and reboot.

Do not use `nixos-rebuild switch` for it. The kernel enforces the loaded policy until you
reboot, but the new system no longer has the module's rules. Services can then fail to
start, the DHCP client among them. The next `nixos-rebuild switch` fails with `203/EXEC`
(`Permission denied`). A live rollback to a generation without SELinux does the same. If you
cannot reboot yet, stop enforcing:

```sh
echo 0 | sudo tee /sys/fs/selinux/enforce
```

What stays behind:

- the labels, as `security.selinux` extended attributes on every file. A kernel without
  SELinux ignores them.
- `/var/lib/selinux`, the module's state (relabel records and reports). Delete it if you
  do not turn SELinux on again.
- the flake input and the binary cache settings, until you remove them from your
  configuration.

Turning it on again later relabels everything at the first boot. That boot enforces if `mode`
says so, because the [permissive first boot](first-boot.md#it-enforces-from-the-second-boot-on)
happens only once. Set `mode = "permissive"` for the start.

Do not try SELinux in a specialisation (a second boot entry next to the one without
it). Every boot of the SELinux entry after a boot of the other one relabels everything
again. Turn it on in the configuration you boot, in permissive mode.
