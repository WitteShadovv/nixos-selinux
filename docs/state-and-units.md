# State files and units

What the module keeps in `/var/lib/selinux`, and the units it adds. Use this page when a
login notice or a failed unit names one of them.

The state files are readable by root only. Read them with `sudo`, for example
`sudo cat /var/lib/selinux/relabel-failures`.

## Files you may act on

| File | What it means | What to do |
|---|---|---|
| `autorelabel` | you asked for a full relabel at the next boot | nothing: the next boot does it and removes the file. `sudo touch /var/lib/selinux/autorelabel` asks for one. It also works with a tmpfs root, where `/.autorelabel` is lost at shutdown. With `-F` in it, container volumes and VM disks are reset too |
| `relabel-pending` | a change of the file contexts was too broad to relabel on a switch or at boot (it could match anywhere, or a whole tree such as `/home`) | `sudo touch /var/lib/selinux/autorelabel` and reboot |
| `relabel-failures` | the last full relabel, or a smaller one since, could not label these files (and btrfs subvolumes it could not find). They show up as denials. A file system mounted read-only is not listed, only logged (`journalctl -b -u selinux-relabel -u selinux-relabel-mounts`): it cannot take labels, and is labelled at the first boot that mounts it writable. A read-only root is listed | fix what is listed (often an unusual file system or file), then ask for a full relabel to clear the list |
| `relabel-gave-up` | the full relabel failed or did not finish three times, or labelling the file systems mounted after the initrd failed once. It is not tried again. `selinux-relabel-mounts` fails at every boot until a full pass works | read `relabel-failures` and the boot log (`journalctl -b -u selinux-relabel-mounts`), fix the cause, then ask for a full relabel |
| `relabel-report.json` | how long the last full relabel took, how many runs, and whether it went through | nothing. It is useful in a report |

The login notices for `relabel-pending`, `relabel-gave-up` and `relabel-failures` show
for root, `wheel` members, and the users and groups named in the sudo, sudo-rs or doas
rules of the configuration.

## Files the module keeps for itself

Do not edit these. Deleting `.relabelled` makes the next boot relabel everything.

| File | What |
|---|---|
| `.relabelled` | no full relabel is due: one has gone through, or it gave up (`relabel-gave-up`) |
| `.relabel-attempts` | a full relabel is under way or failed. Counts the tries |
| `.relabel-immutable` | a file whose immutable flag the relabel lifted for the moment, so the next run can set it again |
| `applied` | a copy of the file contexts the last pass applied. The next boot or switch compares with it and relabels only what changed |
| `first-boot` | the first labelling has begun (`started`) or its permissive boot has run (`used`). [That happens once](first-boot.md#it-enforces-from-the-second-boot-on) |
| `relabel-late-force` | the full relabel was asked for with `-F`, for `selinux-relabel-mounts` |
| `relabelled-mounts` | the file systems the full relabel walked. One mounted later for the first time is walked once |
| `relabel-late-roots` | what the initrd's pass could not reach, for `selinux-relabel-mounts` |
| `boots` | the last 100 boots that ran with SELinux. A boot without SELinux (for example a generation from before you turned it on) leaves files without labels, so the next boot with SELinux relabels everything |
| `self-check` | what `selinux-self-check` has logged and is still so. It logs each finding once |
| `boot-without` | the last boot without SELinux that a full relabel was asked for, so that each such boot asks only once |
| `targeted/` (the policy's name) | the policy store's locks and a link to the running generation's policy |

Three names in `/run` tell about the running boot only. `/run/selinux-first-boot` is there if it
labelled the files for the first time. `/run/selinux-label-failed` is there if the store could
not be labelled. After a switch `/run/selinux-switched-from` is a link to the system before it,
whose labels stay for now. The link does not keep that system from being garbage collected.

The store's labels have records of their own, in `/nix/var/nix/selinux`. Only root can
open this directory. It is also the labeller's lock, so two runs never overlap. A run waits up
to 30 minutes for the lock and says so. `sudo lslocks` shows the process that holds it. The
directory was once open to every user. A process that took the lock at that time keeps it
until you end it or reboot.

| File | What |
|---|---|
| `applied` | the store files that carry labels other than the default, so a later run can reset them. After a switch it also has files of the system before it and of the booted one, and the entries of those files in `/nix/store/.links` |
| `first-boot` | a copy of `/var/lib/selinux/first-boot`. The two have to agree |
| `applied.redo` | store paths with a file that could not be labelled. The next run (boot, switch or `selinux-relabel-store`) walks them again |

## Units

| Unit | When | What a failure means |
|---|---|---|
| `selinux-label` (initrd) | every boot | labels the store of the system being booted |
| `selinux-relabel` (initrd) | every boot | the full relabel when one is due, else only what changed. It does not stop the boot. What it misses shows up as denials |
| `selinux-store-suid` (initrd) | every boot | mounts the store without `nosuid`, so programs enter their domains |
| `selinux-first-boot` | the boot of the first labelling, with `mode = "enforcing"` | says that this boot is permissive and takes away what made it so: a configuration from `/run`, which the initrd mounted over `/etc/selinux`. If it fails, the mount stays until the reboot |
| `selinux-relabel-mounts` | every boot | labels file systems mounted after the initrd. Fails at every boot after the relabel gave up (`relabel-gave-up`) |
| `selinux-record-boot` | boots with SELinux | adds the boot to `boots` |
| `selinux-autorelabel-mark` | boots without SELinux | asks for a full relabel at the next boot with SELinux |
| `selinux-store-suid` | every boot | fails if the store is `nosuid` after all: programs in it would not enter their domains |
| `selinux-self-check` | a minute after each boot and switch | nothing: it never fails. It compares the domains of the running services with those the build predicted. A difference goes to its log once, and administrators' terminals mention it until it is gone. `sudo selinux-audit` shows the details. `checks.ignoreUnits` lists units it leaves out. With `checks.domains = "off"` it doesn't exist |
| `selinux-inactive` | boots without SELinux | fails when SELinux is configured but the kernel runs without it (see [Recovery](recovery.md#selinux-is-configured-but-not-active)) |

A switch started by `nixos-rebuild` runs as the unit
`nixos-rebuild-switch-to-configuration`. With `store.trust = "system"` (the default),
the module labels the new system's store paths before that unit starts.

## Commands

| Command | What |
|---|---|
| `sudo selinux-why` | this boot's denials and what fixes each |
| `sudo selinux-why --report` | the same as a Markdown block for a [denial report](https://github.com/WitteShadovv/nixos-selinux/issues/new?template=denial.yml). It leaves out paths, file, host and account names unless you add `--include-paths` |
| `sudo selinux-why --service <unit>` | what the unit's domain may do: ports it may bind, file types it may write, and the booleans that give it more, each with the Nix line. Reads no audit log |
| `sudo selinux-audit` | services that do not run in the domain the build predicted |
| `sudo selinux-relabel-store` | check every store file of the running generation and apply its labels again. The labels of the booted system stay, and those of the system before the last switch |
