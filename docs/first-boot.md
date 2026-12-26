# The first boot

What happens the first time a machine boots with the module, and how to tell that it
went well.

## What happens

The first boot with SELinux gives every file its label, once. It runs in the initrd,
before the login screen, in two steps:

1. `selinux-label` labels the Nix store of the system being booted, from the label
   manifest that the build computed.
2. `selinux-relabel` labels everything outside the store (`relabel.py --boot`). It
   walks every file system the initrd mounts. File systems mounted later, such as ZFS
   datasets or a `/home` that is not needed for boot, are labelled in the same boot by
   `selinux-relabel-mounts`. This happens before the rest of the system starts.

Later boots and switches label only what is new or what a policy update changed. You can ask
for another full pass with `sudo touch /var/lib/selinux/autorelabel`. One also runs after a
boot without SELinux, for example an older generation or `selinux=0`, because such a boot
leaves new files without labels.

## It enforces from the second boot on

With `mode = "enforcing"`, the boot that labels the files for the first time runs permissive
by itself. It logs what SELinux would deny and blocks nothing, so a file the labelling missed
can't lock you out. Reboot once and the system enforces.

Before you reboot, run `sudo selinux-why` to see what would be blocked. On a remote machine,
log in over SSH once while it is still permissive. Check that `sudo selinux-why` succeeds and
shows no denial and no SELinux error for sshd or your login. An sshd that
[can't read its keys](recipes.md#ssh-keys-in-another-place) locks you out.

- Every terminal reminds you until you reboot. So do the boot log and `sudo selinux-audit`.
- `sudo setenforce 1` turns enforcing on without the reboot.
- It happens once. A machine whose files have labels already always enforces. That includes a
  boot with a full relabel, the boot after one without SELinux, and a lost
  `/var/lib/selinux`. A second disk that another SELinux system has labelled counts too if
  the initrd mounts it.
- If labelling fails, the terminals say so. The next boot tries again and enforces all the
  same. Look at
  `sudo journalctl -b -u selinux-label -u selinux-relabel -u selinux-relabel-mounts` before
  you reboot.
- If that boot gets stuck, add `enforcing=0` to the kernel command line in the boot menu. You
  can't do that without a console or with lanzaboote. If the labelling failed there, set
  `mode = "permissive"` and rebuild with `boot` before you reboot.
- A first boot that can't write its notes to `/var/lib/selinux`, for example on a full disk,
  enforces.
- If `/var/lib/selinux` isn't kept across reboots, every boot enforces.
- An [image with a read-only store](configuration.md#image-based-systems) enforces from its
  first boot. Its store got the labels when it was built. If you add SELinux to an image
  that is already in use, start with `mode = "permissive"`, because that boot labels its
  other files.
- To enforce from the very first boot, for example on a cloud image or a machine you set up
  unattended, add `enforcing=1` to `boot.kernelParams`. Remove it after the setup. It also
  wins over a later `mode = "permissive"`.

## How long it takes

It depends on the number of files, not on the size of the disk.

- In our tests: about 15 s for 400,000 files on an SSD, plus up to a few minutes for
  the store.
- A `/home` with millions of files, a hard disk or a slow encrypted disk takes several
  minutes. The longest was about 20 minutes on one test machine.

## What you see

The lines go to the console. A boot splash or `quiet` hides them: press Esc to see
them. A full pass prints lines like these:

```
relabelling all file systems (one-off)...
relabelling / -e /nix/store, in 12 runs
relabel: 7/12 runs done, 45 s, still running /home/alice /var/lib
relabelled in 61 s
```

A progress line comes every 15 s. As long as they come, the pass is working, even if
it seems slow.

On an encrypted disk, the passphrase systemd caches after unlocking (for about two and
a half minutes) may run out during a long first pass. Then GDM's autologin cannot unlock
the GNOME keyring, which asks for its password once.

## Do not power off

Let the pass finish. If it is cut off (power loss, a forced reset, out of memory):

- The next boot starts the full pass again from the beginning.
- Each try is counted. After three tries that did not finish, it stops trying and writes
  `/var/lib/selinux/relabel-gave-up`. The machine still boots, [administrators'
  shells](state-and-units.md) warn, and `selinux-relabel-mounts` fails at every boot. See
  [The relabel gave up](recovery.md#the-relabel-gave-up).

With the recommended first setting (`mode = "permissive"`), files that have no
label yet show up as denials, but nothing is blocked.

## How to check that it finished

`sudo selinux-why` starts with a few lines about the system. One that starts with `relabel:`
says what is missing and what to do. To look yourself, read the state files as root:

```sh
sudo cat /var/lib/selinux/relabel-report.json            # "went_through": true, and how long
sudo cat /var/lib/selinux/relabel-gave-up                # there only if it failed for good
ls /run/selinux-label-failed                             # there only if labelling the store failed
# the lines of this boot
sudo journalctl -b -o cat -u selinux-label -u selinux-relabel -u selinux-relabel-mounts
sudo cat /var/lib/selinux/relabel-failures               # files it could not label, if any
```

The next boot should print no `relabelling all file systems` line. If it does, the
state directory is probably not kept across reboots (a tmpfs root): persist
`/var/lib/selinux`. The boot log says so too.

Every file in `/var/lib/selinux` and every unit is listed in
[state-and-units.md](state-and-units.md).
