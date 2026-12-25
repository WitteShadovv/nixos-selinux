# Questions people ask

**`semanage` or `setsebool -P` does nothing. Why?**
`/etc/selinux` is read-only because the policy comes from the build. Set the same in your configuration (`booleans`, `ports`, `logins`, `pathAliases`, `permissiveDomains`) and
switch. [When something is denied](denials.md) has a
[table of Fedora's commands and their options here](denials.md#fedoras-commands-and-their-options-here).
`setsebool` without `-P` works until the next boot.

**A label I set with `chcon` is gone. Why?**
A full relabel sets every type to what the policy says, as on Fedora. A level (`chcon -l`)
stays. It runs on the first boot, when you ask for one, and after a boot without
SELinux. Ordinary boots and switches relabel only what a policy update changed. To
keep a label, declare it in `policy.extraFileContexts` or with `pathAliases`.
See [The full relabel](how-it-works.md#the-full-relabel).

**My container volume lost its label.**
A full relabel keeps the labels podman and docker gave volumes (`:z`, `:Z`). It resets them
only if it was asked for with `-F` or if the volume is in a system directory such as `/etc`.
podman puts a `:Z` label back at each `podman run`. docker does it only when the container
is created. See [Container volumes](recipes.md#container-volumes).

**`nix-env` or `nix profile` says permission denied for a confined login.**
The Nix daemon refuses confined logins (`staff_u`, `user_u`) by default because through it
they could run things unconfined. `nixForConfinedLogins = true` lets them in, and undoes much
of their confinement. `sudo` keeps Nix. See
[Confining your own login](configuration.md#confining-your-own-login).

**Why is a program I built `nix_store_t`, and why does a unit refuse to start it?**
With `store.trust = "system"` (the default), only what is in an activated system
generation counts as installed software. Anything else in the store is `nix_store_t`,
and a confined daemon or the service manager does not execute it. Put the program in
the system configuration, or see
[A program you built, run from a unit](recipes.md#a-program-you-built-run-from-a-unit).

**`restorecon` on `/nix/store` says `<<none>>`.**
That is expected. `restorecon` works outside the store only. The store's labels come
from the label manifest each generation carries. `sudo selinux-relabel-store` applies it
again.

**The first boot seems to hang.**
It labels every file once, before the login screen. Press Esc to see the progress lines,
and do not power off. See [The first boot](first-boot.md).

**Something says `Permission denied`, but the file permissions look right.**
Run `sudo selinux-why`. It shows this boot's denials and what fixes each. The common
cases are in [recipes.md](recipes.md).

**The machine does not boot, or nobody can log in.**
Add `enforcing=0` to the kernel command line in the boot menu, or boot the previous
generation. See [Recovery](recovery.md) and
[Nobody can log in](recipes.md#nobody-can-log-in).

**How do I turn it off?**
Boot a generation without SELinux. Or set `security.selinux.enable = false`, run
`nixos-rebuild boot` and reboot. See [Turning it off](recovery.md#turning-it-off).
