# Install guide

The README steps in more detail.

## The demo VM

```sh
nix run github:WitteShadovv/nixos-selinux#demo-vm
```

This boots the system in [examples/demo-vm.nix](../examples/demo-vm.nix) with SELinux
enforcing. It needs KVM, about 2 GB of RAM and about 4 GB in the store. Without flakes in
your `nix.conf`, use `nix --extra-experimental-features 'nix-command flakes' run ...`.

Nix ignores the project's binary cache unless your user is a trusted Nix user. It prints
two warnings ("ignoring untrusted flake configuration setting") and compiles the packages,
which takes half an hour or more. To use the cache, build once as root and then run as
yourself:

```sh
sudo nix build --no-link --accept-flake-config github:WitteShadovv/nixos-selinux#demo-vm
nix run github:WitteShadovv/nixos-selinux#demo-vm
```

You can also run the tests. This one boots a VM and runs the main test:

```sh
nix build -L github:WitteShadovv/nixos-selinux#checks.x86_64-linux.enforcing
```

It takes minutes with KVM once the system is built or fetched. For the cache, build it once
as root with `--accept-flake-config` as above. `#checks.x86_64-linux.first-switch` switches
a running NixOS to SELinux, up to the reboot.

To try it in a VM of your own, install NixOS in QEMU, virt-manager or GNOME Boxes and
follow the steps below. 1.5 GB of RAM and a 10 GB disk are enough for a small server.
`nixos-rebuild build-vm` does not work because its VM shares the host's store, which can't
hold the labels.

## 1. Add the module

With a flake, add the input and the module as in the [README](../README.md#on-a-machine).

If your `/etc/nixos` has no `flake.nix` yet, the template adds `flake.nix` and
`selinux.nix` and prints the next steps:

```sh
cd /etc/nixos
sudo nix --extra-experimental-features 'nix-command flakes' flake init -t github:WitteShadovv/nixos-selinux
```

Examples to copy:

- [a desktop](../examples/desktop-permissive.nix)
- [a server](../examples/server.nix)
- [impermanence](../examples/impermanence.nix)
- [a confined administrator](../examples/confined-admin.nix)

Turn SELinux on in the configuration you boot. Don't put it in a specialisation. Each time
you boot an entry without SELinux, the next boot with it relabels every file.

## 2. Use the binary cache

This is optional. Without it your machine builds systemd, PAM, OpenSSH, coreutils, sudo and
D-Bus itself. systemd alone takes 10 to 30 minutes. If you use libvirt it is rebuilt too.
On aarch64 so is the kernel, which takes about an hour. The stock x86_64 kernel needs no
change.

```nix
nix.settings = {
  extra-substituters = [ "https://nixos-selinux.cachix.org" ];
  extra-trusted-public-keys = [
    "nixos-selinux.cachix.org-1:wWf/bzd9aI5cugC+gBQiiQVGjwT9FEQwBQdTUmIVLxA="
  ];
};
```

These settings work from the next rebuild on. Step 3 shows how to use the cache for the first
one. The cache has builds for the nixpkgs revisions CI tested. Your machine builds the rest.

If you trust the key, you trust it for everything you fetch from that cache. That includes
packages that run as root. [SECURITY.md](../SECURITY.md#what-you-trust-when-you-use-this)
says who can upload.

## 3. Rebuild and reboot

SELinux has to be on when the kernel boots, so use `boot` and not `switch`. Pass the cache on
the command line this once, if you [trust it](#2-use-the-binary-cache):

```sh
sudo nixos-rebuild boot --flake .#myhost \
  --option extra-substituters https://nixos-selinux.cachix.org \
  --option extra-trusted-public-keys nixos-selinux.cachix.org-1:wWf/bzd9aI5cugC+gBQiiQVGjwT9FEQwBQdTUmIVLxA=
```

The build stops if a service would run unconfined although the policy has a domain for its
program, or if it would be refused. The message lists these services and says how to accept
them.

Then reboot. The first boot labels every file before the login screen. A boot splash or
`quiet` hides the progress. Press Esc to see it, and don't power off while it runs.
[What happens on the first boot](first-boot.md).

## 4. Check it

Use a real machine for a few days. Reboot once and let timers such as backups run. Then:

```sh
getenforce                      # Permissive
ps -eZ | grep -v unconfined     # processes in confined domains (sshd_t, httpd_t, ...)
sudo selinux-why                # what enforcing mode would have denied, and a fix if there is one
sudo selinux-audit              # services in an unexpected domain, booleans not as configured
```

## 5. Enforce

First check that the files have their labels. `sudo selinux-why` must show no line that starts
with `relabel:`. If it does, [find out what failed](first-boot.md#how-to-check-that-it-finished).
`sudo selinux-audit` should find no service in an unexpected domain.

Then look at the denials. You're ready when each one for the services you use is one of these:

- marked `known and harmless`
- marked `never refused` because the policy keeps that domain permissive
- fixed with the line `selinux-why` suggested

On a remote machine, also log in over SSH once while it is permissive. `sudo selinux-why`
must succeed and show no denial and no SELinux error for sshd or your login. Otherwise you
can [lock yourself out](recipes.md#ssh-keys-in-another-place).

If an enforcing boot fails, `enforcing=0` on the kernel command line gets you back in. With
lanzaboote you can't edit that line, so [keep another way in](recipes.md#nobody-can-log-in).

Remove the `mode` line. Enforcing is the default. Run
`sudo nixos-rebuild boot --flake .#myhost` and reboot. Once SELinux is on, `switch` also
changes the mode.

If something breaks, `sudo setenforce 0` stops blocking until the next boot. Then look in
the [recipes](recipes.md). If none fits, open a
[denial report](https://github.com/WitteShadovv/nixos-selinux/issues/new?template=denial.yml)
with the output of `sudo selinux-why --report`.

If the machine does not come up, or you want to turn SELinux off, see
[Recovery](recovery.md).
