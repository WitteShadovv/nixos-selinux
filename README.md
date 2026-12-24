<p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/media/logo-dark.svg"><img alt="nixos-selinux" src="docs/media/logo-light.svg" width="500"></picture></p>

# nixos-selinux: SELinux for NixOS

[![CI](https://github.com/WitteShadovv/nixos-selinux/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/WitteShadovv/nixos-selinux/actions/workflows/ci.yml?query=branch%3Amain)
[![Status: experimental](https://img.shields.io/badge/status-experimental-orange.svg)](#status-and-limits)
[![Policy: Fedora targeted](https://img.shields.io/badge/policy-Fedora%20targeted-51A2DA.svg)](https://github.com/fedora-selinux/selinux-policy)
[![nixpkgs: unstable | 26.11](https://img.shields.io/badge/nixpkgs-unstable%20%7C%2026.11-5277C3.svg?logo=nixos&logoColor=white)](https://github.com/WitteShadovv/nixos-selinux/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Binary cache: nixos-selinux.cachix.org](https://img.shields.io/badge/cachix-nixos--selinux-blue.svg)](https://nixos-selinux.cachix.org)

SELinux is a Linux kernel feature that limits what each program may do, even when it
runs as root. This NixOS module turns it on with **Fedora's targeted policy**, built from
unmodified sources, plus a small NixOS-specific module. Daemons that Fedora has a policy
for run confined, in the domains Fedora gives them: nginx in `httpd_t`, sshd in `sshd_t`.
The Nix store gets its labels when the system is built. If a confined daemon is broken
into, the attacker is held to what that daemon's domain allows, even as root. You write
no policy yourself for the services CI tests (nginx, sshd, MariaDB, podman and others; 30 services are checked in VM tests:
[docs/tested-services.md](docs/tested-services.md)); others may need a
boolean or a label.

> [!WARNING]
> **Experimental.** Written mostly by LLM coding agents, directed, reviewed and tested
> by one maintainer, who reviews the direction and the results; no person has reviewed
> the code line by line. Changes are often merged by the agents once CI passes, and
> reviews by LLM agents keep finding bugs, some of them security bugs in the
> tools that run as root ([Status and limits](#status-and-limits)). The policy itself
> is Fedora's; the riskier part is this repository's own code. Use a VM or a machine you
> can reinstall. You start in permissive mode, where nothing is blocked, and booting
> the previous generation undoes it.

**Try it** without touching your system: `nix run github:WitteShadovv/nixos-selinux#demo-vm`
boots a throwaway enforcing VM ([In a VM first](#in-a-vm-first)).

![Terminal in a test VM: SELinux enforcing, daemons in their Fedora domains, a denial
of nginx explained by selinux-why, and the request working once the boolean it names is
set](docs/media/demo.svg)

<sub>Real output from a test VM, recorded and drawn by
[`docs/media/capture.sh`](docs/media/capture.sh). The app behind nginx is a small web
server Fedora has no policy for: it runs unconfined (`initrc_t`). The denial step shows
only nginx's denials; that boot's others (dhcpcd's hook, never refused) are in
[denials-all](docs/media/denials-all.svg). selinux-why names two booleans; the demo sets the narrower one, for proxies (`httpd_can_network_connect` would let nginx connect to any port). `setsebool` lasts until the next boot; in your
configuration it is `security.selinux.booleans.httpd_can_network_relay = true;`. Each
step as a still picture, and the raw text: [docs/media/](docs/media/README.md).</sub>

**Words used here.** A *domain* is what a process may do (`httpd_t` for nginx). A *label*
is the type every file carries, in an extended attribute, which the policy checks.
*Relabelling* writes those labels. A *boolean* is an on/off switch in the policy.
*Permissive* mode logs what would be denied and blocks nothing; *enforcing* blocks it.
*Targeted* means the policy confines services and leaves logins unconfined by default.

## Why you might want it

SELinux adds one system-wide policy, enforced by the kernel for every process. It
complements systemd's per-unit sandboxing options, which many NixOS modules set and which
keep working.

- **A broken-into daemon is held to its domain**, as long as the kernel holds. If nginx
  is taken over, the attacker gets what Fedora's policy gives `httpd_t`: web content, its
  own logs and ports. Not users' home directories (`httpd_enable_homedirs` is off) or the
  data of most services Fedora knows, such as PostgreSQL, MariaDB and Redis. But the
  policy lets it read generic state in `/var/lib` (`var_lib_t`, the type of most
  services Fedora does not know) and certificates and keys labelled `cert_t`: there only
  the file modes protect. It can also read the whole Nix store, as every user can,
  including the generated configuration of other services.
- **The policy is Fedora's.** Fedora has shipped and maintained it for many years; it
  has about 500 modules, most of them for one service each. The NixOS-specific module is
  about 150 rules and file-label lines. Some of them allow more than Fedora
  does; [docs/status.md](docs/status.md#rules-beyond-fedora) lists them.
- **Containers and VM guests are labelled apart** as on Fedora: podman's and docker's
  containers in `container_t`, libvirt guests in `svirt_t` (`svirt_tcg_t`
  without KVM), each with categories of its own: a per-container tag that keeps one container from another's files (VM test
  `containers`). The container runtimes themselves are unconfined, as on Fedora,
  and `--privileged` turns the separation off. nixos-container (systemd-nspawn) is not
  covered.
- **Confined logins are a line or two.** `security.selinux.logins.alice = "staff_u";`
  (with a fixed uid) gives a user Fedora's confined administrator role (`staff_u`).
  Through `sudo` the user is still root and can become unconfined: the confinement
  covers the account, not root. A confined login cannot use Nix itself by default (no
  `nix-shell`, `nix run` or `nix profile`); `sudo` keeps it.
- **It tells you what it denied and why.** `sudo selinux-why` groups the denials of this
  boot and, where one exists, prints the Nix line that would fix each: a boolean, a port,
  a path alias.

## What it does not do, and what it costs

- **Your login stays unconfined by default**, as on Fedora: what you run runs in
  `unconfined_t`, which the policy does not restrict. So does root's shell, and root can
  switch enforcing off (`setenforce 0`). Anyone at the boot menu can too (`enforcing=0`,
  an older generation).
- **Desktop applications are not confined one by one.** Fedora does not do that either.
  For per-application sandboxing, use Flatpak, or
  [flatnix](https://github.com/WitteShadovv/flatnix), the sister project, which runs
  the desktop apps you install from nixpkgs in Flatpak's sandbox; they complement this.
- **Services Fedora has no policy for run unconfined**: a program in
  `unconfined_service_t`, a unit's `script` in `initrc_t` (unconfined too, as on
  Fedora). That is every NixOS-only service, and every program without a Fedora domain;
  on a custom system, possibly most of your own services. The build lists them in
  `$toplevel/selinux/domains/unconfined`. It fails if a service that Fedora has a domain
  for would miss it, where it can tell; some (tomcat, on purpose) are only listed.
- **The Nix daemon is unconfined**; it has a domain of its own so that the policy can
  say who may talk to it. With Nix, builds run in a confined domain (`nix_build_t`); with
  Lix (or `nixBuildDomain = false`) they stay in the daemon's, unconfined, as on stock
  NixOS.
- **Some defaults are wider than Fedora's or stock NixOS's**, to fit NixOS: the store is
  mounted without `nosuid`; every process outside a login keeps its domain transitions
  under `NoNewPrivileges=`, so a confined daemon that sets it may still enter any domain
  the policy lets it enter; confined logins may use text relocations (`execmod`) on every
  store file; every domain may read all store content, generated configuration
  included, so Fedora's separate configuration types do not apply there. These and the
  smaller ones are in [docs/status.md](docs/status.md#rules-beyond-fedora), with their
  options.
- **The first boot labels every file once**, before the login screen: about 15 s for
  400,000 files on an SSD in our tests, plus up to a few minutes for the store; longer
  with a big `/home` or a hard disk. [More](docs/first-boot.md).
- **systemd, PAM, OpenSSH, coreutils, sudo and D-Bus are rebuilt** with SELinux support
  (libvirt too if you use it; on aarch64 the kernel). The stock x86_64 kernel needs no
  change. A binary cache has the rebuilds for the nixpkgs revisions CI tested; otherwise
  your machine builds them (systemd takes 10-30 minutes).
- **Expect denials to sort out** when you run services the tests do not.
- **`semanage` and `setsebool -P` do not work**: the policy is part of the system
  generation. You declare booleans, ports and labels in the configuration instead
  ([table](#fedoras-commands-and-their-options-here)).

## Who it is for

- **For:** NixOS users who want mandatory access control (MAC) for their daemons, know
  or want to learn the basics of SELinux, and can test on a spare machine or a VM.
  Testers are very welcome, especially on bare metal and aarch64.
- **Not for, yet:** machines that must not break, people who need a supported SELinux
  setup (use Fedora, RHEL or a derivative), or anyone who wants each desktop application
  in its own sandbox.

## Status and limits

- **Tested in CI** on every change, x86_64, nixos-unstable and nixos-26.11: about 35 VM
  test jobs. A server system, GNOME, KDE Plasma and Xfce desktops, containers,
  impermanence, the `/etc` overlay, image-based systems, and the first switch of an
  existing system to SELinux.
- **aarch64**: built in CI; the enforcing VM test runs under emulation weekly and before a
  release (passed in the release runs of December 2026). Not tested on aarch64 hardware.
- **Tested by hand:** fresh installs on cloud machines (x86_64 and aarch64) with ext4,
  XFS, btrfs, ZFS, a separate `/nix` and a tmpfs root; one desktop on bare metal (Niri).
- **Not tested:** other bare metal, large stores, desktops other than GNOME, Plasma, Xfce
  and Niri, nixos-container, use by many people over weeks. "No denials" always means
  "none during these tests".
- **No releases yet**: `main` is the tested branch; `development` has newer changes. Pin
  a revision in your `flake.lock` and update deliberately.
- **Security bugs found and fixed in December 2026**, among them: a file name in a
  package of the system that could inject lines into the store's label list (and so give any path any label, as root); a
  relabel that followed a link a user put in place of a persisted directory (and so
  relabelled `/etc`); a line in `nix.extraOptions` that let confined logins into the
  unconfined Nix daemon without a warning. More
  are in [docs/status.md](docs/status.md#security-bugs-fixed). Expect more of this kind, and update when a fix lands.
  [SECURITY.md](SECURITY.md) says how to report one and what you trust.

The full lists, the known gaps and what is established by which test:
[docs/status.md](docs/status.md). Which service runs in which domain, and how we know:
[Tested services](docs/tested-services.md). What it protects against and what it does
not, compared with other options: [Why SELinux on NixOS?](docs/why-selinux-on-nixos.md)

## Try it

### In a VM first

- **The demo VM:** `nix run github:WitteShadovv/nixos-selinux#demo-vm`
  ([examples/demo-vm.nix](examples/demo-vm.nix)) boots a throwaway enforcing system with
  a few confined services. It needs KVM, about 2 GB of RAM and about 4 GB in the store.
  Unless your user is a trusted Nix user, Nix ignores the project's cache and compiles
  the rebuilt packages first (half an hour or more); the two warnings "ignoring untrusted
  flake configuration setting" say that, and are expected. To fetch them from the cache
  instead, build once as root, then run as yourself:
  `sudo nix build --no-link --accept-flake-config github:WitteShadovv/nixos-selinux#demo-vm`.
  Without flakes in your `nix.conf`:
  `nix --extra-experimental-features 'nix-command flakes' run …`.
- **Watch the tests run:** `nix build -L
  github:WitteShadovv/nixos-selinux#checks.x86_64-linux.enforcing` boots a VM, enforcing,
  and runs the full test: minutes with KVM, after building or fetching the system. The
  rebuilt packages are compiled first unless your Nix already uses the cache
  ([step 2](#on-a-machine) below), or you build it once as root with
  `--accept-flake-config`, as for the demo VM (`--option` on the command line works
  only for trusted Nix users).
  `#checks.x86_64-linux.first-switch` switches a running plain NixOS to SELinux, up to
  the reboot.
- **Your own VM:** install NixOS in any virtual machine (QEMU, virt-manager, GNOME Boxes)
  and follow the steps below. The test VMs of a small server use 1.5 GB of RAM and a
  10 GB disk. `nixos-rebuild build-vm` does not work: its VM shares the host's store,
  which cannot hold the labels.

### On a machine

**1. Add the module**, in permissive mode for a start:

```nix
{
  inputs.nixos-selinux.url = "github:WitteShadovv/nixos-selinux";
  inputs.nixos-selinux.inputs.nixpkgs.follows = "nixpkgs";

  outputs = { nixpkgs, nixos-selinux, ... }: {
    nixosConfigurations.myhost = nixpkgs.lib.nixosSystem {
      modules = [
        ./configuration.nix
        nixos-selinux.nixosModules.default
        {
          security.selinux.enable = true;
          # first boot: log what would be denied, block nothing
          security.selinux.mode = "permissive";
        }
      ];
    };
  };
}
```

Or, in an `/etc/nixos` without a `flake.nix`: `sudo nix flake init -t
github:WitteShadovv/nixos-selinux` adds `flake.nix` and `selinux.nix` and prints the
next steps. Without flakes in root's `nix.conf`, run it as `sudo nix
--extra-experimental-features 'nix-command flakes' flake init -t …`; `nixos-rebuild
--flake` turns them on by itself. **Examples** to copy:
[a desktop, permissive first](examples/desktop-permissive.nix),
[a server](examples/server.nix), [impermanence](examples/impermanence.nix),
[a confined administrator](examples/confined-admin.nix).

Turn it on in the configuration you boot, not in a specialisation: every boot of a
SELinux entry after a boot of one without relabels everything again.

**2. Use the binary cache** (optional), so that you fetch the rebuilt packages instead
of compiling them:

```nix
nix.settings = {
  extra-substituters = [ "https://nixos-selinux.cachix.org" ];
  extra-trusted-public-keys = [
    "nixos-selinux.cachix.org-1:wWf/bzd9aI5cugC+gBQiiQVGjwT9FEQwBQdTUmIVLxA="
  ];
};
```

Trusting the key means trusting it for everything you fetch from that cache, including
these packages that run as root. Who can upload, and what that means:
[SECURITY.md](SECURITY.md#what-you-trust-when-you-use-this).

**3. Rebuild and reboot.** The kernel needs SELinux enabled at boot, so use `boot`, not
`switch`. If you use the cache, pass it once on the command line too (the setting takes
effect only after this rebuild):

```sh
sudo nixos-rebuild boot --flake .#myhost \
  --option extra-substituters https://nixos-selinux.cachix.org \
  --option extra-trusted-public-keys nixos-selinux.cachix.org-1:wWf/bzd9aI5cugC+gBQiiQVGjwT9FEQwBQdTUmIVLxA=
```

Then reboot. A boot splash or `quiet` hides the first boot's labelling progress (press
Esc). Do not power off during it. [What happens on the first boot](docs/first-boot.md).

**4. Check it.** Use the machine as usual for a while (on a real machine a few days,
including a reboot and what runs by timer, such as backups), then:

```sh
getenforce                      # Permissive
ps -eZ | grep -v unconfined     # processes in confined domains (sshd_t, httpd_t, ...)
sudo selinux-why                # what enforcing mode would have denied, and what fixes it
sudo selinux-audit              # services not in their predicted domain, booleans not as configured
```

**5. Enforce.** When every denial `selinux-why` shows for the services you use is
`known and harmless`, is in a domain the policy itself keeps permissive (`never
refused`), or has had the fix it suggests applied, remove the `mode` line (the default
is enforcing) and run `sudo nixos-rebuild boot --flake .#myhost`, then reboot. Once
SELinux is on, `switch` changes the mode at once too; only turning SELinux on needs the
reboot. If something breaks, `sudo setenforce 0` makes it permissive
until the next boot. For a denial, see [docs/recipes.md](docs/recipes.md) first. If
none fits, please open a
[denial report](https://github.com/WitteShadovv/nixos-selinux/issues/new?template=denial.yml)
with the output of `sudo selinux-why --report`.

**If the machine does not come up:** add `enforcing=0` to the kernel command line in the
boot menu (press `e` on the entry in systemd-boot or GRUB), or boot the previous generation (the next boot with SELinux then relabels
everything again). [docs/recovery.md](docs/recovery.md) has the rest. **To turn it
off**, rebuild with `security.selinux.enable = false` and reboot; the labels stay behind
as extended attributes that a kernel without SELinux ignores.

## Fedora's commands and their options here

`/etc/selinux` is part of the system generation and read-only. Declare under
`security.selinux` what Fedora's tools would record:

| On Fedora | Here |
|---|---|
| `setsebool -P httpd_can_network_connect 1` | `booleans.httpd_can_network_connect = true;` |
| `semanage port -a -t ssh_port_t -p tcp 2222` | `ports = [ { port = 2222; type = "ssh_port_t"; } ];` |
| `semanage fcontext -a -e /var/www /srv/www` | `pathAliases."/srv/www" = "/var/www";` |

The full table (logins, permissive domains, local modules, ...), the inspection tools
that work as on Fedora, and what is missing:
[docs/denials.md](docs/denials.md#fedoras-commands-and-their-options-here).

## How it works, in short

- The policy is Fedora's targeted policy, built in the Nix sandbox, plus Fedora's
  per-package modules (MariaDB, fail2ban, cockpit, ...) and the NixOS-specific module.
- At build time, each program of the system closure gets the type Fedora gives the same
  program at its usual path (`/nix/store/...-nginx/bin/nginx` is labelled like
  `/usr/sbin/nginx`). Other store content (libraries, data, generated configuration)
  gets one type that every domain may read. Never put secrets in the store; NixOS
  makes it world-readable anyway.
- The labels are written as ordinary extended attributes from the initrd, before the
  policy loads. No FUSE layer, no kernel patch.
- Each switch labels the new store paths. A store path becomes installed software only
  when a system generation containing it is activated, as on Fedora only what root
  installs is.
- D-Bus is built with SELinux support and checks the policy as on Fedora. That matters
  where one side of a message is confined.

More: [docs/how-it-works.md](docs/how-it-works.md).

## Documentation

| | |
|---|---|
| [docs/why-selinux-on-nixos.md](docs/why-selinux-on-nixos.md) | Why SELinux on NixOS? What it protects against, what not, how it compares |
| [docs/tested-services.md](docs/tested-services.md) | Tested services: each service's domain, and the test or prediction behind it |
| [docs/first-boot.md](docs/first-boot.md) | what the first boot does, how long, how to tell it finished |
| [docs/recipes.md](docs/recipes.md) | fixes for common denials: reverse proxies, moved data, secrets, container volumes, backups |
| [docs/denials.md](docs/denials.md) | `selinux-why`, `selinux-audit`, Fedora's tools, and Fedora's commands mapped to options |
| [docs/configuration.md](docs/configuration.md) | the main options, confined logins, image-based systems |
| [docs/recovery.md](docs/recovery.md) | a boot or switch that fails, a relabel that gave up, turning it off |
| [docs/how-it-works.md](docs/how-it-works.md) | labels across switches, the full relabel, impermanence, the `/etc` overlay, containers |
| [docs/status.md](docs/status.md) | what is tested and what is not, known gaps, parts that need review most |
| [docs/state-and-units.md](docs/state-and-units.md) | the module's state files and units |
| [docs/faq.md](docs/faq.md) | short answers to common surprises |
| [docs/research.md](docs/research.md) | the research notes, related work, reproducing the experiments |

## Alternatives

- **NixOS without a MAC system.** systemd's sandboxing options (`ProtectSystem=`,
  `DynamicUser=`, ...), which many NixOS modules set, are well tested and need nothing
  from this project. They are not replaced here: SELinux adds a central policy on top,
  which can also mediate containers, D-Bus and, once you confine them, logins.
- **AppArmor on NixOS** (`security.apparmor`, part of NixOS and not experimental).
  Profiles are written per program and name paths, so on NixOS they name store paths; a
  handful of NixOS modules ship one. Simpler than SELinux, needs no rebuilt systemd,
  PAM or sshd, but has far less policy available for NixOS. You have to choose: this
  module refuses a configuration that also enables `security.apparmor`.
- **Fedora, RHEL and their derivatives.** SELinux on by default, maintained by the
  policy's authors and used by many people for many years. If you need SELinux you can
  rely on today, use one of those.
- **Other SELinux work for NixOS:** [nix-selinux](https://github.com/alisonjenkins/nix-selinux)
  (labels written from the initrd, as here) and [SENix](https://github.com/Naxdy/SENix)
  (labels in a FUSE layer, a policy written for NixOS). Compared in
  [notes/01-prior-art.md](notes/01-prior-art.md).

## Contributing and help

- A denial or a bug: the
  [denial report](https://github.com/WitteShadovv/nixos-selinux/issues/new?template=denial.yml)
  template, with `sudo selinux-why --report` (it leaves out your paths and names). Also
  welcome when it just works on your hardware.
- A security problem: [SECURITY.md](SECURITY.md), privately.
- A review of the parts that run as root is the most useful help; they are listed in
  [docs/status.md](docs/status.md#how-this-was-made).
- Working on the code: [CONTRIBUTING.md](CONTRIBUTING.md) (the dev shell and the git hooks).
- One person maintains this; answers may take a while.

MIT licensed. Fedora's policy sources keep their own licenses.

Not affiliated with or endorsed by the NixOS Foundation, the Fedora Project or Red Hat.
