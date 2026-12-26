<p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/media/logo-dark.svg"><img alt="nixos-selinux" src="docs/media/logo-light.svg" width="500"></picture></p>

# nixos-selinux: SELinux for NixOS

[![CI](https://github.com/WitteShadovv/nixos-selinux/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/WitteShadovv/nixos-selinux/actions/workflows/ci.yml?query=branch%3Amain)
[![Policy: Fedora targeted](https://img.shields.io/badge/policy-Fedora%20targeted-51A2DA.svg)](https://github.com/fedora-selinux/selinux-policy)
[![nixpkgs: unstable | 26.11](https://img.shields.io/badge/nixpkgs-unstable%20%7C%2026.11-5277C3.svg?logo=nixos&logoColor=white)](https://github.com/WitteShadovv/nixos-selinux/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Binary cache: nixos-selinux.cachix.org](https://img.shields.io/badge/cachix-nixos--selinux-blue.svg)](https://nixos-selinux.cachix.org)

SELinux for NixOS, using Fedora's targeted policy. It limits what a service can do after
someone breaks into it, even when the service runs as root.

- nginx, sshd, PostgreSQL and many others run in the domains Fedora gives them. CI checks
  [45 services](docs/tested-services.md) in VMs, and 40 of them run confined.
- Booleans, ports and login mappings are NixOS options.
- `selinux-why` shows what was denied and, if there is one, the line of Nix that fixes it.
- Permissive mode lets you look first. It logs denials and blocks nothing.

![Terminal in a test VM: SELinux enforcing, daemons in their Fedora domains, a denial
of nginx explained by selinux-why, and the request working once the boolean it names is
set](docs/media/demo.svg)

<sub>Recorded in a test VM. The denial step shows only nginx's denials
([more pictures and the raw text](docs/media/README.md)).</sub>

## Try it

### In a VM first

This boots a throwaway VM with SELinux enforcing and a few services to look at:

```sh
nix run github:WitteShadovv/nixos-selinux#demo-vm
```

It needs KVM, 2 GB of RAM and about 4 GB in the Nix store. The first run can take half an
hour or more because it compiles systemd and a few other packages. You can
[fetch them from the cache](docs/install.md#the-demo-vm) instead.

### On a machine

Add the module to your flake and start in permissive mode:

```nix
{
  inputs.nixos-selinux.url = "github:WitteShadovv/nixos-selinux/v0.1.0";
  inputs.nixos-selinux.inputs.nixpkgs.follows = "nixpkgs";

  outputs = { nixpkgs, nixos-selinux, ... }: {
    nixosConfigurations.myhost = nixpkgs.lib.nixosSystem {
      modules = [
        ./configuration.nix
        nixos-selinux.nixosModules.default
        {
          security.selinux.enable = true;
          security.selinux.mode = "permissive";
        }
      ];
    };
  };
}
```

Your machine now has to build systemd and a few other packages with SELinux support. systemd
alone takes 10 to 30 minutes. To save time, pass the
[binary cache](docs/install.md#3-rebuild-and-reboot) to the first rebuild. The
[install guide](docs/install.md) also covers systems without a flake.

SELinux starts at boot, so use `boot` here and not `switch`:

```sh
sudo nixos-rebuild boot --flake .#myhost
sudo reboot
```

The first boot labels every file. This took about 15 seconds for 400,000 files on an SSD,
plus up to a few minutes for the store. A big `/home` or a slow disk takes longer, up to
about 20 minutes in our tests. **Don't power off while it runs.** [More about the first
boot](docs/first-boot.md).

Use the machine normally for a few days. Then look at what would have been blocked:

```sh
sudo selinux-why
```

Apply the fixes it suggests for the services you use. You can ignore denials marked
`known and harmless` or `never refused`. A line that starts with `relabel:` means that files
may lack labels. [Fix that](docs/first-boot.md#how-to-check-that-it-finished) before you
enforce.

On a remote machine, log in over SSH once while it is still permissive. Check that `sudo
selinux-why` succeeds and shows no denial and no SELinux error for sshd or your login. An
sshd that [can't read its keys](docs/recipes.md#ssh-keys-in-another-place) locks you out.

Then remove the `mode` line to enforce, rebuild with `boot` and reboot.

### If something breaks

- `sudo setenforce 0` stops blocking until the next boot.
- If the machine doesn't come up, boot the previous generation or add `enforcing=0` to the
  kernel command line in the boot menu.
- To turn it off, set `security.selinux.enable = false`, rebuild with `boot` and reboot.

More in [Recovery](docs/recovery.md).

## Using it

```sh
ps -eZ                               # the domain of every process
sudo selinux-why                     # what was denied since boot, and a fix if there is one
sudo selinux-why --service nginx     # what nginx may do, and how to allow more
sudo selinux-audit                   # services that run in an unexpected domain
```

### Fedora's commands and their options here

`semanage` and `setsebool -P` can't change the policy because it is part of your system
generation. Set the same things under `security.selinux`:

| On Fedora | Here |
|---|---|
| `setsebool -P httpd_can_network_connect 1` | `booleans.httpd_can_network_connect = true;` |
| `semanage port -a -t ssh_port_t -p tcp 2222` | `ports = [ { port = 2222; type = "ssh_port_t"; } ];` |
| `semanage fcontext -a -e /var/www /srv/www` | `pathAliases."/srv/www" = "/var/www";` |

[The full table](docs/denials.md#fedoras-commands-and-their-options-here).

## Status and limits

It confines services that Fedora has a policy for. What it doesn't do:

- Your login is unconfined by default, as on Fedora. Root can turn enforcing off.
- Desktop apps are not sandboxed from each other. Use Flatpak or
  [flatnix](https://github.com/WitteShadovv/flatnix) for that.
- Services Fedora has no policy for run unconfined. Services you wrote yourself usually do
  too.
- A confined service can still read the whole Nix store and some shared data. The
  [nginx example](docs/why-selinux-on-nixos.md#a-concrete-example-a-compromised-nginx)
  shows what is out of reach and what isn't.
- Some rules are [wider than Fedora's](docs/status.md#rules-beyond-fedora) to fit NixOS.
- The Nix daemon is unconfined. Its builds are confined with Nix but not with Lix.

CI boots x86_64 VMs on every change, with nixos-unstable and nixos-26.11. They cover
servers, containers, GNOME, Plasma and Xfce. aarch64 has a weekly VM test.
[Status](docs/status.md) has the details and the known gaps.

To update, change the version in the flake URL and rebuild. The [changelog](CHANGELOG.md)
says what changed. Before 1.0 a new minor version like 0.2.0 can remove or rename options. A
patch version like 0.1.1 only fixes things. Only the newest version and `main` get security
fixes.

I develop nixos-selinux with the help of LLM coding agents and test it in CI and on my own
machines. It has had no outside security review.
[Reviews are welcome](docs/status.md#where-a-review-helps-most).

## Alternatives

systemd's sandbox options work well together with SELinux, so keep them on. AppArmor is
part of NixOS and simpler, but few NixOS modules ship a profile. You can't use both.
Fedora and RHEL have SELinux on by default and many years of users. Choose one of them if you
need vendor support. [The comparison](docs/why-selinux-on-nixos.md#how-it-compares) has more.

## Documentation

- [Install guide](docs/install.md) and [the first boot](docs/first-boot.md)
- [Recipes](docs/recipes.md) for reverse proxies, moved data, secrets, containers and backups
- [When something is denied](docs/denials.md)
- [Configuration](docs/configuration.md), confined logins and image-based systems
- [Recovery](docs/recovery.md) and [FAQ](docs/faq.md)
- [Why SELinux on NixOS?](docs/why-selinux-on-nixos.md) compares it with systemd
  sandboxing, AppArmor and Fedora
- [How it works](docs/how-it-works.md), [state files and units](docs/state-and-units.md)
- [Status and known gaps](docs/status.md), [tested services](docs/tested-services.md)
- [Research notes and related projects](docs/research.md)

## Contributing

Please open a [denial
report](https://github.com/WitteShadovv/nixos-selinux/issues/new?template=denial.yml) when
something is blocked that shouldn't be. Reports that it works help too. Paste the output of
`sudo selinux-why --report`, which leaves out your paths and names.

To work on the code, see [CONTRIBUTING.md](CONTRIBUTING.md). Report security problems
privately as described in [SECURITY.md](SECURITY.md). One person maintains this, so answers
may take a while.

## License

MIT. Fedora's policy sources keep their own licenses.

Not affiliated with or endorsed by the NixOS Foundation, the Fedora Project or Red Hat.
