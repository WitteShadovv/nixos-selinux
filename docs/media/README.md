# The README's pictures

Every terminal picture here is real output, from a test VM: the system of the VM tests
(`tests/test-system.nix`, host name `selinux-test`, test users `alice`, `bob` and
`carol`), booted enforcing. [vm.nix](vm.nix) adds two things: a small web server on port
8080 (busybox's, which Fedora has no policy for), and an nginx location that forwards
`/app/` to it, as a reverse proxy does.

| Picture | Raw text | What it shows |
|---|---|---|
| [demo.svg](demo.svg) | the three below | the README's animation: status, denial and fixed, one command after the other; at most 9 lines of each output, the cut marked |
| [status.svg](status.svg) | [raw/status.txt](raw/status.txt) | `getenforce`, and the domains of selected programs (`ps -eZ`, filtered by `grep`, one process per program name) |
| [denial.svg](denial.svg) | [raw/denial.txt](raw/denial.txt) | a request through nginx refused, and `selinux-why` on **nginx's denials only** (`ausearch -c nginx`) |
| [denials-all.svg](denials-all.svg) | [raw/denials-all.txt](raw/denials-all.txt) | `selinux-why` on all of that boot's denials, dhcpcd's hook's included |
| [fixed.svg](fixed.svg) | [raw/fixed.txt](raw/fixed.txt) | the boolean set with `setsebool`, which lasts until the next boot (on a real system: `security.selinux.booleans`), and the request again |
| [service.svg](service.svg) | [raw/service.txt](raw/service.txt) | `selinux-why --service nginx` |
| [first-boot.svg](first-boot.svg) | [raw/first-boot.txt](raw/first-boot.txt) | the first boot's labelling, as the journal has it. The VM's root holds little besides the store, so its relabel takes no time |

[capture.sh](capture.sh) builds and boots that VM, runs each command in it in a root
shell (so without `sudo`), and saves the commands with their output, unchanged, in
[raw/](raw); a command that fails gets a line with its exit status. [render.py](render.py)
draws the pictures from those files: the same text in a terminal window, a `#` prompt
before each command, long lines wrapped at a space. Where an output is longer than a
picture, the picture stops, says so, and names the raw file with the rest. Nothing is
reworded or reordered. Where a command filters (`grep`, `ausearch -c`), the filter is
part of the command shown.

To make them again (x86_64-linux, KVM recommended, about 2 GB of free RAM), from the
repository root:

```sh
docs/media/capture.sh            # build, boot, record, draw
docs/media/capture.sh --render   # only draw again from raw/
```

## Logo and social preview

The logo and the social preview are drawn, not captured. They come from
`src/` through `render-logo.sh`.

| File | What it is |
| --- | --- |
| `logo-light.svg` | Wordmark for light backgrounds. Text is outlined, so no font is needed to view it. |
| `logo-dark.svg` | The same for dark backgrounds. |
| `social-preview.png` | 1280×640 image for the repository's social preview (link cards). |
| `src/` | Sources of the logo and the preview. Edit these, not the generated files. |
| `render-logo.sh` | `docs/media/render-logo.sh`: regenerates the files above from `src/`. |

### Regenerate

```sh
docs/media/render-logo.sh
```

It needs Nix with flakes. It takes `resvg`, `usvg`, IBM Plex Mono (the
name) and Inter (the preview's other text) from this flake's pinned nixpkgs and ignores the fonts installed on your
machine, so for one `flake.lock` a fresh render should match the
committed files. Nothing checks this automatically.

### Use in Markdown

```html
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/logo-dark.svg">
  <img alt="nixos-selinux" src="docs/media/logo-light.svg" width="500">
</picture>
```

GitHub picks the `<source>` that matches the reader's theme. Viewers that
ignore `<picture>` show the `<img>` fallback, the light logo, whose dark
text is hard to read on a dark page.

The social preview cannot be set through the GitHub API. A maintainer
uploads `social-preview.png` under Settings → General → Social preview.

### The mark

The mark is a label with a keyhole. SELinux gives every file and process a label and decides
access by it. The name is set in IBM Plex Mono SemiBold with a drawn hyphen in the accent
colour.

### Licence and names

The mark and wordmark are original artwork made of plain shapes. They are
under MIT, like the rest of the repository (see [LICENSE](../../LICENSE)).
Their text is outlined from IBM Plex Mono, © IBM Corp., under the SIL Open
Font License 1.1 (<https://github.com/IBM/plex>). The preview's other text
uses the Inter font, © The Inter Project Authors, under the same licence
(<https://github.com/rsms/inter>).

The other projects named in the images are named only to say what this one
works with. This project is not affiliated with or endorsed by the NixOS
Foundation, the Fedora Project, Red Hat or the SELinux project.
