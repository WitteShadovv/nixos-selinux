# The README's demo

A video of just under two minutes, for a NixOS user who has not used SELinux before.
Everything in its terminal is real output from a test VM: the system of the VM tests
(`tests/test-system.nix`, host name `selinux-test`), booted enforcing. [vm.nix](vm.nix)
adds a small web server on port 8080 (busybox's, which Fedora has no policy for), an
nginx location that forwards `/app/` to it, as a reverse proxy does, and a
specialisation `proxy`: the same system plus one boolean.

| File | What it is |
|---|---|
| `demo.mp4` | the video, 1280×720 |
| `demo.gif` | the same at 10 pictures a second, for the README |
| `poster.png` | scene 3's last picture |
| `scene-1.png` … `scene-4.png` | each scene's last picture, with its marks |
| [raw/](raw) | each scene's commands and output, unchanged; `checks.txt`, what was checked but not shown; `chapters.txt`, when each scene starts |

## Storyboard

An intro card says what SELinux does and what the colours mean. Each scene starts
with a title card: what happens and why it matters. Then each command is typed, a
short pause, its output, time to read it, and a caption under the terminal saying
what it does. Last, marks appear one by one on the lines that matter, the other
lines dimmed: red for what SELinux refuses, blue for a fact to look at, green for
the fix, amber for a fix wider than needed, grey for context.

| # | Scene | Commands | Marks | What the viewer should take away |
|---|---|---|---|---|
| | Intro | | | SELinux confines each service; Fedora's policy, enforcing, on NixOS; real output |
| 1 | Each service in its own domain | `getenforce`; `id -Z`; `ps -C nginx,sshd,chronyd,busybox -o label,user,comm` | `Enforcing`; this shell: unconfined; nginx in `httpd_t`; sshd, as root, in `sshd_t`; the app in `initrc_t`, unconfined | Each service runs in a domain from Fedora's policy, whatever its user. A program without a policy is not confined. |
| 2 | A hacked web server can't read the system's secrets | a copy of bash labelled as nginx's program (shown, not typed); `wc -c` of `/etc/shadow` and an SSH host key in the unconfined shell; the same as root in `httpd_t` (`runcon`); the audit record of the refused read of `/etc/shadow` | root, in nginx's domain; both `Permission denied`; the record's access, file label and `permissive=0` | Same uid, same files, same command: only the domain differs, and SELinux refuses the reads, and logs them. |
| 3 | When the policy blocks what you want | `curl` of the app itself; `curl` through nginx: 502; `selinux-why` on nginx's denial | `502`; the denial; the narrower boolean (green); the broad one (amber) | selinux-why names the booleans that would allow it, with the line for the configuration. Take the narrower. |
| 4 | Fix it the Nix way | the line for the configuration (an editor pane, drawn); a switch to the configuration with it; `getsebool`; `curl` | `--> on`; `hello from the app` | The fix is one declared line; the switch sets it, and switching back unsets it. |
| | End | `nix run github:WitteShadovv/nixos-selinux#demo-vm` | | Try it in a throwaway VM. |

### Alt text

1. Terminal: getenforce prints Enforcing; id -Z shows the shell in initrc_t,
   unconfined. ps shows each process's label, user and name: nginx (user nginx) in
   httpd_t, sshd (root) in sshd_t, chronyd in chronyd_t; the small app behind nginx
   runs unconfined, in initrc_t.
2. Terminal: in the unconfined root shell, wc reads /etc/shadow and the SSH host key.
   Root, started in nginx's domain httpd_t with runcon, gets "Permission denied" for
   both with the same command. The audit log's AVC record shows the refused read of
   /etc/shadow (label shadow_t), with permissive=0.
3. Terminal: the app answers on port 8080, but curl through nginx returns 502.
   selinux-why explains nginx's denial (httpd_t to http_cache_port_t, name_connect)
   and names two booleans with the line to set each; the narrower,
   httpd_can_network_relay, is marked.
4. An editor pane with the line security.selinux.booleans.httpd_can_network_relay =
   true. After switching to a configuration with it, getsebool shows the boolean on,
   and curl through nginx prints "hello from the app".

## What is staged, and what is checked

- The attacker of scene 2 is a stand-in: a copy of bash, labelled as nginx's program
  so that it may start in nginx's domain, runs the reads as root. It is modelled on
  `tests/lab.py`'s "a compromised web server cannot read secrets". No exploit runs.
  NixOS runs nginx as user `nginx` (scene 1 shows it), so the scene assumes an
  attacker who also got root without leaving the domain.
- The commands run in the VM's root shell, the test driver's, whose domain is
  `initrc_t` (scene 1 shows it), not an administrator's login.
- Scene 4 cannot run `nixos-rebuild` in the VM: the VM has no configuration to build
  from. It switches (`switch-to-configuration test`: active now, not made the boot
  default) to the specialisation `proxy`, built with the VM. The line in the editor
  pane is drawn, not recorded: `render.py` takes it from that specialisation in
  vm.nix and stops if it is not there.
- `render.py` stops before drawing when a recording does not show what a caption or
  a mark says (`CHECKS`), or when `raw/checks.txt` lacks what the video claims but
  does not show (`HIDDEN`):
  - every recording comes from one boot of the VM;
  - seinfo lists the policy's permissive domains, and none of those shown in scene 1
    is among them; `initrc_t` is an unconfined domain;
  - root owns both files of scene 2, and their modes let the owner read them;
  - the stand-in got exactly two audited denials, the reads of those two files,
    refused (`permissive=0`); the control read in the unconfined shell shows nothing
    else stops it;
  - nginx's denial is its connection to port 8080 (`http_cache_port_t`), and nginx
    logged "Permission denied" for it;
  - under `httpd_can_network_relay` nginx may connect to a short list of port types,
    under `httpd_can_network_connect` to every port (`port_type`);
  - the specialisation's booleans differ from the booted system's in that one only;
  - switching back to the booted system turns the boolean off again.
  Every mark's pattern must match a line drawn, or the render stops.
- Output is cut only at the end of a window, and the picture says where the rest is.
  Lines are wrapped at a space; control characters (ausearch ends each raw record with
  one) are not drawn; a command that fails gets a line with its exit status; nothing
  is reworded or reordered. The switch's own output is drawn dimmed: no mark is on it.

## Making it again

x86_64-linux, KVM recommended, about 2 GB of free RAM, from the repository root:

```sh
docs/media/capture.sh            # build, boot, record, draw, encode
docs/media/capture.sh --render   # only draw and encode again from raw/
```

[capture.sh](capture.sh) builds and boots the VM, runs each command in it and saves
it with its output in [raw/](raw); a command that fails gets a line with its exit
status. [render.py](render.py) draws the frames with Pillow; the marks are placed
from the text grid, so a new recording moves them with its text. ffmpeg makes the
MP4 and the GIF. Python, Pillow, ffmpeg and the fonts (JetBrains Mono,
Inter) come from this flake's pinned nixpkgs.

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
| `concepts/` | Contact sheets from the logo's design rounds: `round-1.png` (the first three concepts) and `final.png` (the chosen mark and its alternative). Snapshots, not regenerated by `render-logo.sh`. |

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

The mark is `_t`: SELinux types end in `_t` by convention (`bin_t`,
`staff_t`), and the policy allows or denies by type. It is drawn on a
48-unit grid, 3 units to a pixel at 16 px, so its edges stay sharp as a
favicon, and scaled so that the t's crossbar sits on the name's x-height
and its foot on the baseline. The name is IBM Plex Mono SemiBold; its
hyphen is drawn, lowered to the middle of the x-height, in the accent
colour like the underscore.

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
