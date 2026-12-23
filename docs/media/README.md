# The README's pictures

Every picture here is real output, from a test VM: the system of the VM tests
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
