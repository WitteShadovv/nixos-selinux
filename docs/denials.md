# When something is denied

If anything says `Permission denied` and the file permissions look right, run
`sudo selinux-why`. The [recipes](recipes.md) have fixes for the common cases, and for when nobody
can log in. They also say which setups are tested.

```sh
sudo selinux-why --report                  # this boot's denials as a block for a denial report
sudo selinux-why --service <unit>          # what the unit's domain may do, and the lines that widen it
sudo selinux-audit                         # services not in the predicted domain, booleans not as configured
sudo ausearch -m avc,user_avc -ts recent   # what was denied, by whom, on what
sudo ausearch -m selinux_err,user_selinux_err -ts recent   # contexts the policy refused
sudo selinux-why                           # this boot's denials: wrong label, boolean, or policy
sudo selinux-why --all                     # the same for every boot in the audit log
ps -eZ | grep <service>                    # the domain the service runs in
ls -Z <file>                               # the label of the file it touched
sudo setenforce 0                          # permissive until reboot (see Recovery)
```

`selinux-why` has one entry for all denials of one kind. They have the same domain, type and
class and the same fix. An entry names up to three files and says how many more there are.
`--json` has every file. It only prints what it checked:

- Whether the file has the label it should have. If not, you get the `restorecon` that fixes
  it, or one for each directory if there are several files. If the label changed after the denial,
  the answer is for the label the file has now. Of a file that is gone it says only that.
- For data you moved, up to 3 `pathAliases` lines that label its directory like a path whose
  type the domain may use. An example is
  `security.selinux.pathAliases."/data/pg" = "/var/lib/pgsql";`. This applies to files with a
  generic type such as `default_t` or `var_t`.
- For a port that belongs to no service, a `ports` line with a type the domain may bind. For
  nginx on 8888 that is `{ port = 8888; type = "http_port_t"; }`.
- The booleans that would allow the access, with their current values and the narrowest first.
  A boolean that covers a group of domains or types is marked broad, with what else it allows.
  `nis_enabled` is one. It lets every name-lookup daemon bind any unreserved port.
  `httpd_can_network_connect` is another and lets the web server connect to every port. The
  narrower `httpd_can_network_relay` covers the proxy and cache ports.
- If no label or boolean allows the access, it says so. Then you can write
  [a rule of your own](recipes.md#a-rule-of-your-own).
- As a stopgap, the `security.selinux.permissiveDomains` line for that domain alone.

Each entry ends with a next step. The last line counts the entries by fix. If files in a home
are labelled `default_t`, the line before it has the one command that fixes the whole home, for
example `sudo restorecon -Rv /home/alice`. Denials reviewed
as harmless (`tools/known-denials.txt`) are marked "known and harmless" and come first, in two
lines each. If it can't check something, it says that too.

Without `sudo` it can't read the audit log. It says so, tells you if your login is confined,
and exits with an error.

For this boot's log, a header shows the mode, a pending or failed relabel and booleans set at
run time, with the Nix line that keeps each.

`selinux-audit` prints one line when all is fine. A line after it says if SELinux runs
permissive or if `permissiveDomains` names domains, because denials there are only logged. It
exits with 1 if SELinux is permissive while the configuration says enforcing, for example
after `setenforce 0`.

### SELinux errors that are not denials

`selinux-why` also prints `SELINUX_ERR` and `USER_SELINUX_ERR` records as they were logged.
They mean the policy refused a context or a transition. A login or a service then fails with
no denial in the log. Causes are an invalid context, a `logins` entry with a role its SELinux
user may not have, a bad `SELinuxContext=` or a refused bounded transition.

### Records that are cut off

A denial that systemd or D-Bus logs has room for about 1 KB. A long command line can push out
the contexts or put the caller's own text in their place. `selinux-why` prints such a record
as "a record cut off" and counts it as unresolved. In `ausearch -i` output it does this for
every such record with a command line or path, since `-i` rewrites what the caller wrote. Use
`ausearch --raw` output to read the records as they were logged.

### Other input

`selinux-why FILE` reads `ausearch` output or `audit.log` lines, and `-` reads stdin. `--json`
prints every denial and file on its own as JSON.

### Hidden denials and workarounds

Denials hidden by the policy's `dontaudit` rules are not logged at all.
`security.selinux.policy.disableDontaudit = true` shows them. The enforcing tests switch
to such a policy and check that it logs only denials reviewed as harmless.

**A lasting workaround:** make the refused domain permissive
(`security.selinux.permissiveDomains = [ "httpd_t" ];`), or the whole system
(`security.selinux.mode = "permissive"`). Everything keeps working, and every denial is
still logged. Please report it with the
[denial report](https://github.com/WitteShadovv/nixos-selinux/issues/new?template=denial.yml)
template and the output of `sudo selinux-why --report`. It has the versions, the mode,
the relabel state and the denials, and leaves out your paths and names unless you add
`--include-paths`.

## Fedora's commands and their options here

`/etc/selinux` is part of the system generation and read-only. The tools that change the
installed policy do not work. Declare under `security.selinux` what they would record:

| On Fedora | Here |
|---|---|
| `setsebool -P httpd_can_network_connect 1` | `booleans.httpd_can_network_connect = true;` |
| `semanage login -a -s staff_u alice` | `logins.alice = "staff_u";` |
| `semanage port -a -t ssh_port_t -p tcp 2222` | `ports = [ { port = 2222; type = "ssh_port_t"; } ];` |
| `semanage permissive -a httpd_t` | `permissiveDomains = [ "httpd_t" ];` |
| `semanage fcontext -a -e /var/www /srv/www` | `pathAliases."/srv/www" = "/var/www";` |
| `semanage fcontext -a -t <type> '<path>'` | `policy.extraFileContexts` (`<path> gen_context(system_u:object_r:<type>,s0)`) |
| `semodule -i local.pp` | `policy.extraModules = [ ./local.pp ];`, or the rules in `policy.extraRules` |
| `dnf install mysql-selinux` (a policy module in source form) | `policy.packageModules.foo = ./dir;` (`./dir/foo.te`, and `foo.if`, `foo.fc` if it has them) |
| `semodule -DB` | `policy.disableDontaudit = true;` |
| `fixfiles onboot` | `touch /var/lib/selinux/autorelabel` (also on a tmpfs root), or `/.autorelabel` (or `autorelabel` on the kernel command line) |
| `setsebool httpd_can_network_connect 1` | the same: until the next boot, or a switch that changes the boolean's declared value or its default in the policy |

`extraRules` takes policy text as `audit2allow -r` prints it. The
[recipe](recipes.md#a-rule-of-your-own) goes from a denial to a rule and says what a rule means.

Fedora's tools for looking are installed. They read this system's policy and store:

```sh
sudo audit2why -a                          # each denial: missing rule, boolean, or constraint
sudo audit2allow -a -r                     # the rules that would allow them, for policy.extraRules
sudo audit2allow -a -M local               # ... as local.pp, for policy.extraModules
sudo audit2allow -a -R                     # ... as calls of the policy's interfaces
sudo semanage boolean -l                   # booleans, their values and descriptions
sudo semanage port -l -C                   # what security.selinux.ports declares
sudo semodule -l                           # the modules linked into the policy
sudo sepolicy booleans -b httpd_can_network_connect
sudo sepolicy manpage -d httpd_t -p /tmp   # /tmp/httpd_selinux.8, made on demand
sudo sepolicy interface -l                 # the interfaces audit2allow -R can call
```

- `semanage`'s commands that would change the store (`-a`, `-m`, `-d`, `import`,
  `module --remove`, ...) stop with a message that points to the options above.
- Where audit2why advises `setsebool -P`, set the boolean in `security.selinux.booleans`.
- Also as usual: `getsebool -a`, `seinfo --portcon 2222`, `seinfo --permissive`,
  `sestatus -v`, `restorecon -n -v <path>`.
- `restorecon` and `matchpathcon` work outside the store only. `/nix/store` is
  `<<none>>` in the file contexts. Its labels come from the label manifest each
  generation carries.
- `sudo selinux-relabel-store` applies the running generation's manifest again and checks
  every file of the system's paths.

Not available here:

- `audit2allow -R -M` (a module made of interface calls): it needs Fedora's
  `/usr/share/selinux/devel/Makefile`, which is not installed. Put what
  `audit2allow -R` prints in `policy.extraRules` instead.
- Building what `sepolgen` (`sepolicy generate`) writes, for the same reason. It also
  leaves out the library calls it would find with `nm` (binutils), which is not
  installed either.
- Fedora's prebuilt man pages for each domain (`sepolicy manpage -a`). Make one with the
  command above.
