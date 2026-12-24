# When something is denied

If anything says `Permission denied` and the file permissions look right, run
`sudo selinux-why`. [docs/recipes.md](recipes.md) has fixes for the common cases:
reverse proxies, moved data, secrets, container volumes, backups, SSH keys, and what
to do when nobody can log in. It also says what has been tested with which setup.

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

`selinux-why` groups identical denials. For each, it prints only what it checked:

- the file's label against the one the file contexts (in the store: the label manifest)
  give it, with the `restorecon` that would fix it;
- for a file the file contexts give a generic type (`default_t`, `var_t`, ...), as data
  moved to `/data/pg` or `/srv/site` has: up to 3 `pathAliases` lines that label its
  directory like a path whose type the domain may use, e.g.
  `security.selinux.pathAliases."/data/pg" = "/var/lib/pgsql";`;
- for a service on a port no service has (nginx on 8888): a ready `ports` line with a
  port type the domain may bind, e.g. `{ port = 8888; type = "http_port_t"; }`;
- the booleans that would allow exactly that access, with their values now, the narrowest
  first. A boolean whose rule is for a group of domains (`nis_enabled` lets every
  name-lookup daemon bind any unreserved port) or for a group of types
  (`httpd_can_network_connect` lets the web server connect to every port, where
  `httpd_can_network_relay` names the proxy and cache ports) is marked broad, with what
  else it allows;
- otherwise, that no label or boolean allows it;
- last, the stopgap for that domain alone: `security.selinux.permissiveDomains`.

Denials reviewed as harmless (`tools/known-denials.txt`) are marked "known and harmless"
and come first, in two lines each.
Each other denial ends with a next step, and a last line counts them by fix. Reading this boot's
log, a header first shows the mode, a pending or failed relabel, and booleans set at run
time, with the Nix line that keeps each. `selinux-audit` prints one line when all is fine.
When SELinux runs permissive, or `permissiveDomains` names domains, a line after it says
so: there denials are logged, not refused. Permissive while the configuration says
enforcing (`setenforce 0`) makes it exit 1.

It also prints the SELinux errors that are not denials (`SELINUX_ERR`,
`USER_SELINUX_ERR`), as they were logged. The policy refused a context or a transition:
an invalid context, a `logins` entry with a role its SELinux user may not have, a bad
`SELinuxContext=`, or a refused bounded transition. A login or a service then fails with
no denial in the log. Without `sudo` it cannot read the audit log: it says so, whether
your login is confined, and exits with an error.

A denial that systemd or D-Bus logs has room for about 1 KB. A long command line can
fill it and push out the contexts, or put the caller's own text in their place. Such a
record is printed as logged, as "a record cut off", and counted as unresolved. In
`ausearch -i` output, such a record with a command line or path is always shown that
way, since `-i` rewrites what the caller wrote. Give it `ausearch --raw` output to read
the records as they were logged.

It reads `ausearch` output or `audit.log` lines too (`selinux-why FILE`, or `-` for
stdin); `--json` prints the same as JSON. It makes no guesses: what it cannot check, it
says it could not check.

Denials hidden by the policy's `dontaudit` rules are not logged at all.
`security.selinux.policy.disableDontaudit = true` shows them. The enforcing tests switch
to such a policy and check that it logs only denials reviewed as harmless (log §48).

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

`extraRules` takes policy text as `audit2allow` prints it. Keep it to what you
understand.

Fedora's tools for looking are installed. They read this system's policy and store:

```sh
sudo audit2why -a                          # each denial: missing rule, boolean, or constraint
sudo audit2allow -a                        # the rules that would allow them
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
  `<<none>>` in the file contexts: its labels come from the label manifest each
  generation carries.
- `sudo selinux-relabel-store` applies the running generation's manifest again. With two
  tiers, `sudo selinux-relabel-store /run/current-system --deep` also checks every entry
  of the system's paths, not only their top-level label.

Not available here:

- `audit2allow -R -M` (a module made of interface calls): it needs Fedora's
  `/usr/share/selinux/devel/Makefile`, which is not installed. Put what
  `audit2allow -R` prints in `policy.extraRules` instead.
- Building what `sepolgen` (`sepolicy generate`) writes, for the same reason. It also
  leaves out the library calls it would find with `nm` (binutils), which is not
  installed either.
- Fedora's prebuilt man pages for each domain (`sepolicy manpage -a`). Make one with the
  command above.
