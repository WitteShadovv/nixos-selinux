# Port labels and permissive domains go where semanage puts them
# (ports.local, a permissive_<type> module), and the policy has them:
# a port label of its own ahead of the policy's for the same port.
# Fedora's per-package modules are linked, but one set to null.
# A `%group` login mapping builds, and labels its members' homes.
{
  lib,
  pkgs,
  system,
  minimal,
  ownRule,
}:
let
  policy =
    ((minimal system).extendModules {
      modules = [
        {
          # dave by `extraGroups`, erin by `members`, frank by his
          # primary group; gina has no uid and hank no mapped group (no
          # entries of their own)
          users.users = {
            dave = {
              isNormalUser = true;
              uid = 1003;
              extraGroups = [ "wheel" ];
            };
            erin = {
              isNormalUser = true;
              uid = 1004;
            };
            frank = {
              isNormalUser = true;
              uid = 1005;
              group = "admins";
            };
            gina = {
              isNormalUser = true;
              extraGroups = [ "admins" ];
            };
            # in no mapped group
            hank = {
              isNormalUser = true;
              uid = 1006;
            };
          };
          users.groups.admins = {
            gid = 2000;
            members = [ "erin" ];
          };
          security.selinux.logins = {
            "%wheel" = "staff_u";
            "%admins" = "user_u";
          };
        }
        {
          security.selinux.ports = [
            {
              port = 2222;
              type = "ssh_port_t";
            }
            {
              port = 8080;
              type = "http_port_t";
            }
            {
              port = "60000-60010";
              protocol = "udp";
              type = "ntp_port_t";
            }
          ];
          # virtqemud_t: Fedora's policy makes it permissive already
          security.selinux.permissiveDomains = [
            "httpd_t"
            "virtqemud_t"
          ];
        }
        # units whose directories are in /var/lib/private and the like
        {
          systemd.services = {
            a.serviceConfig = {
              DynamicUser = "on";
              StateDirectory = [ "z:y.d b/c/" ];
              LogsDirectory = "icecast %i";
            };
            b.serviceConfig = {
              DynamicUser = true;
              StateDirectory = "z";
              CacheDirectory = "m";
            };
            # (not one of them)
            c.serviceConfig.StateDirectory = "c";
          };
        }
        # a build-dir of its own (nixBuildDomain labels it)
        { nix.settings.build-dir = "/var/tmp/nix-builds"; }
        # Fedora's per-package modules, one left out
        { security.selinux.policy.packageModules.cockpit = null; }
        # an alias below a directory that is looked up as one in /etc
        {
          environment.etc.cups.source = "/var/lib/cups";
          security.selinux.pathAliases."/var/lib/cups/www" = "/var/www";
        }
        # bind mounts: persisted directories, standard ones shown a
        # second time, homes at places with labels of their own; and
        # disks mounted twice
        {
          users.users.oscar.isNormalUser = true;
          users.users.peggy = {
            isNormalUser = true;
            home = "/data/home/peggy";
          };
          fileSystems =
            let
              bind = options: device: {
                inherit device options;
                fsType = "none";
              };
              disk = fsType: options: {
                device = "/dev/disk/by-label/${fsType}";
                inherit fsType options;
              };
            in
            lib.mapAttrs (_: bind [ "bind" ]) {
              "/var/lib/later" = "/persist/var/lib/later";
              "/var/lib/cups" = "/persist/var/lib/cups";
              "/export/home" = "/home";
              "/export/users" = "/data/home";
              "/export/my pg" = "/var/lib/postgresql";
              "/var/ftp" = "/home/oscar";
            }
            // {
              "/var/log" = bind [ "rbind" ] "/home/log";
              "/export/mysql" = disk "ext4" [ "defaults" ];
              "/var/lib/mysql" = disk "ext4" [ "noatime" ];
              "/export/samba" = disk "btrfs" [ "subvol=/samba" ];
              "/var/lib/samba" = disk "btrfs" [ "noatime,subvol=samba" ];
              "/export/other" = disk "btrfs" [ "subvol=other" ];
              # (an image in the store: it once stopped the evaluation)
              "/export/image" = {
                device = "${pkgs.emptyDirectory}/disk.img";
                fsType = "ext4";
                options = [ "loop" ];
              };
            };
          systemd.mounts = [
            {
              what = "/root";
              where = "/srv/www";
              mountConfig.Options = "nosuid,rbind";
            }
          ];
        }
        # a .cil module whose store path starts with a digit, which
        # no module's name may
        {
          security.selinux.policy.extraModules = [
            (lib.findFirst (f: builtins.match "[0-9].*" (baseNameOf f) != null)
              (throw "no hash starts with a digit")
              (
                map (
                  n:
                  builtins.toFile "local_test.cil" ''
                    ; ${toString n}
                    (type local_test_t)
                    (roletype object_r local_test_t)
                  ''
                ) (lib.range 1 99)
              )
            )
          ];
        }
      ];
    }).config.security.selinux.policy.package;
  ownRulePolicy =
    ((minimal system).extendModules { modules = [ ownRule ]; }).config.security.selinux.policy.package;
  # A misspelled boolean, permissive domain, port type or SELinux
  # user fails the build right after the first link, one line per
  # name naming the option, with the closest name the policy has.
  # A login's SELinux user without _u fails evaluation.
  typos = (minimal system).extendModules {
    modules = [
      {
        users.users.alice = {
          isNormalUser = true;
          uid = 1000;
        };
        security.selinux = {
          booleans.httpd_can_network_conect = true;
          # a misspelled domain, a file's type, an older name
          permissiveDomains = [
            "httpd"
            "var_lib_t"
          ];
          ports = [
            {
              port = 2222;
              type = "ssh_port";
            }
            # a domain
            {
              port = 8123;
              type = "httpd_t";
            }
            # an alias of container_port_t
            {
              port = 2375;
              type = "docker_port_t";
            }
          ];
          logins.alice = "staf_u";
        };
      }
    ];
  };
  failed = pkgs.testers.testBuildFailure typos.config.security.selinux.policy.package;
  refused =
    policy:
    pkgs.testers.testBuildFailure
      ((minimal system).extendModules {
        modules = [ { security.selinux = { inherit policy; }; } ];
      }).config.security.selinux.policy.package;
  # A module of the user's named like one of Fedora's would take
  # its place (audit2allow -M postgresql: no postgresql_t) ...
  clash = file: refused { extraModules = [ (builtins.toFile file "") ]; };
  # ... a .pp too, whose name is inside, whatever the file is called
  clashInside = refused {
    extraModules = [
      (pkgs.runCommand "mine.pp"
        {
          nativeBuildInputs = [
            pkgs.checkpolicy
            pkgs.semodule-utils
          ];
        }
        ''
          printf 'module gpg 1.0;\nrequire { type bin_t; }\ntype mine_t;\n' > gpg.te
          checkmodule -M -m -o gpg.mod gpg.te
          semodule_package -o $out -m gpg.mod
        ''
      )
    ];
  };
  # a module that does not link says why, with its line
  broken = refused {
    extraModules = [
      "${pkgs.writeTextDir "broken.cil" "(allow nosuch_t bin_t (file (read)))\n"}/broken.cil"
    ];
  };
  staff = (minimal system).extendModules {
    modules = [ { security.selinux.logins.alice = "staff"; } ];
  };
  python = pkgs.python3.withPackages (ps: [ (ps.toPythonModule pkgs.setools) ]);
  portType = pkgs.writeText "port-type.py" ''
    import sys

    import setools

    proto, port = sys.argv[2], int(sys.argv[3])
    for pc in setools.SELinuxPolicy(sys.argv[1]).portcons():
        if str(pc.protocol) == proto and pc.ports.low <= port <= pc.ports.high:
            print(pc.context.type_)
            break
  '';
in
assert !(builtins.tryEval (builtins.deepSeq staff.config.security.selinux.logins true)).success;
pkgs.runCommand "selinux-policy-options" { nativeBuildInputs = [ pkgs.setools ]; } ''
  p=$(echo ${policy}/etc/selinux/targeted/policy/policy.*)
  seinfo "$p" --portcon 2222 | tee ports
  grep -q 'portcon tcp 2222 system_u:object_r:ssh_port_t:s0' ports
  seinfo "$p" --portcon 60005 | grep -q 'portcon udp 60000-60010 system_u:object_r:ntp_port_t:s0'
  # the port's type as the kernel sees it: the first entry in the
  # policy that matches (seinfo sorts them)
  kernel_type() { ${python}/bin/python3 -I ${portType} "$p" "$@"; }
  test "$(kernel_type tcp 8080)" = http_port_t
  test "$(kernel_type tcp 22)" = ssh_port_t
  test "$(kernel_type tcp 2222)" = ssh_port_t
  seinfo "$p" --permissive | tee permissive
  grep -qw httpd_t permissive
  # Fedora's own permissive domains are still there
  test "$(grep -c '_t$' permissive)" -gt 1
  # the per-package modules are in, but the one left out
  seinfo "$p" -t > types
  grep -qx '   mysqld_t' types
  grep -qx '   fail2ban_t' types
  if grep -qx '   cockpit_ws_t' types; then exit 1; fi
  # the build-dir set above, labelled as new store paths are (two tiers)
  # the group mappings, and their members' homes and /run/user
  fc=${policy}/etc/selinux/targeted/contexts/files
  seusers=${policy}/etc/selinux/targeted/seusers
  cat $seusers
  grep -qx '%wheel:staff_u:s0' $seusers
  grep -qx '%admins:user_u:s0' $seusers
  grep -E '^/home/dave\s+-d\s+staff_u:object_r:user_home_dir_t:s0$' $fc/file_contexts.homedirs
  grep -E '^/run/user/1003\s+-d\s+staff_u:object_r:user_tmp_t:s0$' $fc/file_contexts.homedirs
  grep -E '^/home/erin\s+-d\s+user_u:object_r:user_home_dir_t:s0$' $fc/file_contexts.homedirs
  grep -E '^/home/frank\s+-d\s+user_u:object_r:user_home_dir_t:s0$' $fc/file_contexts.homedirs
  grep -E '^/run/user/1004\s+-d\s+user_u:object_r:user_tmp_t:s0$' $fc/file_contexts.homedirs
  grep -E '^/run/user/1005\s+-d\s+user_u:object_r:user_tmp_t:s0$' $fc/file_contexts.homedirs
  if grep -qE 'gina|hank|/run/user/1006' $fc/file_contexts.homedirs; then exit 1; fi
  # everyone else's home keeps the generic entry
  grep -E '^/home/\[\^/\]\+/\.\+\s+unconfined_u:object_r:user_home_t:s0$' $fc/file_contexts.homedirs
  # run0 has PID 1 start a command directly in the domain of the login:
  # that domain needs the program as an entrypoint, PID 1 executes it
  for t in journalctl_exec_t nix_daemon_exec_t setfiles_exec_t ssh_exec_t dmidecode_exec_t; do
    sesearch "$p" -A -s init_t -t $t -c file -p execute | grep -q . || { echo "PID 1 may not execute $t for run0" >&2; exit 1; }
    for d in unconfined_t sysadm_t staff_t user_t; do
      sesearch "$p" -A -s $d -t $t -c file -p entrypoint | grep -q . || { echo "run0 may not start $t in $d" >&2; exit 1; }
    done
  done
  # A build may change code in memory (execmod, wrapBuddy) in new
  # store paths (nix_store_t), not in the system's (two tiers).
  sesearch "$p" -A -s nix_build_t -t nix_store_t -c file -p execmod | tee execmod
  grep -q 'allow nix_build_t nix_store_t:file' execmod
  for t in bin_t lib_t usr_t; do
    test -z "$(sesearch "$p" -A -s nix_build_t -t $t -c file -p execmod)"
  done
  grep -E '^/var/tmp/nix-builds\(/\.\*\)\?\ssystem_u:object_r:nix_store_t:s0$' ${policy}/etc/selinux/targeted/contexts/files/file_contexts
  # What a unit's user owns, sockets in /var and links to
  # /run/private: systemd may change or make them (the module's rules).
  allowed() { sesearch "$p" -A -s init_t -t "$1" -c "$2" -p "$3" | grep -q . || { echo "init_t may not $3 $1:$2" >&2; exit 1; }; }
  for t in dnsmasq_lease_t mysqld_db_t named_cache_t prosody_var_lib_t; do allowed $t file setattr; done
  for t in container_var_lib_t var_lib_t; do allowed $t sock_file create; done
  allowed var_run_t lnk_file create
  for c in lnk_file sock_file fifo_file; do allowed prosody_var_lib_t $c setattr; done
  allowed auditd_log_t file setattr
  # a build's links, FIFOs and sockets in /dev/shm
  for c in lnk_file sock_file fifo_file; do
    sesearch "$p" -A -s nix_build_t -t tmpfs_t -c $c -p create | grep -q .
  done
  sesearch "$p" -A -s nix_build_t -t nix_store_t -c fifo_file -p watch | grep -q .
  # but not what only a security type is for
  for t in shadow_t semanage_store_t; do
    test -z "$(sesearch "$p" -A -s init_t -t $t -c file -p setattr)"
  done
  # What Fedora labels in the directories of DynamicUser= units has the
  # same label under the name it is looked up as here (privateDirs).
  sed -n 's/^\(\/var\/[a-z]*\/private\/[^[:space:]]*\)[[:space:]].*\(system_u:.*\)$/\1 \2/p' $fc/file_contexts > private
  cat private
  test -s private
  while read -r re ctx; do
    path=$(sed 's/(\/\.\*)?$/\/x/' <<< "$re")
    got=$(${lib.getBin pkgs.libselinux}/bin/matchpathcon -n -f $fc/file_contexts "$path")
    [ "$got" = "$ctx" ] || { echo "$path: $got, Fedora has $ctx" >&2; exit 1; }
  done < private
  # The links to these directories: in one order, whatever the units
  # are called, and with types that systemd may read.
  grep -P '^/var/.*\t-l\t' $fc/file_contexts.local > links
  diff links - <<'EOF'
  /var/lib/systemd/journal-upload	-l	system_u:object_r:init_var_lib_t:s0
  /var/cache/m	-l	system_u:object_r:var_t:s0
  /var/lib/b/c	-l	system_u:object_r:var_lib_t:s0
  /var/lib/y\.d	-l	system_u:object_r:var_lib_t:s0
  /var/lib/z	-l	system_u:object_r:var_lib_t:s0
  /var/log/icecast	-l	system_u:object_r:var_log_t:s0
  EOF
  for t in $(sed -n 's/.*object_r:\(.*\):s0$/\1/p' links | sort -u); do
    sesearch "$p" -A -s init_t -t $t -c lnk_file -p read | grep -q . || { echo "init_t may not read a link of $t" >&2; exit 1; }
  done
  ${lib.getBin pkgs.libselinux}/bin/matchpathcon -n -m lnk_file -f $fc/file_contexts \
    /var/lib/systemd/journal-upload | grep -F :init_var_lib_t:
  # What confined logins may do on a desktop: ask for an admin's
  # password (the greeter too, a guest may not), use games' devices ...
  # (sesearch prints that it does not know a type where the rules go)
  may() {
    rules=$(sesearch "$p" -A -s "$1" -t "$2" -c "$3" -p "$4") || { echo "$rules" >&2; exit 1; }
    test -n "$rules" || { echo "$1 may not $4 $2:$3" >&2; return 1; }
  }
  for d in staff_t sysadm_t xdm_t; do
    may $d policykit_auth_t unix_stream_socket connectto
  done
  # ... and from no domain of a user_u or guest login
  prompts=$(sesearch "$p" -A -t policykit_auth_t -c unix_stream_socket -p connectto)
  if grep -E '^allow (user|x?guest)_' <<<"$prompts"; then exit 1; fi
  for d in user_t user_wine_t user_dbusd_t guest_t xguest_t; do
    if may $d policykit_auth_t unix_stream_socket connectto; then exit 1; fi
  done
  for d in user_t staff_t; do
    # (sandboxes of flatnix and buildFHSEnv)
    may $d null_device_t chr_file mounton
    may $d nix_store_t dir mounton
    may $d config_home_t sock_file mounton
    # (Wine from nixpkgs has a domain of its own)
    for g in $d ''${d%_t}_wine_t; do
      for t in nixos_ntsync_device_t mouse_device_t dma_device_t; do
        may $g $t chr_file ioctl
      done
      may $g userfaultfd_t anon_inode create
      if may $g nixos_ntsync_device_t chr_file write; then exit 1; fi
    done
    # ... and what they may not
    for no in 'sysctl_kernel_t file write' 'sysfs_t file write' \
      'proc_kcore_t file read' "$d capability net_admin" \
      'device_t dir relabelto' 'device_t file create' \
      'var_run_t sock_file write' 'nix_store_t file mounton' \
      'shadow_t file mounton' 'zero_device_t chr_file mounton' \
      'unconfined_service_t unix_stream_socket connectto'; do
      if may $d $no; then exit 1; fi
    done
  done
  # ... unless the user has a rule for it (docs/recipes.md)
  own=$(echo ${ownRulePolicy}/etc/selinux/targeted/policy/policy.*)
  for rule in 'var_run_t -c sock_file -p write' \
    'unconfined_service_t -c unix_stream_socket -p connectto'; do
    sesearch "$own" -A -s staff_t -t $rule | grep .
    test -z "$(sesearch "$own" -A -s user_t -t $rule)"
  done
  # run0 from a staff_u login, and no more of the system than that
  may staff_t init_t system start
  for no in halt reboot enable disable stop; do
    if may staff_t init_t system $no; then exit 1; fi
  done
  if may user_t init_t system start; then exit 1; fi
  # credentials in user units with a sandbox
  may staff_t init_var_run_t dir create
  if may staff_t init_var_run_t dir add_name; then exit 1; fi
  # systemd-coredumpd makes its socket and reads a crash's limits
  may systemd_coredump_t systemd_coredump_var_run_t dir add_name
  may systemd_coredump_t user_t process getrlimit
  # a sandbox inside a build's
  may nix_build_t proc_t dir mounton
  may nix_build_t tmpfs_t file mounton
  may nix_build_t devpts_t filesystem mount
  log=${failed}/testBuildFailure.log
  grep -F 'security.selinux.' $log
  grep -qF 'security.selinux.booleans.httpd_can_network_conect: the policy has no boolean httpd_can_network_conect (did you mean httpd_can_network_connect' $log
  grep -qF 'security.selinux.permissiveDomains: the policy has no domain httpd (did you mean httpd_t' $log
  grep -qF 'security.selinux.permissiveDomains: var_lib_t is not a domain' $log
  grep -qF 'security.selinux.ports (port 2222): the policy has no port type ssh_port (did you mean ssh_port_t' $log
  grep -qF 'security.selinux.ports (port 8123): httpd_t is not a port type' $log
  grep -qF 'security.selinux.ports (port 2375): docker_port_t is now called container_port_t' $log
  grep -qF 'security.selinux.logins.alice: the policy has no user staf_u (did you mean staff_u' $log
  grep -F 'there is a module postgresql already' ${clash "postgresql.pp"}/testBuildFailure.log
  # (from a package of its own)
  grep -F 'there is a module mysql already' ${clash "mysql.cil"}/testBuildFailure.log
  grep -F 'a module has the name of another one inside' ${clashInside}/testBuildFailure.log
  # a name no module may have
  grep -F "a module's name starts with a letter" ${clash "00-local.cil"}/testBuildFailure.log
  grep -F 'broken: (allow nosuch_t bin_t (file (read)))' ${broken}/testBuildFailure.log
  # the module with a digit first is in
  seinfo "$p" -t local_test_t | grep -q local_test_t
  # libselinux takes the last line that matches: what is below
  # another one comes after it
  grep -E '^/var/lib/cups(/www)? ' $fc/file_contexts.subs > subs
  diff subs - <<'EOF'
  /var/lib/cups /etc/cups
  /var/lib/cups/www /var/www
  EOF
  # the labels of a bind mount are those of a home, or of the path the
  # policy knows, or of an alias of that one
  grep -E '^/(data|export|home|persist|root|srv|var/(ftp|log|lib/(mysql|samba)))' \
    $fc/file_contexts.subs > subs
  diff subs - <<'EOF'
  /export/home /home
  /export/home/log /var/log
  /export/home/log/private /var/log
  /export/mysql /var/lib/mysql
  /export/samba /var/lib/samba
  /export/users /data/home
  /home/log /var/log
  /home/log/private /var/log
  /persist/var/lib/cups /etc/cups
  /persist/var/lib/cups/www /var/www
  /persist/var/lib/later /var/lib/later
  /srv/www /root
  /var/ftp /home/oscar
  /var/log/private /var/log
  EOF
  grep -xF '["/export/my pg"]' ${policy}/relabel-not-at
  ${lib.getBin pkgs.libselinux}/bin/matchpathcon -f $fc/file_contexts \
    {/home/oscar,/export/home/oscar,/var/ftp}/.ssh/id > keys
  [ "$(grep -c :ssh_home_t: keys)" = 3 ]
  # the accessibility bus is a plain program, so that a session bus
  # starts it in the login's domain
  ${lib.getBin pkgs.libselinux}/bin/matchpathcon -f $fc/file_contexts \
    /usr/libexec/{at-spi-bus-launcher,at-spi2-registryd} > a11y
  [ "$(grep -c :bin_t: a11y)" = 2 ]
  # the version that the oldest kernels in nixpkgs load (6.12 and
  # 6.6 know none newer)
  [ "''${p##*.}" = 33 ]
  touch $out
''
