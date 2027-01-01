# Labels the module gives state that Fedora's policy does not know:
# Nix's database, NixOS' ACME directory, the secrets of sops-nix and
# agenix (their own modules). Who may write or read them is checked
# against the linked policy, and when the last two apply at all.
{
  lib,
  pkgs,
  system,
  minimal,
  tests,
}:
let
  sops = {
    imports = [ tests.sopsModule ];
    sops =
      let
        # not the real one: its Go program would be compiled
        package = pkgs.writeShellScriptBin "sops-install-secrets" "exit 0";
      in
      {
        inherit package;
        validationPackage = package;
        validateSopsFiles = false;
        defaultSopsFile = "/nonexistent";
      };
  };
  age.imports = [ tests.agenixModule ];
  sopsSecret = {
    imports = [ sops ];
    sops.secrets.tls-key = { };
  };
  ageSecret = {
    imports = [ age ];
    age.identityPaths = [ "/nonexistent" ];
    age.secrets.password.file = "/nonexistent";
  };
  selinux = modules: ((minimal system).extendModules { inherit modules; }).config.security.selinux;
  # the secret directories the module labels in a configuration
  labelled =
    modules:
    let
      fc = (selinux modules).policy.package.extraModules.nixos.fc.text;
    in
    lib.filter
      (
        dir:
        lib.hasInfix "\n${lib.escapeRegex dir}(/.*)?\tgen_context(system_u:object_r:nixos_secret_t,s0)\n" fc
      )
      [
        "/run/secrets.d"
        "/run/agenix.d"
        "/run/other.d"
      ];
  off.security.selinux.labelSecrets = false;
  acme.security.acme = {
    acceptTerms = true;
    defaults.email = "hostmaster@example.org";
    certs."example.org".webroot = "/var/lib/acme/acme-challenge";
  };
  all = (minimal system).extendModules {
    modules = [
      sopsSecret
      ageSecret
      acme
      # units install the secrets, not activation
      { services.userborn.enable = true; }
      # a label of the user's own for one secret
      {
        security.selinux.policy.extraFileContexts = ''
          /run/secrets\.d/[0-9]+/web-key	gen_context(system_u:object_r:httpd_config_t,s0)
          /var/lib/acme/own\.example(/.*)?	gen_context(system_u:object_r:httpd_config_t,s0)
          /var/log/private/own	gen_context(system_u:object_r:httpd_config_t,s0)
          /var/lib/redis-x/own(/.*)?	gen_context(system_u:object_r:httpd_config_t,s0)
          /run/redis-xy(/.*)?	gen_context(system_u:object_r:httpd_config_t,s0)
          # paths that the module has a line for itself
          /dev/ntsync  -c gen_context(system_u:object_r:dri_device_t,s0)
          /run/booted-system gen_context(system_u:object_r:usr_t,s0)
          /run/current-system -d gen_context(system_u:object_r:usr_t,s0)
        '';
        # (its directories are aliases of Redis')
        services.redis.servers.x.enable = true;
        security.selinux.fileAliases."/run/redis-x/own" = "/var/www";
      }
      { networking.wg-quick.interfaces.wg0.configFile = "/etc/wg0.conf"; }
      # a dnsmasq that answers this machine's queries
      {
        networking.networkmanager.enable = true;
        services.dnsmasq.enable = true;
      }
    ];
  };
  files = c: "${c.policy.package}/etc/selinux/targeted/contexts/files/file_contexts";
  python = pkgs.python3.withPackages (ps: [ (ps.toPythonModule pkgs.setools) ]);
  access = pkgs.writeText "access.py" ''
    # the domains that have all of PERM... on TYPE:CLASS, one per
    # line, with the booleans it takes ("rsync_t rsync_full_access").
    # Left out: those that have every file type, the permissive ones.
    import sys

    import setools

    policy = setools.SELinuxPolicy(sys.argv[1])
    ftype, tclass, *perms = sys.argv[2:]
    names = {ftype, *map(str, policy.lookup_type(ftype).attributes())}
    # permission -> domain -> the conditions of its rules ("": always)
    when = {perm: {} for perm in perms}
    for r in policy.terules():
        if (
            r.ruletype != setools.TERuletype.allow
            or str(r.tclass) != tclass
            or str(r.target) not in names
        ):
            continue
        try:
            condition = str(r.conditional)
        except setools.exception.RuleNotConditional:
            condition = ""
        for perm in r.perms & set(perms):
            for source in r.source.expand():
                when[perm].setdefault(source, set()).add(condition)
    found = set.intersection(*map(set, when.values()))
    found &= set(policy.lookup_typeattr("domain").expand())
    found -= set(policy.lookup_typeattr("files_unconfined_type").expand())
    for t in sorted(found, key=str):
        if not t.ispermissive:
            needs = [when[perm][t] for perm in perms if "" not in when[perm][t]]
            # (one that is enough for all of them, if there is)
            enough = set.intersection(*needs) if needs else set()
            print(t, *sorted(enough or set().union(*needs)))
  '';
in
# Nix's database belongs to the daemon's user
assert lib.elem "d /nix/var/nix/db 0755 nixd nixg -"
  ((minimal system).extendModules {
    modules = [
      {
        nix = {
          daemonUser = "nixd";
          daemonGroup = "nixg";
        };
      }
    ];
  }).config.systemd.tmpfiles.rules;
assert labelled [ ] == [ ];
# imported, with nothing declared, or only users' password hashes
assert
  labelled [
    sops
    age
  ] == [ ];
assert
  labelled [
    sops
    { sops.secrets.hash.neededForUsers = true; }
  ] == [ ];
assert labelled [ sopsSecret ] == [ "/run/secrets.d" ];
assert labelled [ ageSecret ] == [ "/run/agenix.d" ];
# agenix' own option, and the switch that turns it off
assert
  labelled [
    ageSecret
    { age.secretsMountPoint = "/run/other.d"; }
  ] == [ "/run/other.d" ];
assert
  labelled [
    sopsSecret
    ageSecret
    off
  ] == [ ];
# an alias or a label of the user's own for the directory wins
assert lib.all
  (
    own:
    labelled [
      sopsSecret
      ageSecret
      { security.selinux = own; }
    ] == [ "/run/secrets.d" ]
  )
  [
    { fileAliases."/run/agenix.d" = "/etc/ssh"; }
    { pathAliases."/run/agenix.d/" = "/etc/ssh"; }
    { policy.extraFileContexts = "/run/agenix.d(/.*)? gen_context(system_u:object_r:etc_t,s0)"; }
    { policy.extraFileContexts = "/run/agenix\\.d(/.*)?	gen_context(system_u:object_r:etc_t,s0)"; }
  ];
# the alias of the old recipe gets a warning, others do not
assert
  let
    warned =
      aliases:
      lib.any (lib.hasInfix "Remove this line")
        ((minimal system).extendModules {
          modules = [
            ageSecret
            { security.selinux = aliases; }
          ];
        }).config.warnings;
  in
  warned { fileAliases."/run/agenix.d" = "/etc/pki/tls/private"; }
  && warned { pathAliases."/run/agenix.d/" = "/etc/pki/tls/private/"; }
  && !warned {
    fileAliases."/run/agenix.d" = "/etc/ssh";
    pathAliases."/var/lib/secrets" = "/etc/pki/tls/private";
  };
# a line for something in a directory of the module's aliases gets a
# warning, one for the directory too does not
assert
  let
    type = "gen_context(system_u:object_r:httpd_config_t,s0)";
    warned =
      lines:
      lib.filter (lib.hasInfix "a line for something in ")
        ((minimal system).extendModules {
          modules = [
            {
              services.redis.servers.x.enable = true;
              security.selinux.policy.extraFileContexts = lines;
            }
          ];
        }).config.warnings;
  in
  lib.all (lib.hasInfix " in /var/lib/redis-x. ") (warned "/var/lib/redis-x/own ${type}")
  && lib.length (warned "/var/lib/redis-x/own ${type}") == 1
  && warned "/var/lib/redis-x(/.*)? ${type}\n/var/lib/redis-x/own ${type}" == [ ]
  && warned "/var/lib/redis-xy/own ${type}" == [ ];
# a list of the user's own replaces who may read them
assert lib.hasInfix "allow { init_t postgresql_t } nixos_secret_t:file "
  (selinux [
    { security.selinux.secretReaders = [ "postgresql_t" ]; }
  ]).policy.package.extraModules.nixos.te.text;
# dbus-daemon starts services itself, dbus-broker (the default) does not
assert
  let
    closed =
      modules:
      lib.any (lib.hasSuffix "/nixos_system_bus.cil") (selinux modules).policy.package.extraLinkModules;
  in
  closed [ ] && !closed [ { services.dbus.implementation = "dbus"; } ];
pkgs.runCommand "selinux-state-labels" { nativeBuildInputs = [ pkgs.libselinux.bin ]; } ''
  set -eu
  is() { # file contexts, path, type
    # (32768: a regular file. Without it Fedora's rule for symlinks
    # in /etc would match too.)
    t=$(selabel_lookup -b file -f "$1" -t 32768 -k "$2" | sed -n 's/^Default context: *//p' | cut -d: -f3)
    [ "$t" = "$3" ] || { echo "$2: $t, not $3" >&2; exit 1; }
  }
  fc=${files all.config.security.selinux}
  for f in db db/db.sqlite db/db.sqlite-wal; do is $fc /nix/var/nix/$f nix_db_t; done
  is $fc /nix/var/nix/dbx var_lib_t
  is $fc /nix/var/nix/gc.lock var_lib_t
  for f in "" /example.org/fullchain.pem /example.org/cert.pem \
    /acme-challenge/.well-known/acme-challenge/token; do
    is $fc /var/lib/acme$f cert_t
  done
  for f in key full; do
    is $fc /var/lib/acme/example.org/$f.pem nixos_acme_key_t
    # (a line of the user's own for one certificate)
    is $fc /var/lib/acme/own.example/$f.pem httpd_config_t
  done
  for f in .lego/accounts/x/y.key .lego/example.org/x/example.org.key .minica/key.pem; do
    is $fc /var/lib/acme/$f certmonger_var_lib_t
  done
  # (the last one also matches Fedora's rules for *cron* and *pid in /run)
  for f in /run/secrets.d /run/secrets.d/1/tls-key /run/agenix.d/1/password \
    /run/secrets.d/1/borg-cron.pid; do
    is $fc $f nixos_secret_t
  done
  is $fc /run/secrets.d/1/web-key httpd_config_t
  is $fc /run/secrets-for-users.d/1/hash var_run_t
  for f in wg0 wg0/wg0.conf my-cron/my-cron.conf; do
    is $fc /run/wg-quick-$f nixos_wireguard_conf_t
  done
  # openresolv writes a list of servers and a configuration file for dnsmasq
  is $fc /etc/dnsmasq-resolv.conf net_conf_t
  is $fc /etc/dnsmasq-conf.conf dnsmasq_etc_t
  # an alias of the module's hides no line of the user's
  is $fc /var/log/private/own httpd_config_t
  is $fc /var/lib/redis-x/own/file httpd_config_t
  is $fc /run/redis-xy/file httpd_config_t
  is $fc /run/redis-x/file redis_var_run_t
  is $fc /run/redis-x/own/file httpd_sys_content_t
  is $fc /var/lib/private/redis/file redis_var_lib_t
  # a line of the user's for the same files replaces the module's. (Two would
  # end the policy's build with a message that names neither)
  line() { grep "^$1[[:space:]]" $fc | tr -s '[:blank:]' ' '; }
  test "$(line /dev/ntsync)" = "/dev/ntsync -c system_u:object_r:dri_device_t:s0"
  test "$(line /run/booted-system)" = "/run/booted-system system_u:object_r:usr_t:s0"
  # (one for directories and one for links are for different files)
  test "$(line /run/current-system | wc -l)" = 2
  # none of it without ACME and secrets
  fc=${files (minimal system).config.security.selinux}
  is $fc /var/lib/acme/example.org/key.pem var_lib_t
  is $fc /run/secrets.d/1/tls-key var_run_t

  # systemd relabels /run at boot; the rest is tmpfiles', also
  # right after the units that install the secrets
  for d in /run/secrets.d /run/agenix.d; do
    grep -qxF "Z $d - - - -" ${
      lib.removeSuffix "/*" all.config.environment.etc."tmpfiles.d".source
    }/00-nixos.conf
  done
  for u in sops-install-secrets agenix-install-secrets; do
    test -e ${all.config.environment.etc."systemd/system".source}/$u.service
    grep -F -- '--create --prefix=/run/secrets.d --prefix=/run/agenix.d' \
      ${all.config.environment.etc."systemd/system".source}/$u.service.d/selinux-secrets.conf
  done

  p=$(echo ${all.config.security.selinux.policy.package}/etc/selinux/targeted/policy/policy.*)
  who() { ${python}/bin/python3 -I ${access} "$p" "$@"; }
  # Nix's database is written by no confined domain but those that may
  # write every file except passwords: the kernel's own threads,
  # tmpfiles, and rsync with a boolean that is off by default
  for a in "dir add_name" "dir remove_name" "file open write" "file open append" "file unlink"; do
    who nix_db_t $a > writers
    printf '%s\n' kernel_t 'rsync_t rsync_full_access' systemd_tmpfiles_t | diff - writers
  done
  # systemd may mount it in a unit's sandbox (ReadWritePaths=)
  for c in dir file; do
    who nix_db_t $c mounton > mounters
    grep -qx init_t mounters
  done
  # and confined logins cannot read it
  who nix_db_t file open read > readers
  cat readers
  if grep -E '^(user|staff|guest|xguest)_t' readers; then exit 1; fi
  # A tunnel's configuration, with its private key: WireGuard's, and open
  # to no other domain than Nix's database is
  who nixos_wireguard_conf_t file open read > tunnel
  { cat readers; echo wireguard_t; } | sort | diff - tunnel
  for a in "file open write" "file open append" "file rename"; do
    who nixos_wireguard_conf_t $a > writers
    printf '%s\n' kernel_t 'rsync_t rsync_full_access' systemd_tmpfiles_t wireguard_t | diff - writers
  done
  # dnsmasq's configuration: written by those who run openresolv, besides
  # the domains that may write all of /etc and Fedora's rule for Cobbler
  for a in write append create rename unlink setattr; do
    who etc_t file $a > etc
    who dnsmasq_etc_t file $a | LC_ALL=C comm -23 - etc > $a-only
  done
  printf '%s\n' NetworkManager_t cobblerd_t wireguard_t | diff - write-only
  echo cobblerd_t | diff - append-only
  if grep -E '^(NetworkManager|wireguard)_t' {create,rename,unlink,setattr}-only; then exit 1; fi
  who dnsmasq_etc_t file open read > readers-dnsmasq
  for d in dnsmasq_t NetworkManager_t wireguard_t; do grep -qx $d readers-dnsmasq; done
  # unless they may use Nix: then they read it, and nobody writes more
  (
    p=$(echo ${
      (selinux [ { security.selinux.nixForConfinedLogins = true; } ]).policy.package
    }/etc/selinux/targeted/policy/policy.*)
    who nix_db_t file getattr ioctl lock map open read > nix-readers
    for d in user_t staff_t; do grep -qx $d nix-readers; done
    if grep -E '^x?guest_t' nix-readers; then exit 1; fi
    who nix_db_t dir open read search > nix-readers
    for d in user_t staff_t; do grep -qx $d nix-readers; done
    for a in "dir add_name" "dir remove_name" "file open write" "file append" "file create" \
      "file setattr" "file unlink"; do
      who nix_db_t $a > nix-writers
      if grep -E '^(user|staff|guest|xguest)_t' nix-writers; then exit 1; fi
    done
  )
  # the certificates, and what only the ACME client uses
  who cert_t file open read > cert
  who certmonger_var_lib_t file open read > account
  echo "cert_t: $(wc -l < cert) confined domains may read it, certmonger_var_lib_t: $(wc -l < account)"
  for d in httpd_t postfix_smtpd_t postgresql_t mysqld_t redis_t; do
    grep -qx $d cert
    if grep -q "^$d\b" account; then echo "$d may read the ACME account key" >&2; exit 1; fi
  done
  # and systemd creates the client's directories and hands them over
  for a in "cert_t dir add_name" "cert_t file setattr" "cert_t lnk_file setattr" \
    "nixos_acme_key_t file setattr" "nixos_acme_key_t file mounton" \
    "certmonger_var_lib_t dir add_name" "certmonger_var_lib_t file setattr"; do
    who $a > able
    grep -qx init_t able
  done
  # the secrets: daemons, their helpers and systemd read them, not
  # logins, guests, containers, desktop programs or builds
  who nixos_secret_t file open read > secret
  echo "nixos_secret_t: $(wc -l < secret) confined domains may read it"
  for d in init_t httpd_t httpd_sys_script_t postgresql_t mysqld_t redis_t sshd_t postfix_smtpd_t \
    dovecot_auth_t ipsec_mgmt_t vpnc_t system_mail_t postfix_map_t; do
    grep -qx $d secret || { echo "$d may not read secrets" >&2; exit 1; }
  done
  for d in user_t staff_t guest_t xguest_t svirt_t svirt_tcg_t container_t nix_build_t mozilla_t \
    chrome_sandbox_t thumb_t setkey_t; do
    if grep "^$d\b" secret; then echo "$d may read secrets" >&2; exit 1; fi
  done
  for a in "dir add_name" "file open write" "file open append" "file unlink"; do
    who nixos_secret_t $a > writers
    printf '%s\n' kernel_t 'rsync_t rsync_full_access' systemd_tmpfiles_t | diff - writers
  done
  # the keys of the certificates: the same readers and writers.
  # Containers only with the boolean for certificates
  who nixos_acme_key_t file open read > key
  grep -qx 'container_t container_read_certs' key
  grep -v ' container_read_certs$' key | diff secret -
  for a in "file open write" "file open append" "file unlink"; do
    who nixos_acme_key_t $a > writers
    printf '%s\n' kernel_t 'rsync_t rsync_full_access' systemd_tmpfiles_t | diff - writers
  done
  for c in dir file; do
    who nixos_secret_t $c mounton > mounters
    grep -qx init_t mounters
  done
  # the links in /etc, to unit files and /etc/static among them: no
  # confined domain replaces one or moves a directory of them away,
  # but systemd and those that may write nearly every file
  for a in "lnk_file create" "lnk_file rename" "lnk_file unlink" "lnk_file write" \
    "dir rename" "dir reparent"; do
    who etc_t $a > writers
    printf '%s\n' init_t kernel_t 'rsync_t rsync_full_access' systemd_tmpfiles_t | diff - writers
  done
  # unit files: two programs that nixpkgs does not have
  who systemd_unit_file_t file open write > writers
  grep -qx init_t writers
  for d in certmonger_t pegasus_openlmi_admin_t; do
    if grep "^$d\b" writers; then echo "$d may write unit files" >&2; exit 1; fi
  done
  # the system bus enters no other domain (dbus-broker)
  for t in unconfined_service_t initrc_t semanage_t NetworkManager_t; do
    who $t process transition > starts
    grep -q . starts
    if grep '^system_dbusd_t\b' starts; then echo "the system bus may enter $t" >&2; exit 1; fi
  done
  touch $out
''
