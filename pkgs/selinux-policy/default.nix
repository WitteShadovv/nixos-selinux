# Builds an upstream SELinux policy (Fedora's selinux-policy or the Reference
# Policy) *unmodified*, plus a small NixOS add-on module, in three stages:
#
#   modules        : compile every upstream module to a .pp  (~1 min, depends only on the source)
#   extraModulesPp : compile the add-on modules against the policy's headers (seconds)
#   linked         : link them with semodule into policy.NN  (~20 s, cheap to redo)
#
# The result has the same layout a distribution installs:
#   $out/etc/selinux/<name>/{policy/policy.NN,contexts/...,seusers,...}
#   $out/var/lib/selinux/<name>/active/...   (the module store)
{
  lib,
  stdenv,
  runCommand,
  writeText,
  bash,
  gnum4,
  gawk,
  gnugrep,
  gnused,
  getopt,
  python3,
  fakeroot,
  nss_wrapper,
  checkpolicy,
  policycoreutils,
  semodule-utils,
  libselinux,
  libsepol,
  setools,

  # upstream policy source tree
  src,
  version ? "unstable",
  # "fedora" or "refpolicy"
  flavor ? "fedora",
  # Fedora's policy is not self-contained: its base module uses interfaces from
  # containers/container-selinux, which Fedora's spec untars into contrib/.
  containerSelinuxSrc ? null,
  # Policy modules Fedora ships in packages of their own, outside selinux-policy
  # (mysql-selinux, fail2ban-selinux, ...): { <module name> = <directory with
  # <name>.te and, if the module has them, <name>.if and <name>.fc>; }. Built
  # as Fedora builds them, against the policy's headers (flavor "fedora" only).
  packageModules ? { },
  # SELINUXTYPE, i.e. the directory name below /etc/selinux
  name ? "targeted",
  # Extra policy modules in source form: { name = { te = path; fc = path; if = path; }; }
  # Compiled against the policy's headers, as a module outside the policy is
  # (they can use every upstream interface), so that a change to them does not
  # compile the upstream modules again.
  extraModules ? { },
  # Extra already-compiled modules (.cil or .pp) to add when linking.
  extraLinkModules ? [ ],
  # Boolean overrides applied when linking: { httpd_can_network_connect = true; }
  booleans ? { },
  # Extra lines for contexts/files/file_contexts.subs (local path equivalences).
  extraSubs ? "",
  # Bind mounts, [ [ <source> <mount point> <whether what is mounted below the
  # source shows there too> ] ]. All paths of one get the labels of one of them,
  # through file_contexts.subs; extraSubs win (bind-subs.py). $out/relabel-not-at:
  # the mount points that cannot be written there.
  bindMounts ? [ ],
  # The home directories of declared users, whose files stay a home's there.
  userHomes ? [ ],
  # Candidate equivalences ("<state path> <FHS path>" per line), each written to
  # file_contexts.subs only if upstream labels the state path generically and the
  # FHS path specifically: the distribution keeps there what upstream keeps here.
  # The rest are listed in $out/.../derived-subs (rejected, with the reason).
  subsCandidates ? "",
  # contexts/files/file_contexts.local: entries here take precedence over the
  # policy's own (libselinux prefers specs from later input files).
  localFileContexts ? "",
  # Linux user -> SELinux user mappings (what `semanage login -a` records):
  # { alice = "staff_u"; }
  logins ? { },
  # The password database entries libsemanage needs to derive per-user file
  # contexts for those mappings: [ { name; uid; gid; home; } ]. root is implied.
  loginUsers ? [ ],
  # The group database entries for the `%group` mappings: [ { name; gid; members; } ].
  # libsemanage looks each one up and fails the build if it is missing.
  loginGroups ? [ ],
  # Leave dontaudit rules out of the linked policy (semodule -D).
  disableDontaudit ? false,
  # Port labels (what `semanage port -a/-m` records):
  # [ { port = 2222 or "8000-8010"; protocol = "tcp"; type = "ssh_port_t"; } ]
  ports ? [ ],
  # Domains made permissive one by one (what `semanage permissive -a` installs):
  # [ "httpd_t" ]
  permissiveDomains ? [ ],
  # selinux-python, to index the policy's interfaces (passthru.interfaceInfo);
  # null: no index
  selinuxPython ? null,
}:

assert lib.elem flavor [
  "fedora"
  "refpolicy"
];
assert flavor == "fedora" -> containerSelinuxSrc != null;

let
  isFedora = flavor == "fedora";

  # Policy build parameters, as the upstream distribution uses them.
  params =
    if isFedora then
      # selinux-policy.spec: %common_params + "targeted mcs allow"
      "DISTRO=redhat UBAC=n DIRECT_INITRC=n MONOLITHIC=n MLS_CATS=1024 MCS_CATS=1024 UNK_PERMS=allow NAME=${name} TYPE=mcs"
    else
      "DISTRO=nixos UBAC=n DIRECT_INITRC=n MONOLITHIC=n SYSTEMD=y UNK_PERMS=allow NAME=${name} TYPE=mcs";

  # NOTE: tool locations are passed through the *environment*. Fedora's Makefile
  # appends with a plain `CHECKMODULE += -M`; a make command-line assignment would
  # silently win over that and drop -M.
  toolEnv = ''
    export CHECKPOLICY=${checkpolicy}/bin/checkpolicy
    export CHECKMODULE=${checkpolicy}/bin/checkmodule
    export SEMODULE=${policycoreutils}/bin/semodule
    export SEMOD_PKG=${semodule-utils}/bin/semodule_package
    export SEMOD_LNK=${semodule-utils}/bin/semodule_link
    export SEMOD_EXP=${semodule-utils}/bin/semodule_expand
    export SETFILES=${policycoreutils}/bin/setfiles
    export PYTHON=${python3}/bin/python3
    export AWK=${gawk}/bin/awk
    export M4=${gnum4}/bin/m4
    export GREP="${gnugrep}/bin/grep -E"
  '';

  modules = stdenv.mkDerivation {
    pname = "selinux-policy-${flavor}-modules";
    inherit version src;

    nativeBuildInputs = [
      gnum4
      gawk
      gnugrep
      gnused
      getopt
      python3
      checkpolicy
      policycoreutils
      semodule-utils
    ];

    postPatch = ''
      substituteInPlace Makefile --replace-quiet "/bin/bash" "${bash}/bin/bash"
      patchShebangs support
    ''
    + lib.optionalString isFedora ''
      cp ${containerSelinuxSrc}/container.{te,if,fc} policy/modules/contrib/
      chmod u+w policy/modules/contrib/container.*
    '';

    configurePhase = ''
      runHook preConfigure
      ${toolEnv}
      make ${params} bare
      make ${params} conf
    ''
    + lib.optionalString isFedora ''
      # What Fedora's spec does (%makeCmds / %makeModulesConf).
      install -m0644 dist/targeted/booleans.conf policy/booleans.conf
      install -m0644 dist/targeted/users policy/users
      install -m0644 dist/targeted/modules.conf policy/modules.conf
      # container-selinux ships container.pp as a module of its own (Fedora
      # installs it at priority 200); without it podman/docker get no
      # container_runtime_t/container_t. Enable it like any other module.
      if grep -q '^container = ' policy/modules.conf; then
        sed -i 's/^container = .*/container = module/' policy/modules.conf
      else
        printf '\ncontainer = module\n' >> policy/modules.conf
      fi
    ''
    + ''
      runHook postConfigure
    '';

    enableParallelBuilding = true;

    buildPhase = ''
      runHook preBuild
      ${toolEnv}
      make -j$NIX_BUILD_CORES ${params} base.pp
      make -j$NIX_BUILD_CORES ${params} modules
      runHook postBuild
    '';

    installPhase = ''
      runHook preInstall
      ${toolEnv}
      make ${params} DESTDIR=$out install
      make ${params} DESTDIR=$out install-appconfig
      make ${params} DESTDIR=$out install-headers

      # Files the distribution installs by hand next to the generated ones.
      install -Dm0644 config/file_contexts.subs_dist $out/etc/selinux/${name}/contexts/files/file_contexts.subs_dist
      # The documentation of every module and boolean, which `make conf` built
      # (Fedora installs it there; sepolicy and semanage read the booleans' descriptions)
      install -Dm0644 doc/policy.xml $out/usr/share/selinux/devel/policy.xml
    ''
    + lib.optionalString isFedora ''
      install -Dm0644 dist/targeted/setrans.conf $out/etc/selinux/${name}/setrans.conf
      install -Dm0644 dist/customizable_types $out/etc/selinux/${name}/contexts/customizable_types
      install -Dm0644 dist/booleans.subs_dist $out/etc/selinux/${name}/booleans.subs_dist
      install -Dm0644 dist/permissivedomains.cil $out/usr/share/selinux/${name}/permissivedomains.cil
    ''
    + ''
      runHook postInstall
    '';

    dontFixup = true;
  };

  # Modules built outside the policy, as a package builds one: with the
  # policy's development Makefile, against its headers, where a module's own
  # .if is read after all of them. `setup` puts the sources into build/.
  # A derivation of its own, so that it does not compile the policy's modules
  # again.
  buildAgainstHeaders =
    what: names: setup:
    runCommand "selinux-policy-${flavor}-${what}-${version}"
      {
        nativeBuildInputs = [
          gnum4
          gawk
          gnugrep
          gnused
          python3
          getopt
          policycoreutils
        ];
      }
      ''
        cp -r --no-preserve=mode ${modules}/usr/share/selinux/${name}/include include
        inc=$PWD/include
        substituteInPlace $inc/Makefile --replace-quiet "/bin/bash" "${bash}/bin/bash"
        mkdir build
        ${setup}
        chmod u+w build/*
        # (its tool paths are fixed in the Makefile: given here, -M as for mcs)
        make -C build -f $inc/Makefile HEADERDIR=$inc NAME=${name} \
          CHECKMODULE="${checkpolicy}/bin/checkmodule -M" \
          SEMOD_PKG=${semodule-utils}/bin/semodule_package \
          ${lib.concatMapStringsSep " " (n: "${n}.pp") names}
        mkdir $out
        ${lib.concatMapStrings (n: ''
          install -m0644 build/${n}.pp $out/
        '') names}
      '';

  # Fedora's per-package modules, built as their packages build them (their
  # guarded copies of other modules' interfaces, for older policies, stay
  # unused). The interfaces selinux-policy keeps for such a module make way for
  # the module's own, as installing the package does on Fedora. Linked like any
  # other module.
  packageModuleNames = lib.attrNames packageModules;
  packageModulesPp = buildAgainstHeaders "package-modules" packageModuleNames (
    lib.concatStrings (
      lib.mapAttrsToList (n: dir: ''
        cp ${dir}/${n}.te build/
        for f in ${dir}/${n}.if ${dir}/${n}.fc; do
          if [ -e "$f" ]; then cp "$f" build/; fi
        done
        rm -f $inc/*/${n}.if
      '') packageModules
    )
  );

  # The add-on modules: they depend on the configuration, the upstream
  # modules do not.
  extraModuleNames = lib.attrNames extraModules;
  extraModulesPp = buildAgainstHeaders "extra-modules" extraModuleNames (
    lib.concatMapStrings (n: ''
      cp ${extraModules.${n}.te} build/${n}.te
      cp ${extraModules.${n}.fc or (builtins.toFile "empty.fc" "")} build/${n}.fc
      ${lib.optionalString (extraModules.${n} ? "if") "cp ${extraModules.${n}."if"} build/${n}.if"}
    '') extraModuleNames
  );

  # What `audit2allow -R` and `sepolicy generate` read to express rules as the
  # policy's interfaces: sepolgen-ifgen's index of every interface in the
  # headers (Fedora: /var/lib/sepolgen/interface_info, made when
  # selinux-policy-devel is installed), with the linked policy's attributes.
  # The headers are those the modules were built against; a per-package
  # module's .if takes the place of selinux-policy's copy (in
  # include/distributed, where its package installs it), as when the module is
  # built (packageModulesPp).
  interfaceInfo = runCommand "selinux-policy-${flavor}-${name}-interface-info-${version}" { } ''
    cp -r --no-preserve=mode ${modules}/usr/share/selinux/${name}/include include
    ${lib.concatStrings (
      lib.mapAttrsToList (n: dir: ''
        rm -f include/*/${n}.if
        if [ -e ${dir}/${n}.if ]; then
          install -Dm0644 ${dir}/${n}.if include/distributed/${n}.if
        fi
      '') (lib.optionalAttrs isFedora packageModules)
    )}
    # It leaves out a file it cannot parse and goes on (exit status 1 if
    # the last one failed); like Fedora, accept that, but show which.
    ${selinuxPython}/bin/sepolgen-ifgen -v -i include -o $out \
      -p ${linked}/etc/selinux/${name}/policy/policy.* \
      --attr-helper ${selinuxPython}/bin/sepolgen-ifgen-attr-helper > ifgen.log || true
    grep -E "^(could not|failed|error)" ifgen.log >&2 || true
    grep -q "^\[InterfaceVector " $out
  '';

  semanageConf = writeText "semanage.conf" ''
    module-store = direct
    expand-check = 0
    # The newest version that every kernel in nixpkgs loads: 6.12 and 6.6 know
    # none newer than 33. libsemanage writes libsepol's newest (35) otherwise,
    # and PID 1 cannot convert it at boot: libselinux finds no libsepol to
    # load on NixOS. A newer kernel loads 33 as well. (Fedora's policy uses
    # nothing of 34 or 35: xperms in conditionals, neveraudit.)
    policy-version = 33
    # The next three as in Red Hat's semanage.conf. ignoredirs: a login mapping
    # for a user whose home is one of these (root, system users) must not turn
    # that directory into a "home directory" in file_contexts.homedirs.
    usepasswd = false
    ignoredirs = /root;/bin;/boot;/dev;/etc;/lib;/lib64;/proc;/run;/sbin;/sys;/tmp;/usr;/var
    optimize-policy = true
    compiler-directory = ${policycoreutils}/libexec/selinux/hll
    [load_policy]
    path = ${policycoreutils}/bin/load_policy
    [end]
    [setfiles]
    path = ${policycoreutils}/bin/setfiles
    args = -q -c $@ $<
    [end]
    [sefcontext_compile]
    path = ${libselinux.bin}/bin/sefcontext_compile
    args = -r $@
    [end]
  '';

  linked =
    runCommand "selinux-policy-${flavor}-${name}-${version}"
      {
        nativeBuildInputs = [
          policycoreutils
          fakeroot
          nss_wrapper
          libselinux.bin
          libsepol.bin
          setools
          python3
        ];
        passthru = {
          inherit
            modules
            packageModulesPp
            extraModules
            extraModulesPp
            extraLinkModules
            flavor
            name
            semanageConf
            ;
          policyRoot = "etc/selinux/${name}";
        }
        // lib.optionalAttrs (selinuxPython != null) { inherit interfaceInfo; };
      }
      ''
        mkdir -p $out
        # appconfig (contexts/, seusers come from semodule), subs_dist, setrans.conf ...
        cp -r --no-preserve=mode ${modules}/etc $out/etc

        pp=${modules}/usr/share/selinux/${name}
        args=(-i $pp/base.pp)
        for m in $pp/*.pp; do
          [ "$m" = "$pp/base.pp" ] || args+=(-i "$m")
        done
        ${lib.concatMapStrings (n: ''
          args+=(-i ${packageModulesPp}/${n}.pp)
        '') (lib.optionals isFedora packageModuleNames)}
        ${lib.concatMapStrings (n: ''
          args+=(-i ${extraModulesPp}/${n}.pp)
        '') extraModuleNames}
        ${lib.optionalString isFedora ''
          args+=(-i $pp/permissivedomains.cil)
        ''}
        # The name of every module so far. One of the user's with a name that
        # is taken would take the place of that module without a word
        # (audit2allow -M postgresql: a policy without postgresql_t).
        names=" permissivedomains ${
          toString (lib.optionals isFedora packageModuleNames ++ extraModuleNames)
        } ${lib.concatMapStrings (t: "permissive_${t} ") permissiveDomains}"
        for m in $pp/*.pp; do
          names+="$(basename "$m" .pp) "
        done
        # semodule names a .cil module after its file, here with the store
        # hash, which may start with a digit, which no name may: without it.
        # (A .pp has its name inside, checked after the link.)
        mkdir cil
        add_module() {
          local file=$1 name
          name=$(basename "$file" | sed -E 's/^[0-9a-z]{32}-//; s/\.(cil|pp)$//')
          if [[ $names == *" $name "* ]]; then
            echo "security.selinux.policy.extraModules: there is a module $name already ($file); give yours another name" >&2
            exit 1
          fi
          if ! [[ $name =~ ^[A-Za-z][A-Za-z0-9_-]*$ ]]; then
            echo "security.selinux.policy.extraModules: $file: a module's name starts with a letter and has letters, digits, _ and - only: rename the file" >&2
            exit 1
          fi
          names+="$name "
          if [ "''${file%.cil}" != "$file" ]; then
            ln -s "$file" "cil/$name.cil"
            file=cil/$name.cil
          fi
          args+=(-i "$file")
        }
        ${lib.concatMapStrings (m: ''
          add_module ${m}
        '') extraLinkModules}

        # libsemanage derives file_contexts.homedirs from the login mappings and
        # the password database: generic entries for /home/*, and specific ones
        # (home directory, /run/user/<uid>) for root and for every mapped user,
        # and for every member of a mapped `%group`. In the sandbox root's home
        # is the build directory and the users and groups do not exist, so hand
        # it the entries of the system being built.
        cat > passwd <<'EOF'
        root:x:0:0:root:/root:/bin/sh
        ${lib.concatMapStringsSep "\n" (
          u: "${u.name}:x:${toString u.uid}:${toString u.gid}::${u.home}:/bin/sh"
        ) loginUsers}
        EOF
        sed -i 's/^ *//; /^$/d' passwd
        cat > group <<'EOF'
        root:x:0:
        ${lib.concatMapStringsSep "\n" (
          g: "${g.name}:x:${toString g.gid}:${lib.concatStringsSep "," g.members}"
        ) loginGroups}
        EOF
        sed -i 's/^ *//; /^$/d' group
        export NSS_WRAPPER_PASSWD=$PWD/passwd NSS_WRAPPER_GROUP=$PWD/group
        # "Error obtaining file context handle" printed here is harmless: libsemanage
        # tries to relabel its own output using the build host's file contexts.
        semod() {
          if LD_PRELOAD=${nss_wrapper}/lib/libnss_wrapper.so \
            fakeroot semodule -g ${semanageConf} -p $out -n -s ${name} "$@" 2> semodule.log; then
            cat semodule.log >&2
            return
          fi
          cat semodule.log >&2
          # It names lines of a module's CIL in its store, gone now: show the
          # lines of a .cil module of the user's
          { grep -oE '/modules/[0-9]+/[^/ ]+/cil:[0-9]+' semodule.log || true; } |
            sed -E 's|^/modules/[0-9]+/([^/]+)/cil:([0-9]+)$|\1 \2|' | sort -u |
            while read -r mod n; do
              if [ -e "cil/$mod.cil" ]; then
                sed -n "''${n}s|^|$mod: |p" "cil/$mod.cil" >&2
              fi
            done
          exit 1
        }

        semod -X 100 ${lib.optionalString disableDontaudit "-D"} "''${args[@]}"

        # A .pp has its module's name inside, whatever the file is called: one
        # module for each file, or one took another's place
        installed=($out/var/lib/selinux/${name}/active/modules/100/*/)
        if [ "''${#installed[@]}" != "$(( ''${#args[@]} / 2 ))" ]; then
          echo "security.selinux.policy.extraModules or packageModules: a module has the name of another one inside, and took its place;" \
            "give yours another name (policy_module(...) or module ... in its .te)" >&2
          exit 1
        fi

        # Every boolean, domain, port type and SELinux user the configuration
        # names must be in the policy just linked: a misspelled boolean would be accepted
        # without a word, the others fail in the next link with libsemanage's
        # messages. One line per unknown name, with the closest the policy has.
        python3 -I ${./check-names.py} $out/etc/selinux/${name}/policy/policy.* <<'EOF'
        ${lib.concatStrings (
          lib.mapAttrsToList (n: _: "boolean	security.selinux.booleans.${n}	${n}
") booleans
          ++ map (t: "domain	security.selinux.permissiveDomains	${t}
") permissiveDomains
          ++ map (p: "port type	security.selinux.ports (port ${toString p.port})	${p.type}
") ports
          ++ lib.mapAttrsToList (u: s: "user	security.selinux.logins.${u}	${s}
") logins
        )}
        EOF

        # `semanage permissive -a <type>`: a module of its own per type, named as
        # semanage names it, with nothing in it but the type's permissive flag
        perm=()
        ${lib.concatMapStrings (t: ''
          echo '(typepermissive ${t})' > permissive_${t}.cil
          perm+=(-i permissive_${t}.cil)
        '') permissiveDomains}

        # Local customisations go where `setsebool -P` and `semanage login -a`
        # put them, and the policy is rebuilt from the module store.
        active=$out/var/lib/selinux/${name}/active
        ${lib.optionalString (booleans != { }) ''
          cat > $active/booleans.local <<'EOF'
          ${lib.concatStringsSep "\n" (lib.mapAttrsToList (n: v: "${n}=${if v then "1" else "0"}") booleans)}
          EOF
          sed -i 's/^ *//' $active/booleans.local
        ''}
        ${lib.optionalString (logins != { }) ''
          cat > $active/seusers.local <<'EOF'
          ${lib.concatStringsSep "\n" (lib.mapAttrsToList (user: seuser: "${user}:${seuser}:s0") logins)}
          EOF
          sed -i 's/^ *//' $active/seusers.local
        ''}
        ${lib.optionalString (ports != [ ]) ''
          # libsemanage puts these ahead of the policy's own port labels, so one
          # for a port the policy labels already takes its place (semanage port -m)
          cat > $active/ports.local <<'EOF'
          ${lib.concatMapStringsSep "\n" (
            p: "portcon ${p.protocol} ${toString p.port} system_u:object_r:${p.type}:s0"
          ) ports}
          EOF
          sed -i 's/^ *//' $active/ports.local
        ''}
        # (installing the permissive modules rebuilds the policy, with these)
        ${lib.optionalString (permissiveDomains != [ ]) ''
          semod -X 100 ${lib.optionalString disableDontaudit "-D"} "''${perm[@]}"
        ''}
        ${lib.optionalString
          (permissiveDomains == [ ] && (booleans != { } || logins != { } || ports != [ ]))
          ''
            semod ${lib.optionalString disableDontaudit "-D"} -B
          ''
        }

        fc=$out/etc/selinux/${name}/contexts/files
        cat > $fc/file_contexts.subs <<'EOF'
        ${extraSubs}
        EOF
        sed -i 's/^ *//' $fc/file_contexts.subs
        # derived equivalences, looked up before they can take effect
        explicit=$(awk 'NF { print $1 }' $fc/file_contexts.subs)
        type_of() { matchpathcon -m dir -f $fc/file_contexts "$1" | awk '{ split($2, c, ":"); print c[3] }'; }
        generic=" var_t var_lib_t var_run_t var_spool_t var_log_t var_cache_t "
        while read -r from to; do
          [ -n "$from" ] || continue
          if printf '%s\n' $explicit | grep -q -x -F "$from"; then
            echo "explicit $from $to" >> $fc/derived-subs
            continue
          fi
          src=$(type_of "$from") dst=$(type_of "$to")
          case "$generic" in
            *" $src "*)
              case "$generic etc_t etc_runtime_t " in
                *" $dst "*) echo "rejected $from ($src) $to ($dst): nothing specific to gain" >> $fc/derived-subs ;;
                *)
                  echo "$from $to" >> $fc/file_contexts.subs
                  echo "derived $from ($src) $to ($dst)" >> $fc/derived-subs
                  ;;
              esac
              ;;
            *) echo "rejected $from ($src) $to ($dst): upstream labels the source itself" >> $fc/derived-subs ;;
          esac
        done <<'EOF'
        ${subsCandidates}
        EOF
        touch $fc/derived-subs
        # libselinux takes the last line that matches a path: what is below
        # another one comes after it
        { grep -v '^$' $fc/file_contexts.subs || true; } | LC_ALL=C sort > subs
        cp subs $fc/file_contexts.subs
        cat > $fc/file_contexts.local <<'EOF'
        ${localFileContexts}
        EOF
        sed -i 's/^ *//; /^$/d' $fc/file_contexts.local
        # every context named there must exist in the linked policy
        setfiles -c $out/etc/selinux/${name}/policy/policy.* $fc/file_contexts.local
        # the aliases of bind mounts, now that all other lines are there
        python3 -I ${./bind-subs.py} $fc/file_contexts \
          ${
            writeText "bind-mounts.json" (
              builtins.toJSON {
                binds = bindMounts;
                homes = userHomes;
              }
            )
          } $out/relabel-not-at >> subs
        LC_ALL=C sort subs > $fc/file_contexts.subs
        mkdir -p $out/etc/selinux/${name}/logins
        ${lib.concatStrings (
          lib.mapAttrsToList (user: seuser: ''
            grep -q -x -F "${user}:${seuser}:s0" $out/etc/selinux/${name}/seusers
          '') logins
        )}
        # nothing may be derived from the build user's home directory
        # (`! grep` would not do: set -e ignores a negated command)
        if grep -q "^$NIX_BUILD_TOP" $fc/file_contexts.homedirs; then
          echo "file_contexts.homedirs was derived from the build directory" >&2
          exit 1
        fi

        # The kernel keeps the *running* value of every boolean across a policy
        # reload, so a declarative switch has to set them. Record what this policy
        # says each one should be.
        seinfo -b -x $out/etc/selinux/${name}/policy/policy.* \
          | sed -n 's/^[[:space:]]*bool \([A-Za-z0-9_]\+\) \(true\|false\);$/\1=\2/p' \
          | sed 's/=true$/=1/; s/=false$/=0/' | sort > $out/booleans
        test -s $out/booleans

        test -s $out/etc/selinux/${name}/policy/policy.*
        test -s $fc/file_contexts
      '';
in
linked
