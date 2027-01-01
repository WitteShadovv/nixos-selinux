# shellcheck on the module's shell code with Nix's values filled in,
# as it runs (a bug such as `$mode''${bit}`, which is another variable
# once Nix fills in the bit, shows only there): every script
# bareCommands reads, and what it does not: the login hook
# (environment.extraInit) and the wrappers a system has in
# selinux/. Warnings and errors fail it.
{
  pkgs,
  system,
  minimal,
  bareCommands,
}:
let
  c = (minimal system).config;
in
pkgs.runCommand "selinux-generated-shell"
  {
    nativeBuildInputs = [
      pkgs.python3
      pkgs.shellcheck
    ];
  }
  ''
    mkdir dump
    ${pkgs.bashInteractive}/bin/bash -c 'compgen -b; compgen -k' > builtins
    python3 -I ${../bare-commands.py} ${bareCommands.spec} builtins ${pkgs.shfmt}/bin/shfmt dump > /dev/null
    cp ${pkgs.writeText "login-hook" c.environment.extraInit} dump/login-hook.sh
    echo "login-hook.sh: environment.extraInit" >> dump/index
    # and the shell scripts the hook runs (the login notice)
    for p in $(grep -o '/nix/store/[a-z0-9]\{32\}-[^ ;"]*' dump/login-hook.sh | sort -u); do
      if head -n1 "$p" | grep -q '^#!.*/\(ba\)\?sh$'; then
        n=login-$(basename "$p").sh
        cp "$p" "dump/$n"
        echo "$n: $p" >> dump/index
      fi
    done
    cat dump/index
    # SC2194, SC2050: a `case` or test over words Nix filled in (file
    # system types, the mode bit); SC1007: `a= b=` on purpose, empty values
    lint() { shellcheck -s bash -S warning -e SC2194,SC2050,SC1007 "$@"; }
    # the check sees a variable that is never set: the bug above
    printf 'if [ "$_selinux_mode1" = 1 ]; then :; fi\n' > planted.sh
    if lint planted.sh > /dev/null; then
      echo "shellcheck missed a variable that is never set" >&2
      exit 1
    fi
    status=0
    while IFS=: read -r f where; do
      # NixOS's activation script sets systemConfig for its snippets
      case "$where" in
        " activation snippet "*) sed -i '1i systemConfig=/run/current-system' "dump/$f" ;;
      esac
      lint "dump/$f" || status=1
    done < dump/index
    for f in ${c.system.build.toplevel}/selinux/{apply-labels,relabel}; do
      echo "$f"
      lint "$f" || status=1
    done
    if [ $status != 0 ]; then exit 1; fi
    # The labeller's wrapper: help is help and no run, and nothing
    # that is no system gets past it (tests/system-argument.sh)
    apply=${c.system.build.toplevel}/selinux/apply-labels
    for args in --help -h "${c.system.build.toplevel} --help"; do
      $apply $args > help
      grep -e --add-only help
    done
    for args in "" --deep /etc; do
      if $apply $args 2> refused; then exit 1; fi
      grep -F "is no NixOS system" refused
    done
    touch $out
  ''
