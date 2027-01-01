# The notices at login and in interactive shells: the hook parses in
# every shell's generated files (bash, zsh, and fish through
# babelfish, which once turned `read` and `{ }` into something
# else), and on a fake tree each shell prints what it should, to
# the terminal only, and once.
{
  pkgs,
  system,
  minimal,
}:
let
  with' =
    mode:
    ((minimal system).extendModules {
      modules = [
        {
          security.selinux.mode = mode;
          programs.zsh.enable = true;
          programs.fish = {
            enable = true;
            useBabelfish = true;
          };
        }
      ];
    }).config;
  enforcing = with' "enforcing";
  permissive = with' "permissive";
  files = config: {
    inherit (config.system.build) setEnvironment;
    bashrc = pkgs.writeText "bashrc" config.environment.etc.bashrc.text;
    zshrc = pkgs.writeText "zshrc" config.environment.etc.zshrc.text;
    fishEnv = config.environment.etc."fish/setEnvironment.fish".source;
    fishInteractive = config.environment.etc."fish/interactiveShellInit.fish".source;
  };
  e = files enforcing;
  p = files permissive;
in
pkgs.runCommand "selinux-login-notice"
  {
    nativeBuildInputs = with pkgs; [
      zsh
      fish
      babelfish
      util-linux
    ];
  }
  ''
    set -eu
    export HOME=$PWD
    # every generated file parses
    for f in ${e.setEnvironment} ${e.bashrc}; do bash -n $f; grep -q selinux-login-notice $f; done
    for f in ${e.setEnvironment} ${e.zshrc}; do zsh -n $f; grep -q selinux-login-notice $f; done
    for f in ${e.fishEnv} ${e.fishInteractive}; do fish -n $f; grep -q selinux-login-notice $f; done
    babelfish < ${e.setEnvironment} | fish -n

    # the hook of each system, with its script reading a fake tree
    # and a fake `id`
    T=$PWD/tree
    mkdir -p bin
    printf '#!/bin/sh\ncase "$1" in -un) echo "$FAKE_USER" ;; -Gn) echo "$FAKE_GROUPS" ;; esac\n' > bin/id
    chmod +x bin/id
    export PATH=$PWD/bin:$PATH
    hook() {
      script=$(grep -o '/nix/store/[^ ;]*-selinux-login-notice' $1 | head -1)
      sed -e "s|^sys=.*|sys=$T/sys|" -e "s|^state=.*|state=$T/state|" \
        -e "s|^booted=.*|booted=$T/booted|" \
        -e "s|^first=.*|first=$T/first|" \
        -e "s|^unlabelled=.*|unlabelled=$T/unlabelled|" \
        -e "s|^check=.*|check=$T/check|" $script > $2-notice
      chmod +x $2-notice
      grep -m1 -F "$script" $1 | sed "s|$script|$PWD/$2-notice|" > $2.sh
      babelfish < $2.sh > $2.fish
    }
    hook ${e.setEnvironment} e
    hook ${p.setEnvironment} p
    # in: system, shell, user, groups; out: terminal text, stdout
    run() {
      case $2 in
        fish) cmd="fish --no-config $1.fish" ;;
        *) cmd="$2 $1.sh" ;;
      esac
      FAKE_USER=$3 FAKE_GROUPS=$4 script -qec "$cmd > stdout" /dev/null > tty
      [ ! -s stdout ] || { echo "$2: stdout: $(cat stdout)" >&2; exit 1; }
    }
    expect() { grep -qF "$1" tty || { echo "$shell: no '$1' in: $(cat tty)" >&2; exit 1; }; }
    expect_not() { ! grep -qF "$1" tty || { echo "$shell: '$1' in: $(cat tty)" >&2; exit 1; }; }
    tree() { rm -rf $T; mkdir -p $T/sys $T/state $T/booted/selinux; touch $T/booted/selinux/apply-labels; }
    for shell in bash zsh fish; do
      # enforcing, relabel pending: the note to an administrator only
      tree; echo 1 > $T/sys/enforce; touch $T/state/relabel-pending
      run e $shell alice "users wheel"
      expect "To apply them: sudo touch /var/lib/selinux/autorelabel"
      expect_not "WARNING"
      run e $shell bob users
      expect_not "SELinux"
      # selinux-self-check found something: to administrators
      rm $T/state/relabel-pending; touch $T/check
      run e $shell alice "users wheel"
      expect "To see which: sudo selinux-audit"
      run e $shell bob users
      expect_not "SELinux"
      rm $T/check
      # the configured mode is not the one that runs
      echo 0 > $T/sys/enforce
      run e $shell bob users
      expect "Note: SELinux runs permissive, the configuration says enforcing"
      # the boot that labelled the files for the first time: to
      # everyone, with a warning only where the labelling failed
      # (the state directory is root's: to others it says nothing)
      mkdir $T/first; touch $T/state/.relabelled
      run e $shell bob users
      expect "Reboot to turn enforcing on."
      expect_not "WARNING"
      expect_not "the configuration says"
      rm $T/state/.relabelled
      run e $shell bob users
      expect "WARNING: labelling the files failed."
      # the store alone
      touch $T/state/.relabelled $T/unlabelled
      run e $shell bob users
      expect "WARNING: labelling the files failed."
      rm $T/unlabelled
      # given up: said once, and not that nothing tries it again
      # where the next boot does (autorelabel)
      touch $T/state/.relabelled $T/state/relabel-gave-up $T/state/autorelabel
      run e $shell alice "users wheel"
      expect "WARNING: labelling the files failed."
      expect_not "is not tried again"
      rm $T/state/autorelabel
      run e $shell alice "users wheel"
      expect "is not tried again"
      rm $T/state/relabel-gave-up
      # no longer once it enforces, nor where permissive is configured
      echo 1 > $T/sys/enforce
      run e $shell bob users
      expect_not "SELinux"
      echo 0 > $T/sys/enforce
      run p $shell bob users
      expect_not "SELinux"
      rmdir $T/first
      # permissive as configured: the reminder, to administrators
      run p $shell root root
      expect "Note: SELinux is permissive, as configured"
      run p $shell bob users
      expect_not "SELinux"
      # not active: expected after the first switch, else a warning
      rm $T/sys/enforce
      run e $shell bob users
      expect "WARNING: SELinux is configured but not active"
      rm $T/booted/selinux/apply-labels
      run e $shell bob users
      expect "SELinux is configured and starts with the next boot"
      expect_not "WARNING"
      # once: not again where the hook already ran
      __SELINUX_NOTICE_DONE=1 run e $shell bob users
      expect_not "SELinux"
      # not without a terminal
      case $shell in fish) $shell --no-config e.fish 2> err ;; *) $shell e.sh 2> err ;; esac
      [ ! -s err ] || { echo "$shell: printed without a terminal: $(cat err)" >&2; exit 1; }
    done
    # a shell that treats an unset variable as an error (set -u)
    for shell in "bash -u" "zsh -u"; do
      tree; echo 1 > $T/sys/enforce; touch $T/state/relabel-pending
      run e "$shell" alice "users wheel"
      expect "To apply them: sudo touch /var/lib/selinux/autorelabel"
    done
    touch $out
  ''
