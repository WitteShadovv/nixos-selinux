# setfiles that follows no symbolic link on the way to the path it is given,
# whichever version of policycoreutils nixpkgs has: libselinux refuses a link
# while it opens the path (3.12 with one openat2, 3.11 and kernels without it
# one component after the other), with no moment between a check and the open.
# Up to 3.11 setfiles was that by itself. 3.12 resolves the path first
# (SELINUX_RESTORECON_REALPATH, until then restorecon's alone), and has no
# option against it. A service or a user who can put a link into a directory of
# their own could then have root relabel any other tree.
{ policycoreutils }:
policycoreutils.overrideAttrs (old: {
  pname = "setfiles";
  # The one flag, wherever the version at hand sets it (installCheckPhase finds
  # out if a later one has it elsewhere)
  postPatch = (old.postPatch or "") + ''
    sed -i 's/\<SELINUX_RESTORECON_REALPATH\>/0/' setfiles/setfiles.c
  '';
  # setfiles alone. Its name is what gives it setfiles_exec_t in the store.
  buildFlags = [ "SUBDIRS=setfiles" ];
  installPhase = ''
    runHook preInstall
    install -Dm755 setfiles/setfiles $out/bin/setfiles
    runHook postInstall
  '';
  # A dry run through a link has to stop at the link. By what it says, not by
  # its status: the build sandbox refuses to read labels, so a setfiles that
  # follows the link fails as well, but at real/x.
  doInstallCheck = true;
  installCheckPhase = ''
    runHook preInstallCheck
    mkdir -p probe/real/x
    ln -s real probe/link
    echo "$PWD/probe(/.*)? system_u:object_r:etc_t:s0" > probe/file_contexts
    said=$($out/bin/setfiles -n -v probe/file_contexts "$PWD/probe/link/x" 2>&1) || true
    echo "$said"
    if [[ $said != *probe/link/x* || $said == *probe/real* ]]; then
      echo "setfiles followed a symbolic link on the way to the path" >&2
      exit 1
    fi
    runHook postInstallCheck
  '';
  meta = old.meta // {
    description = "setfiles that follows no symbolic link above the path it is given";
    mainProgram = "setfiles";
  };
})
