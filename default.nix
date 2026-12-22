# For a system without flakes: imports = [ (import <this directory>).nixosModules.default ];
# (README, "Try it"). The flake's outputs, with the sources its lock file names.
(import (fetchTarball {
  url = "https://github.com/NixOS/flake-compat/archive/5edf11c44bc78a0d334f6334cdaf7d60d732daab.tar.gz";
  sha256 = "0yqfa6rx8md81bcn4szfp0hjq2f3h9i8zjzhqqyfqdkrj5559nmw"; # pragma: allowlist secret
}) { src = ./.; }).outputs
