# Overhead benchmark: the same Hetzner machine four ways, two baselines.
#   ours-plain  / ours   : this prototype's nixpkgs, without / with its SELinux
#   senix-plain / senix  : SENix's nixpkgs, without / with SENix (metafs, FUSE)
# Each SELinux system is compared with the plain system on its own nixpkgs.
# Install with nixos-anywhere: --flake "path:$PWD#<name>" (the SSH key comes
# from the git-ignored prototype/hetzner-key.pub, see prototype/flake.nix).
{
  inputs = {
    prototype.url = "path:../../prototype";
    senix.url = "github:Naxdy/SENix/1f046a451e5fa3e2fb963dc1ad97c7954c25f4a8";
    disko.follows = "prototype/disko";
  };

  outputs =
    {
      prototype,
      senix,
      disko,
      ...
    }:
    let
      sshKeys =
        let
          f = prototype + "/hetzner-key.pub";
        in
        if builtins.pathExists f then
          builtins.filter (k: k != "") (prototype.inputs.nixpkgs.lib.splitString "\n" (builtins.readFile f))
        else
          [ ];
      mkSenix =
        withSenix:
        senix.inputs.nixpkgs.lib.nixosSystem {
          system = "x86_64-linux";
          specialArgs = {
            rootFs = "ext4";
            inherit sshKeys;
          };
          modules = [
            disko.nixosModules.disko
            (prototype + "/nixos/hetzner.nix")
          ]
          ++ senix.inputs.nixpkgs.lib.optionals withSenix [
            senix.nixosModules.senix
            {
              security.selinux.enable = true;
              # SENix's documented first state; enforcing needs rules for this
              # machine's services that SENix may not have yet.
              security.selinux.mode = "permissive";
              nix.settings.auto-optimise-store = false;
            }
          ];
        };
      ours =
        name:
        prototype.nixosConfigurations.${name}.extendModules {
        };
    in
    {
      nixosConfigurations = {
        ours-plain = ours "hetzner-plain";
        ours = ours "hetzner-selinux";
        senix-plain = mkSenix false;
        senix = mkSenix true;
      };
    };
}
