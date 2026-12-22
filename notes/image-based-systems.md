# Image-based systems

An image built with nixpkgs' `image.repart`, whose store is an erofs partition, gets its
labels while it is built: `mkfs.erofs` labels the store from the policy's file contexts
and the label manifest. The module does this by itself once the configuration imports
the repart module. Nothing is labelled in the store at run time (it is read-only);
everything outside it is labelled as on any other system.

A store partition of its own, next to a writable root (the other partitions as in
nixpkgs' `appliance-repart-image` test):

```nix
{ config, modulesPath, ... }:
{
  imports = [ "${modulesPath}/image/repart.nix" ];
  security.selinux.enable = true;
  fileSystems."/nix/store" = {
    device = "/dev/disk/by-partlabel/nix-store";
    fsType = "erofs";
  };
  image.repart = {
    enable = true;
    name = "my-image";
    partitions."20-store" = {
      storePaths = [ config.system.build.toplevel ];
      nixStorePrefix = "/";
      repartConfig = {
        Type = "linux-generic";
        Format = "erofs";
        Label = "nix-store";
        Minimize = "best";
      };
    };
    # partitions."10-esp" (boot loader, UKI) and the root: as nixpkgs' test
  };
}
```

- `nix build .#nixosConfigurations.<host>.config.system.build.image` builds it.
- `image.repart.verityStore` (the store as a dm-verity protected `/usr`) works the same
  way.
- To label, the module sets `image.repart.package` (a systemd-repart that finds an
  erofs-utils with SELinux support) and `image.repart.mkfsOptions.erofs`. With a package
  of your own, put such an erofs-utils first on its `PATH`.
- Another image builder gets the file contexts from
  `security.selinux.store.imageFileContexts` (`mkfs.erofs
  --file-contexts=<that>/file_contexts --mount-point=/nix/store`).
- `security.selinux.store.readOnlyImage` (derived from the store's file system) turns
  the store labelling at boot and on a switch off.

What is not covered is under [Known gaps](../README.md#known-gaps). Details: `02-design.md`
§3.13 and §8.
