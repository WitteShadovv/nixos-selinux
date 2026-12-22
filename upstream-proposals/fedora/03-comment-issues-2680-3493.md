# Comment for fedora-selinux/selinux-policy#3493 (link #2680)

Post on #3493 only, and mention #2680 there. No new issue.

---

Another data point, from a NixOS system that runs Fedora's targeted policy unmodified (systemd 262). For `staff_t`, three rules were enough to start user units with `PrivateTmp=`, `ProtectSystem=` and `InaccessiblePaths=`:

```
allow staff_t init_var_run_t:dir mounton;      # /run/systemd/mount-rootfs
allow staff_t tmp_t:dir { relabelto rmdir };   # the unit's private /tmp, and its removal on stop
```

The mounts stay in the login's own mount namespace. We did not add these for `user_t`: systemd gives the private /tmp a `system_u` label, and changing a file's SELinux user needs `can_change_object_identity`, which `user_t` deliberately lacks. So with this rule set user_u's sandboxed units still fail, as described in #2680. Maybe the cleaner fix is for systemd to keep the login's SELinux user on that directory.
