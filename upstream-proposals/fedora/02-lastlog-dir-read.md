# authlogin: let lastlog writers list the lastlog directory

Patch: `02-lastlog-dir-read.patch` (against selinux-policy `rawhide`).

---

pam_lastlog2 keeps its database in SQLite under `/var/lib/lastlog`. SQLite opens the directory to fsync it after it creates or deletes its journal, unless it is built with `SQLITE_DISABLE_DIRSYNC`. Fedora's SQLite is built that way, so Fedora never needed it; SQLite's upstream default, and distributions that use it with SELinux, need `read` on the directory, and the login is otherwise denied (or the database write fails).

This adds `allow $1 lastlog_t:dir list_dir_perms;` to `auth_create_lastlog`, next to the util-linux 2.41 rules it already has.

How tested: an external policy module for NixOS (github.com/WitteShadovv/nixos-selinux), which builds Fedora's policy unmodified and carries `allow login_pgm lastlog_t:dir read;` (the narrower form of this change); its VM tests log in through PAM and fail on unexpected denials. Before posting: show the AVC on a system with an SQLite built without SQLITE_DISABLE_DIRSYNC.
