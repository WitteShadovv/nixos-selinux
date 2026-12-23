# journalctl: allow it to talk to journald and notify systemd-run

Patch: `01-journalctl-log-client.patch` (against selinux-policy `rawhide`).

---

With systemd 261 and later, `systemd-run --wait --output=cat` starts `journalctl --follow --synchronize-on-exit`. That journalctl asks journald over its Varlink socket to flush, and then tells systemd-run that it is ready (sd_notify, a datagram to a socket of the calling login).

`journalctl_t` may do neither. The flush is refused (journalctl_t is no syslog client), journalctl fails, and systemd-run waits for it forever. For a confined login (staff_u, user_u, sysadm_u) any `systemd-run --wait --output=cat` hangs; tools that run commands that way (for example a NixOS rebuild helper) never start their work.

This adds `logging_send_syslog_msg(journalctl_t)` and `userdom_users_dgram_send(journalctl_t)`.

How tested: an external policy module for NixOS (github.com/WitteShadovv/nixos-selinux), which builds Fedora's policy unmodified and adds these rules, runs `systemd-run --wait --output=cat` as a confined administrator (staff_u, through sudo in sysadm_t) in its VM tests; without the rules it hangs, with them it finishes. Before posting: reproduce on a Fedora rawhide VM as staff_u and attach the AVCs.
