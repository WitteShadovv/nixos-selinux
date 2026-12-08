# Results: what each file is, and its limits

Raw output of the experiments and tests the notes cite. The files are kept as they were
produced; where one is incomplete or was annotated by hand, it is listed here.

- `NN-*.avc.log`: audit records (AVC denials) of a run, as collected from the VM.
- `NN-*.summary.txt`, `NN-*.passed.txt`: the test driver's output or a summary of a run.
- `01-*`, `02-*` summaries call the policy "45.28": it is Fedora's rawhide branch at
  2f55041 (v45.27 + 9 commits), the version pinned in `prototype/flake.lock`.
- `17-BROAD-ENFORCING-v5-*`: the last raw log of the 25-service system. It predates the
  fixes of log §21 and shows 5 denials; no raw log of the run after them was kept.
- `21-fedora-desktop-GNOME-ENFORCING-*`: only a summary line and a screenshot. The raw
  audit log of the enforcing GNOME run was not kept; the permissive run's log is `18-*`.
- `22-hetzner-fs-*`: the header line of each file was written by the harness of the time,
  not by `experiments/lab/fs-test.sh` as published. The "domains" lines lack
  `systemd-journald` (a `pgrep -x` limit, fixed in `fs-check.sh` since), and the applier's
  line is cut at 200 characters. With a tmpfs root, "relabelling all file systems
  (one-off)" appears on every boot: expected, as the marker does not survive a reboot.
- `23-service-matrix-domain-report.txt`: build-time prediction, not observation.
- `24-final-*`: subtest lines of the last runs of both automated tests before
  publication; `25-*`: the runs after the test was made stricter (log §27).
- `26-hetzner-migrate-optimised-store.txt`: enabling SELinux on an installation whose
  store was fully optimised, with user copies hard-linked to system programs (log §28).
- `27-bench-*`: the overhead benchmark of log §28; `27-bench-summary.md` is the table.
- `28-aarch64-hetzner.txt`: the importable flake on a real aarch64 machine, generation by
  generation (nixos-install, deploy-rs, colmena, reboot), Flatpak, and the `ls -l`
  timings and syscall counts that narrowed §28's open item (log §29). The first block
  predates the resolv.conf.bak fix; the deploy-rs block predates `check.sh`'s ausearch fix.
