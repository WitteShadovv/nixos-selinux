# Overhead benchmark (log §28): medians of seven runs, boot = median of five boots

Same Hetzner machine (ccx23: 4 dedicated vCPUs, 16 GiB, ext4), each system installed
fresh with `experiments/bench/run.sh`. Each SELinux system is compared with the plain
system on its own nixpkgs (this prototype: dd3cfca; SENix: its pin, 58d0d3e).

| | ours-plain | ours (enforcing) | | senix-plain | SENix 1f046a4 (permissive) | |
|---|---|---|---|---|---|---|
| boot (systemd-analyze) | 11.70 s | 12.24 s | +5% | 12.01 s | 1 min 50.4 s | 9.2× |
| walk the store, cold | 12.06 s | 13.16 s | +9% | 12.54 s | 10.30 s | 0.82× |
| walk the store, warm | 587 ms | 624 ms | +6% | 573 ms | 4,643 ms | 8.1× |
| read the closure, cold | 38.6 s | 40.5 s | +5% | 37.8 s | 71.1 s | 1.9× |
| read the closure, warm | 1.89 s | 1.97 s | +4% | 1.82 s | 15.8 s | 8.7× |
| exec `true` ×2000 | 3.04 s | 3.21 s | +6% | 3.10 s | 8.47 s | 2.7× |
| `ls -l` of sw/bin ×200 | 1.74 s | 4.61 s | 2.6× | 1.76 s | 34.4 s | 19.6× |
| `systemctl daemon-reload` | 178 ms | 200 ms | +12% | 177 ms | 465 ms | 2.6× |
| `nix-store --add` 2000 files | 4.19 s | 4.17 s | ±0 | 4.07 s | 12.1 s | 3.0× |
| AVC denials logged | 0 | 26 | | 0 | 14,736 | |

Limits, read before quoting:
- SENix is an early prototype whose README says metafs is not yet tuned; these are
  numbers for its current state, not for the design. It ran permissive (its documented
  starting state) on a machine whose services its policy does not fully cover, hence
  the denials; in permissive mode each kind of denial is cached after it is logged, so
  logging is unlikely to explain much of the difference, but it was not separated out.
- SENix's boot time is its documented relabel of the whole store at every boot (the
  journal is silent from the switch to the real root until about 93 s).
- `ls -l` on our system: 2.6× with a wide spread (2.9 to 5.4 s). NixOS's `ls` had no
  SELinux support, so it is not `ls` printing contexts. Narrowed later (results `28`,
  log §29): enforcing and permissive time the same, so it is not the policy; `ls -l`
  makes one `llistxattr` per file, which a labelled file answers with a non-empty list.
- Our 26 denials were not broken down before the machine was deleted; every earlier
  boot of this configuration logged about five `dhcpc_hook_t` denials (permissive on
  Fedora too), which five boots would account for.
- SENix run 1 (`27-bench-senix-run1.txt`) lost its boot measurements to a bug in the
  harness (fixed); its micro-benchmarks agree with run 2 (`27-bench-senix.txt`).
