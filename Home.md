# RustyPig — a Rust port of Snort 3

**RustyPig** is a faithful, layer-by-layer port of [Snort 3](https://github.com/snort3/snort3)
(the SnortNext open-source intrusion-detection/prevention engine) from C++ to Rust.

- Ground truth: `snort3 @ fe29cbe7403a` (2026-11-05) — the exact upstream tree every
  line is ported from and diffed against.
- Scope so far: the dependency **base layers** are ported — string/bit/codec
  primitives, the SFIP (IP/CIDR/var) subsystem, ports/parse_ports, hash tables and
  LRU caches, the framework `value`/`range`/`ips_option` cores, the C-printf and log
  engines, the config/parse layers, and the **rule-tree core + tokenizer FSM**
  (rule parse → `OptTreeNode`/`RuleTreeNode`). See [Porting status](Porting-status).
- The engine **is not yet runnable end-to-end** (no DAQ/packet I/O, codecs, option
  engines, or the `main` CLI). This is a deliberate, honest bottom-up port — the
  [Porting status](Porting-status) table is the source of truth for what exists.

## What makes this a *port*, not a rewrite

Every subsystem is validated to behave identically to the C++ original — including its
bugs, edge cases, and undefined-behavior outcomes where they were observable. The
method and the fidelity contract are described in [Porting strategy](Porting-strategy);
deliberate departures are catalogued in [Deviations from Snort 3](Deviations-from-Snort-3).

## Why Rust, and what it changes about the code

The port is idiomatic where that does not change observable behavior, and deliberately
non-idiomatic where "cleaning up" would. The biggest systematic differences from the
C++ original — single-threaded ownership instead of atomics, no process-wide mutable
globals, arena handles instead of raw pointers, `Result`/`Fatal` instead of `longjmp`/
`_exit`, and a dependency-free printf engine instead of glibc — are summarized in
[Deviations from Snort 3](Deviations-from-Snort-3) and traced to specific lines in the
in-repo `KNOWN DEVIATIONS.md`.

## In the repo

| Path | What it is |
|------|------------|
| `src/` | the Rust port (crate `snort3`, zero external crates) |
| `tests/*_parity_test.rs` | whole-transcript replay tests vs C++ ground truth |
| `tools/<name>_harness/` | C++ ground-truth harnesses (compile the ORIGINAL sources) |
| `PORTING_PLAN.md` | authoritative layer-by-layer status table |
| `KNOWN DEVIATIONS.md` | the canonical, source-cited deviation log (mirrored here) |

## Verify

```
cargo test                  # all green (see badge counts on Porting status)
cargo clippy --all-targets  # must be 0 warnings at every commit
```

Building the harnesses and regenerating their transcripts is covered in
[Building and testing](Building-and-testing).
