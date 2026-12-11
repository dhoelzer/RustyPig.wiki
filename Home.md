# RustyPig — a Rust port of Snort 3

**RustyPig** is a faithful, layer-by-layer port of [Snort 3](https://github.com/snort3/snort3)
(the SnortNext open-source intrusion-detection/prevention engine) from C++ to Rust.

- Ground truth: `snort3 @ fe29cbe7403a` (2026-11-05) — the exact upstream tree every
  line is ported from and diffed against.
- Scope so far: **310 landing rows closed**. The port has advanced from the dependency
  **base layers** (string/bit/codec primitives, SFIP, ports, hash/LRU, framework
  `value`/`range`/`ips_option` cores, printf/log engines, config/parse) through the
  **rule-tree core + tokenizer FSM**, the **file_api** subsystem, the **codecs** chapter,
  the **detection-option campaign** (the 61-file `ips_options/` rule-option fleet), the
  **packet_io / DAQ** graft faces, and the full **`main/` CLI** chapter. See
  [Porting status](Porting-status).
- Current repository: **2,385 tracked files · 221,538 lines of Rust across 1,350 `src/*.rs`
  · 446 parity suites · 959 commits · 3,812 cargo tests green · clippy 0 warnings**.
- The engine is **not yet runnable end-to-end**: the live AF_PACKET/DAQ capture leg
  (plan row 20) and the full-app `snort -q -c` PCAP-parity diff remain open items. The
  packet-processing spine (`SpineWorld`, plan row 21-spine) now wires the real `snort`
  binary into the ground `Snort::setup` world seam, and the `snort -q -c` CLI parity is
  landed — but the spine proves lifecycle/no-panic, not real capture. Alongside the walled
  protocol-engine body mass, this is a deliberate, honest bottom-up port — the
  [Porting status](Porting-status) board is the source of truth for what exists.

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
